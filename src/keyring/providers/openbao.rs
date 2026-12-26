//! OpenBao signing provider
//!
//! Signs consensus messages with a key held in the vsign signer plugin for OpenBao (see
//! [`signer`]). The plugin keeps the key and the last signed height/round/step together and
//! refuses anything that would be a double sign. vsign only holds a credential which is
//! allowed to ask it for signatures.

pub mod signer;

use crate::{
    chain,
    config::provider::openbao::{AuthConfig, OpenBaoConfig},
    error::{Error, ErrorKind::*},
    keyring::{SigningProvider, signer as keyring_signer},
    prelude::*,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use std::{
    error::Error as StdError,
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use ureq::{
    Agent,
    tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem},
};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

type BoxError = Box<dyn StdError + Send + Sync>;

/// Oldest OpenBao release the provider works with: the one the signer plugin is built for
const MIN_OPENBAO_VERSION: (u64, u64) = (2, 7);

/// Create signers for the keys in the given configuration
pub fn init(registry: &mut chain::Registry, configs: &[OpenBaoConfig]) -> Result<(), Error> {
    for config in configs {
        let client = Arc::new(
            OpenBaoClient::new(config)
                .map_err(|e| format_err!(OpenBaoError, "OpenBao at `{}`: {}", config.addr, e))?,
        );

        for key in &config.signing_keys {
            let (signing_key, public_key) =
                signer::PluginSigningKey::new(client.clone(), key, registry).map_err(|e| {
                    format_err!(OpenBaoError, "signer plugin key `{}`: {}", key.key_name, e)
                })?;

            let signer = keyring_signer::Signer::new(
                SigningProvider::OpenBao,
                public_key,
                Arc::new(signing_key),
            );

            registry.add_consensus_key(&key.chain_id, signer)?;
        }
    }

    Ok(())
}

/// Minimal OpenBao HTTP API client
struct OpenBaoClient {
    agent: Agent,
    base_url: String,
    namespace: Option<String>,
    mount: String,
    auth: AuthConfig,
    token: Mutex<Zeroizing<String>>,
    /// Overall time a request may take, re-logins and retries included
    timeout: Duration,
    /// Set after an AppRole login while another one would not help, to limit re-logins
    login_pause: Mutex<Option<LoginPause>>,
}

/// After an AppRole login, don't log in again for this long if the server keeps rejecting
/// the token: a policy problem would otherwise create a new token for every vote.
const MIN_RELOGIN_INTERVAL: Duration = Duration::from_secs(5);

/// Wait this long after a login that timed out: it may still have created a token. Kept short,
/// because every vote until then is missed.
const LOGIN_TIMEOUT_PAUSE: Duration = Duration::from_millis(500);

/// No AppRole login before `until`
struct LoginPause {
    until: Instant,
    /// What happened to the last login, and what to look at
    reason: String,
}

/// Retry a failed request only if at least this much of its deadline is left for it
const MIN_RETRY_BUDGET: Duration = Duration::from_millis(50);

/// Pause before the first retry. It doubles with each one, up to `MAX_RETRY_PAUSE`.
const FIRST_RETRY_PAUSE: Duration = Duration::from_millis(50);
const MAX_RETRY_PAUSE: Duration = Duration::from_millis(200);

/// A request that failed, and whether repeating it is safe and might help
struct Failure {
    error: BoxError,
    retryable: bool,
}

impl<E: Into<BoxError>> From<E> for Failure {
    fn from(error: E) -> Self {
        Failure {
            error: error.into(),
            retryable: false,
        }
    }
}

impl OpenBaoClient {
    fn new(config: &OpenBaoConfig) -> Result<Self, BoxError> {
        let addr =
            Url::parse(&config.addr).map_err(|e| format!("`addr` is not a valid URL: {e}"))?;

        // Only IP literals: a name like `localhost` can resolve elsewhere
        let is_loopback = match addr.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };

        match addr.scheme() {
            "https" => (),
            // Tokens are sent in the clear over plain HTTP, so only allow it locally
            // (e.g. an OpenBao Agent listener)
            "http" if is_loopback => (),
            scheme => {
                return Err(format!(
                    "`addr` must be an `https` URL (`http` is only allowed for loopback), found: `{scheme}`"
                )
                .into());
            }
        }

        if !matches!(addr.path(), "" | "/") {
            return Err("`addr` must not have a path".into());
        }

        if addr.query().is_some() || addr.fragment().is_some() {
            return Err("`addr` must not have query parameters or fragment".into());
        }

        if config.timeout_ms == 0 {
            return Err("`timeout_ms` must be greater than zero".into());
        }

        let mut tls = TlsConfig::builder();

        if let Some(ca_cert) = &config.ca_cert {
            tls = tls.root_certs(RootCerts::new_with_certs(&load_ca_certs(ca_cert)?));
        }

        let agent: Agent = Agent::config_builder()
            .tls_config(tls.build())
            // Errors are handled here, so that OpenBao's error messages can be reported
            .http_status_as_error(false)
            // Never forward the token to another host
            .max_redirects(0)
            .build()
            .into();

        let mount = validate_path(&config.mount, "mount", true)?;

        // Only at startup: refusing a re-read later would stop a validator that is signing
        match &config.auth {
            AuthConfig::Token { token_file } => check_private(token_file, "token_file")?,
            AuthConfig::Approle { secret_id_file, .. } => {
                check_private(secret_id_file, "secret_id_file")?;
            }
        }

        let auth = match &config.auth {
            AuthConfig::Approle {
                role_id,
                secret_id_file,
                mount,
            } => AuthConfig::Approle {
                role_id: role_id.clone(),
                secret_id_file: secret_id_file.clone(),
                mount: validate_path(mount, "auth.mount", true)?,
            },
            auth => auth.clone(),
        };

        let mut client = Self {
            agent,
            base_url: addr.as_str().trim_end_matches('/').to_owned(),
            namespace: config.namespace.clone(),
            mount,
            auth,
            token: Mutex::new(Zeroizing::new(String::new())),
            timeout: Duration::from_millis(config.timeout_ms),
            login_pause: Mutex::new(None),
        };

        // Startup isn't time critical: allow for a slow server
        let deadline = Instant::now() + client.timeout.max(Duration::from_secs(5));
        client.check_version(deadline)?;

        // Fail at startup, rather than on the first signing request, if we can't log in
        let token = client.obtain_token(deadline).map_err(|f| f.error)?;
        *client
            .token
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner) = token;

        Ok(client)
    }

    /// Refuse servers older than [`MIN_OPENBAO_VERSION`]. `sys/seal-status` needs no token.
    fn check_version(&self, deadline: Instant) -> Result<(), BoxError> {
        let (status, resp) = self
            .send(None, None, "sys/seal-status", deadline)
            .map_err(|f| f.error)?;
        let resp = check_status(status, resp)?;
        let version = resp["version"]
            .as_str()
            .ok_or("`sys/seal-status` reports no `version`")?;

        let parsed = parse_version(version)
            .ok_or_else(|| format!("can't parse the server version `{version}`"))?;

        if parsed < MIN_OPENBAO_VERSION {
            return Err(format!(
                "the server runs version {version}, OpenBao {}.{} or later is required",
                MIN_OPENBAO_VERSION.0, MIN_OPENBAO_VERSION.1
            )
            .into());
        }

        Ok(())
    }

    /// Get a fresh token from the configured auth method
    fn obtain_token(&self, deadline: Instant) -> Result<Zeroizing<String>, Failure> {
        match &self.auth {
            AuthConfig::Token { token_file } => {
                let token = read_secret_file(token_file, "token_file")?;

                if token.is_empty() {
                    return Err(format!("token file `{}` is empty", token_file.display()).into());
                }

                Ok(token)
            }
            AuthConfig::Approle {
                role_id,
                secret_id_file,
                mount,
            } => {
                if Instant::now() >= deadline {
                    return Err("no time left for an AppRole login".into());
                }

                let secret_id = read_secret_file(secret_id_file, "secret_id_file")?;
                let mut body = json!({ "role_id": role_id, "secret_id": secret_id.as_str() });
                let result = self.send(None, Some(&body), &format!("auth/{mount}/login"), deadline);
                wipe_string(&mut body["secret_id"]);
                self.pause_logins(&result);

                let (status, resp) = result?;
                let mut resp = check_status(status, resp)?;

                match resp["auth"]["client_token"].take() {
                    Value::String(token) => Ok(Zeroizing::new(token)),
                    _ => Err("AppRole login response has no `auth.client_token`".into()),
                }
            }
        }
    }

    /// Decide from the outcome of a login how long not to try another.
    ///
    /// A connection failure or a server error is over as soon as the server is back, so it
    /// causes no pause: `request` already waits between its attempts.
    fn pause_logins(&self, result: &Result<(u16, Value), Failure>) {
        let (pause, reason) = match result {
            Ok((200..300, _)) => (
                MIN_RELOGIN_INTERVAL,
                "the token from the last AppRole login was rejected. Check the role's policies",
            ),
            Ok(_) => (
                MIN_RELOGIN_INTERVAL,
                "OpenBao refused the last AppRole login. Check the role ID and secret ID",
            ),
            Err(failure) if failure.retryable => (Duration::ZERO, ""),
            Err(_) => (
                LOGIN_TIMEOUT_PAUSE,
                "the last AppRole login got no usable answer in time",
            ),
        };

        *self
            .login_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = (!pause.is_zero()).then(|| LoginPause {
            until: Instant::now() + pause,
            reason: reason.to_owned(),
        });
    }

    /// Replace `stale` (which OpenBao rejected) with a new token.
    ///
    /// If another thread already did so, its token is used instead of logging in again.
    fn refresh_token(&self, stale: &str, deadline: Instant) -> Result<Zeroizing<String>, Failure> {
        let mut current = self.token.lock().unwrap_or_else(PoisonError::into_inner);

        if current.as_str() != stale {
            return Ok(current.clone());
        }

        if matches!(self.auth, AuthConfig::Approle { .. }) {
            let pause = self
                .login_pause
                .lock()
                .unwrap_or_else(PoisonError::into_inner);

            if let Some(pause) = &*pause
                && let Some(left) = pause.until.checked_duration_since(Instant::now())
            {
                return Err(format!(
                    "not logging in again for {} ms: {}",
                    left.as_millis(),
                    pause.reason
                )
                .into());
            }
        }

        *current = self.obtain_token(deadline)?;
        Ok(current.clone())
    }

    /// Send a request to `path` (relative to `/v1/`): a `POST` with `body`, or a `GET` without.
    /// Returns the HTTP status and the parsed JSON response body.
    ///
    /// The request gets whatever is left until `deadline`. Connection problems and HTTP 5xx
    /// are marked retryable.
    fn send(
        &self,
        token: Option<&str>,
        body: Option<&Value>,
        path: &str,
        deadline: Instant,
    ) -> Result<(u16, Value), Failure> {
        let url = format!("{}/v1/{path}", self.base_url);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("no time left for a request to `{url}`").into());
        }
        let ns = self.namespace.as_deref();

        macro_rules! headers {
            ($req:expr) => {{
                // OpenBao kept the `X-Vault-*` header names of the API it forked
                let mut req = $req
                    .config()
                    .timeout_global(Some(remaining))
                    .build()
                    .header("X-Vault-Request", "true");
                if let Some(token) = token {
                    req = req.header("X-Vault-Token", token);
                }
                if let Some(ns) = ns {
                    req = req.header("X-Vault-Namespace", ns);
                }
                req
            }};
        }

        let mut resp = match body {
            Some(body) => {
                // Serialized here, because a login body holds the secret ID
                let body = Zeroizing::new(serde_json::to_vec(body)?);
                headers!(self.agent.post(&url))
                    .header("Content-Type", "application/json")
                    .send(body.as_slice())
            }
            None => headers!(self.agent.get(&url)).call(),
        }
        .map_err(|e| Failure {
            retryable: is_connection_failure(&e),
            error: format!("request to `{url}` failed: {e}").into(),
        })?;

        let status = resp.status().as_u16();
        if status >= 500 {
            let errors = check_status(status, resp.body_mut().read_json().unwrap_or_default());
            return Err(Failure {
                error: errors.err().unwrap_or_else(|| "HTTP 5xx".into()),
                retryable: true,
            });
        }
        // A login response holds a token
        let text = Zeroizing::new(resp.body_mut().read_to_string().map_err(|e| Failure {
            retryable: is_connection_failure(&e),
            error: format!("failed to read response from `{url}`: {e}").into(),
        })?);

        // OpenBao returns `204 No Content` for some successful requests
        let json = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).map_err(|e| {
                format!("`{url}` returned an invalid JSON response (HTTP {status}): {e}")
            })?
        };

        Ok((status, json))
    }

    /// Send an authenticated request, logging in again if OpenBao rejects the token.
    ///
    /// Connection failures and server errors are retried for as long as the configured
    /// `timeout_ms` allows, which covers everything, a re-login included. A refusal or a
    /// request that ran out of time is not. Retrying is safe for every request vsign
    /// makes: for the same bytes the signer plugin returns what it already signed.
    fn request(&self, path: &str, body: Option<&Value>) -> Result<Value, BoxError> {
        let deadline = Instant::now() + self.timeout;
        let mut pause = FIRST_RETRY_PAUSE;

        loop {
            match self.request_once(path, body, deadline) {
                Ok(resp) => return Ok(resp),
                Err(failure)
                    if failure.retryable
                        && deadline.saturating_duration_since(Instant::now())
                            >= pause + MIN_RETRY_BUDGET =>
                {
                    warn!("retrying in {} ms: {}", pause.as_millis(), failure.error);
                    std::thread::sleep(pause);
                    pause = (pause * 2).min(MAX_RETRY_PAUSE);
                }
                Err(failure) => return Err(failure.error),
            }
        }
    }

    fn request_once(
        &self,
        path: &str,
        body: Option<&Value>,
        deadline: Instant,
    ) -> Result<Value, Failure> {
        let mut token = self
            .token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        let (mut status, mut resp) = self.send(Some(&token), body, path, deadline)?;

        // OpenBao answers `403` for expired, revoked and otherwise invalid tokens
        if status == 403 {
            let fresh = self.refresh_token(&token, deadline)?;

            if *fresh != *token {
                token = fresh;
                (status, resp) = self.send(Some(&token), body, path, deadline)?;
            }
        }

        Ok(check_status(status, resp)?)
    }
}

/// Whether the connection failed or broke, as opposed to running out of time
fn is_connection_failure(e: &ureq::Error) -> bool {
    matches!(e, ureq::Error::Io(_) | ureq::Error::ConnectionFailed)
}

/// Turn a non-2xx response into an error containing OpenBao's error messages
fn check_status(status: u16, resp: Value) -> Result<Value, BoxError> {
    if (200..300).contains(&status) {
        return Ok(resp);
    }

    let errors = resp["errors"]
        .as_array()
        .map(|errors| {
            errors
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default();

    Err(format!("OpenBao returned HTTP {status}: {errors}").into())
}

/// `major.minor` of a version like `2.7.3`, `v2.7.0` or `2.8.0-beta20261201`
fn parse_version(version: &str) -> Option<(u64, u64)> {
    let mut parts = version.trim_start_matches('v').split(['.', '-', '+']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Overwrite a string inside a JSON value
fn wipe_string(value: &mut Value) {
    if let Value::String(secret) = value {
        secret.zeroize();
    }
}

/// Refuse a credential file that every user on the host can access. Its group may: an OpenBao
/// Agent writes the token for vsignd as another user, with mode 0640 by default.
fn check_private(path: &Path, what: &str) -> Result<(), BoxError> {
    let mode = fs::metadata(path)
        .map_err(|e| format!("can't read {what} `{}`: {e}", path.display()))?
        .permissions()
        .mode();

    if mode & 0o007 != 0 {
        return Err(format!(
            "{what} `{}` is accessible by every user (mode {:o}): `chmod o-rwx` it",
            path.display(),
            mode & 0o777
        )
        .into());
    }

    Ok(())
}

/// Read a file containing a secret, stripping surrounding whitespace
fn read_secret_file(path: &Path, what: &str) -> Result<Zeroizing<String>, BoxError> {
    let contents = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("can't read {what} `{}`: {e}", path.display()))?,
    );

    Ok(Zeroizing::new(contents.trim().to_owned()))
}

/// Load all certificates from a PEM file
fn load_ca_certs(path: &Path) -> Result<Vec<Certificate<'static>>, BoxError> {
    let pem =
        fs::read(path).map_err(|e| format!("can't read ca_cert `{}`: {e}", path.display()))?;

    let mut certs = Vec::new();

    for item in parse_pem(&pem) {
        if let PemItem::Certificate(cert) =
            item.map_err(|e| format!("invalid PEM in ca_cert `{}`: {e}", path.display()))?
        {
            certs.push(cert);
        }
    }

    if certs.is_empty() {
        return Err(format!("ca_cert `{}` contains no certificates", path.display()).into());
    }

    Ok(certs)
}

/// Check that a value that's interpolated into a request path needs no escaping,
/// returning it without leading and trailing slashes
fn validate_path(value: &str, what: &str, allow_slash: bool) -> Result<String, BoxError> {
    let value = if allow_slash {
        value.trim_matches('/')
    } else {
        value
    };

    let valid = !value.is_empty()
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') || (allow_slash && c == '/')
        });

    if valid {
        Ok(value.to_owned())
    } else {
        Err(format!(
            "`{what}` may only contain letters, digits, `-`, `_` and `.`{}, found: `{value}`",
            if allow_slash { " (and `/`)" } else { "" }
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::provider::openbao::SigningKeyConfig, proto::privval::celestia::SignRawBytesRequest,
    };
    use base64::Engine as _;
    use signature::Signer as _;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    /// A request received by the mock server
    #[derive(Clone, Debug)]
    struct Request {
        method: String,
        path: String,
        token: Option<String>,
        body: Value,
    }

    /// A minimal single-threaded HTTP server standing in for OpenBao
    struct MockBao {
        addr: String,
        requests: Arc<Mutex<Vec<Request>>>,
    }

    impl MockBao {
        /// Start a server answering `sys/seal-status` with OpenBao 2.7.3, and everything
        /// else with `handler`
        fn start(handler: impl Fn(&Request) -> (u16, Value) + Send + 'static) -> Self {
            Self::with_version("2.7.3", handler)
        }

        fn with_version(
            version: &'static str,
            handler: impl Fn(&Request) -> (u16, Value) + Send + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let log = requests.clone();

            std::thread::spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];

                    // Read the headers, then the body
                    let (head, mut body) = loop {
                        let n = stream.read(&mut chunk).unwrap();
                        if n == 0 {
                            break (String::new(), Vec::new());
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let body = buf.split_off(pos + 4);
                            break (String::from_utf8(buf).unwrap(), body);
                        }
                    };

                    if head.is_empty() {
                        continue;
                    }

                    let header = |name: &str| {
                        head.lines().find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
                        })
                    };

                    let len: usize = header("content-length")
                        .map(|len| len.parse().unwrap())
                        .unwrap_or(0);

                    while body.len() < len {
                        let n = stream.read(&mut chunk).unwrap();
                        body.extend_from_slice(&chunk[..n]);
                    }

                    let mut request_line = head.lines().next().unwrap().split(' ');
                    let request = Request {
                        method: request_line.next().unwrap().to_owned(),
                        path: request_line.next().unwrap().to_owned(),
                        token: header("x-vault-token"),
                        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                    };

                    let (status, resp) = if request.path == "/v1/sys/seal-status" {
                        (200, json!({ "sealed": false, "version": version }))
                    } else {
                        let answer = handler(&request);
                        log.lock().unwrap().push(request);
                        answer
                    };

                    let resp = resp.to_string();
                    write!(
                        stream,
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                        resp.len()
                    )
                    .unwrap();
                }
            });

            Self { addr, requests }
        }

        /// The requests received, without the version checks
        fn requests(&self) -> Vec<Request> {
            self.requests.lock().unwrap().clone()
        }
    }

    fn test_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7; 32])
    }

    fn denied() -> (u16, Value) {
        (403, json!({ "errors": ["permission denied"] }))
    }

    fn config(addr: &str, auth: AuthConfig) -> OpenBaoConfig {
        OpenBaoConfig {
            addr: addr.to_owned(),
            namespace: None,
            ca_cert: None,
            mount: "signer".to_owned(),
            timeout_ms: 5000,
            auth,
            signing_keys: vec![],
        }
    }

    fn write_secret(path: &Path, secret: &str) {
        fs::write(path, secret).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn token_auth(dir: &tempfile::TempDir, token: &str) -> (AuthConfig, std::path::PathBuf) {
        let token_file = dir.path().join("token");
        write_secret(&token_file, &format!("{token}\n"));
        (
            AuthConfig::Token {
                token_file: token_file.clone(),
            },
            token_file,
        )
    }

    #[test]
    fn rejects_old_or_unknown_server_versions() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");

        for (version, ok) in [
            ("2.7.0", true),
            ("v2.7.3", true),
            ("2.8.0-beta20261201", true),
            ("3.0.0", true),
            ("2.6.9", false),
            ("1.19.0", false),
            ("dev", false),
        ] {
            let mock = MockBao::with_version(version, |_| (200, json!({})));
            let result = OpenBaoClient::new(&config(&mock.addr, auth.clone()));
            assert_eq!(result.is_ok(), ok, "{version}");
            if !ok {
                assert!(
                    result.err().unwrap().to_string().contains(version),
                    "{version}"
                );
            }
        }
    }

    #[test]
    fn parses_versions() {
        assert_eq!(parse_version("2.7.3"), Some((2, 7)));
        assert_eq!(parse_version("v2.10.0+ent"), Some((2, 10)));
        assert_eq!(parse_version("2"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn rejects_insecure_or_malformed_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");

        for addr in [
            "http://bao.example.com:8200",
            "https://bao.example.com/some/path",
            "https://bao.example.com/?x=1",
            "bao.example.com:8200",
        ] {
            assert!(
                OpenBaoClient::new(&config(addr, auth.clone())).is_err(),
                "{addr}"
            );
        }
    }

    #[test]
    fn rejects_zero_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");
        let mut config = config("https://bao.example.com:8200", auth);
        config.timeout_ms = 0;

        let err = OpenBaoClient::new(&config).err().unwrap();
        assert!(err.to_string().contains("timeout_ms"), "{err}");
    }

    #[test]
    fn validates_path_components() {
        assert_eq!(validate_path("/signer/", "m", true).unwrap(), "signer");
        assert_eq!(validate_path("a/b-c_d.e", "m", true).unwrap(), "a/b-c_d.e");

        for bad in ["", "a/../b", "a b", "a?b", "a#b", "a%2fb", "a//b"] {
            assert!(validate_path(bad, "m", true).is_err(), "{bad}");
        }

        assert!(validate_path("a/b", "k", false).is_err());
    }

    // --- signer plugin ---

    use super::signer::{AdoptMode, PluginSigningKey, reconcile, set_adopt_mode};
    use crate::{
        chain::{Chain, Registry, State, state::SignerMark},
        keyring::{Format, KeyRing, signer as keyring_signer, signer::ConsensusSigner},
    };

    const CHAIN: &str = "test-chain-1";

    fn mark(generation: &str, seq: u64) -> SignerMark {
        SignerMark {
            generation: generation.to_owned(),
            seq,
        }
    }

    /// A registry with one chain, whose state file holds `local` as its signer mark
    fn plugin_registry(dir: &tempfile::TempDir, local: Option<SignerMark>) -> Registry {
        let mut state =
            State::create(dir.path().join("state.json"), &CHAIN.parse().unwrap(), 1).unwrap();
        if let Some(local) = local {
            state.set_signer_mark(local).unwrap();
        }

        let mut registry = Registry::default();
        registry
            .register_chain(Chain {
                id: CHAIN.parse().unwrap(),
                sign_extensions: false,
                sign_raw_bytes: false,
                keyring: KeyRing::new(Format::Hex),
                state: Mutex::new(state),
            })
            .unwrap();
        registry
    }

    /// A stand-in for the plugin: signs whatever it gets and answers with the next
    /// `(seq, reused)` from `answers`.
    fn mock_plugin(key: &ed25519_dalek::SigningKey, answers: Vec<(u64, bool)>) -> MockBao {
        let key = key.clone();
        let answers = Mutex::new(answers.into_iter());

        MockBao::start(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/signer/keys/val") => (
                200,
                json!({ "data": {
                    "type": "ed25519",
                    "chain_id": CHAIN,
                    "public_key": BASE64.encode(key.verifying_key().as_bytes()),
                }}),
            ),
            ("GET", "/v1/signer/state/test-chain-1") => (
                200,
                json!({ "data": {
                    "generation": "gen-1", "seq": 5, "height": 10, "round": 0,
                    "step": "precommit", "paused": false,
                }}),
            ),
            ("POST", "/v1/signer/sign-raw/val") => {
                let req = SignRawBytesRequest {
                    chain_id: req.body["chain_id"].as_str().unwrap().to_owned(),
                    raw_bytes: BASE64
                        .decode(req.body["raw_bytes"].as_str().unwrap())
                        .unwrap(),
                    unique_id: req.body["unique_id"].as_str().unwrap().to_owned(),
                };
                let bytes = keyring_signer::raw_bytes_sign_bytes(&req);
                (
                    200,
                    json!({ "data": { "signature": BASE64.encode(key.sign(&bytes).to_bytes()) }}),
                )
            }
            ("POST", "/v1/signer/sign/val") => {
                let msg = BASE64
                    .decode(req.body["sign_bytes"].as_str().unwrap())
                    .unwrap();
                let (seq, reused) = answers.lock().unwrap().next().unwrap();
                let mut data = json!({
                    "generation": "gen-1",
                    "seq": seq,
                    "reused": reused,
                    "sign_bytes": BASE64.encode(&msg),
                    "signature": BASE64.encode(key.sign(&msg).to_bytes()),
                });
                if let Some(ext) = req.body["extension_sign_bytes"].as_str() {
                    let ext = BASE64.decode(ext).unwrap();
                    data["extension_signature"] = BASE64.encode(key.sign(&ext).to_bytes()).into();
                }
                (200, json!({ "data": data }))
            }
            _ => (404, json!({ "errors": [] })),
        })
    }

    fn plugin_key_config(chain_id: &str) -> SigningKeyConfig {
        SigningKeyConfig {
            chain_id: chain_id.parse().unwrap(),
            key_name: "val".to_owned(),
            expected_public_key: None,
        }
    }

    fn load_plugin_key(
        mock: &MockBao,
        dir: &tempfile::TempDir,
        registry: &Registry,
    ) -> Result<PluginSigningKey, BoxError> {
        let (auth, _) = token_auth(dir, "s.abc");
        let config = config(&mock.addr, auth);
        let client = Arc::new(OpenBaoClient::new(&config)?);
        PluginSigningKey::new(client, &plugin_key_config(CHAIN), registry).map(|(key, _)| key)
    }

    #[test]
    fn plugin_startup_rules() {
        let ok = |local: Option<SignerMark>, plugin: SignerMark, mode| {
            reconcile(local.as_ref(), &plugin, mode)
        };

        // A matching mark starts; a plugin that is ahead starts with a warning
        assert_eq!(
            ok(Some(mark("a", 5)), mark("a", 5), AdoptMode::Off),
            Ok(None)
        );
        let warning = ok(Some(mark("a", 5)), mark("a", 8), AdoptMode::Off).unwrap();
        assert!(warning.unwrap().contains("ahead by 3"));

        // No mark, another generation, or a plugin that went backwards: no start
        let err = ok(None, mark("a", 5), AdoptMode::Off).unwrap_err();
        assert!(err.contains("vsignd signer adopt"), "{err}");
        let err = ok(Some(mark("a", 5)), mark("b", 9), AdoptMode::Off).unwrap_err();
        assert!(err.contains("--accept-new-generation"), "{err}");
        let err = ok(Some(mark("a", 5)), mark("a", 4), AdoptMode::Off).unwrap_err();
        assert!(err.contains("went backwards"), "{err}");

        // `adopt` covers the first start; a new generation needs the extra flag
        assert_eq!(ok(None, mark("a", 5), AdoptMode::Adopt), Ok(None));
        assert!(ok(Some(mark("a", 5)), mark("b", 0), AdoptMode::Adopt).is_err());
        assert_eq!(
            ok(
                Some(mark("a", 5)),
                mark("b", 0),
                AdoptMode::AdoptNewGeneration
            ),
            Ok(None)
        );

        // Nothing adopts a rollback within one generation
        for mode in [AdoptMode::Adopt, AdoptMode::AdoptNewGeneration] {
            assert!(ok(Some(mark("a", 5)), mark("a", 4), mode).is_err());
        }
    }

    #[test]
    fn plugin_key_does_not_load_without_a_matching_local_mark() {
        let key = test_key();
        let mock = mock_plugin(&key, vec![]);
        let dir = tempfile::tempdir().unwrap();

        let err = load_plugin_key(&mock, &dir, &plugin_registry(&dir, None))
            .err()
            .unwrap();
        assert!(err.to_string().contains("vsignd signer adopt"), "{err}");
    }

    #[test]
    fn plugin_signs_raw_bytes_in_the_celestia_envelope() {
        let key = test_key();
        let mock = mock_plugin(&key, vec![]);
        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));
        let signing_key = load_plugin_key(&mock, &dir, &registry).unwrap();

        let req = SignRawBytesRequest {
            chain_id: CHAIN.to_owned(),
            raw_bytes: b"commitment".to_vec(),
            unique_id: "compactBlock".to_owned(),
        };
        let sig = signing_key.sign_raw_bytes(&req).unwrap();

        // The envelope celestia-core's RawBytesMessageSignBytes builds
        let mut want = b"COMET::RAW_BYTES::SIGN".to_vec();
        want.push(40);
        want.extend_from_slice(b"\x0a\x0ctest-chain-1\x12\x0acommitment\x1a\x0ccompactBlock");
        assert_eq!(keyring_signer::raw_bytes_sign_bytes(&req), want);
        key.verifying_key()
            .verify_strict(
                &want,
                &ed25519_dalek::Signature::from_slice(&sig.0).unwrap(),
            )
            .unwrap();

        let request = mock.requests().pop().unwrap();
        assert_eq!(request.path, "/v1/signer/sign-raw/val");
        assert_eq!(request.body["raw_bytes"], BASE64.encode(b"commitment"));
    }

    #[test]
    fn plugin_key_must_match_the_expected_public_key() {
        let key = test_key();
        let mock = mock_plugin(&key, vec![]);
        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));
        let (auth, _) = token_auth(&dir, "s.abc");
        let client = Arc::new(OpenBaoClient::new(&config(&mock.addr, auth)).unwrap());

        let mut key_config = plugin_key_config(CHAIN);
        key_config.expected_public_key = Some(BASE64.encode([1u8; 32]));
        let err = PluginSigningKey::new(client.clone(), &key_config, &registry)
            .err()
            .unwrap();
        assert!(err.to_string().contains("expected_public_key"), "{err}");

        key_config.expected_public_key = Some(BASE64.encode(key.verifying_key().as_bytes()));
        PluginSigningKey::new(client, &key_config, &registry).unwrap();
    }

    /// A plugin whose sign requests answer with `status` for the first `failures` attempts,
    /// a client with this timeout, and the number of attempts so far
    fn failing_plugin(
        failures: usize,
        status: u16,
        timeout_ms: u64,
        dir: &tempfile::TempDir,
    ) -> (PluginSigningKey, Arc<Mutex<usize>>) {
        let plugin = mock_plugin(&test_key(), vec![(6, false)]);
        let attempts = Arc::new(Mutex::new(0));
        let mock = MockBao::start({
            let attempts = attempts.clone();
            move |req| {
                if req.path == "/v1/signer/sign/val" {
                    let mut attempts = attempts.lock().unwrap();
                    *attempts += 1;
                    if *attempts <= failures {
                        return (status, json!({ "errors": ["storage busy"] }));
                    }
                }
                forward(&plugin.addr, req)
            }
        });

        let registry = plugin_registry(dir, Some(mark("gen-1", 5)));
        let (auth, _) = token_auth(dir, "s.abc");
        let mut config = config(&mock.addr, auth);
        config.timeout_ms = timeout_ms;
        let client = Arc::new(OpenBaoClient::new(&config).unwrap());
        let (key, _) = PluginSigningKey::new(client, &plugin_key_config(CHAIN), &registry).unwrap();
        (key, attempts)
    }

    #[test]
    fn server_errors_are_retried_until_one_attempt_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let (key, attempts) = failing_plugin(3, 503, 5000, &dir);
        key.sign_consensus(b"vote", None).unwrap();
        assert_eq!(*attempts.lock().unwrap(), 4);
    }

    #[test]
    fn retries_end_with_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (key, attempts) = failing_plugin(usize::MAX, 503, 500, &dir);
        let started_at = Instant::now();
        assert!(key.sign_consensus(b"vote", None).is_err());
        let took = started_at.elapsed();
        assert!(took <= Duration::from_millis(550), "took {took:?}");
        // The pauses are 50, 100 and 200 ms; the next one would not fit
        let attempts = *attempts.lock().unwrap();
        assert!((2..=4).contains(&attempts), "{attempts} attempts");
    }

    #[test]
    fn refusals_are_not_retried() {
        let dir = tempfile::tempdir().unwrap();
        let (key, attempts) = failing_plugin(usize::MAX, 400, 5000, &dir);
        assert!(key.sign_consensus(b"vote", None).is_err());
        assert_eq!(*attempts.lock().unwrap(), 1);
    }

    /// The first answer breaks off in the middle, although the request went through
    #[test]
    fn a_connection_lost_during_the_answer_is_retried() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let bodies = [
                r#"{"sealed":false,"version":"2.7.4"}"#,
                r#"{"data":"#, // shorter than its Content-Length
                r#"{"data":{"ok":true}}"#,
            ];
            for (stream, body) in listener.incoming().flatten().zip(bodies) {
                let mut stream = stream;
                let _ = stream.read(&mut [0u8; 4096]).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    if body.len() < 10 { 20 } else { body.len() }
                )
                .unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");
        let client = OpenBaoClient::new(&config(&addr, auth)).unwrap();
        let resp = client.request("signer/keys/val", None).unwrap();
        assert_eq!(resp["data"]["ok"], true);
    }

    #[test]
    fn plain_http_only_to_loopback_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");

        let err = OpenBaoClient::new(&config("http://localhost:8200", auth))
            .err()
            .unwrap();
        assert!(err.to_string().contains("https"), "{err}");
    }

    #[test]
    fn plugin_key_must_be_configured_for_its_own_chain() {
        let key = test_key();
        let mock = mock_plugin(&key, vec![]);
        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));

        let (auth, _) = token_auth(&dir, "s.abc");
        let config = config(&mock.addr, auth);
        let client = Arc::new(OpenBaoClient::new(&config).unwrap());

        let err = PluginSigningKey::new(client, &plugin_key_config("other-chain"), &registry)
            .err()
            .unwrap();
        assert!(err.to_string().contains("signs for chain"), "{err}");
    }

    #[test]
    fn plugin_halts_when_the_plugin_state_goes_backwards() {
        let key = test_key();
        // new signature, a repeat of it, then one after someone else signed twice
        let mock = mock_plugin(&key, vec![(4, false), (4, true), (7, false)]);
        let dir = tempfile::tempdir().unwrap();
        // Local mark is behind the plugin (seq 3 vs 5): starts, and takes the plugin's
        let registry = plugin_registry(&dir, Some(mark("gen-1", 3)));
        let signing_key = load_plugin_key(&mock, &dir, &registry).unwrap();

        let chain = registry.get_chain(&CHAIN.parse().unwrap()).unwrap();
        assert_eq!(
            chain.state.lock().unwrap().signer_mark(),
            Some(&mark("gen-1", 5))
        );

        // The mock's first answer says seq 4, which is behind what startup saw: halt
        let err = signing_key.sign_consensus(b"vote", None).err().unwrap();
        assert!(err.to_string().contains("went backwards"), "{err}");

        // Once halted nothing is sent any more
        let sent = mock.requests().len();
        let err = signing_key.sign_consensus(b"vote", None).err().unwrap();
        assert!(err.to_string().contains("halted"), "{err}");
        assert_eq!(mock.requests().len(), sent);
    }

    #[test]
    fn plugin_signature_carries_extension_and_new_mark() {
        let key = test_key();
        let mock = mock_plugin(&key, vec![(6, false), (6, true), (9, false)]);
        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));
        let signing_key = load_plugin_key(&mock, &dir, &registry).unwrap();

        let signed = signing_key
            .sign_consensus(b"vote", Some(b"extension"))
            .unwrap();
        assert_eq!(signed.signature.0, key.sign(b"vote").to_bytes());
        assert_eq!(
            signed.extension_signature.unwrap().0,
            key.sign(b"extension").to_bytes()
        );
        assert_eq!(signed.signed_bytes, None);
        assert_eq!(signed.signer_mark, Some(mark("gen-1", 6)));

        let request = mock.requests().pop().unwrap();
        assert_eq!(request.body["generation"], "gen-1");
        assert_eq!(request.body["sign_bytes"], BASE64.encode(b"vote"));
        assert_eq!(
            request.body["extension_sign_bytes"],
            BASE64.encode(b"extension")
        );

        // A repeat keeps the seq; a jump by someone else is reported but still signed
        assert_eq!(
            signing_key
                .sign_consensus(b"vote", None)
                .unwrap()
                .signer_mark,
            Some(mark("gen-1", 6))
        );
        assert_eq!(
            signing_key
                .sign_consensus(b"next", None)
                .unwrap()
                .signer_mark,
            Some(mark("gen-1", 9))
        );
    }

    #[test]
    fn plugin_returns_what_it_signed_before() {
        let key = test_key();
        let earlier = b"vote with the earlier timestamp".to_vec();
        let mock = MockBao::start({
            let (key, earlier) = (key.clone(), earlier.clone());
            move |req| match req.path.as_str() {
                "/v1/signer/keys/val" => (
                    200,
                    json!({ "data": { "type": "ed25519", "chain_id": CHAIN,
                        "public_key": BASE64.encode(key.verifying_key().as_bytes()) }}),
                ),
                "/v1/signer/state/test-chain-1" => {
                    (200, json!({ "data": { "generation": "gen-1", "seq": 5 }}))
                }
                _ => (
                    200,
                    json!({ "data": { "generation": "gen-1", "seq": 5, "reused": true,
                        "sign_bytes": BASE64.encode(&earlier),
                        "signature": BASE64.encode(key.sign(&earlier).to_bytes()) }}),
                ),
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));
        let signing_key = load_plugin_key(&mock, &dir, &registry).unwrap();

        let signed = signing_key
            .sign_consensus(b"vote with a later timestamp", None)
            .unwrap();
        assert_eq!(signed.signed_bytes, Some(earlier.clone()));
        assert_eq!(signed.signature.0, key.sign(&earlier).to_bytes());
    }

    /// Run against a real server with the signer plugin mounted at `signer/`, a key for chain
    /// `VSIGN_SIGNER_CHAIN` and an initialised state whose floor is at most 10:
    ///
    /// ```text
    /// VSIGN_SIGNER_ADDR=http://127.0.0.1:8200 VSIGN_SIGNER_TOKEN_FILE=/path/to/token \
    /// VSIGN_SIGNER_KEY=val VSIGN_SIGNER_CHAIN=test-chain-1 \
    /// cargo test --features openbao --lib -- --ignored live_signer_plugin --nocapture
    /// ```
    ///
    /// `plugin/scripts/integration.sh` does this when run with `VSIGN_RUST_CLIENT=1`.
    #[test]
    #[ignore]
    fn live_signer_plugin_roundtrip() {
        use crate::{privval::ConsensusMsg, proto::types::v1beta1 as pb};

        let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let chain_id: chain::Id = env("VSIGN_SIGNER_CHAIN").parse().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let mut registry = Registry::default();
        registry
            .register_chain(Chain {
                id: chain_id.clone(),
                sign_extensions: true,
                sign_raw_bytes: false,
                keyring: KeyRing::new(Format::Hex),
                state: Mutex::new(
                    State::create(dir.path().join("state.json"), &chain_id, 1).unwrap(),
                ),
            })
            .unwrap();

        let config = config(
            &env("VSIGN_SIGNER_ADDR"),
            AuthConfig::Token {
                token_file: env("VSIGN_SIGNER_TOKEN_FILE").into(),
            },
        );
        let client = Arc::new(OpenBaoClient::new(&config).unwrap());
        let key_config = SigningKeyConfig {
            chain_id: chain_id.clone(),
            key_name: env("VSIGN_SIGNER_KEY"),
            expected_public_key: None,
        };

        // A fresh state file has no mark: a normal start must refuse, `adopt` must not
        let err = PluginSigningKey::new(client.clone(), &key_config, &registry)
            .err()
            .unwrap();
        assert!(err.to_string().contains("vsignd signer adopt"), "{err}");
        set_adopt_mode(AdoptMode::Adopt);
        let (signing_key, _) = PluginSigningKey::new(client, &key_config, &registry).unwrap();
        set_adopt_mode(AdoptMode::Off);

        let vote = |vote_type: i32, height: i64, hash: u8, seconds: i64| -> ConsensusMsg {
            let vote: cometbft::Vote = pb::Vote {
                r#type: vote_type,
                height,
                round: 1,
                timestamp: Some(crate::proto::google::protobuf::Timestamp { seconds, nanos: 7 }),
                block_id: Some(pb::BlockId {
                    hash: vec![hash; 32],
                    part_set_header: Some(pb::PartSetHeader {
                        total: 3,
                        hash: vec![0xcd; 32],
                    }),
                }),
                validator_address: vec![1; 20],
                validator_index: 0,
                signature: vec![],
            }
            .try_into()
            .unwrap();
            vote.into()
        };
        let bytes = |msg: &ConsensusMsg| msg.canonical_bytes(chain_id.clone()).unwrap();

        // A proposal, a prevote and a precommit (with its vote extension) at height 10
        let proposal: cometbft::Proposal = pb::Proposal {
            r#type: 0x20,
            height: 10,
            round: 1,
            pol_round: -1,
            timestamp: Some(crate::proto::google::protobuf::Timestamp {
                seconds: 1_800_000_000,
                nanos: 0,
            }),
            block_id: Some(pb::BlockId {
                hash: vec![0xab; 32],
                part_set_header: Some(pb::PartSetHeader {
                    total: 3,
                    hash: vec![0xcd; 32],
                }),
            }),
            signature: vec![],
        }
        .try_into()
        .unwrap();
        let first_seq = signing_key
            .sign_consensus(&bytes(&proposal.into()), None)
            .unwrap()
            .signer_mark
            .unwrap()
            .seq;

        let prevote = vote(1, 10, 0xab, 1_800_000_000);
        let signed = signing_key.sign_consensus(&bytes(&prevote), None).unwrap();
        assert_eq!(signed.signed_bytes, None);
        assert_eq!(signed.signer_mark.unwrap().seq, first_seq + 1);

        // The same prevote with a later timestamp: the earlier signature and its bytes
        let mut again = vote(1, 10, 0xab, 1_800_000_005);
        let resigned = signing_key.sign_consensus(&bytes(&again), None).unwrap();
        assert_eq!(resigned.signature, signed.signature);
        assert_eq!(resigned.signer_mark.unwrap().seq, first_seq + 1);
        again
            .use_signed_bytes(&resigned.signed_bytes.unwrap(), chain_id.clone())
            .unwrap();
        assert_eq!(bytes(&again), bytes(&prevote));

        // A prevote for another block at the same height and round
        let err = signing_key
            .sign_consensus(&bytes(&vote(1, 10, 0xee, 1_800_000_000)), None)
            .err()
            .unwrap();
        assert!(err.to_string().contains("double sign refused"), "{err}");

        let precommit = vote(2, 10, 0xab, 1_800_000_001);
        let extension = precommit
            .extension_bytes(chain_id.clone())
            .unwrap()
            .unwrap();
        let signed = signing_key
            .sign_consensus(&bytes(&precommit), Some(&extension))
            .unwrap();
        assert!(signed.extension_signature.is_some());
        assert_eq!(signed.signer_mark.unwrap().seq, first_seq + 2);

        // Going back is refused, and the refusals did not halt the signer
        let err = signing_key
            .sign_consensus(&bytes(&prevote), None)
            .err()
            .unwrap();
        assert!(err.to_string().contains("regression"), "{err}");
        let signed = signing_key
            .sign_consensus(&bytes(&vote(1, 11, 0xab, 1_800_000_010)), None)
            .unwrap();
        assert_eq!(signed.signer_mark.unwrap().seq, first_seq + 3);

        // What the session would have written to the state file by now
        let chain = registry.get_chain(&chain_id).unwrap();
        println!(
            "local mark at start: {:?}",
            chain.state.lock().unwrap().signer_mark()
        );
    }

    #[test]
    fn rereads_token_file_when_token_is_rejected() {
        let key = test_key();
        let plugin = mock_plugin(&key, vec![(6, false)]);
        let mock = MockBao::start({
            let plugin_addr = plugin.addr.clone();
            move |req| match req.token.as_deref() {
                Some("fresh") => forward(&plugin_addr, req),
                _ => denied(),
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));
        let (auth, token_file) = token_auth(&dir, "stale");
        let client = Arc::new(OpenBaoClient::new(&config(&mock.addr, auth)).unwrap());

        // The first request is rejected, then the token file is re-read
        fs::write(token_file, "fresh").unwrap();
        let (signing_key, _) =
            PluginSigningKey::new(client, &plugin_key_config(CHAIN), &registry).unwrap();
        signing_key.sign_consensus(b"vote", None).unwrap();

        let tokens: Vec<_> = mock.requests().into_iter().map(|r| r.token).collect();
        assert_eq!(
            tokens,
            ["stale", "fresh", "fresh", "fresh"].map(|t| Some(t.to_owned()))
        );
    }

    #[test]
    fn approle_logs_in_again_when_token_is_rejected() {
        let key = test_key();
        let plugin = mock_plugin(&key, vec![(6, false)]);
        let logins = Arc::new(Mutex::new(0));
        let mock = MockBao::start({
            let (plugin_addr, logins) = (plugin.addr.clone(), logins.clone());
            move |req| match req.path.as_str() {
                "/v1/auth/approle/login" => {
                    assert_eq!(req.body["role_id"], "my-role");
                    assert_eq!(req.body["secret_id"], "my-secret");
                    let mut logins = logins.lock().unwrap();
                    *logins += 1;
                    (
                        200,
                        json!({ "auth": { "client_token": format!("token-{}", *logins) } }),
                    )
                }
                // Only the third token may sign: the first two "expire" after loading the key
                "/v1/signer/sign/val" if req.token.as_deref() != Some("token-3") => denied(),
                _ => forward(&plugin_addr, req),
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));
        let secret_id_file = dir.path().join("secret-id");
        write_secret(&secret_id_file, "my-secret\n");
        let auth = AuthConfig::Approle {
            role_id: "my-role".to_owned(),
            secret_id_file,
            mount: "approle".to_owned(),
        };
        let client = OpenBaoClient::new(&config(&mock.addr, auth.clone())).unwrap();

        // Right after a login, a rejected token does not lead to another one
        let (signing_key, _) =
            PluginSigningKey::new(Arc::new(client), &plugin_key_config(CHAIN), &registry).unwrap();
        let err = signing_key.sign_consensus(b"vote", None).err().unwrap();
        assert!(err.to_string().contains("not logging in again"), "{err}");
        assert_eq!(*logins.lock().unwrap(), 1);

        // Later it does
        let mut client = OpenBaoClient::new(&config(&mock.addr, auth)).unwrap();
        client.login_pause = Mutex::new(None);
        let (signing_key, _) =
            PluginSigningKey::new(Arc::new(client), &plugin_key_config(CHAIN), &registry).unwrap();
        signing_key.sign_consensus(b"vote", None).unwrap();
        assert_eq!(*logins.lock().unwrap(), 3);
    }

    #[test]
    fn rejects_signatures_from_another_key_and_reports_errors() {
        let key = test_key();
        let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let honest = mock_plugin(&key, vec![]);
        let liar = mock_plugin(&other, vec![(6, false)]);
        let mock = MockBao::start({
            let (honest, liar) = (honest.addr.clone(), liar.addr.clone());
            move |req| match req.path.as_str() {
                "/v1/signer/sign/val" if req.body["sign_bytes"] == BASE64.encode(b"boom") => {
                    (500, json!({ "errors": ["boom"] }))
                }
                "/v1/signer/sign/val" => forward(&liar, req),
                _ => forward(&honest, req),
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));
        let signing_key = load_plugin_key(&mock, &dir, &registry).unwrap();

        let err = signing_key.sign_consensus(b"boom", None).err().unwrap();
        assert!(err.to_string().contains("HTTP 500: boom"), "{err}");

        let err = signing_key.sign_consensus(b"vote", None).err().unwrap();
        assert!(err.to_string().contains("doesn't verify"), "{err}");
    }

    /// Pass a request on to another mock server and return its answer
    fn forward(addr: &str, req: &Request) -> (u16, Value) {
        let agent: Agent = Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let url = format!("{addr}{}", req.path);
        let mut resp = match req.method.as_str() {
            "POST" => agent.post(&url).send_json(&req.body),
            _ => agent.get(&url).call(),
        }
        .unwrap();
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap();
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    /// Votes refused while a client whose token expired logs in again, when that login (the
    /// second one, after startup's) is answered with `failure`
    fn refusals_after_failed_login(failure: (u16, Value), votes: usize) -> (Vec<String>, u32) {
        let key = test_key();
        let plugin = mock_plugin(&key, (6..20).map(|seq| (seq, false)).collect());
        let logins = Arc::new(Mutex::new(0));
        let mock = MockBao::start({
            let (addr, logins) = (plugin.addr.clone(), logins.clone());
            move |req| match req.path.as_str() {
                "/v1/auth/approle/login" => {
                    let mut logins = logins.lock().unwrap();
                    *logins += 1;
                    if *logins == 2 {
                        return failure.clone();
                    }
                    (
                        200,
                        json!({ "auth": { "client_token": format!("token-{}", *logins) } }),
                    )
                }
                "/v1/signer/sign/val" if req.token.as_deref() == Some("token-1") => denied(),
                _ => forward(&addr, req),
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let registry = plugin_registry(&dir, Some(mark("gen-1", 5)));
        let secret_id_file = dir.path().join("secret-id");
        write_secret(&secret_id_file, "my-secret");
        let auth = AuthConfig::Approle {
            role_id: "my-role".to_owned(),
            secret_id_file,
            mount: "approle".to_owned(),
        };
        let client = OpenBaoClient::new(&config(&mock.addr, auth)).unwrap();
        // The startup login was long ago
        *client.login_pause.lock().unwrap() = None;

        let (signing_key, _) =
            PluginSigningKey::new(Arc::new(client), &plugin_key_config(CHAIN), &registry).unwrap();
        let refusals = (0..votes)
            .filter_map(|_| signing_key.sign_consensus(b"vote", None).err())
            .map(|e| e.to_string())
            .collect();
        let logins = *logins.lock().unwrap();
        (refusals, logins)
    }

    #[test]
    fn a_server_error_during_login_does_not_block_signing() {
        let (refusals, logins) =
            refusals_after_failed_login((503, json!({ "errors": ["try again"] })), 3);
        assert!(refusals.is_empty(), "{refusals:?}");
        assert_eq!(logins, 3);
    }

    #[test]
    fn a_refused_login_is_not_repeated_for_every_vote() {
        let (refusals, logins) =
            refusals_after_failed_login((400, json!({ "errors": ["invalid secret id"] })), 3);
        assert_eq!(refusals.len(), 3);
        assert!(refusals[0].contains("invalid secret id"), "{refusals:?}");
        assert!(refusals[1].contains("Check the role ID"), "{refusals:?}");
        assert_eq!(logins, 2);
    }

    #[test]
    fn credential_files_must_not_be_accessible_by_everyone() {
        let dir = tempfile::tempdir().unwrap();
        let mock = MockBao::start(|_| (200, json!({})));
        let (auth, token_file) = token_auth(&dir, "s.abc");

        for (mode, ok) in [(0o600, true), (0o640, true), (0o644, false)] {
            fs::set_permissions(&token_file, fs::Permissions::from_mode(mode)).unwrap();
            let result = OpenBaoClient::new(&config(&mock.addr, auth.clone()));
            assert_eq!(result.is_ok(), ok, "{mode:o}");
            if !ok {
                let err = result.err().unwrap().to_string();
                assert!(err.contains("accessible by every user"), "{err}");
            }
        }
    }
}

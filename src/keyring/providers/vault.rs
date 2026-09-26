//! HashiCorp Vault / OpenBao transit signing provider
//!
//! Signs consensus messages with an `ed25519` key held in the Vault transit secrets
//! engine. The private key never leaves Vault: tmkms only holds a credential which is
//! allowed to call `transit/sign/<key>`.

use crate::{
    chain,
    config::provider::vault::{AuthConfig, SigningKeyConfig, VaultConfig},
    error::{Error, ErrorKind::*},
    keyring::{SigningProvider, ed25519},
    prelude::*,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cometbft::{CometbftKey, PublicKey, public_key::Ed25519};
use serde_json::{Value, json};
use signature::Signer;
use std::{
    error::Error as StdError,
    fs,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use ureq::{
    Agent,
    tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem},
};
use url::{Host, Url};
use zeroize::Zeroizing;

type BoxError = Box<dyn StdError + Send + Sync>;

/// Create Vault backed signer objects from the given configuration
pub fn init(registry: &mut chain::Registry, configs: &[VaultConfig]) -> Result<(), Error> {
    for config in configs {
        let client = Arc::new(
            VaultClient::new(config)
                .map_err(|e| format_err!(VaultError, "failed to create Vault client: {}", e))?,
        );

        for key in &config.signing_keys {
            add_key(registry, key, client.clone())?;
        }
    }

    Ok(())
}

fn add_key(
    registry: &mut chain::Registry,
    config: &SigningKeyConfig,
    client: Arc<VaultClient>,
) -> Result<(), Error> {
    let (signing_key, public_key) = VaultSigningKey::new(client, config).map_err(|e| {
        format_err!(
            VaultError,
            "failed to load transit key `{}`: {}",
            config.key_name,
            e
        )
    })?;

    let signer = ed25519::Signer::new(
        SigningProvider::Vault,
        CometbftKey::ConsensusKey(PublicKey::from(public_key)),
        Box::new(signing_key),
    );

    for chain_id in &config.chain_ids {
        registry.add_consensus_key(chain_id, signer.clone())?;
    }

    Ok(())
}

/// Minimal Vault HTTP API client
struct VaultClient {
    agent: Agent,
    base_url: String,
    namespace: Option<String>,
    transit_mount: String,
    auth: AuthConfig,
    token: Mutex<Zeroizing<String>>,
}

impl VaultClient {
    fn new(config: &VaultConfig) -> Result<Self, BoxError> {
        let addr =
            Url::parse(&config.addr).map_err(|e| format!("`addr` is not a valid URL: {e}"))?;

        let is_loopback = match addr.host() {
            Some(Host::Domain(domain)) => domain == "localhost",
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };

        match addr.scheme() {
            "https" => (),
            // Vault tokens are sent in the clear over plain HTTP, so only allow it locally
            // (e.g. a Vault Agent listener)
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
            .timeout_global(Some(Duration::from_millis(config.timeout_ms)))
            // Errors are handled here, so that Vault's error messages can be reported
            .http_status_as_error(false)
            // Never forward the Vault token to another host
            .max_redirects(0)
            .build()
            .into();

        let transit_mount = validate_path(&config.transit_mount, "transit_mount", true)?;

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
            transit_mount,
            auth,
            token: Mutex::new(Zeroizing::new(String::new())),
        };

        // Fail at startup, rather than on the first signing request, if we can't log in
        let token = client.obtain_token()?;
        *client
            .token
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner) = token;

        Ok(client)
    }

    /// Get a fresh token from the configured auth method
    fn obtain_token(&self) -> Result<Zeroizing<String>, BoxError> {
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
                let secret_id = read_secret_file(secret_id_file, "secret_id_file")?;
                let body = json!({ "role_id": role_id, "secret_id": secret_id.as_str() });

                let (status, resp) =
                    self.send(None, Some(&body), &format!("auth/{mount}/login"))?;
                let resp = check_status(status, resp)?;

                let token = resp["auth"]["client_token"]
                    .as_str()
                    .ok_or("AppRole login response has no `auth.client_token`")?;

                Ok(Zeroizing::new(token.to_owned()))
            }
        }
    }

    /// Replace `stale` (which Vault rejected) with a new token.
    ///
    /// If another thread already did so, its token is used instead of logging in again.
    fn refresh_token(&self, stale: &str) -> Result<Zeroizing<String>, BoxError> {
        let mut current = self.token.lock().unwrap_or_else(PoisonError::into_inner);

        if current.as_str() == stale {
            *current = self.obtain_token()?;
        }

        Ok(current.clone())
    }

    /// Send a request to `path` (relative to `/v1/`): a `POST` with `body`, or a `GET` without.
    /// Returns the HTTP status and the parsed JSON response body.
    fn send(
        &self,
        token: Option<&str>,
        body: Option<&Value>,
        path: &str,
    ) -> Result<(u16, Value), BoxError> {
        let url = format!("{}/v1/{path}", self.base_url);
        let ns = self.namespace.as_deref();

        macro_rules! headers {
            ($req:expr) => {{
                let mut req = $req.header("X-Vault-Request", "true");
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
            Some(body) => headers!(self.agent.post(&url)).send_json(body),
            None => headers!(self.agent.get(&url)).call(),
        }
        .map_err(|e| format!("request to `{url}` failed: {e}"))?;

        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("failed to read response from `{url}`: {e}"))?;

        // Vault returns `204 No Content` for some successful requests
        let json = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).map_err(|e| {
                format!("`{url}` returned an invalid JSON response (HTTP {status}): {e}")
            })?
        };

        Ok((status, json))
    }

    /// Send an authenticated request, logging in again if Vault rejects the token
    fn request(&self, path: &str, body: Option<&Value>) -> Result<Value, BoxError> {
        let mut token = self
            .token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        let (mut status, mut resp) = self.send(Some(&token), body, path)?;

        // Vault answers `403` for expired, revoked and otherwise invalid tokens
        if status == 403 {
            let fresh = self.refresh_token(&token)?;

            if *fresh != *token {
                token = fresh;
                (status, resp) = self.send(Some(&token), body, path)?;
            }
        }

        check_status(status, resp)
    }
}

/// Turn a non-2xx Vault response into an error containing Vault's error messages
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

    Err(format!("Vault returned HTTP {status}: {errors}").into())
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

/// An `ed25519` transit key
struct VaultSigningKey {
    client: Arc<VaultClient>,
    sign_path: String,
    version: u32,
    verifying_key: ed25519_dalek::VerifyingKey,
}

impl VaultSigningKey {
    fn new(
        client: Arc<VaultClient>,
        config: &SigningKeyConfig,
    ) -> Result<(Self, Ed25519), BoxError> {
        let key_name = validate_path(&config.key_name, "key_name", false)?;

        let resp = client.request(&format!("{}/keys/{key_name}", client.transit_mount), None)?;
        let data = &resp["data"];

        let key_type = data["type"].as_str().unwrap_or_default();
        if key_type != "ed25519" {
            return Err(format!("expected a key of type `ed25519`, found `{key_type}`").into());
        }

        if data["exportable"].as_bool() == Some(true) {
            warn!(
                "Vault transit key `{}` is exportable: anyone allowed to call \
                 `{}/export` can extract the private key. Use a non-exportable key.",
                key_name, client.transit_mount
            );
        }

        let version = match config.key_version {
            Some(version) => version,
            None => data["latest_version"]
                .as_u64()
                .and_then(|version| u32::try_from(version).ok())
                .ok_or("key has no `latest_version`")?,
        };

        let public_key = data["keys"][version.to_string()]["public_key"]
            .as_str()
            .ok_or_else(|| format!("key has no version {version}"))?;

        let public_key: [u8; 32] = BASE64
            .decode(public_key)
            .map_err(|e| format!("invalid base64 public key: {e}"))?
            .try_into()
            .map_err(|_| "public key is not 32 bytes long")?;

        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&public_key)
            .map_err(|e| format!("invalid ed25519 public key: {e}"))?;

        let cometbft_key = Ed25519::try_from(public_key.as_slice())
            .map_err(|e| format!("invalid ed25519 public key: {e}"))?;

        info!(
            "Vault transit key `{}` version {}: loaded ed25519 public key {}",
            key_name,
            version,
            BASE64.encode(public_key)
        );

        Ok((
            Self {
                sign_path: format!("{}/sign/{key_name}", client.transit_mount),
                client,
                version,
                verifying_key,
            },
            cometbft_key,
        ))
    }

    fn sign(&self, msg: &[u8]) -> Result<ed25519::Signature, BoxError> {
        // `ed25519` keys sign the message itself (not a prehash), as CometBFT expects
        let body = json!({
            "input": BASE64.encode(msg),
            "key_version": self.version,
        });

        let resp = self.client.request(&self.sign_path, Some(&body))?;

        let signature = resp["data"]["signature"]
            .as_str()
            .ok_or("sign response has no `data.signature`")?;

        // Signatures look like `vault:v<key version>:<base64>`
        let mut parts = signature.splitn(3, ':');
        let signature = match (parts.next(), parts.next(), parts.next()) {
            (Some("vault"), Some(version), Some(signature))
                if version == format!("v{}", self.version) =>
            {
                signature
            }
            _ => return Err(format!("unexpected signature format: `{signature}`").into()),
        };

        let signature = ed25519::Signature::from_slice(
            &BASE64
                .decode(signature)
                .map_err(|e| format!("invalid base64 signature: {e}"))?,
        )
        .map_err(|e| format!("invalid signature: {e}"))?;

        // Never hand out a signature that doesn't verify with the key we registered
        self.verifying_key
            .verify_strict(msg, &signature)
            .map_err(|_| "Vault returned a signature which doesn't verify with the public key")?;

        Ok(signature)
    }
}

impl Signer<ed25519::Signature> for VaultSigningKey {
    fn try_sign(&self, msg: &[u8]) -> Result<ed25519::Signature, signature::Error> {
        self.sign(msg).map_err(signature::Error::from_source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::provider::vault::AuthConfig;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        path::PathBuf,
    };

    /// A request received by the mock server
    #[derive(Clone, Debug)]
    struct Request {
        method: String,
        path: String,
        token: Option<String>,
        body: Value,
    }

    /// A minimal single-threaded HTTP server standing in for Vault
    struct MockVault {
        addr: String,
        requests: Arc<Mutex<Vec<Request>>>,
    }

    impl MockVault {
        fn start(handler: impl Fn(&Request) -> (u16, Value) + Send + 'static) -> Self {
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

                    let (status, resp) = handler(&request);
                    log.lock().unwrap().push(request);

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

        fn requests(&self) -> Vec<Request> {
            self.requests.lock().unwrap().clone()
        }
    }

    fn test_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7; 32])
    }

    fn key_response(key: &ed25519_dalek::SigningKey, key_type: &str) -> Value {
        json!({ "data": {
            "type": key_type,
            "exportable": false,
            "latest_version": 2,
            "keys": {
                "1": { "name": "ed25519", "public_key": "AAAA" },
                "2": {
                    "name": "ed25519",
                    "public_key": BASE64.encode(key.verifying_key().as_bytes()),
                },
            },
        }})
    }

    fn sign_response(key: &ed25519_dalek::SigningKey, req: &Request) -> Value {
        let msg = BASE64.decode(req.body["input"].as_str().unwrap()).unwrap();
        let sig = key.sign(&msg);
        json!({ "data": { "signature": format!("vault:v2:{}", BASE64.encode(sig.to_bytes())) } })
    }

    fn denied() -> (u16, Value) {
        (403, json!({ "errors": ["permission denied"] }))
    }

    fn config(addr: &str, auth: AuthConfig) -> VaultConfig {
        VaultConfig {
            addr: addr.to_owned(),
            namespace: None,
            ca_cert: None,
            transit_mount: "transit".to_owned(),
            timeout_ms: 5000,
            auth,
            signing_keys: vec![],
        }
    }

    fn key_config(key_version: Option<u32>) -> SigningKeyConfig {
        SigningKeyConfig {
            chain_ids: vec![],
            key_name: "consensus".to_owned(),
            key_version,
        }
    }

    fn token_auth(dir: &tempfile::TempDir, token: &str) -> (AuthConfig, PathBuf) {
        let token_file = dir.path().join("token");
        fs::write(&token_file, format!("{token}\n")).unwrap();
        (
            AuthConfig::Token {
                token_file: token_file.clone(),
            },
            token_file,
        )
    }

    fn load(
        mock: &MockVault,
        auth: AuthConfig,
        key_version: Option<u32>,
    ) -> Result<(VaultSigningKey, Ed25519), BoxError> {
        let client = Arc::new(VaultClient::new(&config(&mock.addr, auth))?);
        VaultSigningKey::new(client, &key_config(key_version))
    }

    #[test]
    fn signs_with_latest_key_version() {
        let key = test_key();
        let mock = MockVault::start({
            let key = key.clone();
            move |req| match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/v1/transit/keys/consensus") => (200, key_response(&key, "ed25519")),
                ("POST", "/v1/transit/sign/consensus") => (200, sign_response(&key, req)),
                _ => (404, json!({ "errors": [] })),
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");
        let (signing_key, public_key) = load(&mock, auth, None).unwrap();

        assert_eq!(public_key.as_bytes(), key.verifying_key().as_bytes());

        let msg = b"canonical vote bytes";
        let sig = signing_key.try_sign(msg).unwrap();
        assert_eq!(sig.to_bytes(), key.sign(msg).to_bytes());

        let requests = mock.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| r.token.as_deref() == Some("s.abc")));
        assert_eq!(requests[1].body["key_version"], 2);
        assert_eq!(requests[1].body["input"], BASE64.encode(msg));
    }

    #[test]
    fn rereads_token_file_when_token_is_rejected() {
        let key = test_key();
        let mock = MockVault::start({
            let key = key.clone();
            move |req| match (req.token.as_deref(), req.path.as_str()) {
                (Some("fresh"), "/v1/transit/keys/consensus") => {
                    (200, key_response(&key, "ed25519"))
                }
                (Some("fresh"), "/v1/transit/sign/consensus") => (200, sign_response(&key, req)),
                _ => denied(),
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let (auth, token_file) = token_auth(&dir, "stale");

        // The first request is rejected, then the token file is re-read
        let token_file_2 = token_file.clone();
        let rotate = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            fs::write(token_file_2, "fresh").unwrap();
        });

        let client = Arc::new(VaultClient::new(&config(&mock.addr, auth)).unwrap());
        rotate.join().unwrap();

        let (signing_key, _) = VaultSigningKey::new(client, &key_config(None)).unwrap();
        signing_key.try_sign(b"msg").unwrap();

        let tokens: Vec<_> = mock.requests().into_iter().map(|r| r.token).collect();
        assert_eq!(
            tokens,
            [
                Some("stale".to_owned()),
                Some("fresh".to_owned()),
                Some("fresh".to_owned())
            ]
        );
    }

    #[test]
    fn approle_logs_in_again_when_token_is_rejected() {
        let key = test_key();
        let logins = Arc::new(Mutex::new(0));
        let mock = MockVault::start({
            let key = key.clone();
            let logins = logins.clone();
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
                "/v1/transit/keys/consensus" => (200, key_response(&key, "ed25519")),
                // The first token expires after loading the key
                "/v1/transit/sign/consensus" if req.token.as_deref() == Some("token-2") => {
                    (200, sign_response(&key, req))
                }
                _ => denied(),
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let secret_id_file = dir.path().join("secret-id");
        fs::write(&secret_id_file, "my-secret\n").unwrap();

        let auth = AuthConfig::Approle {
            role_id: "my-role".to_owned(),
            secret_id_file,
            mount: "approle".to_owned(),
        };

        let (signing_key, _) = load(&mock, auth, None).unwrap();
        signing_key.try_sign(b"msg").unwrap();
        assert_eq!(*logins.lock().unwrap(), 2);
    }

    #[test]
    fn rejects_signature_from_another_key() {
        let key = test_key();
        let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let mock = MockVault::start(move |req| match req.path.as_str() {
            "/v1/transit/keys/consensus" => (200, key_response(&key, "ed25519")),
            _ => (200, sign_response(&other, req)),
        });

        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");
        let (signing_key, _) = load(&mock, auth, None).unwrap();

        let err = signing_key.try_sign(b"msg").unwrap_err();
        assert!(err.to_string().contains("doesn't verify"), "{err}");
    }

    #[test]
    fn rejects_non_ed25519_keys() {
        let key = test_key();
        let mock = MockVault::start(move |_| (200, key_response(&key, "ecdsa-p256")));

        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");
        let err = load(&mock, auth, None).err().unwrap();
        assert!(err.to_string().contains("ecdsa-p256"), "{err}");
    }

    #[test]
    fn reports_vault_errors_and_missing_key_versions() {
        let key = test_key();
        let mock = MockVault::start(move |req| match req.path.as_str() {
            "/v1/transit/keys/consensus" => (200, key_response(&key, "ed25519")),
            _ => (500, json!({ "errors": ["boom"] })),
        });

        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");
        let err = load(&mock, auth.clone(), Some(9)).err().unwrap();
        assert!(err.to_string().contains("no version 9"), "{err}");

        let (signing_key, _) = load(&mock, auth, Some(2)).unwrap();
        let err = signing_key.try_sign(b"msg").unwrap_err();
        assert!(err.to_string().contains("HTTP 500: boom"), "{err}");
    }

    #[test]
    fn rejects_insecure_or_malformed_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");

        for addr in [
            "http://vault.example.com:8200",
            "https://vault.example.com/some/path",
            "https://vault.example.com/?x=1",
            "vault.example.com:8200",
        ] {
            assert!(
                VaultClient::new(&config(addr, auth.clone())).is_err(),
                "{addr}"
            );
        }
    }

    /// Run against a real Vault/OpenBao server:
    ///
    /// ```text
    /// TMKMS_VAULT_ADDR=http://127.0.0.1:8200 TMKMS_VAULT_KEY=tmkms-consensus \
    /// TMKMS_VAULT_TOKEN_FILE=/path/to/token cargo test --features vault -- --ignored live
    /// ```
    ///
    /// Set `TMKMS_VAULT_ROLE_ID` and `TMKMS_VAULT_SECRET_ID_FILE` to use AppRole instead,
    /// and `TMKMS_VAULT_SLEEP_SECS` to wait between signatures (e.g. for the token to expire).
    #[test]
    #[ignore]
    fn live_transit_roundtrip() {
        let env = |name: &str| std::env::var(name).ok();

        let auth = match env("TMKMS_VAULT_ROLE_ID") {
            Some(role_id) => AuthConfig::Approle {
                role_id,
                secret_id_file: env("TMKMS_VAULT_SECRET_ID_FILE").unwrap().into(),
                mount: "approle".to_owned(),
            },
            None => AuthConfig::Token {
                token_file: env("TMKMS_VAULT_TOKEN_FILE").unwrap().into(),
            },
        };

        let client =
            Arc::new(VaultClient::new(&config(&env("TMKMS_VAULT_ADDR").unwrap(), auth)).unwrap());

        let mut key_config = key_config(None);
        key_config.key_name = env("TMKMS_VAULT_KEY").unwrap();
        let (signing_key, public_key) = VaultSigningKey::new(client, &key_config).unwrap();
        println!("public key: {}", BASE64.encode(public_key.as_bytes()));

        for i in 0..2u8 {
            let sig = signing_key.try_sign(&[i; 100]).unwrap();
            println!("signature {i}: {}", BASE64.encode(sig.to_bytes()));

            if let Some(secs) = env("TMKMS_VAULT_SLEEP_SECS") {
                std::thread::sleep(Duration::from_secs(secs.parse().unwrap()));
            }
        }
    }

    #[test]
    fn rejects_zero_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, _) = token_auth(&dir, "s.abc");
        let mut config = config("https://vault.example.com:8200", auth);
        config.timeout_ms = 0;

        let err = VaultClient::new(&config).err().unwrap();
        assert!(err.to_string().contains("timeout_ms"), "{err}");
    }

    #[test]
    fn validates_path_components() {
        assert_eq!(validate_path("/transit/", "m", true).unwrap(), "transit");
        assert_eq!(validate_path("a/b-c_d.e", "m", true).unwrap(), "a/b-c_d.e");

        for bad in ["", "a/../b", "a b", "a?b", "a#b", "a%2fb", "a//b"] {
            assert!(validate_path(bad, "m", true).is_err(), "{bad}");
        }

        assert!(validate_path("a/b", "k", false).is_err());
    }
}

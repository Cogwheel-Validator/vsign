//! A stand-in for OpenBao with the vsign signer plugin, for the integration tests.
//!
//! It serves one key, `val`, of either type the plugin has (Ed25519 or ML-DSA-65), and follows the plugin's
//! answers closely enough for vsignd: a repeat of the last message is `reused` with the same
//! `seq`, anything else moves `seq` up by one. It does not enforce double-sign rules: the
//! plugin's own tests (Go) and `plugin/scripts/integration.sh` cover those.

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::Signer as _;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};
use vsign::{
    keyring::{ConsensusPublicKey, signer::raw_bytes_sign_bytes},
    proto::privval::celestia::SignRawBytesRequest,
};

pub const GENERATION: &str = "gen-1";

/// The consensus key the mock plugin holds
#[derive(Clone)]
pub enum TestKey {
    Ed25519(ed25519_dalek::SigningKey),
    /// The 32-byte seed of an ML-DSA-65 key
    MlDsa65([u8; 32]),
}

impl TestKey {
    fn ml_dsa(seed: &[u8; 32]) -> PqdsaKeyPair {
        PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).unwrap()
    }

    pub fn type_name(&self) -> &'static str {
        self.public_key().type_name()
    }

    pub fn public_key(&self) -> ConsensusPublicKey {
        match self {
            Self::Ed25519(key) => ConsensusPublicKey::Ed25519(*key.verifying_key().as_bytes()),
            Self::MlDsa65(seed) => {
                ConsensusPublicKey::MlDsa65(Self::ml_dsa(seed).public_key().as_ref().to_vec())
            }
        }
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.sign(msg).to_bytes().to_vec(),
            Self::MlDsa65(seed) => {
                let mut sig = vec![0; 3309];
                Self::ml_dsa(seed).sign(msg, &mut sig).unwrap();
                sig
            }
        }
    }
}

pub struct MockBao {
    pub addr: String,
}

#[derive(Default)]
struct Plugin {
    seq: u64,
    last: Vec<u8>,
}

impl MockBao {
    pub fn start(key: TestKey, chain_id: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let plugin = Arc::new(Mutex::new(Plugin::default()));
        let chain_id = chain_id.to_owned();

        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let Some((method, path, body)) = read_request(&mut stream) else {
                    continue;
                };
                let (status, resp) = answer(&key, &chain_id, &plugin, &method, &path, &body);
                let resp = resp.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                    resp.len()
                );
            }
        });

        Self { addr }
    }
}

fn answer(
    key: &TestKey,
    chain_id: &str,
    plugin: &Mutex<Plugin>,
    method: &str,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    let mut plugin = plugin.lock().unwrap();
    let sign = |msg: &[u8]| BASE64.encode(key.sign(msg));
    let decode = |field: &str| {
        BASE64
            .decode(body[field].as_str().unwrap_or_default())
            .unwrap()
    };

    match (method, path) {
        ("GET", "/v1/sys/seal-status") => (200, json!({ "sealed": false, "version": "2.7.3" })),
        ("GET", "/v1/signer/keys/val") => (
            200,
            json!({ "data": { "type": key.type_name(), "chain_id": chain_id,
                "public_key": BASE64.encode(key.public_key().as_bytes()) }}),
        ),
        ("GET", p) if p == format!("/v1/signer/state/{chain_id}") => (
            200,
            json!({ "data": { "generation": GENERATION, "seq": plugin.seq, "paused": false }}),
        ),
        ("POST", "/v1/signer/sign/val") => {
            let msg = decode("sign_bytes");
            let reused = msg == plugin.last;
            if !reused {
                plugin.seq += 1;
                plugin.last = msg.clone();
            }
            let mut data = json!({
                "generation": GENERATION, "seq": plugin.seq, "reused": reused,
                "sign_bytes": BASE64.encode(&msg), "signature": sign(&msg),
            });
            if body["extension_sign_bytes"].is_string() {
                data["extension_signature"] = sign(&decode("extension_sign_bytes")).into();
            }
            (200, json!({ "data": data }))
        }
        ("POST", "/v1/signer/sign-raw/val") => {
            let req = SignRawBytesRequest {
                chain_id: body["chain_id"].as_str().unwrap_or_default().to_owned(),
                raw_bytes: decode("raw_bytes"),
                unique_id: body["unique_id"].as_str().unwrap_or_default().to_owned(),
            };
            (
                200,
                json!({ "data": { "signature": sign(&raw_bytes_sign_bytes(&req)) }}),
            )
        }
        _ => (
            404,
            json!({ "errors": [format!("no route {method} {path}")] }),
        ),
    }
}

/// Read one HTTP/1.1 request: method, path and JSON body
fn read_request(stream: &mut std::net::TcpStream) -> Option<(String, String, Value)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head, mut body) = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let body = buf.split_off(pos + 4);
            break (String::from_utf8(buf).ok()?, body);
        }
    };
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    while body.len() < len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let mut line = head.lines().next()?.split(' ');
    Some((
        line.next()?.to_owned(),
        line.next()?.to_owned(),
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    ))
}

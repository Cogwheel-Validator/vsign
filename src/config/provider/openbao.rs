//! Configuration for the OpenBao signer plugin provider

use crate::chain;
use serde::Deserialize;
use std::path::PathBuf;

/// Default mount point of the vsign signer plugin
const DEFAULT_MOUNT: &str = "signer";

/// Default mount point of the AppRole auth method
const DEFAULT_APPROLE_MOUNT: &str = "approle";

/// Default time for one signature, retries included, in milliseconds.
///
/// The validator node does nothing else in consensus while it waits for its signer, so this
/// must be short compared to the chain's block time: about half of it, and never above 3 s,
/// because CometBFT gives up on the signer after 5 s. 500 ms suits chains with 1 s blocks.
const DEFAULT_TIMEOUT_MS: u64 = 500;

/// The (optional) `[[providers.openbao]]` config section
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenBaoConfig {
    /// Address of the OpenBao server, e.g. `https://bao.example.com:8200`
    ///
    /// Must be an `https` URL, except for loopback addresses (e.g. a local OpenBao Agent).
    pub addr: String,

    /// OpenBao namespace (sent as `X-Vault-Namespace`)
    #[serde(default)]
    pub namespace: Option<String>,

    /// PEM file containing the CA certificate(s) used to verify the server.
    ///
    /// If unset, the built-in Mozilla root certificates are used.
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,

    /// Mount point of the vsign signer plugin
    #[serde(default = "default_mount")]
    pub mount: String,

    /// Time for one signature in milliseconds, retries included (default: 500)
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,

    /// How to authenticate to OpenBao
    pub auth: AuthConfig,

    /// List of signing keys
    #[serde(default)]
    pub signing_keys: Vec<SigningKeyConfig>,
}

/// Authentication method, selected with `method = "token"` or `method = "approle"`
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "method", rename_all = "lowercase", deny_unknown_fields)]
pub enum AuthConfig {
    /// Read a token from a file.
    ///
    /// The file is re-read whenever OpenBao rejects the current token, so this works
    /// with an OpenBao Agent `file` sink which keeps the token fresh.
    Token {
        /// File containing the token
        token_file: PathBuf,
    },

    /// Log in with AppRole, and log in again whenever the token is rejected
    Approle {
        /// AppRole role ID
        role_id: String,

        /// File containing the AppRole secret ID (re-read on every login)
        secret_id_file: PathBuf,

        /// Mount point of the AppRole auth method
        #[serde(default = "default_approle_mount")]
        mount: String,
    },
}

/// Signing key configuration
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningKeyConfig {
    /// Chain the key signs for. A signer plugin key is bound to exactly one chain.
    pub chain_id: chain::Id,

    /// Name of the key in the signer plugin
    pub key_name: String,

    /// The validator's public key (base64, as in `priv_validator_key.json`). If set, vsign
    /// refuses to start when the plugin holds a different key under `key_name`.
    #[serde(default)]
    pub expected_public_key: Option<String>,
}

fn default_mount() -> String {
    DEFAULT_MOUNT.to_owned()
}

fn default_approle_mount() -> String {
    DEFAULT_APPROLE_MOUNT.to_owned()
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

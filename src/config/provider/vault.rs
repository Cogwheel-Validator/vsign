//! Configuration for the HashiCorp Vault / OpenBao transit backend

use crate::chain;
use serde::Deserialize;
use std::path::PathBuf;

/// Default mount point of the transit secrets engine
const DEFAULT_TRANSIT_MOUNT: &str = "transit";

/// Default mount point of the AppRole auth method
const DEFAULT_APPROLE_MOUNT: &str = "approle";

/// Default timeout for a single request to Vault, in milliseconds
/// Still default is a lot but it is better than no timeout at all.
/// The user can override this in the config file.
const DEFAULT_TIMEOUT_MS: u64 = 500;

/// The (optional) `[[providers.vault]]` config section
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    /// Address of the Vault (or OpenBao) server, e.g. `https://vault.example.com:8200`
    ///
    /// Must be an `https` URL, except for loopback addresses (e.g. a local Vault Agent).
    pub addr: String,

    /// Vault Enterprise / OpenBao namespace (sent as `X-Vault-Namespace`)
    #[serde(default)]
    pub namespace: Option<String>,

    /// PEM file containing the CA certificate(s) used to verify the server.
    ///
    /// If unset, the built-in Mozilla root certificates are used.
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,

    /// Mount point of the transit secrets engine
    #[serde(default = "default_transit_mount")]
    pub transit_mount: String,

    /// Per-request timeout in milliseconds (default: 500)
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,

    /// How to authenticate to Vault
    pub auth: AuthConfig,

    /// List of signing keys
    #[serde(default)]
    pub signing_keys: Vec<SigningKeyConfig>,
}

/// Vault authentication method
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AuthConfig {
    /// Read a Vault token from a file.
    ///
    /// The file is re-read whenever Vault rejects the current token, so this works
    /// with a Vault Agent `file` sink which keeps the token fresh.
    Token {
        /// File containing the Vault token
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
    /// Chains this signing key is authorized to be used from
    pub chain_ids: Vec<chain::Id>,

    /// Name of the `ed25519` transit key
    pub key_name: String,

    /// Version of the transit key to sign with (default: latest at startup).
    ///
    /// The public key is read once at startup, so tmkms keeps signing with that
    /// version even if the key is rotated in Vault while it is running.
    #[serde(default)]
    pub key_version: Option<u32>,
}

fn default_transit_mount() -> String {
    DEFAULT_TRANSIT_MOUNT.to_owned()
}

fn default_approle_mount() -> String {
    DEFAULT_APPROLE_MOUNT.to_owned()
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

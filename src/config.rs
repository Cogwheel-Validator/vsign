//! Configuration file structures (with serde-derived parser)

pub mod chain;
pub mod provider;
pub mod validator;

pub use self::validator::*;

use self::{chain::ChainConfig, provider::ProviderConfig};
use cometbft_config::net;
use serde::Deserialize;

/// Environment variable containing path to config file
pub const CONFIG_ENV_VAR: &str = "VSIGN_CONFIG_FILE";

/// Name of the KMS configuration file
pub const CONFIG_FILE_NAME: &str = "vsign.toml";

/// KMS configuration (i.e. TOML file parsed with serde)
#[derive(Default, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct KmsConfig {
    /// Chains the KMS is providing key management service for
    #[serde(default)]
    pub chain: Vec<ChainConfig>,

    /// Cryptographic signature provider configuration
    pub providers: ProviderConfig,

    /// Addresses of validator nodes
    #[serde(default)]
    pub validator: Vec<ValidatorConfig>,
}

impl KmsConfig {
    /// Parse a configuration from TOML
    pub fn parse_toml(toml: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(toml).map_err(|e| e.to_string())?;
        config.validate()?;
        Ok(config)
    }

    /// Checks that serde can't express
    fn validate(&self) -> Result<(), String> {
        for validator in &self.validator {
            // Without a peer ID anyone who can answer on that address gets to ask for signatures
            if let net::Address::Tcp { peer_id: None, .. } = validator.addr
                && !validator.allow_unverified_peer
            {
                return Err(format!(
                    "validator `{}` for {}: a `tcp://` address needs the node's peer ID, as in \
                     `tcp://<peer id>@host:port`. Stock CometBFT changes that ID on every \
                     start: use a `unix://` socket, or set `allow_unverified_peer = true` if \
                     nobody else can reach that address",
                    validator.addr, validator.chain_id
                ));
            }

            if matches!(validator.addr, net::Address::Tcp { .. }) && validator.secret_key.is_none()
            {
                return Err(format!(
                    "validator `{}` for {}: a `tcp://` address needs `secret_key`, the KMS \
                     identity key for the encrypted connection",
                    validator.addr, validator.chain_id
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::KmsConfig;

    fn config(addr: &str, extra: &str) -> Result<KmsConfig, String> {
        KmsConfig::parse_toml(&format!(
            r#"
            providers = {{}}

            [[validator]]
            chain_id = "test-1"
            addr = "{addr}"
            {extra}
            "#
        ))
    }

    #[test]
    fn example_config_parses() {
        let config = KmsConfig::parse_toml(include_str!("../vsign.toml.example")).unwrap();
        assert_eq!(config.chain.len(), 1);
        assert_eq!(config.providers.openbao[0].signing_keys.len(), 1);
    }

    #[test]
    fn tcp_validators_need_a_peer_id_or_an_explicit_opt_out() {
        const KEY: &str = r#"secret_key = "kms-identity.key""#;

        let err = config("tcp://127.0.0.1:26659", KEY).err().unwrap();
        assert!(err.contains("allow_unverified_peer"), "{err}");

        config(
            "tcp://127.0.0.1:26659",
            &format!("{KEY}\nallow_unverified_peer = true"),
        )
        .unwrap();
        config(
            "tcp://deadbeefdeadbeefdeadbeefdeadbeefdeadbeef@127.0.0.1:26659",
            KEY,
        )
        .unwrap();
        config("unix:///run/vsign/privval.sock", "").unwrap();
    }

    #[test]
    fn tcp_validators_need_a_secret_key() {
        let addr = "tcp://deadbeefdeadbeefdeadbeefdeadbeefdeadbeef@127.0.0.1:26659";
        let err = config(addr, "").err().unwrap();
        assert!(err.contains("secret_key"), "{err}");
    }
}

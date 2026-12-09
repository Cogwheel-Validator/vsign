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
            if let net::Address::Tcp { peer_id: None, .. } = validator.addr {
                return Err(format!(
                    "validator `{}` for {}: a `tcp://` address needs the node's peer ID, as in \
                     `tcp://<peer id>@host:port`",
                    validator.addr, validator.chain_id
                ));
            }
        }

        Ok(())
    }
}

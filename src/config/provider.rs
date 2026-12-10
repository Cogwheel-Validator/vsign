//! Cryptographic service providers: signing backends

pub mod openbao;

use self::openbao::OpenBaoConfig;
use serde::Deserialize;

/// Provider configuration
#[derive(Default, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// OpenBao signer plugin provider configurations
    #[serde(default)]
    pub openbao: Vec<OpenBaoConfig>,
}

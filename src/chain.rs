//! Information about particular Tendermint blockchain networks

mod guard;
mod registry;
pub mod state;

pub use self::{
    guard::Guard,
    registry::{GlobalRegistry, REGISTRY, Registry},
    state::State,
};
use crate::{
    config::{KmsConfig, chain::ChainConfig},
    error::{Error, ErrorKind::ConfigError},
    keyring::{self, KeyRing},
    prelude::*,
};
pub use cometbft::chain::Id;
use std::{collections::BTreeMap, sync::Mutex};

/// Information about a particular Tendermint blockchain network
pub struct Chain {
    /// ID of a particular chain
    pub id: Id,

    /// Should extensions for this chain be signed?
    pub sign_extensions: bool,

    /// Answer `SignRawBytes` requests?
    pub sign_raw_bytes: bool,

    /// Signing keyring for this chain
    pub keyring: KeyRing,

    /// State from the last block signed for this chain
    pub state: Mutex<State>,
}

impl Chain {
    /// Attempt to create a `Chain` state from the given configuration
    pub fn from_config(config: &ChainConfig) -> Result<Chain, Error> {
        if let Some(warning) = config.key_format.warning() {
            warn!("chain {}: {}", config.id, warning);
        }

        let mut state = State::open(&config.state_file, &config.id)?;
        state.set_max_height_jump(config.max_height_jump);

        if let Some(ref hook) = config.state_hook {
            match state::hook::run(hook) {
                Ok(hook_output) => state.update_from_hook_output(hook_output, hook.fail_closed)?,
                Err(e) => {
                    if hook.fail_closed {
                        return Err(e);
                    } else {
                        // fail open: note the error to the log and proceed anyway
                        error!("error invoking state hook for chain {}: {}", config.id, e);
                    }
                }
            }
        }

        Ok(Self {
            id: config.id.clone(),
            sign_extensions: config.sign_extensions,
            sign_raw_bytes: config.sign_raw_bytes,
            keyring: KeyRing::new(config.key_format.clone()),
            state: Mutex::new(state),
        })
    }
}

/// Initialize the chain registry from the configuration file
pub fn load_config(config: &KmsConfig) -> Result<(), Error> {
    check_state_files(config)?;

    for config in &config.chain {
        REGISTRY.register(Chain::from_config(config)?)?;
    }

    let mut registry = REGISTRY.0.write().unwrap();
    keyring::load_config(&mut registry, &config.providers)?;

    // Without a key a chain would only fail once its validator asks for something
    for chain in &config.chain {
        if let Some(chain) = registry.get_chain(&chain.id)
            && chain.keyring.default_pubkey().is_err()
        {
            fail!(
                ConfigError,
                "chain `{}` has no signing key: add one to `signing_keys` of a \
                 [[providers.openbao]] section",
                chain.id
            );
        }
    }

    Ok(())
}

/// Every chain needs a state file of its own
fn check_state_files(config: &KmsConfig) -> Result<(), Error> {
    let mut seen = BTreeMap::new();

    for chain in &config.chain {
        // The file may not exist yet, so compare by its directory
        let dir = match chain.state_file.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => std::path::Path::new("."),
        };
        let path = std::fs::canonicalize(&chain.state_file)
            .or_else(|_| {
                std::fs::canonicalize(dir)
                    .map(|dir| dir.join(chain.state_file.file_name().unwrap_or_default()))
            })
            .unwrap_or_else(|_| chain.state_file.clone());

        if let Some(other) = seen.insert(path, &chain.id) {
            fail!(
                ConfigError,
                "chains `{}` and `{}` use the same state file {}",
                other,
                chain.id,
                chain.state_file.display()
            );
        }
    }

    Ok(())
}

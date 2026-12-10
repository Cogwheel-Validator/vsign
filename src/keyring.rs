//! Signing keyring: the consensus key of a chain

pub mod ed25519;
pub mod format;
pub mod providers;

pub use self::{
    ed25519::{ConsensusSignature, Signature},
    format::Format,
    providers::SigningProvider,
};
use crate::{
    chain,
    config::provider::ProviderConfig,
    error::{Error, ErrorKind::*},
    prelude::*,
    proto::privval::celestia::SignRawBytesRequest,
};
use cometbft::CometbftKey;

/// Signing keyring of a chain. It holds at most one consensus key.
pub struct KeyRing {
    /// The consensus key, once a provider has added it
    consensus_key: Option<ed25519::Signer>,

    /// Formatting configuration when displaying keys (e.g. bech32)
    format: Format,
}

impl KeyRing {
    /// Create a new keyring
    pub fn new(format: Format) -> Self {
        Self {
            consensus_key: None,
            format,
        }
    }

    /// Add the consensus key. A chain takes exactly one.
    pub fn add_ed25519(&mut self, signer: ed25519::Signer) -> Result<(), Error> {
        let provider = signer.provider();

        // Which key signs a vote must never be ambiguous
        if let Some(other) = &self.consensus_key {
            fail!(
                InvalidKey,
                "[keyring:{}] a chain takes one consensus key, but one from {} is already \
                 configured",
                provider,
                other.provider(),
            );
        }

        info!(
            "[keyring:{}] added consensus Ed25519 key: {}",
            provider,
            self.format.serialize(signer.public_key())
        );

        self.consensus_key = Some(signer);
        Ok(())
    }

    /// The consensus public key
    pub fn default_pubkey(&self) -> Result<CometbftKey, Error> {
        Ok(self.signer()?.public_key())
    }

    /// Sign a vote or proposal, and its vote extension if any, with the consensus key
    pub fn sign_consensus(
        &self,
        msg: &[u8],
        extension: Option<&[u8]>,
    ) -> Result<ConsensusSignature, Error> {
        self.signer()?.sign_consensus(msg, extension)
    }

    /// Sign a raw-bytes request with the consensus key
    pub fn sign_raw_bytes(&self, req: &SignRawBytesRequest) -> Result<Signature, Error> {
        self.signer()?.sign_raw_bytes(req)
    }

    fn signer(&self) -> Result<&ed25519::Signer, Error> {
        self.consensus_key
            .as_ref()
            .ok_or_else(|| format_err!(InvalidKey, "no consensus key is configured").into())
    }
}

/// Initialize the keyring from the configuration file
pub fn load_config(registry: &mut chain::Registry, config: &ProviderConfig) -> Result<(), Error> {
    providers::openbao::init(registry, &config.openbao)
}

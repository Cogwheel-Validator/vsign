//! Ed25519 signing keys

mod signing_key;
mod verifying_key;

pub use self::{signing_key::SigningKey, verifying_key::VerifyingKey};
pub use ed25519::Signature;

use crate::{
    chain::state::SignerMark,
    error::{Error, ErrorKind::*},
    keyring::SigningProvider,
    prelude::*,
};
use cometbft::CometbftKey;
use std::sync::Arc;

/// The result of signing a consensus message
pub struct ConsensusSignature {
    /// Signature of the vote or proposal
    pub signature: Signature,

    /// The bytes the signature is over, when they are not the bytes that were asked for.
    ///
    /// A signer that tracks state itself answers a repeated request with the message it signed
    /// the first time, which can carry an earlier timestamp.
    pub signed_bytes: Option<Vec<u8>>,

    /// Signature of the vote extension, if one was given
    pub extension_signature: Option<Signature>,

    /// State of the signer after this signature, for signers that track it
    pub signer_mark: Option<SignerMark>,
}

/// A signer that takes whole consensus messages, and decides itself whether to sign them.
///
/// It gets the vote or proposal and its vote extension in one call, and can't be used to sign
/// anything else.
pub trait ConsensusSigner: Send + Sync {
    /// Sign the canonical bytes of a vote or proposal, and of its vote extension if any
    fn sign_consensus(
        &self,
        msg: &[u8],
        extension: Option<&[u8]>,
    ) -> Result<ConsensusSignature, signature::Error>;
}

/// Stands in for the plain signer of a key that only signs consensus messages
struct ConsensusOnly;

impl signature::Signer<Signature> for ConsensusOnly {
    fn try_sign(&self, _msg: &[u8]) -> Result<Signature, signature::Error> {
        Err(signature::Error::from_source(
            "this key only signs votes and proposals",
        ))
    }
}

/// Ed25519 signer
#[derive(Clone)]
#[allow(clippy::redundant_allocation)]
pub struct Signer {
    /// Provider for this signer
    provider: SigningProvider,

    /// Tendermint public key
    public_key: CometbftKey,

    /// Signer trait object
    signer: Arc<Box<dyn signature::Signer<Signature> + Send + Sync>>,

    /// Set for signers that take whole consensus messages
    consensus_signer: Option<Arc<dyn ConsensusSigner>>,
}

impl Signer {
    /// Create a new signer
    pub fn new(
        provider: SigningProvider,
        public_key: CometbftKey,
        signer: Box<dyn signature::Signer<Signature> + Send + Sync>,
    ) -> Self {
        Self {
            provider,
            public_key,
            signer: Arc::new(signer),
            consensus_signer: None,
        }
    }

    /// Create a signer that only signs consensus messages
    pub fn new_consensus_only(
        provider: SigningProvider,
        public_key: CometbftKey,
        signer: Arc<dyn ConsensusSigner>,
    ) -> Self {
        Self {
            provider,
            public_key,
            signer: Arc::new(Box::new(ConsensusOnly)),
            consensus_signer: Some(signer),
        }
    }

    /// Get the Tendermint public key for this signer
    pub fn public_key(&self) -> CometbftKey {
        self.public_key
    }

    /// Get the provider for this signer
    pub fn provider(&self) -> SigningProvider {
        self.provider
    }

    /// Sign the given message using this signer
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        Ok(self
            .signer
            .try_sign(msg)
            .map_err(|e| format_err!(SigningError, "{}", e))?)
    }

    /// Sign the canonical bytes of a vote or proposal, and of its vote extension if any
    pub fn sign_consensus(
        &self,
        msg: &[u8],
        extension: Option<&[u8]>,
    ) -> Result<ConsensusSignature, Error> {
        if let Some(signer) = &self.consensus_signer {
            return Ok(signer
                .sign_consensus(msg, extension)
                .map_err(|e| format_err!(SigningError, "{}", e))?);
        }

        Ok(ConsensusSignature {
            signature: self.sign(msg)?,
            signed_bytes: None,
            extension_signature: extension.map(|ext| self.sign(ext)).transpose()?,
            signer_mark: None,
        })
    }
}

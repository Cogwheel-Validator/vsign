//! Consensus signers: whichever key type the signer plugin holds

use crate::{
    chain::state::SignerMark,
    error::{Error, ErrorKind::*},
    keyring::{ConsensusPublicKey, SigningProvider},
    proto::privval::celestia::SignRawBytesRequest,
};
use prost::Message;
use std::sync::Arc;

/// Domain separator of raw-bytes signatures (celestia-core `RawBytesSignBytesPrefix`). After
/// it, the bytes can't parse as a canonical vote or proposal.
pub const RAW_BYTES_PREFIX: &[u8] = b"COMET::RAW_BYTES::SIGN";

/// The bytes signed for a raw-bytes request: the prefix, then the length-delimited request
pub fn raw_bytes_sign_bytes(req: &SignRawBytesRequest) -> Vec<u8> {
    let mut bytes = Vec::from(RAW_BYTES_PREFIX);
    req.encode_length_delimited(&mut bytes)
        .expect("encoding into a Vec can't fail");
    bytes
}

/// A signature: 64 bytes for Ed25519, 3309 for ML-DSA-65
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature(pub Vec<u8>);

impl Signature {
    /// The signature bytes
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.clone()
    }
}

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

    /// State of the signer after this signature
    pub signer_mark: Option<SignerMark>,
}

/// A signer that takes whole consensus messages, and decides itself whether to sign them.
///
/// It gets the vote or proposal and its vote extension in one call. There is no way to make
/// it sign arbitrary bytes.
pub trait ConsensusSigner: Send + Sync {
    /// Sign the canonical bytes of a vote or proposal, and of its vote extension if any
    fn sign_consensus(
        &self,
        msg: &[u8],
        extension: Option<&[u8]>,
    ) -> Result<ConsensusSignature, signature::Error>;

    /// Sign a raw-bytes request (e.g. celestia-core's compact block). The signer builds the
    /// domain-separated sign bytes itself.
    fn sign_raw_bytes(&self, req: &SignRawBytesRequest) -> Result<Signature, signature::Error>;
}

/// A consensus key and the signer that holds it
#[derive(Clone)]
pub struct Signer {
    provider: SigningProvider,
    public_key: ConsensusPublicKey,
    signer: Arc<dyn ConsensusSigner>,
}

impl Signer {
    /// Create a new signer
    pub fn new(
        provider: SigningProvider,
        public_key: ConsensusPublicKey,
        signer: Arc<dyn ConsensusSigner>,
    ) -> Self {
        Self {
            provider,
            public_key,
            signer,
        }
    }

    /// The consensus public key
    pub fn public_key(&self) -> &ConsensusPublicKey {
        &self.public_key
    }

    /// Get the provider for this signer
    pub fn provider(&self) -> SigningProvider {
        self.provider
    }

    /// Sign the canonical bytes of a vote or proposal, and of its vote extension if any
    pub fn sign_consensus(
        &self,
        msg: &[u8],
        extension: Option<&[u8]>,
    ) -> Result<ConsensusSignature, Error> {
        Ok(self
            .signer
            .sign_consensus(msg, extension)
            .map_err(|e| format_err!(SigningError, "{}", e))?)
    }

    /// Sign a raw-bytes request, over [`raw_bytes_sign_bytes`]
    pub fn sign_raw_bytes(&self, req: &SignRawBytesRequest) -> Result<Signature, Error> {
        Ok(self
            .signer
            .sign_raw_bytes(req)
            .map_err(|e| format_err!(SigningError, "{}", e))?)
    }
}

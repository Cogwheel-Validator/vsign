//! Consensus public keys: Ed25519, and ML-DSA-65 (CometBFT 0.39 and later)

use crate::proto::privval::pubkey;
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::fmt;

/// Size of an Ed25519 public key
pub const ED25519_PUBLIC_KEY_SIZE: usize = 32;

/// Size of an ML-DSA-65 public key (FIPS 204)
pub const ML_DSA_65_PUBLIC_KEY_SIZE: usize = 1952;

/// Size of an ML-DSA-65 signature (FIPS 204)
pub const ML_DSA_65_SIGNATURE_SIZE: usize = 3309;

/// A validator's consensus public key
#[derive(Clone, Eq, PartialEq)]
pub enum ConsensusPublicKey {
    /// Ed25519
    Ed25519([u8; ED25519_PUBLIC_KEY_SIZE]),

    /// ML-DSA-65, pure (no pre-hash), signing with an empty context as CometBFT does
    MlDsa65(Vec<u8>),
}

impl ConsensusPublicKey {
    /// Build a key from its type name, as the signer plugin reports it, and its bytes
    pub fn from_type_and_bytes(key_type: &str, bytes: &[u8]) -> Result<Self, String> {
        match key_type {
            "ed25519" => {
                let bytes: [u8; ED25519_PUBLIC_KEY_SIZE] = bytes.try_into().map_err(|_| {
                    format!("an ed25519 public key has 32 bytes, not {}", bytes.len())
                })?;
                ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                    .map_err(|e| format!("invalid ed25519 public key: {e}"))?;
                Ok(Self::Ed25519(bytes))
            }
            "mldsa65" => {
                if bytes.len() != ML_DSA_65_PUBLIC_KEY_SIZE {
                    return Err(format!(
                        "an ML-DSA-65 public key has {ML_DSA_65_PUBLIC_KEY_SIZE} bytes, not {}",
                        bytes.len()
                    ));
                }
                Ok(Self::MlDsa65(bytes.to_vec()))
            }
            other => Err(format!("unsupported consensus key type `{other}`")),
        }
    }

    /// Type name, as the signer plugin uses it
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519",
            Self::MlDsa65(_) => "mldsa65",
        }
    }

    /// The raw public key
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(bytes) => bytes,
            Self::MlDsa65(bytes) => bytes,
        }
    }

    /// Check a signature over `msg`. Ed25519 uses strict verification; ML-DSA-65 uses
    /// AWS-LC (aws-lc-rs).
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), String> {
        match self {
            Self::Ed25519(bytes) => {
                let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
                    .map_err(|e| format!("invalid ed25519 public key: {e}"))?;
                let signature = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|e| format!("invalid ed25519 signature: {e}"))?;
                key.verify_strict(msg, &signature)
                    .map_err(|_| "the ed25519 signature does not verify".to_owned())
            }
            Self::MlDsa65(bytes) => {
                if signature.len() != ML_DSA_65_SIGNATURE_SIZE {
                    return Err(format!(
                        "an ML-DSA-65 signature has {ML_DSA_65_SIGNATURE_SIZE} bytes, not {}",
                        signature.len()
                    ));
                }
                UnparsedPublicKey::new(&ML_DSA_65, bytes)
                    .verify(msg, signature)
                    .map_err(|_| "the ML-DSA-65 signature does not verify".to_owned())
            }
        }
    }

    /// The key as CometBFT's `crypto.PublicKey` message
    pub fn to_proto(&self) -> pubkey::PublicKey {
        let sum = match self {
            Self::Ed25519(bytes) => pubkey::public_key::Sum::Ed25519(bytes.to_vec()),
            Self::MlDsa65(bytes) => pubkey::public_key::Sum::Mldsa65(bytes.clone()),
        };
        pubkey::PublicKey { sum: Some(sum) }
    }
}

impl fmt::Debug for ConsensusPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.type_name(), BASE64.encode(self.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};

    #[test]
    fn verifies_ml_dsa_65() {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[7; 32]).unwrap();
        let key =
            ConsensusPublicKey::from_type_and_bytes("mldsa65", pair.public_key().as_ref()).unwrap();

        let mut sig = vec![0; ML_DSA_65_SIGNATURE_SIZE];
        pair.sign(b"vote", &mut sig).unwrap();
        key.verify(b"vote", &sig).unwrap();
        assert!(key.verify(b"other vote", &sig).is_err());
        assert!(key.verify(b"vote", &sig[1..]).is_err());
    }

    #[test]
    fn checks_sizes_and_types() {
        assert!(ConsensusPublicKey::from_type_and_bytes("mldsa65", &[0; 32]).is_err());
        assert!(ConsensusPublicKey::from_type_and_bytes("ed25519", &[0; 1952]).is_err());
        assert!(ConsensusPublicKey::from_type_and_bytes("secp256k1", &[0; 33]).is_err());
    }
}

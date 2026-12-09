use super::{Signature, VerifyingKey};
use crate::error::{Error, ErrorKind};
use sha2::Sha512;
use signature::Signer;
use zeroize::Zeroizing;

const COMBINED_KEY_LENGTH: usize =
    ed25519_dalek::EXPANDED_SECRET_KEY_LENGTH + ed25519_dalek::PUBLIC_KEY_LENGTH;

/// Ed25519 signing key.
pub struct SigningKey {
    expanded: ed25519_dalek::hazmat::ExpandedSecretKey,
    seed: Option<Zeroizing<[u8; Self::BYTE_SIZE]>>,
}

impl SigningKey {
    /// Size of an encoded Ed25519 signing key in bytes.
    pub const BYTE_SIZE: usize = 32;

    /// Get the verifying key for this signing key.
    pub fn verifying_key(&self) -> VerifyingKey {
        let public_key = ed25519_dalek::VerifyingKey::from(&self.expanded);
        VerifyingKey(public_key)
    }

    /// Return the 32-byte seed if this signing key was constructed from one.
    pub fn as_bytes(&self) -> Option<&[u8; Self::BYTE_SIZE]> {
        self.seed.as_deref()
    }
}

impl std::fmt::Debug for SigningKey {
    /// Shows the public key only
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("public_key", &self.verifying_key())
            .finish_non_exhaustive()
    }
}

impl Signer<Signature> for SigningKey {
    fn try_sign(&self, msg: &[u8]) -> signature::Result<Signature> {
        let signature =
            ed25519_dalek::hazmat::raw_sign::<Sha512>(&self.expanded, msg, &self.verifying_key().0);
        Ok(signature.to_bytes().into())
    }
}

impl TryFrom<&[u8]> for SigningKey {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self, Error> {
        match slice.len() {
            ed25519_dalek::SECRET_KEY_LENGTH => {
                let mut seed = Zeroizing::new([0u8; Self::BYTE_SIZE]);
                seed.copy_from_slice(&slice[..Self::BYTE_SIZE]);

                let secret_key = ed25519_dalek::SecretKey::try_from(seed.as_ref())
                    .map_err(|_| ErrorKind::InvalidKey)?;
                let expanded_key = ed25519_dalek::hazmat::ExpandedSecretKey::from(&secret_key);

                Ok(Self {
                    expanded: expanded_key,
                    seed: Some(seed),
                })
            }

            // `seed || public key`, the layout of `priv_validator_key.json`'s `priv_key.value`.
            // An expanded key has the same length, so this is only taken when the second half
            // really is the public key of the first.
            ed25519_dalek::KEYPAIR_LENGTH
                if ed25519_dalek::SigningKey::from_bytes(
                    slice[..Self::BYTE_SIZE].try_into().expect("32 bytes"),
                )
                .verifying_key()
                .as_bytes()
                    == &slice[Self::BYTE_SIZE..] =>
            {
                Self::try_from(&slice[..Self::BYTE_SIZE])
            }

            // big-endian encoded, prehashed key
            ed25519_dalek::EXPANDED_SECRET_KEY_LENGTH => {
                let expanded_key = ed25519_dalek::hazmat::ExpandedSecretKey::from_bytes(
                    slice.try_into().map_err(|_| ErrorKind::InvalidKey)?,
                );

                Ok(Self {
                    expanded: expanded_key,
                    seed: None,
                })
            }

            // little-endian encoded, prehashed key, exported from YubiHSM
            COMBINED_KEY_LENGTH => {
                let mut key_bytes: [u8; ed25519_dalek::EXPANDED_SECRET_KEY_LENGTH] = slice
                    [..ed25519_dalek::EXPANDED_SECRET_KEY_LENGTH]
                    .try_into()
                    .map_err(|_| ErrorKind::InvalidKey)?;

                key_bytes[..ed25519_dalek::SECRET_KEY_LENGTH].reverse();

                let expanded_key = ed25519_dalek::hazmat::ExpandedSecretKey::from_bytes(&key_bytes);

                Ok(Self {
                    expanded: expanded_key,
                    seed: None,
                })
            }

            other_len => Err(ErrorKind::InvalidKey
                .context(format!(
                    "invalid Ed25519 key size: expected 32, 64, or 96, but got {}",
                    other_len
                ))
                .into()),
        }
    }
}

impl From<cometbft::private_key::Ed25519> for SigningKey {
    fn from(signing_key: cometbft::private_key::Ed25519) -> SigningKey {
        signing_key
            .as_bytes()
            .try_into()
            .expect("invalid Ed25519 signing key")
    }
}

impl From<&SigningKey> for cometbft_p2p::PublicKey {
    fn from(signing_key: &SigningKey) -> cometbft_p2p::PublicKey {
        signing_key.verifying_key().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_and_public_key_layout_is_read_as_the_seed() {
        let seed = [9u8; 32];
        let expected = ed25519_dalek::SigningKey::from_bytes(&seed);
        let mut keypair = seed.to_vec();
        keypair.extend_from_slice(expected.verifying_key().as_bytes());

        let key = SigningKey::try_from(keypair.as_slice()).unwrap();
        assert_eq!(key.verifying_key().0, expected.verifying_key());
        assert_eq!(key.as_bytes(), Some(&seed));
    }

    #[test]
    fn debug_does_not_print_the_key() {
        let key = SigningKey::try_from([9u8; 32].as_slice()).unwrap();
        let debug = format!("{key:?}");
        assert!(debug.contains("public_key"), "{debug}");
        assert!(
            !debug.contains("expanded") && !debug.contains("seed"),
            "{debug}"
        );
    }
}

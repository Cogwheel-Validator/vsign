//! How a chain's consensus key is shown (logs and `init` output)

use super::ConsensusPublicKey;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};

/// Protobuf [`Any`] type URL for Ed25519 public keys
const ED25519_TYPE_URL: &str = "/cosmos.crypto.ed25519.PubKey";

/// Protobuf [`Any`] type URL for ML-DSA-65 public keys (Cosmos SDK 0.55)
const ML_DSA_65_TYPE_URL: &str = "/cosmos.crypto.mldsa65.PubKey";

/// Options for how keys for this chain are represented
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Format {
    /// Bech32 with the given prefix
    #[serde(rename = "bech32")]
    Bech32 {
        /// Prefix to use for consensus keys
        consensus_key_prefix: String,
    },

    /// JSON-encoded Cosmos protobuf representation of keys
    #[serde(rename = "cosmos-json")]
    CosmosJson,

    /// Hex is a baseline representation
    #[serde(rename = "hex")]
    Hex,
}

impl Format {
    /// Serialize a public key according to chain-specific rules
    pub fn serialize(&self, public_key: &ConsensusPublicKey) -> String {
        match (self, public_key) {
            (
                Format::Bech32 {
                    consensus_key_prefix,
                },
                ConsensusPublicKey::Ed25519(bytes),
            ) => cometbft::PublicKey::from_raw_ed25519(bytes)
                .expect("checked when the key was loaded")
                .to_bech32(consensus_key_prefix),
            // Bech32 has no encoding for a 1952-byte key: fall back to the Cosmos JSON form
            (Format::Bech32 { .. } | Format::CosmosJson, key) => {
                serde_json::to_string(&PublicKeyJson {
                    type_url: match key {
                        ConsensusPublicKey::Ed25519(_) => ED25519_TYPE_URL,
                        ConsensusPublicKey::MlDsa65(_) => ML_DSA_65_TYPE_URL,
                    }
                    .to_owned(),
                    key: BASE64.encode(key.as_bytes()),
                })
                .expect("JSON serialization error")
            }
            (Format::Hex, key) => key.as_bytes().iter().map(|b| format!("{b:02X}")).collect(),
        }
    }
}

/// Serde encoding type for JSON public keys.
///
/// Uses Protobuf JSON encoding conventions.
#[derive(Deserialize, Serialize)]
struct PublicKeyJson {
    /// `@type` field e.g. `/cosmos.crypto.ed25519.PubKey`.
    #[serde(rename = "@type")]
    type_url: String,

    /// Key data: standard Base64 encoded with padding.
    key: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> ConsensusPublicKey {
        ConsensusPublicKey::Ed25519(
            *ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
                .verifying_key()
                .as_bytes(),
        )
    }

    #[test]
    fn formats_consensus_keys() {
        let format: Format = toml::from_str(
            r#"type = "bech32"
               consensus_key_prefix = "cosmosvalconspub""#,
        )
        .unwrap();
        assert!(format.serialize(&key()).starts_with("cosmosvalconspub1"));

        let json = Format::CosmosJson.serialize(&key());
        assert!(json.contains(ED25519_TYPE_URL) && json.contains(&BASE64.encode(key().as_bytes())));
        assert_eq!(Format::Hex.serialize(&key()).len(), 64);

        // ML-DSA keys are too long for bech32
        let mldsa = ConsensusPublicKey::MlDsa65(vec![7; 1952]);
        assert!(format.serialize(&mldsa).contains(ML_DSA_65_TYPE_URL));
    }

    #[test]
    fn account_key_prefix_is_refused() {
        let err = toml::from_str::<Format>(
            r#"type = "bech32"
               account_key_prefix = "cosmospub"
               consensus_key_prefix = "cosmosvalconspub""#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("account_key_prefix"), "{err}");
    }
}

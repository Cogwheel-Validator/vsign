//! Chain-specific key configuration

use cometbft::CometbftKey;
use serde::{Deserialize, Serialize};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

/// Protobuf [`Any`] type URL for Ed25519 public keys
const ED25519_TYPE_URL: &str = "/cosmos.crypto.ed25519.PubKey";

/// Protobuf [`Any`] type URL for secp256k1 public keys
const SECP256K1_TYPE_URL: &str = "/cosmos.crypto.secp256k1.PubKey";

/// Options for how keys for this chain are represented
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type")]
pub enum Format {
    /// Use the Bech32 serialization format with the given key prefixes
    #[serde(rename = "bech32")]
    Bech32 {
        /// Prefix to use for Account keys
        account_key_prefix: String,

        /// Prefix to use for Consensus keys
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
    /// Serialize a `CometbftKey` according to chain-specific rules
    pub fn serialize(&self, public_key: CometbftKey) -> String {
        match self {
            Format::Bech32 {
                account_key_prefix,
                consensus_key_prefix,
            } => match public_key {
                CometbftKey::AccountKey(pk) => {
                    let hrp = bech32::Hrp::parse(account_key_prefix)
                        .expect("invalid bech32 account key prefix");
                    bech32::encode::<bech32::Bech32>(
                        hrp,
                        cometbft::account::Id::from(pk).as_bytes(),
                    )
                    .expect("bech32 encoding error")
                }
                CometbftKey::ConsensusKey(pk) => pk.to_bech32(consensus_key_prefix),
            },
            Format::CosmosJson => {
                let pk = match public_key {
                    CometbftKey::AccountKey(pk) => PublicKeyJson::from(&pk),
                    CometbftKey::ConsensusKey(pk) => PublicKeyJson::from(&pk),
                };
                serde_json::to_string(&pk).expect("JSON serialization error")
            }
            Format::Hex => match public_key {
                CometbftKey::AccountKey(pk) => pk.to_hex(),
                CometbftKey::ConsensusKey(pk) => pk.to_hex(),
            },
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

impl From<&cometbft::PublicKey> for PublicKeyJson {
    fn from(public_key: &cometbft::PublicKey) -> PublicKeyJson {
        let type_url = match public_key {
            cometbft::PublicKey::Ed25519(_) => ED25519_TYPE_URL,
            cometbft::PublicKey::Secp256k1(_) => SECP256K1_TYPE_URL,
            // `cometbft::PublicKey` is `non_exhaustive`
            _ => unreachable!("unknown pubic key type"),
        }
        .to_owned();

        let key = BASE64.encode(public_key.to_bytes());
        PublicKeyJson { type_url, key }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32_account_keys_round_trip() {
        let signing = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let public_key =
            cometbft::PublicKey::from_raw_secp256k1(&signing.verifying_key().to_sec1_bytes())
                .unwrap();
        let format = Format::Bech32 {
            account_key_prefix: "cosmos".to_owned(),
            consensus_key_prefix: "cosmosvalconspub".to_owned(),
        };

        let encoded = format.serialize(CometbftKey::AccountKey(public_key));
        let (hrp, data) = bech32::decode(&encoded).unwrap();

        assert!(encoded.starts_with("cosmos1"), "{encoded}");
        assert_eq!(hrp.as_str(), "cosmos");
        assert_eq!(data, cometbft::account::Id::from(public_key).as_bytes());
    }
}

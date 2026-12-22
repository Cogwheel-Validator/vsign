//! How a chain's consensus key is shown (logs and `init` output)

use super::ConsensusPublicKey;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};

/// Protobuf [`Any`] type URL for Ed25519 public keys
const ED25519_TYPE_URL: &str = "/cosmos.crypto.ed25519.PubKey";

/// Protobuf [`Any`] type URL for ML-DSA-65 public keys (Cosmos SDK 0.55)
const ML_DSA_65_TYPE_URL: &str = "/cosmos.crypto.mldsa65.PubKey";

/// Amino type URL tm2 (gno.land) gives Ed25519 public keys
const GNO_ED25519_TYPE_URL: &str = "/tm.PubKeyEd25519";

/// Bech32 prefix of gno.land public keys
pub const GNO_PUBKEY_PREFIX: &str = "gpub";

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

    /// gno.land's `gpub1…` string: Bech32 over the key's amino `Any`, as `gnoland` logs it and
    /// the valoper realm takes it. `bech32` with a `gpub` prefix is a different string, which
    /// gno.land rejects.
    #[serde(rename = "gno")]
    Gno,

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
            (Format::Gno, ConsensusPublicKey::Ed25519(bytes)) => gno_bech32(bytes),
            // Bech32 has no encoding for a 1952-byte key: fall back to the Cosmos JSON form
            (Format::Bech32 { .. } | Format::CosmosJson | Format::Gno, key) => {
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

impl Format {
    /// A reason to doubt this format, for a warning when the chain is loaded
    pub fn warning(&self) -> Option<String> {
        match self {
            Format::Bech32 {
                consensus_key_prefix,
            } if consensus_key_prefix == GNO_PUBKEY_PREFIX => Some(format!(
                "key_format `bech32` with prefix `{GNO_PUBKEY_PREFIX}` prints a key gno.land \
                 rejects: use key_format = {{ type = \"gno\" }} for the string gnoland logs and \
                 the valoper realm accepts"
            )),
            _ => None,
        }
    }
}

/// gno.land's Bech32 form of an Ed25519 key: `gpub` over the protobuf encoding of the amino
/// `Any { type_url: "/tm.PubKeyEd25519", value: PubKeyEd25519 { key } }`.
///
/// The result is 99 characters, past BIP-173's 90-character limit; gno.land doesn't enforce it.
fn gno_bech32(key: &[u8; 32]) -> String {
    // value = field 1 (bytes): the 32-byte key
    let mut value = vec![0x0a, 32];
    value.extend_from_slice(key);

    // Any = field 1 (string): type URL, field 2 (bytes): value
    let mut any = vec![0x0a, GNO_ED25519_TYPE_URL.len() as u8];
    any.extend_from_slice(GNO_ED25519_TYPE_URL.as_bytes());
    any.extend_from_slice(&[0x12, value.len() as u8]);
    any.extend_from_slice(&value);

    let hrp = bech32::Hrp::parse(GNO_PUBKEY_PREFIX).expect("valid prefix");
    bech32::encode::<bech32::Bech32>(hrp, &any).expect("within Bech32's length limit")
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
    fn gno_format_matches_tm2() {
        // RFC 8032 test 1; expected strings from tm2 v1.8.1's crypto.PubKeyToBech32
        let key = ConsensusPublicKey::Ed25519([
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ]);
        let format: Format = toml::from_str(r#"type = "gno""#).unwrap();
        assert_eq!(
            format.serialize(&key),
            "gpub1pggj7ard9eg82cjtv4u52epjx56nzwgjyg9zp466nqqc9vg2kl25hlkne9jqwwswu9e08k4xyvj67qs6drmsw5g6lcghy9"
        );
        assert!(format.warning().is_none());

        // gno.land has no ML-DSA: fall back to JSON
        let mldsa = ConsensusPublicKey::MlDsa65(vec![7; 1952]);
        assert!(format.serialize(&mldsa).contains(ML_DSA_65_TYPE_URL));
    }

    #[test]
    fn bech32_with_the_gno_prefix_warns() {
        let format: Format = toml::from_str(
            r#"type = "bech32"
               consensus_key_prefix = "gpub""#,
        )
        .unwrap();
        assert!(format.warning().unwrap().contains(r#"type = "gno""#));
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

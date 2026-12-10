//! `PubKeyResponse` with CometBFT 0.39+'s `crypto.PublicKey`, which adds ML-DSA-65 (field 4).
//! The iq-cometbft protobuf types stop at field 3. Field numbers are the same as in
//! `tendermint/crypto/keys.proto` and `tendermint/privval/types.proto`.

use super::v1beta1::RemoteSignerError;

#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PublicKey {
    #[prost(oneof = "public_key::Sum", tags = "1, 2, 3, 4, 5")]
    pub sum: Option<public_key::Sum>,
}

pub mod public_key {
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Sum {
        #[prost(bytes, tag = "1")]
        Ed25519(Vec<u8>),
        #[prost(bytes, tag = "2")]
        Secp256k1(Vec<u8>),
        #[prost(bytes, tag = "3")]
        Bls12381(Vec<u8>),
        #[prost(bytes, tag = "4")]
        Mldsa65(Vec<u8>),
        #[prost(bytes, tag = "5")]
        Secp256k1eth(Vec<u8>),
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PubKeyResponse {
    #[prost(message, optional, tag = "1")]
    pub pub_key: Option<PublicKey>,
    #[prost(message, optional, tag = "2")]
    pub error: Option<RemoteSignerError>,
}

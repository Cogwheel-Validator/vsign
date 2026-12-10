//! Votes as CometBFT 0.38+ sends them to a remote signer (`tendermint.types.Vote`).
//!
//! The iq-cometbft `v1beta1::Vote` stops at field 8: a vote's extension (9) is dropped when a
//! request is decoded, and its extension signature (10) can't be returned. Its domain types
//! also only take 64-byte signatures, so an ML-DSA-65 signature (3309 bytes) has to go into
//! the response as plain bytes.

use super::v1beta1::RemoteSignerError;
use crate::proto::{google::protobuf::Timestamp, types::v1beta1 as types};

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Vote {
    #[prost(int32, tag = "1")]
    pub r#type: i32,
    #[prost(int64, tag = "2")]
    pub height: i64,
    #[prost(int32, tag = "3")]
    pub round: i32,
    #[prost(message, optional, tag = "4")]
    pub block_id: Option<types::BlockId>,
    #[prost(message, optional, tag = "5")]
    pub timestamp: Option<Timestamp>,
    #[prost(bytes = "vec", tag = "6")]
    pub validator_address: Vec<u8>,
    #[prost(int32, tag = "7")]
    pub validator_index: i32,
    #[prost(bytes = "vec", tag = "8")]
    pub signature: Vec<u8>,
    #[prost(bytes = "vec", tag = "9")]
    pub extension: Vec<u8>,
    #[prost(bytes = "vec", tag = "10")]
    pub extension_signature: Vec<u8>,
}

impl Vote {
    /// The fields iq-cometbft knows (all but the extension)
    pub fn to_v1beta1(&self) -> types::Vote {
        types::Vote {
            r#type: self.r#type,
            height: self.height,
            round: self.round,
            block_id: self.block_id.clone(),
            timestamp: self.timestamp,
            validator_address: self.validator_address.clone(),
            validator_index: self.validator_index,
            signature: self.signature.clone(),
        }
    }
}

impl From<types::Vote> for Vote {
    fn from(vote: types::Vote) -> Self {
        Vote {
            r#type: vote.r#type,
            height: vote.height,
            round: vote.round,
            block_id: vote.block_id,
            timestamp: vote.timestamp,
            validator_address: vote.validator_address,
            validator_index: vote.validator_index,
            signature: vote.signature,
            extension: vec![],
            extension_signature: vec![],
        }
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SignVoteRequest {
    #[prost(message, optional, tag = "1")]
    pub vote: Option<Vote>,
    #[prost(string, tag = "2")]
    pub chain_id: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SignedVoteResponse {
    #[prost(message, optional, tag = "1")]
    pub vote: Option<Vote>,
    #[prost(message, optional, tag = "2")]
    pub error: Option<RemoteSignerError>,
}

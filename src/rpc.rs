//! Remote Procedure Calls

// TODO: docs for everything
#![allow(missing_docs)]

use crate::{privval::ConsensusMsg, proto};
use cometbft::{Proposal, Vote, chain};

use crate::{
    connection::Connection,
    error::{Error, ErrorKind},
};

/// RPC requests to the KMS
#[derive(Debug)]
pub enum Request {
    /// Sign the given proposal
    SignProposal(Proposal),
    /// Sign the given vote
    SignVote((Vote, bool)), // skip_extension_signing
    SignRawBytes(proto::privval::celestia::SignRawBytesRequest),
    ShowPublicKey,
    PingRequest,
}

impl Request {
    /// Read a request from the given readable.
    pub fn read<C: Connection + ?Sized>(
        conn: &mut C,
        expected_chain_id: &chain::Id,
    ) -> Result<Self, Error> {
        let msg = conn.read_msg()?;

        let (req, chain_id) = match msg.sum {
            Some(proto::privval::message::Sum::SignVoteRequest(
                proto::privval::vote::SignVoteRequest {
                    vote: Some(vote),
                    chain_id,
                },
            )) => {
                let mut parsed: Vote = vote.to_v1beta1().try_into()?;
                // iq-cometbft's protobuf type has no extension field: carry it over here
                parsed.extension = vote.extension;
                (Request::SignVote((parsed, false)), chain_id)
            }
            Some(proto::privval::message::Sum::SignProposalRequest(
                proto::privval::v1beta1::SignProposalRequest {
                    proposal: Some(proposal),
                    chain_id,
                },
            )) => (Request::SignProposal(proposal.try_into()?), chain_id),
            Some(proto::privval::message::Sum::SignRawBytesRequest(req)) => {
                let chain_id = req.chain_id.clone();
                (Request::SignRawBytes(req), chain_id)
            }
            Some(proto::privval::message::Sum::PubKeyRequest(req)) => {
                (Request::ShowPublicKey, req.chain_id)
            }
            Some(proto::privval::message::Sum::PingRequest(_)) => {
                return Ok(Request::PingRequest);
            }
            other => fail!(
                ErrorKind::ProtocolError,
                "invalid RPC message: {}",
                describe_message(other.as_ref())
            ),
        };

        ensure!(
            expected_chain_id == &chain::Id::try_from(chain_id.as_str())?,
            ErrorKind::ChainIdError,
            "got unexpected chain ID: {} (expecting: {})",
            &chain_id,
            expected_chain_id
        );

        Ok(req)
    }

    /// Convert this request into a [`ConsensusMsg`].
    ///
    /// The expected `chain::Id` is used to validate the request.
    pub fn into_consensus_msg(self) -> Result<ConsensusMsg, Error> {
        match self {
            Self::SignProposal(proposal) => Ok(proposal.into()),
            Self::SignVote((vote, _)) => Ok(vote.into()),
            _ => fail!(
                ErrorKind::InvalidMessageError,
                "expected a consensus message type: {:?}",
                self
            ),
        }
    }
}

/// RPC responses from the KMS
#[derive(Debug)]
pub enum Response {
    SignedVote(proto::privval::vote::SignedVoteResponse),
    SignedProposal(proto::privval::v1beta1::SignedProposalResponse),
    SignedRawBytes(proto::privval::celestia::SignedRawBytesResponse),
    Ping(proto::privval::v1beta1::PingResponse),
    PublicKey(proto::privval::pubkey::PubKeyResponse),
}

impl Response {
    /// Convert into a `privval::Message` proto.
    pub fn to_proto(self) -> proto::privval::Message {
        let sum = match self {
            Response::SignedVote(resp) => proto::privval::message::Sum::SignedVoteResponse(resp),
            Response::SignedProposal(resp) => {
                proto::privval::message::Sum::SignedProposalResponse(resp)
            }
            Response::SignedRawBytes(resp) => {
                proto::privval::message::Sum::SignedRawBytesResponse(resp)
            }
            Response::Ping(resp) => proto::privval::message::Sum::PingResponse(resp),
            Response::PublicKey(resp) => proto::privval::message::Sum::PubKeyResponse(resp),
        };

        proto::privval::Message { sum: Some(sum) }
    }

    /// Construct an error response for a given [`ConsensusMsg`].
    pub fn error(msg: ConsensusMsg, error: proto::privval::v1beta1::RemoteSignerError) -> Response {
        match msg {
            ConsensusMsg::Proposal(_) => {
                Response::SignedProposal(proto::privval::v1beta1::SignedProposalResponse {
                    proposal: None,
                    error: Some(error),
                })
            }
            ConsensusMsg::Vote(_) => {
                Response::SignedVote(proto::privval::vote::SignedVoteResponse {
                    vote: None,
                    error: Some(error),
                })
            }
        }
    }
}

impl Response {
    /// The signed message for the validator. Signatures go in as bytes: iq-cometbft's own
    /// types only hold 64-byte signatures, and its protobuf vote has no extension fields.
    pub fn signed(
        msg: ConsensusMsg,
        signature: Vec<u8>,
        extension_signature: Option<Vec<u8>>,
    ) -> Response {
        match msg {
            ConsensusMsg::Proposal(proposal) => {
                let mut proposal: proto::types::v1beta1::Proposal = proposal.into();
                proposal.signature = signature;
                Response::SignedProposal(proto::privval::v1beta1::SignedProposalResponse {
                    proposal: Some(proposal),
                    error: None,
                })
            }
            ConsensusMsg::Vote(vote) => {
                let extension = vote.extension.clone();
                let mut vote =
                    proto::privval::vote::Vote::from(proto::types::v1beta1::Vote::from(vote));
                vote.signature = signature;
                if let Some(extension_signature) = extension_signature {
                    vote.extension = extension;
                    vote.extension_signature = extension_signature;
                }
                Response::SignedVote(proto::privval::vote::SignedVoteResponse {
                    vote: Some(vote),
                    error: None,
                })
            }
        }
    }
}

/// Name a privval message for logs and errors.
///
/// Only the type: the payload comes from the peer, and pasting it into logs would let the peer
/// fill them with whatever it sends.
fn describe_message(sum: Option<&proto::privval::message::Sum>) -> &'static str {
    use proto::privval::message::Sum;

    match sum {
        None => "empty message",
        Some(Sum::PubKeyRequest(_)) => "PubKeyRequest",
        Some(Sum::PubKeyResponse(_)) => "PubKeyResponse",
        Some(Sum::SignVoteRequest(_)) => "SignVoteRequest without a vote",
        Some(Sum::SignedVoteResponse(_)) => "SignedVoteResponse",
        Some(Sum::SignProposalRequest(_)) => "SignProposalRequest without a proposal",
        Some(Sum::SignedProposalResponse(_)) => "SignedProposalResponse",
        Some(Sum::PingRequest(_)) => "PingRequest",
        Some(Sum::PingResponse(_)) => "PingResponse",
        Some(Sum::SignRawBytesRequest(_)) => "SignRawBytesRequest",
        Some(Sum::SignedRawBytesResponse(_)) => "SignedRawBytesResponse",
    }
}

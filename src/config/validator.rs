//! Validator configuration

use cometbft::chain;
use cometbft_config::net;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Validator configuration
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorConfig {
    /// Address of the validator (`tcp://` or `unix://`)
    pub addr: net::Address,

    /// Chain ID of the Tendermint network this validator is part of
    pub chain_id: chain::Id,

    /// Automatically reconnect on error? (default: true)
    #[serde(default = "reconnect_default")]
    pub reconnect: bool,

    /// Read and write timeout in seconds; `0` turns it off.
    ///
    /// A `tcp://` connection defaults to 10 s, and connecting is always bounded by this (10 s
    /// when unset or 0). A `unix://` socket has no timeout unless one is set.
    pub timeout: Option<u16>,

    /// Path to our Ed25519 identity key (if applicable)
    pub secret_key: Option<PathBuf>,

    /// Accept a `tcp://` address without a peer ID (default: false).
    ///
    /// Stock CometBFT makes a new privval listener key every time the node starts, so its
    /// peer ID can't be pinned. Without one, vsign signs for whoever answers on that address
    /// (the double-sign checks still apply). Prefer a `unix://` socket; otherwise use this
    /// only on a network nobody else can reach.
    #[serde(default)]
    pub allow_unverified_peer: bool,

    /// Height at which to stop signing
    pub max_height: Option<cometbft::block::Height>,

    /// Deprecated: legacy protocol version number. Must be v0.34 if present.
    // TODO(tarcieri): remove this completely? Here for backwards compatibility.
    pub protocol_version: Option<ProtocolVersion>,
}

/// Protocol version (based on the Tendermint version)
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
pub enum ProtocolVersion {
    /// Tendermint v0.38
    #[default]
    #[serde(rename = "v0.38")]
    V0_38,

    /// Legacy: Tendermint v0.34
    #[serde(rename = "v0.34")]
    V0_34,
}

/// Default value for the `ValidatorConfig` reconnect field
fn reconnect_default() -> bool {
    true
}

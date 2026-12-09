//! vsign: CometBFT key management with the OpenBao signer plugin

#![deny(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms, unused_qualifications)]

#[cfg(not(any(feature = "softsign", feature = "openbao")))]
compile_error!(
    "please enable one of the following backends with cargo's --features argument: \
     softsign or openbao (e.g. --features=openbao)"
);

#[macro_use]
mod macros;

pub mod chain;
pub mod client;
pub mod commands;
pub mod config;
pub mod connection;
pub mod error;
pub mod harden;
pub mod key_utils;
pub mod keyring;
pub mod prelude;
pub mod privval;
pub mod proto;
pub mod rpc;
pub mod session;
pub mod terminal;

// Map type used within this application
use std::collections::BTreeMap as Map;

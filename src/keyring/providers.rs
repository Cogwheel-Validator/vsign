//! Signature providers (i.e. backends/plugins)

pub mod openbao;

use std::fmt::{self, Display};

/// Enumeration of signing key providers
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
pub enum SigningProvider {
    /// vsign signer plugin for OpenBao
    OpenBao,
}

impl Display for SigningProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SigningProvider::OpenBao => write!(f, "openbao"),
        }
    }
}

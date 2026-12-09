//! Signature providers (i.e. backends/plugins)

#[cfg(feature = "softsign")]
pub mod softsign;

#[cfg(feature = "openbao")]
pub mod openbao;

use std::fmt::{self, Display};

/// Enumeration of signing key providers
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
pub enum SigningProvider {
    /// Software signer (not intended for production use)
    #[cfg(feature = "softsign")]
    SoftSign,

    /// vsign signer plugin for OpenBao
    #[cfg(feature = "openbao")]
    OpenBao,
}

impl Display for SigningProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "softsign")]
            SigningProvider::SoftSign => write!(f, "softsign"),

            #[cfg(feature = "openbao")]
            SigningProvider::OpenBao => write!(f, "openbao"),
        }
    }
}

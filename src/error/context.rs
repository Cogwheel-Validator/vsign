//! Error context: an error kind plus an optional source

use std::fmt::{self, Debug, Display};

/// Boxed error with `Send` and `Sync`
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// An error of a given kind, optionally caused by another error
#[derive(Debug)]
pub struct Context<Kind> {
    kind: Kind,
    source: Option<BoxError>,
}

impl<Kind> Context<Kind> {
    /// Create a new error context
    pub fn new(kind: Kind, source: Option<BoxError>) -> Self {
        Context { kind, source }
    }

    /// Kind of the error
    pub fn kind(&self) -> &Kind {
        &self.kind
    }
}

impl<Kind: Display> Display for Context<Kind> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)?;

        if let Some(source) = &self.source {
            write!(f, ": {source}")?;
        }

        Ok(())
    }
}

impl<Kind> From<Kind> for Context<Kind> {
    fn from(kind: Kind) -> Self {
        Self::new(kind, None)
    }
}

impl<Kind: Debug + Display> std::error::Error for Context<Kind> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source.as_ref() as &(dyn std::error::Error + 'static))
    }
}

/// A plain error message, used as the source of errors made with `format_err!`
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message(String);

impl Message {
    /// Create a new message
    pub fn new(msg: impl ToString) -> Self {
        Message(msg.to_string())
    }
}

impl Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Message {}

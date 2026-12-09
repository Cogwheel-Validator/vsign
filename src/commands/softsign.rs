//! `tmkms softsign` CLI (sub)commands

mod import;
mod keygen;

use self::{import::ImportCommand, keygen::KeygenCommand};
use crate::prelude::*;
use clap::Subcommand;

/// The `softsign` subcommand
#[derive(Debug, Subcommand)]
pub enum SoftsignCommand {
    /// generate a software signing key
    Keygen(KeygenCommand),

    /// convert existing private key to base64 format
    Import(ImportCommand),
}

impl Runnable for SoftsignCommand {
    fn run(&self) {
        match self {
            SoftsignCommand::Keygen(cmd) => cmd.run(),
            SoftsignCommand::Import(cmd) => cmd.run(),
        }
    }
}

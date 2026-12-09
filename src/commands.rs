//! Subcommands of the `tmkms` command-line application

pub mod init;
#[cfg(feature = "openbao")]
pub mod signer;
#[cfg(feature = "softsign")]
pub mod softsign;
pub mod start;
pub mod version;

#[cfg(feature = "softsign")]
pub use self::softsign::SoftsignCommand;

#[cfg(feature = "openbao")]
pub use self::signer::SignerCommand;

pub use self::{init::InitCommand, start::StartCommand, version::VersionCommand};

use crate::config::{CONFIG_ENV_VAR, CONFIG_FILE_NAME, KmsConfig};
use abscissa_core::{Command, Configurable, Runnable};
use clap::Parser;
use std::{env, path::PathBuf};

/// Subcommands of the KMS command-line application
#[derive(Command, Debug, Parser, Runnable)]
pub enum KmsCommand {
    /// initialize KMS configuration
    Init(InitCommand),

    /// subcommands for software signer
    #[cfg(feature = "softsign")]
    #[clap(subcommand)]
    Softsign(SoftsignCommand),

    /// subcommands for the OpenBao signer plugin
    #[cfg(feature = "openbao")]
    #[clap(subcommand)]
    Signer(SignerCommand),

    /// start the KMS application"
    Start(StartCommand),

    /// display the version
    Version(VersionCommand),
}

impl KmsCommand {
    /// Are we configured for verbose logging?
    pub fn verbose(&self) -> bool {
        match self {
            KmsCommand::Start(run) => run.verbose,
            _ => false,
        }
    }
}

impl Configurable<KmsConfig> for KmsCommand {
    /// Get the path to the configuration file, either from selected subcommand
    /// or the default
    fn config_path(&self) -> Option<PathBuf> {
        let config = match self {
            KmsCommand::Start(start) => start.config.as_ref(),
            #[cfg(feature = "openbao")]
            KmsCommand::Signer(SignerCommand::Adopt(adopt)) => adopt.config.as_ref(),
            _ => return None,
        };

        let path = config
            .cloned()
            .or_else(|| env::var(CONFIG_ENV_VAR).ok().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(CONFIG_FILE_NAME));

        Some(path)
    }
}

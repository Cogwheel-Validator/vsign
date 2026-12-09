//! Subcommands of the `vsignd` command-line application

pub mod init;
#[cfg(feature = "openbao")]
pub mod signer;
#[cfg(feature = "softsign")]
pub mod softsign;
pub mod start;
pub mod state;
pub mod version;

#[cfg(feature = "softsign")]
pub use self::softsign::SoftsignCommand;

#[cfg(feature = "openbao")]
pub use self::signer::SignerCommand;

pub use self::{
    init::InitCommand, start::StartCommand, state::StateCommand, version::VersionCommand,
};

use crate::config::{CONFIG_ENV_VAR, CONFIG_FILE_NAME, KmsConfig};
use clap::Parser;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process,
};

/// A command that can be run. Errors are reported by the command itself, which then exits
/// the process with a non-zero status.
pub trait Runnable {
    /// Run the command
    fn run(&self);
}

/// Subcommands of the KMS command-line application
#[derive(Debug, Parser)]
#[command(name = "vsignd", version, about)]
pub enum KmsCommand {
    /// initialize KMS configuration
    Init(InitCommand),

    /// subcommands for software signer
    #[cfg(feature = "softsign")]
    #[command(subcommand)]
    Softsign(SoftsignCommand),

    /// subcommands for the OpenBao signer plugin
    #[cfg(feature = "openbao")]
    #[command(subcommand)]
    Signer(SignerCommand),

    /// start the KMS application
    Start(StartCommand),

    /// create, raise or show the local double-sign state
    #[command(subcommand)]
    State(StateCommand),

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

impl Runnable for KmsCommand {
    fn run(&self) {
        match self {
            KmsCommand::Init(cmd) => cmd.run(),
            #[cfg(feature = "softsign")]
            KmsCommand::Softsign(cmd) => cmd.run(),
            #[cfg(feature = "openbao")]
            KmsCommand::Signer(cmd) => cmd.run(),
            KmsCommand::Start(cmd) => cmd.run(),
            KmsCommand::State(cmd) => cmd.run(),
            KmsCommand::Version(cmd) => cmd.run(),
        }
    }
}

/// Load the configuration file: the one given with `-c`, else the one named by
/// `VSIGN_CONFIG_FILE`, else `vsign.toml` in the current directory.
///
/// Exits the process with an error message if it can't be read or parsed.
pub fn load_config(path: Option<&PathBuf>) -> KmsConfig {
    let path = path
        .cloned()
        .or_else(|| env::var(CONFIG_ENV_VAR).ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(CONFIG_FILE_NAME));

    let config = fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|toml| KmsConfig::parse_toml(&toml));

    let mut config = config.unwrap_or_else(|e| {
        status_err!("can't load configuration `{}`: {}", path.display(), e);
        process::exit(1);
    });

    // Relative paths are relative to the configuration file, never the working directory
    let base = path.parent().unwrap_or(Path::new(""));
    for chain in &mut config.chain {
        if chain.state_file.is_relative() {
            chain.state_file = base.join(&chain.state_file);
        }
    }

    config
}

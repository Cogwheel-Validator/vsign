//! `signer` subcommands: the vsign signer plugin for OpenBao

use crate::{
    chain,
    keyring::providers::openbao::signer::{AdoptMode, set_adopt_mode},
    prelude::*,
};
use clap::{Parser, Subcommand};
use std::{path::PathBuf, process};

/// The `signer` command
#[derive(Debug, Subcommand)]
pub enum SignerCommand {
    /// record the signer plugin's current state as the local starting point
    Adopt(AdoptCommand),
}

impl Runnable for SignerCommand {
    fn run(&self) {
        match self {
            SignerCommand::Adopt(cmd) => cmd.run(),
        }
    }
}

/// The `signer adopt` command
///
/// vsign only starts when the signer state in its local state file matches the plugin. This
/// command writes the plugin's current state there: on a new host, after a failover, or after
/// an admin re-created the plugin's state or moved its floor.
#[derive(Debug, Default, Parser)]
pub struct AdoptCommand {
    /// path to vsign.toml
    #[arg(short = 'c', long = "config")]
    pub config: Option<PathBuf>,

    /// also adopt when the plugin's state was re-created or its floor was moved
    #[arg(long = "accept-new-generation")]
    pub accept_new_generation: bool,
}

impl Runnable for AdoptCommand {
    fn run(&self) {
        set_adopt_mode(if self.accept_new_generation {
            AdoptMode::AdoptNewGeneration
        } else {
            AdoptMode::Adopt
        });

        // Loading the configuration takes the state file locks (so this fails while vsign
        // is running) and reads the plugin's state for every signer plugin key.
        chain::load_config(&crate::commands::load_config(self.config.as_ref())).unwrap_or_else(
            |e| {
                status_err!("{}", e);
                process::exit(1);
            },
        );

        status_ok!(
            "Adopted",
            "the signer plugin state is recorded in the local state files"
        );
    }
}

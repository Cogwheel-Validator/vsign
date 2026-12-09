//! `state` subcommands: create and inspect the local double-sign state files

use crate::{chain::State, commands::load_config, config::chain::ChainConfig, prelude::*};
use clap::{Args, Subcommand};
use std::{fs, path::PathBuf, process};

/// The `state` command
#[derive(Debug, Subcommand)]
pub enum StateCommand {
    /// create the state file of a chain, starting its signing history at a height
    Init(HeightArgs),

    /// raise the last signed height, e.g. after an outage longer than `max_height_jump`
    RaiseHeight(HeightArgs),

    /// print the state file of a chain (works while vsignd is running)
    Show(ChainArgs),
}

/// Selects a chain from the configuration file
#[derive(Debug, Args)]
pub struct ChainArgs {
    /// path to vsign.toml
    #[arg(short = 'c', long = "config")]
    pub config: Option<PathBuf>,

    /// chain whose state file to use
    #[arg(long = "chain-id")]
    pub chain_id: String,
}

/// A chain and a height
#[derive(Debug, Args)]
pub struct HeightArgs {
    #[command(flatten)]
    chain: ChainArgs,

    /// first height that may be signed: the chain's latest height + 1 is the safe choice
    #[arg(long = "height")]
    pub height: u64,
}

impl ChainArgs {
    /// The chain's configuration; exits if it isn't configured
    fn chain_config(&self) -> ChainConfig {
        let config = load_config(self.config.as_ref());

        config
            .chain
            .into_iter()
            .find(|chain| chain.id.as_str() == self.chain_id)
            .unwrap_or_else(|| {
                status_err!("chain `{}` is not in the configuration", self.chain_id);
                process::exit(1);
            })
    }
}

impl Runnable for StateCommand {
    fn run(&self) {
        let result = match self {
            StateCommand::Init(args) => {
                let chain = args.chain.chain_config();
                State::create(&chain.state_file, &chain.id, args.height).map(|_| {
                    status_ok!(
                        "Created",
                        "{} for {}, first signable height {}",
                        chain.state_file.display(),
                        chain.id,
                        args.height
                    )
                })
            }
            StateCommand::RaiseHeight(args) => {
                let chain = args.chain.chain_config();
                State::open(&chain.state_file, &chain.id)
                    .and_then(|mut state| state.raise_height(args.height))
                    .map(|_| {
                        status_ok!(
                            "Raised",
                            "{} to height {}",
                            chain.state_file.display(),
                            args.height
                        )
                    })
            }
            StateCommand::Show(args) => {
                let chain = args.chain_config();
                match fs::read_to_string(&chain.state_file) {
                    Ok(json) => {
                        println!("{}", json.trim());
                        Ok(())
                    }
                    Err(e) => {
                        status_err!("can't read {}: {}", chain.state_file.display(), e);
                        process::exit(1);
                    }
                }
            }
        };

        if let Err(e) = result {
            status_err!("{}", e);
            process::exit(1);
        }
    }
}

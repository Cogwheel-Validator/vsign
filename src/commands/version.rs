//! Provide the version

use crate::prelude::*;
use clap::Parser;
use std::{option_env, process};

/// The `version` command
#[derive(Debug, Default, Parser)]
pub struct VersionCommand {}

impl Runnable for VersionCommand {
    /// Run the KMS
    fn run(&self) {
        println!("{}", option_env!("CARGO_PKG_VERSION").unwrap_or("unknown"));
        process::exit(0);
    }
}

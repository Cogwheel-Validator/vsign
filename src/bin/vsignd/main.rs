//! Main entry point for the `vsignd` executable

use clap::Parser;
use vsign::{commands::KmsCommand, prelude::*, terminal};

fn main() {
    let command = KmsCommand::parse();
    terminal::init_logging(command.verbose());
    command.run();
}

//! Status output for command-line users, and logging setup

use std::{
    fmt::Display,
    io::{self, IsTerminal, Write},
};
use tracing_subscriber::EnvFilter;

/// Color of a status line
#[derive(Clone, Copy, Debug)]
pub enum Style {
    /// Success: green
    Ok,
    /// Warning: yellow
    Warn,
    /// Error: red
    Err,
}

impl Style {
    fn ansi(self) -> &'static str {
        match self {
            Style::Ok => "\x1b[1;32m",
            Style::Warn => "\x1b[1;33m",
            Style::Err => "\x1b[1;31m",
        }
    }
}

/// Print `status message` to stderr. Success statuses are right-aligned to 12 columns.
pub fn status(style: Style, status: &str, msg: &dyn Display) {
    let status = match style {
        Style::Ok => format!("{status:>12}"),
        _ => status.to_owned(),
    };
    print(style, &status, msg);
}

/// Print `attr: message` to stderr
pub fn attr(style: Style, attr: &str, msg: &dyn Display) {
    print(style, &format!("{attr:>12}:"), msg);
}

fn print(style: Style, label: &str, msg: &dyn Display) {
    let mut stderr = io::stderr().lock();
    // A failed write to stderr has nowhere else to be reported
    let _ = if io::stderr().is_terminal() {
        writeln!(stderr, "{}{label}\x1b[0m {msg}", style.ansi())
    } else {
        writeln!(stderr, "{label} {msg}")
    };
}

/// Send log output to stderr. `RUST_LOG` overrides the level, which is `info`, or `debug` with
/// `verbose`.
pub fn init_logging(verbose: bool) {
    let default = if verbose { "debug" } else { "info" };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal())
        .init();
}

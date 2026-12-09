//! State hook support: obtain `ConsensusState` from an external source

use crate::{
    config::chain::HookConfig,
    error::{Error, ErrorKind::HookError},
};
use cometbft::block;
use serde::Deserialize;
use std::{
    io::Read,
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;

/// Default timeout to use when a user one is unspecified
const DEFAULT_TIMEOUT_SECS: u64 = 5;

/// Sanity limit on how far the block height from the hook can diverge from the
/// last known state
pub const BLOCK_HEIGHT_SANITY_LIMIT: u64 = 9000;

/// Run the given hook command to obtain the last signing state
pub fn run(config: &HookConfig) -> Result<Output, Error> {
    let Some((program, args)) = config.cmd.split_first() else {
        fail!(HookError, "`state_hook.cmd` is empty");
    };

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let timeout = Duration::from_secs(config.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));

    match child.wait_timeout(timeout)? {
        Some(status) => {
            if status.success() {
                let mut stdout = String::new();
                child
                    .stdout
                    .take()
                    .ok_or_else(|| format_err!(HookError, "couldn't consume stdout from child"))?
                    .read_to_string(&mut stdout)?;
                serde_json::from_str(&stdout).map_err(|e| {
                    format_err!(
                        HookError,
                        "can't parse hook output `{}`: {}",
                        stdout.trim(),
                        e
                    )
                    .into()
                })
            } else {
                fail!(HookError, "subcommand returned status {:?}", status.code())
            }
        }
        None => {
            // timeout
            child.kill()?;
            child.wait()?;
            fail!(HookError, "subcommand timed out after {:?}", timeout)
        }
    }
}

/// JSON output from the hook command (parsed with serde)
#[derive(Debug, Deserialize)]
pub struct Output {
    /// Latest block height
    pub latest_block_height: block::Height,
}

#[cfg(test)]
mod tests {
    use crate::config::chain::HookConfig;

    fn hook(cmd: &[&str]) -> HookConfig {
        HookConfig {
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            timeout_secs: Some(2),
            fail_closed: true,
        }
    }

    #[test]
    fn reads_the_height_from_the_hook() {
        let output = super::run(&hook(&["echo", r#"{"latest_block_height":"1000"}"#])).unwrap();
        assert_eq!(output.latest_block_height.value(), 1000);
    }

    #[test]
    fn reports_failures() {
        assert!(super::run(&hook(&["false"])).is_err());
        assert!(super::run(&hook(&["echo", "not json"])).is_err());
        assert!(super::run(&hook(&[])).is_err());
        let err = super::run(&hook(&["sleep", "5"])).err().unwrap();
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[test]
    fn config_takes_plain_strings_and_fails_closed_by_default() {
        let config: HookConfig = toml::from_str(r#"cmd = ["echo", "x"]"#).unwrap();
        assert_eq!(config.cmd, ["echo", "x"]);
        assert!(config.fail_closed);
    }
}

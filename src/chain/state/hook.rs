//! State hook support: obtain `ConsensusState` from an external source

use crate::{
    config::chain::HookConfig,
    error::{Error, ErrorKind::HookError},
};
use cometbft::block;
use serde::Deserialize;
use std::{
    io::{self, Read},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use wait_timeout::ChildExt;

/// Default timeout to use when a user one is unspecified
const DEFAULT_TIMEOUT_SECS: u64 = 5;

/// Most hook output kept. The hook prints one small JSON object. Anything past this is drained
/// and thrown away, and the run fails.
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;

/// Sanity limit on how far the block height from the hook can diverge from the
/// last known state
pub const BLOCK_HEIGHT_SANITY_LIMIT: u64 = 9000;

/// Run the given hook command to obtain the last signing state.
///
/// Everything, including reading the output, is bounded by the hook's timeout.
pub fn run(config: &HookConfig) -> Result<Output, Error> {
    let Some((program, args)) = config.cmd.split_first() else {
        fail!(HookError, "`state_hook.cmd` is empty");
    };

    let timeout = Duration::from_secs(config.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));
    let deadline = Instant::now() + timeout;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format_err!(HookError, "can't start `{}`: {}", program, e))?;

    // Read the output while the hook runs: a hook that fills the pipe would otherwise block
    // until it is killed for running out of time.
    let Some(stdout) = child.stdout.take() else {
        stop(&mut child);
        fail!(HookError, "couldn't consume stdout from child");
    };
    let (sender, receiver) = mpsc::channel();
    let reader = thread::Builder::new()
        .name("state-hook-output".into())
        .spawn(move || {
            // The receiver may have given up already; nothing is left to tell then
            let _ = sender.send(read_capped(stdout));
        });
    if let Err(e) = reader {
        stop(&mut child);
        fail!(HookError, "can't start reading the hook's output: {}", e);
    }

    let Some(status) = child.wait_timeout(timeout)? else {
        stop(&mut child);
        fail!(HookError, "subcommand timed out after {:?}", timeout);
    };

    if !status.success() {
        fail!(HookError, "subcommand returned status {:?}", status.code());
    }

    // The hook has exited, but a process it started can still hold the pipe open
    let remaining = deadline.saturating_duration_since(Instant::now());
    let (stdout, truncated) = match receiver.recv_timeout(remaining) {
        Ok(result) => {
            result.map_err(|e| format_err!(HookError, "error reading the hook's output: {}", e))?
        }
        Err(_) => fail!(
            HookError,
            "the hook exited but its output was still open after {:?}: does it leave a \
             process running that holds stdout?",
            timeout
        ),
    };

    if truncated {
        fail!(
            HookError,
            "the hook printed more than {} bytes; it should print one JSON object",
            MAX_OUTPUT_BYTES
        );
    }

    let stdout = String::from_utf8_lossy(&stdout);
    serde_json::from_str(&stdout).map_err(|e| {
        format_err!(
            HookError,
            "can't parse hook output `{}`: {}",
            stdout.trim(),
            e
        )
        .into()
    })
}

/// Kill the hook and reap it. Errors are ignored: it may have exited already.
fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Read up to [`MAX_OUTPUT_BYTES`], then drain the rest so the writer never blocks.
/// Returns what was kept and whether anything was thrown away.
fn read_capped(mut reader: impl Read) -> io::Result<(Vec<u8>, bool)> {
    let mut kept = Vec::new();
    (&mut reader)
        .take(MAX_OUTPUT_BYTES)
        .read_to_end(&mut kept)?;
    let dropped = io::copy(&mut reader, &mut io::sink())?;
    Ok((kept, dropped > 0))
}

/// JSON output from the hook command (parsed with serde)
#[derive(Debug, Deserialize)]
pub struct Output {
    /// Latest block height
    pub latest_block_height: block::Height,
}

#[cfg(test)]
mod tests {
    use crate::{chain::state::tests::spawn_guard, config::chain::HookConfig};

    fn hook(cmd: &[&str]) -> HookConfig {
        HookConfig {
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            timeout_secs: Some(2),
            fail_closed: true,
        }
    }

    #[test]
    fn reads_the_height_from_the_hook() {
        let _guard = spawn_guard();
        let output = super::run(&hook(&["echo", r#"{"latest_block_height":"1000"}"#])).unwrap();
        assert_eq!(output.latest_block_height.value(), 1000);
    }

    #[test]
    fn reports_failures() {
        let _guard = spawn_guard();
        assert!(super::run(&hook(&["false"])).is_err());
        assert!(super::run(&hook(&["echo", "not json"])).is_err());
        assert!(super::run(&hook(&[])).is_err());
        let err = super::run(&hook(&["sleep", "5"])).err().unwrap();
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[test]
    fn drains_output_larger_than_the_pipe_buffer() {
        let _guard = spawn_guard();
        // Over the 64 KiB pipe buffer: reading only after exit would block until the timeout
        let script = r#"printf '%200000s' ''; echo '{"latest_block_height":"7"}'"#;
        let started = std::time::Instant::now();
        let output = super::run(&hook(&["sh", "-c", script])).unwrap();
        assert_eq!(output.latest_block_height.value(), 7);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn refuses_output_over_the_cap() {
        let _guard = spawn_guard();
        let script = "head -c 2000000 /dev/zero";
        let err = super::run(&hook(&["sh", "-c", script])).err().unwrap();
        assert!(err.to_string().contains("printed more than"), "{err}");
    }

    #[test]
    fn reading_output_is_bounded_by_the_timeout() {
        let _guard = spawn_guard();
        // The shell exits at once, but the background sleep keeps stdout open
        let script = r#"sleep 10 & echo '{"latest_block_height":"7"}'"#;
        let started = std::time::Instant::now();
        let err = super::run(&hook(&["sh", "-c", script])).err().unwrap();
        assert!(err.to_string().contains("still open"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn config_takes_plain_strings_and_fails_closed_by_default() {
        let _guard = spawn_guard();
        let config: HookConfig = toml::from_str(r#"cmd = ["echo", "x"]"#).unwrap();
        assert_eq!(config.cmd, ["echo", "x"]);
        assert!(config.fail_closed);
    }
}

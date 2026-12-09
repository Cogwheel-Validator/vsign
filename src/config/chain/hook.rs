use serde::Deserialize;

/// Configuration for a particular hook to invoke
#[derive(Default, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct HookConfig {
    /// Command (with arguments) to invoke
    pub cmd: Vec<String>,

    /// Timeout (in seconds) to wait when executing the command (default 5)
    pub timeout_secs: Option<u64>,

    /// Whether or not to fail open or closed if this command fails to execute.
    /// Failing closed (the default) will prevent the KMS from starting if this command fails.
    #[serde(default = "fail_closed_default")]
    pub fail_closed: bool,
}

fn fail_closed_default() -> bool {
    true
}

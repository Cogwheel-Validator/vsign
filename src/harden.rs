//! Process hardening: keep key material out of core dumps, swap and other processes' reach

use crate::prelude::*;
use rustix::{
    mm::{MlockAllFlags, mlockall},
    process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit},
};

/// Harden the current process. Run before any key is loaded.
///
/// Failing to disable core dumps or ptrace access is an error. Failing to lock memory is only
/// a warning, because it depends on `RLIMIT_MEMLOCK` (`LimitMEMLOCK=infinity` in systemd).
pub fn harden_process() -> Result<(), String> {
    // Not dumpable: no core dumps, and other processes of the same user can't ptrace us
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|e| format!("can't mark the process non-dumpable: {e}"))?;

    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|e| format!("can't disable core dumps: {e}"))?;

    // Keep memory out of swap
    if let Err(e) = mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE) {
        warn!(
            "can't lock memory ({}): key material may be swapped to disk. Raise RLIMIT_MEMLOCK \
             (e.g. `LimitMEMLOCK=infinity` in the systemd unit) to fix this",
            e
        );
    }

    Ok(())
}

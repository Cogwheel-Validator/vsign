//! Process hardening: keep key material out of core dumps, swap and other processes' reach

use crate::prelude::*;
use rustix::{
    mm::{MlockAllFlags, mlockall},
    process::{DumpableBehavior, Resource, Rlimit, getrlimit, set_dumpable_behavior, setrlimit},
    thread::{CapabilitySet, capabilities},
};

/// Harden the current process. Run before any key is loaded.
///
/// Failing to disable core dumps or ptrace access is an error. Not locking memory is only a
/// warning, because it depends on `RLIMIT_MEMLOCK` (`LimitMEMLOCK=infinity` in systemd).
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
    let has_ipc_lock = capabilities(None)
        .map(|caps| caps.effective.contains(CapabilitySet::IPC_LOCK))
        .unwrap_or(false);
    let result = match lock_obstacle(getrlimit(Resource::Memlock).current, has_ipc_lock) {
        Some(reason) => Err(reason),
        None => mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE).map_err(|e| e.to_string()),
    };
    if let Err(reason) = result {
        warn!(
            "not locking memory ({}): key material may be swapped to disk. Set RLIMIT_MEMLOCK \
             to unlimited (`LimitMEMLOCK=infinity` in the systemd unit) to fix this",
            reason
        );
    }

    Ok(())
}

/// Why locking all memory now could make a later allocation fail, if it could.
///
/// With `MCL_FUTURE` every new mapping is locked too, and one that would take the locked total
/// past `RLIMIT_MEMLOCK` fails: a lock that succeeds at startup can make the process run out of
/// memory later, in the middle of signing. Only an unlimited limit, or `CAP_IPC_LOCK` (which
/// ignores it), rules that out.
fn lock_obstacle(limit: Option<u64>, has_ipc_lock: bool) -> Option<String> {
    match limit {
        _ if has_ipc_lock => None,
        None => None,
        Some(bytes) => Some(format!(
            "RLIMIT_MEMLOCK is {bytes} bytes, and locking with a finite limit can make later \
             allocations fail"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::lock_obstacle;

    #[test]
    fn locks_only_when_the_limit_cannot_be_hit() {
        assert!(lock_obstacle(None, false).is_none());
        assert!(lock_obstacle(Some(8 << 20), true).is_none());
        let reason = lock_obstacle(Some(8 << 20), false).unwrap();
        assert!(reason.contains("8388608"), "{reason}");
    }
}

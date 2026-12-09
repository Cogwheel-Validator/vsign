//! Synchronized state tracking for Tendermint blockchain networks the KMS
//! interacts with.
//!
//! Double-signing protection is the primary purpose of this code (for now).

mod error;
pub mod hook;

pub use self::error::{StateError, StateErrorKind};

use crate::{
    error::{Error, ErrorKind::*},
    prelude::*,
};
use cometbft::consensus;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, prelude::*},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

/// The last state of the Vault/OpenBao signer plugin this vsign has seen for a chain.
///
/// The plugin is the authority on what was signed. This is the local high-water mark that lets
/// vsign notice when the plugin's state was re-created (`generation`) or went backwards (`seq`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignerMark {
    /// Changes whenever an admin re-creates the plugin's state or moves its floor
    pub generation: String,

    /// Number of messages the plugin has accepted for signing
    pub seq: u64,
}

/// Layout of the state file: the consensus state's own fields, plus the signer mark if there
/// is one. Without a mark the file is the same as it always was.
#[derive(Deserialize, Serialize)]
struct StateFile {
    #[serde(flatten)]
    consensus_state: consensus::State,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer: Option<SignerMark>,
}

/// State tracking for double signing prevention
pub struct State {
    consensus_state: consensus::State,
    signer_mark: Option<SignerMark>,
    state_file_path: PathBuf,
    /// Exclusive lock on `<state_file>.lock`, held for as long as this `State` lives so only
    /// one vsign process can use the state file. The kernel releases it when the process exits.
    _lock: File,
}

impl State {
    /// Path of the lock file for the given state file: the full file name plus `.lock`.
    fn lock_path(state_path: &Path) -> PathBuf {
        let mut lock_path = OsString::from(state_path.as_os_str());
        lock_path.push(".lock");
        PathBuf::from(lock_path)
    }

    /// Take an exclusive, non-blocking lock on the state file's lock file
    fn acquire_lock(state_path: &Path) -> Result<File, Error> {
        let lock_path = Self::lock_path(state_path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                format_err!(
                    IoError,
                    "error opening lock file {}: {}",
                    lock_path.display(),
                    e
                )
            })?;

        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => fail!(
                IoError,
                "failed to acquire lock on {}: another vsign is already using this state file",
                lock_path.display(),
            ),
            Err(TryLockError::Error(e)) => {
                fail!(IoError, "error locking {}: {}", lock_path.display(), e)
            }
        }
    }

    /// Load the state from the given path
    pub fn load_state<P>(path: P) -> Result<Self, Error>
    where
        P: AsRef<Path>,
    {
        // Lock before reading, so a second process fails before it looks at the state
        let lock = Self::acquire_lock(path.as_ref())?;

        match fs::read_to_string(path.as_ref()) {
            Ok(state_json) => {
                let file: StateFile = serde_json::from_str(&state_json).map_err(|e| {
                    format_err!(
                        ParseError,
                        "error parsing {}: {}",
                        path.as_ref().display(),
                        e
                    )
                })?;

                Ok(Self {
                    consensus_state: file.consensus_state,
                    signer_mark: file.signer,
                    state_file_path: path.as_ref().to_owned(),
                    _lock: lock,
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Self::write_initial_state(path.as_ref(), lock)
            }
            Err(e) => Err(Error::from(e)),
        }
    }

    /// Borrow the current consensus state
    pub fn consensus_state(&self) -> &consensus::State {
        &self.consensus_state
    }

    /// The last signer plugin state recorded for this chain, if any
    pub fn signer_mark(&self) -> Option<&SignerMark> {
        self.signer_mark.as_ref()
    }

    /// Record the signer plugin state and write it to disk
    pub fn set_signer_mark(&mut self, mark: SignerMark) -> Result<(), Error> {
        if self.signer_mark.as_ref() == Some(&mark) {
            return Ok(());
        }

        self.signer_mark = Some(mark);
        self.sync_to_disk().map_err(|e| {
            format_err!(
                IoError,
                "error writing state to {}: {}",
                self.state_file_path.display(),
                e
            )
            .into()
        })
    }

    /// Check and update the chain's height, round, and step
    // TODO(tarcieri): rewrite this logic to follow Tendermint spec and be clippy-friendly
    #[allow(clippy::comparison_chain)]
    pub fn update_consensus_state(
        &mut self,
        new_state: consensus::State,
    ) -> Result<(), StateError> {
        // TODO(tarcieri): rewrite this using `PartialOrd` impl on `consensus::State`
        if new_state.height < self.consensus_state.height {
            fail!(
                StateErrorKind::HeightRegression,
                "last height:{} new height:{}",
                self.consensus_state.height,
                new_state.height
            );
        } else if new_state.height == self.consensus_state.height {
            if new_state.round < self.consensus_state.round {
                fail!(
                    StateErrorKind::RoundRegression,
                    "round regression at height:{} last round:{} new round:{}",
                    new_state.height,
                    self.consensus_state.round,
                    new_state.round
                )
            } else if new_state.round == self.consensus_state.round {
                if new_state.step < self.consensus_state.step {
                    fail!(
                        StateErrorKind::StepRegression,
                        "round regression at height:{} round:{} last step:{} new step:{}",
                        new_state.height,
                        new_state.round,
                        self.consensus_state.step,
                        new_state.step
                    )
                }

                if new_state.block_id != self.consensus_state.block_id &&
                    // disallow voting for two different block IDs during different steps
                    ((new_state.block_id.is_some() && self.consensus_state.block_id.is_some()) ||
                    // disallow voting `<nil>` and for a block ID on the same step
                    (new_state.step == self.consensus_state.step))
                {
                    fail!(
                        StateErrorKind::DoubleSign,
                        "Attempting to sign a second proposal at height:{} round:{} step:{} old block id:{} new block {}",
                        new_state.height,
                        new_state.round,
                        new_state.step,
                        self.consensus_state.block_id_prefix(),
                        new_state.block_id_prefix()
                    );
                }
            }
        }

        self.consensus_state = new_state;

        self.sync_to_disk().map_err(|e| {
            format_err!(
                StateErrorKind::SyncError,
                "error writing state to {}: {}",
                self.state_file_path.display(),
                e
            )
        })?;
        Ok(())
    }

    /// Update the internal state from the output from a hook command
    pub fn update_from_hook_output(&mut self, output: hook::Output) -> Result<(), StateError> {
        let hook_height = output.latest_block_height.value();
        let last_height = self.consensus_state.height.value();

        if hook_height > last_height {
            let delta = hook_height - last_height;

            if delta < hook::BLOCK_HEIGHT_SANITY_LIMIT {
                let new_state = consensus::State {
                    height: output.latest_block_height,
                    ..Default::default()
                };
                self.consensus_state = new_state;

                info!("updated block height from hook: {}", hook_height);
            } else {
                warn!(
                    "hook block height more than sanity limit: {} (delta: {}, max: {})",
                    output.latest_block_height,
                    delta,
                    hook::BLOCK_HEIGHT_SANITY_LIMIT
                );
            }
        } else {
            warn!(
                "hook block height less than current? current: {}, hook: {}",
                last_height, hook_height
            );
        }

        Ok(())
    }

    /// Write the initial state to the given path on disk
    fn write_initial_state(path: &Path, lock: File) -> Result<Self, Error> {
        let consensus_state = consensus::State {
            height: 0u32.into(),
            ..Default::default()
        };

        let initial_state = Self {
            consensus_state,
            signer_mark: None,
            state_file_path: path.to_owned(),
            _lock: lock,
        };

        initial_state.sync_to_disk()?;

        Ok(initial_state)
    }

    /// Sync the current state to disk
    fn sync_to_disk(&self) -> io::Result<()> {
        debug!(
            "writing new consensus state to {}: {:?}",
            self.state_file_path.display(),
            &self.consensus_state
        );

        let json = serde_json::to_string(&StateFile {
            consensus_state: self.consensus_state.clone(),
            signer: self.signer_mark.clone(),
        })?;

        let state_file_dir = self.state_file_path.parent().unwrap_or_else(|| {
            panic!("state file cannot be root directory");
        });

        let mut state_file = NamedTempFile::new_in(state_file_dir)?;
        state_file.write_all(json.as_bytes())?;
        state_file.persist(&self.state_file_path)?;

        debug!(
            "successfully wrote new consensus state to {}",
            self.state_file_path.display(),
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cometbft::block;

    const EXAMPLE_BLOCK_ID: &str =
        "26C0A41F3243C6BCD7AD2DFF8A8D83A71D29D307B5326C227F734A1A512FE47D";

    const EXAMPLE_DOUBLE_SIGN_BLOCK_ID: &str =
        "2470A41F3243C6BCD7AD2DFF8A8D83A71D29D307B5326C227F734A1A512FE47D";

    /// Create a `State` with its own temporary directory, state file path and lock.
    ///
    /// Every test gets a separate directory, so tests don't share a lock and can run in
    /// parallel. The returned `TempDir` must outlive the `State`.
    fn test_state(consensus_state: consensus::State) -> (tempfile::TempDir, State) {
        let dir = tempfile::tempdir().unwrap();
        let state_file_path = dir.path().join("priv_validator_state.json");
        let lock = State::acquire_lock(&state_file_path).unwrap();

        let state = State {
            consensus_state,
            signer_mark: None,
            state_file_path,
            _lock: lock,
        };

        (dir, state)
    }

    /// Macro for compactly expressing a consensus state
    macro_rules! state {
        ($height:expr, $round:expr, $step:expr, $block_id:expr) => {
            consensus::State {
                height: block::Height::from($height as u32),
                round: block::Round::from($round as u16),
                step: $step,
                block_id: $block_id,
            }
        };
    }

    /// Macro for compactly representing `Some(block_id)`
    macro_rules! block_id {
        ($id:expr) => {
            Some($id.parse::<block::Id>().unwrap())
        };
    }

    /// Macro for creating a test for a successful state update
    macro_rules! successful_update_test {
        ($name:ident, $old_state:expr, $new_state:expr) => {
            #[test]
            fn $name() {
                let (_dir, mut state) = test_state($old_state);
                state.update_consensus_state($new_state).unwrap();
            }
        };
    }

    /// Macro for creating a test that expects double sign
    macro_rules! double_sign_test {
        ($name:ident, $old_state:expr, $new_state:expr) => {
            #[test]
            fn $name() {
                let (_dir, mut state) = test_state($old_state);
                let err = state
                    .update_consensus_state($new_state)
                    .expect_err("expected StateErrorKind::DoubleSign but succeeded");

                assert_eq!(err.kind(), StateErrorKind::DoubleSign)
            }
        };
    }

    successful_update_test!(
        height_update_with_nil_block_id_success,
        state!(1, 1, 0, None),
        state!(2, 0, 0, None)
    );

    successful_update_test!(
        step_update_with_nil_to_some_block_id_success,
        state!(1, 1, 1, None),
        state!(1, 1, 2, block_id!(EXAMPLE_BLOCK_ID))
    );

    successful_update_test!(
        round_update_with_different_block_id_success,
        state!(1, 1, 0, block_id!(EXAMPLE_BLOCK_ID)),
        state!(2, 0, 0, block_id!(EXAMPLE_DOUBLE_SIGN_BLOCK_ID))
    );

    successful_update_test!(
        round_update_with_block_id_and_nil_success,
        state!(1, 1, 0, block_id!(EXAMPLE_BLOCK_ID)),
        state!(2, 0, 0, None)
    );

    successful_update_test!(
        step_update_with_block_id_and_nil_success,
        state!(1, 0, 0, block_id!(EXAMPLE_BLOCK_ID)),
        state!(1, 0, 1, None)
    );

    double_sign_test!(
        step_update_with_different_block_id_double_sign,
        state!(1, 1, 0, block_id!(EXAMPLE_BLOCK_ID)),
        state!(1, 1, 1, block_id!(EXAMPLE_DOUBLE_SIGN_BLOCK_ID))
    );

    double_sign_test!(
        same_hrs_with_different_block_id_double_sign,
        state!(1, 1, 2, None),
        state!(1, 1, 2, block_id!(EXAMPLE_BLOCK_ID))
    );

    #[test]
    fn signer_mark_round_trips_and_old_files_still_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        // A state file written before signer marks existed
        fs::write(
            &path,
            r#"{"height":"7","round":"1","step":2,"block_id":{"hash":"","parts":{"total":0,"hash":""}}}"#,
        )
        .unwrap();

        let mut state = State::load_state(&path).unwrap();
        assert_eq!(state.consensus_state().height.value(), 7);
        assert_eq!(state.signer_mark(), None);

        // Without a mark, an update writes the same layout as before
        state.update_consensus_state(state!(8, 0, 0, None)).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("signer"));

        let mark = SignerMark {
            generation: "abc".to_owned(),
            seq: 42,
        };
        state.set_signer_mark(mark.clone()).unwrap();
        drop(state);

        let state = State::load_state(&path).unwrap();
        assert_eq!(state.consensus_state().height.value(), 8);
        assert_eq!(state.signer_mark(), Some(&mark));
    }

    #[test]
    fn lock_file_is_next_to_state_file() {
        assert_eq!(
            State::lock_path(Path::new("/var/lib/vsign/chain_priv_validator_state.json")),
            PathBuf::from("/var/lib/vsign/chain_priv_validator_state.json.lock")
        );
    }

    #[test]
    fn second_load_fails_while_locked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        let _first = State::load_state(&path).unwrap();
        let err = State::load_state(&path)
            .err()
            .expect("second load_state succeeded while the lock was held");

        assert!(
            err.to_string().contains("another vsign"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn lock_released_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        drop(State::load_state(&path).unwrap());
        State::load_state(&path).unwrap();
    }

    #[test]
    fn lock_survives_state_file_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        let mut first = State::load_state(&path).unwrap();
        // replaces the state file by rename, giving it a new inode
        first.update_consensus_state(state!(1, 0, 0, None)).unwrap();

        assert!(State::load_state(&path).is_err());
    }
}

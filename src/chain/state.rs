//! Synchronized state tracking for Tendermint blockchain networks the KMS
//! interacts with.
//!
//! Double-signing protection is the primary purpose of this code (for now).

mod error;
pub mod hook;

pub use self::error::{StateError, StateErrorKind};

use crate::{
    chain,
    error::{Error, ErrorKind::*},
    prelude::*,
};
use cometbft::{block, consensus};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, prelude::*},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

/// The last state of the OpenBao signer plugin this vsign has seen for a chain.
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

/// Layout of the state file: the consensus state's own fields (the same as CometBFT's
/// `priv_validator_state.json`), the chain it belongs to, and the signer mark if there is one.
#[derive(Deserialize, Serialize)]
struct StateFile {
    #[serde(flatten)]
    consensus_state: consensus::State,

    /// Missing in files written by CometBFT or older versions; added on the next write
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_id: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer: Option<SignerMark>,
}

/// State tracking for double signing prevention
pub struct State {
    consensus_state: consensus::State,
    chain_id: chain::Id,
    signer_mark: Option<SignerMark>,
    /// Refuse to sign more than this many heights above the last signed height
    max_height_jump: Option<u64>,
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

    /// Follow symlinks to the real state file. Writes replace the file by rename, which would
    /// replace a link instead of its target, and the lock has to be the same one for everybody
    /// who uses the file, whatever name they use for it.
    fn resolve_path(path: &Path) -> Result<PathBuf, Error> {
        match fs::canonicalize(path) {
            Ok(path) => Ok(path),
            // No file yet, or a dangling link: the caller reports it
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(path.to_owned()),
            Err(e) => fail!(IoError, "error resolving {}: {}", path.display(), e),
        }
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

    /// Open an existing state file for the given chain.
    ///
    /// A missing file is an error: starting from an empty state would forget what was signed
    /// before. Use [`State::create`] (`vsignd state init`) to start a new signing history.
    pub fn open(path: impl AsRef<Path>, chain_id: &chain::Id) -> Result<Self, Error> {
        let path = &Self::resolve_path(path.as_ref())?;

        // Lock before reading, so a second process fails before it looks at the state
        let lock = Self::acquire_lock(path)?;

        let state_json = match fs::read_to_string(path) {
            Ok(state_json) => state_json,
            Err(e) if e.kind() == io::ErrorKind::NotFound => fail!(
                IoError,
                "state file {} does not exist. vsign never starts from an empty signing \
                 history on its own: if this chain really has none here, create the file with \
                 `vsignd state init -c <config> --chain-id {} --height <chain height + 1>`",
                path.display(),
                chain_id
            ),
            Err(e) => fail!(IoError, "error reading {}: {}", path.display(), e),
        };

        let file: StateFile = serde_json::from_str(&state_json)
            .map_err(|e| format_err!(ParseError, "error parsing {}: {}", path.display(), e))?;

        match &file.chain_id {
            Some(id) if id != chain_id.as_str() => fail!(
                ConfigError,
                "state file {} belongs to chain `{}`, not `{}`",
                path.display(),
                id,
                chain_id
            ),
            Some(_) => (),
            None => warn!(
                "state file {} does not record its chain; assuming `{}` and recording it",
                path.display(),
                chain_id
            ),
        }

        let state = Self {
            consensus_state: file.consensus_state,
            chain_id: chain_id.clone(),
            signer_mark: file.signer,
            max_height_jump: None,
            state_file_path: path.to_owned(),
            _lock: lock,
        };

        if file.chain_id.is_none() {
            state.sync_to_disk()?;
        }

        Ok(state)
    }

    /// Create a new state file whose first signable height is `height`.
    ///
    /// Fails if the file already exists. Pick a `height` above anything this key could have
    /// signed: the chain's latest height + 1 is the safe choice.
    pub fn create(
        path: impl AsRef<Path>,
        chain_id: &chain::Id,
        height: u64,
    ) -> Result<Self, Error> {
        let path = &Self::resolve_path(path.as_ref())?;
        let lock = Self::acquire_lock(path)?;

        if fs::symlink_metadata(path).is_ok() {
            fail!(
                IoError,
                "state file {} already exists: refusing to replace a signing history",
                path.display()
            );
        }

        let height = block::Height::try_from(height)
            .map_err(|e| format_err!(ConfigError, "invalid height {}: {}", height, e))?;

        let state = Self {
            consensus_state: consensus::State {
                height,
                ..Default::default()
            },
            chain_id: chain_id.clone(),
            signer_mark: None,
            max_height_jump: None,
            state_file_path: path.to_owned(),
            _lock: lock,
        };

        state.sync_to_disk()?;
        warn!(
            "created a new signing history for {} at height {} in {}",
            chain_id,
            height,
            path.display()
        );

        Ok(state)
    }

    /// Refuse to sign a message more than `jump` heights above the last signed one
    pub fn set_max_height_jump(&mut self, jump: Option<u64>) {
        self.max_height_jump = jump.filter(|&jump| jump > 0);
    }

    /// Raise the last signed height to `height`, to continue after an outage longer than the
    /// height jump limit. The state can only move forward: lower heights are refused.
    pub fn raise_height(&mut self, height: u64) -> Result<(), Error> {
        let current = self.consensus_state.height.value();

        if height <= current {
            fail!(
                ConfigError,
                "the state is already at height {}: it can only be raised",
                current
            );
        }

        let new_state = consensus::State {
            height: block::Height::try_from(height)
                .map_err(|e| format_err!(ConfigError, "invalid height {}: {}", height, e))?,
            ..Default::default()
        };

        self.write_file(&new_state, self.signer_mark.as_ref())
            .map_err(|e| {
                format_err!(
                    IoError,
                    "error writing state to {}: {}",
                    self.state_file_path.display(),
                    e
                )
            })?;
        self.consensus_state = new_state;
        Ok(())
    }

    /// Borrow the current consensus state
    pub fn consensus_state(&self) -> &consensus::State {
        &self.consensus_state
    }

    /// The last signer plugin state recorded for this chain, if any
    pub fn signer_mark(&self) -> Option<&SignerMark> {
        self.signer_mark.as_ref()
    }

    /// Record the signer plugin state and write it to disk.
    ///
    /// Within a generation `seq` only goes up. Two sessions of one chain can get here in the
    /// other order than they signed in, and the older mark must not replace the newer one.
    pub fn set_signer_mark(&mut self, mark: SignerMark) -> Result<(), Error> {
        if let Some(current) = &self.signer_mark
            && current.generation == mark.generation
            && current.seq >= mark.seq
        {
            return Ok(());
        }

        self.write_file(&self.consensus_state, Some(&mark))
            .map_err(|e| {
                format_err!(
                    IoError,
                    "error writing state to {}: {}",
                    self.state_file_path.display(),
                    e
                )
            })?;
        self.signer_mark = Some(mark);
        Ok(())
    }

    /// Check and update the chain's height, round, and step
    // TODO(tarcieri): rewrite this logic to follow Tendermint spec and be clippy-friendly
    #[allow(clippy::comparison_chain)]
    pub fn update_consensus_state(
        &mut self,
        new_state: consensus::State,
    ) -> Result<(), StateError> {
        if let Some(jump) = self.max_height_jump {
            let last = self.consensus_state.height.value();
            if new_state.height.value() > last.saturating_add(jump) {
                fail!(
                    StateErrorKind::HeightJump,
                    "height {} is more than {} above the last signed height {}. If the chain \
                     really is there, raise the state with `vsignd state raise-height`",
                    new_state.height,
                    jump,
                    last
                );
            }
        }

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

                // Only a proposal has step 0, and it always has a block ID. Step 0 without one is
                // a state made by `create`, `raise_height` or the hook: nothing is signed there.
                let nothing_signed =
                    self.consensus_state.step == 0 && self.consensus_state.block_id.is_none();

                // One message per step. Different steps may be for different blocks: a validator
                // locked on one block prevotes it, and precommits another that gets +2/3.
                if new_state.step == self.consensus_state.step
                    && new_state.block_id != self.consensus_state.block_id
                    && !nothing_signed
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

        self.write_file(&new_state, self.signer_mark.as_ref())
            .map_err(|e| {
                format_err!(
                    StateErrorKind::SyncError,
                    "error writing state to {}: {}",
                    self.state_file_path.display(),
                    e
                )
            })?;
        self.consensus_state = new_state;
        Ok(())
    }

    /// Update the state from the output of a hook command.
    ///
    /// A higher height from the hook is written to disk before it is used. A height more than
    /// [`hook::BLOCK_HEIGHT_SANITY_LIMIT`] above the state is refused when `fail_closed` is
    /// set, and only logged otherwise.
    pub fn update_from_hook_output(
        &mut self,
        output: hook::Output,
        fail_closed: bool,
    ) -> Result<(), Error> {
        let hook_height = output.latest_block_height.value();
        let last_height = self.consensus_state.height.value();

        if hook_height <= last_height {
            warn!(
                "hook block height less than current? current: {}, hook: {}",
                last_height, hook_height
            );
            return Ok(());
        }

        let delta = hook_height - last_height;
        if delta >= hook::BLOCK_HEIGHT_SANITY_LIMIT {
            if fail_closed {
                fail!(
                    HookError,
                    "hook block height {} is {} above the state's {} (limit {}). If the chain \
                     really is there, raise the state with `vsignd state raise-height`",
                    hook_height,
                    delta,
                    last_height,
                    hook::BLOCK_HEIGHT_SANITY_LIMIT
                );
            }

            warn!(
                "hook block height more than sanity limit: {} (delta: {}, max: {})",
                hook_height,
                delta,
                hook::BLOCK_HEIGHT_SANITY_LIMIT
            );
            return Ok(());
        }

        let new_state = consensus::State {
            height: output.latest_block_height,
            ..Default::default()
        };
        self.write_file(&new_state, self.signer_mark.as_ref())
            .map_err(|e| {
                format_err!(
                    IoError,
                    "error writing state to {}: {}",
                    self.state_file_path.display(),
                    e
                )
            })?;
        self.consensus_state = new_state;

        info!("updated block height from hook: {}", hook_height);
        Ok(())
    }

    /// Sync the current state to disk
    fn sync_to_disk(&self) -> io::Result<()> {
        self.write_file(&self.consensus_state, self.signer_mark.as_ref())
    }

    /// Write the given state to disk.
    ///
    /// Callers that change the state write the new one with this first and update `self` only
    /// once it is on disk, so the in-memory guard never claims more than the file records.
    fn write_file(
        &self,
        consensus_state: &consensus::State,
        signer_mark: Option<&SignerMark>,
    ) -> io::Result<()> {
        debug!(
            "writing new consensus state to {}: {:?}",
            self.state_file_path.display(),
            consensus_state
        );

        let json = serde_json::to_string(&StateFile {
            consensus_state: consensus_state.clone(),
            chain_id: Some(self.chain_id.to_string()),
            signer: signer_mark.cloned(),
        })?;

        let state_file_dir = match self.state_file_path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };

        // This is the record that a signature may be released, so it has to be on disk
        // before the signature exists: write a new file, flush it, rename it over the old one,
        // then flush the directory so the rename itself survives a crash.
        let mut state_file = NamedTempFile::new_in(state_file_dir)?;
        state_file.write_all(json.as_bytes())?;
        state_file.as_file().sync_all()?;
        state_file.persist(&self.state_file_path)?;
        File::open(state_file_dir)?.sync_all()?;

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

    const CHAIN: &str = "test-chain";

    fn chain() -> chain::Id {
        CHAIN.parse().unwrap()
    }

    const EXAMPLE_BLOCK_ID: &str =
        "26C0A41F3243C6BCD7AD2DFF8A8D83A71D29D307B5326C227F734A1A512FE47D";

    const EXAMPLE_DOUBLE_SIGN_BLOCK_ID: &str =
        "2470A41F3243C6BCD7AD2DFF8A8D83A71D29D307B5326C227F734A1A512FE47D";

    /// Create a `State` with its own temporary directory, state file path and lock.
    ///
    /// Every test gets a separate directory, so tests don't share a lock and can run in
    /// parallel. The returned `TempDir` must outlive the `State`.
    /// Hook tests spawn processes, and a child holds copies of this process's open files until
    /// it execs, lock files included. A test that drops a state and opens it again can then find
    /// the lock still taken. Tests on both sides hold this guard to keep them apart.
    static SPAWN_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(super) fn spawn_guard() -> std::sync::MutexGuard<'static, ()> {
        SPAWN_GUARD.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn test_state(consensus_state: consensus::State) -> (tempfile::TempDir, State) {
        let dir = tempfile::tempdir().unwrap();
        let state_file_path = dir.path().join("priv_validator_state.json");
        let lock = State::acquire_lock(&state_file_path).unwrap();

        let state = State {
            consensus_state,
            chain_id: CHAIN.parse().unwrap(),
            signer_mark: None,
            max_height_jump: None,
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

    successful_update_test!(
        locked_prevote_then_precommit_of_another_block_success,
        state!(1, 1, 1, block_id!(EXAMPLE_BLOCK_ID)),
        state!(1, 1, 2, block_id!(EXAMPLE_DOUBLE_SIGN_BLOCK_ID))
    );

    double_sign_test!(
        second_proposal_double_sign,
        state!(1, 1, 0, block_id!(EXAMPLE_BLOCK_ID)),
        state!(1, 1, 0, block_id!(EXAMPLE_DOUBLE_SIGN_BLOCK_ID))
    );

    double_sign_test!(
        second_prevote_double_sign,
        state!(1, 1, 1, block_id!(EXAMPLE_BLOCK_ID)),
        state!(1, 1, 1, block_id!(EXAMPLE_DOUBLE_SIGN_BLOCK_ID))
    );

    double_sign_test!(
        nil_after_block_prevote_double_sign,
        state!(1, 1, 1, block_id!(EXAMPLE_BLOCK_ID)),
        state!(1, 1, 1, None)
    );

    double_sign_test!(
        block_after_nil_prevote_double_sign,
        state!(1, 1, 1, None),
        state!(1, 1, 1, block_id!(EXAMPLE_BLOCK_ID))
    );

    double_sign_test!(
        same_hrs_with_different_block_id_double_sign,
        state!(1, 1, 2, None),
        state!(1, 1, 2, block_id!(EXAMPLE_BLOCK_ID))
    );

    #[test]
    fn signer_mark_round_trips_and_old_files_still_load() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        // A state file written before signer marks existed
        fs::write(
            &path,
            r#"{"height":"7","round":"1","step":2,"block_id":{"hash":"","parts":{"total":0,"hash":""}}}"#,
        )
        .unwrap();

        let mut state = State::open(&path, &chain()).unwrap();
        assert_eq!(state.consensus_state().height.value(), 7);
        assert_eq!(state.signer_mark(), None);

        // The chain is recorded; without a mark there is no `signer` field
        state.update_consensus_state(state!(8, 0, 0, None)).unwrap();
        let written = fs::read_to_string(&path).unwrap();
        assert!(!written.contains("signer"), "{written}");
        assert!(written.contains(r#""chain_id":"test-chain""#), "{written}");

        let mark = SignerMark {
            generation: "abc".to_owned(),
            seq: 42,
        };
        state.set_signer_mark(mark.clone()).unwrap();
        drop(state);

        let state = State::open(&path, &chain()).unwrap();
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
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        let _first = State::create(&path, &chain(), 1).unwrap();
        let err = State::open(&path, &chain())
            .err()
            .expect("second load_state succeeded while the lock was held");

        assert!(
            err.to_string().contains("another vsign"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn lock_released_on_drop() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        drop(State::create(&path, &chain(), 1).unwrap());
        State::open(&path, &chain()).unwrap();
    }

    #[test]
    fn lock_survives_state_file_replacement() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        let mut first = State::create(&path, &chain(), 1).unwrap();
        // replaces the state file by rename, giving it a new inode
        first.update_consensus_state(state!(1, 0, 0, None)).unwrap();

        assert!(State::open(&path, &chain()).is_err());
    }

    #[test]
    fn missing_state_file_is_an_error() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        let err = State::open(&path, &chain()).err().unwrap();
        assert!(err.to_string().contains("vsignd state init"), "{err}");
        assert!(!path.exists());
    }

    #[test]
    fn create_refuses_to_replace_a_state_file() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        drop(State::create(&path, &chain(), 100).unwrap());
        let err = State::create(&path, &chain(), 1).err().unwrap();
        assert!(err.to_string().contains("already exists"), "{err}");

        let state = State::open(&path, &chain()).unwrap();
        assert_eq!(state.consensus_state().height.value(), 100);
    }

    #[test]
    fn state_file_of_another_chain_is_refused() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");

        drop(State::create(&path, &"other-chain".parse().unwrap(), 1).unwrap());
        let err = State::open(&path, &chain()).err().unwrap();
        assert!(err.to_string().contains("other-chain"), "{err}");
    }

    #[test]
    fn height_jumps_are_bounded() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");
        let mut state = State::create(&path, &chain(), 100).unwrap();
        state.set_max_height_jump(Some(10));

        let before = fs::read_to_string(&path).unwrap();
        let err = state
            .update_consensus_state(state!(111, 0, 0, None))
            .err()
            .unwrap();
        assert_eq!(err.kind(), StateErrorKind::HeightJump);
        assert_eq!(fs::read_to_string(&path).unwrap(), before);

        state
            .update_consensus_state(state!(110, 0, 0, None))
            .unwrap();

        // After a long outage an operator raises the state; it never goes down
        assert!(state.raise_height(50).is_err());
        state.raise_height(5000).unwrap();
        state
            .update_consensus_state(state!(5001, 0, 0, None))
            .unwrap();
    }

    fn hook_output(height: u32) -> hook::Output {
        hook::Output {
            latest_block_height: block::Height::from(height),
        }
    }

    #[test]
    fn hook_height_is_written_to_disk() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("priv_validator_state.json");
        let mut state = State::create(&path, &chain(), 100).unwrap();

        state
            .update_from_hook_output(hook_output(500), true)
            .unwrap();
        assert_eq!(state.consensus_state().height.value(), 500);
        drop(state);

        let state = State::open(&path, &chain()).unwrap();
        assert_eq!(state.consensus_state().height.value(), 500);
    }

    #[test]
    fn hook_height_past_the_sanity_limit_fails_closed() {
        let (_dir, mut state) = test_state(state!(100, 0, 0, None));
        let far = 100 + hook::BLOCK_HEIGHT_SANITY_LIMIT as u32;

        let err = state
            .update_from_hook_output(hook_output(far), true)
            .unwrap_err();
        assert_eq!(*err.kind(), HookError);
        assert_eq!(state.consensus_state().height.value(), 100);

        // Failing open only logs, and keeps the state
        state
            .update_from_hook_output(hook_output(far), false)
            .unwrap();
        assert_eq!(state.consensus_state().height.value(), 100);
    }

    #[test]
    fn a_failed_write_leaves_the_state_unchanged() {
        let (dir, mut state) = test_state(state!(100, 0, 0, None));
        fs::remove_dir_all(dir.path()).unwrap();

        let err = state
            .update_consensus_state(state!(101, 0, 0, None))
            .unwrap_err();
        assert_eq!(err.kind(), StateErrorKind::SyncError);
        assert_eq!(state.consensus_state().height.value(), 100);

        assert!(state.raise_height(200).is_err());
        assert_eq!(state.consensus_state().height.value(), 100);

        let mark = SignerMark {
            generation: "g".into(),
            seq: 1,
        };
        assert!(state.set_signer_mark(mark).is_err());
        assert!(state.signer_mark().is_none());
    }

    #[test]
    fn first_signable_height_includes_its_proposal() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let mut state = State::create(dir.path().join("s.json"), &chain(), 100).unwrap();

        // Once only: the second one conflicts
        let proposal = state!(100, 0, 0, block_id!(EXAMPLE_BLOCK_ID));
        let other = state!(100, 0, 0, block_id!(EXAMPLE_DOUBLE_SIGN_BLOCK_ID));
        state.update_consensus_state(proposal).unwrap();
        let err = state.update_consensus_state(other.clone()).unwrap_err();
        assert_eq!(err.kind(), StateErrorKind::DoubleSign);

        state.raise_height(200).unwrap();
        state
            .update_consensus_state(state!(200, 0, 0, other.block_id))
            .unwrap();
    }

    #[test]
    fn a_symlinked_state_file_is_followed() {
        let _guard = spawn_guard();
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        drop(State::create(&real, &chain(), 100).unwrap());
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let mut state = State::open(&link, &chain()).unwrap();
        assert!(State::open(&real, &chain()).is_err(), "not locked");

        state
            .update_consensus_state(state!(200, 0, 0, None))
            .unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        drop(state);
        let state = State::open(&real, &chain()).unwrap();
        assert_eq!(state.consensus_state().height.value(), 200);

        // A dangling link is not a place for a new history
        fs::remove_file(&real).unwrap();
        assert!(State::create(&link, &chain(), 1).is_err());
    }

    #[test]
    fn signer_mark_never_goes_backwards_within_a_generation() {
        let (_dir, mut state) = test_state(state!(100, 0, 0, None));
        let mark = |generation: &str, seq| SignerMark {
            generation: generation.into(),
            seq,
        };
        state.set_signer_mark(mark("a", 11)).unwrap();
        state.set_signer_mark(mark("a", 10)).unwrap();
        assert_eq!(state.signer_mark(), Some(&mark("a", 11)));

        // A new generation starts its own count
        state.set_signer_mark(mark("b", 1)).unwrap();
        assert_eq!(state.signer_mark(), Some(&mark("b", 1)));
    }
}

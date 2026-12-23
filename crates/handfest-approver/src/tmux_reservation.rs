//! Process-wide server reservations and the ownership files that bind one submitted job.

use std::fs::File;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::tmux_deadline::AttemptPaths;
use super::tmux_lifetime::{ServerState, StateLock, LIFETIME_FILE, STATE_FILE};
use super::tmux_namespace::Directory;
use super::tmux_retirement::ReleaseProof;
use super::tmux_stage::{Ledger, Rollback};
use crate::prompt::PromptError;

/// Jobs that may exist or may still appear on a server at the same time.
const MAX_SERVERS: usize = 2;

/// Counter of charged reservations.
#[derive(Debug)]
pub(crate) struct ServerPool(AtomicUsize);

/// The pool shared by every managed tmux route of this process.
pub(crate) static SERVERS: ServerPool = ServerPool::new();

impl ServerPool {
    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// Takes one reservation without waiting.
    pub(crate) fn reserve(&'static self) -> Result<Charge, PromptError> {
        let charged = self
            .0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                (count < MAX_SERVERS).then_some(count + 1)
            });
        match charged {
            Ok(_) => Ok(Charge { pool: self }),
            Err(_) => Err(PromptError::Io(
                "tmux server reservation capacity exhausted: two popups are open or could not be \
                confirmed closed; if none is open, restart this process"
                    .to_string(),
            )),
        }
    }
}

/// One charged reservation. Dropping it leaves the pool charged for the life of the process.
#[must_use]
#[derive(Debug)]
pub(crate) struct Charge {
    pool: &'static ServerPool,
}

impl Charge {
    /// Returns the capacity once, against the proof that no job of this reservation is left.
    pub(crate) fn release(self, _proof: ReleaseProof) {
        self.pool.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Retained ownership records of one attempt, outside its publication tree.
#[derive(Debug)]
pub(crate) struct Ownership {
    parent: Arc<Directory>,
    directory: Arc<Directory>,
    name: String,
    state: File,
    lifetime: File,
}

impl Ownership {
    /// Creates `<basename>.ownership` with its state and the empty lifetime record.
    pub(crate) fn create(
        ledger: &mut Ledger,
        parent: &Arc<Directory>,
        paths: &AttemptPaths,
        initial: ServerState,
    ) -> Result<Self, PromptError> {
        let name = paths.ownership_name();
        let directory = ledger.create_directory(parent, &name).map_err(|err| {
            PromptError::Io(format!("failed to create popup ownership directory: {err}"))
        })?;
        let (state, _) = ledger.create_file(&directory, STATE_FILE, &[initial as u8])?;
        let (lifetime, _) = ledger.create_file(&directory, LIFETIME_FILE, &[])?;
        Ok(Self {
            parent: Arc::clone(parent),
            directory,
            name,
            state,
            lifetime,
        })
    }

    pub(crate) const fn lifetime(&self) -> &File {
        &self.lifetime
    }

    pub(crate) fn lock_state(&self) -> Option<StateLock<'_>> {
        StateLock::try_acquire(&self.state)
    }

    /// Opens admission after the matching start. `None` means that the lock is still contended.
    pub(crate) fn admit(&self, is_live: impl Fn() -> bool) -> Option<Result<(), PromptError>> {
        let state = self.lock_state()?;
        let refused = |detail: &str| PromptError::Io(format!("tmux popup admission {detail}"));
        if !is_live() {
            return Some(Err(refused("was revoked")));
        }
        let opened = state.transition(ServerState::Waiting, ServerState::Admitted);
        Some(opened.map_err(|_| refused("could not be recorded")))
    }

    /// Closes admission that nobody claimed. Returns the resulting record once it is readable.
    pub(crate) fn close(&self) -> Option<ServerState> {
        let state = self.lock_state()?;
        match state.state()? {
            open @ (ServerState::Waiting | ServerState::Admitted) => {
                state.transition(open, ServerState::Closed).ok()?;
                Some(ServerState::Closed)
            }
            claimed_or_closed => Some(claimed_or_closed),
        }
    }

    /// Removes both records and their directory.
    pub(crate) fn dispose(&self, ledger: &mut Ledger) -> Rollback {
        match ledger.dispose(Some(&self.directory)) {
            Rollback::Complete => ledger.remove(&self.parent, &self.name),
            Rollback::Incomplete(fault) => Rollback::Incomplete(fault),
        }
    }
}

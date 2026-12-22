//! One caller attempt: its single decision, its private files and their retained disposal.
//!
//! The calling thread decides. It never touches the filesystem. A retained owner performs every
//! file operation and continues disposal after the caller returned.

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use handfest_core::ast::encode_lower_hex;
use rustix::fs::{flock, FlockOperation, RawMode};
use rustix::io::Errno;

use super::tmux_control::{encode_control, fresh_token, Cutoff, SLOT_OFFSET};
use super::tmux_deadline::paths::{ATTEMPT_PREFIX, PARENT_PREFIX};
use super::tmux_deadline::{
    AttemptPaths, Clock, Owner, Pending, Role, Tick, Waited, POLL_INTERVAL,
};
use super::tmux_launch::{Disposition, DispositionSource};
use super::tmux_lifetime::{ExclusiveLock, ServerState};
use super::tmux_namespace::{Directory, Fault, ReadFault};
use super::tmux_reservation::{Charge, Ownership, ServerPool};
use super::tmux_retirement::{
    probe_release, Dispatch, LocalProcesses, Release, ReleaseProof, SubmissionFacts,
};
use super::tmux_stage::{Draft, Ledger, Publication, Refusal, Rollback};
use crate::prompt::{ApprovalOutcome, PromptError};

/// Maximum bytes accepted from a private result file.
const MAX_RESULT_BYTES: u64 = 64;
/// Maximum bytes accepted from a confirmation record.
const MAX_CONFIRMATION_BYTES: u64 = 256;
/// Attempts to find an unused private parent name.
const MAX_PARENT_ATTEMPTS: usize = 64;
/// Longest pause between two attempts to retire or remove the private files.
const RETIREMENT_BACKOFF: Duration = Duration::from_millis(25);
/// Longest pause between two release checks after the decision.
const RELEASE_BACKOFF: Duration = Duration::from_millis(250);

/// Why the charge of a claimed job without a terminal record is never returned.
const NO_RELEASE_RECORD: &str = "the registered job ended without a release record";

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

const RESULT_FILE: &str = "result.txt";
const DISPLAY_FILE: &str = "display.txt";
const CONTROL_FILE: &str = "control";
const CONFIRMATION_FILE: &str = "confirmed.v1";

/// What the helper proposed, after its exact bytes were checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proposal {
    Approved,
    Denied,
}

impl Proposal {
    const fn bytes(self) -> &'static [u8] {
        match self {
            Self::Approved => b"approved\n",
            Self::Denied => b"denied\n",
        }
    }

    /// A denial also accepts the records that a completion without verified restoration leaves.
    const fn accepts(self, state: ServerState) -> bool {
        match self {
            Self::Approved => matches!(state, ServerState::Finished),
            Self::Denied => matches!(
                state,
                ServerState::Finished | ServerState::Claimed | ServerState::Cleaned
            ),
        }
    }
}

/// Result of one publication attempt of the outer result.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outer {
    /// The job still excludes the caller.
    Pending,
    /// The recorded state does not support the proposal.
    Invalid,
    /// The result is in place, beside the recorded state that allowed it.
    Installed(ServerState),
    Failed(Refusal, Rollback),
}

/// Result of one disposal attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposal {
    Complete,
    Pending,
    /// The charge stays for the life of this process, for the given reason.
    Quarantined(&'static str),
    Faulted(Fault),
}

/// Everything the retained owner holds for one attempt.
pub(crate) struct AttemptFiles {
    clock: Clock,
    limit: Tick,
    revoked: Arc<OnceLock<Cutoff>>,
    ledger: Ledger,
    tree: Option<Tree>,
    ownership: Option<Ownership>,
    charge: Option<Charge>,
    proof: Option<ReleaseProof>,
    #[cfg(test)]
    observer: Option<Observer>,
}

/// Test-only notification of the owner thread inside one named operation.
#[cfg(test)]
pub(crate) type Observer = Box<dyn FnMut(&str) + Send>;

/// The publication tree below its private parent.
struct Tree {
    paths: AttemptPaths,
    parent: Arc<Directory>,
    root: Option<Arc<Directory>>,
    proposal: Option<Arc<Directory>>,
    /// Holds the exclusive lease until the attempt retires.
    control: Option<File>,
    retired: bool,
}

fn storage_error(action: &str, err: impl std::fmt::Display) -> PromptError {
    PromptError::Io(format!("failed to {action} private tmux storage: {err}"))
}

/// Whether nobody but `user` and the superuser can replace an entry of a directory.
pub(crate) const fn is_trusted_base(owner: u32, mode: RawMode, user: u32) -> bool {
    const WRITABLE_BY_OTHERS: RawMode = 0o022;
    const STICKY: RawMode = 0o1000;
    let is_trusted_owner = owner == 0 || owner == user;
    is_trusted_owner && (mode & WRITABLE_BY_OTHERS == 0 || mode & STICKY != 0)
}

/// Opens the configured temporary directory after resolving trusted system aliases.
fn open_base(configured: &Path) -> Result<Arc<Directory>, PromptError> {
    use std::os::unix::ffi::OsStrExt;
    let raw = configured.as_os_str().as_bytes();
    if !raw.starts_with(b"/") || raw.split(|&byte| byte == b'/').any(|part| part == b".") {
        return Err(storage_error("use", "base must be absolute without dots"));
    }
    let resolved = configured
        .canonicalize()
        .map_err(|err| storage_error("resolve", err))?;
    let (base, stat) = Directory::open(&resolved).map_err(|err| storage_error("open", err))?;
    let user = rustix::process::geteuid().as_raw();
    if is_trusted_base(stat.st_uid, stat.st_mode, user) {
        Ok(Arc::new(base))
    } else {
        Err(storage_error("use", "base is not trusted"))
    }
}

/// Creates the private parent under a drawn name that nobody uses yet.
pub(crate) fn create_parent(
    ledger: &mut Ledger,
    base: &Arc<Directory>,
    mut draw: impl FnMut() -> Result<[u8; 16], PromptError>,
) -> Result<Arc<Directory>, PromptError> {
    for _ in 0..MAX_PARENT_ATTEMPTS {
        let name = format!("{PARENT_PREFIX}{}", encode_lower_hex(&draw()?));
        match ledger.create_directory(base, &name) {
            Err(Errno::EXIST) => {}
            result => return result.map_err(|err| storage_error("create", err)),
        }
    }
    Err(storage_error("create", "no unused name found"))
}

/// Public reason for a result file that supplied no content.
pub(crate) const fn unread_result(fault: ReadFault) -> &'static str {
    match fault {
        ReadFault::Absent => "tmux approval prompt completed without confirmation",
        ReadFault::Invalid => "tmux approval prompt produced invalid confirmation file",
        ReadFault::Unreadable => "tmux approval prompt confirmation file unreadable",
        ReadFault::ReadFailed => "tmux approval prompt confirmation file read failed",
    }
}

impl AttemptFiles {
    fn new(clock: &Clock, limit: Tick, revoked: &Arc<OnceLock<Cutoff>>) -> Self {
        Self {
            clock: clock.clone(),
            limit,
            revoked: Arc::clone(revoked),
            ledger: Ledger::default(),
            tree: None,
            ownership: None,
            charge: None,
            proof: None,
            #[cfg(test)]
            observer: None,
        }
    }

    /// Reports an operation to the observer of a test build.
    #[cfg(test)]
    fn notify(&mut self, event: &str) {
        if let Some(observer) = &mut self.observer {
            observer(event);
        }
    }

    /// Creates the parent, the live tree with its lease and the ownership records. Returns the
    /// directory of the foreground role.
    fn prepare(
        &mut self,
        configured_base: &Path,
        display: &str,
        initial: ServerState,
    ) -> Result<PathBuf, PromptError> {
        let base = open_base(configured_base)?;
        let parent = create_parent(&mut self.ledger, &base, fresh_token)?;
        let basename = format!(
            "{ATTEMPT_PREFIX}{}-{}-{}",
            self.limit.ns(),
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let paths = AttemptPaths::decode(parent.path(), &basename)?;
        let role = paths.role(Role::Foreground);
        let tree = self.tree.insert(Tree {
            paths,
            parent: Arc::clone(&parent),
            root: None,
            proposal: None,
            control: None,
            retired: false,
        });
        let create_error = |err| storage_error("create", err);
        let ledger = &mut self.ledger;
        let root = ledger
            .create_directory(&parent, &basename)
            .map_err(create_error)?;
        tree.root = Some(Arc::clone(&root));
        let record = encode_control(&basename, tree.paths.deadline());
        let (control, _) = ledger.create_file(&root, CONTROL_FILE, &record)?;
        flock(&control, FlockOperation::NonBlockingLockExclusive)
            .map_err(|err| storage_error("lock", err))?;
        tree.control = Some(control);
        let proposal = ledger
            .create_directory(&root, "proposal")
            .map_err(create_error)?;
        tree.proposal = Some(Arc::clone(&proposal));
        ledger.create_file(&proposal, DISPLAY_FILE, display.as_bytes())?;
        self.ownership = Some(Ownership::create(ledger, &parent, &tree.paths, initial)?);
        Ok(role)
    }

    /// Reads the proposal and, for an approval, its confirmation record.
    fn evaluate(&self) -> Result<Proposal, &'static str> {
        let invalid = unread_result(ReadFault::Invalid);
        let tree = self.tree.as_ref().ok_or(invalid)?;
        let directory = tree.proposal.as_ref().ok_or(invalid)?;
        let bytes = directory
            .read_private(RESULT_FILE, MAX_RESULT_BYTES)
            .map_err(unread_result)?;
        match bytes.as_slice() {
            b"denied\n" => return Ok(Proposal::Denied),
            b"approved\n" => {}
            _ => return Err("operator did not confirm approval in tmux popup"),
        }
        let expected = format!(
            "handfest-confirm-v1\n{}\nsupervisor\napproved\n",
            tree.paths.basename()
        );
        let confirmation = directory.read_private(CONFIRMATION_FILE, MAX_CONFIRMATION_BYTES);
        if confirmation.is_ok_and(|bytes| bytes == expected.as_bytes()) {
            Ok(Proposal::Approved)
        } else {
            Err(invalid)
        }
    }

    fn probe(&mut self, facts: SubmissionFacts) -> Release {
        if let Some(proof) = self.proof {
            return Release::Proven(proof);
        }
        let Some(ownership) = &self.ownership else {
            return Release::Pending;
        };
        let release = probe_release(ownership, facts, &LocalProcesses);
        #[cfg(test)]
        self.notify("probed");
        if let Release::Proven(proof) = release {
            self.proof = Some(proof);
        }
        release
    }

    /// Rechecks the recorded state and the lifetime exclusion, then installs the outer result and
    /// reads it back.
    fn publish(&mut self, proposal: Proposal) -> Outer {
        let root = self.tree.as_ref().and_then(|tree| tree.root.clone());
        let (Some(root), Some(ownership)) = (root, &self.ownership) else {
            return Outer::Invalid;
        };
        let Some(_exclusion) = ExclusiveLock::try_acquire(ownership.lifetime()) else {
            return Outer::Pending;
        };
        let state = match ownership.lock_state() {
            Some(lock) => lock.state(),
            None => return Outer::Pending,
        };
        let Some(state) = state.filter(|&state| proposal.accepts(state)) else {
            return Outer::Invalid;
        };
        let mut permit = || {
            if self.revoked.get().is_some() {
                Err(Refusal::Revoked)
            } else if self.clock.now().is_before(self.limit) && root.is_live() {
                Ok(())
            } else {
                Err(Refusal::Expired)
            }
        };
        let draft = Draft {
            name: RESULT_FILE,
            bytes: proposal.bytes(),
        };
        if let Publication::RolledBack(refusal, rollback) =
            self.ledger.publish(&root, &draft, &mut permit)
        {
            return Outer::Failed(refusal, rollback);
        }
        let written = root.read_private(RESULT_FILE, MAX_RESULT_BYTES);
        if written.is_ok_and(|bytes| bytes == proposal.bytes()) {
            return Outer::Installed(state);
        }
        let detail = "popup result differs after its installation".to_string();
        let rollback = self.ledger.remove(&root, RESULT_FILE);
        Outer::Failed(Refusal::Failed(detail), rollback)
    }
}

impl Tree {
    fn retired_name(&self) -> String {
        format!("{}.retired", self.paths.basename())
    }

    /// Ends the lease. A complete cancellation record becomes visible before the lock is gone.
    fn release_lease(&mut self, cutoff: Option<Cutoff>) {
        use std::os::unix::fs::FileExt;
        let Some(control) = self.control.take() else {
            return;
        };
        if let Some(cutoff) = cutoff {
            let written = u64::try_from(SLOT_OFFSET)
                .map_err(std::io::Error::other)
                .and_then(|offset| control.write_at(&cutoff.encode(), offset));
            // A short or failed write reads as revocation without a usable cutoff.
            drop(written);
        }
        // Unlocking also ends the lease of a description that a starting child still shares.
        let _ = flock(&control, FlockOperation::Unlock);
    }

    /// Hides the tree from every later publication by path.
    fn retire(&mut self, ledger: &mut Ledger) -> Result<(), Fault> {
        if self.root.is_some() && !self.retired {
            ledger.relocate(&self.parent, self.paths.basename(), &self.retired_name())?;
            self.retired = true;
        }
        Ok(())
    }

    /// Removes the retired tree. Files that the foreground created under reserved names are listed
    /// first. Everything else in it has to be gone already.
    fn dispose(&self, ledger: &mut Ledger) -> Rollback {
        if let Some(proposal) = &self.proposal {
            for name in [RESULT_FILE, CONFIRMATION_FILE] {
                ledger.adopt(proposal, name);
            }
        }
        if let Some(root) = &self.root {
            let disposed = ledger.dispose(Some(root));
            if disposed != Rollback::Complete {
                return disposed;
            }
        }
        ledger.remove(&self.parent, &self.retired_name())
    }
}

impl AttemptFiles {
    /// Closes admission, ends the lease and retires the tree.
    fn retire(&mut self, cutoff: Option<Cutoff>) -> Result<(), Fault> {
        if let Some(ownership) = &self.ownership {
            // Contention leaves the record to the next pass.
            let _ = ownership.close();
        }
        match &mut self.tree {
            Some(tree) => {
                tree.release_lease(cutoff);
                tree.retire(&mut self.ledger)
            }
            None => Ok(()),
        }
    }

    /// One repeatable disposal pass. The private parent goes last, then the capacity.
    fn dispose(&mut self, facts: SubmissionFacts) -> Disposal {
        if let Err(fault) = self.retire(self.revoked.get().copied()) {
            return Disposal::Faulted(fault);
        }
        if let Some(tree) = &self.tree {
            if let Rollback::Incomplete(fault) = tree.dispose(&mut self.ledger) {
                return Disposal::Faulted(fault);
            }
        }
        if self.charge.is_some() {
            match self.probe(facts) {
                Release::Proven(_) => {}
                Release::Quarantined => return Disposal::Quarantined(NO_RELEASE_RECORD),
                Release::Pending | Release::Contradicted(_) | Release::Malformed => {
                    return Disposal::Pending;
                }
            }
        }
        if let Rollback::Incomplete(fault) = self.dispose_ownership() {
            return Disposal::Faulted(fault);
        }
        if let (Some(charge), Some(proof)) = (self.charge.take(), self.proof) {
            charge.release(proof);
        }
        Disposal::Complete
    }

    fn dispose_ownership(&mut self) -> Rollback {
        if let Some(ownership) = &self.ownership {
            let disposed = ownership.dispose(&mut self.ledger);
            if disposed != Rollback::Complete {
                return disposed;
            }
            self.ownership = None;
        }
        // Only the parent is left, or what a refused preparation created.
        self.ledger.dispose(None)
    }
}

/// Next pause of the retained disposal, or `None` once it is complete.
pub(crate) fn pause_after(disposal: &Disposal, previous: Duration) -> Option<Duration> {
    let longest = match disposal {
        Disposal::Complete => return None,
        Disposal::Faulted(_) => RETIREMENT_BACKOFF,
        Disposal::Pending | Disposal::Quarantined(_) => RELEASE_BACKOFF,
    };
    Some((previous * 2).clamp(POLL_INTERVAL, longest))
}

/// Public result of the attempt, fixed by its first terminal event.
pub(crate) type Verdict = Result<ApprovalOutcome, PromptError>;

pub(crate) fn denied(reason: &str) -> Verdict {
    Ok(ApprovalOutcome::Denied {
        reason: reason.to_string(),
    })
}

pub(crate) fn timed_out() -> Verdict {
    denied("tmux approval prompt timed out")
}

/// Source of the client disposition for an attempt that never created a client.
struct NoClient;

impl DispositionSource for NoClient {
    fn disposition(&self) -> Disposition {
        Disposition::NeverSpawned
    }
}

/// Caller side of one attempt. Only the calling thread owns it.
pub(crate) struct Attempt {
    clock: Clock,
    limit: Tick,
    files: Owner<AttemptFiles>,
    /// The first terminal event, visible to the owner before any queued request.
    revoked: Arc<OnceLock<Cutoff>>,
    verdict: RefCell<Option<Verdict>>,
    dispatch: Cell<Dispatch>,
    client: RefCell<Arc<dyn DispositionSource>>,
}

impl Attempt {
    /// Reserves the retained owner. No file exists yet.
    pub(crate) fn begin(clock: &Clock, limit: Tick) -> Result<Self, PromptError> {
        let revoked = Arc::new(OnceLock::new());
        let files = AttemptFiles::new(clock, limit, &revoked);
        let files = Owner::start("handfest-attempt", files)
            .map_err(|err| storage_error("reserve an owner for", err))?;
        Ok(Self {
            clock: clock.clone(),
            limit,
            files,
            revoked,
            verdict: RefCell::new(None),
            dispatch: Cell::new(Dispatch::Withheld),
            client: RefCell::new(Arc::new(NoClient)),
        })
    }

    pub(crate) const fn clock(&self) -> &Clock {
        &self.clock
    }

    pub(crate) const fn limit(&self) -> Tick {
        self.limit
    }

    /// Whether positive work is still allowed. Observing the deadline closes the attempt.
    pub(crate) fn is_live(&self) -> bool {
        if self.revoked.get().is_none() && !self.clock.now().is_before(self.limit) {
            self.revoke(timed_out());
        }
        self.revoked.get().is_none()
    }

    /// Fixes the first terminal event and its public result, then notifies the owner. Later calls
    /// change nothing. At or after the deadline the event is the expiry itself.
    pub(crate) fn revoke(&self, verdict: Verdict) -> Cutoff {
        let now = self.clock.now();
        let is_expired = !now.is_before(self.limit);
        let cutoff = Cutoff::at(now.min(self.limit));
        if self.revoked.set(cutoff).is_ok() {
            let verdict = if is_expired { timed_out() } else { verdict };
            self.verdict.replace(Some(verdict));
            drop(self.files.request(&self.clock, move |files| {
                // A failed retirement is repeated by the disposal.
                let _ = files.retire(Some(cutoff));
            }));
        }
        self.revoked.get().copied().unwrap_or(cutoff)
    }

    /// Replaces the provisional result of the event that this attempt recorded before the deadline.
    pub(crate) fn refine(&self, verdict: Verdict) {
        let is_early = self
            .revoked
            .get()
            .is_some_and(|cutoff| cutoff.ended.is_before(self.limit));
        if is_early {
            self.verdict.replace(Some(verdict));
        }
    }

    pub(crate) fn record_dispatch(&self, dispatch: Dispatch) {
        self.dispatch.set(dispatch);
    }

    pub(crate) fn record_client(&self, client: Arc<dyn DispositionSource>) {
        self.client.replace(client);
    }

    /// Waits for one owner reply before the deadline. `None` means that the attempt was revoked.
    fn settle<T>(&self, pending: &Pending<T>) -> Option<T> {
        match pending.wait(&self.clock, self.limit) {
            Waited::Ready(value) if self.is_live() => Some(value),
            Waited::Ready(_) => None,
            Waited::Expired => {
                self.revoke(timed_out());
                None
            }
            Waited::Lost => {
                self.revoke(Err(PromptError::Io(
                    "tmux popup file owner ended unexpectedly".to_string(),
                )));
                None
            }
        }
    }

    /// Creates the private files and returns the display and result paths of the foreground.
    pub(crate) fn prepare(
        &self,
        base: PathBuf,
        display: String,
        initial: ServerState,
    ) -> Option<Result<(PathBuf, PathBuf), PromptError>> {
        let prepared = self.files.request(&self.clock, move |files| {
            files.prepare(&base, &display, initial)
        });
        let role = self.settle(&prepared)?;
        Some(role.map(|role| (role.join(DISPLAY_FILE), role.join(RESULT_FILE))))
    }

    /// Charges one server reservation for this attempt.
    pub(crate) fn reserve(&self, pool: &'static ServerPool) -> Result<(), PromptError> {
        let charge = pool.reserve()?;
        drop(self.files.request(&self.clock, move |files| {
            files.charge = Some(charge);
        }));
        Ok(())
    }

    /// Asks the owner to open admission after the matching start.
    pub(crate) fn request_admission(&self) -> Pending<Result<(), PromptError>> {
        self.files.request(&self.clock, |files| {
            let AttemptFiles {
                clock,
                limit,
                revoked,
                ownership,
                ..
            } = files;
            let is_live = || revoked.get().is_none() && clock.now().is_before(*limit);
            let admit = || ownership.as_ref()?.admit(is_live);
            loop {
                if let Some(admitted) = admit() {
                    return admitted;
                }
                if !is_live() {
                    return Err(PromptError::Io("tmux popup admission expired".to_string()));
                }
                clock.pause(*limit);
            }
        })
    }

    pub(crate) fn evaluate(&self) -> Option<Result<Proposal, &'static str>> {
        let evaluated = self.files.request(&self.clock, |files| files.evaluate());
        self.settle(&evaluated)
    }

    fn facts(&self) -> impl Fn() -> SubmissionFacts + Send + 'static {
        let dispatch = self.dispatch.get();
        let client = Arc::clone(&self.client.borrow());
        move || SubmissionFacts {
            dispatch,
            client: client.disposition(),
        }
    }

    pub(crate) fn probe_release(&self) -> Option<Release> {
        let facts = self.facts();
        let probed = self
            .files
            .request(&self.clock, move |files| files.probe(facts()));
        self.settle(&probed)
    }

    pub(crate) fn publish(&self, proposal: Proposal) -> Option<Outer> {
        let published = self.files.request(&self.clock, move |files| {
            let outer = files.publish(proposal);
            #[cfg(test)]
            if matches!(outer, Outer::Installed(_)) {
                files.notify("published");
            }
            outer
        });
        self.settle(&published)
    }

    /// One disposal pass while the caller still waits for its result.
    pub(crate) fn dispose(&self) -> Option<Disposal> {
        let facts = self.facts();
        let disposed = self
            .files
            .request(&self.clock, move |files| files.dispose(facts()));
        self.settle(&disposed)
    }

    /// Takes the recorded public result and waits for its disposal at most up to the cutoff.
    pub(crate) fn conclude(&self) -> Verdict {
        let Some(cutoff) = self.revoked.get().copied() else {
            return Err(PromptError::Io(
                "tmux popup attempt has no recorded result".to_string(),
            ));
        };
        // Pending disposal stays with the owner. It never changes the recorded result.
        while self.clock.now().is_before(cutoff.cleanup) {
            let facts = self.facts();
            let disposed = self
                .files
                .request(&self.clock, move |files| files.dispose(facts()));
            match disposed.wait(&self.clock, cutoff.cleanup) {
                Waited::Ready(Disposal::Pending | Disposal::Faulted(_)) => {
                    self.clock.pause(cutoff.cleanup);
                }
                Waited::Ready(Disposal::Complete | Disposal::Quarantined(_))
                | Waited::Expired
                | Waited::Lost => break,
            }
        }
        self.verdict.take().unwrap_or_else(timed_out)
    }
}

#[cfg(test)]
impl Attempt {
    /// Occupies the retained owner until `release` is dropped or used, as a stalled filesystem
    /// call would.
    pub(crate) fn hold_owner(&self, release: std::sync::mpsc::Receiver<()>) {
        drop(self.files.request(&self.clock, move |_| {
            let _ = release.recv();
        }));
    }

    pub(crate) fn observe(&self, observer: Observer) {
        drop(self.files.request(&self.clock, move |files| {
            files.observer = Some(observer);
        }));
    }

    /// Event and cutoff that were recorded first.
    pub(crate) fn cutoff(&self) -> Option<Cutoff> {
        self.revoked.get().copied()
    }
}

impl Drop for Attempt {
    /// Leaves the disposal to the owner on every exit, including an unwind.
    fn drop(&mut self) {
        self.revoke(timed_out());
        let facts = self.facts();
        drop(self.files.request(&self.clock, move |files| {
            let mut pause = Duration::ZERO;
            while let Some(next) = pause_after(&files.dispose(facts()), pause) {
                std::thread::sleep(next);
                pause = next;
            }
        }));
    }
}

//! Managed foreground: the registered job of one attempt. It claims the job, supervises recovery,
//! proposes the decision and records how the job ended.

use std::fs::File;
use std::os::fd::IntoRawFd;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use rustix::fs::OFlags;

use super::tmux_control::{fresh_token, CLEANUP_GRACE};
use super::tmux_deadline::paths::{CONFIRMATION_FILE, DISPLAY_FILE, RESULT_FILE};
use super::tmux_deadline::{AttemptPaths, Clock, Owner, Pending, Role, POLL_INTERVAL};
use super::tmux_lifetime::{
    observe_binding, ExclusiveLock, Registration, ServerState, StateLock, LIFETIME_FILE,
    REGISTRATION_BYTES, STATE_FILE,
};
use super::tmux_managed::{
    Prelude, Record, RoleEnv, RoleExit, RoleFailure, TailProof, WORKER_LOCK_FILE,
};
use super::tmux_managed_cleanup::{
    await_owner, open_private, role_process, stage_decision, Completion, Dismissal, FinalWait,
    LeaseProbe, LeaseWatch, Supervised,
};
use super::tmux_modes::{Faults, Restoration, StreamSnapshot};
use super::tmux_namespace::{read_display, Directory, Fault, ReadFault};
use super::tmux_recovery::RoleFactory;
use super::tmux_stage::{staged_name, Ledger, Refusal, Rollback};
use super::tmux_stream_identity::FileId;
use super::tmux_stream_owner::{standard_streams, OpenStreams};

/// Largest private result or confirmation that a worker may leave.
const MAX_EVIDENCE_BYTES: u64 = 256;

/// Process resources of the foreground. Tests connect them to local fixtures.
pub(crate) struct ForegroundIo {
    pub(crate) streams: OpenStreams,
    pub(crate) spawn_recovery: RoleFactory,
    /// Process ID that the lifetime record names.
    pub(crate) process: u32,
}

/// Entry of the process that tmux runs in the popup.
pub(crate) fn run_foreground(env: RoleEnv) -> RoleExit {
    let io = ForegroundIo {
        streams: Box::new(standard_streams),
        spawn_recovery: Box::new(|env| role_process(env, Role::Recovery)),
        process: std::process::id(),
    };
    serve_foreground(env, io, Dismissal::register())
}

/// Runs one managed job to its recorded end.
pub(crate) fn serve_foreground(
    env: RoleEnv,
    io: ForegroundIo,
    dismissal: Result<Dismissal, RoleFailure>,
) -> RoleExit {
    match attend(&env, io, dismissal) {
        Ok(()) => RoleExit::silent(0),
        Err(failure) => failure.into_exit(),
    }
}

/// Binds the ownership records first, so even a late job can acknowledge its refusal.
fn attend(
    env: &RoleEnv,
    io: ForegroundIo,
    dismissal: Result<Dismissal, RoleFailure>,
) -> Result<(), RoleFailure> {
    let records = JobRecords::open(&env.paths)?;
    let records = Owner::start("handfest-job-records", records).map_err(RoleFailure::failed)?;
    let claimed = dismissal.and_then(|dismissal| {
        let mut job = Job {
            env,
            records: &records,
            checks: Checks::open(env, dismissal)?,
        };
        job.claim(io.process)?;
        Ok(job)
    });
    match claimed {
        Ok(mut job) => job.run(io),
        Err(failure) => {
            acknowledge_refusal(env, &records, io.process);
            Err(failure)
        }
    }
}

/// Result of one bounded attempt to change the job records.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Claim {
    /// The start is not confirmed yet, or a lock is contended.
    Pending,
    Done,
    Failed(String),
}

/// Own descriptions of both ownership records.
struct JobRecords {
    state: File,
    state_id: FileId,
    /// Leaves this owner when the job registers.
    lifetime: Option<File>,
}

impl JobRecords {
    fn open(paths: &AttemptPaths) -> Result<Self, RoleFailure> {
        let ownership = open_private(&paths.root().with_file_name(paths.ownership_name()))?;
        let refused = |fault: ReadFault| RoleFailure::Failed(format!("job record: {fault:?}"));
        let (state, state_id) = ownership
            .open_private_file(STATE_FILE, OFlags::RDWR)
            .map_err(refused)?;
        let (lifetime, _) = ownership
            .open_private_file(LIFETIME_FILE, OFlags::RDWR)
            .map_err(refused)?;
        Ok(Self {
            state,
            state_id,
            lifetime: Some(lifetime),
        })
    }

    /// Registers this process and applies the rest of `path` under both locks. The state is read
    /// before the lifetime record is written.
    fn register(&mut self, process: u32, path: &[(ServerState, ServerState)]) -> Claim {
        let failed = |detail: &str| Claim::Failed(format!("popup job registration {detail}"));
        let Some(lock) = StateLock::try_acquire(&self.state) else {
            return Claim::Pending;
        };
        let current = lock.state();
        if current == Some(ServerState::Waiting) {
            return Claim::Pending;
        }
        let Some(start) = path.iter().position(|(from, _)| current == Some(*from)) else {
            return failed("was refused");
        };
        let Some(lifetime) = self.lifetime.take() else {
            return failed("happened twice");
        };
        let Some(exclusion) = ExclusiveLock::try_acquire(&lifetime) else {
            self.lifetime = Some(lifetime);
            return Claim::Pending;
        };
        // From here on the lock belongs to the process and ends only with it.
        std::mem::forget(exclusion);
        let written = write_registration(&lifetime, process);
        let _ = lifetime.into_raw_fd();
        if let Err(detail) = written {
            return failed(&detail);
        }
        for (from, to) in &path[start..] {
            if lock.transition(*from, *to).is_err() {
                return failed("could not be recorded");
            }
        }
        Claim::Done
    }

    /// Waits out short contention. Only single record operations hold the state lock.
    fn lock_state(&self) -> StateLock<'_> {
        loop {
            if let Some(lock) = StateLock::try_acquire(&self.state) {
                return lock;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }
}

/// Writes the single record that binds the job to its process and kernel.
fn write_registration(lifetime: &File, process: u32) -> Result<(), String> {
    let evidence = observe_binding(lifetime).map_err(|err| err.to_string())?;
    let process = i32::try_from(process).map_err(|err| err.to_string())?;
    if !evidence.established || process <= 1 {
        return Err("has no usable process identity".to_string());
    }
    let registration = Registration {
        process,
        binding: evidence.binding,
    };
    let mut readback = [0; REGISTRATION_BYTES + 1];
    let earlier = lifetime.read_at(&mut readback, 0);
    if !earlier.is_ok_and(|count| count == 0) {
        return Err("found an earlier record".to_string());
    }
    let written = lifetime.write_at(&registration.encode(), 0);
    let read = lifetime.read_at(&mut readback, 0);
    let is_complete = written.is_ok_and(|count| count == REGISTRATION_BYTES)
        && read.is_ok_and(|count| Registration::decode(&readback[..count]) == Some(registration));
    if is_complete {
        Ok(())
    } else {
        Err("could not be verified".to_string())
    }
}

/// Acknowledges a refused job without touching any stream. The caller closes admission at the
/// latest when its own deadline passes.
fn acknowledge_refusal(env: &RoleEnv, records: &Owner<JobRecords>, process: u32) {
    const REFUSE: [(ServerState, ServerState); 2] = [
        (ServerState::Admitted, ServerState::Closed),
        (ServerState::Closed, ServerState::Refused),
    ];
    let end = env.limit.max(env.clock.now()).plus(CLEANUP_GRACE);
    let end = end.unwrap_or(env.limit);
    while env.clock.now().is_before(end) {
        let refused = records.request(&env.clock, move |job| job.register(process, &REFUSE));
        match await_owner(&refused) {
            Some(Claim::Pending) => env.clock.pause(end),
            // A failed acknowledgment leaves the reservation of the caller charged.
            _ => return,
        }
    }
}

/// Continuous reasons to stop a positive path.
struct Checks {
    dismissal: Dismissal,
    lease: LeaseWatch,
}

impl Checks {
    /// Requires the live lease and a renderable display before the job is claimed.
    fn open(env: &RoleEnv, dismissal: Dismissal) -> Result<Self, RoleFailure> {
        let files = Owner::start("handfest-job-checks", ()).map_err(RoleFailure::failed)?;
        let paths = env.paths.clone();
        let opened = files.request(&env.clock, move |()| {
            let probe = LeaseProbe::open(&paths)?;
            let proposal = open_private(&paths.role(Role::Foreground))?;
            read_display(&proposal.path().join(DISPLAY_FILE))?;
            Ok::<_, RoleFailure>(probe)
        });
        let probe = env.settle(&opened, &mut || dismissal.check())??;
        let mut checks = Self {
            dismissal,
            lease: LeaseWatch::start(probe)?,
        };
        checks.require_fresh(env)?;
        Ok(checks)
    }

    fn check(&mut self, clock: &Clock) -> Result<(), RoleFailure> {
        self.dismissal.check()?;
        self.lease.check(clock)
    }

    fn require_fresh(&mut self, env: &RoleEnv) -> Result<(), RoleFailure> {
        let Self { dismissal, lease } = self;
        lease.require_fresh(env, &mut || dismissal.check())
    }
}

/// Entries that the foreground creates for its child roles, and its own proposal.
struct RoleFiles {
    ledger: Ledger,
    proposal: Arc<Directory>,
    worker: Arc<Directory>,
    /// Unlocked description of the release lock, independent of the one in the worker.
    worker_lock: File,
    lease: LeaseProbe,
}

impl RoleFiles {
    fn create(paths: &AttemptPaths) -> Result<(Self, FileId), RoleFailure> {
        let proposal = Arc::new(open_private(&paths.role(Role::Foreground))?);
        let display = read_display(&proposal.path().join(DISPLAY_FILE))?;
        Self::create_below(paths, proposal, &display, Ledger::default())
    }

    /// Creates every entry or removes again what it created. The caller may retire the tree in
    /// between. It never removes an entry of a child role, so one that stays keeps its reservation.
    fn create_below(
        paths: &AttemptPaths,
        proposal: Arc<Directory>,
        display: &str,
        mut ledger: Ledger,
    ) -> Result<(Self, FileId), RoleFailure> {
        let mut create = || {
            let worker = ledger
                .create_directory(&proposal, "recovery")
                .and_then(|_| ledger.create_directory(&proposal, "worker"))
                .map_err(RoleFailure::failed)?;
            ledger.create_file(&worker, DISPLAY_FILE, display.as_bytes())?;
            let lock = ledger.create_file(&proposal, WORKER_LOCK_FILE, &[])?;
            Ok::<_, RoleFailure>((worker, lock, LeaseProbe::open(paths)?))
        };
        match create() {
            Ok((worker, (worker_lock, id), lease)) => {
                let files = Self {
                    ledger,
                    proposal,
                    worker,
                    worker_lock,
                    lease,
                };
                Ok((files, id))
            }
            Err(failure) => Err(failure.with_cleanup(ledger.dispose(None))),
        }
    }

    /// Reads the exact worker files. A tail completion only ever supports a denial without any
    /// confirmation entry. Returns the decision and whether it approves.
    fn decision(
        &self,
        paths: &AttemptPaths,
        completion: Completion,
    ) -> Result<(&'static [u8], bool), RoleFailure> {
        let result = self.worker.read_private(RESULT_FILE, MAX_EVIDENCE_BYTES);
        let evidence = self
            .worker
            .read_private(CONFIRMATION_FILE, MAX_EVIDENCE_BYTES);
        match (result.as_deref(), evidence) {
            (Ok(b"denied\n"), Err(ReadFault::Absent)) => Ok((b"denied\n", false)),
            (Ok(b"approved\n"), Ok(evidence))
                if completion == Completion::Finished
                    && evidence == paths.confirmation("worker") =>
            {
                Ok((b"approved\n", true))
            }
            _ => Err(RoleFailure::failed("popup worker files are invalid")),
        }
    }

    /// Removes everything the worker and recovery used.
    fn dispose_roles(&mut self) -> Rollback {
        for name in [RESULT_FILE, CONFIRMATION_FILE] {
            self.ledger.adopt(&self.worker, name);
            self.ledger.adopt(&self.worker, &staged_name(name));
        }
        let mut rollback = self.ledger.dispose(Some(&self.worker));
        for name in ["worker", "recovery", WORKER_LOCK_FILE] {
            rollback = rollback.and(self.ledger.remove(&self.proposal, name));
        }
        rollback
    }

    /// Removes the own proposal, also what an earlier rollback had to leave in its stage.
    fn withdraw_proposal(&mut self) -> Rollback {
        let mut rollback = Rollback::Complete;
        for name in [RESULT_FILE, CONFIRMATION_FILE] {
            for name in [name, &staged_name(name)] {
                rollback = rollback.and(self.ledger.remove(&self.proposal, name));
            }
        }
        rollback
    }
}

/// The one foreground of an attempt.
struct Job<'a> {
    env: &'a RoleEnv,
    records: &'a Owner<JobRecords>,
    checks: Checks,
}

/// Resources of a claimed job: the original streams and the entries of its child roles.
struct Family {
    snapshot: StreamSnapshot,
    files: Owner<RoleFiles>,
    was_activated: bool,
}

impl Job<'_> {
    /// Waits for admission, then registers and claims the job once.
    fn claim(&mut self, process: u32) -> Result<(), RoleFailure> {
        const CLAIM: [(ServerState, ServerState); 1] =
            [(ServerState::Admitted, ServerState::Claimed)];
        let env = self.env;
        loop {
            self.checks.require_fresh(env)?;
            let claimed = self
                .records
                .request(&env.clock, move |job| job.register(process, &CLAIM));
            // The registration may already be written, so its result is awaited in full.
            match await_owner(&claimed) {
                Some(Claim::Done) => return Ok(()),
                Some(Claim::Pending) => env.clock.pause(env.limit),
                Some(Claim::Failed(detail)) => return Err(RoleFailure::Failed(detail)),
                None => return Err(RoleFailure::failed("popup job record owner ended")),
            }
        }
    }

    fn run(&mut self, io: ForegroundIo) -> Result<(), RoleFailure> {
        let env = self.env;
        let (input, output) = (io.streams)().map_err(RoleFailure::failed)?;
        let snapshot = StreamSnapshot::capture(Arc::clone(&env.adapter), input, output)
            .map_err(|refused| RoleFailure::from(refused.cause))?;
        let (files, lock) = match RoleFiles::create(&env.paths) {
            Ok(created) => created,
            Err(failure) => {
                self.end_verified(ServerState::Claimed, &snapshot);
                return Err(failure);
            }
        };
        let mut family = Family {
            snapshot,
            files: Owner::start("handfest-job-files", files).map_err(RoleFailure::failed)?,
            was_activated: false,
        };
        let finished = self
            .supervise(&mut family, lock, io.spawn_recovery)
            .and_then(|completion| self.propose(&family, completion));
        match finished {
            Ok(()) => self.checks.dismissal.arm(env),
            Err(failure) => Err(failure.with_cleanup(self.abandon(&family))),
        }
    }

    /// Runs recovery to its confirmed exit. It is never terminated, because it owns the worker.
    fn supervise(
        &mut self,
        family: &mut Family,
        lock: FileId,
        spawn_recovery: RoleFactory,
    ) -> Result<Completion, RoleFailure> {
        let env = self.env;
        let state = self.records.request(&env.clock, |job| job.state_id);
        let state = env.settle(&state, &mut || Ok(()))?;
        self.checks.require_fresh(env)?;
        let prelude = Prelude {
            limit: env.limit,
            lock,
        };
        let mut recovery = Supervised::launch(env, prelude, spawn_recovery(env), fresh_token()?)?;
        let result = self.follow(&mut recovery, state);
        family.was_activated = recovery.was_activated;
        if recovery.finish(false) == FinalWait::Missing {
            return Err(RoleFailure::failed("popup recovery status is missing"));
        }
        result
    }

    fn follow(
        &mut self,
        recovery: &mut Supervised,
        state: FileId,
    ) -> Result<Completion, RoleFailure> {
        let env = self.env;
        recovery.await_binding(env, Record::State(state), &mut || {
            self.checks.check(&env.clock)
        })?;
        if self.recorded_state() != Some(ServerState::Claimed) {
            return Err(RoleFailure::failed("popup job lost its claim"));
        }
        self.checks.require_fresh(env)?;
        recovery.activate(env)?;
        let mut watch = || self.checks.check(&env.clock);
        recovery.await_ready(env, &mut watch)?;
        recovery.await_completion(env, &mut watch)
    }

    fn recorded_state(&self) -> Option<ServerState> {
        let state = self
            .records
            .request(&self.env.clock, |job| job.lock_state().state());
        await_owner(&state)?
    }

    /// Checks the restoration independently, proposes the decision and records the end.
    fn propose(&mut self, family: &Family, completion: Completion) -> Result<(), RoleFailure> {
        let env = self.env;
        let own = family.snapshot.verify(Faults::default());
        let ends_verified = is_verified_end(completion, self.recorded_state(), &own)?;
        self.checks.require_fresh(env)?;
        let staged = family.stage_proposal(env, completion, &self.checks.dismissal);
        env.settle(&staged, &mut || self.checks.check(&env.clock))??;
        self.checks.require_fresh(env)?;
        if !ends_verified {
            return Ok(());
        }
        let (clock, limit) = (env.clock.clone(), env.limit);
        let dismissal = self.checks.dismissal.clone();
        self.end(ServerState::Cleaned, ServerState::Finished, move || {
            dismissal.check()?;
            if clock.now().is_before(limit) {
                Ok(())
            } else {
                Err(RoleFailure::Expired)
            }
        })
    }

    /// Changes the record once `permit` holds under the state lock.
    fn end(
        &self,
        from: ServerState,
        to: ServerState,
        permit: impl FnOnce() -> Result<(), RoleFailure> + Send + 'static,
    ) -> Result<(), RoleFailure> {
        let ended = self.records.request(&self.env.clock, move |job| {
            let lock = job.lock_state();
            permit()?;
            lock.transition(from, to)
                .map_err(|_| RoleFailure::failed("popup job end could not be recorded"))
        });
        await_owner(&ended)
            .unwrap_or_else(|| Err(RoleFailure::failed("popup job record owner ended")))
    }

    /// Ends a failed job from `state` when every setting equals its original.
    fn end_verified(&self, state: ServerState, snapshot: &StreamSnapshot) {
        if matches!(snapshot.verify(Faults::default()), Restoration::Verified(_)) {
            // An unrecorded end keeps the reservation of the caller charged.
            let _ = self.end(state, ServerState::Abandoned, || Ok(()));
        }
    }

    /// Cleans up after a failure. Recovery has already ended and cannot activate a worker. Returns
    /// what happened to the private entries. The state records only the restoration.
    fn abandon(&self, family: &Family) -> Rollback {
        let withdrawn = family.files.request(&self.env.clock, |files| {
            files.withdraw_proposal().and(files.dispose_roles())
        });
        match self.recorded_state() {
            Some(ServerState::Cleaned) => {
                self.end_verified(ServerState::Cleaned, &family.snapshot);
            }
            Some(ServerState::Claimed) if !family.was_activated => {
                self.end_verified(ServerState::Claimed, &family.snapshot);
            }
            Some(ServerState::Claimed) => family.restore_without_recovery(),
            _ => {}
        }
        // Without its owner nothing shows that an entry is gone.
        await_owner(&withdrawn).unwrap_or(Rollback::Incomplete(Fault::Fatal))
    }
}

/// Whether a reported completion ends with every restoration verified. A denial after a lost input
/// terminal keeps its state. Every other combination contradicts the report.
fn is_verified_end(
    completion: Completion,
    state: Option<ServerState>,
    own: &Restoration,
) -> Result<bool, RoleFailure> {
    let is_restored = matches!(own, Restoration::Verified(_));
    let is_lost = matches!(own, Restoration::InputTerminalLost);
    let is_accepted = match completion {
        Completion::Finished => is_restored && state == Some(ServerState::Cleaned),
        Completion::Tail(TailProof::Restored) => {
            (is_restored || is_lost) && state == Some(ServerState::Cleaned)
        }
        Completion::Tail(TailProof::TerminalLost) => {
            (is_restored || is_lost) && state == Some(ServerState::Claimed)
        }
    };
    if is_accepted {
        Ok(is_restored && state == Some(ServerState::Cleaned))
    } else {
        Err(RoleFailure::failed("popup restoration is unverified"))
    }
}

impl Family {
    fn stage_proposal(
        &self,
        env: &RoleEnv,
        completion: Completion,
        dismissal: &Dismissal,
    ) -> Pending<Result<(), RoleFailure>> {
        let (paths, clock, limit) = (env.paths.clone(), env.clock.clone(), env.limit);
        let dismissal = dismissal.clone();
        self.files.request(&env.clock, move |files| {
            let (bytes, approves) = files.decision(&paths, completion)?;
            let evidence = approves.then(|| paths.confirmation("supervisor"));
            // Only the proposal may remain when the job records its end.
            let disposed = files.dispose_roles();
            if disposed != Rollback::Complete {
                return Err(RoleFailure::failed("popup role cleanup failed").with_cleanup(disposed));
            }
            let RoleFiles {
                ledger,
                proposal,
                lease,
                ..
            } = files;
            let mut permit = || {
                if !clock.now().is_before(limit) {
                    Err(Refusal::Expired)
                } else if dismissal.check().is_ok() && lease.is_live() {
                    Ok(())
                } else {
                    Err(Refusal::Revoked)
                }
            };
            stage_decision(ledger, proposal, bytes, evidence.as_deref(), &mut permit)
        })
    }

    /// Restores after recovery ended without its record. The release lock proves that the worker
    /// stopped using the streams. The job still has no release proof.
    fn restore_without_recovery(&self) {
        let is_free = self.files.request(&Clock::default(), |files| loop {
            if let Some(lock) = ExclusiveLock::try_acquire(&files.worker_lock) {
                // Held until this process ends, so no late worker can touch the streams.
                std::mem::forget(lock);
                break;
            }
            std::thread::sleep(POLL_INTERVAL);
        });
        if await_owner(&is_free).is_some() {
            // The outcome cannot improve the failure that is already reported.
            drop(self.snapshot.verify(self.snapshot.put_back()));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    use rustix::fs::{flock, FlockOperation};

    use super::*;
    use crate::tests::{
        answer_in_time, claimed, failed, failed_with_residue, faultless, watched_family, Attempt,
        Due, Raise, Terminal, CANCELLED, DISMISS, EXPIRE, EXPIRED, WORKER_STAGED,
    };
    use crate::tmux::tmux_modes::SystemDescriptors;

    const PROPOSAL_STAGED: Due =
        |paths| fs::exists(paths.role(Role::Foreground).join(".stage-result.txt")).unwrap();

    /// Keeps the setup from creating one of its entries.
    type Block = fn(&AttemptPaths);

    /// Lets nobody remove an entry of `directory` any more, or allows it again.
    fn protect(directory: &Path, mode: u32) {
        fs::set_permissions(directory, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn tmux_managed_failed_unlink_is_recorded_beside_its_cause() {
        // The entry stays behind every retry, so the role reports the fault with its first cause.
        let expired_proposal: Raise = |watched| {
            protect(&watched.paths.role(Role::Foreground), 0o500);
            EXPIRE(watched);
        };
        let dismissed_proposal: Raise = |watched| {
            protect(&watched.paths.role(Role::Foreground), 0o500);
            DISMISS(watched);
        };
        let expired_worker: Raise = |watched| {
            protect(&watched.paths.role(Role::Worker), 0o500);
            EXPIRE(watched);
        };
        let (proposing, publishing) = ("handfest-job-files", "handfest-worker-files");
        for (thread, is_due, event, cause, role) in [
            (
                proposing,
                PROPOSAL_STAGED,
                expired_proposal,
                EXPIRED,
                Role::Foreground,
            ),
            (
                proposing,
                PROPOSAL_STAGED,
                dismissed_proposal,
                failed_with_residue(CANCELLED, Fault::Fatal),
                Role::Foreground,
            ),
            (
                publishing,
                WORKER_STAGED,
                expired_worker,
                EXPIRED,
                Role::Worker,
            ),
        ] {
            let family = watched_family(thread, is_due, event);
            let typing = answer_in_time(&family, b"yes\r");
            let exit = family.run(faultless());
            typing.join().unwrap();
            let directory = family.attempt.paths.role(role);
            protect(&directory, 0o700);
            let RoleExit { cleanup, .. } = failed_with_residue(CANCELLED, Fault::Fatal);
            assert_eq!(exit, RoleExit { cleanup, ..cause }, "{role:?}");
            let left = fs::read(directory.join(".stage-result.txt")).unwrap();
            assert_eq!(left, b"approved\n", "{role:?}: the exact staged bytes");
            for name in [RESULT_FILE, CONFIRMATION_FILE] {
                assert!(!directory.join(name).exists(), "{role:?}: {name}");
            }
            assert_eq!(family.attempt.state(), "Z", "the streams were restored");
        }
    }

    #[test]
    fn tmux_foreground_removes_a_setup_that_stops_halfway() {
        // Each row stops the setup behind more of its own entries. A foreign entry stays.
        let exists = |detail: &str| failed(&format!("{detail}File exists (os error 17)"));
        let rows: [(Block, RoleExit, &[&str]); 3] = [
            (
                |paths| fs::create_dir(paths.role(Role::Worker)).unwrap(),
                exists(""),
                &[DISPLAY_FILE, "worker"],
            ),
            (
                |paths| {
                    let lock = paths.role(Role::Foreground).join(WORKER_LOCK_FILE);
                    fs::write(lock, b"").unwrap();
                },
                exists("failed to create private popup entry: "),
                &[DISPLAY_FILE, WORKER_LOCK_FILE],
            ),
            (
                |paths| protect(&paths.root().join("control"), 0o640),
                failed(CANCELLED),
                &[DISPLAY_FILE],
            ),
        ];
        for (block, expected, left) in rows {
            let (attempt, terminal) = (Attempt::ample(), Terminal::open());
            let (paths, streams) = (attempt.paths.clone(), terminal.streams());
            let io = ForegroundIo {
                // Behind the first checks and the claim, before the setup.
                streams: Box::new(move || {
                    block(&paths);
                    streams()
                }),
                spawn_recovery: Box::new(|_| panic!("no role starts")),
                process: std::process::id(),
            };
            let env = attempt.env(Arc::new(SystemDescriptors));
            let exit = serve_foreground(env, io, Ok(Dismissal::default()));
            assert_eq!(exit, expected);
            let entries = fs::read_dir(attempt.paths.role(Role::Foreground)).unwrap();
            let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
            names.sort();
            assert_eq!(names, left);
            assert_eq!(attempt.state(), "Z");
        }
    }

    #[test]
    fn tmux_foreground_leaves_nothing_in_a_tree_that_is_retired_during_its_setup() {
        let attempt = claimed();
        let proposal = open_private(&attempt.paths.role(Role::Foreground)).unwrap();
        // An occupied directory cannot be removed. Its fault is reported beside the first cause.
        let root = Arc::new(open_private(&attempt.paths.root()).unwrap());
        let mut ledger = Ledger::default();
        let kept = ledger.create_directory(&root, "kept").unwrap();
        fs::write(kept.path().join("foreign"), b"").unwrap();
        let retired = attempt.paths.root().with_extension("retired");
        fs::rename(attempt.paths.root(), &retired).unwrap();
        let created = RoleFiles::create_below(&attempt.paths, Arc::new(proposal), "view", ledger);
        let missing = Box::new(RoleFailure::failed(rustix::io::Errno::NOENT));
        let residue = RoleFailure::Residue(missing, Fault::Foreign);
        assert_eq!(created.map(drop), Err(residue));
        // The caller removes its display and then only an empty proposal.
        fs::remove_file(retired.join("proposal/display.txt")).unwrap();
        fs::remove_dir(retired.join("proposal")).unwrap();
    }

    #[test]
    fn tmux_foreground_rechecks_its_lease_behind_the_proposal() {
        let mut family = watched_family("", |_| false, DISMISS);
        let installed = family.attempt.paths.role(Role::Foreground);
        let installed = installed.join(RESULT_FILE);
        let lease = family.attempt.lease.try_clone().unwrap();
        let (replies, ended) = (AtomicUsize::new(0), AtomicBool::new(false));
        let waited = AtomicUsize::new(0);
        let clock = family.attempt.clock.clone();
        family.attempt.clock = clock.watched(move |thread| match thread {
            // The second sample behind the installation is the reply. No permit follows it.
            "handfest-job-files" => {
                if installed.exists() && replies.fetch_add(1, Ordering::SeqCst) == 1 {
                    flock(&lease, FlockOperation::Unlock).unwrap();
                    ended.store(true, Ordering::SeqCst);
                }
            }
            // The regular probe stays outstanding until the job had time to take that reply.
            "handfest-lease" => {
                let started = Instant::now();
                while ended.load(Ordering::SeqCst) && waited.load(Ordering::SeqCst) < 600 {
                    if started.elapsed() > CLEANUP_GRACE * 40 {
                        break;
                    }
                    std::thread::sleep(CLEANUP_GRACE / 250);
                }
            }
            _ => {
                waited.fetch_add(usize::from(ended.load(Ordering::SeqCst)), Ordering::SeqCst);
            }
        });
        let typing = answer_in_time(&family, b"no\r");
        assert_eq!(family.run(faultless()), failed(CANCELLED));
        typing.join().unwrap();
        family.attempt.require_no_proposal();
        assert_eq!(family.attempt.state(), "Z", "no end is recorded");
    }
}

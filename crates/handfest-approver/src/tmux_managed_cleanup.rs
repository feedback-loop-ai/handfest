//! Ownership of managed child processes, live authority checks, dismissal signals and the staged
//! decision of a role with its rollback.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nix::sys::signal::{SigSet, Signal};
use rustix::fs::{flock, FileType, FlockOperation, OFlags};
use rustix::io::Errno;

use super::tmux_control::{connected_pair, encode_control, Cutoff, CONTROL_FILE, SLOT_OFFSET};
use super::tmux_deadline::paths::{CONFIRMATION_FILE, DISPLAY_FILE, RESULT_FILE};
use super::tmux_deadline::{
    AttemptPaths, Clock, Owner, Pending, Role, Tick, Waited, POLL_INTERVAL,
};
use super::tmux_managed::{
    Channel, Prelude, Received, Record, RecordReader, RoleEnv, RoleFailure, TailProof,
    EXPIRED_STATUS,
};
use super::tmux_namespace::{is_private, Directory};
use super::tmux_stage::{Draft, Ledger, Publication, Refusal};
use super::tmux_stream_identity::FileId;
use crate::prompt::PromptError;

/// Longest pause between two observations of a child after the role failed.
const WAIT_BACKOFF: Duration = Duration::from_millis(25);

/// Opens a private `0700` directory of the effective user.
pub(crate) fn open_private(path: &Path) -> Result<Directory, RoleFailure> {
    let resolved = path.canonicalize().map_err(RoleFailure::failed)?;
    if resolved.as_os_str() != path.as_os_str() {
        return Err(RoleFailure::failed("private popup path is not resolved"));
    }
    match Directory::open(path) {
        Ok((directory, stat)) if is_private(&stat, FileType::Directory, 0o700) => Ok(directory),
        Ok(_) => Err(RoleFailure::failed(
            "private popup directory has unexpected ownership or mode",
        )),
        Err(err) => Err(RoleFailure::failed(err)),
    }
}

/// Installs `decision` and, for an approval, its confirmation. A failure removes both and keeps the
/// result of that removal beside its cause.
pub(crate) fn stage_decision(
    ledger: &mut Ledger,
    directory: &Arc<Directory>,
    decision: &[u8],
    evidence: Option<&[u8]>,
    permit: &mut dyn FnMut() -> Result<(), Refusal>,
) -> Result<(), RoleFailure> {
    let result = Draft {
        name: RESULT_FILE,
        bytes: decision,
    };
    let confirmation = evidence.map(|bytes| Draft {
        name: CONFIRMATION_FILE,
        bytes,
    });
    for draft in std::iter::once(result).chain(confirmation) {
        if let Publication::RolledBack(refusal, rollback) =
            ledger.publish(directory, &draft, permit)
        {
            let cause = match refusal {
                Refusal::Expired => RoleFailure::Expired,
                Refusal::Revoked => RoleFailure::Cancelled,
                Refusal::Failed(detail) => RoleFailure::Failed(detail),
            };
            let earlier = ledger.remove(directory, RESULT_FILE);
            return Err(cause.with_cleanup(rollback.and(earlier)));
        }
    }
    Ok(())
}

/// Independent description of the control record. It observes the lease of the caller.
pub(crate) struct LeaseProbe {
    root: Directory,
    control: File,
    id: FileId,
    paths: AttemptPaths,
}

/// What one probe of the lease showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lease {
    /// The caller holds its exclusive lock, the slot is empty and the tree is live.
    Live,
    /// Authority ended. The cutoff is present only when a complete consistent slot was read after
    /// the lock was released.
    Revoked(Option<Cutoff>),
}

fn decode_cutoff(slot: &[u8]) -> Option<Cutoff> {
    let (ended, _) = slot.split_first_chunk::<8>()?;
    let ended = Tick::from_ns(u64::from_be_bytes(*ended));
    let cutoff = Cutoff::at(ended);
    (ended.ns() > 0 && cutoff.encode() == slot).then_some(cutoff)
}

impl LeaseProbe {
    pub(crate) fn open(paths: &AttemptPaths) -> Result<Self, RoleFailure> {
        let root = open_private(&paths.root())?;
        let (control, id) = root
            .open_private_file(CONTROL_FILE, OFlags::RDONLY)
            .map_err(|_| RoleFailure::Cancelled)?;
        Ok(Self {
            root,
            control,
            id,
            paths: paths.clone(),
        })
    }

    pub(crate) fn is_live(&self) -> bool {
        self.observe() == Lease::Live
    }

    pub(crate) fn observe(&self) -> Lease {
        let lock = flock(&self.control, FlockOperation::NonBlockingLockShared);
        let expected = encode_control(self.paths.basename(), self.paths.deadline());
        let mut record = vec![0; expected.len() + 1];
        let read = self.control.read_at(&mut record, 0);
        if lock.is_ok() {
            // Failure here cannot restore authority. Closing the description unlocks as well.
            let _ = flock(&self.control, FlockOperation::Unlock);
        }
        if read.ok() != Some(expected.len()) {
            return Lease::Revoked(None);
        }
        let slot = record[SLOT_OFFSET..SLOT_OFFSET + 16].to_vec();
        record[SLOT_OFFSET..SLOT_OFFSET + 16].fill(0);
        if record[..expected.len()] != expected[..] {
            return Lease::Revoked(None);
        }
        let is_empty = slot.iter().all(|&byte| byte == 0);
        match lock {
            Err(Errno::WOULDBLOCK) if is_empty && self.is_named() => Lease::Live,
            Ok(()) => Lease::Revoked(decode_cutoff(&slot)),
            // While the writer still holds the lock its bytes are revocation without a value.
            Err(_) => Lease::Revoked(None),
        }
    }

    /// Whether the live names still lead to the opened objects.
    fn is_named(&self) -> bool {
        self.root.is_live()
            && self
                .root
                .open_private_file(CONTROL_FILE, OFlags::RDONLY)
                .is_ok_and(|(_, id)| id == self.id)
    }
}

/// Lease observation on its own thread with one outstanding probe.
pub(crate) struct LeaseWatch {
    owner: Owner<LeaseProbe>,
    outstanding: Option<Pending<Lease>>,
    revoked: bool,
}

impl LeaseWatch {
    pub(crate) fn start(probe: LeaseProbe) -> Result<Self, RoleFailure> {
        let owner = Owner::start("handfest-lease", probe).map_err(RoleFailure::failed)?;
        Ok(Self {
            owner,
            outstanding: None,
            revoked: false,
        })
    }

    /// Collects a finished probe and starts the next one. A pending probe grants nothing.
    pub(crate) fn check(&mut self, clock: &Clock) -> Result<(), RoleFailure> {
        if let Some(pending) = &self.outstanding {
            match pending.poll() {
                Ok(None) => return self.verdict(),
                Ok(Some(lease)) => self.revoked |= *lease.value() != Lease::Live,
                Err(_) => self.revoked = true,
            }
        }
        self.outstanding = Some(self.owner.request(clock, |probe| probe.observe()));
        self.verdict()
    }

    fn verdict(&self) -> Result<(), RoleFailure> {
        if self.revoked {
            Err(RoleFailure::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Requires one probe that started after this call and shows a live lease.
    pub(crate) fn require_fresh(
        &mut self,
        env: &RoleEnv,
        check: &mut dyn FnMut() -> Result<(), RoleFailure>,
    ) -> Result<(), RoleFailure> {
        self.verdict()?;
        let fresh = self.owner.request(&env.clock, |probe| probe.observe());
        if env.settle(&fresh, check)? != Lease::Live {
            self.revoked = true;
        }
        self.verdict()
    }
}

const DISMISSALS: [Signal; 4] = [
    Signal::SIGHUP,
    Signal::SIGTERM,
    Signal::SIGINT,
    Signal::SIGQUIT,
];

/// Dismissal flags of one supervisor process. They stay registered until it exits.
#[derive(Debug, Clone, Default)]
pub(crate) struct Dismissal {
    pub(crate) cancelled: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
}

impl Dismissal {
    /// Requires an unblocked mask, then registers every dismissal signal.
    pub(crate) fn register() -> Result<Self, RoleFailure> {
        let mask = SigSet::thread_get_mask().map_err(RoleFailure::failed)?;
        if DISMISSALS.iter().any(|&signal| mask.contains(signal)) {
            return Err(RoleFailure::failed(
                "popup supervisor started with blocked dismissal signals",
            ));
        }
        let dismissal = Self::default();
        for signal in DISMISSALS {
            let number = signal as i32;
            let (armed, cancelled) = (&dismissal.armed, &dismissal.cancelled);
            // The shutdown runs first, so an armed guard never merely records the signal.
            signal_hook::flag::register_conditional_shutdown(number, 1, Arc::clone(armed))
                .and_then(|_| signal_hook::flag::register(number, Arc::clone(cancelled)))
                .map_err(RoleFailure::failed)?;
        }
        Ok(dismissal)
    }

    pub(crate) fn check(&self) -> Result<(), RoleFailure> {
        if self.cancelled.load(Ordering::SeqCst) {
            Err(RoleFailure::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Makes every later signal end the process with a failure, then samples once more. Nothing
    /// is left to clean up at this point.
    pub(crate) fn arm(&self, env: &RoleEnv) -> Result<(), RoleFailure> {
        self.armed.store(true, Ordering::SeqCst);
        self.check()?;
        env.require_time()
    }
}

/// Wait and termination of one directly created role process.
pub(crate) trait RoleChild: Send {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>>;
    fn terminate(&mut self) -> io::Result<()>;
}

impl RoleChild for Child {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait()
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.kill()
    }
}

/// Creates a role process with the given end of its private channel.
pub(crate) type SpawnRole = Box<dyn FnOnce(OwnedFd) -> io::Result<Box<dyn RoleChild>> + Send>;

/// Creates `role` from this executable with the unchanged hidden arguments.
pub(crate) fn role_process(env: &RoleEnv, role: Role) -> SpawnRole {
    let directory = env.paths.role(role);
    let budget = env.clock.now().until(env.limit).as_millis().max(1);
    Box::new(move |channel| {
        let child = Command::new(std::env::current_exe()?)
            .arg("--internal-popup-prompt")
            .arg("--display-file")
            .arg(directory.join(DISPLAY_FILE))
            .arg("--result-file")
            .arg(directory.join(RESULT_FILE))
            .arg("--timeout-ms")
            .arg(budget.to_string())
            .stderr(Stdio::from(channel))
            .spawn()?;
        Ok(Box::new(child) as Box<dyn RoleChild>)
    })
}

/// Final knowledge about a role process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalWait {
    NeverSpawned,
    Exited(ExitStatus),
    /// The operating system has no waitable child any more. Its status is unknown.
    Missing,
}

/// Slot thread state. The child stays here from its creation to its final wait.
enum Slot {
    Empty,
    Running(Box<dyn RoleChild>),
    Ended(FinalWait),
}

impl Slot {
    fn poll(&mut self) -> Option<FinalWait> {
        if let Self::Running(child) = self {
            match child.poll_status() {
                Ok(Some(status)) => *self = Self::Ended(FinalWait::Exited(status)),
                Err(err) if err.raw_os_error() == Some(Errno::CHILD.raw_os_error()) => {
                    *self = Self::Ended(FinalWait::Missing);
                }
                // An error keeps the child and its responsibility.
                Ok(None) | Err(_) => {}
            }
        }
        match self {
            Self::Ended(wait) => Some(*wait),
            Self::Running(_) => None,
            Self::Empty => Some(FinalWait::NeverSpawned),
        }
    }
}

/// Successful completion that a role reported and its exit confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Completion {
    Finished,
    Tail(TailProof),
}

/// Parent side of one managed child.
pub(crate) struct Supervised {
    owner: Owner<Slot>,
    channel: Option<Channel>,
    reader: RecordReader,
    records: VecDeque<Record>,
    is_closed: bool,
    pub(crate) challenge: [u8; 16],
    /// Set before the activation is written, so an uncertain write counts as sent.
    pub(crate) was_activated: bool,
}

/// Reasons of the supervising role to stop, checked around every wait.
pub(crate) type Check<'a> = &'a mut dyn FnMut() -> Result<(), RoleFailure>;

/// Source of activation challenges. Production draws them from the operating system.
pub(crate) type Draw = fn() -> Result<[u8; 16], PromptError>;

/// Draws the challenge of the next role. It has to differ from the one that this role received.
pub(crate) fn distinct_challenge(used: [u8; 16], draw: Draw) -> Result<[u8; 16], RoleFailure> {
    let challenge = draw()?;
    if used == challenge {
        return Err(RoleFailure::failed("popup challenge was drawn twice"));
    }
    Ok(challenge)
}

fn out_of_order() -> RoleFailure {
    RoleFailure::failed("popup role reported out of order")
}

impl Supervised {
    /// Queues the prelude and creates the child on its slot thread. `challenge` belongs to this
    /// child alone.
    pub(crate) fn launch(
        env: &RoleEnv,
        prelude: Prelude,
        spawn: SpawnRole,
        challenge: [u8; 16],
    ) -> Result<Self, RoleFailure> {
        let owner = Owner::start("handfest-role", Slot::Empty).map_err(RoleFailure::failed)?;
        let (near, far) = connected_pair().map_err(RoleFailure::failed)?;
        let channel = Channel::new(near);
        channel.send(&prelude.encode())?;
        let (clock, limit) = (env.clock.clone(), env.limit);
        drop(owner.request(&env.clock, move |slot| {
            if clock.now().is_before(limit) {
                *slot = match spawn(far) {
                    Ok(child) => Slot::Running(child),
                    Err(_) => Slot::Ended(FinalWait::NeverSpawned),
                };
            }
        }));
        Ok(Self {
            owner,
            channel: Some(channel),
            reader: RecordReader::default(),
            records: VecDeque::new(),
            is_closed: false,
            challenge,
            was_activated: false,
        })
    }

    /// Collects what the child sent.
    fn pump(&mut self) -> Result<(), RoleFailure> {
        let channel = self.channel.as_ref().ok_or(RoleFailure::Cancelled)?;
        while !self.is_closed {
            match channel.receive(64)? {
                Received::Nothing => break,
                Received::Closed => self.is_closed = true,
                Received::Bytes(bytes) => self.records.extend(self.reader.accept(&bytes)?),
            }
        }
        Ok(())
    }

    /// One observation of the channel. Expiry wins over whatever arrived.
    fn observe(&mut self, env: &RoleEnv, check: Check<'_>) -> Result<(), RoleFailure> {
        check()?;
        let pumped = self.pump();
        env.require_time()?;
        pumped
    }

    /// Waits for the next record. A failure record or an early end of the channel stops the role.
    fn next(&mut self, env: &RoleEnv, check: Check<'_>) -> Result<Record, RoleFailure> {
        loop {
            self.observe(env, check)?;
            match self.records.pop_front() {
                Some(Record::Failed(EXPIRED_STATUS)) => return Err(RoleFailure::Expired),
                Some(Record::Failed(_)) => return Err(RoleFailure::failed("popup role failed")),
                Some(record) => return Ok(record),
                None if self.is_closed => {
                    return Err(RoleFailure::failed("popup role ended early"));
                }
                None => env.clock.pause(env.limit),
            }
        }
    }

    /// Requires `expected` as the first record and nothing behind it.
    pub(crate) fn await_binding(
        &mut self,
        env: &RoleEnv,
        expected: Record,
        check: Check<'_>,
    ) -> Result<(), RoleFailure> {
        let binding = self.next(env, check)?;
        self.pump()?;
        let is_alone = self.records.is_empty() && self.reader.is_empty() && !self.is_closed;
        if binding == expected && is_alone {
            Ok(())
        } else {
            Err(out_of_order())
        }
    }

    /// Sends the single activation.
    pub(crate) fn activate(&mut self, env: &RoleEnv) -> Result<(), RoleFailure> {
        env.require_time()?;
        let channel = self.channel.as_ref().ok_or(RoleFailure::Cancelled)?;
        self.was_activated = true;
        channel.activate(self.challenge)
    }

    /// Requires the ready record that answers this activation.
    pub(crate) fn await_ready(
        &mut self,
        env: &RoleEnv,
        check: Check<'_>,
    ) -> Result<(), RoleFailure> {
        if self.next(env, check)? == Record::Ready(self.challenge) {
            Ok(())
        } else {
            Err(out_of_order())
        }
    }

    /// Requires one completion, the clean end of the channel and the successful final wait.
    pub(crate) fn await_completion(
        &mut self,
        env: &RoleEnv,
        check: Check<'_>,
    ) -> Result<Completion, RoleFailure> {
        let completion = match self.next(env, check)? {
            Record::Finished => Completion::Finished,
            Record::Tail(proof) => Completion::Tail(proof),
            _ => return Err(out_of_order()),
        };
        while !self.is_closed {
            self.observe(env, check)?;
            env.clock.pause(env.limit);
        }
        if !self.records.is_empty() || !self.reader.is_empty() {
            return Err(out_of_order());
        }
        match self.await_exit(env, check)? {
            FinalWait::Exited(status) if status.success() => Ok(completion),
            FinalWait::Exited(status) if status.code() == Some(i32::from(EXPIRED_STATUS)) => {
                Err(RoleFailure::Expired)
            }
            _ => Err(RoleFailure::failed("popup role exited without success")),
        }
    }

    fn await_exit(&self, env: &RoleEnv, check: Check<'_>) -> Result<FinalWait, RoleFailure> {
        loop {
            let polled = self.owner.request(&env.clock, Slot::poll);
            if let Some(wait) = env.settle(&polled, check)? {
                return Ok(wait);
            }
            env.clock.pause(env.limit);
        }
    }

    /// Closes the channel for good and waits for the actual end of the child, however long the
    /// operating system needs. Only a child without children of its own may be terminated.
    pub(crate) fn finish(mut self, terminates: bool) -> FinalWait {
        self.channel = None;
        let mut backoff = POLL_INTERVAL;
        loop {
            let polled = self.owner.request(&Clock::default(), move |slot| {
                let wait = slot.poll();
                if let (Slot::Running(child), true) = (slot, terminates) {
                    // A failed request is repeated until the final wait.
                    let _ = child.terminate();
                }
                wait
            });
            match await_owner(&polled) {
                Some(Some(wait)) => return wait,
                Some(None) => {}
                None => return FinalWait::Missing,
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(WAIT_BACKOFF);
        }
    }
}

/// Waits for cleanup work that has no limit of its own. `None` means that its owner is gone.
pub(crate) fn await_owner<T>(pending: &Pending<T>) -> Option<T> {
    match pending.wait(&Clock::default(), Tick::from_ns(u64::MAX)) {
        Waited::Ready(value) => Some(value),
        Waited::Expired | Waited::Lost => None,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;

    use super::*;
    use crate::tests::claimed;
    use crate::tmux::tmux_modes::SystemDescriptors;
    use crate::tmux::tmux_namespace::Fault;

    /// Stages an approval whose permit number `stop` answers `refusal` once the directory has
    /// `mode`. Returns the failure and the names that are left.
    fn stage_until(stop: usize, refusal: &Refusal, mode: u32) -> (RoleFailure, Vec<String>) {
        let base = tempfile::TempDir::new().unwrap();
        let path = base.path().canonicalize().unwrap();
        let protect = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        protect(0o700);
        let directory = Arc::new(open_private(&path).unwrap());
        let mut asked = 0;
        let mut permit = || {
            asked += 1;
            if asked < stop {
                return Ok(());
            }
            protect(mode);
            Err(refusal.clone())
        };
        let (mut ledger, evidence) = (Ledger::default(), Some(&b"evidence"[..]));
        let staged = stage_decision(&mut ledger, &directory, b"x", evidence, &mut permit);
        protect(0o700);
        let entries = fs::read_dir(&path).unwrap();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        (staged.unwrap_err(), names)
    }

    #[test]
    fn tmux_staging_failure_keeps_its_cause_and_its_cleanup() {
        // Permits 1 and 2 surround the result, 3 and 4 the confirmation.
        let left: [&[&str]; 4] = [
            &[".stage-result.txt"],
            &["result.txt"],
            &[".stage-confirmed.v1", "result.txt"],
            &["confirmed.v1", "result.txt"],
        ];
        for (index, left) in left.into_iter().enumerate() {
            for (refusal, cause) in [
                (Refusal::Expired, RoleFailure::Expired),
                (Refusal::Revoked, RoleFailure::Cancelled),
                (Refusal::Failed("x".into()), RoleFailure::failed("x")),
            ] {
                let (failure, names) = stage_until(index + 1, &refusal, 0o700);
                assert_eq!((failure, names), (cause.clone(), Vec::new()));
                let (failure, names) = stage_until(index + 1, &refusal, 0o500);
                let residue = RoleFailure::Residue(Box::new(cause), Fault::Fatal);
                assert_eq!(failure, residue, "{left:?}");
                assert_eq!(names, left);
            }
        }
    }

    /// Child that is still running at its first observation.
    struct Ending {
        was_running: bool,
    }

    impl RoleChild for Ending {
        fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
            let has_ended = std::mem::replace(&mut self.was_running, true);
            Ok(has_ended.then(|| ExitStatus::from_raw(0)))
        }

        fn terminate(&mut self) -> io::Result<()> {
            panic!("the wait never terminates a role");
        }
    }

    #[test]
    fn tmux_role_exit_is_awaited_while_the_child_runs() {
        let attempt = claimed();
        let env = attempt.env(Arc::new(SystemDescriptors));
        let id = FileId {
            device: 1,
            inode: 1,
        };
        let prelude = Prelude {
            limit: env.limit,
            lock: id,
        };
        let spawn: SpawnRole = Box::new(|_| Ok(Box::new(Ending { was_running: false })));
        let role = Supervised::launch(&env, prelude, spawn, [b'A'; 16]).unwrap();
        let ended = FinalWait::Exited(ExitStatus::from_raw(0));
        assert_eq!(role.await_exit(&env, &mut || Ok(())), Ok(ended));
        assert_eq!(role.finish(false), ended);
    }
}

//! Private popup dispatch of the executable: role selection, the control frames between managed
//! processes and the reader worker.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{fstat, FileType, OFlags};
use rustix::io::Errno;

use super::tmux_control::send_protected;
use super::tmux_deadline::paths::DISPLAY_FILE;
use super::tmux_deadline::{
    AttemptPaths, Clock, Owner, Pending, PopupPaths, Role, Tick, POLL_INTERVAL,
};
use super::tmux_foreground::run_foreground;
use super::tmux_input::PopupDecision;
use super::tmux_lifetime::ExclusiveLock;
use super::tmux_managed_cleanup::{open_private, stage_decision, LeaseProbe};
use super::tmux_modes::DescriptorAdapter;
use super::tmux_namespace::{read_display, Fault};
use super::tmux_recovery::run_recovery;
use super::tmux_stage::{Ledger, Refusal, Rollback};
use super::tmux_stream_identity::FileId;
use super::tmux_stream_owner::{
    run_ordinary, standard_streams, OpenStreams, Settled, StreamAccess, StreamSlot, StreamTask,
    PROCESS_STREAMS,
};
use super::tmux_terminal::HostPolicy;
use crate::prompt::{InternalPopupOutcome, PromptError};

/// Exit status of a role that reached its own absolute deadline.
pub(crate) const EXPIRED_STATUS: u8 = 143;
const FAILED_STATUS: u8 = 1;

pub(crate) const WORKER_LOCK_FILE: &str = "worker.lock";

const DEDICATED: HostPolicy = HostPolicy { is_dedicated: true };

/// Exit of one popup process with the diagnostic that `main.rs` prints.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RoleExit {
    pub(crate) status: u8,
    pub(crate) diagnostic: Option<String>,
    /// First cleanup result of the private entries. An expiry stays silent about a fault, so this
    /// is its only record beside the entry that is still in place.
    pub(crate) cleanup: Rollback,
}

impl RoleExit {
    pub(crate) const fn silent(status: u8) -> Self {
        Self {
            status,
            diagnostic: None,
            cleanup: Rollback::Complete,
        }
    }
}

/// First cause that ends a role without success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RoleFailure {
    Expired,
    Cancelled,
    Failed(String),
    /// The cause, and why its cleanup left a private entry in place.
    Residue(Box<Self>, Fault),
}

impl RoleFailure {
    pub(crate) fn failed(err: impl std::fmt::Display) -> Self {
        Self::Failed(err.to_string())
    }

    /// Records the first cleanup fault beside the cause and never in its place.
    pub(crate) fn with_cleanup(self, rollback: Rollback) -> Self {
        match (self, rollback) {
            (recorded @ Self::Residue(..), _) => recorded,
            (cause, Rollback::Complete) => cause,
            (cause, Rollback::Incomplete(fault)) => Self::Residue(Box::new(cause), fault),
        }
    }

    pub(crate) fn status(&self) -> u8 {
        match self {
            Self::Expired => EXPIRED_STATUS,
            Self::Cancelled | Self::Failed(_) => FAILED_STATUS,
            Self::Residue(cause, _) => cause.status(),
        }
    }

    /// Exit of the foreground, the only role whose standard error reaches an operator.
    pub(crate) fn into_exit(self) -> RoleExit {
        let silent = RoleExit::silent(self.status());
        let diagnostic = match self {
            Self::Expired => return silent,
            Self::Cancelled => "handfest popup cancelled".to_string(),
            Self::Failed(detail) => detail,
            Self::Residue(cause, fault) => {
                let RoleExit { diagnostic, .. } = cause.into_exit();
                let explain = |cause| format!("{cause}; private cleanup incomplete: {fault:?}");
                return RoleExit {
                    diagnostic: diagnostic.map(explain),
                    cleanup: Rollback::Incomplete(fault),
                    ..silent
                };
            }
        };
        RoleExit {
            diagnostic: Some(diagnostic),
            ..silent
        }
    }
}

impl From<PromptError> for RoleFailure {
    fn from(err: PromptError) -> Self {
        match err {
            PromptError::Io(detail) => Self::Failed(detail),
            err => Self::failed(err),
        }
    }
}

/// Runs the hidden popup mode for the role that both paths select.
pub(crate) fn dispatch(
    display: &Path,
    result: &Path,
    timeout: Duration,
) -> Result<RoleExit, PromptError> {
    let silent = RoleExit::silent;
    match PopupPaths::classify(display, result)? {
        PopupPaths::Ordinary => {
            run_ordinary(display, result, timeout, DEDICATED).map(|outcome| match outcome {
                InternalPopupOutcome::Approved | InternalPopupOutcome::Denied => silent(0),
                InternalPopupOutcome::TimedOut => silent(EXPIRED_STATUS),
            })
        }
        PopupPaths::Managed(paths, role) => {
            let clock = Clock::default();
            let own_limit = clock.now().plus(timeout);
            let limit = own_limit.map_or(paths.deadline(), |own| own.min(paths.deadline()));
            let env = RoleEnv {
                clock,
                limit,
                paths,
                adapter: Arc::new(super::tmux_modes::SystemDescriptors),
            };
            Ok(match role {
                Role::Foreground => run_foreground(env),
                Role::Recovery => silent(run_recovery(env)),
                Role::Worker => silent(run_worker(env)),
            })
        }
    }
}

/// Inputs that every managed role shares.
pub(crate) struct RoleEnv {
    pub(crate) clock: Clock,
    /// Earlier of the attempt deadline and the relative timeout of this process.
    pub(crate) limit: Tick,
    pub(crate) paths: AttemptPaths,
    pub(crate) adapter: Arc<dyn DescriptorAdapter>,
}

impl RoleEnv {
    /// Requires time before the role limit.
    pub(crate) fn require_time(&self) -> Result<(), RoleFailure> {
        if self.clock.now().is_before(self.limit) {
            Ok(())
        } else {
            Err(RoleFailure::Expired)
        }
    }

    /// Waits for one owner reply while `check` finds no reason to stop.
    pub(crate) fn settle<T>(
        &self,
        pending: &Pending<T>,
        check: &mut dyn FnMut() -> Result<(), RoleFailure>,
    ) -> Result<T, RoleFailure> {
        loop {
            self.require_time()?;
            check()?;
            let reply = pending
                .poll()
                .map_err(|_| RoleFailure::failed("popup role owner ended unexpectedly"))?;
            match reply {
                Some(observed) => {
                    return observed.admit(self.limit).map_err(|_| RoleFailure::Expired)
                }
                None => self.clock.pause(self.limit),
            }
        }
    }
}

const PRELUDE_BYTES: usize = 24;
const ACTIVATION_TAG: u8 = b'A';
const ACTIVATION_BYTES: usize = 17;

/// Deadline and release lock identity, queued before a child exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Prelude {
    pub(crate) limit: Tick,
    pub(crate) lock: FileId,
}

fn encode_id(id: FileId) -> [u8; 16] {
    ((u128::from(id.device) << 64) | u128::from(id.inode)).to_be_bytes()
}

fn decode_id(bytes: [u8; 16]) -> Option<FileId> {
    let packed = u128::from_be_bytes(bytes);
    Some(FileId {
        device: u64::try_from(packed >> 64).ok()?,
        inode: u64::try_from(packed & u128::from(u64::MAX)).ok()?,
    })
}

impl Prelude {
    pub(crate) fn encode(self) -> [u8; PRELUDE_BYTES] {
        let mut bytes = [0; PRELUDE_BYTES];
        bytes[..8].copy_from_slice(&self.limit.ns().to_be_bytes());
        bytes[8..].copy_from_slice(&encode_id(self.lock));
        bytes
    }

    /// Refuses a missing deadline and one behind the deadline of the attempt.
    fn decode(bytes: &[u8], attempt: Tick) -> Option<Self> {
        let (limit, lock) = bytes.split_first_chunk::<8>()?;
        let limit = Tick::from_ns(u64::from_be_bytes(*limit));
        let lock = decode_id(lock.try_into().ok()?)?;
        (limit.ns() > 0 && limit <= attempt).then_some(Self { limit, lock })
    }
}

/// How much of a buffered-tail denial the sender verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum TailProof {
    Restored = 1,
    TerminalLost = 2,
}

/// One upstream record. A role sends its binding, then ready, then one completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Record {
    /// Recovery retains the claimed state file.
    State(FileId),
    /// The worker holds its release lock.
    Lock(FileId),
    /// The reader is live. Bound to the challenge of its activation.
    Ready([u8; 16]),
    Finished,
    Tail(TailProof),
    Failed(u8),
}

impl Record {
    fn encode(self) -> Vec<u8> {
        let (tag, payload) = match self {
            Self::State(id) => (b'S', encode_id(id).to_vec()),
            Self::Lock(id) => (b'L', encode_id(id).to_vec()),
            Self::Ready(challenge) => (b'R', challenge.to_vec()),
            Self::Finished => (b'F', vec![0, 1]),
            Self::Tail(proof) => (b'T', vec![proof as u8]),
            Self::Failed(status) => (b'E', vec![status]),
        };
        let mut record = vec![tag];
        record.extend_from_slice(&payload);
        record
    }

    /// Total length of a record from its type byte.
    const fn length(tag: u8) -> Option<usize> {
        match tag {
            b'S' | b'L' | b'R' => Some(17),
            b'F' => Some(3),
            b'T' | b'E' => Some(2),
            _ => None,
        }
    }

    fn decode(record: &[u8]) -> Option<Self> {
        let (tag, payload) = record.split_first()?;
        match (*tag, payload) {
            (b'S', id) => decode_id(id.try_into().ok()?).map(Self::State),
            (b'L', id) => decode_id(id.try_into().ok()?).map(Self::Lock),
            (b'R', challenge) => challenge.try_into().ok().map(Self::Ready),
            (b'F', [0, 1]) => Some(Self::Finished),
            (b'T', [1]) => Some(Self::Tail(TailProof::Restored)),
            (b'T', [2]) => Some(Self::Tail(TailProof::TerminalLost)),
            (b'E', [status @ (FAILED_STATUS | EXPIRED_STATUS)]) => Some(Self::Failed(*status)),
            _ => None,
        }
    }
}

/// What one nonblocking receive showed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Received {
    Nothing,
    Bytes(Vec<u8>),
    Closed,
}

/// Why a role never used its activation, and whether the complete record arrived nevertheless.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unactivated {
    pub(crate) failure: RoleFailure,
    pub(crate) was_received: bool,
}

fn decode_activation(bytes: &[u8]) -> Option<[u8; 16]> {
    bytes.strip_prefix(&[ACTIVATION_TAG])?.try_into().ok()
}

/// One end of a private channel.
#[derive(Debug)]
pub(crate) struct Channel(OwnedFd);

fn protocol_error(detail: &str) -> RoleFailure {
    RoleFailure::Failed(format!("popup control channel failed: {detail}"))
}

impl Channel {
    pub(crate) const fn new(socket: OwnedFd) -> Self {
        Self(socket)
    }

    /// Takes the channel that the parent installed as standard error.
    pub(crate) fn inherited() -> Result<Self, RoleFailure> {
        let socket = io::stderr()
            .as_fd()
            .try_clone_to_owned()
            .map_err(RoleFailure::failed)?;
        let stat = fstat(&socket).map_err(RoleFailure::failed)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Socket {
            return Err(protocol_error("standard error is not a private socket"));
        }
        let flags = rustix::fs::fcntl_getfl(&socket).map_err(RoleFailure::failed)?;
        rustix::fs::fcntl_setfl(&socket, flags | OFlags::NONBLOCK).map_err(RoleFailure::failed)?;
        Ok(Self(socket))
    }

    pub(crate) fn duplicate(&self) -> Result<Self, RoleFailure> {
        self.0.try_clone().map(Self).map_err(RoleFailure::failed)
    }

    /// Sends one short record completely or fails. A record is never repeated.
    pub(crate) fn send(&self, bytes: &[u8]) -> Result<(), RoleFailure> {
        match send_protected(&self.0, bytes) {
            Ok(count) if count == bytes.len() => Ok(()),
            Ok(_) => Err(protocol_error("a record was sent partially")),
            Err(err) => Err(protocol_error(&err.to_string())),
        }
    }

    pub(crate) fn receive(&self, limit: usize) -> Result<Received, RoleFailure> {
        let mut buffer = vec![0; limit];
        match rustix::io::read(&self.0, &mut buffer) {
            Ok(0) | Err(Errno::CONNRESET) => Ok(Received::Closed),
            Ok(count) => {
                buffer.truncate(count);
                Ok(Received::Bytes(buffer))
            }
            Err(Errno::AGAIN | Errno::INTR) => Ok(Received::Nothing),
            Err(err) => Err(protocol_error(&err.to_string())),
        }
    }

    /// After activation the parent sends nothing more. A byte, a hangup or an error revokes.
    pub(crate) fn require_quiet(&self) -> Result<(), RoleFailure> {
        match self.receive(1)? {
            Received::Nothing => Ok(()),
            Received::Bytes(_) | Received::Closed => Err(RoleFailure::Cancelled),
        }
    }

    pub(crate) fn report(&self, record: Record) -> Result<(), RoleFailure> {
        self.send(&record.encode())
    }

    /// Fills `bytes` up to `length` before the role limit. A failure keeps what arrived.
    fn fill(
        &self,
        env: &RoleEnv,
        bytes: &mut Vec<u8>,
        length: usize,
        check: &mut dyn FnMut() -> Result<(), RoleFailure>,
    ) -> Result<(), RoleFailure> {
        while bytes.len() < length {
            check()?;
            let received = self.receive(length - bytes.len());
            if let Ok(Received::Bytes(more)) = &received {
                bytes.extend_from_slice(more);
            }
            env.require_time()?;
            match received? {
                Received::Nothing => env.clock.pause(env.limit),
                Received::Bytes(_) => {}
                Received::Closed => return Err(RoleFailure::Cancelled),
            }
        }
        Ok(())
    }

    /// Reads the queued prelude and shortens the role limit to the inherited one.
    pub(crate) fn join(
        &self,
        env: &mut RoleEnv,
        check: &mut dyn FnMut() -> Result<(), RoleFailure>,
    ) -> Result<Prelude, RoleFailure> {
        let mut bytes = Vec::new();
        self.fill(env, &mut bytes, PRELUDE_BYTES, check)?;
        let prelude = Prelude::decode(&bytes, env.paths.deadline())
            .ok_or_else(|| protocol_error("the deadline record is invalid"))?;
        env.limit = env.limit.min(prelude.limit);
        env.require_time()?;
        Ok(prelude)
    }

    /// Waits for the complete activation record and returns its challenge.
    pub(crate) fn await_activation(
        &self,
        env: &RoleEnv,
        check: &mut dyn FnMut() -> Result<(), RoleFailure>,
    ) -> Result<[u8; 16], RoleFailure> {
        self.settle_activation(env, check, &mut Vec::new())
    }

    /// Waits like [`Self::await_activation`] and leaves the received part in `bytes`.
    fn settle_activation(
        &self,
        env: &RoleEnv,
        check: &mut dyn FnMut() -> Result<(), RoleFailure>,
        bytes: &mut Vec<u8>,
    ) -> Result<[u8; 16], RoleFailure> {
        self.fill(env, bytes, ACTIVATION_BYTES, check)?;
        decode_activation(bytes).ok_or_else(|| protocol_error("the activation record is invalid"))
    }

    /// Waits for the activation and settles after a failure whether it arrived. The parent either
    /// completes the record or closes the channel, so the answer has no limit of its own.
    pub(crate) fn take_activation(
        &self,
        env: &RoleEnv,
        check: &mut dyn FnMut() -> Result<(), RoleFailure>,
    ) -> Result<[u8; 16], Unactivated> {
        let mut bytes = Vec::new();
        self.settle_activation(env, check, &mut bytes)
            .map_err(|failure| {
                while bytes.len() < ACTIVATION_BYTES {
                    match self.receive(ACTIVATION_BYTES - bytes.len()) {
                        Ok(Received::Nothing) => std::thread::sleep(POLL_INTERVAL),
                        Ok(Received::Bytes(more)) => bytes.extend_from_slice(&more),
                        Ok(Received::Closed) | Err(_) => break,
                    }
                }
                Unactivated {
                    failure,
                    was_received: decode_activation(&bytes).is_some(),
                }
            })
    }

    pub(crate) fn activate(&self, challenge: [u8; 16]) -> Result<(), RoleFailure> {
        let mut record = vec![ACTIVATION_TAG];
        record.extend_from_slice(&challenge);
        self.send(&record)
    }
}

/// Incremental decoder of the upstream direction.
#[derive(Debug, Default)]
pub(crate) struct RecordReader {
    partial: Vec<u8>,
}

impl RecordReader {
    /// Decodes every complete record in `bytes` and keeps an unfinished one.
    pub(crate) fn accept(&mut self, bytes: &[u8]) -> Result<Vec<Record>, RoleFailure> {
        self.partial.extend_from_slice(bytes);
        let mut records = Vec::new();
        while let Some(tag) = self.partial.first() {
            let length = Record::length(*tag).ok_or_else(|| protocol_error("unknown record"))?;
            if self.partial.len() < length {
                break;
            }
            let record: Vec<u8> = self.partial.drain(..length).collect();
            records.push(Record::decode(&record).ok_or_else(|| protocol_error("invalid record"))?);
        }
        Ok(records)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.partial.is_empty()
    }
}

/// Failure of a decision that may not publish a result.
pub(crate) fn withheld(decision: &PopupDecision) -> RoleFailure {
    match decision {
        PopupDecision::TimedOut => RoleFailure::Expired,
        PopupDecision::Io(detail) => RoleFailure::Failed(detail.clone()),
        _ => RoleFailure::Cancelled,
    }
}

/// Files of the worker on their retained owner.
struct WorkerFiles {
    ledger: Ledger,
    held: Option<Held>,
}

/// Release lock and authority of the worker, both taken before the activation.
struct Held {
    /// Keeps the lock of this description until the process ends.
    _release: File,
    lease: LeaseProbe,
}

/// Process resources of the worker. Tests connect them to local fixtures.
pub(crate) struct WorkerIo {
    pub(crate) channel: Channel,
    pub(crate) streams: OpenStreams,
    pub(crate) slot: &'static StreamSlot,
}

/// Worker after its lock and channel were established.
struct Worker {
    env: RoleEnv,
    channel: Channel,
    files: Owner<WorkerFiles>,
}

/// Entry of the reader process.
fn run_worker(env: RoleEnv) -> u8 {
    match Channel::inherited() {
        Ok(channel) => serve_worker(
            env,
            WorkerIo {
                channel,
                streams: Box::new(standard_streams),
                slot: &PROCESS_STREAMS,
            },
        ),
        Err(failure) => failure.status(),
    }
}

/// Reads one reply under the recovery process and reports its completion.
pub(crate) fn serve_worker(mut env: RoleEnv, io: WorkerIo) -> u8 {
    let WorkerIo {
        channel,
        streams,
        slot,
    } = io;
    let served = Worker::join(&mut env, &channel).and_then(|files| {
        let worker = Worker {
            channel: channel.duplicate()?,
            env,
            files,
        };
        worker.serve(streams, slot)
    });
    let (record, status) = match served {
        Ok(record) => (record, 0),
        Err(failure) => (Record::Failed(failure.status()), failure.status()),
    };
    // The channel carries no cleanup fault. The foreground lists the entries that a worker left,
    // removes them and reports what stays. A lost parent leaves an incomplete transcript, which
    // never counts as success.
    match channel.report(record) {
        Ok(()) => status,
        Err(failure) => status.max(failure.status()),
    }
}

impl Worker {
    /// Acquires the release lock that the prelude names and reports it.
    fn join(env: &mut RoleEnv, channel: &Channel) -> Result<Owner<WorkerFiles>, RoleFailure> {
        let mut no_check = || Ok(());
        let prelude = channel.join(env, &mut no_check)?;
        let files = Owner::start(
            "handfest-worker-files",
            WorkerFiles {
                ledger: Ledger::default(),
                held: None,
            },
        )
        .map_err(RoleFailure::failed)?;
        let paths = env.paths.clone();
        let locked = files.request(&env.clock, move |files| files.lock(&paths, prelude.lock));
        env.settle(&locked, &mut || channel.require_quiet())??;
        channel.report(Record::Lock(prelude.lock))?;
        Ok(files)
    }

    fn serve(&self, open: OpenStreams, slot: &'static StreamSlot) -> Result<Record, RoleFailure> {
        let env = &self.env;
        let challenge = self.channel.await_activation(env, &mut || Ok(()))?;
        let mut watch = || self.channel.require_quiet();
        let display_path = env.paths.role(Role::Worker).join(DISPLAY_FILE);
        let read = self.files.request(&env.clock, move |files| {
            files.require_live()?;
            read_display(&display_path).map_err(RoleFailure::from)
        });
        let display = env.settle(&read, &mut watch)??;
        let ready = self.channel.duplicate()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = StreamTask {
            access: StreamAccess {
                reserved: slot.acquire()?,
                adapter: Arc::clone(&env.adapter),
                open,
                policy: DEDICATED,
            },
            display,
            clock: env.clock.clone(),
            limit: env.limit,
            cancelled: Arc::clone(&cancelled),
            on_ready: Box::new(move || {
                ready
                    .report(Record::Ready(challenge))
                    .map_err(|_| PopupDecision::Cancelled)
            }),
        };
        let streams = Owner::start("handfest-worker-streams", ()).map_err(RoleFailure::failed)?;
        let job = task.submit(&streams);
        let decision = env.settle(&job.decision, &mut watch);
        if decision.is_err() {
            cancelled.store(true, Ordering::SeqCst);
        }
        // The stream thread restores in every case. Only its completion ends the stream access.
        let settled = self.await_settled(&job.settled);
        let decision = settled.confirm(decision?);
        self.complete(decision, &settled)
    }

    /// Waits for the restoration without a limit of its own. The parent ends a stalled worker.
    fn await_settled(&self, pending: &Pending<Settled>) -> Settled {
        loop {
            match pending.poll() {
                Ok(Some(observed)) => return observed.value().clone(),
                Ok(None) => std::thread::sleep(super::tmux_deadline::POLL_INTERVAL),
                Err(_) => return Settled::Failed("popup stream owner ended".to_string()),
            }
        }
    }

    fn complete(&self, decision: PopupDecision, settled: &Settled) -> Result<Record, RoleFailure> {
        let bytes = decision.bytes().ok_or_else(|| withheld(&decision))?;
        let evidence =
            (decision == PopupDecision::Approved).then(|| self.env.paths.confirmation("worker"));
        let (clock, limit) = (self.env.clock.clone(), self.env.limit);
        let directory = self.env.paths.role(Role::Worker);
        let staged = self.files.request(&self.env.clock, move |files| {
            files.publish(&directory, bytes, evidence.as_deref(), &clock, limit)
        });
        self.env
            .settle(&staged, &mut || self.channel.require_quiet())??;
        Ok(match (decision, settled) {
            (PopupDecision::DeniedTail, Settled::Verified) => Record::Tail(TailProof::Restored),
            (PopupDecision::DeniedTail, _) => Record::Tail(TailProof::TerminalLost),
            _ => Record::Finished,
        })
    }
}

impl WorkerFiles {
    fn lock(&mut self, paths: &AttemptPaths, expected: FileId) -> Result<(), RoleFailure> {
        let proposal = open_private(&paths.role(Role::Foreground))?;
        let (release, id) = proposal
            .open_private_file(WORKER_LOCK_FILE, OFlags::RDWR)
            .map_err(|fault| RoleFailure::Failed(format!("worker lock refused: {fault:?}")))?;
        let lock = ExclusiveLock::try_acquire(&release);
        if id != expected || lock.is_none() {
            return Err(RoleFailure::failed("worker lock is not available"));
        }
        // Only the end of this process releases the lock, after its last stream access.
        std::mem::forget(lock);
        self.held = Some(Held {
            _release: release,
            lease: LeaseProbe::open(paths)?,
        });
        Ok(())
    }

    fn require_live(&self) -> Result<(), RoleFailure> {
        match &self.held {
            Some(held) if held.lease.is_live() => Ok(()),
            _ => Err(RoleFailure::Cancelled),
        }
    }

    fn publish(
        &mut self,
        directory: &Path,
        decision: &[u8],
        evidence: Option<&[u8]>,
        clock: &Clock,
        limit: Tick,
    ) -> Result<(), RoleFailure> {
        let directory = Arc::new(open_private(directory)?);
        let Self { ledger, held } = self;
        let mut permit = || {
            if !clock.now().is_before(limit) {
                Err(Refusal::Expired)
            } else if directory.is_live() && held.as_ref().is_some_and(|held| held.lease.is_live())
            {
                Ok(())
            } else {
                Err(Refusal::Revoked)
            }
        };
        stage_decision(ledger, &directory, decision, evidence, &mut permit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmux_role_failure_records_the_first_cleanup_fault() {
        let recorded = RoleFailure::Expired
            .with_cleanup(Rollback::Incomplete(Fault::Foreign))
            .with_cleanup(Rollback::Incomplete(Fault::Fatal));
        let cleanup = Rollback::Incomplete(Fault::Foreign);
        let silent = RoleExit::silent(EXPIRED_STATUS);
        assert_eq!(recorded.into_exit(), RoleExit { cleanup, ..silent });
    }
}

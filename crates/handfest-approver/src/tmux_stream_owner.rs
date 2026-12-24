//! Exclusive use of the process streams, the prompt conversation and the direct decision.
//!
//! One retained thread performs every stream operation up to the verified restoration. The calling
//! monitor only waits, first for the decision and then for its cleanup.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::tmux_control::Cutoff;
use super::tmux_deadline::{reply_pair, Clock, Owner, Pending, Reply, Tick, Waited};
use super::tmux_input::{observe_reply, InputSource, PopupDecision};
use super::tmux_modes::{DescriptorAdapter, Restoration, Restored, StreamSnapshot};
use super::tmux_namespace::{read_display, Directory};
use super::tmux_stage::{Draft, Ledger, Publication, Refusal, Rollback};
use super::tmux_terminal::{
    protect_output, require_flowing, write_bounded, DescriptorSource, HostPolicy,
};
use crate::prompt::{InternalPopupOutcome, PromptError};

pub(crate) const QUESTION: &str = "\nApprove and sign this mandate? [yes/N]: ";

const FREE: u8 = 0;
const HELD: u8 = 1;
const LOST: u8 = 2;

/// Reservation slot of one pair of standard streams.
#[derive(Debug)]
pub(crate) struct StreamSlot(AtomicU8);

/// The standard streams of this process.
pub(crate) static PROCESS_STREAMS: StreamSlot = StreamSlot::new();

/// Why a slot could not be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unavailable {
    /// Another request of this process uses the streams.
    Held,
    /// An earlier request ended without a verified restoration.
    Lost,
}

impl StreamSlot {
    pub(crate) const fn new() -> Self {
        Self(AtomicU8::new(FREE))
    }

    /// Takes the streams without waiting.
    pub(crate) fn try_acquire(&'static self) -> Result<UnusedStreams, Unavailable> {
        let taken = self
            .0
            .compare_exchange(FREE, HELD, Ordering::SeqCst, Ordering::SeqCst);
        match taken {
            Ok(_) => Ok(UnusedStreams(StreamGuard { slot: self })),
            Err(HELD) => Err(Unavailable::Held),
            Err(_) => Err(Unavailable::Lost),
        }
    }

    /// Takes the streams of a popup without waiting.
    pub(crate) fn acquire(&'static self) -> Result<UnusedStreams, PromptError> {
        self.try_acquire().map_err(|unavailable| {
            let detail = match unavailable {
                Unavailable::Held => "is already in use",
                Unavailable::Lost => "unavailable after failed restoration",
            };
            PromptError::Io(format!("internal popup prompt process input {detail}"))
        })
    }
}

/// Reservation under which no stream operation has started yet.
#[derive(Debug)]
pub(crate) struct UnusedStreams(StreamGuard);

impl UnusedStreams {
    /// Returns the untouched streams.
    pub(crate) fn cancel(self) {
        self.0.free();
    }

    /// Ends the reservation with the outcome of the restoration.
    pub(crate) fn settle(self, restoration: Restoration) -> Settled {
        self.0.settle(restoration)
    }
}

/// Exclusive ownership during use. Only a [`Restored`] proof gives the streams back. Dropping the
/// guard closes the slot for the rest of the process.
#[derive(Debug)]
struct StreamGuard {
    slot: &'static StreamSlot,
}

impl StreamGuard {
    fn free(self) {
        let slot = self.slot;
        // The slot may belong to the next owner right after the store, so no destructor runs.
        std::mem::forget(self);
        slot.0.store(FREE, Ordering::SeqCst);
    }

    fn release(self, _proof: Restored) {
        self.free();
    }

    /// Ends the ownership with the outcome of the restoration.
    fn settle(self, restoration: Restoration) -> Settled {
        match restoration {
            Restoration::Verified(proof) => {
                self.release(proof);
                Settled::Verified
            }
            Restoration::InputTerminalLost => Settled::InputTerminalLost,
            Restoration::Failed(detail) => Settled::Failed(detail),
        }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.slot.0.store(LOST, Ordering::SeqCst);
    }
}

/// Restoration outcome after the guard was released or closed.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Settled {
    Verified,
    InputTerminalLost,
    Failed(String),
}

impl Settled {
    fn unverified() -> Self {
        Self::Failed("popup stream restoration is unverified".to_string())
    }

    /// Only a verified restoration keeps the decision. A buffered tail stays a denial when nothing
    /// but the input terminal was lost, and expiry is never replaced.
    pub(crate) fn confirm(&self, decision: PopupDecision) -> PopupDecision {
        let detail = match (self, &decision) {
            (Self::Verified, _)
            | (_, PopupDecision::TimedOut)
            | (Self::InputTerminalLost, PopupDecision::DeniedTail) => return decision,
            (Self::InputTerminalLost, _) => "popup input terminal was lost before restoration",
            (Self::Failed(detail), _) => detail,
        };
        match &decision {
            PopupDecision::Io(cause) => PopupDecision::Io(format!("{cause}; {detail}")),
            _ => PopupDecision::Io(detail.to_string()),
        }
    }
}

pub(crate) type OpenStreams = Box<dyn FnOnce() -> io::Result<(OwnedFd, OwnedFd)> + Send>;
type ReadyHook = Box<dyn FnOnce() -> Result<(), PopupDecision> + Send>;

/// Duplicates the standard input and output of this process.
pub(crate) fn standard_streams() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok((
        io::stdin().as_fd().try_clone_to_owned()?,
        io::stdout().as_fd().try_clone_to_owned()?,
    ))
}

/// Streams of one conversation, their operations and the policy of the calling front end.
pub(crate) struct StreamAccess {
    pub(crate) reserved: UnusedStreams,
    pub(crate) adapter: Arc<dyn DescriptorAdapter>,
    pub(crate) open: OpenStreams,
    pub(crate) policy: HostPolicy,
}

/// Everything one conversation needs, moved onto the stream thread.
pub(crate) struct StreamTask {
    pub(crate) access: StreamAccess,
    pub(crate) display: String,
    pub(crate) clock: Clock,
    pub(crate) limit: Tick,
    pub(crate) cancelled: Arc<AtomicBool>,
    /// Runs once after the question was flushed and before the first answer read.
    pub(crate) on_ready: ReadyHook,
}

/// Running conversation. Both replies come from the same thread, in this order.
pub(crate) struct StreamJob {
    pub(crate) decision: Pending<PopupDecision>,
    pub(crate) settled: Pending<Settled>,
}

pub(crate) fn decision_of(err: PromptError) -> PopupDecision {
    match err {
        PromptError::Io(detail) => PopupDecision::Io(detail),
        err => PopupDecision::Io(err.to_string()),
    }
}

impl StreamTask {
    /// Submits the conversation to its single-use stream thread.
    pub(crate) fn submit(self, owner: &Owner<()>) -> StreamJob {
        let (decided, decision) = reply_pair();
        let clock = self.clock.clone();
        let settled = owner.request(&clock, move |()| self.run(decided));
        StreamJob { decision, settled }
    }

    fn run(self, decided: Reply<PopupDecision>) -> Settled {
        let StreamAccess {
            reserved,
            adapter,
            open,
            policy,
        } = self.access;
        let (input, output) = match open() {
            Ok(streams) => streams,
            Err(err) => {
                let cause = format!("failed to duplicate popup streams: {err}");
                decided.send(&self.clock, PopupDecision::Io(cause.clone()));
                return reserved.settle(Restoration::Failed(cause));
            }
        };
        let snapshot = match StreamSnapshot::capture(adapter, input, output) {
            Ok(snapshot) => snapshot,
            Err(refused) => {
                decided.send(&self.clock, decision_of(refused.cause));
                return reserved.settle(Restoration::Verified(refused.unchanged));
            }
        };
        let conversation = Conversation {
            snapshot: &snapshot,
            clock: &self.clock,
            limit: self.limit,
            write: write_bounded,
        };
        let mut is_cancelled = || self.cancelled.load(Ordering::SeqCst);
        let decision = catch_unwind(AssertUnwindSafe(|| {
            conversation
                .hold(policy, &self.display, &mut is_cancelled, self.on_ready)
                .unwrap_or_else(|decision| decision)
        }))
        .unwrap_or_else(|_| PopupDecision::Io("popup stream owner panicked".to_string()));
        decided.send(&self.clock, decision);
        reserved.settle(snapshot.verify(snapshot.put_back()))
    }
}

/// Bounded writer that names its own surface in a failure.
type Writer = fn(&OwnedFd, &[u8], &Clock, Tick) -> Result<(), PopupDecision>;

/// Checked terminal steps of one request under its limit.
pub(crate) struct Conversation<'a> {
    pub(crate) snapshot: &'a StreamSnapshot,
    pub(crate) clock: &'a Clock,
    pub(crate) limit: Tick,
    pub(crate) write: Writer,
}

impl Conversation<'_> {
    /// Expiry wins over the detail of a failed step.
    pub(crate) fn admit(&self, result: Result<(), PromptError>) -> Result<(), PopupDecision> {
        if self.clock.now().is_before(self.limit) {
            result.map_err(decision_of)
        } else {
            Err(PopupDecision::TimedOut)
        }
    }

    /// Writes `text` under the required image, which must still hold afterwards.
    pub(crate) fn show(&self, text: &str) -> Result<(), PopupDecision> {
        self.admit(self.snapshot.require_configured())?;
        let output = self.snapshot.output();
        (self.write)(output, text.as_bytes(), self.clock, self.limit)?;
        self.admit(self.snapshot.require_configured())
    }

    /// Displays the mandate, arms the input once, asks, and observes the reply.
    fn hold(
        &self,
        policy: HostPolicy,
        display: &str,
        is_cancelled: &mut dyn FnMut() -> bool,
        on_ready: ReadyHook,
    ) -> Result<PopupDecision, PopupDecision> {
        // A host thread may hold the shared buffer for any time. Nothing changes before it is ours.
        let mut source = DescriptorSource::new(self.snapshot, policy, is_cancelled);
        if source.is_cancelled() {
            return Err(PopupDecision::Cancelled);
        }
        self.admit(require_flowing(self.snapshot, self.clock))?;
        self.admit(protect_output(self.snapshot.output_class(), policy))?;
        self.admit(self.snapshot.configure())?;
        self.show(&format!("{display}\n"))?;
        source.arm()?;
        self.show(QUESTION)?;
        on_ready()?;
        Ok(observe_reply(&mut source, self.clock, self.limit))
    }
}

/// Resolves the parent of an ordinary result path once and keeps the final name unresolved.
fn resolve_result(result: &Path) -> Result<(Arc<Directory>, String), PromptError> {
    let failed = |detail: &dyn std::fmt::Display| {
        PromptError::Io(format!("failed to create tmux result file: {detail}"))
    };
    let name = result
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| failed(&"path has no usable file name"))?;
    let parent = match result.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    let resolved = parent.canonicalize().map_err(|err| failed(&err))?;
    let (directory, _) = Directory::open(&resolved).map_err(|err| failed(&err))?;
    Ok((Arc::new(directory), name.to_string()))
}

/// Public outcome of a publication that was rolled back.
pub(crate) fn rolled_back(refusal: Refusal) -> Result<InternalPopupOutcome, PromptError> {
    match refusal {
        Refusal::Failed(detail) => Err(PromptError::Io(detail)),
        Refusal::Expired | Refusal::Revoked => Ok(InternalPopupOutcome::TimedOut),
    }
}

/// Reply of the file owner to one publication.
type Published = Result<Publication, PromptError>;

/// Public outcome of a direct request with the cleanup of its private files. That is `None` while
/// the retained thread still owns the cleanup at the cutoff.
type Filed = (Result<InternalPopupOutcome, PromptError>, Option<Rollback>);

const fn filed(outcome: Result<InternalPopupOutcome, PromptError>) -> Filed {
    (outcome, Some(Rollback::Complete))
}

/// Outcome of a direct request together with the state of everything that it used.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DirectReport {
    pub(crate) outcome: Result<InternalPopupOutcome, PromptError>,
    /// Private files, or `None` while their owner is still at work at the cutoff.
    pub(crate) cleanup: Option<Rollback>,
    /// Streams, or `None` while their owner is still at work at the cutoff.
    pub(crate) streams: Option<Settled>,
}

impl DirectReport {
    /// Adds a file cleanup failure to an error, whose text already names a failed restoration. The
    /// public timeout and decisions stay as they are, so only this report records their cleanup.
    pub(crate) fn into_result(self) -> Result<InternalPopupOutcome, PromptError> {
        match (self.outcome, self.cleanup) {
            (Err(PromptError::Io(detail)), Some(Rollback::Incomplete(fault))) => Err(
                PromptError::Io(format!("{detail}; private cleanup incomplete: {fault:?}")),
            ),
            (outcome, _) => outcome,
        }
    }
}

/// Monitor of one direct request on ordinary, unreserved paths. It performs no stream or
/// filesystem call itself.
pub(crate) struct DirectRun {
    clock: Clock,
    limit: Tick,
    cancelled: Arc<AtomicBool>,
    pub(crate) files: Owner<Ledger>,
    streams: Owner<()>,
}

impl DirectRun {
    /// Fixes the absolute limit, then reserves both retained owners.
    pub(crate) fn begin(clock: Clock, timeout: Duration) -> Result<Self, PromptError> {
        let limit = clock
            .now()
            .plus(timeout)
            .ok_or_else(|| PromptError::Io("popup timeout is not representable".to_string()))?;
        let failed = |err| PromptError::Io(format!("failed to reserve popup owners: {err}"));
        Ok(Self {
            clock,
            limit,
            cancelled: Arc::new(AtomicBool::new(false)),
            files: Owner::start("handfest-popup-files", Ledger::default()).map_err(failed)?,
            streams: Owner::start("handfest-popup-streams", ()).map_err(failed)?,
        })
    }

    /// Displays, observes, restores and publishes one decision.
    pub(crate) fn decide(
        self,
        access: StreamAccess,
        display: &Path,
        result: &Path,
    ) -> DirectReport {
        let path = display.to_path_buf();
        let read = self
            .files
            .request(&self.clock, move |_| read_display(&path));
        let refusal = match read.wait(&self.clock, self.limit) {
            Waited::Ready(Ok(content)) => return self.converse(access, content, result),
            Waited::Ready(Err(err)) => Err(err),
            Waited::Expired => Ok(InternalPopupOutcome::TimedOut),
            Waited::Lost => Err(PromptError::Io(
                "popup display reader ended unexpectedly".to_string(),
            )),
        };
        access.reserved.cancel();
        let (outcome, cleanup) = filed(refusal);
        DirectReport {
            outcome,
            cleanup,
            streams: Some(Settled::Verified),
        }
    }

    fn converse(&self, access: StreamAccess, display: String, result: &Path) -> DirectReport {
        let task = StreamTask {
            access,
            display,
            clock: self.clock.clone(),
            limit: self.limit,
            cancelled: Arc::clone(&self.cancelled),
            on_ready: Box::new(|| Ok(())),
        };
        let job = task.submit(&self.streams);
        let decision = match job.decision.wait(&self.clock, self.limit) {
            Waited::Ready(decision) => decision,
            Waited::Expired => return self.expire(&job, None),
            Waited::Lost => PopupDecision::Io("popup stream owner ended".to_string()),
        };
        // A refusal waits for its restoration no longer than one cleanup interval.
        let until = if decision.bytes().is_some() {
            self.limit
        } else {
            Cutoff::at(self.clock.now()).cleanup.min(self.limit)
        };
        let streams = match job.settled.observe(&self.clock, until) {
            Err(_) => Some(Settled::unverified()),
            Ok(seen) => match seen.map(|seen| seen.split(until)) {
                Some(Ok(settled)) => Some(settled),
                late if until == self.limit => {
                    return self.expire(&job, late.and_then(Result::err));
                }
                _ => None,
            },
        };
        let restored = streams.clone().unwrap_or_else(Settled::unverified);
        let (outcome, cleanup) = self.conclude(restored.confirm(decision), result);
        DirectReport {
            outcome,
            cleanup,
            streams,
        }
    }

    /// Closes authority at expiry and waits for the outstanding stream work up to the cutoff. The
    /// retained stream thread keeps the guard when it has not finished by then. `late` is a
    /// restoration that already arrived.
    fn expire(&self, job: &StreamJob, late: Option<Settled>) -> DirectReport {
        self.cancelled.store(true, Ordering::SeqCst);
        let cutoff = Cutoff::at(self.limit).cleanup;
        let streams = late.or_else(|| match job.settled.wait(&self.clock, cutoff) {
            Waited::Ready(settled) => Some(settled),
            Waited::Expired => None,
            Waited::Lost => Some(Settled::unverified()),
        });
        let (outcome, cleanup) = filed(Ok(InternalPopupOutcome::TimedOut));
        DirectReport {
            outcome,
            cleanup,
            streams,
        }
    }

    fn conclude(&self, decision: PopupDecision, result: &Path) -> Filed {
        let Some(bytes) = decision.bytes() else {
            return filed(match decision {
                PopupDecision::Io(detail) => Err(PromptError::Io(detail)),
                _ => Ok(InternalPopupOutcome::TimedOut),
            });
        };
        let outcome = if decision == PopupDecision::Approved {
            InternalPopupOutcome::Approved
        } else {
            InternalPopupOutcome::Denied
        };
        let publication = self.publish(result.to_path_buf(), bytes);
        let Ok(seen) = publication.observe(&self.clock, self.limit) else {
            let lost = "popup file owner ended".to_string();
            return (Err(PromptError::Io(lost)), None);
        };
        match seen.map(|seen| seen.split(self.limit)) {
            Some(Ok(Ok(Publication::Installed))) => filed(Ok(outcome)),
            Some(Ok(Ok(Publication::RolledBack(refusal, rollback)))) => {
                (rolled_back(refusal), Some(rollback))
            }
            Some(Ok(Err(err))) => filed(Err(err)),
            late => self.withdraw(&publication, late.and_then(Result::err)),
        }
    }

    fn publish(&self, result: PathBuf, bytes: &'static [u8]) -> Pending<Published> {
        let (clock, limit) = (self.clock.clone(), self.limit);
        let cancelled = Arc::clone(&self.cancelled);
        self.files.request(&self.clock, move |ledger| {
            let (directory, name) = resolve_result(&result)?;
            let mut permit = || {
                if !cancelled.load(Ordering::SeqCst) && clock.now().is_before(limit) {
                    Ok(())
                } else {
                    Err(Refusal::Expired)
                }
            };
            let draft = Draft { name: &name, bytes };
            Ok(ledger.publish(&directory, &draft, &mut permit))
        })
    }

    /// Removes a result whose installation was not observed in time. `late` is a reply that already
    /// arrived. A fault of the first rollback is kept, even when this removal succeeds.
    fn withdraw(&self, publication: &Pending<Published>, late: Option<Published>) -> Filed {
        self.cancelled.store(true, Ordering::SeqCst);
        let disposal = self
            .files
            .request(&self.clock, |ledger| ledger.dispose(None));
        let cutoff = Cutoff::at(self.limit).cleanup;
        let cleanup = match disposal.wait(&self.clock, cutoff) {
            Waited::Ready(rollback) => {
                // The same owner answered the publication before it started this removal.
                let first = late.or_else(|| {
                    let reply = publication.poll().ok().flatten()?;
                    Some(reply.split(cutoff).unwrap_or_else(|late| late))
                });
                Some(match first {
                    Some(Ok(Publication::RolledBack(_, first))) => first.and(rollback),
                    _ => rollback,
                })
            }
            Waited::Expired | Waited::Lost => None,
        };
        (Ok(InternalPopupOutcome::TimedOut), cleanup)
    }
}

/// Runs one ordinary prompt on the standard streams of this process.
pub(crate) fn run_ordinary(
    display: &Path,
    result: &Path,
    timeout: Duration,
    policy: HostPolicy,
) -> Result<InternalPopupOutcome, PromptError> {
    if timeout.is_zero() {
        return Ok(InternalPopupOutcome::TimedOut);
    }
    let run = DirectRun::begin(Clock::default(), timeout)?;
    let access = StreamAccess {
        reserved: PROCESS_STREAMS.acquire()?,
        adapter: Arc::new(super::tmux_modes::SystemDescriptors),
        open: Box::new(standard_streams),
        policy,
    };
    run.decide(access, display, result).into_result()
}

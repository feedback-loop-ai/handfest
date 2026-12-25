//! Guarded one-shot submission of the popup program over one connected tmux client.
//!
//! A single loop on the calling thread reads both captures, checks the transcript, sends the
//! program, requests admission and observes the exit, all under the deadline of the attempt.

use std::io;
use std::os::fd::OwnedFd;
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use handfest_anchors::{AnchorError, CommandOutput};
use rustix::io::Errno;

use super::tmux_attempt::{timed_out, Attempt, Verdict};
use super::tmux_capture::{command_result, take_pipes, Drain};
use super::tmux_command::{BoundedCommandOutcome, CommandEvidence};
use super::tmux_control::{connected_pair, send_protected};
use super::tmux_deadline::{Clock, Observed, Pending, Tick};
use super::tmux_launch::{spawn_with, Launch, OwnedChild, Taken};
use super::tmux_outcome::popup_failure;
use super::tmux_protocol::{
    encode_program, fresh_tag, submission_args, ClientBinding, Mismatch, Stage, Transcript,
};
use super::tmux_retirement::Dispatch;
use crate::prompt::PromptError;

/// Part of the cleanup interval that stays reserved after the last command evidence.
const EVIDENCE_RESERVE: Duration = Duration::from_millis(50);

const UNCAPTURED: &str = "popup client output could not be captured";

/// Captured standard output and error of the submission client.
type ClientPipes = (OwnedFd, OwnedFd);

/// Terminal failure of the sole sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendFailure {
    PeerClosed,
    ZeroProgress,
    System(i32),
    /// Failure without an operating system code.
    Transport(io::ErrorKind),
}

impl SendFailure {
    fn detail(self) -> String {
        match self {
            Self::PeerClosed => "popup submission failed: EPIPE".to_string(),
            Self::ZeroProgress => "popup submission failed: zero progress".to_string(),
            Self::System(code) => format!("popup submission failed: errno {code}"),
            Self::Transport(_) => "popup submission failed: transport error".to_string(),
        }
    }
}

#[cfg(not(test))]
fn transmit(socket: &OwnedFd, bytes: &[u8]) -> io::Result<usize> {
    Ok(send_protected(socket, bytes)?)
}

#[cfg(test)]
use self::seams::transmit;

/// First event that ends a submission without a complete transcript.
enum Stop {
    Expired,
    Send(SendFailure),
    /// The transcript or the connected client refused the attempt.
    Mismatch(Mismatch),
    /// The client ended without success.
    Exited,
    Failed(String),
}

impl Stop {
    fn failed(err: impl std::fmt::Display) -> Self {
        Self::Failed(err.to_string())
    }

    /// Whether the end of the client may explain the failure better than the event itself.
    const fn is_refinable(&self) -> bool {
        matches!(
            self,
            Self::Send(_) | Self::Exited | Self::Mismatch(Mismatch::ClientGone)
        )
    }

    /// Public result of this event when the client supplies no better one.
    fn verdict(&self) -> Verdict {
        let detail = match self {
            Self::Expired => return timed_out(),
            Self::Mismatch(Mismatch::ClientGone) => {
                return Err(command_failed("no attached tmux client found".to_string()));
            }
            Self::Send(failure) => failure.detail(),
            Self::Exited => UNCAPTURED.to_string(),
            Self::Mismatch(Mismatch::Malformed(detail)) => (*detail).to_string(),
            Self::Failed(detail) => detail.clone(),
        };
        Err(command_failed(command_io(detail).to_string()))
    }
}

fn command_io(detail: String) -> AnchorError {
    AnchorError::CommandIo {
        program: "tmux".to_string(),
        detail,
    }
}

fn command_failed(detail: String) -> PromptError {
    PromptError::CommandFailed {
        program: "tmux".to_string(),
        detail,
    }
}

/// The program that is still to be sent, with its accounting.
struct Sender {
    socket: Option<OwnedFd>,
    program: Vec<u8>,
    sent: usize,
}

impl Sender {
    /// Applies one send result. Returns whether another send may follow at once.
    fn account(&mut self, result: io::Result<usize>) -> Result<bool, SendFailure> {
        let failure = match result {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => return Ok(true),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Ok(count) if count > 0 => {
                self.sent += count;
                let is_partial = self.sent < self.program.len();
                if !is_partial {
                    // Closing the only sender delivers the end of the program.
                    self.socket = None;
                }
                return Ok(is_partial);
            }
            Ok(_) => SendFailure::ZeroProgress,
            Err(err) => match err.raw_os_error() {
                Some(code) if code == Errno::PIPE.raw_os_error() => SendFailure::PeerClosed,
                Some(code) => SendFailure::System(code),
                None => SendFailure::Transport(err.kind()),
            },
        };
        self.socket = None;
        Err(failure)
    }

    fn is_complete(&self) -> bool {
        self.socket.is_none() && !self.program.is_empty() && self.sent == self.program.len()
    }
}

/// One connected client between its launch and its last observation.
struct Submission<'a> {
    attempt: &'a Attempt,
    args: &'a [&'a str],
    child: Option<OwnedChild<ClientPipes>>,
    sender: Sender,
    stdout: Drain,
    stderr: Drain,
    transcript: Transcript,
    admission: Option<Pending<Result<(), PromptError>>>,
    admitted: bool,
    status: Option<Observed<io::Result<Option<ExitStatus>>>>,
}

/// Submits the popup of `attempt` once and waits for its return.
pub(crate) fn submit(
    attempt: &Attempt,
    binding: ClientBinding,
    args: &[&str],
) -> BoundedCommandOutcome {
    let mut submission = match Submission::open(attempt, binding, args) {
        Ok(submission) => submission,
        Err(stop) => {
            // The attempt keeps the result. At its deadline that is the timeout, whatever stopped.
            attempt.revoke(stop.verdict());
            return failed_submission();
        }
    };
    match submission.monitor() {
        Ok(()) => submission.finish(),
        Err(stop) => submission.abort(&stop),
    }
}

/// Generic runner result. The attempt holds the recorded public error.
fn failed_submission() -> BoundedCommandOutcome {
    BoundedCommandOutcome::Completed(Err(command_io("popup submission failed".to_string())))
}

/// Remaining budget in whole milliseconds. Zero never reaches a child.
pub(crate) fn remaining_ms(clock: &Clock, limit: Tick) -> Option<u64> {
    let span = clock.now().until(limit).min(crate::MAX_TIMEOUT);
    u64::try_from(span.as_millis()).ok().filter(|&ms| ms > 0)
}

fn client_command(args: Vec<String>, input: OwnedFd) -> Command {
    let mut command = Command::new("tmux");
    command
        .args(args)
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

impl<'a> Submission<'a> {
    /// Starts the client with an empty program connection.
    fn open(
        attempt: &'a Attempt,
        binding: ClientBinding,
        args: &'a [&'a str],
    ) -> Result<Self, Stop> {
        let tag = fresh_tag().map_err(Stop::failed)?;
        let client_args = submission_args(&tag).map_err(Stop::Failed)?;
        let (near, far) = connected_pair().map_err(Stop::failed)?;
        let (clock, limit) = (attempt.clock(), attempt.limit());
        let launch = Launch::start(clock, limit, move || {
            spawn_with(client_command(client_args, far), |child| {
                let (stdout, stderr) = take_pipes(child)?;
                Ok((OwnedFd::from(stdout), OwnedFd::from(stderr)))
            })
        })
        .map_err(Stop::failed)?;
        attempt.record_client(launch.disposition());
        let (child, (stdout, stderr)) = match launch.take(clock, limit) {
            Taken::Child(child, pipes) => (child, pipes),
            Taken::Failed(err) => return Err(Stop::failed(err)),
            Taken::Expired => return Err(Stop::Expired),
        };
        Ok(Self {
            attempt,
            args,
            child: Some(child),
            sender: Sender {
                socket: Some(near),
                program: Vec::new(),
                sent: 0,
            },
            stdout: Drain::new(stdout).map_err(Stop::failed)?,
            stderr: Drain::new(stderr).map_err(Stop::failed)?,
            transcript: Transcript::new(tag, binding),
            admission: None,
            admitted: false,
            status: None,
        })
    }

    fn require_live(&self) -> Result<(), Stop> {
        if self.attempt.is_live() {
            Ok(())
        } else {
            Err(Stop::Expired)
        }
    }

    /// Runs until the client succeeded and both captures ended. An unsuccessful exit ends the
    /// attempt at once, whatever is still outstanding on the captures.
    fn monitor(&mut self) -> Result<(), Stop> {
        let (clock, limit) = (self.attempt.clock(), self.attempt.limit());
        loop {
            self.require_live()?;
            let arrived = self.stdout.pump(clock);
            self.transcript.accept(arrived).map_err(Stop::Mismatch)?;
            self.stderr.pump(clock);
            if self.transcript.stage() == Stage::Start {
                self.send_program()?;
            } else if self.transcript.stage() > Stage::Start {
                self.open_admission()?;
            }
            self.poll_child();
            if self.has_failed() {
                return Err(Stop::Exited);
            }
            if self.is_drained() {
                return Ok(());
            }
            clock.pause(limit);
        }
    }

    fn has_failed(&self) -> bool {
        let status = self.status.as_ref().map(Observed::value);
        matches!(status, Some(Ok(Some(status))) if !status.success())
    }

    /// Records the final status once. A wait error keeps the child and loses only the evidence.
    fn poll_child(&mut self) {
        let Some(child) = &mut self.child else {
            return;
        };
        #[cfg(test)]
        let observed = match seams::held_wait() {
            Some(held) => Observed::after(self.attempt.clock(), || held),
            None => child.poll_status(self.attempt.clock()),
        };
        #[cfg(not(test))]
        let observed = child.poll_status(self.attempt.clock());
        if matches!(observed.value(), Ok(None)) {
            return;
        }
        if observed.value().is_ok() {
            self.child = None;
        }
        self.status = Some(observed);
    }

    const fn is_drained(&self) -> bool {
        self.status.is_some() && self.stdout.end().is_some() && self.stderr.end().is_some()
    }

    /// Sends what the connection accepts. The first call encodes the program with the budget that
    /// is left at that moment.
    fn send_program(&mut self) -> Result<(), Stop> {
        if self.sender.program.is_empty() {
            let budget =
                remaining_ms(self.attempt.clock(), self.attempt.limit()).ok_or(Stop::Expired)?;
            self.sender.program =
                encode_program(self.transcript.tag(), self.args, budget).map_err(Stop::Failed)?;
        }
        while let Some(socket) = &self.sender.socket {
            self.require_live()?;
            self.attempt.record_dispatch(Dispatch::Possible);
            let result = transmit(socket, &self.sender.program[self.sender.sent..]);
            let step = self.sender.account(result);
            if step.is_err() && self.sender.sent == 0 {
                self.attempt.record_dispatch(Dispatch::ZeroTransfer);
            }
            // A result observed at the deadline is accounted for, but expiry decides.
            self.require_live()?;
            if !step.map_err(Stop::Send)? {
                break;
            }
        }
        Ok(())
    }

    fn open_admission(&mut self) -> Result<(), Stop> {
        if self.admitted {
            return Ok(());
        }
        let Some(pending) = &self.admission else {
            self.require_live()?;
            self.admission = Some(self.attempt.request_admission());
            return Ok(());
        };
        let reply = pending
            .poll()
            .map_err(|_| Stop::failed("popup admission owner ended"))?;
        if let Some(observed) = reply {
            let admission = observed.admit(self.attempt.limit());
            admission
                .map_err(|_| Stop::Expired)?
                .map_err(Stop::failed)?;
            self.admitted = true;
            #[cfg(test)]
            seams::ADMITTED.set(true);
        }
        Ok(())
    }

    fn into_evidence(self) -> CommandEvidence {
        let (stdout, stdout_end) = self.stdout.into_parts();
        let (stderr, stderr_end) = self.stderr.into_parts();
        CommandEvidence {
            status: self.status,
            stdout: stdout_end,
            stderr: stderr_end,
            output: CommandOutput { stdout, stderr },
        }
    }

    /// Classifies a client that ended with success, or whose status could not be observed.
    fn finish(self) -> BoundedCommandOutcome {
        let attempt = self.attempt;
        let is_whole = self.transcript.is_complete() && self.sender.is_complete() && self.admitted;
        let selected = self.into_evidence().select(attempt.limit());
        if !attempt.is_live() {
            return BoundedCommandOutcome::TimedOut;
        }
        let failed =
            |detail: &str| BoundedCommandOutcome::Completed(Err(command_io(detail.to_string())));
        match selected {
            None => failed(UNCAPTURED),
            Some(_) if !is_whole => failed("popup client ended with an incomplete transcript"),
            Some((_, output)) => {
                // The framed transcript is private and never becomes public output.
                let output = CommandOutput {
                    stdout: Vec::new(),
                    stderr: output.stderr,
                };
                BoundedCommandOutcome::Completed(Ok(output))
            }
        }
    }

    /// Closes the attempt at the first failure, ends the client at once and collects command
    /// evidence up to its limit. A client that is already gone keeps its own status.
    fn abort(mut self, stop: &Stop) -> BoundedCommandOutcome {
        let (attempt, clock) = (self.attempt, self.attempt.clock());
        let cutoff = attempt.revoke(stop.verdict());
        self.sender.socket = None;
        let is_expired = !cutoff.ended.is_before(attempt.limit());
        if let Some(child) = &mut self.child {
            child.terminate();
        }
        let limit = evidence_limit(cutoff.cleanup);
        while !self.is_drained() && clock.now().is_before(limit) {
            #[cfg(test)]
            seams::start_round();
            self.stdout.pump(clock);
            self.stderr.pump(clock);
            self.poll_child();
            clock.pause(limit);
        }
        #[cfg(test)]
        seams::record_stamps(self.status.as_ref(), [&self.stdout, &self.stderr]);
        if is_expired {
            return BoundedCommandOutcome::TimedOut;
        }
        if stop.is_refinable() {
            self.refine_failure(stop, limit);
        }
        failed_submission()
    }

    /// Prefers the result of an unsuccessful client over the recorded event. Only a client that
    /// received the whole program can report the end of a popup.
    fn refine_failure(self, stop: &Stop, limit: Tick) {
        let attempt = self.attempt;
        let was_submitted = matches!(stop, Stop::Exited) && self.sender.is_complete();
        let Some((status, output)) = self.into_evidence().select(limit) else {
            return;
        };
        let is_silent = output.stderr.trim_ascii().is_empty();
        if matches!(stop, Stop::Mismatch(_)) && is_silent {
            return;
        }
        if let Err(err) = command_result("tmux", status, output) {
            attempt.refine(if was_submitted {
                popup_failure(&err)
            } else {
                Err(command_failed(err.to_string()))
            });
        }
    }
}

/// Last tick before which an observation of the command still counts.
fn evidence_limit(cleanup: Tick) -> Tick {
    let reserve = u64::try_from(EVIDENCE_RESERVE.as_nanos()).unwrap_or(u64::MAX);
    Tick::from_ns(cleanup.ns().saturating_sub(reserve))
}

/// Test seams of the calling thread at the send, the final wait and the collected evidence.
#[cfg(test)]
pub(crate) mod seams {
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::os::fd::OwnedFd;
    use std::process::ExitStatus;

    use super::send_protected;
    use crate::tmux::tmux_capture::Drain;
    use crate::tmux::tmux_deadline::{Observed, Tick};

    pub(crate) type SendStep = Box<dyn FnMut(&OwnedFd, &[u8]) -> io::Result<usize>>;
    /// Decides before each poll whether the real wait may be observed. An error is what the poll
    /// reports in its place.
    pub(crate) type WaitStep = Box<dyn FnMut() -> io::Result<bool>>;

    thread_local! {
        pub(crate) static SENDER: RefCell<Option<SendStep>> = const { RefCell::new(None) };
        pub(crate) static WAITER: RefCell<Option<WaitStep>> = const { RefCell::new(None) };
        /// Whether the submission has seen its admission.
        pub(crate) static ADMITTED: Cell<bool> = const { Cell::new(false) };
        /// Runs before each round of observations after the first failure.
        pub(crate) static ROUND: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
        /// When production observed the wait, the end of stdout and the end of stderr.
        pub(crate) static STAMPS: RefCell<[Option<Tick>; 3]> = const { RefCell::new([None; 3]) };
    }

    pub(super) fn start_round() {
        if let Some(mut round) = ROUND.take() {
            round();
            ROUND.set(Some(round));
        }
    }

    pub(super) fn record_stamps<T>(status: Option<&Observed<T>>, streams: [&Drain; 2]) {
        let [stdout, stderr] = streams.map(|stream| stream.end().map(Observed::at));
        STAMPS.set([status.map(Observed::at), stdout, stderr]);
    }

    pub(super) fn transmit(socket: &OwnedFd, bytes: &[u8]) -> io::Result<usize> {
        SENDER.with(|sender| match sender.borrow_mut().as_mut() {
            Some(send) => send(socket, bytes),
            None => Ok(send_protected(socket, bytes)?),
        })
    }

    /// Result that stands in for the real wait, if any.
    pub(super) fn held_wait() -> Option<io::Result<Option<ExitStatus>>> {
        WAITER.with(|waiter| match waiter.borrow_mut().as_mut()?() {
            Ok(true) => None,
            Ok(false) => Some(Ok(None)),
            Err(err) => Some(Err(err)),
        })
    }
}

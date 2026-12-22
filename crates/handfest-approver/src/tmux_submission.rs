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

use super::tmux_attempt::{timed_out, Attempt};
use super::tmux_capture::{command_result, take_pipes, Drain};
use super::tmux_command::{BoundedCommandOutcome, CommandEvidence};
use super::tmux_control::{connected_pair, send_protected};
use super::tmux_deadline::{Clock, Observed, Pending, Tick};
use super::tmux_launch::{spawn_with, Launch, OwnedChild, Taken};
use super::tmux_protocol::{
    encode_program, fresh_tag, submission_args, ClientBinding, Mismatch, Stage, Transcript,
};
use super::tmux_retirement::Dispatch;
use crate::prompt::PromptError;

/// Part of the cleanup interval that stays reserved after the last command evidence.
const EVIDENCE_RESERVE: Duration = Duration::from_millis(50);

/// Captured standard output and error of the submission client.
type ClientPipes = (OwnedFd, OwnedFd);

/// Terminal failure of the sole sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendFailure {
    PeerClosed,
    ZeroProgress,
    System(i32),
}

impl SendFailure {
    fn detail(self) -> String {
        match self {
            Self::PeerClosed => "popup submission failed: EPIPE".to_string(),
            Self::ZeroProgress => "popup submission failed: zero progress".to_string(),
            Self::System(code) => format!("popup submission failed: errno {code}"),
        }
    }
}

#[cfg(not(test))]
use self::send_protected as transmit;

/// Send operation of the calling thread. A test can replace it to choose each single result.
#[cfg(test)]
fn transmit(socket: &OwnedFd, bytes: &[u8]) -> Result<usize, Errno> {
    SENDER.with(|sender| match sender.borrow_mut().as_mut() {
        Some(send) => send(socket, bytes),
        None => send_protected(socket, bytes),
    })
}

#[cfg(test)]
pub(crate) type SendStep = Box<dyn FnMut(&OwnedFd, &[u8]) -> Result<usize, Errno>>;

#[cfg(test)]
thread_local! {
    pub(crate) static SENDER: std::cell::RefCell<Option<SendStep>> =
        const { std::cell::RefCell::new(None) };
}

/// First event that ends a submission without a complete transcript.
enum Stop {
    Expired,
    Send(SendFailure),
    /// The transcript or the connected client refused the attempt.
    Mismatch(Mismatch),
    Failed(String),
}

impl Stop {
    fn failed(err: impl std::fmt::Display) -> Self {
        Self::Failed(err.to_string())
    }

    /// Whether the client may still end by itself and explain the failure.
    const fn keeps_client(&self) -> bool {
        matches!(self, Self::Send(_) | Self::Mismatch(Mismatch::ClientGone))
    }

    /// Public error of this event when the client supplies no better one.
    fn error(&self) -> PromptError {
        let detail = match self {
            Self::Expired => "popup submission expired".to_string(),
            Self::Mismatch(Mismatch::ClientGone) => {
                return command_failed("no attached tmux client found".to_string());
            }
            Self::Send(failure) => failure.detail(),
            Self::Mismatch(Mismatch::Malformed(detail)) => (*detail).to_string(),
            Self::Failed(detail) => detail.clone(),
        };
        command_failed(command_io(detail).to_string())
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
    fn account(&mut self, result: Result<usize, Errno>) -> Result<bool, SendFailure> {
        let failure = match result {
            Err(Errno::INTR) => return Ok(true),
            Err(Errno::AGAIN) => return Ok(false),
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
            Err(Errno::PIPE) => SendFailure::PeerClosed,
            Err(err) => SendFailure::System(err.raw_os_error()),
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
        Err(Stop::Expired) => {
            attempt.revoke(timed_out());
            return BoundedCommandOutcome::TimedOut;
        }
        Err(stop) => {
            attempt.revoke(Err(stop.error()));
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

    /// Runs until the client is gone and both captures ended.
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
            if self.is_drained() {
                return Ok(());
            }
            clock.pause(limit);
        }
    }

    /// Records the final status once. A wait error keeps the child and loses only the evidence.
    fn poll_child(&mut self) {
        let Some(child) = &mut self.child else {
            return;
        };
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

    /// Classifies a client that ended by itself.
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
            None => failed("popup client output could not be captured"),
            Some((status, _)) if status.success() && !is_whole => {
                failed("popup client ended with an incomplete transcript")
            }
            Some((status, output)) => {
                // The framed transcript is private and never becomes public output.
                let output = CommandOutput {
                    stdout: Vec::new(),
                    stderr: output.stderr,
                };
                BoundedCommandOutcome::Completed(command_result("tmux", status, output))
            }
        }
    }

    /// Closes the attempt at the first failure, then collects command evidence up to its limit.
    fn abort(mut self, stop: &Stop) -> BoundedCommandOutcome {
        let (attempt, clock) = (self.attempt, self.attempt.clock());
        let cutoff = attempt.revoke(match stop {
            Stop::Expired => timed_out(),
            stop => Err(stop.error()),
        });
        self.sender.socket = None;
        let is_expired = !cutoff.ended.is_before(attempt.limit());
        let keeps_client = stop.keeps_client() && !is_expired;
        if let Some(child) = self.child.as_mut().filter(|_| !keeps_client) {
            child.terminate();
        }
        let limit = evidence_limit(cutoff.cleanup);
        while !self.is_drained() && clock.now().is_before(limit) {
            self.stdout.pump(clock);
            self.stderr.pump(clock);
            self.poll_child();
            clock.pause(limit);
        }
        if is_expired {
            return BoundedCommandOutcome::TimedOut;
        }
        // The status of a client that this process terminated says nothing about the command.
        if keeps_client {
            self.refine_failure(stop, limit);
        }
        failed_submission()
    }

    /// Prefers the diagnostic of an unsuccessful client over the recorded transport failure.
    fn refine_failure(self, stop: &Stop, limit: Tick) {
        let attempt = self.attempt;
        let Some((status, output)) = self.into_evidence().select(limit) else {
            return;
        };
        let is_silent = output.stderr.trim_ascii().is_empty();
        if matches!(stop, Stop::Mismatch(_)) && is_silent {
            return;
        }
        if let Err(err) = command_result("tmux", status, output) {
            attempt.refine(Err(command_failed(err.to_string())));
        }
    }
}

/// Last tick before which an observation of the command still counts.
fn evidence_limit(cleanup: Tick) -> Tick {
    let reserve = u64::try_from(EVIDENCE_RESERVE.as_nanos()).unwrap_or(u64::MAX);
    Tick::from_ns(cleanup.ns().saturating_sub(reserve))
}

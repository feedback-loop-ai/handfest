//! One bounded question and answer on the controlling terminal of the approver.
//!
//! The reply rule, the quiet window, the terminal images and their restoration are those of the
//! popup. This module adds what a terminal needs that outlives the request: its admission, the
//! hold and the two clears around the question, the end-of-input key and the outcome line.

use std::os::fd::OwnedFd;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use rustix::io::Errno;
use rustix::termios::SpecialCodeIndex;

use super::tmux_control::Cutoff;
use super::tmux_deadline::{Clock, Tick};
use super::tmux_input::{
    keep_quiet, observe_reply, InputFailure, InputKind, InputSource, PopupDecision, Quiet,
};
use super::tmux_modes::{
    DescriptorAdapter, Restoration, StreamSnapshot, Surface, SystemDescriptors,
};
use super::tmux_stream_identity::{Endpoint, StreamClass};
use super::tmux_stream_owner::{decision_of, Conversation, StreamSlot, Unavailable, QUESTION};
use super::tmux_terminal::{require_flowing, write_named};
use crate::prompt::{
    ApprovalOutcome, PromptError, WysiwysPromptView, AMBIGUOUS_INPUT, DEFAULT_DESKTOP_TIMEOUT_SECS,
};

/// Time between the complete mandate and its question. The next queued request can appear at once
/// on the same screen, so an answer is not accepted in the moment its mandate appears.
const HOLD: Duration = Duration::from_secs(1);

const NOTICE: &str = "Typing is not shown. Only one answer is read, and only yes approves.";
const ACCEPTED: &str = "\nAccepted. The mandate above is approved for signing.\n";
const TIMED_OUT: &str = "terminal prompt timed out";

const TERMINAL: Surface = Surface {
    noun: "terminal prompt",
    keeps_framing: true,
};

/// The controlling terminal of this process.
pub(super) static CONTROLLING_TERMINAL: StreamSlot = StreamSlot::new();

/// Why the displayed mandate is not approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Refusal {
    Denied(String),
    /// The terminal could not serve the exchange. No later cause but a failed restoration joins it.
    Failed(String),
}

/// Approval, or its refusal.
type Answer = Result<(), Refusal>;

/// Both directions of one terminal. They are nonblocking from their opening and restoration keeps
/// them so, which bounds the outcome line.
#[derive(Debug)]
pub(crate) struct TerminalChannel {
    pub(crate) input: OwnedFd,
    pub(crate) output: OwnedFd,
    /// Builds what serves one call. Only a test can replace it.
    exchange: fn() -> Exchange,
}

impl TerminalChannel {
    pub(crate) const fn new(input: OwnedFd, output: OwnedFd) -> Self {
        Self {
            input,
            output,
            exchange: Exchange::controlling,
        }
    }

    #[cfg(test)]
    pub(super) const fn served_by(mut self, exchange: fn() -> Exchange) -> Self {
        self.exchange = exchange;
        self
    }

    /// Asks once on the controlling terminal of this process.
    pub(crate) fn ask(
        &self,
        view: &WysiwysPromptView,
        timeout: Option<Duration>,
    ) -> Result<ApprovalOutcome, PromptError> {
        (self.exchange)().run(self, view, timeout)
    }
}

/// Whether this process runs in the foreground of its controlling terminal. The query fails for
/// every other terminal.
fn is_foreground(terminal: &OwnedFd) -> bool {
    rustix::termios::tcgetpgrp(terminal) == Ok(rustix::process::getpgrp())
}

fn failed(detail: impl std::fmt::Display) -> PromptError {
    PromptError::Io(format!("terminal prompt {detail}"))
}

/// Admits both directions by what the capture that follows reads from them, not by a device number.
fn admit_terminal(input: &OwnedFd, output: &OwnedFd) -> Result<(Endpoint, Endpoint), PromptError> {
    let endpoint = |fd| {
        let stat = rustix::fs::fstat(fd);
        stat.map(|stat| Endpoint::of(&stat, StreamClass::Terminal))
            .map_err(|err| failed(format_args!("metadata unavailable: {err}")))
    };
    Ok((endpoint(input)?, endpoint(output)?))
}

fn write_terminal(
    fd: &OwnedFd,
    bytes: &[u8],
    clock: &Clock,
    limit: Tick,
) -> Result<(), PopupDecision> {
    write_named("terminal prompt output", fd, bytes, clock, limit)
}

/// Maps the end of an observation. This source never cancels, so that end is a failure too.
pub(super) fn answer_of(decision: PopupDecision) -> Answer {
    let denied = |reason: &str| Err(Refusal::Denied(reason.to_string()));
    match decision {
        PopupDecision::Approved => Ok(()),
        PopupDecision::DeniedTail => denied(AMBIGUOUS_INPUT),
        PopupDecision::Denied(reason) => Err(Refusal::Denied(reason)),
        PopupDecision::TimedOut => denied(TIMED_OUT),
        PopupDecision::Io(detail) => Err(Refusal::Failed(detail)),
        PopupDecision::Cancelled => Err(Refusal::Failed("terminal prompt was cancelled".into())),
    }
}

/// Runs one step to its end. A panic is a failure, so that the restoration is still reached.
fn protected(step: impl FnOnce() -> Answer) -> Answer {
    let panicked = || Err(Refusal::Failed("terminal prompt panicked".to_string()));
    catch_unwind(AssertUnwindSafe(step)).unwrap_or_else(|_| panicked())
}

/// Runs one step of the ending. Its failure replaces every answer but an earlier failure.
fn after(answer: Answer, step: impl FnOnce() -> Result<(), PromptError>) -> Answer {
    let ended = protected(|| step().or_else(|err| answer_of(decision_of(err))));
    match answer {
        Err(Refusal::Failed(_)) => answer,
        answer => ended.and(answer),
    }
}

/// Unread bytes of the taken terminal, with the keys that its original settings name.
struct TerminalSource<'a>(&'a StreamSnapshot);

impl InputSource for TerminalSource<'_> {
    fn kind(&self) -> InputKind {
        InputKind::Terminal {
            interrupt: self.0.enabled_code(SpecialCodeIndex::VINTR),
        }
    }

    fn end_of_input(&self) -> Option<u8> {
        self.0.enabled_code(SpecialCodeIndex::VEOF)
    }

    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, InputFailure> {
        match rustix::io::read(self.0.input(), buffer) {
            Ok(0) => Err(InputFailure::Failed(
                "terminal prompt disconnected".to_string(),
            )),
            Ok(count) => Ok(count),
            Err(Errno::AGAIN) => Err(InputFailure::WouldBlock),
            Err(err) => Err(InputFailure::Failed(format!(
                "failed to read terminal prompt input: {err}"
            ))),
        }
    }

    /// Pauses. Not every host reports the readiness of its controlling terminal.
    fn wait_readable(&mut self, clock: &Clock, limit: Tick) -> Result<(), InputFailure> {
        clock.pause(limit);
        Ok(())
    }

    fn has_foreign_bytes(&mut self) -> Result<bool, InputFailure> {
        Ok(false)
    }

    fn is_cancelled(&mut self) -> bool {
        false
    }
}

/// One request on one terminal with everything that it uses.
pub(crate) struct Exchange {
    pub(crate) adapter: Arc<dyn DescriptorAdapter>,
    pub(crate) clock: Clock,
    pub(crate) slot: &'static StreamSlot,
    pub(crate) is_foreground: fn(&OwnedFd) -> bool,
}

impl Exchange {
    /// An exchange on the controlling terminal of this process.
    fn controlling() -> Self {
        Self {
            adapter: Arc::new(SystemDescriptors),
            clock: Clock::default(),
            slot: &CONTROLLING_TERMINAL,
            is_foreground,
        }
    }

    /// Displays `view`, reads one answer and restores the terminal. A refusal before the takeover
    /// changes, discards and writes nothing and leaves the slot free.
    pub(crate) fn run(
        &self,
        channel: &TerminalChannel,
        view: &WysiwysPromptView,
        timeout: Option<Duration>,
    ) -> Result<ApprovalOutcome, PromptError> {
        let timeout = timeout.unwrap_or(Duration::from_secs(DEFAULT_DESKTOP_TIMEOUT_SECS));
        let limit = self.clock.now().plus(timeout);
        let limit = limit.ok_or_else(|| failed("timeout is not representable"))?;
        let reserved = self.slot.try_acquire().map_err(|unavailable| {
            failed(match unavailable {
                Unavailable::Held => "is already in use by this process",
                Unavailable::Lost => "is unavailable after a failed restoration, restart required",
            })
        })?;
        let snapshot = match self.take_snapshot(channel) {
            Ok(snapshot) => snapshot,
            Err(refusal) => {
                reserved.cancel();
                return Err(refusal);
            }
        };
        let answer = protected(|| {
            let decision = self.converse(&snapshot, view, limit);
            answer_of(decision.unwrap_or_else(|decision| decision))
        });
        let (answer, restoration) = self.give_back(&snapshot, answer, limit);
        let answer = self.announce(snapshot.output(), answer, limit);
        // The terminal stays ours until its last line is written or given up.
        drop(reserved.settle(restoration));
        match answer {
            Ok(()) => Ok(ApprovalOutcome::Approved),
            Err(Refusal::Denied(reason)) => Ok(ApprovalOutcome::Denied { reason }),
            Err(Refusal::Failed(detail)) => Err(PromptError::Io(detail)),
        }
    }

    /// Admits the terminal without changing it.
    fn take_snapshot(&self, channel: &TerminalChannel) -> Result<StreamSnapshot, PromptError> {
        if !(self.is_foreground)(&channel.input) {
            return Err(failed("refused: approver is not in the foreground"));
        }
        let duplicate = |fd: &OwnedFd| {
            fd.try_clone()
                .map_err(|err| failed(format_args!("descriptor could not be duplicated: {err}")))
        };
        let (input, output) = (duplicate(&channel.input)?, duplicate(&channel.output)?);
        let adapter = Arc::clone(&self.adapter);
        let snapshot =
            StreamSnapshot::capture_for(TERMINAL, admit_terminal, adapter, input, output)
                .map_err(|refused| refused.cause)?;
        // Elsewhere the readiness of a controlling terminal is not proven.
        if cfg!(target_os = "linux") {
            require_flowing(&snapshot, &self.clock)?;
        }
        Ok(snapshot)
    }

    /// Takes the terminal over, shows the mandate, asks and observes the reply.
    fn converse(
        &self,
        snapshot: &StreamSnapshot,
        view: &WysiwysPromptView,
        limit: Tick,
    ) -> Result<PopupDecision, PopupDecision> {
        let clock = &self.clock;
        let conversation = Conversation {
            snapshot,
            clock,
            limit,
            write: write_terminal,
        };
        let mut source = TerminalSource(snapshot);
        conversation.admit(snapshot.configure())?;
        // This proves that the terminal can be cleared before anything is shown on it.
        conversation.admit(snapshot.discard_typeahead())?;
        conversation.show(&format!("\n{}\n{NOTICE}\n", view.format_display()))?;
        self.hold(limit);
        conversation.admit(snapshot.discard_typeahead())?;
        // One clear does not end a paste that is still arriving.
        keep_quiet(&mut source, clock, limit, Quiet::default())?;
        conversation.show(QUESTION.trim_end_matches(' '))?;
        conversation.admit(snapshot.discard_typeahead())?;
        // The question looks complete only once nothing more is discarded.
        conversation.show(" ")?;
        Ok(observe_reply(&mut source, clock, limit))
    }

    fn hold(&self, limit: Tick) {
        let end = self.clock.now().plus(HOLD);
        let end = end.map_or(limit, |end| end.min(limit));
        while self.clock.now().is_before(end) {
            self.clock.pause(end);
        }
    }

    /// Checks, clears and restores the terminal and decides what remains of `answer`.
    fn give_back(
        &self,
        snapshot: &StreamSnapshot,
        answer: Answer,
        limit: Tick,
    ) -> (Answer, Restoration) {
        let answer = after(answer, || snapshot.require_configured());
        let answer = after(answer, || snapshot.discard_typeahead());
        let restoration = snapshot.verify(snapshot.put_back());
        let unverified = match &restoration {
            Restoration::Verified(_) => {
                let is_late = !self.clock.now().is_before(limit);
                let answer = match answer {
                    Ok(()) | Err(Refusal::Denied(_)) if is_late => {
                        answer_of(PopupDecision::TimedOut)
                    }
                    answer => answer,
                };
                return (answer, restoration);
            }
            Restoration::InputTerminalLost => "terminal prompt lost its terminal",
            Restoration::Failed(detail) => detail,
        };
        let detail = match answer {
            Err(Refusal::Failed(cause)) => format!("{cause}; {unverified}"),
            Ok(()) | Err(Refusal::Denied(_)) => unverified.to_string(),
        };
        (Err(Refusal::Failed(detail)), restoration)
    }

    /// Writes the outcome line. An approval stands only if its line was written before `limit`.
    fn announce(&self, output: &OwnedFd, answer: Answer, limit: Tick) -> Answer {
        let accepted = || write_terminal(output, ACCEPTED.as_bytes(), &self.clock, limit);
        let answer = answer.and_then(|()| accepted().or_else(answer_of));
        if let Err(Refusal::Denied(reason) | Refusal::Failed(reason)) = &answer {
            let line = format!("\nNot approved: {reason}. Nothing was signed.\n");
            let end = Cutoff::at(self.clock.now()).cleanup;
            // The refusal stands whether or not its line can be written.
            drop(write_terminal(output, line.as_bytes(), &self.clock, end));
        }
        answer
    }
}

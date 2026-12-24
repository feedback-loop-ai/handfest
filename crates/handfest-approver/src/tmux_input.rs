//! Lossless popup input observation: one reply line, then positive evidence of quiet.

use std::time::Duration;

use super::tmux_deadline::{Clock, Observed, Tick, POLL_INTERVAL};
use super::tmux_reply::{interrupted, ReplyBuffer, INTERRUPTED};
use crate::prompt::ApprovalOutcome;

/// Interval that must stay empty after an affirmative line, and the CR to LF cutoff.
pub(crate) const QUIET_WINDOW: Duration = Duration::from_millis(25);

/// Every read requests this much so a packet-mode pipe never discards a suffix.
pub(crate) const READ_BYTES: usize = 4096;
const _: () = assert!(READ_BYTES >= rustix::pipe::PIPE_BUF);

/// Meaning of an empty source, fixed when the descriptor was admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputKind {
    /// Terminal with the interrupt byte that was active before the prompt changed its mode.
    Terminal { interrupt: Option<u8> },
    /// Pipe or named FIFO. Quiet is meaningful because this process is the only reader.
    Fifo,
    /// Regular file or null device. An empty read never proves that no byte was missed.
    Finite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InputFailure {
    WouldBlock,
    Interrupted,
    Failed(String),
}

/// The sole consuming reader of one admitted descriptor.
pub(crate) trait InputSource {
    fn kind(&self) -> InputKind;
    /// Byte that ends an open terminal reply as end of input. Popup sources have none.
    fn end_of_input(&self) -> Option<u8> {
        None
    }
    /// One nonblocking read into the whole buffer.
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, InputFailure>;
    /// Bounded readiness wait on an open source. A timeout is success.
    fn wait_readable(&mut self, clock: &Clock, limit: Tick) -> Result<(), InputFailure>;
    /// Reports bytes held in an embedding host's shared read-ahead. They can only veto.
    fn has_foreign_bytes(&mut self) -> Result<bool, InputFailure>;
    /// External cancellation, checked around every wait.
    fn is_cancelled(&mut self) -> bool;
}

/// Typed end of an observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PopupDecision {
    Approved,
    /// Ambiguous input followed the reply line. Kept apart because only this denial survives a lost
    /// terminal.
    DeniedTail,
    Denied(String),
    TimedOut,
    Cancelled,
    Io(String),
}

impl PopupDecision {
    /// Exact result file content, when the decision may publish one.
    pub(crate) const fn bytes(&self) -> Option<&'static [u8]> {
        match self {
            Self::Approved => Some(b"approved\n"),
            Self::DeniedTail | Self::Denied(_) => Some(b"denied\n"),
            Self::TimedOut | Self::Cancelled | Self::Io(_) => None,
        }
    }
}

/// One read slice with its single tick, or a verified empty sample.
struct Sample {
    bytes: Vec<u8>,
    at: Tick,
    /// The source is open and would block, so waiting for readiness cannot spin.
    open: bool,
}

/// Progress of a quiet window. The default is a window without an earlier line.
#[derive(Debug, Default)]
pub(crate) struct Quiet {
    /// Completion of a bare terminal CR that may still be the first half of CRLF.
    carriage_return: Option<Tick>,
    /// Completion of the first verified empty sample.
    since: Option<Tick>,
}

struct Observation<'a, S> {
    source: &'a mut S,
    clock: &'a Clock,
    limit: Tick,
}

type Step<T> = Result<T, PopupDecision>;

/// Reads one reply and observes the source until the reply is refused, proven quiet or expired.
pub(crate) fn observe_reply<S: InputSource>(
    source: &mut S,
    clock: &Clock,
    limit: Tick,
) -> PopupDecision {
    let mut observation = Observation {
        source,
        clock,
        limit,
    };
    let line = observation.read_line();
    let kept = line.and_then(|quiet| keep_quiet(source, clock, limit, quiet));
    kept.map_or_else(|refusal| refusal, |()| closed_quietly(source.kind()))
}

/// Requires that nothing arrives for one complete quiet window that ends by `limit`. Success says
/// only that, so it can never be read as an approval.
pub(crate) fn keep_quiet<S: InputSource>(
    source: &mut S,
    clock: &Clock,
    limit: Tick,
    quiet: Quiet,
) -> Result<(), PopupDecision> {
    let mut observation = Observation {
        source,
        clock,
        limit,
    };
    observation.observe_quiet(quiet)
}

/// Decision after an affirmative line and its complete quiet window.
fn closed_quietly(kind: InputKind) -> PopupDecision {
    match kind {
        InputKind::Terminal { .. } | InputKind::Fifo => PopupDecision::Approved,
        InputKind::Finite => PopupDecision::Io(
            "popup input source cannot prove that no further input arrived".to_string(),
        ),
    }
}

/// Splits a terminal slice at its first delimiter, or at one of the active `keys`.
fn terminal_break(slice: &[u8], keys: [Option<u8>; 2]) -> Option<usize> {
    slice
        .iter()
        .position(|&byte| byte == b'\n' || byte == b'\r' || keys.contains(&Some(byte)))
}

impl<S: InputSource> Observation<'_, S> {
    /// Turns an adapter result into evidence. Expiry wins over whatever was observed.
    fn admit<T>(&self, observed: Observed<Result<T, InputFailure>>) -> Step<Option<T>> {
        match observed.admit(self.limit) {
            Err(_) => Err(PopupDecision::TimedOut),
            Ok(Ok(value)) => Ok(Some(value)),
            Ok(Err(InputFailure::WouldBlock)) => Ok(None),
            Ok(Err(InputFailure::Interrupted)) => {
                Err(PopupDecision::Denied(INTERRUPTED.to_string()))
            }
            Ok(Err(InputFailure::Failed(detail))) => Err(PopupDecision::Io(detail)),
        }
    }

    fn next_slice(&mut self) -> Step<Sample> {
        if self.source.is_cancelled() {
            return Err(PopupDecision::Cancelled);
        }
        let mut buffer = vec![0; READ_BYTES];
        let observed = Observed::after(self.clock, || self.source.read(&mut buffer));
        let at = observed.at();
        let count = self.admit(observed)?;
        if count == Some(0) && matches!(self.source.kind(), InputKind::Terminal { .. }) {
            return Err(PopupDecision::Io("popup terminal disconnected".to_string()));
        }
        buffer.truncate(count.unwrap_or_default());
        Ok(Sample {
            bytes: buffer,
            at,
            open: count.is_none(),
        })
    }

    /// Waits until `until` at most. A closed source sleeps, since polling it would return at once.
    fn wait(&mut self, open: bool, until: Tick) -> Step<()> {
        let until = until.min(self.limit);
        if !open {
            self.clock.pause(until);
            return Ok(());
        }
        let observed = Observed::after(self.clock, || self.source.wait_readable(self.clock, until));
        self.admit(observed).map(drop)
    }

    fn read_line(&mut self) -> Step<Quiet> {
        let mut reply = ReplyBuffer::default();
        loop {
            let sample = self.next_slice()?;
            if sample.bytes.is_empty() {
                if !sample.open {
                    return self.end_line(reply.closed(), sample.at, false);
                }
                self.wait(true, self.limit)?;
                continue;
            }
            let done = match self.source.kind() {
                InputKind::Terminal { interrupt } => {
                    self.apply_terminal(&mut reply, &sample, interrupt)?
                }
                InputKind::Fifo | InputKind::Finite => self.apply_piped(&mut reply, &sample)?,
            };
            if let Some(quiet) = done {
                return Ok(quiet);
            }
        }
    }

    fn apply_piped(&self, reply: &mut ReplyBuffer, sample: &Sample) -> Step<Option<Quiet>> {
        match reply.accept(&sample.bytes) {
            None => Ok(None),
            Some([]) => {
                let outcome = std::mem::take(reply).classify_line();
                self.end_line(outcome, sample.at, false).map(Some)
            }
            Some(_) => Err(PopupDecision::DeniedTail),
        }
    }

    fn apply_terminal(
        &self,
        reply: &mut ReplyBuffer,
        sample: &Sample,
        interrupt: Option<u8>,
    ) -> Step<Option<Quiet>> {
        let end_of_input = self.source.end_of_input();
        let Some(end) = terminal_break(&sample.bytes, [interrupt, end_of_input]) else {
            reply.push(&sample.bytes);
            return Ok(None);
        };
        reply.push(&sample.bytes[..end]);
        if Some(sample.bytes[end]) == interrupt {
            return self.end_line(interrupted(), sample.at, false).map(Some);
        }
        if Some(sample.bytes[end]) == end_of_input {
            return self.end_line(reply.closed(), sample.at, false).map(Some);
        }
        let bare_return = &sample.bytes[end..] == b"\r";
        let complete = bare_return || matches!(&sample.bytes[end..], b"\n" | b"\r\n");
        if !complete {
            return Err(PopupDecision::DeniedTail);
        }
        self.end_line(reply.classify_body(), sample.at, bare_return)
            .map(Some)
    }

    /// A refusal needs no quiet. An affirmative needs a complete window before the limit.
    fn end_line(&self, outcome: ApprovalOutcome, at: Tick, bare_return: bool) -> Step<Quiet> {
        if let ApprovalOutcome::Denied { reason } = outcome {
            return Err(PopupDecision::Denied(reason));
        }
        self.window_after(at)?;
        Ok(Quiet {
            carriage_return: bare_return.then_some(at),
            since: None,
        })
    }

    /// End of a quiet window that starts at `at`, or expiry when it cannot fit.
    fn window_after(&self, at: Tick) -> Step<Tick> {
        at.plus(QUIET_WINDOW)
            .filter(|end| *end <= self.limit)
            .ok_or(PopupDecision::TimedOut)
    }

    /// Only a read that began at or after the end closes the window. The time of an earlier read can
    /// pass that end while its reader stalls, with a further byte unseen.
    fn observe_quiet(&mut self, mut quiet: Quiet) -> Step<()> {
        loop {
            let began = self.clock.now();
            let sample = self.next_slice()?;
            if !sample.bytes.is_empty() {
                quiet = self.finish_crlf(&quiet, &sample)?;
                continue;
            }
            let first = quiet.since.is_none();
            let since = *quiet.since.get_or_insert(sample.at);
            let end = self.window_after(since)?;
            let closing = !began.is_before(end);
            if first || closing {
                self.require_no_foreign_bytes()?;
            }
            if closing {
                return Ok(());
            }
            let next = sample.at.plus(POLL_INTERVAL).unwrap_or(end);
            self.wait(sample.open, next.min(end))?;
        }
    }

    /// Only an LF directly after a bare CR, observed strictly inside its cutoff, is not a tail.
    fn finish_crlf(&self, quiet: &Quiet, sample: &Sample) -> Step<Quiet> {
        let timely = quiet
            .carriage_return
            .and_then(|at| at.plus(QUIET_WINDOW))
            .is_some_and(|cutoff| sample.at.is_before(cutoff));
        if !timely || sample.bytes != b"\n" {
            return Err(PopupDecision::DeniedTail);
        }
        self.end_line(ApprovalOutcome::Approved, sample.at, false)
    }

    fn require_no_foreign_bytes(&mut self) -> Step<()> {
        let observed = Observed::after(self.clock, || self.source.has_foreign_bytes());
        match self.admit(observed)? {
            Some(true) => Err(PopupDecision::DeniedTail),
            Some(false) | None => Ok(()),
        }
    }
}

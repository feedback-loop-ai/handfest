//! Bounded terminal and pipe input and output on admitted descriptors.

use std::io::{self, BufRead};
use std::os::fd::OwnedFd;

use rustix::event::{poll, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::time::Timespec;

use super::tmux_deadline::{Clock, Observed, Tick, POLL_INTERVAL};
use super::tmux_input::{InputFailure, InputKind, InputSource, PopupDecision};
use super::tmux_modes::StreamSnapshot;
use super::tmux_stream_identity::StreamClass;
use crate::prompt::PromptError;

/// Property of the front end that was compiled into the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostPolicy {
    /// The process exists only for this prompt. Otherwise another program embeds the call and may
    /// have buffered standard input or changed its signal handling.
    pub(crate) is_dedicated: bool,
}

/// Readiness of one descriptor for `interest`, waiting no longer than one poll interval.
pub(crate) fn wait_ready(
    fd: &OwnedFd,
    interest: PollFlags,
    clock: &Clock,
    limit: Tick,
) -> Result<PollFlags, Errno> {
    let span = clock.now().until(limit).min(POLL_INTERVAL);
    let timeout = Timespec::try_from(span).map_err(|_| Errno::INVAL)?;
    let mut descriptors = [PollFd::new(fd, interest)];
    poll(&mut descriptors, Some(&timeout))?;
    Ok(descriptors[0].revents())
}

/// Requires terminals that currently accept output. A stopped terminal is never resumed here.
pub(crate) fn require_flowing(snapshot: &StreamSnapshot, clock: &Clock) -> Result<(), PromptError> {
    let terminals = [
        (snapshot.input_class(), snapshot.input()),
        (snapshot.output_class(), snapshot.output()),
    ];
    for (class, fd) in terminals {
        let flowing = class != StreamClass::Terminal
            || wait_ready(fd, PollFlags::OUT, clock, clock.now()) == Ok(PollFlags::OUT);
        if !flowing {
            let noun = snapshot.surface().noun;
            return Err(PromptError::Io(format!(
                "{noun} terminal output is suspended or unavailable"
            )));
        }
    }
    Ok(())
}

/// Establishes that a broken capture pipe is reported as an error instead of a signal.
#[cfg(target_os = "linux")]
pub(crate) fn protect_output(output: StreamClass, _policy: HostPolicy) -> Result<(), PromptError> {
    use nix::sys::signal::{SigSet, Signal};
    if output == StreamClass::Terminal {
        return Ok(());
    }
    // This runs on the single-use stream thread, which keeps the signal blocked until it ends.
    let mut blocked = SigSet::empty();
    blocked.add(Signal::SIGPIPE);
    let mask = blocked.thread_block();
    require_blocked(mask.and_then(|()| SigSet::thread_get_mask()))
}

/// Requires a readable mask that really withholds the signal of a broken pipe.
#[cfg(target_os = "linux")]
pub(crate) fn require_blocked(
    mask: nix::Result<nix::sys::signal::SigSet>,
) -> Result<(), PromptError> {
    if mask.is_ok_and(|mask| mask.contains(nix::sys::signal::Signal::SIGPIPE)) {
        Ok(())
    } else {
        Err(unprotected_output())
    }
}

/// Only the dedicated executable can rely on the Rust runtime ignoring the signal.
#[cfg(target_os = "macos")]
pub(crate) fn protect_output(output: StreamClass, policy: HostPolicy) -> Result<(), PromptError> {
    if output == StreamClass::Terminal || policy.is_dedicated {
        Ok(())
    } else {
        Err(unprotected_output())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn protect_output(output: StreamClass, _policy: HostPolicy) -> Result<(), PromptError> {
    if output == StreamClass::Terminal {
        Ok(())
    } else {
        Err(unprotected_output())
    }
}

fn unprotected_output() -> PromptError {
    PromptError::Io("popup capture pipe output cannot be protected on this host".to_string())
}

/// A successful write without progress is an error. It must never be repeated in a loop.
pub(crate) const fn progress(written: Result<usize, Errno>) -> Result<usize, Errno> {
    match written {
        Ok(0) => Err(Errno::IO),
        written => written,
    }
}

/// Writes popup output. See [`write_named`].
pub(crate) fn write_bounded(
    fd: &OwnedFd,
    bytes: &[u8],
    clock: &Clock,
    limit: Tick,
) -> Result<(), PopupDecision> {
    write_named("tmux popup output", fd, bytes, clock, limit)
}

/// Writes all of `bytes` before `limit` on a nonblocking descriptor. A failure reports `name`.
pub(crate) fn write_named(
    name: &str,
    fd: &OwnedFd,
    bytes: &[u8],
    clock: &Clock,
    limit: Tick,
) -> Result<(), PopupDecision> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let written = Observed::after(clock, || rustix::io::write(fd, rest))
            .admit(limit)
            .map_err(|_| PopupDecision::TimedOut)?;
        let blocked = match progress(written) {
            Ok(count) => {
                rest = &rest[count..];
                continue;
            }
            Err(Errno::AGAIN) => wait_ready(fd, PollFlags::OUT, clock, limit).map(drop),
            Err(err) => Err(err),
        };
        match blocked {
            Ok(()) | Err(Errno::INTR) => {}
            Err(err) => {
                return Err(PopupDecision::Io(format!("failed to write {name}: {err}")));
            }
        }
    }
    Ok(())
}

/// Reads the admitted input descriptor. The embedding buffer is never a source of answers.
pub(crate) struct DescriptorSource<'a> {
    snapshot: &'a StreamSnapshot,
    shared_buffer: Option<io::StdinLock<'static>>,
    is_cancelled: &'a mut dyn FnMut() -> bool,
}

impl<'a> DescriptorSource<'a> {
    pub(crate) fn new(
        snapshot: &'a StreamSnapshot,
        policy: HostPolicy,
        is_cancelled: &'a mut dyn FnMut() -> bool,
    ) -> Self {
        let shared_buffer = (!policy.is_dedicated).then(|| io::stdin().lock());
        Self {
            snapshot,
            shared_buffer,
            is_cancelled,
        }
    }

    /// Discards stale typeahead once, directly before the question. Pipes keep their data.
    pub(crate) fn arm(&mut self) -> Result<(), PopupDecision> {
        if self.snapshot.input_class() == StreamClass::Terminal {
            if let Some(buffer) = &mut self.shared_buffer {
                let stale = buffered_bytes(buffer).map_err(failure_decision)?;
                buffer.consume(stale);
            }
        }
        self.snapshot
            .discard_typeahead()
            .map_err(|err| PopupDecision::Io(err.to_string()))
    }
}

/// Refuses an event that no read can explain. A hung up terminal reports an error as well. The
/// next read resolves that, because it still returns a retained tail.
pub(crate) fn require_readable(ready: PollFlags) -> Result<(), InputFailure> {
    if !ready.contains(PollFlags::HUP) && ready.intersects(PollFlags::ERR | PollFlags::NVAL) {
        return Err(InputFailure::Failed(
            "popup input descriptor failed".to_string(),
        ));
    }
    Ok(())
}

fn failure_decision(failure: InputFailure) -> PopupDecision {
    PopupDecision::Io(format!("popup input buffer unavailable: {failure:?}"))
}

/// Length of the shared read-ahead. An empty nonblocking source has none.
fn buffered_bytes(buffer: &mut io::StdinLock<'static>) -> Result<usize, InputFailure> {
    match buffer.fill_buf() {
        Ok(bytes) => Ok(bytes.len()),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(0),
        Err(err) => Err(InputFailure::Failed(err.to_string())),
    }
}

impl From<Errno> for InputFailure {
    fn from(err: Errno) -> Self {
        match err {
            Errno::AGAIN => Self::WouldBlock,
            Errno::INTR => Self::Interrupted,
            err => Self::Failed(err.to_string()),
        }
    }
}

impl InputSource for DescriptorSource<'_> {
    fn kind(&self) -> InputKind {
        match self.snapshot.input_class() {
            StreamClass::Terminal => InputKind::Terminal {
                interrupt: self.snapshot.active_interrupt(),
            },
            StreamClass::Pipe => InputKind::Fifo,
            StreamClass::Regular | StreamClass::NullDevice => InputKind::Finite,
        }
    }

    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, InputFailure> {
        Ok(rustix::io::read(self.snapshot.input(), buffer)?)
    }

    fn wait_readable(&mut self, clock: &Clock, limit: Tick) -> Result<(), InputFailure> {
        require_readable(wait_ready(
            self.snapshot.input(),
            PollFlags::IN,
            clock,
            limit,
        )?)
    }

    fn has_foreign_bytes(&mut self) -> Result<bool, InputFailure> {
        match &mut self.shared_buffer {
            Some(buffer) => Ok(buffered_bytes(buffer)? > 0),
            None => Ok(false),
        }
    }

    fn is_cancelled(&mut self) -> bool {
        (self.is_cancelled)()
    }
}

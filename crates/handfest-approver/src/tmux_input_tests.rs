//! Observation decisions with a scripted source and a controlled clock.
//!
//! The script separates when a byte becomes available from when the observer learns about it, so a
//! wrong early decision reaches the same assertion as a correct late one.

use std::collections::{BTreeMap, VecDeque};

use super::tmux_deadline::{Clock, Tick};
use super::tmux_input::{
    observe_reply, InputFailure, InputKind, InputSource, PopupDecision, READ_BYTES,
};
use super::tmux_reply::{ambiguous, denied, ReplyBuffer};
use crate::prompt::ApprovalOutcome;

const MS: u64 = 1_000_000;
/// Clock offset, so no scripted time is close to zero.
const ORIGIN: u64 = 1_000;

const TERMINAL: InputKind = InputKind::Terminal {
    interrupt: Some(0x03),
};

/// What a read returns once it is available.
#[derive(Debug, Clone)]
enum Event {
    Bytes(Vec<u8>),
    End,
    Fail(InputFailure),
}

struct Script {
    clock: Clock,
    kind: InputKind,
    arrivals: VecDeque<(u64, Event)>,
    /// Completion time of single reads by their index.
    read_ends: BTreeMap<usize, u64>,
    /// Waits that would end inside `[from, to)` end at `to`.
    stalls: Vec<(u64, u64)>,
    foreign_from: Option<u64>,
    cancelled_from: Option<u64>,
    reads: usize,
    waits: usize,
    slices: Vec<usize>,
}

impl Script {
    fn new(kind: InputKind, arrivals: impl IntoIterator<Item = (u64, Event)>) -> Self {
        Self {
            clock: Clock::controlled(ORIGIN, true),
            kind,
            arrivals: arrivals.into_iter().collect(),
            read_ends: BTreeMap::new(),
            stalls: Vec::new(),
            foreign_from: None,
            cancelled_from: None,
            reads: 0,
            waits: 0,
            slices: Vec::new(),
        }
    }

    fn typed(kind: InputKind, arrivals: &[(u64, &[u8])]) -> Self {
        let events = arrivals
            .iter()
            .map(|&(at, bytes)| (at, Event::Bytes(bytes.to_vec())));
        Self::new(kind, events)
    }

    fn stalling(mut self, from: u64, to: u64) -> Self {
        self.stalls.push((from, to));
        self
    }

    fn read_ending(mut self, index: usize, at: u64) -> Self {
        self.read_ends.insert(index, at);
        self
    }

    fn now_us(&self) -> u64 {
        self.clock.now().ns() / 1_000 - ORIGIN * 1_000
    }

    fn move_to(&self, at: u64) {
        let target = (ORIGIN + at) * MS;
        self.clock.set_ns(target.max(self.clock.now().ns()));
    }

    /// Runs the production decision with its limit at `limit`.
    fn decide(&mut self, limit: u64) -> PopupDecision {
        let clock = self.clock.clone();
        observe_reply(self, &clock, Tick::from_ns((ORIGIN + limit) * MS))
    }
}

impl InputSource for Script {
    fn kind(&self) -> InputKind {
        self.kind
    }

    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, InputFailure> {
        assert_eq!(
            buffer.len(),
            READ_BYTES,
            "every read asks for a full packet"
        );
        let now = self.now_us();
        let available = self
            .arrivals
            .front()
            .is_some_and(|(at, _)| at * 1_000 <= now);
        let event = available.then(|| self.arrivals[0].1.clone());
        if available && !matches!(event, Some(Event::End)) {
            self.arrivals.pop_front();
        }
        if let Some(end) = self.read_ends.get(&self.reads) {
            self.move_to(*end);
        }
        self.reads += 1;
        assert!(self.reads < 1_000, "the observer spins");
        match event {
            None => Err(InputFailure::WouldBlock),
            Some(Event::End) => Ok(0),
            Some(Event::Fail(failure)) => Err(failure),
            Some(Event::Bytes(bytes)) => {
                buffer[..bytes.len()].copy_from_slice(&bytes);
                self.slices.push(bytes.len());
                Ok(bytes.len())
            }
        }
    }

    fn wait_readable(&mut self, clock: &Clock, limit: Tick) -> Result<(), InputFailure> {
        self.waits += 1;
        let limit = limit.ns() / MS - ORIGIN;
        let next = self.arrivals.front().map_or(limit, |(at, _)| *at);
        let wake = next.min(limit).max(self.now_us() / 1_000);
        let stalled = self
            .stalls
            .iter()
            .find(|(from, to)| (*from..*to).contains(&wake));
        self.move_to(stalled.map_or(wake, |(_, to)| *to));
        assert_eq!(clock.now(), self.clock.now());
        Ok(())
    }

    fn has_foreign_bytes(&mut self) -> Result<bool, InputFailure> {
        Ok(self
            .foreign_from
            .is_some_and(|at| at * 1_000 <= self.now_us()))
    }

    fn is_cancelled(&mut self) -> bool {
        self.cancelled_from
            .is_some_and(|at| at * 1_000 <= self.now_us())
    }
}

fn refused(reason: &str) -> PopupDecision {
    PopupDecision::Denied(reason.to_string())
}

const UNCONFIRMED: &str = "operator did not confirm approval";
const AT_EOF: &str = "operator closed prompt before newline (EOF)";

/// Every way to deliver `bytes` in one read or in two.
fn splits(bytes: &[u8]) -> Vec<Vec<(u64, Vec<u8>)>> {
    let mut deliveries = vec![vec![(0, bytes.to_vec())]];
    for middle in 1..bytes.len() {
        let (head, rest) = bytes.split_at(middle);
        deliveries.push(vec![(0, head.to_vec()), (3, rest.to_vec())]);
    }
    deliveries
}

#[test]
fn popup_reply_grammar_is_exact_and_bounded() {
    let classify = |line: &[u8]| {
        let mut reply = ReplyBuffer::default();
        reply.push(line);
        reply.classify_line()
    };
    assert_eq!(classify(b"yes"), ApprovalOutcome::Approved);
    assert_eq!(classify(b"yes\r"), ApprovalOutcome::Approved);
    for (line, reason) in [
        (b"".as_slice(), "operator declined (default No)"),
        (b"  ", "operator declined (default No)"),
        (b"n", "operator denied request"),
        (b"NO", "operator denied request"),
        (b"YES", UNCONFIRMED),
        (b" yes", UNCONFIRMED),
        (b"yes ", UNCONFIRMED),
        (b"yes\r\r", UNCONFIRMED),
        (b"y\0es", UNCONFIRMED),
        (b"y\xffes", UNCONFIRMED),
    ] {
        assert_eq!(classify(line), denied(reason), "{line:?}");
    }
    assert_eq!(classify(&[b'a'; 1024]), denied(UNCONFIRMED));
    let too_long = denied("operator input exceeded maximum reply length");
    assert_eq!(classify(&[b'a'; 1025]), too_long);

    let mut split = ReplyBuffer::default();
    split.push(&[b' '; 1024]);
    split.push(b"yes");
    assert_eq!(split.closed(), too_long);
    assert_eq!(split.classify_body(), too_long);
}

type Case = (&'static str, Script, u64, PopupDecision);

fn failing(failure: InputFailure) -> (u64, Event) {
    (0, Event::Fail(failure))
}

fn yes() -> (u64, Event) {
    (0, Event::Bytes(b"yes\n".to_vec()))
}

fn broken() -> InputFailure {
    InputFailure::Failed("broken".to_string())
}

/// Approvals, refusals and source failures with ample time.
fn decided_cases() -> Vec<Case> {
    let fifo = InputKind::Fifo;
    let finite = InputKind::Finite;
    let interrupted = "operator interrupted prompt";
    let unproven = "popup input source cannot prove that no further input arrived";
    vec![
        (
            "quiet_fifo",
            Script::new(fifo, [yes()]),
            500,
            PopupDecision::Approved,
        ),
        (
            "closed_fifo",
            Script::new(fifo, [yes(), (0, Event::End)]),
            500,
            PopupDecision::Approved,
        ),
        (
            "no",
            Script::typed(fifo, &[(0, b"no\n")]),
            500,
            refused("operator denied request"),
        ),
        (
            "empty_eof",
            Script::new(fifo, [(0, Event::End)]),
            500,
            refused("operator closed prompt (EOF)"),
        ),
        (
            "partial_eof",
            Script::new(fifo, [(0, Event::Bytes(b"yes".to_vec())), (1, Event::End)]),
            500,
            refused(AT_EOF),
        ),
        (
            "eintr",
            Script::new(fifo, [failing(InputFailure::Interrupted)]),
            500,
            refused(interrupted),
        ),
        (
            "eintr_after_line",
            Script::new(fifo, [yes(), failing(InputFailure::Interrupted)]),
            500,
            refused(interrupted),
        ),
        (
            "read_failure",
            Script::new(fifo, [failing(broken())]),
            500,
            PopupDecision::Io("broken".to_string()),
        ),
        (
            "reader_loss_after_line",
            Script::new(TERMINAL, [yes(), (2, Event::End)]),
            500,
            PopupDecision::Io("popup terminal disconnected".to_string()),
        ),
        (
            "finite_source",
            Script::new(finite, [yes(), (0, Event::End)]),
            500,
            PopupDecision::Io(unproven.to_string()),
        ),
    ]
}

/// The same evidence at and around the limit.
fn expiring_cases() -> Vec<Case> {
    let fifo = InputKind::Fifo;
    let finite = InputKind::Finite;
    vec![
        (
            "no_input",
            Script::new(fifo, []),
            100,
            PopupDecision::TimedOut,
        ),
        (
            "arrival_at_limit",
            Script::typed(fifo, &[(100, b"yes\n")]),
            100,
            PopupDecision::TimedOut,
        ),
        (
            "refusal_at_limit",
            Script::typed(fifo, &[(100, b"no\n")]),
            100,
            PopupDecision::TimedOut,
        ),
        (
            "under_25_ms_left",
            Script::new(fifo, [yes()]),
            24,
            PopupDecision::TimedOut,
        ),
        // The window would end exactly at the limit, which is expired.
        (
            "exactly_25_ms_left",
            Script::new(fifo, [yes()]),
            25,
            PopupDecision::TimedOut,
        ),
        (
            "26_ms_left",
            Script::new(fifo, [yes()]),
            26,
            PopupDecision::Approved,
        ),
        // Parsing comes before the budget decision.
        (
            "refusal_with_1_ms_left",
            Script::typed(fifo, &[(0, b"no\n")]),
            1,
            refused("operator denied request"),
        ),
        (
            "delayed_first_empty_sample",
            Script::new(fifo, [yes()]).read_ending(1, 30),
            54,
            PopupDecision::TimedOut,
        ),
        (
            "finite_probe_at_limit",
            Script::new(finite, [yes(), (0, Event::End)]).read_ending(1, 100),
            100,
            PopupDecision::TimedOut,
        ),
        (
            "eintr_at_limit",
            Script::new(fifo, [failing(InputFailure::Interrupted)]).read_ending(0, 100),
            100,
            PopupDecision::TimedOut,
        ),
        (
            "failure_at_limit",
            Script::new(fifo, [failing(broken())]).read_ending(0, 100),
            100,
            PopupDecision::TimedOut,
        ),
    ]
}

#[test]
fn popup_observation_classifies_refusal_error_and_expiry() {
    let fifo = InputKind::Fifo;
    let cases = decided_cases().into_iter().chain(expiring_cases());
    for (label, mut script, limit, expected) in cases {
        let decision = script.decide(limit);
        assert_eq!(decision, expected, "{label}");
        let bytes = match expected {
            PopupDecision::Approved => Some(b"approved\n".as_slice()),
            PopupDecision::Denied(_) | PopupDecision::DeniedTail => Some(b"denied\n".as_slice()),
            _ => None,
        };
        assert_eq!(decision.bytes(), bytes, "{label}");
    }

    // A closed FIFO is always readable. The observer paces itself instead of spinning.
    let mut hung_fifo = Script::new(fifo, [yes(), (0, Event::End)]);
    assert_eq!(hung_fifo.decide(500), PopupDecision::Approved, "hung_fifo");
    assert!(hung_fifo.reads <= 8, "hung_fifo: {} reads", hung_fifo.reads);
    assert_eq!(hung_fifo.waits, 0, "hung_fifo");
    assert_eq!(
        hung_fifo.now_us(),
        25_000,
        "hung_fifo keeps the whole window"
    );

    let mut cancelled = Script::typed(fifo, &[(0, b"yes\n")]);
    cancelled.cancelled_from = Some(10);
    assert_eq!(cancelled.decide(500), PopupDecision::Cancelled);
}

#[test]
fn popup_observation_normalizes_one_return_at_every_split() {
    let pipe = InputKind::Fifo;
    for (kind, line, expected) in [
        (pipe, b"yes\n".as_slice(), PopupDecision::Approved),
        (pipe, b"yes\r\n", PopupDecision::Approved),
        (pipe, b"yes\r\r\n", refused(UNCONFIRMED)),
        (TERMINAL, b"yes\n", PopupDecision::Approved),
        (TERMINAL, b"yes\r\n", PopupDecision::Approved),
        (TERMINAL, b"yes\r\r\n", PopupDecision::DeniedTail),
        (TERMINAL, b"yes\r\r", PopupDecision::DeniedTail),
        (TERMINAL, b"\ryes\r", PopupDecision::DeniedTail),
    ] {
        for delivery in splits(line) {
            let events = delivery
                .iter()
                .map(|(at, bytes)| (*at, Event::Bytes(bytes.clone())));
            let mut script = Script::new(kind, events);
            let decision = script.decide(500);
            let is_blank_first = kind == TERMINAL && delivery[0].1 == b"\r";
            let expected = if is_blank_first {
                refused("operator declined (default No)")
            } else {
                expected.clone()
            };
            assert_eq!(decision, expected, "{kind:?} {delivery:?}");
            let sizes: Vec<usize> = delivery.iter().map(|(_, bytes)| bytes.len()).collect();
            assert!(sizes.starts_with(&script.slices), "{sizes:?}");
        }
    }
    // A bare return never ends a pipe line.
    let mut unterminated = Script::new(
        pipe,
        [(0, Event::Bytes(b"yes\r".to_vec())), (1, Event::End)],
    );
    assert_eq!(unterminated.decide(500), refused(AT_EOF));
}

#[test]
fn popup_observation_rejects_buffered_and_delayed_trailing_byte() {
    let line = (0, b"yes\n".as_slice());
    let kinds = [InputKind::Fifo, TERMINAL];

    for kind in kinds {
        // An unterminated tail in the same buffer.
        let mut same_buffer = Script::typed(kind, &[(0, b"yes\nx")]);
        assert_eq!(same_buffer.decide(500), PopupDecision::DeniedTail);
        assert_eq!(same_buffer.now_us(), 0, "a buffered tail needs no wait");

        // Line and empty sample S at 0, byte available at S + 10 ms, observation released at
        // S + 27 ms, after the boundary at S + 25 ms. The limit is far away.
        let mut delayed = Script::typed(kind, &[line, (10, b"n")]).stalling(1, 27);
        assert_eq!(delayed.decide(500), PopupDecision::DeniedTail);
        assert_eq!(delayed.now_us(), 27_000, "released after the boundary");
        assert_eq!(delayed.slices, [4, 1], "line first, then the late byte");

        // The closing check is inclusive.
        let mut closing = Script::typed(kind, &[line, (25, b"n")]);
        assert_eq!(closing.decide(500), PopupDecision::DeniedTail);
        assert_eq!(closing.now_us(), 25_000);

        // A byte after the closing check is no longer part of this observation.
        let mut later = Script::typed(kind, &[line, (26, b"n")]);
        assert_eq!(later.decide(500), PopupDecision::Approved);
        assert_eq!(later.now_us(), 25_000);
    }

    // Read-ahead of an embedding host vetoes at both ends of the window.
    for (from, expected) in [
        (0, PopupDecision::DeniedTail),
        (10, PopupDecision::DeniedTail),
        (25, PopupDecision::DeniedTail),
        (26, PopupDecision::Approved),
    ] {
        let mut embedded = Script::typed(InputKind::Fifo, &[line]);
        embedded.foreign_from = Some(from);
        assert_eq!(embedded.decide(500), expected, "foreign byte at {from} ms");
    }
    assert_eq!(
        PopupDecision::DeniedTail.bytes(),
        Some(b"denied\n".as_slice())
    );
}

#[test]
fn tmux_terminal_delimiter_uses_one_slice_time() {
    let ret = (0, b"yes\r".as_slice());

    // A bare return is complete by itself after one quiet window, also with 40 ms left.
    let mut bare = Script::typed(TERMINAL, &[ret]);
    assert_eq!(bare.decide(40), PopupDecision::Approved);
    assert_eq!(bare.now_us(), 25_000);
    // A negative return needs no window at all.
    let mut negative = Script::typed(TERMINAL, &[(0, b"no\r")]);
    assert_eq!(negative.decide(1), refused("operator denied request"));
    assert_eq!(negative.now_us(), 0);
    // Everything behind a delimiter in the same slice is a tail, whatever the first line says.
    let mut tail = Script::typed(TERMINAL, &[(0, b"no\ryes\r")]);
    assert_eq!(tail.decide(500), PopupDecision::DeniedTail);
    assert_eq!(
        PopupDecision::DeniedTail.bytes(),
        Some(b"denied\n".as_slice())
    );
    let mut parts = Script::typed(TERMINAL, &[(0, b"no\r"), (0, b"yes\r")]);
    assert_eq!(parts.decide(500), refused("operator denied request"));

    // The first empty sample is delayed until 8 ms. The quiet window starts there.
    let mut delayed = Script::typed(TERMINAL, &[ret]).read_ending(1, 8);
    assert_eq!(delayed.decide(60), PopupDecision::Approved);
    assert_eq!(delayed.now_us(), 33_000);
    // The CRLF cutoff still counts from the return. The line feed waits from 24 ms on.
    let feed = (24, b"\n".as_slice());
    for (seen, limit, expected, end) in [
        (24, 60, PopupDecision::Approved, 49_000),
        (25, 500, PopupDecision::DeniedTail, 25_000),
        (26, 500, PopupDecision::DeniedTail, 26_000),
    ] {
        let mut script = Script::typed(TERMINAL, &[ret, feed])
            .read_ending(1, 8)
            .stalling(19, seen);
        assert_eq!(
            script.decide(limit),
            expected,
            "line feed seen at {seen} ms"
        );
        assert_eq!(script.now_us(), end, "line feed seen at {seen} ms");
    }
    // The delayed line feed starts a complete window of its own.
    let mut short = Script::typed(TERMINAL, &[ret, feed]);
    assert_eq!(short.decide(48), PopupDecision::TimedOut);
    // A second line feed and a line feed with a suffix are tails.
    for tail in [b"\n\n".as_slice(), b"\nx"] {
        let mut script = Script::typed(TERMINAL, &[ret, (5, tail)]);
        assert_eq!(script.decide(500), PopupDecision::DeniedTail, "{tail:?}");
    }
    let mut twice = Script::typed(TERMINAL, &[ret, (5, b"\n"), (6, b"\n")]);
    assert_eq!(twice.decide(500), PopupDecision::DeniedTail);
}

#[test]
fn popup_observation_interrupt_byte_follows_the_saved_mode() {
    let interrupted = refused("operator interrupted prompt");
    for (active, bytes, expected) in [
        (Some(0x03), b"ye\x03".as_slice(), interrupted.clone()),
        (Some(0x03), b"ye\x03s\r", interrupted.clone()),
        (Some(0xff), b"ye\xff\r", interrupted.clone()),
        (Some(0x00), b"ye\x00\r", interrupted.clone()),
        (Some(0xff), b"ye\x00\r", refused(UNCONFIRMED)),
        (Some(0x00), b"ye\xff\r", refused(UNCONFIRMED)),
        (None, b"yes\x03\r", refused(UNCONFIRMED)),
        (Some(0x03), b"yes\r\x03", PopupDecision::DeniedTail),
    ] {
        let kind = InputKind::Terminal { interrupt: active };
        let mut script = Script::typed(kind, &[(0, bytes)]);
        assert_eq!(script.decide(500), expected, "{active:?} {bytes:?}");
    }
    assert_eq!(
        ambiguous(),
        denied("ambiguous multi-line TTY input rejected"),
        "the reason that a tail carries"
    );
}

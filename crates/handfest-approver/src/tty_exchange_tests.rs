//! Admission, conversation and input of the terminal prompt on real pseudoterminals.
//!
//! Every trial runs one exchange on a thread of its own. Its script runs on that thread, at each
//! clock sample and around each adapter call, so a step happens at an observed terminal state and
//! never after a sleep. The clock advances with each pause, so an exchange that should have ended
//! always ends.

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::os::fd::OwnedFd;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustix::fs::{fcntl_getfl, fcntl_setfl, Mode, OFlags};
use rustix::io::{ioctl_fionread, Errno};
use rustix::termios::{
    tcflow, tcgetattr, Action, ControlModes, InputModes, LocalModes, OutputModes, SpecialCodeIndex,
    Termios,
};

use super::terminal_tests::new_slot;
use super::tests::{sample_view, Terminal};
use super::tmux_deadline::Clock;
use super::tmux_modes::{DescriptorAdapter, StreamSnapshot, SystemDescriptors};
use super::tmux_stream_owner::StreamSlot;
use super::tty_exchange::{Exchange, TerminalChannel, CONTROLLING_TERMINAL};
use crate::prompt::{ApprovalOutcome, ApprovalPrompt, PromptError, TtyPrompt};

/// Bound of every wait. It only ends a hang.
const PATIENCE: Duration = Duration::from_secs(120);
/// Time of the clock at the start of every trial.
pub(super) const START_MS: u64 = 1_000;
const MS: u64 = 1_000_000;

pub(super) const NOTICE: &str =
    "Typing is not shown. Only one answer is read, and only yes approves.\n";
pub(super) const QUESTION: &str = "\nApprove and sign this mandate? [yes/N]: ";
pub(super) const ACCEPTED: &str = "\nAccepted. The mandate above is approved for signing.\n";
pub(super) const AMBIGUOUS: &str = "ambiguous multi-line TTY input rejected";
pub(super) const EXPIRED: &str = "terminal prompt timed out";
pub(super) const DENIED: &str = "operator denied request";
const UNCONFIRMED: &str = "operator did not confirm approval";
/// Byte that a test writes behind the output of the exchange. All earlier output arrived with it.
const MARK: u8 = 0x01;

pub(super) fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < PATIENCE, "{what} never happened");
        std::thread::sleep(Duration::from_micros(100));
    }
}

#[derive(Default)]
struct Seen {
    text: Vec<u8>,
    marks: usize,
}

/// Pseudoterminal whose other end can close, with everything that it showed.
pub(super) struct Screen {
    master: Mutex<Option<OwnedFd>>,
    pub(super) slave: OwnedFd,
    seen: Mutex<Seen>,
    marks: AtomicUsize,
}

impl Screen {
    pub(super) fn open(change: impl FnOnce(&mut Termios)) -> Arc<Self> {
        let Terminal { master, slave } = Terminal::open(change);
        let flags = fcntl_getfl(&master).unwrap();
        fcntl_setfl(&master, flags | OFlags::NONBLOCK).unwrap();
        Arc::new(Self {
            master: Mutex::new(Some(master)),
            slave,
            seen: Mutex::default(),
            marks: AtomicUsize::new(0),
        })
    }

    pub(super) fn direction(&self, direction: OFlags) -> OwnedFd {
        let name = rustix::termios::ttyname(&self.slave, Vec::new()).unwrap();
        let flags = direction | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        rustix::fs::open(name, flags, Mode::empty()).unwrap()
    }

    pub(super) fn channel(&self) -> TerminalChannel {
        TerminalChannel::new(
            self.direction(OFlags::RDONLY),
            self.direction(OFlags::WRONLY),
        )
    }

    /// Attributes in comparable form.
    pub(super) fn settings(&self) -> String {
        format!("{:?}", tcgetattr(&self.slave))
    }

    /// Everything shown so far, without carriage returns and marks.
    pub(super) fn shown(&self) -> String {
        let mut seen = self.seen.lock().unwrap();
        if let Some(master) = &*self.master.lock().unwrap() {
            let mut chunk = [0; 4096];
            while let Ok(count @ 1..) = rustix::io::read(master, &mut chunk) {
                let marks = chunk[..count].iter().filter(|&&byte| byte == MARK);
                seen.marks += marks.count();
                let text = chunk[..count].iter().copied();
                seen.text
                    .extend(text.filter(|&byte| byte != MARK && byte != b'\r'));
            }
        }
        String::from_utf8_lossy(&seen.text).into_owned()
    }

    /// Everything that was written before this call. The output must not be stopped.
    pub(super) fn settled(&self) -> String {
        let marks = self.marks.fetch_add(1, Ordering::SeqCst) + 1;
        assert_eq!(rustix::io::write(&self.slave, &[MARK]), Ok(1));
        let mut shown = String::new();
        eventually("output", || {
            shown = self.shown();
            self.seen.lock().unwrap().marks >= marks
        });
        shown
    }

    /// Unread input that the terminal would give to a reader.
    pub(super) fn queued(&self) -> u64 {
        ioctl_fionread(&self.slave).unwrap()
    }

    /// Writes what the other end takes at once.
    pub(super) fn type_some(&self, bytes: &[u8]) -> Result<usize, Errno> {
        let master = self.master.lock().unwrap();
        rustix::io::write(master.as_ref().unwrap(), bytes)
    }

    /// Types `bytes` and waits until the terminal holds them.
    pub(super) fn type_queued(&self, bytes: &[u8]) {
        let expected = self.queued() + bytes.len() as u64;
        assert_eq!(self.type_some(bytes), Ok(bytes.len()));
        eventually("input", || self.queued() >= expected);
    }

    /// Closes the other end and waits until the terminal itself is gone. A child that another test
    /// starts at the same time holds a copy until it executes its program.
    #[cfg(target_os = "linux")]
    pub(super) fn hang_up(&self) {
        drop(self.master.lock().unwrap().take());
        eventually("hangup", || tcgetattr(&self.slave).is_err());
    }

    pub(super) fn stop_output(&self) {
        tcflow(&self.slave, Action::OOff).unwrap();
    }

    pub(super) fn resume_output(&self) {
        tcflow(&self.slave, Action::OOn).unwrap();
    }
}

/// Change of terminal attributes.
type Change = fn(&mut Termios);

/// Moment on the thread of the exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum At {
    Sample,
    Before(&'static str),
    After(&'static str),
}

/// Observed state of one running exchange.
pub(super) struct Probe {
    pub(super) screen: Arc<Screen>,
    /// Clock of the exchange. Reading it here runs no script.
    clock: Clock,
    calls: Mutex<Vec<&'static str>>,
    answered: AtomicBool,
    /// Time at which the original settings began to come back, or zero.
    restored_ns: AtomicU64,
}

impl Probe {
    /// How often `operation` was called, a running call included.
    pub(super) fn count(&self, operation: &str) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|&&call| call == operation).count()
    }

    pub(super) fn now_ms(&self) -> u64 {
        self.clock.now().ns() / MS
    }

    pub(super) fn advance_to(&self, ms: u64) {
        self.clock.advance_to(ms * MS);
    }

    /// Whether the answer was queued and then taken by the only reader.
    pub(super) fn is_read(&self) -> bool {
        self.answered.load(Ordering::SeqCst) && self.screen.queued() == 0
    }

    /// Whether the complete mandate is shown and its question is not.
    pub(super) fn is_holding(&self) -> bool {
        self.screen.settled().ends_with(NOTICE)
    }

    /// Whether the complete question is the last thing shown.
    pub(super) fn is_asking(&self) -> bool {
        self.screen.settled().ends_with(QUESTION)
    }

    fn enter(&self, operation: &'static str) {
        if operation == "set_attributes" && self.count(operation) == 2 {
            let now = self.clock.now().ns();
            self.restored_ns.store(now, Ordering::SeqCst);
        }
        self.calls.lock().unwrap().push(operation);
    }
}

type Script = Box<dyn Fn(&Probe, At) -> Option<Errno> + Send + Sync>;

/// Runs the script and the answer of one trial and serves its adapter calls.
struct Director {
    probe: Probe,
    script: Script,
    answer: Option<Vec<u8>>,
    /// Change of the numbered reading of the attributes, counted from zero.
    misread: Option<(usize, Change)>,
}

impl Director {
    /// Runs the script, then types the answer once the whole question shows.
    fn reach(&self, at: At) -> Result<(), Errno> {
        let failure = (self.script)(&self.probe, at);
        if let Some(answer) = &self.answer {
            let is_open = !self.probe.answered.load(Ordering::SeqCst);
            if is_open && self.probe.is_asking() {
                self.probe.screen.type_queued(answer);
                self.probe.answered.store(true, Ordering::SeqCst);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn call<T>(
        &self,
        operation: &'static str,
        run: impl FnOnce() -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        self.probe.enter(operation);
        self.reach(At::Before(operation))?;
        let result = run();
        self.reach(At::After(operation))?;
        result
    }
}

struct Hooked(Arc<Director>);

impl DescriptorAdapter for Hooked {
    fn attributes(&self, fd: &OwnedFd) -> Result<Termios, Errno> {
        let index = self.0.probe.count("attributes");
        let read = || SystemDescriptors.attributes(fd);
        let mut attributes = self.0.call("attributes", read)?;
        if let Some((_, change)) = self.0.misread.filter(|(at, _)| *at == index) {
            change(&mut attributes);
        }
        Ok(attributes)
    }

    fn set_attributes(&self, fd: &OwnedFd, attributes: &Termios) -> Result<(), Errno> {
        let set = || SystemDescriptors.set_attributes(fd, attributes);
        self.0.call("set_attributes", set)
    }

    fn flags(&self, fd: &OwnedFd) -> Result<OFlags, Errno> {
        self.0.call("flags", || SystemDescriptors.flags(fd))
    }

    fn set_flags(&self, fd: &OwnedFd, flags: OFlags) -> Result<(), Errno> {
        let set = || SystemDescriptors.set_flags(fd, flags);
        self.0.call("set_flags", set)
    }

    fn discard_input(&self, fd: &OwnedFd) -> Result<(), Errno> {
        let discard = || SystemDescriptors.discard_input(fd);
        self.0.call("discard_input", discard)
    }
}

/// One exchange with its script and its limit.
pub(super) struct Trial {
    screen: Arc<Screen>,
    pub(super) slot: &'static StreamSlot,
    pub(super) channel: TerminalChannel,
    pub(super) timeout: Option<Duration>,
    is_foreground: fn(&OwnedFd) -> bool,
    answer: Option<Vec<u8>>,
    script: Script,
    /// Whether the moment that `once` waits for has come.
    is_done: Option<Arc<AtomicBool>>,
    pub(super) misread: Option<(usize, Change)>,
}

impl Trial {
    pub(super) fn new(screen: &Arc<Screen>) -> Self {
        Self {
            screen: Arc::clone(screen),
            slot: new_slot(),
            channel: screen.channel(),
            timeout: Some(Duration::from_secs(5)),
            is_foreground: |_| true,
            answer: None,
            script: Box::new(|_, _| None),
            is_done: None,
            misread: None,
        }
    }

    pub(super) const fn on(mut self, slot: &'static StreamSlot) -> Self {
        self.slot = slot;
        self
    }

    pub(super) const fn within_ms(mut self, ms: u64) -> Self {
        self.timeout = Some(Duration::from_millis(ms));
        self
    }

    pub(super) fn answering(mut self, answer: &[u8]) -> Self {
        self.answer = Some(answer.to_vec());
        self
    }

    /// Runs `script` at every moment. Its error replaces the adapter call or its result.
    pub(super) fn scripted(
        mut self,
        script: impl Fn(&Probe, At) -> Option<Errno> + Send + Sync + 'static,
    ) -> Self {
        self.script = Box::new(script);
        self
    }

    /// Runs `script` until the first moment at which it returns true. That moment has to come.
    pub(super) fn once(
        mut self,
        script: impl Fn(&Probe, At) -> bool + Send + Sync + 'static,
    ) -> Self {
        let is_done = Arc::new(AtomicBool::new(false));
        self.is_done = Some(Arc::clone(&is_done));
        self.scripted(move |probe, at| {
            if !is_done.load(Ordering::SeqCst) && script(probe, at) {
                is_done.store(true, Ordering::SeqCst);
            }
            None
        })
    }

    /// Fails the numbered call of `operation`, counted from zero.
    pub(super) fn failing(self, operation: &'static str, index: usize, errno: Errno) -> Self {
        self.scripted(move |probe, at| {
            let is_due = at == At::Before(operation) && probe.count(operation) == index + 1;
            is_due.then_some(errno)
        })
    }

    pub(super) fn run(self) -> Ended {
        let is_done = self.is_done.clone();
        let (outcome, mut ended) = self.perform();
        ended.result = outcome.expect("no panic reaches the caller");
        let is_missed = is_done.is_some_and(|done| !done.load(Ordering::SeqCst));
        assert!(!is_missed, "the script never ran: {:?}", ended.result);
        ended
    }

    /// Runs an exchange that has to pass its panic on.
    pub(super) fn run_to_a_panic(self) -> Ended {
        let (outcome, ended) = self.perform();
        assert!(outcome.is_err(), "returned {outcome:?}");
        ended
    }

    fn perform(self) -> (std::thread::Result<Outcome>, Ended) {
        let before = self.screen.settings();
        let start = self.screen.shown().len();
        let clock = Clock::controlled(START_MS, true);
        let director = Arc::new(Director {
            probe: Probe {
                screen: Arc::clone(&self.screen),
                clock: clock.clone(),
                calls: Mutex::default(),
                answered: AtomicBool::new(false),
                restored_ns: AtomicU64::new(0),
            },
            script: self.script,
            answer: self.answer,
            misread: self.misread,
        });
        let watching = Arc::clone(&director);
        let exchange = Exchange {
            adapter: Arc::new(Hooked(Arc::clone(&director))),
            clock: clock.watched(move |_| {
                // A sample has no result that a script could replace.
                let _ = watching.reach(At::Sample);
            }),
            slot: self.slot,
            is_foreground: self.is_foreground,
        };
        let (channel, timeout) = (self.channel, self.timeout);
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let run = || exchange.run(&channel, &sample_view(), timeout);
            let outcome = catch_unwind(AssertUnwindSafe(run));
            // The descriptors are closed before the next trial counts the free ones.
            drop(channel);
            drop(done.send(outcome));
        });
        let outcome = finished.recv_timeout(PATIENCE);
        let ended = Ended {
            result: Err(PromptError::Io("no result".to_string())),
            is_unchanged: self.screen.settings() == before,
            director,
            start,
        };
        (outcome.expect("the exchange returns"), ended)
    }
}

type Outcome = Result<ApprovalOutcome, PromptError>;

/// Result of one trial with what it left on the terminal.
pub(super) struct Ended {
    pub(super) result: Outcome,
    pub(super) is_unchanged: bool,
    director: Arc<Director>,
    start: usize,
}

impl Ended {
    pub(super) fn probe(&self) -> &Probe {
        &self.director.probe
    }

    /// Output of this trial.
    pub(super) fn shown(&self) -> String {
        self.probe().screen.settled()[self.start..].to_string()
    }

    pub(super) fn restored_at_ms(&self) -> u64 {
        self.probe().restored_ns.load(Ordering::SeqCst) / MS
    }

    fn require(&self, result: &Outcome, line: &str) {
        assert_eq!(&self.result, result);
        assert!(self.is_unchanged, "the original settings are back");
        let shown = self.shown();
        assert!(shown.ends_with(line), "{line:?} is not last in {shown:?}");
        assert_eq!(shown.contains("Accepted"), line == ACCEPTED, "{shown:?}");
    }

    /// Requires an approval with its line and the original settings.
    pub(super) fn require_approved(&self) {
        self.require(&Ok(ApprovalOutcome::Approved), ACCEPTED);
    }

    /// Requires a denial with its line and the original settings.
    pub(super) fn require_denied(&self, reason: &str) {
        let denied = ApprovalOutcome::Denied {
            reason: reason.to_string(),
        };
        self.require(&Ok(denied), &not_approved(reason));
    }

    /// Requires a prompt failure with its line and the original settings.
    pub(super) fn require_failed(&self, detail: &str) {
        let failure = Err(PromptError::Io(detail.to_string()));
        self.require(&failure, &not_approved(detail));
    }

    /// Requires a refusal that left the terminal exactly as it was.
    pub(super) fn require_untouched(&self, detail: &str) {
        assert_eq!(self.result, Err(PromptError::Io(detail.to_string())));
        assert!(self.is_unchanged);
        assert_eq!(self.shown(), "", "nothing is written");
        for operation in ["set_attributes", "set_flags", "discard_input"] {
            assert_eq!(self.probe().count(operation), 0, "{operation}");
        }
    }

    pub(super) fn require_no_question(&self) {
        let shown = self.shown();
        assert!(!shown.contains("Approve and sign"), "asked: {shown:?}");
    }
}

pub(super) fn not_approved(reason: &str) -> String {
    format!("\nNot approved: {reason}. Nothing was signed.\n")
}

/// Settings that would alter, hide or withhold bytes in both directions.
fn translating(settings: &mut Termios) {
    settings.input_modes = InputModes::all() - InputModes::IGNBRK;
    settings.output_modes |= OutputModes::OCRNL | OutputModes::ONLRET;
    #[cfg(target_os = "linux")]
    {
        settings.output_modes |= OutputModes::OLCUC;
    }
    settings.local_modes |= LocalModes::ICANON
        | LocalModes::ISIG
        | LocalModes::IEXTEN
        | LocalModes::ECHO
        | LocalModes::ECHONL
        | LocalModes::ECHOCTL;
}

#[test]
fn tty_one_yes_approves_the_shown_mandate_from_every_start() {
    let view = format!("\n{}\n{NOTICE}{QUESTION}", sample_view().format_display());
    let starts: [(&str, Change); 3] = [
        ("canonical", |_| {}),
        ("noncanonical", Termios::make_raw),
        ("translating", translating),
    ];
    for (start, change) in starts {
        for answer in [b"yes\n".as_slice(), b"yes\r", b"yes\r\n"] {
            let ended = Trial::new(&Screen::open(change)).answering(answer).run();
            assert_eq!(ended.result, Ok(ApprovalOutcome::Approved), "{start}");
            assert!(ended.is_unchanged, "{start}");
            let shown = ended.shown();
            let line = shown.strip_prefix(&view);
            let line = line.unwrap_or_else(|| panic!("{start} altered the view: {shown:?}"));
            // The outcome line follows the restoration, so the original output settings apply.
            assert!(line.eq_ignore_ascii_case(ACCEPTED), "{start}: {line:?}");
        }
    }
}

/// Terminal that reports the attributes last set on it, whatever framing they have.
struct Framed(Mutex<Vec<Termios>>);

impl Framed {
    fn new(screen: &Screen) -> Arc<Self> {
        let mut original = tcgetattr(&screen.slave).unwrap();
        original.control_modes.remove(ControlModes::CSIZE);
        original.control_modes |= ControlModes::CS7 | ControlModes::PARENB;
        Arc::new(Self(Mutex::new(vec![original])))
    }

    fn framing(&self) -> Vec<ControlModes> {
        let framing = ControlModes::CSIZE | ControlModes::PARENB;
        let set = self.0.lock().unwrap();
        set.iter().map(|set| set.control_modes & framing).collect()
    }
}

impl DescriptorAdapter for Framed {
    fn attributes(&self, _: &OwnedFd) -> Result<Termios, Errno> {
        Ok(self.0.lock().unwrap().last().unwrap().clone())
    }

    fn set_attributes(&self, _: &OwnedFd, attributes: &Termios) -> Result<(), Errno> {
        self.0.lock().unwrap().push(attributes.clone());
        Ok(())
    }
}

#[test]
fn tty_character_framing_is_kept_only_for_the_terminal_prompt() {
    let screen = Screen::open(Termios::make_raw);
    let framed = Framed::new(&screen);
    let exchange = Exchange {
        adapter: Arc::clone(&framed) as Arc<dyn DescriptorAdapter>,
        clock: Clock::controlled(START_MS, true),
        slot: new_slot(),
        is_foreground: |_| true,
    };
    // Without any time left the terminal is taken over and given back at once.
    let outcome = exchange.run(&screen.channel(), &sample_view(), Some(Duration::ZERO));
    let reason = EXPIRED.to_string();
    assert_eq!(outcome, Ok(ApprovalOutcome::Denied { reason }));
    let serial = ControlModes::CS7 | ControlModes::PARENB;
    assert_eq!(framed.framing(), [serial; 5]);

    let framed = Framed::new(&screen);
    let adapter = Arc::clone(&framed) as Arc<dyn DescriptorAdapter>;
    let duplicate = || screen.slave.try_clone().unwrap();
    let popup = StreamSnapshot::capture(adapter, duplicate(), duplicate());
    popup
        .map_err(|refused| refused.cause)
        .unwrap()
        .configure()
        .unwrap();
    assert_eq!(
        framed.framing(),
        [serial, ControlModes::CS8, ControlModes::CS8]
    );
}

#[test]
fn tty_background_approver_changes_nothing_and_is_asked_later() {
    let screen = Screen::open(|_| {});
    let slot = new_slot();
    let refused = "terminal prompt refused: approver is not in the foreground";
    let mut trial = Trial::new(&screen).on(slot);
    trial.is_foreground = |_| false;
    let ended = trial.run();
    ended.require_untouched(refused);
    let next = Trial::new(&screen).on(slot).answering(b"yes\n").run();
    next.require_approved();

    // The real query refuses a terminal that is not the controlling one of this process.
    let before = screen.settings();
    let shown = screen.settled();
    let mut prompt = TtyPrompt::<BufReader<File>, File>::on_terminal(screen.channel());
    let refusal = Err(PromptError::Io(refused.to_string()));
    assert_eq!(prompt.prompt(&sample_view()), refusal);

    // All prompts of this process share one slot, which that refusal gave back. No other test may
    // take it: they run at the same time.
    let held = CONTROLLING_TERMINAL.try_acquire().unwrap();
    let in_use = "terminal prompt is already in use by this process";
    let refusal = Err(PromptError::Io(in_use.to_string()));
    assert_eq!(prompt.prompt(&sample_view()), refusal);
    held.cancel();
    assert_eq!(screen.settings(), before);
    assert_eq!(screen.settled(), shown);
}

#[test]
fn tty_terminal_in_use_or_lost_is_refused_untouched() {
    let screen = Screen::open(|_| {});
    let slot = new_slot();
    let held = slot.try_acquire().unwrap();
    let in_use = "terminal prompt is already in use by this process";
    let ended = Trial::new(&screen).on(slot).within_ms(0).run();
    ended.require_untouched(in_use);
    held.cancel();
    let ended = Trial::new(&screen).on(slot).answering(b"no\n").run();
    ended.require_denied(DENIED);
    drop(slot.try_acquire().unwrap());
    let lost = "terminal prompt is unavailable after a failed restoration, restart required";
    let ended = Trial::new(&screen).on(slot).within_ms(0).run();
    ended.require_untouched(lost);
}

#[test]
fn tty_unfinished_input_behind_the_answer_is_seen_in_line_mode() {
    let screen = Screen::open(|_| {});
    for answer in [
        b"yes\nye".as_slice(),
        b"yes\n\n",
        b"yes\nyes\n",
        b"yes\nno\n",
    ] {
        let ended = Trial::new(&screen).answering(answer).run();
        ended.require_denied(AMBIGUOUS);
    }
}

#[test]
fn tty_terminal_that_cannot_be_cleared_shows_no_mandate() {
    let screen = Screen::open(|_| {});
    let ended = Trial::new(&screen)
        .failing("discard_input", 0, Errno::IO)
        .run();
    let detail = format!("failed to arm terminal prompt stream state: {}", Errno::IO);
    ended.require_failed(&detail);
    assert_eq!(ended.shown(), not_approved(&detail));
}

#[test]
fn tty_question_follows_its_mandate_by_one_second() {
    let screen = Screen::open(|_| {});
    let asked_at = Arc::new(AtomicU64::new(0));
    let seen = Arc::clone(&asked_at);
    // The clock stands while the mandate is written, so the hold begins at the start.
    let ended = Trial::new(&screen)
        .once(move |probe, _| {
            let is_asked = probe.screen.settled().contains("Approve and sign");
            if is_asked {
                seen.store(probe.now_ms(), Ordering::SeqCst);
            }
            is_asked
        })
        .run();
    ended.require_denied(EXPIRED);
    // One second of holding and then 25 ms of silence.
    assert_eq!(asked_at.load(Ordering::SeqCst), START_MS + 1_025);
}

#[test]
fn tty_input_during_the_hold_neither_answers_nor_refuses() {
    let screen = Screen::open(|_| {});
    let ended = Trial::new(&screen)
        .once(|probe, at| {
            let is_due = at == At::Sample && probe.is_holding();
            if is_due {
                probe.screen.type_queued(b"yes\n\x03ye");
            }
            is_due
        })
        .answering(b"no\n")
        .run();
    ended.require_denied(DENIED);
}

#[test]
fn tty_input_that_still_arrives_before_the_question_refuses() {
    let screen = Screen::open(|_| {});
    let ended = Trial::new(&screen)
        .once(|probe, at| {
            let is_due = at == At::After("discard_input") && probe.is_holding();
            if is_due {
                probe.screen.type_queued(b"y");
            }
            is_due
        })
        .run();
    ended.require_denied(AMBIGUOUS);
    ended.require_no_question();
}

#[test]
fn tty_paste_larger_than_the_terminal_refuses_without_a_question() {
    let screen = Screen::open(Termios::make_raw);
    let is_over = Arc::new(AtomicBool::new(false));
    let (pasting, stopped) = (Arc::clone(&screen), Arc::clone(&is_over));
    // Far more than the terminal can hold, so it is still arriving at the clear.
    let paste = std::thread::spawn(move || {
        let text = b"yes\n".repeat(1 << 18);
        let mut rest = text.as_slice();
        while !rest.is_empty() && !stopped.load(Ordering::SeqCst) {
            match pasting.type_some(&rest[..rest.len().min(4_096)]) {
                Ok(count) => rest = &rest[count..],
                Err(_) => std::thread::sleep(Duration::from_micros(100)),
            }
        }
        rest.len()
    });
    eventually("paste", || screen.queued() > 0);
    let ended = Trial::new(&screen)
        .once(|probe, at| {
            let is_due = at == At::After("discard_input") && probe.is_holding();
            if is_due {
                eventually("rest of the paste", || probe.screen.queued() > 0);
            }
            is_due
        })
        .run();
    is_over.store(true, Ordering::SeqCst);
    assert!(paste.join().unwrap() > 0, "the paste outlasts the exchange");
    ended.require_denied(AMBIGUOUS);
    ended.require_no_question();
}

#[test]
fn tty_input_before_the_complete_question_line_never_answers() {
    let screen = Screen::open(|_| {});
    let ended = Trial::new(&screen)
        .once(|probe, _| {
            let is_incomplete = probe.screen.settled().ends_with(QUESTION.trim_end());
            if is_incomplete {
                probe.screen.type_queued(b"no\n");
            }
            is_incomplete
        })
        .answering(b"yes\n")
        .run();
    ended.require_approved();
}

#[test]
fn tty_any_further_byte_in_the_quiet_window_refuses() {
    let screen = Screen::open(|_| {});
    for further in [
        b"n".as_slice(),
        b"\n",
        b"\r",
        b" ",
        b"yes\n",
        b"\x03",
        b"\x04",
    ] {
        for after_ms in [0, 20] {
            let read_at = AtomicU64::new(0);
            let ended = Trial::new(&screen)
                .once(move |probe, _| {
                    if !probe.is_read() {
                        return false;
                    }
                    let now = probe.now_ms();
                    let first =
                        read_at.compare_exchange(0, now, Ordering::SeqCst, Ordering::SeqCst);
                    let is_due = now >= first.err().unwrap_or(now) + after_ms;
                    if is_due {
                        probe.screen.type_queued(further);
                    }
                    is_due
                })
                .answering(b"yes\n")
                .run();
            ended.require_denied(AMBIGUOUS);
        }
    }
}

#[test]
fn tty_stall_past_the_quiet_window_still_sees_a_further_line() {
    let screen = Screen::open(|_| {});
    // The stall falls on each clock sample of four rounds, so also between a read and its time.
    for stalled in 0..16 {
        let samples = AtomicUsize::new(0);
        let ended = Trial::new(&screen)
            .once(move |probe, at| {
                let is_inside = at == At::Sample && probe.is_read();
                let is_due = is_inside && samples.fetch_add(1, Ordering::SeqCst) == stalled;
                if is_due {
                    probe.screen.type_queued(b"no\n");
                    probe.advance_to(probe.now_ms() + 25);
                }
                is_due
            })
            .answering(b"yes\n")
            .run();
        ended.require_denied(AMBIGUOUS);
    }
}

#[test]
fn tty_interrupt_and_end_of_input_keys_end_an_open_reply() {
    let interrupted = "operator interrupted prompt";
    let (empty, partial) = (
        "operator closed prompt (EOF)",
        "operator closed prompt before newline (EOF)",
    );
    let starts: [Change; 3] = [
        |_| {},
        |settings| settings.local_modes.remove(LocalModes::ISIG),
        Termios::make_raw,
    ];
    for start in starts {
        let screen = Screen::open(start);
        for (typed, reason) in [
            (b"\x03".as_slice(), interrupted),
            (b"yes\x03", interrupted),
            (b"yes\x03\n", interrupted),
            (b"\x04", empty),
            (b"yes\x04", partial),
            (b"yes\x04\n", partial),
        ] {
            let ended = Trial::new(&screen).answering(typed).run();
            ended.require_denied(reason);
        }
    }
    // A disabled character is an ordinary byte. So is the value that disables it.
    let disabled = if cfg!(target_os = "linux") { 0 } else { 0xff };
    let screen = Screen::open(|settings| {
        settings.special_codes[SpecialCodeIndex::VINTR] = disabled;
        settings.special_codes[SpecialCodeIndex::VEOF] = disabled;
    });
    for typed in [
        b"yes\x03\n".as_slice(),
        b"yes\x04\n",
        &[b'y', disabled, b'\n'],
    ] {
        let ended = Trial::new(&screen).answering(typed).run();
        ended.require_denied(UNCONFIRMED);
    }
}

#[test]
fn tty_reply_bytes_are_judged_as_typed() {
    let start = |settings: &mut Termios| {
        translating(settings);
        // The outcome line would come in upper case.
        #[cfg(target_os = "linux")]
        settings.output_modes.remove(OutputModes::OLCUC);
    };
    let screen = Screen::open(start);
    for typed in [
        b"\x1b[200~yes\x1b[201~\n".as_slice(),
        b"\xf9es\n",
        b"YES\n",
        b"yes\x11\n",
        b"yes\x13\n",
        b"yes\x1a\n",
        b"yes\x1c\n",
        b"yex\x7fs\n",
        &[b"y".repeat(1_024), b"\n".to_vec()].concat(),
    ] {
        let ended = Trial::new(&screen).answering(typed).run();
        ended.require_denied(UNCONFIRMED);
    }
    let oversized = [b"y".repeat(1_025), b"\n".to_vec()].concat();
    let ended = Trial::new(&screen).answering(&oversized).run();
    ended.require_denied("operator input exceeded maximum reply length");
    for (typed, reason) in [
        (b"\n".as_slice(), "operator declined (default No)"),
        (b"n\n", DENIED),
    ] {
        Trial::new(&screen)
            .answering(typed)
            .run()
            .require_denied(reason);
    }

    // A translation that stays on is found before anything is shown.
    let unfaithful = "terminal prompt stream does not have the required faithful settings";
    for reading in [2, 3] {
        let mut trial = Trial::new(&screen);
        trial.misread = Some((reading, |image| image.input_modes |= InputModes::ICRNL));
        let ended = trial.run();
        ended.require_failed(unfaithful);
        assert_eq!(ended.shown(), not_approved(unfaithful));
    }
}

#[test]
fn tty_deadline_ends_every_step_before_the_answer() {
    let screen = Screen::open(|_| {});
    // The hold, and a silent window that no longer fits.
    let ended = Trial::new(&screen).within_ms(600).run();
    ended.require_denied(EXPIRED);
    ended.require_no_question();
    assert_eq!(ended.restored_at_ms(), START_MS + 600);
    let ended = Trial::new(&screen).within_ms(1_010).run();
    ended.require_denied(EXPIRED);
    ended.require_no_question();
    assert!(ended.restored_at_ms() <= START_MS + 1_010);

    // A display on a terminal that takes no output.
    let has_overrun = Arc::new(AtomicBool::new(false));
    let (overrun, blocked) = (Arc::clone(&has_overrun), AtomicUsize::new(0));
    let is_stopped = AtomicBool::new(false);
    let ended = Trial::new(&screen)
        .scripted(move |probe, at| {
            if at == At::After("discard_input") && probe.count("discard_input") == 1 {
                probe.screen.stop_output();
                is_stopped.store(true, Ordering::SeqCst);
            }
            if at == At::Sample && is_stopped.load(Ordering::SeqCst) {
                match blocked.fetch_add(1, Ordering::SeqCst) {
                    5 => probe.advance_to(START_MS + 5_000),
                    // The exchange stays in the blocked step although its time is over.
                    300 => {
                        overrun.store(true, Ordering::SeqCst);
                        probe.screen.resume_output();
                    }
                    _ => {}
                }
            }
            if at == At::Before("set_attributes") && probe.count("set_attributes") == 3 {
                probe.screen.resume_output();
                is_stopped.store(false, Ordering::SeqCst);
            }
            None
        })
        .run();
    assert!(
        !has_overrun.load(Ordering::SeqCst),
        "the display is bounded"
    );
    ended.require_denied(EXPIRED);
    ended.require_no_question();
    assert_eq!(ended.restored_at_ms(), START_MS + 5_000);
}

#[test]
fn tty_deadline_ends_the_wait_for_an_answer() {
    let screen = Screen::open(|_| {});
    let oversized = b"y".repeat(1_500);
    for typed in [b"".as_slice(), b"yes", &oversized] {
        let ended = Trial::new(&screen).answering(typed).run();
        ended.require_denied(EXPIRED);
        assert!(ended.shown().contains(QUESTION));
        assert_eq!(ended.restored_at_ms(), START_MS + 5_000);
    }
    // A complete answer needs its whole window before the deadline.
    for (left_ms, is_approved) in [(24, false), (25, false), (30, true)] {
        let ended = Trial::new(&screen)
            .once(move |probe, _| {
                let is_asked = probe.is_asking();
                if is_asked {
                    probe.advance_to(START_MS + 5_000 - left_ms);
                }
                is_asked
            })
            .answering(b"yes\n")
            .run();
        if is_approved {
            ended.require_approved();
        } else {
            ended.require_denied(EXPIRED);
        }
    }
    // Without a given time the limit is that of the other prompts.
    let mut trial = Trial::new(&screen);
    trial.timeout = None;
    let ended = trial.run();
    ended.require_denied(EXPIRED);
    assert_eq!(ended.restored_at_ms(), START_MS + 60_000);
}

#[test]
fn tty_public_call_without_a_time_ends_after_a_minute() {
    static CLOCK: OnceLock<Clock> = OnceLock::new();
    let clock = CLOCK.get_or_init(|| Clock::controlled(START_MS, true));
    let screen = Screen::open(|_| {});
    let channel = screen.channel().served_by(|| Exchange {
        adapter: Arc::new(SystemDescriptors),
        clock: CLOCK.get().unwrap().clone(),
        slot: new_slot(),
        is_foreground: |_| true,
    });
    let start = clock.now();
    let mut prompt = TtyPrompt::<BufReader<File>, File>::on_terminal(channel);
    let denied = ApprovalOutcome::Denied {
        reason: EXPIRED.to_string(),
    };
    assert_eq!(prompt.prompt(&sample_view()), Ok(denied));
    assert!(screen.settled().contains(QUESTION));
    let waited_ms = (clock.now().ns() - start.ns()) / MS;
    assert!((60_000..60_250).contains(&waited_ms), "{waited_ms} ms");
}

#[test]
fn tty_public_timed_call_uses_the_given_time() {
    let screen = Screen::open(|_| {});
    let mut prompt = TtyPrompt::<BufReader<File>, File>::on_terminal(screen.channel());
    let outcome = prompt.prompt_with_timeout(&sample_view(), Duration::MAX);
    // This comes before the slot and before the foreground query, which would refuse as well.
    let detail = "terminal prompt timeout is not representable".to_string();
    assert_eq!(outcome, Err(PromptError::Io(detail)));
    assert_eq!(screen.settled(), "");
}

#[test]
fn tty_line_behind_an_accepted_answer_never_answers_the_next_request() {
    let screen = Screen::open(|_| {});
    let slot = new_slot();
    let first = Trial::new(&screen).on(slot).answering(b"yes\n").run();
    first.require_approved();
    screen.type_queued(b"yes\n");
    let next = Trial::new(&screen).on(slot).answering(b"no\n").run();
    next.require_denied(DENIED);
    assert!(next.shown().contains(QUESTION));
}

#[test]
fn tty_input_behind_the_decision_is_discarded_before_the_terminal_is_given_back() {
    let screen = Screen::open(|_| {});
    let ended = Trial::new(&screen)
        .once(|probe, at| {
            let is_due = at == At::Before("flags") && probe.is_read();
            if is_due {
                probe.screen.type_queued(b"yes\n");
            }
            is_due
        })
        .answering(b"yes\n")
        .run();
    ended.require_approved();
    assert_eq!(screen.queued(), 0);
}

#[test]
fn tty_every_ending_is_announced_by_one_line() {
    let screen = Screen::open(|_| {});
    let announced = |ended: &Ended| {
        let shown = ended.shown();
        let (_, line) = shown.split_once(QUESTION).expect("the question");
        assert!(!format!("{:?}", ended.result).contains("popup"));
        line.to_string()
    };
    let approved = Trial::new(&screen).answering(b"yes\n").run();
    assert_eq!(announced(&approved), ACCEPTED);
    let denied = Trial::new(&screen).answering(b"no\n").run();
    assert_eq!(announced(&denied), not_approved(DENIED));
    let expired = Trial::new(&screen).run();
    assert_eq!(announced(&expired), not_approved(EXPIRED));
    // The clear of the ending is the fourth one.
    let failing = Trial::new(&screen).failing("discard_input", 3, Errno::IO);
    let failed = failing.answering(b"yes\n").run();
    let detail = format!("failed to arm terminal prompt stream state: {}", Errno::IO);
    failed.require_failed(&detail);
    assert_eq!(announced(&failed), not_approved(&detail));
}

/// Whether the terminal has room for output right now.
#[cfg(target_os = "linux")]
fn is_flowing(screen: &Screen) -> bool {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut watched = [PollFd::new(&screen.slave, PollFlags::OUT)];
    poll(&mut watched, Some(&now)) == Ok(1)
}

#[test]
#[cfg(target_os = "linux")]
fn tty_output_stopped_by_the_principal_is_not_resumed() {
    let screen = Screen::open(|_| {});
    let slot = new_slot();
    assert_eq!(screen.type_some(b"\x13"), Ok(1));
    eventually("stop", || !is_flowing(&screen));
    let ended = Trial::new(&screen).on(slot).run();
    let is_stopped = !is_flowing(&screen);
    assert_eq!(screen.type_some(b"\x11"), Ok(1));
    eventually("start", || is_flowing(&screen));
    ended.require_untouched("terminal prompt terminal output is suspended or unavailable");
    assert!(is_stopped, "the stop stays");
    let next = Trial::new(&screen).on(slot).answering(b"yes\n").run();
    next.require_approved();
}

/// Caller stream that takes `room` bytes and cannot be flushed.
struct Full {
    room: usize,
}

impl Write for Full {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let rest = self.room.checked_sub(bytes.len());
        self.room = rest.ok_or_else(|| io::Error::other("full"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("not flushed"))
    }
}

#[test]
fn tty_caller_stream_that_cannot_show_the_question_approves_nothing() {
    let view = sample_view();
    let mandate = format!("\n{}\n", view.format_display()).len();
    for (room, detail) in [(0, "full"), (mandate, "full"), (usize::MAX, "not flushed")] {
        let mut prompt = TtyPrompt::new(b"yes\n".as_slice(), Full { room });
        let failure = PromptError::Io(detail.to_string());
        assert_eq!(prompt.prompt(&view), Err(failure), "room for {room} bytes");
    }
}

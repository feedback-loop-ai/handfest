//! Descriptor, terminal image and source behavior on disposable terminals, pipes, FIFOs and files.

use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::termios::{
    ControlModes, InputModes, LocalModes, OutputModes, SpecialCodeIndex, Termios,
};

use super::tests::{
    available, isolated_in, make_fifo, preloaded, private_pipe, private_tempdir, Terminal,
};
use super::tmux_deadline::{Clock, Owner, Waited};
use super::tmux_input::{InputFailure, PopupDecision};
use super::tmux_modes::{DescriptorAdapter, Restoration, StreamSnapshot, SystemDescriptors};
use super::tmux_stage::Refusal;
use super::tmux_stream_identity::{admit_pipe, is_native_slave, PipeEvidence};
use super::tmux_stream_owner::{
    decision_of, rolled_back, Settled, StreamAccess, StreamJob, StreamSlot, StreamTask,
};
#[cfg(target_os = "linux")]
use super::tmux_terminal::require_blocked;
use super::tmux_terminal::{
    progress, require_flowing, require_readable, write_bounded, HostPolicy,
};
use super::InternalPopupOutcome;
use crate::prompt::PromptError;

const QUESTION: &str = "\r\nApprove and sign this mandate? [yes/N]: ";
const UNCONFIRMED: &str = "operator did not confirm approval";

/// The operating system adapter with a log and optional injected failures.
pub(super) struct Recorded {
    pub(super) log: Mutex<Vec<&'static str>>,
    /// Failure of the numbered call of one operation, counted from zero.
    pub(super) fails: Box<dyn Fn(&'static str, usize) -> Option<Errno> + Send + Sync>,
}

impl Recorded {
    pub(super) fn new(
        fails: impl Fn(&'static str, usize) -> Option<Errno> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            log: Mutex::new(Vec::new()),
            fails: Box::new(fails),
        })
    }

    pub(super) fn count(&self, operation: &str) -> usize {
        let log = self.log.lock().unwrap();
        log.iter().filter(|&&logged| logged == operation).count()
    }

    fn enter(&self, operation: &'static str) -> Result<(), Errno> {
        let index = self.count(operation);
        self.log.lock().unwrap().push(operation);
        (self.fails)(operation, index).map_or(Ok(()), Err)
    }
}

impl DescriptorAdapter for Recorded {
    fn attributes(&self, fd: &OwnedFd) -> Result<Termios, Errno> {
        self.enter("attributes")?;
        SystemDescriptors.attributes(fd)
    }

    fn set_attributes(&self, fd: &OwnedFd, attributes: &Termios) -> Result<(), Errno> {
        self.enter("set_attributes")?;
        SystemDescriptors.set_attributes(fd, attributes)
    }

    fn flags(&self, fd: &OwnedFd) -> Result<OFlags, Errno> {
        self.enter("flags")?;
        SystemDescriptors.flags(fd)
    }

    fn set_flags(&self, fd: &OwnedFd, flags: OFlags) -> Result<(), Errno> {
        self.enter("set_flags")?;
        SystemDescriptors.set_flags(fd, flags)
    }

    fn discard_input(&self, fd: &OwnedFd) -> Result<(), Errno> {
        self.enter("discard_input")?;
        SystemDescriptors.discard_input(fd)
    }
}

/// One conversation on its stream thread, stopped between the question and the first answer read.
pub(super) struct Talk {
    owner: Owner<()>,
    job: StreamJob,
    clock: Clock,
    ready: mpsc::Receiver<()>,
    go: mpsc::Sender<()>,
    pub(super) cancelled: Arc<AtomicBool>,
}

pub(super) const LIMIT: Duration = Duration::from_secs(10);

impl Talk {
    pub(super) fn start(
        slot: &'static StreamSlot,
        adapter: Arc<dyn DescriptorAdapter>,
        input: OwnedFd,
        output: OwnedFd,
        limit: Duration,
    ) -> Self {
        Self::start_on(Clock::default(), slot, adapter, input, output, limit)
    }

    fn start_on(
        clock: Clock,
        slot: &'static StreamSlot,
        adapter: Arc<dyn DescriptorAdapter>,
        input: OwnedFd,
        output: OwnedFd,
        limit: Duration,
    ) -> Self {
        let (at_question, ready) = mpsc::channel();
        let (go, released) = mpsc::channel::<()>();
        let cancelled = Arc::new(AtomicBool::new(false));
        let owner = Owner::start("fixture-streams", ()).unwrap();
        let task = StreamTask {
            access: StreamAccess {
                reserved: slot.acquire().unwrap(),
                adapter,
                open: Box::new(|| Ok((input, output))),
                policy: HostPolicy { is_dedicated: true },
            },
            display: "HANDFEST v1\nview".to_string(),
            clock: clock.clone(),
            limit: clock.now().plus(limit).unwrap(),
            cancelled: Arc::clone(&cancelled),
            on_ready: Box::new(move || {
                let _ = at_question.send(());
                let _ = released.recv();
                Ok(())
            }),
        };
        let job = task.submit(&owner);
        Self {
            owner,
            job,
            clock,
            ready,
            go,
            cancelled,
        }
    }

    /// Whether the question was reached. Otherwise the conversation ended before it.
    pub(super) fn at_question(&self) -> bool {
        self.ready.recv_timeout(LIMIT).is_ok()
    }

    pub(super) fn finish(self) -> (PopupDecision, Settled) {
        drop(self.go);
        let until = self.clock.now().plus(LIMIT).unwrap();
        let Waited::Ready(decision) = self.job.decision.wait(&self.clock, until) else {
            panic!("no decision");
        };
        let Waited::Ready(settled) = self.job.settled.wait(&self.clock, until) else {
            panic!("no settlement");
        };
        drop(self.owner);
        (decision, settled)
    }
}

pub(super) fn new_slot() -> &'static StreamSlot {
    Box::leak(Box::new(StreamSlot::new()))
}

fn system() -> Arc<dyn DescriptorAdapter> {
    Arc::new(SystemDescriptors)
}

#[test]
fn popup_request_cancelled_before_its_start_changes_nothing() {
    let terminal = Terminal::open(|_| {});
    let (input, output) = (terminal.duplicate(), terminal.duplicate());
    let (adapter, clock) = (Recorded::new(|_, _| None), Clock::default());
    let task = StreamTask {
        access: StreamAccess {
            reserved: new_slot().acquire().unwrap(),
            adapter: Arc::clone(&adapter) as Arc<dyn DescriptorAdapter>,
            open: Box::new(|| Ok((input, output))),
            policy: HostPolicy { is_dedicated: true },
        },
        display: "HANDFEST v1\nview".to_string(),
        clock: clock.clone(),
        limit: clock.now().plus(LIMIT).unwrap(),
        cancelled: Arc::new(AtomicBool::new(true)),
        on_ready: Box::new(|| Ok(())),
    };
    let owner = Owner::start("fixture-streams", ()).unwrap();
    let job = task.submit(&owner);
    let until = clock.now().plus(LIMIT).unwrap();
    let decision = job.decision.wait(&clock, until);
    assert_eq!(decision, Waited::Ready(PopupDecision::Cancelled));
    let settled = job.settled.wait(&clock, until);
    assert_eq!(settled, Waited::Ready(Settled::Verified));
    assert_eq!(terminal.shown(), b"");
    assert_eq!(adapter.count("discard_input"), 0, "the typeahead stays");
}

/// Asks once on `terminal` and types `answer` after the question.
fn ask(terminal: &Terminal, answer: &[u8]) -> PopupDecision {
    let before = terminal.settings();
    let (input, output) = (terminal.duplicate(), terminal.duplicate());
    let talk = Talk::start(new_slot(), system(), input, output, LIMIT);
    assert!(talk.at_question());
    terminal.type_bytes(answer);
    let (decision, settled) = talk.finish();
    assert_eq!(settled, Settled::Verified);
    assert_eq!(terminal.settings(), before);
    decision
}

fn refused(reason: &str) -> PopupDecision {
    PopupDecision::Denied(reason.to_string())
}

/// Sets every mode that could change, withhold or invent a byte.
fn distort(settings: &mut Termios) {
    settings.input_modes = InputModes::all() - InputModes::IGNBRK;
    settings.output_modes |= OutputModes::OCRNL | OutputModes::ONLRET;
    settings.local_modes |= LocalModes::ICANON
        | LocalModes::ISIG
        | LocalModes::IEXTEN
        | LocalModes::ECHO
        | LocalModes::ECHONL
        | LocalModes::ECHOCTL;
    settings.control_modes.remove(ControlModes::CSIZE);
    settings.control_modes |= ControlModes::CS7 | ControlModes::PARENB;
}

#[test]
fn tmux_reply_bytes_reach_parser_as_typed() {
    // The effective image is read back while the question waits for its answer.
    let terminal = Terminal::open(distort);
    let (input, output) = (terminal.duplicate(), terminal.duplicate());
    let talk = Talk::start(new_slot(), system(), input, output, LIMIT);
    assert!(talk.at_question());
    let image = terminal.attributes();
    for (name, mode) in [
        ("BRKINT", InputModes::BRKINT),
        ("IGNPAR", InputModes::IGNPAR),
        ("PARMRK", InputModes::PARMRK),
        ("INPCK", InputModes::INPCK),
        ("ISTRIP", InputModes::ISTRIP),
        ("INLCR", InputModes::INLCR),
        ("IGNCR", InputModes::IGNCR),
        ("ICRNL", InputModes::ICRNL),
        ("IXON", InputModes::IXON),
        ("IXOFF", InputModes::IXOFF),
        ("IXANY", InputModes::IXANY),
        #[cfg(target_os = "linux")]
        ("IUCLC", InputModes::IUCLC),
    ] {
        assert!(!image.input_modes.contains(mode), "{name} stays set");
    }
    for (name, mode) in [
        ("ICANON", LocalModes::ICANON),
        ("ISIG", LocalModes::ISIG),
        ("IEXTEN", LocalModes::IEXTEN),
        ("ECHO", LocalModes::ECHO),
        ("ECHONL", LocalModes::ECHONL),
        ("ECHOCTL", LocalModes::ECHOCTL),
        ("FLUSHO", LocalModes::FLUSHO),
    ] {
        assert!(!image.local_modes.contains(mode), "{name} stays set");
    }
    assert_eq!(image.output_modes, OutputModes::OPOST | OutputModes::ONLCR);
    assert_eq!(
        image.control_modes & (ControlModes::CSIZE | ControlModes::PARENB),
        ControlModes::CS8
    );
    assert_eq!(image.special_codes[SpecialCodeIndex::VMIN], 1);
    assert_eq!(image.special_codes[SpecialCodeIndex::VTIME], 0);
    terminal.type_bytes(b"YES\r");
    let (decision, settled) = talk.finish();
    assert_eq!(
        (decision, settled),
        (refused(UNCONFIRMED), Settled::Verified)
    );
    let shown = String::from_utf8(terminal.shown()).unwrap();
    assert_eq!(shown, format!("HANDFEST v1\r\nview\r\n{QUESTION}"));

    // Each byte would turn into an exact answer or vanish under one of the original modes.
    for answer in [
        b"\xf9es\r".as_slice(),
        b"yes\x13\r",
        b"yes\x11\r",
        b"yes\x16\r",
        b"yex\x7fs\r",
        b"no\x15yes\r",
        b"yes\x04\r",
    ] {
        let decision = ask(&Terminal::open(distort), answer);
        assert_eq!(decision, refused(UNCONFIRMED), "{answer:?}");
    }
    for answer in [b"yes\r".as_slice(), b"yes\n", b"yes\r\n"] {
        let decision = ask(&Terminal::open(distort), answer);
        assert_eq!(decision, PopupDecision::Approved, "{answer:?}");
    }

    // interrupt: the host value that disables a code, and the other extreme as a real byte.
    let (disabled, active) = if cfg!(target_os = "linux") {
        (0, 0xff)
    } else {
        (0xff, 0)
    };
    let interrupted = refused("operator interrupted prompt");
    for (code, signals, typed, expected) in [
        (active, true, active, interrupted.clone()),
        (active, false, active, refused(UNCONFIRMED)),
        (0x03, true, 0x03, interrupted),
        (0x03, false, 0x03, refused(UNCONFIRMED)),
        (disabled, true, disabled, refused(UNCONFIRMED)),
        (disabled, true, 0x03, refused(UNCONFIRMED)),
    ] {
        let terminal = Terminal::open(|settings| {
            settings.local_modes.set(LocalModes::ISIG, signals);
            settings.special_codes[SpecialCodeIndex::VINTR] = code;
        });
        let decision = ask(&terminal, &[b'y', b'e', b's', typed, b'\r']);
        assert_eq!(decision, expected, "interrupt {code} signals {signals}");
        assert_eq!(decision.bytes(), Some(b"denied\n".as_slice()));
    }
}

#[test]
fn popup_observation_releases_input_and_restores_terminal() {
    type Finish = fn(&Terminal, &Talk);
    let cases: [(&str, Finish, PopupDecision); 4] = [
        (
            "success",
            |terminal, _| terminal.type_bytes(b"yes\r"),
            PopupDecision::Approved,
        ),
        (
            "denial",
            |terminal, _| terminal.type_bytes(b"no\r"),
            refused("operator denied request"),
        ),
        (
            "tail",
            |terminal, _| terminal.type_bytes(b"yes\ryes\r"),
            PopupDecision::DeniedTail,
        ),
        (
            "cancellation",
            |_, talk| talk.cancelled.store(true, Ordering::SeqCst),
            PopupDecision::Cancelled,
        ),
    ];
    for (label, act, expected) in cases {
        let terminal = Terminal::open(|_| {});
        let before = terminal.settings();
        let slot = new_slot();
        let adapter = Recorded::new(|_, _| None);
        // Typeahead from before the question is discarded once, directly before the question.
        terminal.type_bytes(b"yes\n");
        let talk = Talk::start(
            slot,
            Arc::clone(&adapter) as Arc<dyn DescriptorAdapter>,
            terminal.duplicate(),
            terminal.duplicate(),
            LIMIT,
        );
        assert!(talk.at_question(), "{label}");
        assert_eq!(adapter.count("discard_input"), 1, "{label}");
        assert_ne!(terminal.settings(), before, "{label} changed the terminal");
        assert!(slot.acquire().is_err(), "{label} holds the streams");
        act(&terminal, &talk);
        let (decision, settled) = talk.finish();
        assert_eq!(
            (decision, settled),
            (expected, Settled::Verified),
            "{label}"
        );
        assert_eq!(terminal.settings(), before, "{label}");
        assert!(slot.acquire().is_ok(), "{label} released the streams");
    }

    // Expiry without an answer.
    let terminal = Terminal::open(|_| {});
    let before = terminal.settings();
    let (input, output) = (terminal.duplicate(), terminal.duplicate());
    let clock = Clock::controlled(1_000, false);
    let budget = Duration::from_millis(80);
    let talk = Talk::start_on(clock.clone(), new_slot(), system(), input, output, budget);
    assert!(talk.at_question());
    clock.advance_to(1_080_000_000);
    let finished = talk.finish();
    assert_eq!(finished, (PopupDecision::TimedOut, Settled::Verified));
    assert_eq!(terminal.settings(), before);

    // The descriptors of the other end stay in this process, so its loss is complete.
    let test = "tmux::terminal_tests::popup_observation_releases_input_and_restores_terminal";
    isolated_in(test, "lost_terminal", |_| lose_the_terminal());
}

fn lose_the_terminal() {
    let io = |detail: &str| PopupDecision::Io(detail.to_string());
    // The other end of the terminal is gone. Only a tail that was classified before survives.
    let lost = "popup input terminal was lost before restoration";
    let terminal = Terminal::open(|_| {});
    let (input, output) = (terminal.duplicate(), terminal.duplicate());
    let talk = Talk::start(new_slot(), system(), input, output, LIMIT);
    assert!(talk.at_question());
    let Terminal {
        master,
        slave: _slave,
    } = terminal;
    drop(master);
    let (decision, settled) = talk.finish();
    assert_eq!(decision, io("popup terminal disconnected"));
    assert_eq!(settled, Settled::InputTerminalLost);
    assert_eq!(settled.confirm(PopupDecision::Approved), io(lost));
    assert_eq!(
        settled.confirm(refused("operator denied request")),
        io(lost)
    );
    assert_eq!(
        settled.confirm(PopupDecision::TimedOut),
        PopupDecision::TimedOut
    );
    assert_eq!(
        settled.confirm(PopupDecision::DeniedTail),
        PopupDecision::DeniedTail
    );
    assert_eq!(settled.confirm(io("cause")), io(&format!("cause; {lost}")));
}

#[test]
fn popup_failed_display_reads_no_answer() {
    // A process that another test is starting shortly holds copies of every descriptor. Only a
    // process of its own really closes the last reader.
    let test = "tmux::terminal_tests::popup_failed_display_reads_no_answer";
    isolated_in(test, "broken_pipe", |_| fail_on_a_broken_pipe());

    // A display that was not confirmed stops the prompt, although the question could be written.
    let attempt = |failing: Option<usize>| {
        let terminal = Terminal::open(|_| {});
        let adapter = Recorded::new(move |operation, index| {
            (operation == "flags" && Some(index) == failing).then_some(Errno::IO)
        });
        let dynamic = Arc::clone(&adapter) as Arc<dyn DescriptorAdapter>;
        let (input, output) = (terminal.duplicate(), terminal.duplicate());
        let talk = Talk::start(new_slot(), dynamic, input, output, LIMIT);
        let was_asked = talk.at_question();
        talk.cancelled.store(true, Ordering::SeqCst);
        (was_asked, talk.finish(), adapter)
    };
    let (was_asked, _, adapter) = attempt(None);
    assert!(was_asked);
    let log = adapter.log.lock().unwrap();
    let displayed = log.iter().take_while(|&&call| call != "discard_input");
    let checks = displayed.filter(|&&call| call == "flags").count();
    let (was_asked, (decision, settled), adapter) = attempt(Some(checks - 1));
    assert!(!was_asked);
    let detail = format!("failed to verify popup stream state: {}", Errno::IO);
    assert_eq!(decision, PopupDecision::Io(detail));
    assert_eq!(settled, Settled::Verified);
    assert_eq!(adapter.count("discard_input"), 0);

    // A failed input flush never reaches the question.
    let terminal = Terminal::open(|_| {});
    let adapter = Recorded::new(|operation, _| (operation == "discard_input").then_some(Errno::IO));
    let (input, output) = (terminal.duplicate(), terminal.duplicate());
    let talk = Talk::start(new_slot(), adapter, input, output, LIMIT);
    assert!(!talk.at_question());
    let (decision, settled) = talk.finish();
    assert!(matches!(decision, PopupDecision::Io(_)), "{decision:?}");
    assert_eq!(settled, Settled::Verified);
    let shown = String::from_utf8(terminal.shown()).unwrap();
    assert!(!shown.contains("Approve"), "no question: {shown:?}");
}

fn fail_on_a_broken_pipe() {
    // Nobody reads the capture pipe. The first write fails before the input is armed.
    let (answers, _open) = preloaded(b"yes\n");
    let retained = answers.try_clone().unwrap();
    let (reader, output) = private_pipe();
    drop(reader);
    let adapter = Recorded::new(|_, _| None);
    let dynamic = Arc::clone(&adapter) as Arc<dyn DescriptorAdapter>;
    let talk = Talk::start(new_slot(), dynamic, answers, output, LIMIT);
    assert!(!talk.at_question());
    let (decision, settled) = talk.finish();
    assert!(
        matches!(&decision, PopupDecision::Io(detail) if detail.starts_with("failed to write tmux popup output")),
        "{decision:?}"
    );
    assert_eq!(settled, Settled::Verified);
    assert_eq!(adapter.count("discard_input"), 0);
    assert_eq!(available(&retained), b"yes\n", "the answer stays unread");
}

#[test]
fn tmux_stream_owner_restores_before_release() {
    // Every refused endpoint is refused before it is displayed on, armed or read.
    let directory = private_tempdir();
    let file =
        |name: &str| -> OwnedFd { File::create(directory.path().join(name)).unwrap().into() };
    let fifo = directory.path().join("fifo");
    make_fifo(&fifo);
    let open = |path: &str, flags| rustix::fs::open(path, flags, Mode::empty()).unwrap();
    let null = || open("/dev/null", OFlags::RDWR);
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let terminal = Terminal::open(|_| {});
    let (pipe_reader, _pipe_writer) = preloaded(b"");
    let slave_name = rustix::termios::ttyname(&terminal.slave, Vec::new()).unwrap();
    let slave_only_readable = open(
        slave_name.to_str().unwrap(),
        OFlags::RDONLY | OFlags::NOCTTY,
    );
    let read_write_fifo = open(fifo.to_str().unwrap(), OFlags::RDWR);
    let outputs: [(&str, OwnedFd); 8] = [
        ("null device", null()),
        ("regular file", file("output")),
        ("terminal master", terminal.master.try_clone().unwrap()),
        ("socket", socket.into()),
        ("read end", pipe_reader),
        ("read-only terminal", slave_only_readable),
        ("read/write FIFO", read_write_fifo),
        ("other device", open("/dev/zero", OFlags::RDWR)),
    ];
    for (label, output) in outputs {
        let (answers, _open) = preloaded(b"yes\n");
        let retained = answers.try_clone().unwrap();
        let status = rustix::fs::fcntl_getfl(&retained).unwrap();
        let adapter = Recorded::new(|_, _| None);
        let dynamic = Arc::clone(&adapter) as Arc<dyn DescriptorAdapter>;
        let slot = new_slot();
        let talk = Talk::start(slot, dynamic, answers, output, LIMIT);
        assert!(!talk.at_question(), "{label}");
        let (decision, settled) = talk.finish();
        assert!(
            matches!(&decision, PopupDecision::Io(detail) if detail.starts_with("popup stream refused")),
            "{label}: {decision:?}"
        );
        assert_eq!(settled, Settled::Verified, "{label}");
        assert_eq!(adapter.log.lock().unwrap().len(), 0, "{label} was used");
        assert_eq!(available(&retained), b"yes\n", "{label}");
        assert_eq!(rustix::fs::fcntl_getfl(&retained), Ok(status), "{label}");
        assert!(slot.acquire().is_ok(), "{label}: untouched streams return");
    }
    // The write end of a pipe is no input, and one pipe is not both directions.
    let (reader, writer) = private_pipe();
    let wrong_input = Talk::start(
        new_slot(),
        system(),
        writer.try_clone().unwrap(),
        terminal.duplicate(),
        LIMIT,
    );
    let unreadable = "popup stream refused: input is not readable".to_string();
    assert_eq!(wrong_input.finish().0, PopupDecision::Io(unreadable));
    let aliased = Talk::start(new_slot(), system(), reader, writer, LIMIT);
    assert!(matches!(aliased.finish().0, PopupDecision::Io(_)));

    // Null input is a complete denial, a regular file can never prove an approval.
    let finite = |input: OwnedFd| {
        Talk::start(new_slot(), system(), input, terminal.duplicate(), LIMIT)
            .finish()
            .0
    };
    assert_eq!(finite(null()), refused("operator closed prompt (EOF)"));
    let answers = directory.path().join("answers");
    fs::write(&answers, "yes\n").unwrap();
    let unproven = "popup input source cannot prove that no further input arrived";
    assert_eq!(
        finite(File::open(&answers).unwrap().into()),
        PopupDecision::Io(unproven.to_string())
    );
    fs::write(&answers, "yes\nno\n").unwrap();
    let decision = finite(File::open(&answers).unwrap().into());
    assert_eq!(decision, PopupDecision::DeniedTail);
}

#[test]
fn tmux_named_fifo_admission_requires_private_owner() {
    let directory = private_tempdir();
    let make = |name: &str, mode: u32| {
        let path = directory.path().join(name);
        make_fifo(&path);
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    };
    let open = |path: &std::path::Path, flags| {
        rustix::fs::open(path, flags | OFlags::NONBLOCK, Mode::empty()).unwrap()
    };
    let terminal = Terminal::open(|_| {});
    // The private parent (0700) does not make a permissive FIFO private.
    for mode in [0o644, 0o620, 0o602] {
        let path = make(&format!("open_{mode:o}"), mode);
        let input = open(&path, OFlags::RDONLY);
        let retained = input.try_clone().unwrap();
        let writer = open(&path, OFlags::WRONLY);
        assert_eq!(rustix::io::write(&writer, b"yes\n"), Ok(4));
        let output = terminal.duplicate();
        let talk = Talk::start(new_slot(), system(), input, output, LIMIT);
        let (decision, _) = talk.finish();
        assert_eq!(
            decision,
            PopupDecision::Io(
                "popup stream refused: named FIFO is not private to this user".to_string()
            )
        );
        assert_eq!(available(&retained), b"yes\n", "no byte was consumed");
    }

    // Admitted: the first writer leaves after its line and another one reconnects in the window.
    let path = make("private", 0o600);
    for (reconnects, expected) in [
        (false, PopupDecision::Approved),
        (true, PopupDecision::DeniedTail),
    ] {
        let input = open(&path, OFlags::RDONLY);
        let writer = open(&path, OFlags::WRONLY);
        let output = terminal.duplicate();
        let talk = Talk::start(new_slot(), system(), input, output, LIMIT);
        assert!(talk.at_question());
        assert_eq!(rustix::io::write(&writer, b"yes\n"), Ok(4));
        drop(writer);
        let second = reconnects.then(|| {
            let second = open(&path, OFlags::WRONLY);
            assert_eq!(rustix::io::write(&second, b"n"), Ok(1));
            second
        });
        let (decision, settled) = talk.finish();
        assert_eq!((decision, settled), (expected, Settled::Verified));
        drop(second);
    }
}

#[test]
fn popup_output_is_bounded_and_keeps_the_callers_signal_mask() {
    use nix::sys::signal::SigSet;
    let blocked = SigSet::thread_get_mask().unwrap();
    let clock = Clock::default();
    let within = |span| clock.now().plus(Duration::from_millis(span)).unwrap();
    // A full pipe that nobody drains ends at the limit.
    let (reader, writer) = private_pipe();
    let flags = rustix::fs::fcntl_getfl(&writer).unwrap();
    rustix::fs::fcntl_setfl(&writer, flags | OFlags::NONBLOCK).unwrap();
    let limit = within(40);
    let text = vec![b'x'; 1 << 20];
    let (done, finished) = mpsc::channel();
    let (blocked_text, sampled) = (text.clone(), clock.clone());
    std::thread::spawn(move || {
        let outcome = write_bounded(&writer, &blocked_text, &sampled, limit);
        drop(done.send((outcome, writer)));
    });
    let (outcome, writer) = finished
        .recv_timeout(LIMIT)
        .expect("the output has a limit");
    assert_eq!(outcome, Err(PopupDecision::TimedOut));
    assert!(!clock.now().is_before(limit));
    let _ = available(&reader);
    // The same amount passes while a reader drains it.
    let drain = std::thread::spawn(move || {
        let mut total = 0;
        let mut chunk = [0; 65_536];
        while let Ok(count @ 1..) = rustix::io::read(&reader, &mut chunk) {
            total += count;
        }
        total
    });
    assert_eq!(write_bounded(&writer, &text, &clock, within(5_000)), Ok(()));
    drop(writer);
    assert_eq!(drain.join().unwrap(), text.len());
    let mask = SigSet::thread_get_mask().unwrap();
    assert_eq!(mask, blocked, "only the stream thread blocks SIGPIPE");
}

#[test]
fn popup_refuses_a_stopped_terminal_without_resuming_it() {
    let terminal = Terminal::open(|_| {});
    rustix::termios::tcflow(&terminal.slave, rustix::termios::Action::OOff).unwrap();
    let before = terminal.settings();
    let adapter = Recorded::new(|operation, _| {
        assert!(!operation.starts_with("discard"));
        None
    });
    let dynamic = Arc::clone(&adapter) as Arc<dyn DescriptorAdapter>;
    let (input, output) = (terminal.duplicate(), terminal.duplicate());
    let talk = Talk::start(new_slot(), dynamic, input, output, LIMIT);
    assert!(!talk.at_question());
    let (decision, settled) = talk.finish();
    let suspended = "popup terminal output is suspended or unavailable";
    let refused = PopupDecision::Io(suspended.to_string());
    assert_eq!((decision, settled), (refused.clone(), Settled::Verified));
    assert_eq!(terminal.settings(), before);
    assert_eq!(terminal.shown(), b"");
    // A stopped input terminal is refused as well when a pipe captures the output.
    let (capture, output) = private_pipe();
    let dynamic = Arc::clone(&adapter) as Arc<dyn DescriptorAdapter>;
    let talk = Talk::start(new_slot(), dynamic, terminal.duplicate(), output, LIMIT);
    assert!(!talk.at_question());
    assert_eq!(talk.finish(), (refused, Settled::Verified));
    assert_eq!(terminal.settings(), before);
    assert_eq!(rustix::io::read(&capture, &mut [0; 16]), Ok(0), "no output");
    // Only the fixture owner resumes it. Then the same terminal works.
    rustix::termios::tcflow(&terminal.slave, rustix::termios::Action::OOn).unwrap();
    assert_eq!(ask(&terminal, b"yes\r"), PopupDecision::Approved);
}

/// What the operating system reports, changed for the numbered read of one kind.
struct Misreported {
    at: usize,
    reads: AtomicUsize,
    attributes: fn(&mut Termios),
    flags: fn(OFlags) -> OFlags,
}

impl Misreported {
    /// Changes attribute read `at`, counted from zero.
    fn attributes(at: usize, change: fn(&mut Termios)) -> Arc<Self> {
        Arc::new(Self {
            at,
            reads: AtomicUsize::new(0),
            attributes: change,
            flags: |flags| flags,
        })
    }
}

impl DescriptorAdapter for Misreported {
    fn attributes(&self, fd: &OwnedFd) -> Result<Termios, Errno> {
        let mut attributes = SystemDescriptors.attributes(fd)?;
        if self.reads.fetch_add(1, Ordering::SeqCst) == self.at {
            (self.attributes)(&mut attributes);
        }
        Ok(attributes)
    }

    fn flags(&self, fd: &OwnedFd) -> Result<OFlags, Errno> {
        SystemDescriptors.flags(fd).map(self.flags)
    }
}

fn snapshot_of(
    terminal: &Terminal,
    adapter: Arc<dyn DescriptorAdapter>,
) -> Result<StreamSnapshot, PromptError> {
    let snapshot = StreamSnapshot::capture(adapter, terminal.duplicate(), terminal.duplicate());
    snapshot.map_err(|refused| refused.cause)
}

#[test]
fn popup_terminal_image_must_read_back_completely() {
    let unfaithful = "popup stream does not have the required faithful settings";
    let changes: [fn(&mut Termios); 5] = [
        |image| image.input_modes.toggle(InputModes::ICRNL),
        |image| image.output_modes.toggle(OutputModes::OCRNL),
        |image| image.control_modes.toggle(ControlModes::PARENB),
        |image| image.local_modes.toggle(LocalModes::ECHO),
        |image| image.special_codes[SpecialCodeIndex::VMIN] ^= 1,
    ];
    let terminal = Terminal::open(|_| {});
    let before = terminal.settings();
    // Two reads record the originals. The third and fourth check the applied image.
    for (index, change) in changes.into_iter().enumerate() {
        for read in [2, 3] {
            let snapshot = snapshot_of(&terminal, Misreported::attributes(read, change)).unwrap();
            let refusal = snapshot.configure().unwrap_err();
            assert_eq!(refusal, PromptError::Io(unfaithful.to_string()), "{index}");
            let restoration = snapshot.verify(snapshot.put_back());
            assert!(matches!(restoration, Restoration::Verified(_)), "{index}");
            assert_eq!(terminal.settings(), before);
        }
        // The same difference behind the restoration is a failed restoration.
        let snapshot = snapshot_of(&terminal, Misreported::attributes(4, change)).unwrap();
        snapshot.configure().unwrap();
        let Restoration::Failed(detail) = snapshot.verify(snapshot.put_back()) else {
            panic!("difference {index} was accepted");
        };
        assert!(detail.ends_with("readback differs from the original"));
    }
    let blocking = Arc::new(Misreported {
        flags: |flags| flags.difference(OFlags::NONBLOCK),
        at: usize::MAX,
        reads: AtomicUsize::new(0),
        attributes: |_| {},
    });
    let snapshot = snapshot_of(&terminal, blocking).unwrap();
    let refusal = snapshot.configure().unwrap_err();
    assert_eq!(refusal, PromptError::Io(unfaithful.to_string()));
    let _ = snapshot.put_back();
}

#[test]
#[cfg(target_os = "linux")]
fn popup_terminal_needs_the_ordinary_line_discipline() {
    let terminal = Terminal::open(|_| {});
    let detail = "popup terminal does not use the ordinary line discipline";
    let refusal = PromptError::Io(detail.to_string());
    let other: fn(&mut Termios) = |image| image.line_discipline = 2;
    let refused = snapshot_of(&terminal, Misreported::attributes(1, other));
    assert_eq!(refused.err(), Some(refusal.clone()));
    let changed_later = snapshot_of(&terminal, Misreported::attributes(2, other)).unwrap();
    assert_eq!(changed_later.configure(), Err(refusal));
    let _ = changed_later.put_back();
}

#[test]
fn popup_loss_of_a_separate_output_terminal_is_a_failure() {
    let (asked, shown) = (Terminal::open(|_| {}), Terminal::open(|_| {}));
    // Both images are applied before the output and then the input get their originals back. A
    // lost input alone is a loss, and its image that stays behind is what fails here.
    let differs = "readback differs from the original".to_string();
    for (lost, cause) in [(2, Errno::IO.to_string()), (3, differs)] {
        let adapter = Recorded::new(move |operation, index| {
            (operation == "set_attributes" && index == lost).then_some(Errno::IO)
        });
        let captured = StreamSnapshot::capture(adapter, asked.duplicate(), shown.duplicate());
        let snapshot = captured.map_err(|refused| refused.cause).unwrap();
        snapshot.configure().unwrap();
        let Restoration::Failed(detail) = snapshot.verify(snapshot.put_back()) else {
            panic!("the loss at {lost} was accepted");
        };
        assert_eq!(detail, format!("popup stream restoration failed: {cause}"));
        let _ = snapshot.put_back();
    }
}

/// Waits until the last copy of the other end is gone. A child that another test starts at the same
/// time inherits a copy and keeps it until it executes its program.
fn await_hangup(slave: &OwnedFd) {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let limit = Timespec {
        tv_sec: 20,
        tv_nsec: 0,
    };
    // A hangup is reported without being asked for.
    let mut watched = [PollFd::new(slave, PollFlags::empty())];
    assert_eq!(poll(&mut watched, Some(&limit)), Ok(1), "no hangup");
    assert!(watched[0].revents().contains(PollFlags::HUP));
}

#[test]
fn popup_hung_up_terminal_is_not_flowing() {
    let terminal = Terminal::open(|_| {});
    let snapshot = snapshot_of(&terminal, system()).unwrap();
    let clock = Clock::default();
    assert_eq!(require_flowing(&snapshot, &clock), Ok(()));
    // Without its other end the terminal still reports that a write would not block.
    let slave = terminal.slave.try_clone().unwrap();
    drop(terminal.master);
    await_hangup(&slave);
    let detail = "popup terminal output is suspended or unavailable".to_string();
    assert_eq!(
        require_flowing(&snapshot, &clock),
        Err(PromptError::Io(detail))
    );
}

#[test]
fn popup_system_results_are_classified_exactly() {
    let unavailable = InputFailure::Failed(Errno::IO.to_string());
    assert_eq!(InputFailure::from(Errno::AGAIN), InputFailure::WouldBlock);
    assert_eq!(InputFailure::from(Errno::INTR), InputFailure::Interrupted);
    assert_eq!(InputFailure::from(Errno::IO), unavailable);
    assert_eq!(progress(Ok(0)), Err(Errno::IO));
    assert_eq!(progress(Ok(1)), Ok(1));
    assert_eq!(progress(Err(Errno::AGAIN)), Err(Errno::AGAIN));

    let failed = PromptError::CommandFailed {
        program: "tmux".to_string(),
        detail: "cause".to_string(),
    };
    let detail = failed.to_string();
    assert_eq!(decision_of(failed), PopupDecision::Io(detail));
    let plain = PromptError::Io("cause".to_string());
    assert_eq!(
        decision_of(plain.clone()),
        PopupDecision::Io("cause".to_string())
    );
    assert_eq!(
        rolled_back(Refusal::Failed("cause".to_string())),
        Err(plain)
    );
    for refusal in [Refusal::Expired, Refusal::Revoked] {
        assert_eq!(rolled_back(refusal), Ok(InternalPopupOutcome::TimedOut));
    }
}

#[test]
fn popup_hangup_during_the_wait_is_a_disconnect() {
    use rustix::event::PollFlags;
    let hangup = PollFlags::HUP;
    for ready in [PollFlags::IN, hangup, hangup | PollFlags::ERR] {
        assert_eq!(require_readable(ready), Ok(()), "{ready:?}");
    }
    for ready in [PollFlags::ERR, PollFlags::NVAL | PollFlags::IN] {
        let failed = InputFailure::Failed("popup input descriptor failed".to_string());
        assert_eq!(require_readable(ready), Err(failed), "{ready:?}");
    }

    let test = "tmux::terminal_tests::popup_hangup_during_the_wait_is_a_disconnect";
    isolated_in(test, "leaving", |_| leave_during_the_wait());
}

/// Closes the other end between an empty read and the readiness wait behind it, with and without an
/// incomplete answer. A close beside the running wait is no alternative: until the kernel finished
/// it, a read reports an I/O error in place of the end.
fn leave_during_the_wait() {
    use rustix::event::{poll, PollFd, PollFlags};
    for answer in [b"".as_slice(), b"yes"] {
        let terminal = Terminal::open(|_| {});
        let (input, output) = (terminal.duplicate(), terminal.duplicate());
        let leaving = Arc::new(Mutex::new(None::<OwnedFd>));
        let (master, samples) = (Arc::clone(&leaving), AtomicUsize::new(0));
        // Each read takes one sample and so does the start of the wait.
        let waiting = 1 + usize::from(!answer.is_empty());
        let clock = Clock::default().watched(move |thread| {
            let mut master = master.lock().unwrap();
            let is_reading = thread == "fixture-streams" && master.is_some();
            if is_reading && samples.fetch_add(1, Ordering::SeqCst) == waiting {
                drop(master.take());
            }
        });
        let talk = Talk::start_on(clock, new_slot(), system(), input, output, LIMIT);
        assert!(talk.at_question());
        terminal.type_bytes(answer);
        let Terminal { master, slave } = terminal;
        if !answer.is_empty() {
            poll(&mut [PollFd::new(&slave, PollFlags::IN)], None).unwrap();
        }
        *leaving.lock().unwrap() = Some(master);
        let (decision, settled) = talk.finish();
        assert!(leaving.lock().unwrap().is_none(), "left during the wait");
        let detail = "popup terminal disconnected".to_string();
        assert_eq!(decision, PopupDecision::Io(detail), "{answer:?}");
        assert_eq!(settled, Settled::InputTerminalLost, "{answer:?}");
        drop(slave);
    }
}

#[test]
#[cfg(target_os = "linux")]
fn popup_capture_pipe_needs_a_proven_signal_mask() {
    use nix::sys::signal::{SigSet, Signal};
    let refusal = "popup capture pipe output cannot be protected on this host";
    let refusal = Err(PromptError::Io(refusal.to_string()));
    let mut mask = SigSet::all();
    assert_eq!(require_blocked(Ok(mask)), Ok(()));
    mask.remove(Signal::SIGPIPE);
    assert_eq!(require_blocked(Ok(mask)), refusal);
    assert_eq!(require_blocked(Err(nix::errno::Errno::EINVAL)), refusal);
}

#[test]
fn popup_named_streams_need_every_part_of_their_evidence() {
    let directory = private_tempdir();
    let path = directory.path().join("fifo");
    make_fifo(&path);
    let own = rustix::fs::stat(&path).unwrap();
    let (mut foreign, mut shared) = (own, own);
    foreign.st_uid += 1;
    shared.st_mode |= 0o020;
    let is_admitted = |stat, evidence| admit_pipe(stat, evidence).is_ok();
    assert!(is_admitted(&own, PipeEvidence::Named));
    assert!(!is_admitted(&foreign, PipeEvidence::Named));
    assert!(!is_admitted(&shared, PipeEvidence::Named));
    assert!(!is_admitted(&own, PipeEvidence::Unavailable));
    assert!(is_admitted(&foreign, PipeEvidence::Anonymous));
    #[cfg(target_os = "linux")]
    for (kind, evidence) in [
        (Ok(Some(0x5049_5045)), PipeEvidence::Anonymous),
        (Ok(Some(0x5049_5046)), PipeEvidence::Named),
        (Ok(None), PipeEvidence::Named),
        (Err(Errno::IO), PipeEvidence::Unavailable),
    ] {
        assert_eq!(
            super::tmux_stream_identity::filesystem_evidence(kind),
            evidence,
            "{kind:?}"
        );
    }

    let terminal = Terminal::open(|_| {});
    let name = rustix::termios::ttyname(&terminal.slave, Vec::new()).unwrap();
    let name = name.to_str().unwrap();
    let opened = rustix::fs::fstat(&terminal.slave).unwrap();
    assert!(is_native_slave(name, &opened, &opened));
    let changes: [fn(&mut rustix::fs::Stat); 4] = [
        |node| node.st_dev += 1,
        |node| node.st_ino += 1,
        |node| node.st_rdev += 1,
        |node| node.st_mode ^= 0o001,
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let mut node = opened;
        change(&mut node);
        assert!(!is_native_slave(name, &node, &opened), "{index}");
    }
    // The controlling terminal alias and other devices are no slave of their own.
    let null = rustix::fs::stat("/dev/null").unwrap();
    assert!(!is_native_slave("/dev/null", &null, &null));
}

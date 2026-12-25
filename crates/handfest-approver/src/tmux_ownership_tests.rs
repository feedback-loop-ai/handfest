//! Exclusive stream ownership, retained restoration and bounded returns of the direct entry.

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::terminal_tests::{new_slot, Recorded, LIMIT};
use super::tests::{
    available, isolated_in, preloaded, private_pipe, private_tempdir, Paced, Terminal,
};
use super::tmux_control::CLEANUP_GRACE;
use super::tmux_deadline::{Clock, Tick};
use super::tmux_modes::{DescriptorAdapter, SystemDescriptors};
use super::tmux_namespace::Fault;
use super::tmux_stage::Rollback;
use super::tmux_stream_owner::{
    DirectReport, DirectRun, OpenStreams, Settled, StreamAccess, StreamSlot, PROCESS_STREAMS,
};
use super::tmux_terminal::HostPolicy;
use super::{run_internal_popup_prompt, InternalPopupOutcome};
use crate::prompt::PromptError;

const LOST: &str = "internal popup prompt process input unavailable after failed restoration";

/// Private display and result paths of one direct request.
struct Paths {
    _directory: tempfile::TempDir,
    display: PathBuf,
    result: PathBuf,
}

impl Paths {
    fn new() -> Self {
        let directory = private_tempdir();
        let display = directory.path().join("display.txt");
        fs::write(&display, "HANDFEST v1\nview").unwrap();
        Self {
            display,
            result: directory.path().join("result.txt"),
            _directory: directory,
        }
    }

    fn run(
        &self,
        slot: &'static StreamSlot,
        adapter: Arc<dyn DescriptorAdapter>,
        open: OpenStreams,
        timeout: Duration,
    ) -> DirectReport {
        self.run_on(Clock::default(), slot, adapter, open, timeout)
    }

    fn run_on(
        &self,
        clock: Clock,
        slot: &'static StreamSlot,
        adapter: Arc<dyn DescriptorAdapter>,
        open: OpenStreams,
        timeout: Duration,
    ) -> DirectReport {
        let access = StreamAccess {
            reserved: slot.acquire().unwrap(),
            adapter,
            open,
            policy: HostPolicy { is_dedicated: true },
        };
        let run = DirectRun::begin(clock, timeout).unwrap();
        run.decide(access, &self.display, &self.result)
    }
}

fn streams(input: OwnedFd, output: OwnedFd) -> OpenStreams {
    Box::new(|| Ok((input, output)))
}

/// Types `answer` as soon as the question is visible.
fn answer_later(terminal: &Terminal, answer: &'static [u8]) -> std::thread::JoinHandle<()> {
    let master = terminal.master.try_clone().unwrap();
    std::thread::spawn(move || {
        let deadline = Instant::now() + LIMIT;
        let mut shown = Vec::new();
        while !String::from_utf8_lossy(&shown).contains("[yes/N]: ") {
            assert!(Instant::now() < deadline, "no question");
            shown.extend(available(&master));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(rustix::io::write(&master, answer), Ok(answer.len()));
    })
}

/// The next public call must be refused before it touches a stream or a file.
fn require_closed_entry() {
    let paths = Paths::new();
    assert_eq!(
        run_internal_popup_prompt(&paths.display, &paths.result, LIMIT),
        Err(PromptError::Io(LOST.to_string()))
    );
    assert!(!paths.result.exists());
}

#[test]
fn tmux_restoration_failure_keeps_exclusive_ownership() {
    let test = "tmux::ownership_tests::tmux_restoration_failure_keeps_exclusive_ownership";
    let failed = |detail: &str| {
        Err(PromptError::Io(format!(
            "popup stream restoration failed: {detail}"
        )))
    };
    isolated_in(test, "shared_terminal_tail", |_| {
        let paths = Paths::new();
        let terminal = Terminal::open(|_| {});
        let typing = answer_later(&terminal, b"yes\rno\r");
        // Two changes, then two restores that find the terminal gone.
        let lost = AtomicBool::new(false);
        let adapter = Recorded::new(move |operation, index| {
            if operation == "set_attributes" && index >= 2 {
                lost.store(true, Ordering::SeqCst);
            }
            let is_lost = lost.load(Ordering::SeqCst) && operation.ends_with("attributes");
            is_lost.then_some(Errno::IO)
        });
        let open = streams(terminal.duplicate(), terminal.duplicate());
        let report = paths.run(&PROCESS_STREAMS, adapter, open, LIMIT);
        typing.join().unwrap();
        assert_eq!(report.into_result(), Ok(InternalPopupOutcome::Denied));
        assert_eq!(fs::read(&paths.result).unwrap(), b"denied\n");
        require_closed_entry();
    });
    isolated_in(test, "capture_pipe", |_| {
        let paths = Paths::new();
        let terminal = Terminal::open(|_| {});
        let (drain, output) = private_pipe();
        terminal.type_bytes(b"");
        let adapter = Recorded::new(|operation, index| {
            (operation == "set_attributes" && index >= 1).then_some(Errno::PERM)
        });
        let master = terminal.master.try_clone().unwrap();
        let typing = std::thread::spawn(move || {
            let mut shown = Vec::new();
            while !String::from_utf8_lossy(&shown).contains("[yes/N]: ") {
                shown.extend(available(&drain));
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(rustix::io::write(&master, b"yes\r"), Ok(4));
            drain
        });
        let open = streams(terminal.duplicate(), output);
        let report = paths.run(&PROCESS_STREAMS, adapter, open, LIMIT);
        let _drain = typing.join().unwrap();
        assert_eq!(report.into_result(), failed(&Errno::PERM.to_string()));
        assert!(!paths.result.exists(), "an approval needs the restoration");
        require_closed_entry();
    });
    isolated_in(test, "setup", |_| {
        let paths = Paths::new();
        let open: OpenStreams = Box::new(|| Err(io::Error::other("fixture")));
        let report = paths.run(&PROCESS_STREAMS, Arc::new(SystemDescriptors), open, LIMIT);
        assert!(matches!(report.into_result(), Err(PromptError::Io(_))));
        assert!(!paths.result.exists());
        require_closed_entry();
    });
    isolated_in(test, "partial_apply", |_| refuse_partial_apply());
    isolated_in(test, "unwind", |_| restore_during_unwind());
}

fn refuse_partial_apply() {
    let terminal = Terminal::open(|_| {});
    let before = terminal.settings();
    // The second image is refused. With a verified restoration the streams come back.
    let refuse_second = |index: usize| (index == 1).then_some(Errno::INVAL);
    for (restores, entry_closes) in [(true, false), (false, true)] {
        let paths = Paths::new();
        let adapter = Recorded::new(move |operation, index| match operation {
            "set_attributes" if index >= 2 && !restores => Some(Errno::PERM),
            "set_attributes" => refuse_second(index),
            _ => None,
        });
        let open = streams(terminal.duplicate(), terminal.duplicate());
        let report = paths.run(&PROCESS_STREAMS, adapter, open, LIMIT);
        assert!(matches!(report.into_result(), Err(PromptError::Io(_))));
        assert!(!paths.result.exists());
        assert_eq!(terminal.settings() == before, restores);
        if entry_closes {
            require_closed_entry();
        }
    }
}

fn restore_during_unwind() {
    let terminal = Terminal::open(|_| {});
    let before = terminal.settings();
    for restores in [true, false] {
        let paths = Paths::new();
        let adapter = Recorded::new(move |operation, index| {
            assert!(operation != "discard_input", "fixture panic");
            (operation == "set_attributes" && index >= 2 && !restores).then_some(Errno::PERM)
        });
        let open = streams(terminal.duplicate(), terminal.duplicate());
        let report = paths.run(&PROCESS_STREAMS, adapter, open, LIMIT);
        let Err(PromptError::Io(detail)) = report.into_result() else {
            panic!("a panic never decides");
        };
        assert!(
            detail.starts_with("popup stream owner panicked"),
            "{detail}"
        );
        assert!(!paths.result.exists());
        assert_eq!(terminal.settings() == before, restores);
    }
    require_closed_entry();
}

/// Reports that the held step is reached.
type Start = dyn Fn() + Send + Sync;

/// Adapter that stalls the restoration of the status flags.
struct SlowRestore {
    calls: Mutex<usize>,
    is_held: Box<Start>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl DescriptorAdapter for SlowRestore {
    fn set_flags(&self, fd: &OwnedFd, flags: rustix::fs::OFlags) -> Result<(), Errno> {
        let index = {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            *calls
        };
        if index == 3 {
            (self.is_held)();
            let _ = self.release.lock().unwrap().recv();
        }
        SystemDescriptors.set_flags(fd, flags)
    }
}

/// Clock that starts when the stream owner reaches `step`. A full capture pipe has no event of its
/// own: many samples of the owner on the still clock show that it waits for room.
fn paced_behind(step: &'static str, start_ms: u64) -> Paced {
    let (seen, starts) = (AtomicUsize::new(0), Arc::<OnceLock<Box<Start>>>::default());
    let when_waiting = Arc::clone(&starts);
    let paced = Paced::at(start_ms, move |clock, name| {
        if name != STREAMS {
            return;
        }
        let seen = seen.fetch_add(1, Ordering::SeqCst);
        if step == "restore" {
            // The quiet interval behind the answer passes well before the limit.
            let passed = u64::try_from(seen.min(20)).unwrap() * 5;
            clock.advance_to((start_ms + passed) * 1_000_000);
        } else if step == "render" && seen == 50 {
            when_waiting.get().unwrap()();
        }
    });
    assert!(starts.set(Box::new(paced.starter())).is_ok());
    paced
}

#[test]
fn tmux_direct_request_returns_by_cutoff_with_held_streams() {
    // Hardly any real time passes on the paced clock once it runs. A wait that this clock does not
    // see would lengthen every request, and load can only do that to some.
    for step in ["acquisition", "render", "restore", "display read"] {
        let is_in_time = |_| {
            let elapsed = match step {
                "display read" => request_beside_held_display(),
                _ => request_beside_held_streams(step),
            };
            elapsed < Duration::from_millis(200)
        };
        assert!((0..20).any(is_in_time), "{step}: every request was late");
    }
}

const BUDGET: Duration = Duration::from_millis(150);
const START_MS: u64 = 1_000;

fn latest_return() -> Tick {
    let start = Tick::from_ns(START_MS * 1_000_000);
    start.plus(BUDGET + CLEANUP_GRACE).unwrap()
}

/// Real time of a direct request whose stream owner is held at `step`.
fn request_beside_held_streams(step: &'static str) -> Duration {
    let in_use = "internal popup prompt process input is already in use";
    let paths = Paths::new();
    let slot = new_slot();
    let (release, held) = mpsc::channel::<()>();
    let (answers, _writer) = preloaded(b"yes\n");
    let flags = rustix::fs::fcntl_getfl(&answers).unwrap();
    let retained = answers.try_clone().unwrap();
    let (drain, output) = private_pipe();
    let mut adapter: Arc<dyn DescriptorAdapter> = Arc::new(SystemDescriptors);
    let mut open = streams(answers, output.try_clone().unwrap());
    let paced = paced_behind(step, START_MS);
    let is_held = paced.starter();
    match step {
        "acquisition" => {
            let ready = open;
            open = Box::new(move || {
                is_held();
                let _ = held.recv();
                ready()
            });
        }
        "render" => {
            // The capture pipe is full and nobody drains it.
            let status = rustix::fs::fcntl_getfl(&output).unwrap();
            rustix::fs::fcntl_setfl(&output, status | rustix::fs::OFlags::NONBLOCK).unwrap();
            while rustix::io::write(&output, &[b'x'; 4096]).is_ok() {}
            rustix::fs::fcntl_setfl(&output, status).unwrap();
        }
        _ => {
            adapter = Arc::new(SlowRestore {
                calls: Mutex::new(0),
                is_held: Box::new(is_held),
                release: Mutex::new(held),
            });
        }
    }
    let started = Instant::now();
    let report = paths.run_on(paced.clock.clone(), slot, adapter, open, BUDGET);
    // The fixture sees a full pipe only after many real polls of the owner, which are no part of
    // what is judged.
    let elapsed = if step == "render" {
        paced.elapsed(step)
    } else {
        started.elapsed()
    };
    paced.require_return_by(latest_return(), step);
    assert_eq!(report.outcome, Ok(InternalPopupOutcome::TimedOut), "{step}");
    assert_eq!(report.cleanup, Some(Rollback::Complete), "{step}");
    assert!(!paths.result.exists(), "{step}");
    if step == "render" {
        assert_eq!(available(&retained), b"yes\n", "no answer without display");
    } else {
        // The retained thread still owns the streams. A second request cannot enter.
        let refusal = slot.acquire().unwrap_err();
        assert_eq!(refusal, PromptError::Io(in_use.to_string()), "{step}");
        assert_eq!(report.streams, None, "{step}: the report says so");
    }
    drop(release);
    let deadline = Instant::now() + LIMIT;
    while slot.acquire().is_err() {
        assert!(Instant::now() < deadline, "{step}: never restored");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(rustix::fs::fcntl_getfl(&retained), Ok(flags), "{step}");
    assert!(!paths.result.exists(), "{step}: no late result");
    drop(drain);
    elapsed
}

/// Real time of a direct request whose private display read is held. It ends the same way and never
/// reaches the streams.
fn request_beside_held_display() -> Duration {
    let paths = Paths::new();
    let slot = new_slot();
    let paced = Paced::at(START_MS, |_, _| {});
    let run = DirectRun::begin(paced.clock.clone(), BUDGET).unwrap();
    let (release, held) = mpsc::channel::<()>();
    let is_held = paced.starter();
    drop(run.files.request(&paced.clock, move |_| {
        is_held();
        held.recv()
    }));
    let access = StreamAccess {
        reserved: slot.acquire().unwrap(),
        adapter: Arc::new(SystemDescriptors),
        open: Box::new(|| panic!("streams stay untouched")),
        policy: HostPolicy { is_dedicated: true },
    };
    let started = Instant::now();
    let report = run.decide(access, &paths.display, &paths.result);
    let elapsed = started.elapsed();
    assert_eq!(report.outcome, Ok(InternalPopupOutcome::TimedOut));
    assert_eq!(report.streams, Some(Settled::Verified), "never used");
    paced.require_return_by(latest_return(), "display read");
    assert!(slot.acquire().is_ok());
    drop(release);
    elapsed
}

#[test]
fn popup_direct_publication_never_replaces_an_existing_result() {
    let paths = Paths::new();
    fs::write(&paths.result, "keep").unwrap();
    let (answers, writer) = preloaded(b"yes\n");
    drop(writer);
    let (_drain, output) = private_pipe();
    let report = paths.run(
        new_slot(),
        Arc::new(SystemDescriptors),
        streams(answers, output),
        LIMIT,
    );
    assert_eq!(report.cleanup, Some(Rollback::Complete));
    assert_eq!(
        report.into_result(),
        Err(PromptError::Io(
            "failed to install private popup entry: the name is already in use".to_string()
        ))
    );
    assert_eq!(fs::read(&paths.result).unwrap(), b"keep");
    let names = fs::read_dir(paths.result.parent().unwrap())
        .unwrap()
        .count();
    assert_eq!(names, 2, "the staged file is gone");
}

#[test]
fn popup_library_entry_vetoes_shared_read_ahead() {
    use rustix::stdio::{dup2_stdin, dup2_stdout, stdout};
    use std::io::BufRead;
    let test = "tmux::ownership_tests::popup_library_entry_vetoes_shared_read_ahead";
    // Bytes that the embedding program left in the shared buffer can only deny.
    for (label, buffered, sent, expected) in [
        (
            "fresh",
            b"skip\n".as_slice(),
            b"yes\n".as_slice(),
            InternalPopupOutcome::Approved,
        ),
        (
            "old_no",
            b"skip\nno\n",
            b"yes\n",
            InternalPopupOutcome::Denied,
        ),
        (
            "old_yes",
            b"skip\nyes\n",
            b"yes\n",
            InternalPopupOutcome::Denied,
        ),
        (
            "only_old_yes",
            b"skip\nyes\n",
            b"",
            InternalPopupOutcome::Denied,
        ),
    ] {
        isolated_in(test, label, |_| {
            let paths = Paths::new();
            let (reader, writer) = preloaded(buffered);
            dup2_stdin(&reader).unwrap();
            {
                let mut stdin = io::stdin().lock();
                assert_eq!(stdin.fill_buf().unwrap(), buffered);
                stdin.consume(5);
            }
            assert_eq!(rustix::io::write(&writer, sent), Ok(sent.len()));
            drop(writer);
            let console = stdout().try_clone_to_owned().unwrap();
            let (drain, output) = private_pipe();
            dup2_stdout(&output).unwrap();
            let outcome = run_internal_popup_prompt(&paths.display, &paths.result, LIMIT);
            dup2_stdout(&console).unwrap();
            assert_eq!(outcome, Ok(expected));
            let bytes = fs::read(&paths.result).unwrap();
            let approved = expected == InternalPopupOutcome::Approved;
            assert_eq!(bytes == b"approved\n", approved);
            assert!(String::from_utf8_lossy(&available(&drain)).contains("HANDFEST v1"));
        });
    }
    // Reserved managed paths are private to the executable.
    let managed = PathBuf::from("/tmp/handfest-private-a/handfest-tmux-v1-1-1-1/proposal");
    let outcome = run_internal_popup_prompt(
        &managed.join("display.txt"),
        &managed.join("result.txt"),
        LIMIT,
    );
    assert_eq!(
        outcome,
        Err(PromptError::Io(
            "managed popup role is private to the handfest-approver executable".to_string()
        ))
    );
}

/// Conversation over pipes that end with an answer and an open drain.
struct Pipes {
    paths: Paths,
    slot: &'static StreamSlot,
    _drain: OwnedFd,
    open: Option<OpenStreams>,
}

impl Pipes {
    fn answering(answer: &[u8]) -> Self {
        let (answers, writer) = preloaded(answer);
        drop(writer);
        let (drain, output) = private_pipe();
        Self {
            paths: Paths::new(),
            slot: new_slot(),
            _drain: drain,
            open: Some(streams(answers, output)),
        }
    }

    /// Decides on the clock of the case, with one second.
    fn decide(&mut self, clock: Clock, adapter: Arc<dyn DescriptorAdapter>) -> DirectReport {
        self.decide_within(Duration::from_secs(1), clock, adapter)
    }

    /// Decides in real time. No time limit is under test: this one only ends a case that hangs.
    fn decide_at_leisure(&mut self, clock: Clock) -> DirectReport {
        self.decide_within(Duration::from_secs(60), clock, Arc::new(SystemDescriptors))
    }

    fn decide_within(
        &mut self,
        budget: Duration,
        clock: Clock,
        adapter: Arc<dyn DescriptorAdapter>,
    ) -> DirectReport {
        let access = StreamAccess {
            reserved: self.slot.acquire().unwrap(),
            adapter,
            open: self.open.take().unwrap(),
            policy: HostPolicy { is_dedicated: true },
        };
        let run = DirectRun::begin(clock, budget).unwrap();
        run.decide(access, &self.paths.display, &self.paths.result)
    }

    fn has_result(&self) -> bool {
        let directory = self.paths.result.parent().unwrap();
        fs::read_dir(directory).unwrap().count() > 1
    }
}

const FILES: &str = "handfest-popup-files";
const STREAMS: &str = "handfest-popup-streams";
/// Every other thread that samples the clock is the caller.
const CALLER: &str = "caller";

/// Lets the quiet interval behind an answer pass: five milliseconds for each stream sample.
fn progress(clock: &Clock, samples: &AtomicUsize) {
    let passed = u64::try_from(samples.fetch_add(1, Ordering::SeqCst)).unwrap();
    clock.advance_to(1_000_000_000 + passed.min(190) * 5_000_000);
}

/// Reaches the deadline at sample `due` of one thread and moves on with later caller samples.
fn expiring(thread: &'static str, due: usize) -> (Clock, Arc<AtomicUsize>) {
    let clock = Clock::controlled(1_000, false);
    let late = Arc::new(AtomicUsize::new(0));
    let (expired, source, taken) = (Arc::clone(&late), clock.clone(), AtomicUsize::new(0));
    // The first sample of the caller fixes the deadline itself.
    let due = due + usize::from(thread == CALLER);
    let passed = AtomicUsize::new(0);
    let watched = clock.watched(move |name| {
        let role = [FILES, STREAMS].into_iter().find(|&role| role == name);
        if role.unwrap_or(CALLER) == thread && taken.fetch_add(1, Ordering::SeqCst) >= due {
            source.advance_to(2_000_000_000);
            expired.fetch_add(1, Ordering::SeqCst);
        } else if role == Some(STREAMS) {
            progress(&source, &passed);
        } else if role.is_none() {
            // Real time for the owners keeps the number of caller samples small.
            std::thread::sleep(Duration::from_millis(4));
        }
    });
    (watched, late)
}

#[test]
fn popup_direct_waiting_yes_with_under_25ms_left_times_out() {
    // The owner reads the whole reply in time. The quiet interval behind it no longer fits.
    let limit = Tick::from_ns(2_000_000_000);
    let left = Duration::from_millis(24);
    let (answers, _open_writer) = preloaded(b"yes\n");
    let retained = answers.try_clone().unwrap();
    let waiting = rustix::io::ioctl_fionread(&retained);
    assert_eq!(waiting, Ok(4), "the whole reply waits");
    let source = Clock::controlled(1_000, false);
    let (moved, unread) = (source.clone(), answers.try_clone().unwrap());
    let made = Instant::now();
    let clock = source.watched(move |_| {
        if made.elapsed() > LIMIT {
            // Without this a reply that nobody reads would keep the case running, and so would a
            // quiet interval that fits into the time left.
            moved.advance_to(limit.ns());
        } else if rustix::io::ioctl_fionread(&unread) == Ok(0) {
            moved.advance_to(limit.ns() - u64::try_from(left.as_nanos()).unwrap());
        }
    });
    let (_drain, output) = private_pipe();
    let mut pipes = Pipes::answering(b"");
    pipes.open = Some(streams(answers, output));
    let report = pipes.decide(clock, Arc::new(SystemDescriptors));
    let unread = rustix::io::ioctl_fionread(&retained);
    assert_eq!(unread, Ok(0), "the reply was not consumed");
    assert_eq!(report.outcome, Ok(InternalPopupOutcome::TimedOut));
    assert_eq!(source.now().until(limit), left, "decided before the limit");
    assert!(!pipes.has_result(), "no result file");
    assert_eq!(report.cleanup, Some(Rollback::Complete));
    assert_eq!(report.streams, Some(Settled::Verified));
}

#[test]
fn popup_direct_expiry_wins_at_every_observation() {
    for thread in [CALLER, FILES, STREAMS] {
        for (answer, decided) in [
            (b"yes\n".as_slice(), InternalPopupOutcome::Approved),
            (b"no\n", InternalPopupOutcome::Denied),
        ] {
            let mut sample = 0;
            loop {
                let (clock, late) = expiring(thread, sample);
                let mut pipes = Pipes::answering(answer);
                let report = pipes.decide(clock, Arc::new(SystemDescriptors));
                assert_eq!(report.cleanup, Some(Rollback::Complete));
                assert_eq!(report.streams, Some(Settled::Verified));
                if report.outcome == Ok(decided) {
                    let late = late.load(Ordering::SeqCst);
                    // The caller may notice a reply that was stamped in time at its next sample.
                    let noticed = usize::from(thread == CALLER);
                    assert!(late <= noticed, "{thread}: decided after the deadline");
                    assert!(pipes.has_result());
                    break;
                }
                let place = format!("{thread} sample {sample}");
                assert_eq!(
                    report.outcome,
                    Ok(InternalPopupOutcome::TimedOut),
                    "{place}"
                );
                assert!(!pipes.has_result(), "{place}");
                let deadline = Instant::now() + LIMIT;
                while pipes.slot.acquire().is_err() {
                    assert!(Instant::now() < deadline, "{place}: never restored");
                }
                sample += 1;
            }
            // How often the caller samples depends on the speed of the owners.
            assert!(thread == CALLER || sample > 2, "{thread}: {sample}");
        }
    }
}

#[test]
fn popup_direct_request_survives_a_lost_owner_without_a_decision() {
    let failed = |detail: &str| Err(PromptError::Io(detail.to_string()));
    for (thread, sample, expected) in [
        (FILES, 0, "popup display reader ended unexpectedly"),
        (FILES, 1, "popup file owner ended"),
        (
            STREAMS,
            0,
            "popup stream owner ended; popup stream restoration is unverified",
        ),
    ] {
        let taken = AtomicUsize::new(0);
        let clock = Clock::default().watched(move |name| {
            let is_due = name == thread && taken.fetch_add(1, Ordering::SeqCst) >= sample;
            assert!(!is_due, "fixture panic");
        });
        let mut pipes = Pipes::answering(b"yes\n");
        let report = pipes.decide_at_leisure(clock);
        assert_eq!(report.outcome, failed(expected));
        let unverified = "popup stream restoration is unverified".to_string();
        let restored = if thread == FILES {
            Settled::Verified
        } else {
            Settled::Failed(unverified)
        };
        assert_eq!(report.streams, Some(restored), "{expected}");
        assert!(!pipes.paths.result.exists());
        // Only a request that never used the streams or restored them gives them back.
        assert_eq!(pipes.slot.acquire().is_ok(), thread == FILES, "{expected}");
    }
}

#[test]
fn popup_direct_expiry_reports_an_outstanding_withdrawal() {
    let clock = Clock::controlled(1_000, false);
    let (release, held) = mpsc::channel::<()>();
    let (held, source, samples) = (Mutex::new(held), clock.clone(), AtomicUsize::new(0));
    let (expired, passed) = (AtomicBool::new(false), AtomicUsize::new(0));
    let watched = clock.watched(move |name| {
        // The second job of the file owner publishes. It stalls behind its first permit.
        if name == FILES && samples.fetch_add(1, Ordering::SeqCst) == 1 {
            source.advance_to(2_000_000_000);
            expired.store(true, Ordering::SeqCst);
            let _ = held.lock().unwrap().recv();
        } else if name == STREAMS {
            progress(&source, &passed);
        } else if name != FILES && expired.load(Ordering::SeqCst) {
            let now = u64::try_from(samples.fetch_add(1, Ordering::SeqCst)).unwrap();
            source.advance_to(2_000_000_000 + now * 50_000_000);
        }
    });
    let mut pipes = Pipes::answering(b"yes\n");
    let report = pipes.decide(watched, Arc::new(SystemDescriptors));
    assert_eq!(report.outcome, Ok(InternalPopupOutcome::TimedOut));
    assert_eq!(report.cleanup, None, "the file owner still holds its entry");
    drop(release);
    let deadline = Instant::now() + LIMIT;
    while pipes.has_result() {
        assert!(Instant::now() < deadline, "never withdrawn");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Holds an owner at the deadline until the caller stopped waiting for its reply.
#[derive(Default)]
struct Outlasted {
    is_expired: AtomicBool,
    waited: AtomicUsize,
}

impl Outlasted {
    /// Notes one sample of the caller.
    fn note(&self) {
        let is_expired = self.is_expired.load(Ordering::SeqCst);
        self.waited
            .fetch_add(usize::from(is_expired), Ordering::SeqCst);
    }

    fn expire(&self, clock: &Clock) {
        clock.advance_to(2_000_000_000);
        self.is_expired.store(true, Ordering::SeqCst);
    }

    /// At most two samples end the wait for the reply. The third belongs to the wait behind it.
    fn outlast(&self) {
        let deadline = Instant::now() + LIMIT;
        while self.waited.load(Ordering::SeqCst) < 3 {
            assert!(Instant::now() < deadline, "the caller never went on");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Expires a publication while its staged file exists in a directory that just turned read-only.
/// When it `recovers`, the directory is writable again behind the failed rollback, whose reply then
/// arrives after the caller stopped waiting for it.
fn expire_while_staged(recovers: bool) -> (Pipes, DirectReport) {
    let mut pipes = Pipes::answering(b"yes\n");
    let clock = Clock::controlled(1_000, false);
    let directory = pipes.paths.result.parent().unwrap().to_path_buf();
    let (source, samples, passed) = (clock.clone(), AtomicUsize::new(0), AtomicUsize::new(0));
    let caller = Outlasted::default();
    let watched = clock.watched(move |name| {
        if name == STREAMS {
            progress(&source, &passed);
        } else if name != FILES {
            caller.note();
        } else {
            // The display reply, the first permit of the publication, and its reply.
            match samples.fetch_add(1, Ordering::SeqCst) {
                1 => {
                    fs::set_permissions(&directory, fs::Permissions::from_mode(0o500)).unwrap();
                    caller.expire(&source);
                }
                2 if recovers => {
                    caller.outlast();
                    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
                }
                _ => {}
            }
        }
    });
    let report = pipes.decide(watched, Arc::new(SystemDescriptors));
    (pipes, report)
}

#[test]
fn popup_direct_expiry_records_its_failed_cleanup() {
    for recovers in [false, true] {
        let (pipes, report) = expire_while_staged(recovers);
        let expected = DirectReport {
            outcome: Ok(InternalPopupOutcome::TimedOut),
            cleanup: Some(Rollback::Incomplete(Fault::Fatal)),
            streams: Some(Settled::Verified),
        };
        assert_eq!(report, expected, "recovers: {recovers}");
        assert_eq!(report.into_result(), Ok(InternalPopupOutcome::TimedOut));
        let directory = pipes.paths.result.parent().unwrap();
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!pipes.paths.result.exists());
        assert_eq!(pipes.has_result(), !recovers, "only the staged file stays");
        if !recovers {
            let staged = fs::read(directory.join(".stage-result.txt")).unwrap();
            assert_eq!(staged, b"approved\n", "the residue is the reported one");
        }
    }
}

#[test]
fn popup_direct_expiry_records_its_failed_restoration() {
    // Two calls apply the flags. The deadline passes behind the last of them or during the
    // restoration, which then fails.
    for expires_at in [1, 2] {
        let clock = Clock::controlled(1_000, false);
        let (source, passed) = (clock.clone(), AtomicUsize::new(0));
        let watched = clock.watched(move |name| {
            if name == STREAMS {
                progress(&source, &passed);
            }
        });
        let adapter = Recorded::new(move |operation, index| {
            if operation == "set_flags" && index == expires_at {
                clock.advance_to(2_000_000_000);
            }
            (operation == "set_flags" && index >= 2).then_some(Errno::PERM)
        });
        let mut pipes = Pipes::answering(b"yes\n");
        let report = pipes.decide(watched, adapter);
        let detail = format!("popup stream restoration failed: {}", Errno::PERM);
        let expected = DirectReport {
            outcome: Ok(InternalPopupOutcome::TimedOut),
            cleanup: Some(Rollback::Complete),
            streams: Some(Settled::Failed(detail)),
        };
        assert_eq!(report, expected, "at {expires_at}");
        assert_eq!(report.into_result(), Ok(InternalPopupOutcome::TimedOut));
        assert!(!pipes.has_result());
        let refusal = pipes.slot.acquire().unwrap_err();
        assert_eq!(refusal, PromptError::Io(LOST.to_string()));
    }
}

#[test]
fn popup_direct_expiry_records_a_lost_stream_owner() {
    let clock = Clock::controlled(1_000, false);
    let (source, caller) = (clock.clone(), Outlasted::default());
    let watched = clock.watched(move |name| {
        if name == STREAMS {
            caller.expire(&source);
            caller.outlast();
            panic!("fixture panic");
        } else if name != FILES {
            caller.note();
        }
    });
    let mut pipes = Pipes::answering(b"yes\n");
    let report = pipes.decide(watched, Arc::new(SystemDescriptors));
    let unverified = "popup stream restoration is unverified".to_string();
    let expected = DirectReport {
        outcome: Ok(InternalPopupOutcome::TimedOut),
        cleanup: Some(Rollback::Complete),
        streams: Some(Settled::Failed(unverified)),
    };
    assert_eq!(report, expected);
    assert!(!pipes.has_result());
    let refusal = pipes.slot.acquire().unwrap_err();
    assert_eq!(refusal, PromptError::Io(LOST.to_string()));
}

/// Refuses the first check of the applied settings and then stalls the restoration.
struct RefusedSettings {
    restore: SlowRestore,
    reads: AtomicUsize,
}

impl DescriptorAdapter for RefusedSettings {
    fn flags(&self, fd: &OwnedFd) -> Result<rustix::fs::OFlags, Errno> {
        // Two reads record the originals.
        if self.reads.fetch_add(1, Ordering::SeqCst) == 2 {
            return Err(Errno::IO);
        }
        SystemDescriptors.flags(fd)
    }

    fn set_flags(&self, fd: &OwnedFd, flags: rustix::fs::OFlags) -> Result<(), Errno> {
        self.restore.set_flags(fd, flags)
    }
}

#[test]
fn popup_refusal_waits_one_cleanup_interval_for_its_restoration() {
    let (release, held) = mpsc::channel::<()>();
    let adapter = Arc::new(RefusedSettings {
        restore: SlowRestore {
            is_held: Box::new(|| {}),
            calls: Mutex::new(0),
            release: Mutex::new(held),
        },
        reads: AtomicUsize::new(0),
    });
    let mut pipes = Pipes::answering(b"yes\n");
    let open = pipes.open.take().unwrap();
    let started = Instant::now();
    let report = pipes.paths.run(pipes.slot, adapter, open, LIMIT);
    let waited = started.elapsed();
    assert!(waited >= CLEANUP_GRACE && waited < LIMIT / 2, "{waited:?}");
    let expected = format!(
        "failed to verify popup stream state: {}; popup stream restoration is unverified",
        Errno::IO
    );
    assert_eq!(report.outcome, Err(PromptError::Io(expected)));
    assert_eq!(report.streams, None);
    assert!(
        pipes.slot.acquire().is_err(),
        "the streams are still in use"
    );
    drop(release);
    assert!(!pipes.has_result());
}

#[test]
fn popup_direct_request_checks_its_limits_and_paths() {
    let test = "tmux::ownership_tests::popup_direct_request_checks_its_limits_and_paths";
    let refusal = DirectRun::begin(Clock::default(), Duration::MAX).err();
    let detail = "popup timeout is not representable";
    assert_eq!(refusal, Some(PromptError::Io(detail.to_string())));
    let absent = PathBuf::from("/absent");
    let expired = run_internal_popup_prompt(&absent, &absent, Duration::ZERO);
    assert_eq!(expired, Ok(InternalPopupOutcome::TimedOut));

    let answer = |result: PathBuf| {
        let mut pipes = Pipes::answering(b"yes\n");
        pipes.paths.result = result;
        let report = pipes.decide_at_leisure(Clock::default());
        report.into_result()
    };
    for (result, detail) in [("/", "no usable file name"), ("/absent/x", "No such file")] {
        let Err(PromptError::Io(refusal)) = answer(PathBuf::from(result)) else {
            panic!("{result} was accepted");
        };
        assert!(refusal.starts_with("failed to create tmux result file: "));
        assert!(refusal.contains(detail), "{refusal}");
    }
    // An expired request does not even look at the streams.
    isolated_in(test, "expired", |_| {
        let _held = PROCESS_STREAMS.acquire().unwrap();
        let expired = run_internal_popup_prompt(&absent, &absent, Duration::ZERO);
        assert_eq!(expired, Ok(InternalPopupOutcome::TimedOut));
        let refused = run_internal_popup_prompt(&absent, &absent, LIMIT).unwrap_err();
        let detail = "internal popup prompt process input is already in use".to_string();
        assert_eq!(refused, PromptError::Io(detail));
    });
    isolated_in(test, "relative", |fixture| {
        std::env::set_current_dir(&fixture).unwrap();
        let approved = Ok(InternalPopupOutcome::Approved);
        assert_eq!(answer(PathBuf::from("answer.txt")), approved);
        let written = fs::read(fixture.join("answer.txt")).unwrap();
        assert_eq!(written, b"approved\n");
    });
}

#[test]
fn popup_shared_buffer_in_use_leaves_the_terminal_untouched() {
    let test = "tmux::ownership_tests::popup_shared_buffer_in_use_leaves_the_terminal_untouched";
    isolated_in(test, "held", |_| {
        let (paths, slot) = (Paths::new(), new_slot());
        let terminal = Terminal::open(|_| {});
        let before = terminal.settings();
        let (locked, is_locked) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();
        let host = std::thread::spawn(move || {
            let _buffer = io::stdin().lock();
            locked.send(()).unwrap();
            let _ = held.recv();
        });
        is_locked.recv().unwrap();
        // From the opened streams to the held buffer the owner does not look at the clock. It
        // starts once the owner had the real time of the whole budget for that way, so an owner
        // that does not wait for the buffer is seen although it is slow.
        let paced = Paced::at(START_MS, |_, _| {});
        let is_held = paced.starter();
        let (starting, starter) = mpsc::channel();
        let ready = streams(terminal.duplicate(), terminal.duplicate());
        let access = StreamAccess {
            reserved: slot.acquire().unwrap(),
            adapter: Arc::new(SystemDescriptors),
            open: Box::new(move || {
                let start = std::thread::spawn(move || {
                    std::thread::sleep(BUDGET + CLEANUP_GRACE);
                    is_held();
                });
                starting.send(start).unwrap();
                ready()
            }),
            policy: HostPolicy {
                is_dedicated: false,
            },
        };
        let run = DirectRun::begin(paced.clock.clone(), BUDGET).unwrap();
        let report = run.decide(access, &paths.display, &paths.result);
        paced.require_return_by(latest_return(), "held buffer");
        let expected = DirectReport {
            outcome: Ok(InternalPopupOutcome::TimedOut),
            cleanup: Some(Rollback::Complete),
            streams: None,
        };
        assert_eq!(report, expected);
        // Nobody can put the terminal back while the buffer is held, so nothing may differ.
        assert_eq!(terminal.settings(), before);
        drop(release);
        host.join().unwrap();
        starter.recv().unwrap().join().unwrap();
        let deadline = Instant::now() + LIMIT;
        while slot.acquire().is_err() {
            assert!(Instant::now() < deadline, "never released");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(terminal.settings(), before);
        assert_eq!(terminal.shown(), b"", "no display after the expiry");
        assert!(!paths.result.exists());
    });
}

#[test]
fn popup_library_entry_discards_stale_terminal_input() {
    use rustix::stdio::dup2_stdin;
    use std::io::BufRead;
    let test = "tmux::ownership_tests::popup_library_entry_discards_stale_terminal_input";
    let embedded = HostPolicy {
        is_dedicated: false,
    };
    let converse = |terminal: &Terminal| {
        let paths = Paths::new();
        let access = StreamAccess {
            reserved: new_slot().acquire().unwrap(),
            adapter: Arc::new(SystemDescriptors),
            open: streams(terminal.duplicate(), terminal.duplicate()),
            policy: embedded,
        };
        let run = DirectRun::begin(Clock::default(), LIMIT).unwrap();
        run.decide(access, &paths.display, &paths.result)
            .into_result()
    };
    // The embedding program read one line and left another one in the shared buffer.
    for (label, typed) in [("stale", b"skip\nno\n".as_slice()), ("empty", b"skip\n")] {
        isolated_in(test, label, |_| {
            let terminal = Terminal::open(|settings| {
                settings
                    .local_modes
                    .remove(rustix::termios::LocalModes::ICANON);
            });
            dup2_stdin(&terminal.slave).unwrap();
            terminal.type_bytes(typed);
            let mut stdin = io::stdin().lock();
            assert_eq!(stdin.fill_buf().unwrap(), typed);
            stdin.consume(5);
            drop(stdin);
            let typing = answer_later(&terminal, b"yes\r");
            assert_eq!(converse(&terminal), Ok(InternalPopupOutcome::Approved));
            typing.join().unwrap();
        });
    }
    isolated_in(test, "unreadable", |fixture| {
        dup2_stdin(fs::File::open(fixture).unwrap()).unwrap();
        let Err(PromptError::Io(detail)) = converse(&Terminal::open(|_| {})) else {
            panic!("an unreadable buffer never decides");
        };
        assert!(
            detail.starts_with("popup input buffer unavailable: Failed("),
            "{detail}"
        );
    });
}

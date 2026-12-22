//! Exclusive stream ownership, retained restoration and bounded returns of the direct entry.

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::terminal_tests::{new_slot, Recorded, LIMIT};
use super::tests::{available, isolated_in, preloaded, Terminal};
use super::tmux_control::CLEANUP_GRACE;
use super::tmux_deadline::Clock;
use super::tmux_modes::{DescriptorAdapter, SystemDescriptors};
use super::tmux_stage::Rollback;
use super::tmux_stream_owner::{
    DirectReport, DirectRun, OpenStreams, StreamAccess, StreamSlot, PROCESS_STREAMS,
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
        let directory = tempfile::TempDir::new().unwrap();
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
        let access = StreamAccess {
            reserved: slot.acquire().unwrap(),
            adapter,
            open,
            policy: HostPolicy { is_dedicated: true },
        };
        DirectRun::begin(Clock::default(), timeout).unwrap().decide(
            access,
            &self.display,
            &self.result,
        )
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
        let (drain, output) = rustix::pipe::pipe().unwrap();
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

/// Adapter that stalls the restoration of the status flags.
struct SlowRestore {
    calls: Mutex<usize>,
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
            let _ = self.release.lock().unwrap().recv();
        }
        SystemDescriptors.set_flags(fd, flags)
    }
}

#[test]
fn tmux_direct_request_returns_by_cutoff_with_held_streams() {
    const BUDGET: Duration = Duration::from_millis(150);
    /// Scheduling allowance of the measurement, not of the implementation.
    const SLACK: Duration = Duration::from_millis(100);
    let bound = BUDGET + CLEANUP_GRACE + SLACK;
    let in_use = "internal popup prompt process input is already in use";

    for step in ["acquisition", "render", "restore"] {
        let paths = Paths::new();
        let slot = new_slot();
        let (release, held) = mpsc::channel::<()>();
        let (answers, _writer) = preloaded(b"yes\n");
        let flags = rustix::fs::fcntl_getfl(&answers).unwrap();
        let retained = answers.try_clone().unwrap();
        let (drain, output) = rustix::pipe::pipe().unwrap();
        let mut adapter: Arc<dyn DescriptorAdapter> = Arc::new(SystemDescriptors);
        let mut open = streams(answers, output.try_clone().unwrap());
        match step {
            "acquisition" => {
                let ready = open;
                open = Box::new(move || {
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
                    release: Mutex::new(held),
                });
            }
        }
        let started = Instant::now();
        let report = paths.run(slot, adapter, open, BUDGET);
        assert!(started.elapsed() < bound, "{step}: {:?}", started.elapsed());
        assert_eq!(report.outcome, Ok(InternalPopupOutcome::TimedOut), "{step}");
        assert_eq!(report.cleanup, Some(Rollback::Complete), "{step}");
        assert!(!paths.result.exists(), "{step}");
        if step == "render" {
            assert_eq!(available(&retained), b"yes\n", "no answer without display");
        } else {
            // The retained thread still owns the streams. A second request cannot enter.
            let refusal = slot.acquire().unwrap_err();
            assert_eq!(refusal, PromptError::Io(in_use.to_string()), "{step}");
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
    }

    // A stalled private display read ends the same way and never reaches the streams.
    let paths = Paths::new();
    let slot = new_slot();
    let run = DirectRun::begin(Clock::default(), BUDGET).unwrap();
    let (release, held) = mpsc::channel::<()>();
    drop(run.files.request(&Clock::default(), move |_| held.recv()));
    let access = StreamAccess {
        reserved: slot.acquire().unwrap(),
        adapter: Arc::new(SystemDescriptors),
        open: Box::new(|| panic!("streams stay untouched")),
        policy: HostPolicy { is_dedicated: true },
    };
    let started = Instant::now();
    let report = run.decide(access, &paths.display, &paths.result);
    assert_eq!(report.outcome, Ok(InternalPopupOutcome::TimedOut));
    assert!(started.elapsed() < bound);
    assert!(slot.acquire().is_ok());
    drop(release);
}

#[test]
fn popup_direct_publication_never_replaces_an_existing_result() {
    let paths = Paths::new();
    fs::write(&paths.result, "keep").unwrap();
    let (answers, writer) = preloaded(b"yes\n");
    drop(writer);
    let (_drain, output) = rustix::pipe::pipe().unwrap();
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
            let (drain, output) = rustix::pipe::pipe().unwrap();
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

//! The built approver at the prompt of its controlling terminal, a disposable pseudoterminal, with
//! a disposable key. Every step follows what the terminal shows or holds.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use handfest_anchors::Ed25519Keypair;
use handfest_approver::client::request_signature;
use handfest_approver::protocol::{SignRequest, SignResponse, ERR_PROMPT_FAILED};
use rustix::fs::{fcntl_getfl, fcntl_setfl, Mode, OFlags};
use rustix::process::{kill_process, Pid, Signal};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, tcgetpgrp, tcsetattr, OptionalActions, Termios};

/// Bound of every wait. It only ends a hang.
const PATIENCE: Duration = Duration::from_secs(120);
const QUESTION: &str = "\nApprove and sign this mandate? [yes/N]: ";
const AMBIGUOUS: &str = "ambiguous multi-line TTY input rejected";
/// Reason of the end-of-input key when nothing at all was read before it.
const NOTHING_READ: &str = "operator closed prompt (EOF)";
const END_OF_INPUT: &[u8] = b"\x04";

fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < PATIENCE, "{what} never happened");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Disposable terminal with everything that it showed so far.
struct Terminal {
    master: OwnedFd,
    slave: OwnedFd,
    shown: Mutex<Vec<u8>>,
}

impl Terminal {
    fn open(change: fn(&mut Termios)) -> Self {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
        // In the same call, so that no child of a neighbouring test starts in between.
        #[cfg(target_os = "linux")]
        let flags = flags | OpenptFlags::CLOEXEC;
        let master = openpt(flags).unwrap();
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let slave = rustix::fs::open(name, flags, Mode::empty()).unwrap();
        let mut settings = tcgetattr(&slave).unwrap();
        change(&mut settings);
        tcsetattr(&slave, OptionalActions::Now, &settings).unwrap();
        let flags = fcntl_getfl(&master).unwrap();
        fcntl_setfl(&master, flags | OFlags::NONBLOCK).unwrap();
        Self {
            master,
            slave,
            shown: Mutex::default(),
        }
    }

    fn settings(&self) -> String {
        format!("{:?}", tcgetattr(&self.slave).unwrap())
    }

    /// Everything shown so far without carriage returns.
    fn shown(&self) -> String {
        let mut shown = self.shown.lock().unwrap();
        let mut chunk = [0; 4096];
        while let Ok(count @ 1..) = rustix::io::read(&self.master, &mut chunk) {
            shown.extend(chunk[..count].iter().filter(|&&byte| byte != b'\r'));
        }
        String::from_utf8_lossy(&shown).into_owned()
    }

    fn questions(&self) -> usize {
        self.shown().matches(QUESTION).count()
    }

    fn type_bytes(&self, bytes: &[u8]) {
        assert_eq!(rustix::io::write(&self.master, bytes), Ok(bytes.len()));
    }

    /// Types whole lines while nobody reads and waits until the terminal holds them.
    fn queue(&self, lines: &[u8]) {
        self.type_bytes(lines);
        let queued = || rustix::io::ioctl_fionread(&self.slave).unwrap();
        eventually("queued input", || queued() == lines.len() as u64);
    }

    fn duplicate(&self) -> Stdio {
        self.slave.try_clone().unwrap().into()
    }
}

/// Built approver on its controlling terminal.
struct Approver {
    _base: tempfile::TempDir,
    root: PathBuf,
    signer: String,
    terminal: Terminal,
    child: Child,
    /// The approver itself where a shell runs it as a job.
    job: Option<Pid>,
}

impl Drop for Approver {
    fn drop(&mut self) {
        if let Some(job) = self.job {
            let _ = kill_process(job, Signal::KILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Approver {
    fn start(change: fn(&mut Termios)) -> Self {
        Self::launch(change, &[])
    }

    /// Starts the approver behind the words of `shell` and waits until it listens.
    fn launch(change: fn(&mut Termios), shell: &[&str]) -> Self {
        let base = tempfile::TempDir::new().unwrap();
        fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = base.path().canonicalize().unwrap();
        let key = Ed25519Keypair::from_secret_bytes([0x42; 32]);
        let key_file = root.join("key.json");
        fs::write(
            &key_file,
            serde_json::to_string(&key.to_key_file()).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
        let terminal = Terminal::open(change);
        let socket = root.join("approver.sock");
        // The time of a request is far longer than any wait of these tests.
        let child = Command::new("/usr/bin/setsid")
            .arg("--ctty")
            .args(shell)
            .arg(env!("CARGO_BIN_EXE_handfest-approver"))
            .args(["--prompt", "tty", "--timeout-secs", "3600", "--socket"])
            .arg(&socket)
            .arg("--key")
            .arg(&key_file)
            .stdin(terminal.duplicate())
            .stdout(terminal.duplicate())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let approver = Self {
            _base: base,
            root,
            signer: key.key_id().to_string(),
            terminal,
            child,
            job: None,
        };
        // The final mode follows the name. The approver listens before either request arrives.
        let is_final = |found: fs::Metadata| found.permissions().mode() & 0o777 == 0o600;
        eventually("socket", || fs::metadata(&socket).is_ok_and(is_final));
        approver
    }

    /// Submits a mandate for the agent `name`.
    fn submit(&self, name: &str) -> Answer {
        let (signer, agent) = (&self.signer, "2".repeat(64));
        let request = SignRequest {
            mandate_text: format!(
                "HANDFEST v1\nFROM human \"V\" (key: {signer})\nTO agent \"{name}\" (key: ed25519:{agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
            ),
            valid_from: 1_760_000_000,
            valid_until: 1_760_003_600,
            anchor_id: None,
        };
        let socket = self.root.join("approver.sock");
        let (answered, answer) = mpsc::channel();
        std::thread::spawn(move || {
            drop(answered.send(request_signature(&socket, &request, Some(PATIENCE))));
        });
        Answer(answer)
    }

    /// Submits `name` and waits for its question. No answer may come before it.
    fn ask(&self, name: &str) -> Answer {
        let before = self.terminal.questions();
        let mut answer = self.submit(name);
        eventually("question", || {
            answer.require_open();
            self.terminal.questions() == before + 1
        });
        assert!(self
            .terminal
            .shown()
            .contains(&format!("TO agent \"{name}\"")));
        answer
    }

    /// Requires a signature for exactly the mandate of `name` that the terminal showed.
    fn require_signed(&self, answer: Answer, name: &str) {
        let response = answer.wait();
        let SignResponse::Approved { signed_mandate } = response else {
            panic!("{name} was not signed: {response:?}");
        };
        let words = &signed_mandate.canonical_words;
        assert!(words.contains(&format!("TO agent \"{name}\"")));
        let shown = self.terminal.shown();
        let (before, _) = shown.rsplit_once(QUESTION).unwrap();
        let (_, last) = before.rsplit_once("=== HANDFEST").unwrap();
        assert!(last.contains(words.as_str()), "{last}");
    }

    /// Ends the open question of a request that nothing before may have answered.
    fn require_nothing_read(&self, answer: Answer) {
        self.terminal.type_bytes(END_OF_INPUT);
        answer.require_denied(NOTHING_READ);
    }
}

/// Response of the approver that is still to come.
struct Answer(mpsc::Receiver<Result<SignResponse, handfest_approver::client::ClientError>>);

impl Answer {
    fn require_open(&mut self) {
        let early = self.0.try_recv();
        assert!(
            matches!(early, Err(mpsc::TryRecvError::Empty)),
            "answered before the question: {early:?}"
        );
    }

    fn wait(self) -> SignResponse {
        let response = self.0.recv_timeout(PATIENCE);
        response.expect("the approver responds").unwrap()
    }

    fn require_denied(self, expected: &str) {
        let response = self.wait();
        let SignResponse::Denied { reason } = response else {
            panic!("not denied: {response:?}");
        };
        assert_eq!(reason, expected);
    }
}

const STARTS: [fn(&mut Termios); 2] = [|_| {}, Termios::make_raw];

/// Status flags of both descriptors that the approver holds on its controlling terminal.
fn terminal_flags(process: u32) -> Vec<OFlags> {
    let descriptors = Path::new("/proc").join(process.to_string());
    let open = fs::read_dir(descriptors.join("fd")).unwrap();
    open.map(|entry| entry.unwrap())
        .filter(|entry| fs::read_link(entry.path()).is_ok_and(|to| to == Path::new("/dev/tty")))
        .map(|entry| {
            let info = descriptors.join("fdinfo").join(entry.file_name());
            let info = fs::read_to_string(info).unwrap();
            let flags = info.lines().find_map(|line| line.strip_prefix("flags:"));
            let flags = u32::from_str_radix(flags.unwrap().trim(), 8).unwrap();
            OFlags::from_bits_retain(flags)
        })
        .collect()
}

#[test]
fn approver_signs_only_the_shown_request_after_one_yes() {
    for start in STARTS {
        let approver = Approver::start(start);
        let before = approver.terminal.settings();
        let flags = terminal_flags(approver.child.id());
        assert_eq!(flags.len(), 2);
        for flags in flags {
            assert!(
                flags.contains(OFlags::NONBLOCK | OFlags::CLOEXEC),
                "{flags:?}"
            );
        }
        let first = approver.ask("First");
        assert_ne!(approver.terminal.settings(), before);
        approver.terminal.type_bytes(b"yes\n");
        approver.require_signed(first, "First");
        assert_eq!(approver.terminal.settings(), before);
        let accepted = "\nAccepted. The mandate above is approved for signing.\n";
        eventually("outcome", || approver.terminal.shown().ends_with(accepted));

        let second = approver.ask("Second");
        approver.require_nothing_read(second);
        assert_eq!(approver.terminal.settings(), before);
    }
}

#[test]
fn approver_signs_nothing_after_more_than_one_line() {
    for start in STARTS {
        let approver = Approver::start(start);
        for typed in [b"yes\nno\n".as_slice(), b"yes\nyes\n", b"no\nyes\n"] {
            let first = approver.ask("First");
            approver.terminal.type_bytes(typed);
            first.require_denied(AMBIGUOUS);
            let second = approver.ask("Second");
            approver.require_nothing_read(second);
        }
        let outcome = format!("\nNot approved: {NOTHING_READ}. Nothing was signed.\n");
        eventually("outcome", || approver.terminal.shown().ends_with(&outcome));
        assert!(!approver.terminal.shown().contains("Accepted"));
    }
}

#[test]
fn approver_never_takes_earlier_input_as_an_answer() {
    for start in STARTS {
        let approver = Approver::start(start);
        approver.terminal.queue(b"yes\nyes\n");
        let first = approver.ask("First");
        approver.require_nothing_read(first);

        let second = approver.ask("Second");
        approver.terminal.type_bytes(b"yes\n");
        approver.require_signed(second, "Second");
        // The accepted request is over and the terminal is back in the hands of its owner.
        approver.terminal.queue(b"yes\n");
        let third = approver.ask("Third");
        approver.require_nothing_read(third);
    }
}

#[test]
fn approver_outlives_the_keys_that_stop_or_end_a_program() {
    let approver = Approver::start(|_| {});
    for (typed, reason) in [
        (b"\x03".as_slice(), "operator interrupted prompt"),
        (b"yes\x1a\n", "operator did not confirm approval"),
        (b"yes\x1c\n", "operator did not confirm approval"),
    ] {
        let request = approver.ask("Keys");
        approver.terminal.type_bytes(typed);
        request.require_denied(reason);
    }
    let last = approver.ask("Last");
    approver.terminal.type_bytes(b"yes\n");
    approver.require_signed(last, "Last");
}

#[test]
fn approver_in_the_background_refuses_until_it_is_brought_forward() {
    // The shell stays in the foreground until it reads a line, and then hands it to its job.
    let script = "set -m; \"$0\" \"$@\" & echo \"job $!.\"; read go; fg %1 >/dev/null; wait";
    let mut approver = Approver::launch(|_| {}, &["/bin/sh", "-c", script]);
    let mut job = 0;
    eventually("job", || {
        let shown = approver.terminal.shown();
        let named = shown
            .split_once("job ")
            .and_then(|(_, job)| job.split_once('.'));
        job = named.map_or(0, |(job, _)| job.parse().unwrap());
        job != 0
    });
    let job = Pid::from_raw(job).unwrap();
    approver.job = Some(job);
    assert_ne!(tcgetpgrp(&approver.terminal.master), Ok(job));

    let before = (approver.terminal.settings(), approver.terminal.shown());
    let response = approver.submit("Background").wait();
    let SignResponse::Error { code, message } = response else {
        panic!("not refused: {response:?}");
    };
    assert_eq!(code, ERR_PROMPT_FAILED);
    assert!(message.contains("not in the foreground"), "{message}");
    let after = (approver.terminal.settings(), approver.terminal.shown());
    assert_eq!(after, before, "the terminal is untouched");

    approver.terminal.type_bytes(b"go\n");
    let foreground = || tcgetpgrp(&approver.terminal.master);
    eventually("foreground", || foreground() == Ok(job));
    let request = approver.ask("Foreground");
    approver.terminal.type_bytes(b"yes\n");
    approver.require_signed(request, "Foreground");
}

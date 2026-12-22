//! The real executable as managed foreground, recovery and worker on a disposable terminal. Every
//! case plays only the caller: it owns the private files, the lease and the final wait.
#![cfg(unix)]

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rustix::fs::{fcntl_getfl, fcntl_setfl, flock, FlockOperation, Mode, OFlags};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
use rustix::time::{clock_gettime, ClockId};

const PATIENCE: Duration = Duration::from_secs(20);
const AMPLE_MS: u64 = 15_000;
const QUESTION: &str = "[yes/N]: ";
const REGISTRATION_BYTES: usize = 21;

fn now_ns() -> u64 {
    let now = Duration::try_from(clock_gettime(ClockId::Monotonic)).unwrap();
    u64::try_from(now.as_nanos()).unwrap()
}

fn eventually(what: &str, condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < PATIENCE, "{what} never happened");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn private_directory(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn write_private(path: &Path, bytes: &[u8]) -> File {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create_new(true).mode(0o600);
    let file = options.open(path).unwrap();
    file.write_all_at(bytes, 0).unwrap();
    file
}

/// Caller side files of one attempt with their held lease.
struct Attempt {
    _base: tempfile::TempDir,
    root: PathBuf,
    lease: File,
}

impl Attempt {
    fn new(state: &[u8], budget_ms: u64) -> Self {
        let base = tempfile::TempDir::new().unwrap();
        let parent = base.path().canonicalize().unwrap();
        let parent = parent.join("handfest-private-fixture");
        private_directory(&parent);
        let deadline = now_ns() + budget_ms * 1_000_000;
        let basename = format!("handfest-tmux-v1-{deadline}-{}-0", std::process::id());
        let root = parent.join(&basename);
        private_directory(&root);
        private_directory(&root.join("proposal"));
        write_private(
            &root.join("proposal/display.txt"),
            b"HANDFEST v1\nfixture view\n",
        );
        let mut control = b"HFCTRL2\n".to_vec();
        control.extend(deadline.to_be_bytes());
        control.extend([0; 16]);
        control.extend(basename.as_bytes());
        let lease = write_private(&root.join("control"), &control);
        flock(&lease, FlockOperation::NonBlockingLockExclusive).unwrap();
        let ownership = parent.join(format!("{basename}.ownership"));
        private_directory(&ownership);
        write_private(&ownership.join("server.state"), state);
        write_private(&ownership.join("foreground.lock"), b"");
        Self {
            _base: base,
            root,
            lease,
        }
    }

    fn record(&self, name: &str) -> PathBuf {
        let basename = self.root.file_name().unwrap().to_str().unwrap();
        let ownership = self.root.with_file_name(format!("{basename}.ownership"));
        ownership.join(name)
    }

    fn state(&self) -> String {
        fs::read_to_string(self.record("server.state")).unwrap()
    }

    /// Sorted names in the proposal directory.
    fn entries(&self) -> Vec<String> {
        let entries = fs::read_dir(self.root.join("proposal")).unwrap();
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn proposed(&self, name: &str) -> String {
        fs::read_to_string(self.root.join("proposal").join(name)).unwrap_or_default()
    }

    /// Ends the lease as the caller does: the complete slot first, then the lock. Returns C.
    fn revoke(&self) -> u64 {
        let ended = now_ns();
        let cleanup = ended + 250_000_000;
        let mut slot = ended.to_be_bytes().to_vec();
        slot.extend(cleanup.to_be_bytes());
        self.lease.write_all_at(&slot, 16).unwrap();
        flock(&self.lease, FlockOperation::Unlock).unwrap();
        cleanup
    }

    /// Hides the live tree as the retirement of the caller does.
    fn retire(&self) {
        let mut name = self.root.clone().into_os_string();
        name.push(".retired");
        fs::rename(&self.root, name).unwrap();
    }

    fn registered(&self) -> Vec<u8> {
        fs::read(self.record("foreground.lock")).unwrap()
    }

    /// Exact arguments of the popup job for the role in `directory`.
    fn command(&self, directory: &str, timeout_ms: u64) -> Command {
        let role = self.root.join(directory);
        let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-approver"));
        command
            .arg("--internal-popup-prompt")
            .arg("--display-file")
            .arg(role.join("display.txt"))
            .arg("--result-file")
            .arg(role.join("result.txt"))
            .arg("--timeout-ms")
            .arg(timeout_ms.to_string())
            .stderr(Stdio::piped());
        command
    }
}

fn is_free(path: &Path) -> bool {
    File::open(path)
        .is_ok_and(|file| flock(&file, FlockOperation::NonBlockingLockExclusive).is_ok())
}

/// Disposable terminal with everything that it showed so far.
struct Terminal {
    master: OwnedFd,
    slave: OwnedFd,
    shown: Mutex<Vec<u8>>,
}

impl Terminal {
    fn open() -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let slave = rustix::fs::open(name, flags, Mode::empty()).unwrap();
        // Settings that the prompt has to change and to bring back.
        let mut settings = tcgetattr(&slave).unwrap();
        settings.local_modes |= LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG;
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
        let flags = fcntl_getfl(&self.slave).unwrap();
        format!("{:?} {flags:?}", tcgetattr(&self.slave).unwrap())
    }

    fn shown(&self) -> String {
        let mut shown = self.shown.lock().unwrap();
        let mut chunk = [0; 4096];
        while let Ok(count @ 1..) = rustix::io::read(&self.master, &mut chunk) {
            shown.extend_from_slice(&chunk[..count]);
        }
        String::from_utf8_lossy(&shown).into_owned()
    }

    fn type_bytes(&self, bytes: &[u8]) {
        assert_eq!(rustix::io::write(&self.master, bytes), Ok(bytes.len()));
    }

    fn attach(&self, command: &mut Command) {
        command
            .stdin(self.slave.try_clone().unwrap())
            .stdout(self.slave.try_clone().unwrap());
    }
}

/// Running foreground of one attempt.
struct Job {
    attempt: Attempt,
    terminal: Terminal,
    before: String,
    child: Child,
}

impl Job {
    fn start(attempt: Attempt, timeout_ms: u64) -> Self {
        let command = attempt.command("proposal", timeout_ms);
        Self::launch(attempt, command)
    }

    fn launch(attempt: Attempt, mut command: Command) -> Self {
        let terminal = Terminal::open();
        let before = terminal.settings();
        terminal.attach(&mut command);
        let child = command.spawn().unwrap();
        Self {
            attempt,
            terminal,
            before,
            child,
        }
    }

    /// Foreground that waits for the answer to its question.
    fn at_question(budget_ms: u64, timeout_ms: u64) -> Self {
        let job = Self::start(Attempt::new(b"N", budget_ms), timeout_ms);
        eventually("question", || job.terminal.shown().contains(QUESTION));
        job
    }

    /// Actual wait of the foreground: status and complete standard error.
    fn finish(&mut self) -> (Option<i32>, String) {
        let started = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > PATIENCE {
                let _ = self.child.kill();
                panic!("the foreground never ended in {}", self.attempt.state());
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let mut stderr = String::new();
        let mut pipe = self.child.stderr.take().unwrap();
        pipe.read_to_string(&mut stderr).unwrap();
        (status.code(), stderr)
    }

    /// Everything that a completed or cancelled job has to leave behind.
    fn require_restored(&self, state: &str, entries: &[&str]) {
        assert_eq!(self.attempt.state(), state);
        assert_eq!(self.attempt.entries(), entries);
        assert_eq!(self.terminal.settings(), self.before);
        assert_eq!(self.attempt.registered().len(), REGISTRATION_BYTES);
        let lifetime = self.attempt.record("foreground.lock");
        assert!(is_free(&lifetime), "the exit ended the lock");
    }
}

const NOTHING: &[&str] = &["display.txt"];
const DENIAL: &[&str] = &["display.txt", "result.txt"];
const APPROVAL: &[&str] = &["confirmed.v1", "display.txt", "result.txt"];
const CANCELLED: &str = "error: handfest popup cancelled\n";

#[test]
fn tmux_managed_binary_records_each_decision() {
    for (answer, result, entries) in [
        (&b"yes\r"[..], "approved\n", APPROVAL),
        (b"yes\n", "approved\n", APPROVAL),
        (b"no\r", "denied\n", DENIAL),
        (b"yes\rno\r", "denied\n", DENIAL),
        (b"\x03", "denied\n", DENIAL),
    ] {
        let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
        assert_eq!(job.attempt.state(), "B", "claimed before the question");
        job.terminal.type_bytes(answer);
        assert_eq!(job.finish(), (Some(0), String::new()), "{answer:?}");
        job.require_restored("F", entries);
        assert_eq!(job.attempt.proposed("result.txt"), result, "{answer:?}");
        let expected = format!(
            "handfest-confirm-v1\n{}\nsupervisor\napproved\n",
            job.attempt.root.file_name().unwrap().to_str().unwrap()
        );
        let confirmed = job.attempt.proposed("confirmed.v1");
        assert_eq!(confirmed == expected, result == "approved\n");
        let shown = job.terminal.shown();
        assert!(shown.contains("fixture view"), "{shown}");
        let registered = job.attempt.registered();
        assert_eq!(registered[1..5], job.child.id().to_be_bytes());
    }
}

#[test]
fn tmux_managed_binary_reports_expiry_without_a_diagnostic() {
    // The relative argument and the deadline in the attempt name both bound the job.
    for (budget_ms, timeout_ms) in [(AMPLE_MS, 900), (900, AMPLE_MS)] {
        let mut job = Job::at_question(budget_ms, timeout_ms);
        assert_eq!(job.finish(), (Some(143), String::new()));
        job.require_restored("Z", NOTHING);
    }
}

#[test]
fn tmux_preclaim_retirement_still_acknowledges() {
    // The caller closed admission and removed the tree before the job started.
    let attempt = Attempt::new(b"X", AMPLE_MS);
    attempt.revoke();
    attempt.retire();
    let mut job = Job::start(attempt, AMPLE_MS);
    let (status, stderr) = job.finish();
    assert_eq!(status, Some(1));
    assert!(stderr.starts_with("error: "), "{stderr}");
    assert_eq!(job.attempt.state(), "Y", "the refusal is acknowledged");
    assert_eq!(job.attempt.registered().len(), REGISTRATION_BYTES);
    assert_eq!(job.terminal.shown(), "", "no stream was touched");
    assert_eq!(job.terminal.settings(), job.before);

    // An open admission whose lease ended is closed by the job itself.
    let attempt = Attempt::new(b"N", AMPLE_MS);
    attempt.revoke();
    let mut job = Job::start(attempt, AMPLE_MS);
    assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
    job.require_restored("Y", NOTHING);
    assert_eq!(job.terminal.shown(), "");

    // A start that nobody confirms ends at the deadline and stays unregistered.
    let mut job = Job::start(Attempt::new(b"W", 400), AMPLE_MS);
    assert_eq!(job.finish(), (Some(143), String::new()));
    assert_eq!(job.attempt.state(), "W");
    assert_eq!(job.attempt.registered(), b"");

    // Once the caller closed it, the waiting job acknowledges.
    let mut job = Job::start(Attempt::new(b"W", 2_000), AMPLE_MS);
    let mut options = File::options();
    let state = options.write(true).open(job.attempt.record("server.state"));
    let state = state.unwrap();
    flock(&state, FlockOperation::LockExclusive).unwrap();
    state.write_all_at(b"X", 0).unwrap();
    flock(&state, FlockOperation::Unlock).unwrap();
    assert_eq!(job.finish().0, Some(1));
    job.require_restored("Y", NOTHING);
}

#[test]
fn tmux_managed_binary_never_registers_from_a_foreign_state() {
    for state in [&b"B"[..], b"K", b"F", b"Z", b"Y", b"?", b"NN", b""] {
        let mut job = Job::start(Attempt::new(state, AMPLE_MS), AMPLE_MS);
        let (status, stderr) = job.finish();
        assert_eq!(status, Some(1), "{state:?} {stderr}");
        assert_eq!(job.attempt.state().as_bytes(), state);
        assert_eq!(job.attempt.registered(), b"", "{state:?}");
        assert_eq!(job.attempt.entries(), NOTHING);
        assert_eq!(job.terminal.shown(), "", "{state:?}");
    }
}

#[test]
fn tmux_first_revocation_reaches_managed_cleanup() {
    let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
    let worker_lock = job.attempt.root.join("proposal/worker.lock");
    let retained = File::open(&worker_lock).unwrap();
    assert!(!is_free(&worker_lock), "the worker is live");
    let cleanup = job.attempt.revoke();
    // The held lock is the witness: it ends only with the worker process itself.
    eventually("worker end", || {
        flock(&retained, FlockOperation::NonBlockingLockExclusive).is_ok()
    });
    assert!(now_ns() < cleanup, "the worker ended after the cutoff");
    drop(retained);
    assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
    job.require_restored("Z", NOTHING);

    // One byte of the slot under the held lock revokes as well.
    let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
    job.attempt.lease.write_all_at(&[1], 16).unwrap();
    assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
    job.require_restored("Z", NOTHING);

    // So does the retirement of the tree. Its entries are then found below the retired name.
    let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
    job.attempt.retire();
    assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
    assert_eq!(job.attempt.state(), "Z");
    assert_eq!(job.terminal.settings(), job.before);
}

#[test]
fn tmux_managed_binary_accepts_a_null_input_as_denial() {
    let attempt = Attempt::new(b"N", AMPLE_MS);
    let terminal = Terminal::open();
    let mut command = attempt.command("proposal", AMPLE_MS);
    terminal.attach(&mut command);
    let output = command.stdin(Stdio::null()).output().unwrap();
    assert_eq!((output.status.code(), output.stderr), (Some(0), Vec::new()));
    assert_eq!(attempt.proposed("result.txt"), "denied\n");
    assert_eq!((attempt.state().as_str(), attempt.entries()), {
        ("F", DENIAL.iter().map(ToString::to_string).collect())
    });
}

#[test]
fn tmux_managed_binary_refuses_foreign_roles_and_paths() {
    let run = |mut command: Command| {
        let output = command.stdin(Stdio::null()).output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        (output.status.code(), stderr)
    };
    // Child roles take their channel from the parent. A pipe is none, and the roles stay silent.
    for role in ["proposal/recovery", "proposal/worker"] {
        let attempt = Attempt::new(b"N", AMPLE_MS);
        let silent = (Some(1), String::new());
        assert_eq!(run(attempt.command(role, AMPLE_MS)), silent);
        assert_eq!(attempt.state(), "N");
        assert_eq!(attempt.registered(), b"");
        assert_eq!(attempt.entries(), NOTHING);
    }
    for role in [
        "proposal/other",
        "proposal/../proposal",
        "proposal/./worker",
        "worker",
        "",
    ] {
        let attempt = Attempt::new(b"N", AMPLE_MS);
        let (status, stderr) = run(attempt.command(role, AMPLE_MS));
        assert_eq!(status, Some(1), "{role}");
        assert!(
            stderr.starts_with("error: ") && stderr.contains("reserved popup path refused"),
            "{role}: {stderr}"
        );
        assert_eq!(attempt.state(), "N", "{role}");
    }
}

/// Cases that inspect or signal the process tree through procfs.
#[cfg(target_os = "linux")]
mod processes {
    use super::*;

    /// Direct child of `parent`, read from the kernel.
    fn child_of(parent: u32) -> Option<u32> {
        fs::read_dir("/proc").unwrap().find_map(|entry| {
            let name = entry.ok()?.file_name();
            let process: u32 = name.to_str()?.parse().ok()?;
            let stat = fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
            let ppid = stat.rsplit_once(") ")?.1.split(' ').nth(1)?;
            (ppid.parse() == Ok(parent)).then_some(process)
        })
    }

    fn signal(name: &str, process: u32) {
        let mut command = Command::new("kill");
        let status = command.args(["-s", name, &process.to_string()]).status();
        assert!(status.unwrap().success());
    }

    fn is_gone(process: u32) -> bool {
        !Path::new("/proc").join(process.to_string()).exists()
    }

    #[test]
    fn tmux_managed_dismissal_signals_cancel_after_cleanup() {
        for name in ["HUP", "TERM", "INT", "QUIT"] {
            let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
            let recovery = child_of(job.child.id()).unwrap();
            let worker = child_of(recovery).unwrap();
            signal(name, job.child.id());
            assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()), "{name}");
            job.require_restored("Z", NOTHING);
            assert!(is_gone(recovery) && is_gone(worker), "{name}");
        }
    }

    #[test]
    fn tmux_managed_cleanup_requires_reap_and_restoration() {
        // A killed worker is reaped by recovery, which restores before it records the cleanup.
        let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
        let recovery = child_of(job.child.id()).unwrap();
        let worker = child_of(recovery).unwrap();
        assert_ne!(job.terminal.settings(), job.before);
        signal("KILL", worker);
        let (status, stderr) = job.finish();
        assert_eq!(status, Some(1));
        assert_eq!(stderr, "error: popup role failed\n");
        job.require_restored("Z", NOTHING);

        // A stopped worker cannot restore by itself. Only its forced end and reap allow K.
        let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
        let recovery = child_of(job.child.id()).unwrap();
        let worker = child_of(recovery).unwrap();
        signal("STOP", worker);
        job.attempt.revoke();
        assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
        assert!(is_gone(worker) && is_gone(recovery));
        job.require_restored("Z", NOTHING);

        // Without recovery nothing proves the cleanup. The streams still come back.
        let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
        let recovery = child_of(job.child.id()).unwrap();
        signal("KILL", recovery);
        let (status, stderr) = job.finish();
        assert_eq!(status, Some(1));
        assert_eq!(stderr, "error: popup role ended early\n");
        job.require_restored("B", NOTHING);
    }

    #[test]
    fn tmux_managed_cleanup_is_withheld_while_recovery_is_stopped() {
        let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
        let recovery = child_of(job.child.id()).unwrap();
        signal("STOP", recovery);
        let cleanup = job.attempt.revoke();
        eventually("cutoff", || now_ns() > cleanup);
        assert_eq!(job.attempt.state(), "B", "no cleanup without the owner");
        assert!(job.child.try_wait().unwrap().is_none(), "retained owner");
        assert!(!is_free(&job.attempt.record("foreground.lock")));
        signal("CONT", recovery);
        assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
        job.require_restored("Z", NOTHING);
    }

    #[test]
    fn tmux_managed_foreground_refuses_blocked_dismissal_signals() {
        for name in ["HUP", "TERM", "INT", "QUIT"] {
            let attempt = Attempt::new(b"N", AMPLE_MS);
            let role = attempt.command("proposal", AMPLE_MS);
            let mut command = Command::new("env");
            command
                .arg(format!("--block-signal={name}"))
                .arg(role.get_program())
                .args(role.get_args())
                .stderr(Stdio::piped());
            let mut job = Job::launch(attempt, command);
            let (status, stderr) = job.finish();
            assert_eq!(status, Some(1), "{name}");
            assert!(stderr.contains("blocked dismissal signals"), "{stderr}");
            assert_eq!(job.terminal.shown(), "", "{name}");
            job.require_restored("Y", NOTHING);
        }
    }
}

//! The real executable as managed foreground, recovery and worker on a disposable terminal. Every
//! case plays only the caller: it owns the private files, the lease and the final wait. The daemon
//! entry of the executable is checked with a disposable key and only refusing prompts.
#![cfg(unix)]

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use rustix::fs::{fcntl_getfl, fcntl_setfl, flock, FlockOperation, Mode, OFlags};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcflow, tcgetattr, tcsetattr, Action, LocalModes, OptionalActions};
use rustix::time::{clock_gettime, ClockId};

#[cfg(target_os = "linux")]
#[path = "support/program.rs"]
mod program;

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
        fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700)).unwrap();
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

    /// Whether the job recorded the end of its cleanup, which follows that of the worker, before
    /// `cutoff`. The kernel notes the time, so it does not matter when this test looks.
    fn was_cleaned_before(&self, cutoff: u64) -> bool {
        let recorded = fs::metadata(self.record("server.state")).unwrap();
        let age = SystemTime::now().duration_since(recorded.modified().unwrap());
        let age = u64::try_from(age.unwrap().as_nanos()).unwrap();
        now_ns() - age < cutoff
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
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
        // In the same call, so that no child of a neighbouring test starts in between.
        #[cfg(target_os = "linux")]
        let flags = flags | OpenptFlags::CLOEXEC;
        let master = openpt(flags).unwrap();
        // No child may inherit it. The daemon trial counts free descriptor numbers.
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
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
const ROLE_FAILED: &str = "error: popup role failed\n";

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
    // The relative argument and the deadline in the attempt name both bound the job. Both run
    // from before its start, so nothing here depends on the step at which they end.
    for (budget_ms, timeout_ms) in [(AMPLE_MS, 900), (900, AMPLE_MS)] {
        let started = Instant::now();
        let mut job = Job::start(Attempt::new(b"N", budget_ms), timeout_ms);
        assert_eq!(job.finish(), (Some(143), String::new()));
        assert!(started.elapsed() < Duration::from_millis(AMPLE_MS / 3));
        for decision in ["result.txt", "confirmed.v1"] {
            assert!(!job.attempt.entries().contains(&decision.to_string()));
        }
        assert_eq!(job.terminal.settings(), job.before);
        let lifetime = job.attempt.record("foreground.lock");
        assert!(is_free(&lifetime), "the exit ended the lock");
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

/// Ends the lease with `end` in a way that the foreground notices before recovery does.
///
/// Both watch the lease. If recovery is quicker, its failure record can reach the foreground first,
/// and the diagnostic names the role in place of the cancellation. Other systems have no procfs to
/// hold recovery back with, so scheduling still decides the order there.
fn foreground_first<T>(job: &Job, end: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "linux")]
    let recovery = processes::child_of(job.child.id()).unwrap();
    #[cfg(target_os = "linux")]
    assert!(processes::has_channel(job.child.id()), "a channel to close");
    #[cfg(target_os = "linux")]
    let recovery = processes::Stopped::new(recovery);
    let ended = end();
    #[cfg(target_os = "linux")]
    {
        processes::await_hangup(job.child.id());
        recovery.resume();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = job;
    ended
}

/// Revokes one job at its question. Returns whether its worker had ended before the cutoff.
fn revocation_ends_the_worker_in_time() -> bool {
    let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
    let worker_lock = job.attempt.root.join("proposal/worker.lock");
    let retained = File::open(&worker_lock).unwrap();
    assert!(!is_free(&worker_lock), "the worker is live");
    let cleanup = job.attempt.revoke();
    // The held lock is the witness: it ends only with the worker process itself.
    eventually("worker end", || {
        flock(&retained, FlockOperation::NonBlockingLockExclusive).is_ok()
    });
    drop(retained);
    // Whoever notices first decides the diagnostic here. The jobs of the caller control that order.
    let (status, stderr) = job.finish();
    assert_eq!(status, Some(1));
    assert!(
        [CANCELLED, ROLE_FAILED].contains(&stderr.as_str()),
        "{stderr}"
    );
    job.require_restored("Z", NOTHING);
    job.attempt.was_cleaned_before(cleanup)
}

#[test]
fn tmux_first_revocation_reaches_managed_cleanup() {
    // Load can only delay a worker, so one that ends in time shows that the product does not hold it
    // back every time. A product that is late in some jobs only is not found here.
    let is_in_time = (0..10).any(|_| revocation_ends_the_worker_in_time());
    assert!(is_in_time, "every worker ended after its cutoff");

    let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
    foreground_first(&job, || job.attempt.revoke());
    assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
    job.require_restored("Z", NOTHING);

    // One byte of the slot under the held lock revokes as well.
    let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
    foreground_first(&job, || job.attempt.lease.write_all_at(&[1], 16).unwrap());
    assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
    job.require_restored("Z", NOTHING);

    // So does the retirement of the tree. Its entries are then found below the retired name.
    let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
    foreground_first(&job, || job.attempt.retire());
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
fn tmux_managed_worker_error_never_denies() {
    // The worker refuses the stopped terminal before the question. That is no decision.
    let attempt = Attempt::new(b"N", AMPLE_MS);
    let terminal = Terminal::open();
    tcflow(&terminal.slave, Action::OOff).unwrap();
    let mut command = attempt.command("proposal", AMPLE_MS);
    terminal.attach(&mut command);
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stderr, ROLE_FAILED.as_bytes());
    assert_eq!(terminal.shown(), "");
    assert_eq!((attempt.state().as_str(), attempt.entries()), {
        ("Z", NOTHING.iter().map(ToString::to_string).collect())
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
    pub(super) fn child_of(parent: u32) -> Option<u32> {
        fs::read_dir("/proc").unwrap().find_map(|entry| {
            let name = entry.ok()?.file_name();
            let process: u32 = name.to_str()?.parse().ok()?;
            let stat = fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
            let ppid = stat.rsplit_once(") ")?.1.split(' ').nth(1)?;
            (ppid.parse() == Ok(parent)).then_some(process)
        })
    }

    pub(super) fn signal(name: &str, process: u32) {
        let mut command = Command::new("kill");
        let status = command.args(["-s", name, &process.to_string()]).status();
        assert!(status.unwrap().success());
    }

    /// A stopped process. It goes on when a failed test drops this.
    pub(super) struct Stopped {
        process: Option<u32>,
    }

    impl Stopped {
        pub(super) fn new(process: u32) -> Self {
            let stopped = Self {
                process: Some(process),
            };
            stop(process);
            stopped
        }

        pub(super) fn resume(mut self) {
            signal("CONT", self.process.take().expect("a stopped process"));
        }
    }

    impl Drop for Stopped {
        fn drop(&mut self) {
            if let Some(process) = self.process {
                let process = process.to_string();
                let _ = Command::new("kill").args(["-s", "CONT", &process]).status();
            }
        }
    }

    /// Stops `process` and waits until none of its threads runs any more.
    fn stop(process: u32) {
        signal("STOP", process);
        eventually("stop", || {
            let threads = fs::read_dir(format!("/proc/{process}/task")).unwrap();
            threads.into_iter().all(|thread| {
                let stat = fs::read_to_string(thread.unwrap().path().join("stat")).unwrap();
                stat.rsplit_once(") ").unwrap().1.starts_with('T')
            })
        });
    }

    /// Whether `foreground` has its channel to recovery, which is its only socket.
    pub(super) fn has_channel(foreground: u32) -> bool {
        let open = fs::read_dir(format!("/proc/{foreground}/fd")).unwrap();
        let mut targets = open.filter_map(|entry| fs::read_link(entry.ok()?.path()).ok());
        targets.any(|target| target.to_string_lossy().starts_with("socket:"))
    }

    /// Waits until `foreground` closed its channel to recovery. It does so when it has its reason
    /// to end, and it reads no record afterwards.
    pub(super) fn await_hangup(foreground: u32) {
        eventually("hangup", || !has_channel(foreground));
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
        assert_eq!(stderr, ROLE_FAILED);
        job.require_restored("Z", NOTHING);

        // A stopped worker cannot restore by itself. Only its forced end and reap allow K.
        let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
        let recovery = child_of(job.child.id()).unwrap();
        let worker = child_of(recovery).unwrap();
        signal("STOP", worker);
        foreground_first(&job, || job.attempt.revoke());
        assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
        assert!(is_gone(worker) && is_gone(recovery));
        job.require_restored("Z", NOTHING);

        // Recovery outlives a killed foreground. It ends the worker and records the cleanup, and
        // nothing finishes the job.
        let mut job = Job::at_question(AMPLE_MS, AMPLE_MS);
        let recovery = child_of(job.child.id()).unwrap();
        let worker = child_of(recovery).unwrap();
        // The report of the question has passed by then. Only the watched channel shows the loss.
        std::thread::sleep(Duration::from_millis(300));
        job.child.kill().unwrap();
        let lost = Instant::now();
        assert_eq!(job.finish().0, None);
        eventually("end after the parent loss", || {
            is_gone(recovery) && is_gone(worker)
        });
        assert!(lost.elapsed() < Duration::from_millis(AMPLE_MS / 3));
        // The private entries of the foreground stay behind for the caller. No decision is there.
        let left = ["display.txt", "recovery", "worker", "worker.lock"];
        job.require_restored("K", &left);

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
        assert!(has_channel(job.child.id()), "a channel to close");
        let recovery = Stopped::new(recovery);
        let cleanup = job.attempt.revoke();
        await_hangup(job.child.id());
        eventually("cutoff", || now_ns() > cleanup);
        assert_eq!(job.attempt.state(), "B", "no cleanup without the owner");
        assert!(job.child.try_wait().unwrap().is_none(), "retained owner");
        assert!(!is_free(&job.attempt.record("foreground.lock")));
        recovery.resume();
        assert_eq!(job.finish(), (Some(1), CANCELLED.to_string()));
        job.require_restored("Z", NOTHING);
    }

    #[test]
    fn tmux_managed_recovery_reports_blocked_dismissal_signals() {
        let attempt = Attempt::new(b"B", AMPLE_MS);
        let role = attempt.command("proposal/recovery", AMPLE_MS);
        let (mut near, far) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut child = Command::new("env")
            .arg("--block-signal=TERM")
            .arg(role.get_program())
            .args(role.get_args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(OwnedFd::from(far))
            .spawn()
            .unwrap();
        near.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut reported = Vec::new();
        near.read_to_end(&mut reported).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(1));
        assert_eq!(
            (reported.as_slice(), attempt.state()),
            (&b"E\x01"[..], "B".into())
        );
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

/// The daemon entry of the same executable with a disposable key. Nothing here approves.
#[cfg(target_os = "linux")]
mod daemon {
    use handfest_anchors::Ed25519Keypair;
    use handfest_approver::client::request_signature;
    use handfest_approver::protocol::{SignRequest, SignResponse, ERR_PROMPT_FAILED};
    use handfest_core::ast::KeyId;
    use rustix::process::{prlimit, Pid, Resource, Rlimit};

    use super::*;

    /// Private directory with a key, a socket path and the only programs of the daemon.
    struct Host {
        _base: tempfile::TempDir,
        root: PathBuf,
        signer: KeyId,
    }

    impl Host {
        fn new() -> Self {
            let base = tempfile::TempDir::new().unwrap();
            fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let root = base.path().canonicalize().unwrap();
            let key = Ed25519Keypair::from_secret_bytes([0x42; 32]);
            let encoded = serde_json::to_string(&key.to_key_file()).unwrap();
            write_private(&root.join("key.json"), encoded.as_bytes());
            for (program, script) in [
                ("zenity", "#!/bin/sh\nexit 1\n"),
                ("tmux", "#!/bin/sh\necho 'no server' >&2\nexit 3\n"),
            ] {
                let path = root.join(program);
                super::program::write_program(&path, script);
            }
            Self {
                signer: key.key_id(),
                _base: base,
                root,
            }
        }

        /// Daemon behind the words of `launcher`, with `extra` arguments.
        fn command(&self, launcher: &[&str], extra: &[&str]) -> Command {
            let mut words = launcher.to_vec();
            words.push(env!("CARGO_BIN_EXE_handfest-approver"));
            let mut command = Command::new(words[0]);
            command
                .args(&words[1..])
                .arg("--socket")
                .arg(self.root.join("approver.sock"))
                .arg("--key")
                .arg(self.root.join("key.json"))
                .args(extra)
                .env("PATH", &self.root)
                .env_remove("DISPLAY")
                .env_remove("WAYLAND_DISPLAY")
                .stdin(Stdio::null())
                .stderr(Stdio::piped());
            command
        }

        fn request(&self) -> SignResponse {
            let (signer, agent) = (&self.signer, "2".repeat(64));
            let request = SignRequest {
                mandate_text: format!(
                    "HANDFEST v1\nFROM human \"V\" (key: {signer})\nTO agent \"B\" (key: ed25519:{agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
                ),
                valid_from: 1_760_000_000,
                valid_until: 1_760_003_600,
                anchor_id: None,
            };
            request_signature(&self.root.join("approver.sock"), &request, Some(PATIENCE)).unwrap()
        }

        /// Refusal of a daemon that must end before it listens.
        fn refusal(&self, launcher: &[&str], extra: &[&str]) -> (Option<i32>, String) {
            let refused = ended(self.command(launcher, extra).spawn().unwrap());
            assert!(!self.root.join("approver.sock").exists());
            refused
        }
    }

    /// Runs `converse` against a listening daemon and then ends it through a failing accept.
    fn serve(host: &Host, mut command: Command, converse: impl FnOnce()) -> (Option<i32>, String) {
        let mut child = command.spawn().unwrap();
        let socket = host.root.join("approver.sock");
        // The name appears before the daemon listens. The final mode follows afterwards.
        let is_final = |found: fs::Metadata| found.permissions().mode() & 0o777 == 0o600;
        eventually("socket", || fs::metadata(&socket).is_ok_and(is_final));
        // Each accepted connection takes the first free number of the idle daemon. Without it the
        // next accept fails, and the end of the listener still leaves room for the exit itself.
        let open = format!("/proc/{}/fd", child.id());
        let first_free = (0..).find(|number| !Path::new(&open).join(number.to_string()).exists());
        // A failed expectation must not leave the daemon behind.
        let conversation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(converse));
        if let Err(cause) = conversation {
            child.kill().unwrap();
            std::panic::resume_unwind(cause);
        }
        let process = Pid::from_child(&child);
        let limit = Rlimit {
            current: first_free,
            maximum: Some(4_096),
        };
        prlimit(Some(process), Resource::Nofile, limit).unwrap();
        drop(std::os::unix::net::UnixStream::connect(&socket));
        ended(child)
    }

    /// Status and standard error of a daemon that ends by itself.
    fn ended(mut child: Child) -> (Option<i32>, String) {
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > PATIENCE {
                let _ = child.kill();
                panic!("the daemon never ended");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let output = child.wait_with_output().unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    #[test]
    fn approver_daemon_answers_through_each_selected_prompt() {
        for (mode, is_denied) in [("auto", false), ("tmux", false), ("desktop", true)] {
            let host = Host::new();
            let extra = ["--prompt", mode, "--timeout-secs", "30"];
            let command = host.command(&["/usr/bin/env"], &extra);
            let (status, stderr) = serve(&host, command, || match host.request() {
                SignResponse::Denied { .. } => assert!(is_denied, "{mode}"),
                SignResponse::Error { code, .. } => {
                    assert!(!is_denied, "{mode}");
                    assert_eq!(code, ERR_PROMPT_FAILED);
                }
                SignResponse::Approved { .. } => panic!("{mode} approved"),
            });
            assert_eq!(status, Some(1), "{mode}: {stderr}");
            assert!(stderr.starts_with("handfest-approver listening on "));
            let failure = stderr.lines().nth(1).unwrap();
            assert!(failure.starts_with("error: "), "{failure}");
        }
    }

    const CONTROLLED: [&str; 2] = ["/usr/bin/setsid", "--ctty"];

    #[test]
    fn approver_daemon_asks_on_its_controlling_terminal() {
        let (host, terminal) = (Host::new(), Terminal::open());
        let mut command = host.command(&CONTROLLED, &["--prompt", "tty"]);
        terminal.attach(&mut command);
        let (status, _) = serve(&host, command, || {
            std::thread::scope(|scope| {
                let answering = scope.spawn(|| {
                    eventually("question", || terminal.shown().contains(QUESTION));
                    terminal.type_bytes(b"no\n");
                });
                let SignResponse::Denied { reason } = host.request() else {
                    panic!("a refusal did not deny");
                };
                assert_eq!(reason, "operator denied request");
                answering.join().unwrap();
            });
        });
        assert_eq!(status, Some(1));

        // Without a terminal, or with descriptors for only one of its directions, nothing starts.
        let host = Host::new();
        let (status, stderr) = host.refusal(&["/usr/bin/setsid"], &["--prompt", "tty"]);
        assert_eq!(status, Some(1));
        assert!(stderr.contains("/dev/tty for reading"), "{stderr}");
        let mut limited = CONTROLLED.to_vec();
        limited.extend(["/bin/sh", "-c", "ulimit -n 4; exec \"$0\" \"$@\""]);
        let mut command = host.command(&limited, &["--prompt", "tty"]);
        terminal.attach(&mut command);
        let (status, stderr) = ended(command.spawn().unwrap());
        assert_eq!(status, Some(1));
        assert!(stderr.contains("/dev/tty for writing"), "{stderr}");
    }

    #[test]
    fn approver_daemon_refuses_unusable_arguments_before_listening() {
        let host = Host::new();
        for (extra, status, needle) in [
            (["--prompt", "other"], 2, "invalid value 'other'"),
            (["--timeout-secs", "0"], 1, "timeout"),
            (["--anchor-id", "bad\nid"], 1, "invalid default anchor_id"),
        ] {
            let (code, stderr) = host.refusal(&["/usr/bin/env"], &extra);
            assert_eq!(code, Some(status), "{stderr}");
            assert!(stderr.contains(needle), "{stderr}");
        }
        // Neither a missing key nor a socket below a missing directory starts a daemon.
        let (key, absent) = (host.root.join("key.json"), host.root.join("absent/x"));
        for (socket, key) in [(host.root.join("s"), &absent), (absent.clone(), &key)] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-approver"));
            command.arg("--socket").arg(&socket).arg("--key").arg(key);
            let child = command.stderr(Stdio::piped()).spawn().unwrap();
            let (code, stderr) = ended(child);
            assert_eq!(code, Some(1), "{stderr}");
            assert!(stderr.starts_with("error: ") && !socket.exists());
        }
    }
}

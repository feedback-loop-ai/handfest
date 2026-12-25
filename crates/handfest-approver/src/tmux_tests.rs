//! Unit tests for the `tmux.rs` helpers and both caller routes, with the process isolation and
//! fixtures that the other library suites share.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

use handfest_core::ast::KeyId;
use handfest_core::cnl::{parse_mandate, try_render_canonical};
use rustix::fs::{flock, FlockOperation, Mode, OFlags};
use rustix::io::FdFlags;
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, tcsetattr, OptionalActions, Termios};

#[cfg(target_os = "linux")]
use super::attempt_tests::raced;
use super::caller::{parse_tmux_client_list, resolve_popup_bin};
use super::tmux_command::SINGLE_COMMANDS;
use super::tmux_deadline::{reply_pair, Clock, Expired, PopupPaths, Role, Tick, Waited};
use super::tmux_lifetime::{
    observe_binding, KernelBinding, ServerState, StateLock, LIFETIME_FILE, STATE_FILE,
};
use super::tmux_namespace::{read_display, read_display_content, MAX_DISPLAY_BYTES};
use super::tmux_reservation::ServerPool;
use super::tmux_submission::remaining_ms;
use super::*;

/// Selects the one labelled case that a fresh process runs.
const CASE_VARIABLE: &str = "HF907_CASE";
/// Private directory of the running case. It comes first in the command path.
const FIXTURE_VARIABLE: &str = "HF907_FIXTURE";
const CASE_LIMIT: Duration = Duration::from_secs(60);

/// Temporary directory with mode `0700`, whatever file mode mask this process inherited.
pub(super) fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::TempDir::new().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

/// Creates `path` and its missing parents with mode `0700`.
pub(super) fn private_directory(path: &Path) {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700).create(path).unwrap();
}

/// Runs `body` in its own process, so no case sees process-wide reservations of another one. The
/// parent starts this test binary again with the exact name and requires the completion marker.
/// `body` receives a private directory in which it can place a fake `tmux`.
/// `test` is the full name inside the library.
pub(crate) fn isolated_in(test: &str, label: &str, body: impl FnOnce(PathBuf)) {
    let marker = format!("hf907 case complete: {test}/{label}");
    match std::env::var(CASE_VARIABLE) {
        Ok(selected) if selected == label => {
            body(std::env::var_os(FIXTURE_VARIABLE).unwrap().into());
            println!("{marker}");
        }
        Ok(_) => {}
        Err(_) => {
            let fixture = private_tempdir();
            let mut path = fixture.path().as_os_str().to_owned();
            path.push(":");
            path.push(std::env::var_os("PATH").unwrap_or_default());
            let child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--test-threads=1", "--nocapture"])
                .env(CASE_VARIABLE, label)
                .env(FIXTURE_VARIABLE, fixture.path())
                .env("PATH", path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            require_case(child, &marker);
        }
    }
}

/// Reaps the case process within its bound and requires exactly one selected, completed test.
fn require_case(child: std::process::Child, marker: &str) {
    let id = child.id().to_string();
    let (done, finished) = mpsc::channel();
    let collector = std::thread::spawn(move || {
        let output = child.wait_with_output();
        let _ = done.send(());
        output
    });
    if finished.recv_timeout(CASE_LIMIT).is_err() {
        let _ = Command::new("kill").args(["-9", &id]).status();
    }
    let output = collector.join().unwrap().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success()
            && stdout.contains(marker)
            && stdout.contains("test result: ok. 1 passed"),
        "{marker} is missing, {}:\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(super) fn sample_view() -> WysiwysPromptView {
    let signer = KeyId::new("ed25519", "1".repeat(64)).unwrap();
    let agent = KeyId::new("ed25519", "2".repeat(64)).unwrap();
    let draft = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {signer})\nTO agent \"Bot\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
    );
    let ast = parse_mandate(&draft).unwrap();
    let canonical = try_render_canonical(&ast).unwrap();
    let id = ast.try_mandate_id().unwrap();
    WysiwysPromptView::new(
        canonical,
        id,
        1_760_000_000,
        1_760_003_600,
        signer,
        "local-ed25519".to_string(),
    )
    .expect("valid prompt view")
}

#[test]
fn has_desktop_display_with_covers_display_wayland_empty_unset_and_macos() {
    let lookup = |display: Option<&str>, wayland: Option<&str>| {
        let display = display.map(OsString::from);
        let wayland = wayland.map(OsString::from);
        move |name: &str| match name {
            "DISPLAY" => display.clone(),
            "WAYLAND_DISPLAY" => wayland.clone(),
            _ => None,
        }
    };

    assert!(!has_desktop_display_with(false, lookup(None, None)));
    assert!(!has_desktop_display_with(false, lookup(Some(""), None)));
    assert!(!has_desktop_display_with(false, lookup(Some(""), Some(""))));
    assert!(has_desktop_display_with(false, lookup(Some(":0"), None)));
    assert!(has_desktop_display_with(
        false,
        lookup(None, Some("wayland-0"))
    ));
    assert!(has_desktop_display_with(
        false,
        lookup(Some(""), Some("wayland-0"))
    ));
    assert!(has_desktop_display_with(true, lookup(None, None)));

    let expected_host =
        has_desktop_display_with(cfg!(target_os = "macos"), |name| std::env::var_os(name));
    assert_eq!(SystemDisplayDetector.has_desktop_display(), expected_host);
}

#[test]
fn parse_tmux_client_list_filters_control_readonly_rejects_cr_and_picks_most_recent() {
    let sample = "\
        1\t0\t9999\t/dev/pts/1\n\
        0\t1\t8888\t/dev/pts/2\n\
        0\t0\t1000\t/dev/pts/3\n\
        0\t0\t2500\t/dev/pts/4\n\
        0\t0\t1500\t/dev/pts/5\n";
    assert_eq!(
        parse_tmux_client_list(sample).unwrap(),
        "/dev/pts/4".to_string()
    );

    let refused = |listed: &str, needle: &str| {
        let Err(PromptError::CommandFailed { program, detail }) = parse_tmux_client_list(listed)
        else {
            panic!("{listed:?} was not refused by its content");
        };
        assert_eq!(program, "tmux");
        assert!(detail.contains(needle), "{detail}");
    };
    refused("0\t0\t100\t/dev/pts/9\r\n", "U+000D");
    refused(
        "1\t0\t100\t/dev/pts/1\n0\t1\t200\t/dev/pts/2\n",
        "no attached tmux client",
    );
    refused("0\t0\tnotanumber\t/dev/pts/1\n", "client_activity");
    refused("malformed-line-without-tabs\n", "malformed");
    refused("0\t0\t100\t/dev/pts/9", "unterminated");
}

#[test]
fn read_display_file_fails_closed_on_missing_directory_empty_oversized_and_invalid_utf8() {
    let temp = private_tempdir();
    let missing = temp.path().join("missing.txt");
    assert!(matches!(
        read_display(&missing),
        Err(PromptError::Io(msg)) if msg.contains("stat")
    ));

    assert!(matches!(
        read_display(temp.path()),
        Err(PromptError::Io(msg)) if msg.contains("regular file")
    ));

    let empty = temp.path().join("empty.txt");
    fs::write(&empty, "   \n").unwrap();
    assert!(matches!(
        read_display(&empty),
        Err(PromptError::Io(msg)) if msg.contains("empty")
    ));

    // Bounded read rejects any display file exceeding MAX_DISPLAY_BYTES (1 MiB).
    let oversized = temp.path().join("oversized.txt");
    let over_bytes = vec![b'A'; usize::try_from(MAX_DISPLAY_BYTES + 1).unwrap()];
    fs::write(&oversized, &over_bytes).unwrap();
    assert!(matches!(
        read_display(&oversized),
        Err(PromptError::Io(msg)) if msg.contains("exceeded maximum size")
    ));

    // Exact MAX_DISPLAY_BYTES succeeds.
    let exact_max = temp.path().join("exact_max.txt");
    let exact_bytes = vec![b'B'; usize::try_from(MAX_DISPLAY_BYTES).unwrap()];
    fs::write(&exact_max, &exact_bytes).unwrap();
    assert_eq!(
        read_display(&exact_max).unwrap().len(),
        usize::try_from(MAX_DISPLAY_BYTES).unwrap()
    );

    // Invalid UTF-8 fails closed cleanly.
    let bad_utf8 = temp.path().join("bad_utf8.txt");
    fs::write(&bad_utf8, [0xFF, 0xFE, 0xFD]).unwrap();
    assert!(matches!(
        read_display(&bad_utf8),
        Err(PromptError::Io(msg)) if msg.contains("UTF-8")
    ));

    let link = temp.path().join("display.link");
    std::os::unix::fs::symlink(&exact_max, &link).unwrap();
    assert!(matches!(
        read_display(&link),
        Err(PromptError::Io(msg)) if msg.contains("regular file")
    ));
}

struct CountingReader {
    remaining: u64,
    bytes_read: u64,
}

impl Read for &mut CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let chunk_len = usize::try_from(self.remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        buf[..chunk_len].fill(b'X');
        self.remaining -= chunk_len as u64;
        self.bytes_read += chunk_len as u64;
        Ok(chunk_len)
    }
}

#[test]
fn read_display_bounded_stops_at_max_bytes_plus_one() {
    let mut reader = CountingReader {
        remaining: MAX_DISPLAY_BYTES + 65_536,
        bytes_read: 0,
    };
    let err = read_display_content(&mut reader).unwrap_err();
    assert!(
        matches!(err, PromptError::Io(ref msg) if msg.contains("exceeded maximum size")),
        "expected oversized error, got {err:?}"
    );
    assert_eq!(
        reader.bytes_read,
        MAX_DISPLAY_BYTES + 1,
        "bounded display reader must stop after reading at most MAX_DISPLAY_BYTES + 1 bytes"
    );
}

#[test]
fn timeout_ms_floor_clamps_strictly_within_remaining_and_max_timeout() {
    let clock = Clock::controlled(1_000, false);
    let remaining = |span: Duration| remaining_ms(&clock, clock.now().plus(span).unwrap());
    assert_eq!(remaining(Duration::ZERO), None);
    assert_eq!(remaining(Duration::from_micros(999)), None);
    assert_eq!(remaining(Duration::from_millis(1)), Some(1));
    assert_eq!(
        remaining(Duration::from_millis(1234) + Duration::from_micros(999)),
        Some(1234)
    );
    assert_eq!(
        remaining(crate::MAX_TIMEOUT + Duration::from_secs(500)),
        Some(u64::try_from(crate::MAX_TIMEOUT.as_millis()).unwrap())
    );
    assert_eq!(remaining_ms(&clock, Tick::from_ns(1)), None);
}

/// Directory in which a script records its process ID in `pid`, waits for `release` in short steps
/// and writes `end` after twenty seconds without one.
struct Waiter(tempfile::TempDir);

impl Waiter {
    const SCRIPT: &'static str = "printf '%s' \"$$\" > \"$0/pid\"; i=0; \
        while [ ! -e \"$0/release\" ]; do \
        [ $i -lt 400 ] || { : > \"$0/end\"; exit 0; }; i=$((i+1)); sleep 0.05; done";

    fn new() -> Self {
        Self(private_tempdir())
    }

    fn path(&self) -> &str {
        self.0.path().to_str().unwrap()
    }

    /// Runs `args` on a clock that stands still until `is_due` holds at a sample of the caller while
    /// the script runs, and then shows the deadline. The first argument of `is_due` tells whether
    /// the caller has taken the child over and captures its output.
    fn run_expired(
        &self,
        args: &[&str],
        is_due: impl Fn(bool) -> bool + Send + Sync + 'static,
    ) -> BoundedCommandOutcome {
        let source = Clock::controlled(1_000, false);
        let (moved, made) = (source.clone(), Instant::now());
        let captured = Arc::new(AtomicBool::new(false));
        let is_captured = Arc::clone(&captured);
        let (caller, pid) = (std::thread::current().id(), self.0.path().join("pid"));
        let clock = source.watched(move |_| {
            if std::thread::current().id() != caller {
                return;
            }
            let has_script = fs::metadata(&pid).is_ok_and(|pid| pid.len() > 0);
            if has_script && is_due(is_captured.load(Ordering::SeqCst)) {
                moved.advance_to(1_100_000_000);
            } else if made.elapsed() > Duration::from_secs(10) {
                moved.advance_to(9_000_000_000);
            }
        });
        let timeout = Duration::from_millis(100);
        let mut command = super::tmux_capture::system_command("/bin/sh", args, clock, timeout);
        let spawn = command.spawn;
        command.spawn = Box::new(move || {
            let mut spawned = spawn()?;
            spawned.pipes.1 = Box::new(FirstRead(spawned.pipes.1, captured));
            Ok(spawned)
        });
        command.run()
    }

    /// Whether the script waited to its own end.
    fn has_ended(&self) -> bool {
        self.0.path().join("end").exists()
    }

    fn is_running(&self) -> bool {
        let pid = fs::read_to_string(self.0.path().join("pid")).expect("recorded process ID");
        let mut query = Command::new("kill");
        query.args(["-0", &pid]).stderr(Stdio::null());
        query.status().expect("run kill -0").success()
    }
}

/// Error output of a command that notes its first read. Only the capture of a child that the caller
/// has taken over reads it.
struct FirstRead(Box<dyn io::Read + Send>, Arc<AtomicBool>);

impl io::Read for FirstRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.1.store(true, Ordering::SeqCst);
        self.0.read(buf)
    }
}

#[test]
fn system_bounded_runner_kills_and_reaps_timed_out_subprocess() {
    let waiter = Waiter::new();
    // A child that was never taken over is reaped later by its private owner.
    let args = ["-c", Waiter::SCRIPT, waiter.path()];
    let outcome = waiter.run_expired(&args, |is_captured| is_captured);
    let (has_ended, is_running) = (waiter.has_ended(), waiter.is_running());
    assert!(
        matches!(outcome, BoundedCommandOutcome::TimedOut),
        "expected TimedOut, got {outcome:?}"
    );
    assert!(!has_ended, "returned only when the script ended by itself");
    // The PID must be dead and reaped (NOT running and NOT a zombie).
    assert!(
        !is_running,
        "timed-out child process must be killed and reaped before returning"
    );
    // The public runner measures its timeout on the real clock.
    let (timeout, limit) = (Duration::from_millis(150), Duration::from_millis(1_000));
    assert!((0..20).any(|_| expired_run("exec sleep 30", timeout) < limit));
}

/// Real time that the public runner takes for a script that outlives its timeout. Load can only
/// lengthen a run, so one short one shows what the product does.
fn expired_run(script: &str, timeout: Duration) -> Duration {
    let started = Instant::now();
    let outcome = SystemCommandRunner.run_bounded("/bin/sh", &["-c", script], timeout);
    let elapsed = started.elapsed();
    assert!(matches!(outcome, BoundedCommandOutcome::TimedOut));
    assert!(elapsed >= timeout, "{elapsed:?}");
    elapsed
}

#[test]
fn system_bounded_runner_waits_exactly_its_timeout() {
    // Every pause moves this clock, never past the limit of the wait.
    let clock = Clock::controlled(1_000, true);
    let (ticks, (sampled, samples)) = (clock.clone(), mpsc::channel());
    let watched = clock.watched(move |_| {
        let _ = sampled.send(ticks.now());
    });
    SINGLE_COMMANDS.set(Some(watched));
    let args = ["-c", "exec sleep 30"];
    let outcome = SystemCommandRunner.run_bounded("/bin/sh", &args, Duration::from_millis(52));
    SINGLE_COMMANDS.set(None);
    assert!(matches!(outcome, BoundedCommandOutcome::TimedOut));
    // A whole pause takes 5 ms, so only a wait that ends there stops at 1,052 ms.
    let limit = Tick::from_ns(1_052_000_000);
    assert!(samples.try_iter().any(|sample| sample == limit));
}

#[test]
fn system_bounded_runner_times_out_when_descendant_holds_pipes_open() {
    let waiter = Waiter::new();
    let leave = "printf '%s' \"$$\" > \"$0/leader\"; /bin/sh -c \"$1\" \"$0\" & exit 0";
    let args = ["-c", leave, waiter.path(), Waiter::SCRIPT];
    // The first sample behind the reap stamps the exit in time. From the second on, only the open
    // pipes are waited for.
    let (leader, samples) = (waiter.0.path().join("leader"), AtomicUsize::new(0));
    let outcome = waiter.run_expired(&args, move |_| {
        let process = fs::read_to_string(&leader).unwrap_or_default();
        let is_reaped = !process.is_empty() && !Path::new("/proc").join(process).exists();
        is_reaped && samples.fetch_add(1, Ordering::SeqCst) > 0
    });
    let has_ended = waiter.has_ended();
    fs::write(waiter.0.path().join("release"), "").unwrap();
    assert!(
        matches!(outcome, BoundedCommandOutcome::TimedOut),
        "expected TimedOut when background descendant holds pipes open, got {outcome:?}"
    );
    assert!(
        !has_ended,
        "pipe reader wait must be bounded by deadline instead of the end of the descendant"
    );
    let released = Instant::now();
    while waiter.is_running() {
        assert!(released.elapsed() < Duration::from_secs(10), "still runs");
        std::thread::sleep(Duration::from_millis(1));
    }
    // The same on the real clock.
    let (timeout, limit) = (Duration::from_millis(100), Duration::from_millis(500));
    assert!((0..20).any(|_| expired_run("sleep 5 & exit 0", timeout) < limit));
}

/// Clock of a case that holds one step of an owner. It stands still until the fixture has seen that
/// step. From then on every sample of the thread that made it adds [`Paced::STEP`], so a bounded
/// wait ends after a known number of samples, however slow the host is.
pub(super) struct Paced {
    pub(super) clock: Clock,
    source: Clock,
    /// Real time at which the step was seen.
    starts: Arc<OnceLock<Instant>>,
}

impl Paced {
    pub(super) const STEP: Duration = Duration::from_millis(5);
    /// Real time after which the clock moves although the step was never seen.
    const PATIENCE: Duration = Duration::from_secs(20);

    /// Clock at `ms`. `other` runs before each sample of every other thread.
    pub(super) fn at(ms: u64, other: impl Fn(&Clock, &str) + Send + Sync + 'static) -> Self {
        let (source, starts) = (
            Clock::controlled(ms, false),
            Arc::<OnceLock<Instant>>::default(),
        );
        let (moved, is_seen) = (source.clone(), Arc::clone(&starts));
        let (caller, made) = (std::thread::current().id(), Instant::now());
        let clock = source.watched(move |name| {
            if std::thread::current().id() != caller {
                other(&moved, name);
            } else if is_seen.get().is_some() || made.elapsed() > Self::PATIENCE {
                moved.advance_to(moved.now().plus(Self::STEP).unwrap().ns());
            }
        });
        Self {
            clock,
            source,
            starts,
        }
    }

    /// Clock of a case that is not about time. It stands still, and moves only after
    /// [`Paced::PATIENCE`], so that a case which waits for its deadline still ends.
    pub(super) fn standing() -> Clock {
        Self::at(1_000, |_, _| {}).clock
    }

    /// Reports the held step and starts the clock.
    pub(super) fn starter(&self) -> impl Fn() + Send + Sync + 'static {
        let starts = Arc::clone(&self.starts);
        move || {
            starts.get_or_init(Instant::now);
        }
    }

    /// Real time since the held step was reported.
    pub(super) fn elapsed(&self, step: &str) -> Duration {
        let start = self.starts.get();
        start
            .unwrap_or_else(|| panic!("{step} was never held"))
            .elapsed()
    }

    /// Requires that the step was held and that the clock shows at most `limit` and one step.
    pub(super) fn require_return_by(&self, limit: Tick, step: &str) {
        let now = self.source.now();
        assert!(self.starts.get().is_some(), "{step} was never held");
        let bound = limit.plus(Self::STEP).unwrap();
        assert!(now <= bound, "{step}: returned at {now:?} after {bound:?}");
    }
}

/// Plays the foreground of one managed attempt with the shared locks and the one transition.
pub(super) struct Job {
    pub(super) proposal: PathBuf,
    pub(super) root: PathBuf,
    ownership: PathBuf,
    /// Exclusive lifetime description, as the registered process holds it.
    lifetime: Option<File>,
}

/// Ends a held lock at once. Closing alone would leave it to a child of a parallel test that
/// still shares the description until it executes its program.
pub(super) fn unlock(held: File) {
    flock(&held, FlockOperation::Unlock).unwrap();
}

/// Process ID that belonged to an already reaped child.
pub(super) fn finished_process() -> i32 {
    let mut child = Command::new("true").spawn().unwrap();
    let id = i32::try_from(child.id()).unwrap();
    child.wait().unwrap();
    id
}

/// Named FIFO with mode `0600`, made with the system command that every Unix host has.
pub(super) fn make_fifo(path: &Path) {
    let mut command = Command::new("mkfifo");
    command.args(["-m", "600"]).arg(path);
    assert!(command.status().unwrap().success());
}

pub(super) fn write_private(path: &Path, bytes: &[u8]) {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    options.open(path).unwrap().write_all(bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

impl Job {
    /// Binds to the attempt that owns `display`.
    pub(super) fn of(display: &Path) -> Self {
        let proposal = display.parent().unwrap().to_path_buf();
        let root = proposal.parent().unwrap().to_path_buf();
        let basename = root.file_name().unwrap().to_str().unwrap();
        let ownership = root.with_file_name(format!("{basename}.ownership"));
        Self {
            proposal,
            root,
            ownership,
            lifetime: None,
        }
    }

    pub(super) fn open(&self, record: &str) -> File {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true);
        options.open(self.ownership.join(record)).unwrap()
    }

    pub(super) fn state(&self) -> ServerState {
        let record = self.open(STATE_FILE);
        let started = Instant::now();
        // The retained owner probes the same record in short critical sections.
        loop {
            if let Some(lock) = StateLock::try_acquire(&record) {
                return lock.state().expect("valid state");
            }
            assert!(started.elapsed() < CASE_LIMIT, "state lock stays held");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Whether the record currently holds `state`. Contention reads as no.
    pub(super) fn is_state(&self, state: ServerState) -> bool {
        let record = self.open(STATE_FILE);
        let lock = StateLock::try_acquire(&record);
        lock.is_some_and(|lock| lock.state() == Some(state))
    }

    pub(super) fn advance(&self, expected: ServerState, next: ServerState) {
        let record = self.open(STATE_FILE);
        let lock = StateLock::try_acquire(&record).expect("state lock is free");
        assert_eq!(lock.transition(expected, next), Ok(()));
    }

    /// Registers `process` under the held lifetime lock with the binding of this kernel.
    pub(super) fn register(&mut self, process: i32) {
        let lifetime = self.open(LIFETIME_FILE);
        flock(&lifetime, FlockOperation::NonBlockingLockExclusive).expect("lifetime lock is free");
        let binding = observe_binding(&lifetime).unwrap().binding;
        let record = registration(process, binding);
        lifetime.write_all_at(&record, 0).unwrap();
        self.lifetime = Some(lifetime);
    }

    /// Ends the exclusion as the exit of the process does.
    pub(super) fn exit(&mut self) {
        if let Some(lifetime) = self.lifetime.take() {
            unlock(lifetime);
        }
    }

    pub(super) fn propose(&self, decision: &[u8]) {
        write_private(&self.proposal.join("result.txt"), decision);
    }

    pub(super) fn confirm(&self) {
        let basename = self.root.file_name().unwrap().to_str().unwrap();
        let record = format!("handfest-confirm-v1\n{basename}\nsupervisor\napproved\n");
        write_private(&self.proposal.join("confirmed.v1"), record.as_bytes());
    }

    /// Complete cooperative run of a job whose process is already gone.
    pub(super) fn finish(&mut self, decision: &[u8]) {
        self.register(finished_process());
        self.advance(ServerState::Admitted, ServerState::Claimed);
        self.advance(ServerState::Claimed, ServerState::Cleaned);
        self.advance(ServerState::Cleaned, ServerState::Finished);
        self.propose(decision);
        if decision == b"approved\n" {
            self.confirm();
        }
        self.exit();
    }
}

pub(super) fn registration(process: i32, binding: KernelBinding) -> Vec<u8> {
    let mut record = vec![binding.platform];
    record.extend(process.to_be_bytes());
    record.extend(binding.id.device.to_be_bytes());
    record.extend(binding.id.inode.to_be_bytes());
    record
}

/// Whether both reservations of `pool` can be taken. They stay charged afterwards.
pub(super) fn free_slots(pool: &'static ServerPool) -> usize {
    std::iter::from_fn(|| pool.reserve().ok()).count()
}

/// Disposable terminal pair with its retained slave.
pub(super) struct Terminal {
    pub(super) master: OwnedFd,
    pub(super) slave: OwnedFd,
}

impl Terminal {
    pub(super) fn open(change: impl FnOnce(&mut Termios)) -> Self {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
        // In the same call, so that no child of a neighbouring test starts in between.
        #[cfg(target_os = "linux")]
        let flags = flags | OpenptFlags::CLOEXEC;
        let master = openpt(flags).unwrap();
        rustix::io::fcntl_setfd(&master, FdFlags::CLOEXEC).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let slave = rustix::fs::open(name, flags, Mode::empty()).unwrap();
        let mut settings = tcgetattr(&slave).unwrap();
        change(&mut settings);
        tcsetattr(&slave, OptionalActions::Now, &settings).unwrap();
        Self { master, slave }
    }

    pub(super) fn duplicate(&self) -> OwnedFd {
        self.slave.try_clone().unwrap()
    }

    pub(super) fn attributes(&self) -> Termios {
        tcgetattr(&self.slave).unwrap()
    }

    /// Attributes and status flags in comparable form.
    pub(super) fn settings(&self) -> String {
        let status = rustix::fs::fcntl_getfl(&self.slave).unwrap();
        format!("{:?} {status:?}", self.attributes())
    }

    pub(super) fn type_bytes(&self, bytes: &[u8]) {
        assert_eq!(rustix::io::write(&self.master, bytes), Ok(bytes.len()));
    }

    /// Everything that the slave side wrote so far.
    pub(super) fn shown(&self) -> Vec<u8> {
        available(&self.master)
    }
}

/// Reads what is available without waiting for more.
pub(super) fn available(fd: &OwnedFd) -> Vec<u8> {
    let flags = rustix::fs::fcntl_getfl(fd).unwrap();
    rustix::fs::fcntl_setfl(fd, flags | OFlags::NONBLOCK).unwrap();
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    while let Ok(count @ 1..) = rustix::io::read(fd, &mut chunk) {
        bytes.extend_from_slice(&chunk[..count]);
    }
    rustix::fs::fcntl_setfl(fd, flags).unwrap();
    bytes
}

/// Pipe that no program started by this process inherits.
pub(super) fn private_pipe() -> (OwnedFd, OwnedFd) {
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    for end in [&reader, &writer] {
        rustix::io::fcntl_setfd(end, FdFlags::CLOEXEC).unwrap();
    }
    (reader, writer)
}

/// Pipe whose write end already delivered `bytes`.
pub(super) fn preloaded(bytes: &[u8]) -> (OwnedFd, OwnedFd) {
    let (reader, writer) = private_pipe();
    assert_eq!(rustix::io::write(&writer, bytes), Ok(bytes.len()));
    (reader, writer)
}

#[test]
fn tmux_prompt_inputs_are_refused_before_any_launch() {
    let clock = Clock::controlled(1_000, false);
    let Err(PromptError::Io(detail)) = deadline_after(&clock, Duration::MAX) else {
        panic!("an unrepresentable deadline was accepted");
    };
    assert_eq!(detail, "tmux approval prompt timeout is not representable");
    for name in ["", "  "] {
        let Err(PromptError::CommandFailed { detail, .. }) = validate_tmux_client_name(name) else {
            panic!("{name:?} was accepted");
        };
        assert_eq!(detail, "no attached tmux client found");
    }
    let configured = Path::new("/configured");
    let unused = || panic!("the configured path decides");
    let chosen = resolve_popup_bin(Some(configured), unused);
    assert_eq!(chosen, Ok(configured.to_path_buf()));
    let own = || Ok(PathBuf::from("/own"));
    assert_eq!(resolve_popup_bin(None, own), Ok(PathBuf::from("/own")));
    let unknown = resolve_popup_bin(None, || Err(io::Error::other("cause")));
    let detail = "failed to resolve handfest-approver binary path for tmux popup: cause";
    assert_eq!(unknown, Err(PromptError::Io(detail.to_string())));
}

#[test]
fn tmux_unanswered_reply_reports_its_lost_owner() {
    let (reply, pending) = reply_pair::<()>();
    assert_eq!(pending.poll(), Ok(None));
    drop(reply);
    assert_eq!(pending.poll(), Err(Expired));
    // The bounded wait tells the lost owner from an expiry, before and at its limit.
    let clock = Clock::controlled(1_000, false);
    for limit in [2_000_000_000, 1_000_000_000] {
        assert_eq!(pending.wait(&clock, Tick::from_ns(limit)), Waited::Lost);
    }
}

#[test]
fn tmux_reserved_paths_match_one_role_exactly() {
    const ROOT: &str = "/tmp/handfest-private-a/handfest-tmux-v1-7-8-9";
    let classify = |directory: &str, display: &str, result: &str| {
        let directory = PathBuf::from(directory);
        PopupPaths::classify(&directory.join(display), &directory.join(result))
    };
    let (display, result) = ("display.txt", "result.txt");
    for (below, role) in [
        ("proposal", Role::Foreground),
        ("proposal/recovery", Role::Recovery),
        ("proposal/worker", Role::Worker),
    ] {
        let managed = classify(&format!("{ROOT}/{below}"), display, result);
        let Ok(PopupPaths::Managed(paths, found)) = managed else {
            panic!("{below}: {managed:?}");
        };
        assert_eq!((found, paths.root()), (role, PathBuf::from(ROOT)));
        assert_eq!(paths.deadline(), Tick::from_ns(7));
    }
    assert_eq!(classify("/tmp/other", "a", "b"), Ok(PopupPaths::Ordinary));

    let refusal = |directory: &str, display: &str, result: &str| {
        let Err(PromptError::Io(detail)) = classify(directory, display, result) else {
            panic!("{directory} was accepted");
        };
        detail.replace("reserved popup path refused: ", "")
    };
    let proposal = format!("{ROOT}/proposal");
    let siblings = "role needs its exact display and result siblings";
    for (display, result) in [
        ("view.txt", "result.txt"),
        ("display.txt", "answer.txt"),
        ("display.txt", "../result.txt"),
    ] {
        assert_eq!(refusal(&proposal, display, result), siblings);
    }
    // Either path alone is enough to make the pair reserved.
    let ordinary = Path::new("/tmp/result.txt");
    let mixed = PopupPaths::classify(&Path::new(&proposal).join(display), ordinary);
    assert!(mixed.is_err());
    let ordinary = Path::new("/tmp/display.txt");
    let mixed = PopupPaths::classify(ordinary, &Path::new(&proposal).join(result));
    assert!(mixed.is_err());

    let absolute = "path must be absolute and free of dot segments";
    let unknown = "role directory is unknown or mixed";
    let parent = "attempt is not directly below one private parent";
    let name = "attempt name is malformed";
    let private = "/tmp/handfest-private-a";
    for (directory, detail) in [
        (proposal[1..].to_string(), absolute),
        (format!("{ROOT}/./proposal"), absolute),
        (format!("{ROOT}//proposal"), absolute),
        (format!("{ROOT}/../x/proposal"), absolute),
        (format!("{ROOT}/other"), unknown),
        (format!("{ROOT}/recovery"), unknown),
        (format!("{ROOT}/worker"), unknown),
        ("/tmp/plain/handfest-tmux-v1-7-8-9/proposal".into(), parent),
        (
            format!("/handfest-private-b{private}/handfest-tmux-v1-7-8-9/proposal"),
            parent,
        ),
        (
            format!("/handfest-tmux-v1-1-1-1{private}/handfest-tmux-v1-7-8-9/proposal"),
            parent,
        ),
        (format!("{private}/attempt/proposal"), name),
        (format!("{private}/handfest-tmux-v1-7-8/proposal"), name),
        (format!("{private}/handfest-tmux-v1-7-8-9-1/proposal"), name),
        (format!("{private}/handfest-tmux-v1-7-8-9-x/proposal"), name),
        (format!("{private}/handfest-tmux-v1-07-8-9/proposal"), name),
        (format!("{private}/handfest-tmux-v1-0-8-9/proposal"), name),
        (format!("{private}/handfest-tmux-v1-7-0-9/proposal"), name),
    ] {
        assert_eq!(refusal(&directory, display, result), detail, "{directory}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn tmux_display_read_needs_one_readable_file() {
    let own = PathBuf::from(format!("/proc/{}/mem", std::process::id()));
    let Err(PromptError::Io(detail)) = read_display(&own) else {
        panic!("unreadable memory was displayed");
    };
    assert!(
        detail.starts_with("failed to read tmux display file: "),
        "{detail}"
    );

    let directory = private_tempdir();
    let [first, second] = ["first", "second"].map(|name| directory.path().join(name));
    write_private(&first, b"same");
    write_private(&second, b"same");
    let withdrawn = directory.path().join("withdrawn");
    write_private(&withdrawn, b"view");
    fs::set_permissions(&withdrawn, fs::Permissions::from_mode(0o000)).unwrap();
    let detail = format!(
        "failed to open tmux display file: {}",
        rustix::io::Errno::ACCESS
    );
    assert_eq!(read_display(&withdrawn), Err(PromptError::Io(detail)));
    let displayed = first.clone();
    let refused = raced(
        move || {
            let (cwd, flags) = (rustix::fs::CWD, rustix::fs::RenameFlags::EXCHANGE);
            rustix::fs::renameat_with(cwd, &first, cwd, &second, flags).unwrap();
        },
        || read_display(&displayed).err(),
    );
    let detail = "tmux display file must be a regular file";
    assert_eq!(refused, PromptError::Io(detail.to_string()));
}

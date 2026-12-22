//! Native discovery, the protected sender, transcript samples and command evidence with a real
//! child process that plays the `tmux` client on both caller routes.

use std::cell::{Cell, RefCell};
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use handfest_anchors::SystemCommandRunner;
use rustix::fs::{flock, FlockOperation, OFlags};
use rustix::io::Errno;
use rustix::net::{shutdown, Shutdown};

use super::caller::{run_tmux_prompt, CallerFlow};
use super::no_prompt_available;
use super::outcome_tests::{Route, ROUTES};
use super::tests::{isolated_in, make_fifo, sample_view, Job};
use super::tmux_attempt::{denied, timed_out, Attempt, Verdict};
use super::tmux_command::{BoundedCommandOutcome, BoundedCommandRunner, Scope};
use super::tmux_control::{send_protected, SLOT_OFFSET};
use super::tmux_deadline::{Clock, Tick};
use super::tmux_lifetime::{ServerState, LIFETIME_FILE};
use super::tmux_protocol::{
    encode_program, fresh_tag, parse_native_clients, submission_args, Transcript,
    NATIVE_CLIENT_FORMAT,
};
use super::tmux_reservation::ServerPool;
use super::tmux_submission::{SendStep, SENDER};
use crate::prompt::{ApprovalOutcome, PromptError};

/// Progress files that every new fixture starts without.
const STAGES: [&str; 9] = [
    "process",
    "program",
    "calls",
    "argv",
    "closed",
    "ending",
    "hold-ready",
    "hold-exit",
    "started",
];

const MS: u64 = 1_000_000;
/// Start of every controlled run. All times below are offsets from it.
const ORIGIN: u64 = 1_000;
const IDENTITY: &str = "4001-1700000000-4002-1700000001";
const CLIENT: &str = "0\t0\t50\t4001\t1700000000\t4002\t1700000001\t/dev/pts/7\n";
const EPIPE: &str = "failed to run 'tmux': popup submission failed: EPIPE";

/// Script of the fake client. `$D` is its directory, `$TAG` the marker prefix of the submission.
const PRELUDE: &str = r#"#!/bin/sh
D=${0%/*}
gate() { read -r _ < "$D/gate.$1"; }
mark() { printf '%s-%s\n' "$TAG" "$1"; }
if [ "$1" = list-clients ]; then
    echo discovery >> "$D/calls"
    cat "$D/discovered"
    exit 0
fi
echo submission >> "$D/calls"
for argument in "$@"; do printf '%s\0' "$argument"; done > "$D/argv"
TAG=${5%-hello-*}
echo "$$ $(readlink /proc/$$/fd/1) $(readlink /proc/$$/fd/2)" > "$D/process.new"
mv "$D/process.new" "$D/process"
"#;

/// Complete exchange of a healthy server whose job ends at `gate.job`.
const HEALTHY: &str = r#"
mark "hello-$(cat "$D/version")"
cat "$D/connected"
[ -e "$D/hold-ready" ] && gate ready
mark ready
cat > "$D/program.new"
mv "$D/program.new" "$D/program"
[ -e "$D/hold-exit" ] && gate exit
[ "$(tail -c 1 "$D/program")" = "}" ] || exit 1
mark "start-$(cat "$D/start")"
: > "$D/started"
gate job
status=$(cat "$D/status")
[ "$status" = 0 ] || exit "$status"
mark "returned-$(cat "$D/returned")"
mark done
mark closed
"#;

/// Closes the program connection before the server is ready, then ends at the three gates.
const PEER_CLOSED: &str = r#"
exec 0<&-
mark hello-3.6
cat "$D/connected"
gate ready
mark ready
"#;

/// Receives exactly the first eight program bytes and closes the program connection.
const PREFIX_CLOSED: &str = r#"
mark hello-3.6
cat "$D/connected"
mark ready
head -c 8 > "$D/program"
exec 0<&-
: > "$D/closed"
"#;

/// Diagnostic and the independently released exit and stream ends of a failed client.
const FAILING_END: &str = r#"
cat "$D/diagnostic" >&2
{ gate stdout; } 2>/dev/null &
{ gate stderr; } >/dev/null &
exec >/dev/null 2>&1
: > "$D/ending"
gate exit
exit "$(cat "$D/status")"
"#;

/// Directory of the fake client and private storage of its runs.
struct Fake {
    directory: PathBuf,
}

impl Fake {
    fn new(directory: PathBuf, submission: &str) -> Self {
        let fake = Self { directory };
        let program = fake.directory.join("tmux");
        fs::write(&program, format!("{PRELUDE}{submission}")).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        for gate in ["ready", "job", "stdout", "stderr", "exit"] {
            let path = fake.directory.join(format!("gate.{gate}"));
            if !path.exists() {
                make_fifo(&path);
            }
        }
        for name in STAGES {
            let _ = fs::remove_file(fake.directory.join(name));
        }
        fake.set("discovered", CLIENT);
        fake.set("connected", CLIENT);
        fake.set("start", &format!("{IDENTITY}-0-0"));
        fake.set("returned", &format!("{IDENTITY}-0-0"));
        fake.set("version", "3.6");
        fake.set("status", "0");
        fake.set("diagnostic", "");
        // Quarantined files of an earlier run would hide the current attempt.
        let _ = fs::remove_dir_all(fake.storage());
        fs::create_dir(fake.storage()).unwrap();
        fake
    }

    fn set(&self, name: &str, content: &str) {
        fs::write(self.directory.join(name), content).unwrap();
    }

    fn has(&self, name: &str) -> bool {
        self.directory.join(name).exists()
    }

    fn storage(&self) -> PathBuf {
        self.directory.join("storage")
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.directory.join(name)).unwrap_or_default()
    }

    /// Lets the script pass `gate.<name>` as soon as it waits there. Production may already have
    /// terminated the client, and then nothing is left to release.
    fn release(&self, name: &str) {
        let path = self.directory.join(format!("gate.{name}"));
        let [process, ..] = self.process();
        let client = Path::new("/proc").join(process);
        let is_client_gate = !name.starts_with("std");
        eventually("gate", || {
            let mut options = fs::OpenOptions::new();
            options.write(true).custom_flags(nonblocking());
            match options.open(&path) {
                Ok(mut gate) => gate.write_all(b"\n").is_ok(),
                Err(_) => is_client_gate && !client.exists(),
            }
        });
    }

    /// Process ID and both captured pipes of the submission client.
    fn process(&self) -> [String; 3] {
        eventually("submission client", || !self.read("process").is_empty());
        let fields: Vec<String> = self
            .read("process")
            .split_whitespace()
            .map(str::to_string)
            .collect();
        fields.try_into().unwrap()
    }

    /// Releases one of the three final observations and waits until production recorded it: the
    /// child is reaped, or the caller closed its end of the finished capture.
    fn complete(&self, gate: &str) {
        let [process, stdout, stderr] = self.process();
        self.release(gate);
        match gate {
            "exit" => {
                let path = PathBuf::from(format!("/proc/{process}"));
                eventually("final wait", || !path.exists());
            }
            "stdout" => eventually("stdout end", || !holds_descriptor(&stdout)),
            _ => eventually("stderr end", || !holds_descriptor(&stderr)),
        }
    }

    fn calls(&self, kind: &str) -> usize {
        self.read("calls")
            .lines()
            .filter(|&line| line == kind)
            .count()
    }

    /// Files of the one attempt that is currently in the storage.
    fn job(&self) -> Option<Job> {
        let parent = fs::read_dir(self.storage()).ok()?.next()?.ok()?.path();
        let roots = fs::read_dir(parent).ok()?;
        let ownership = roots
            .filter_map(|entry| entry.ok()?.path().to_str().map(str::to_string))
            .find_map(|path| path.strip_suffix(".ownership").map(str::to_string))?;
        Some(Job::of(&Path::new(&ownership).join("proposal/display.txt")))
    }

    fn is_disposed(&self) -> bool {
        fs::read_dir(self.storage()).unwrap().next().is_none()
    }
}

fn nonblocking() -> i32 {
    i32::try_from(OFlags::NONBLOCK.bits()).unwrap()
}

/// Whether this process still has `target` open.
fn holds_descriptor(target: &str) -> bool {
    fs::read_dir("/proc/self/fd").unwrap().any(|entry| {
        entry
            .ok()
            .and_then(|entry| fs::read_link(entry.path()).ok())
            .is_some_and(|link| link == Path::new(target))
    })
}

fn eventually(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !condition() {
        assert!(Instant::now() < deadline, "{what} never happened");
        std::thread::sleep(Duration::from_micros(200));
    }
}

fn new_pool() -> &'static ServerPool {
    Box::leak(Box::new(ServerPool::new()))
}

/// Controlled time line of one run together with the state of its caller.
struct Timeline<'a> {
    fake: &'a Fake,
    clock: Clock,
    returned: &'a AtomicBool,
}

impl Timeline<'_> {
    fn at(&self, offset_ms: u64) {
        self.clock.set_ns((ORIGIN + offset_ms) * MS);
    }

    /// Requires that the caller is still waiting although it had real time to return.
    fn still_waiting(&self) {
        std::thread::sleep(Duration::from_millis(5));
        assert!(!self.returned.load(Ordering::SeqCst), "returned too early");
    }

    /// Releases one end of the client and waits until its observation is stamped. The reap itself
    /// becomes visible just before the stamp. Afterwards only the caller keeps sampling the clock.
    fn complete(&self, gate: &str) {
        self.fake.complete(gate);
        let seen = self.clock.samples();
        eventually("stamp", || self.clock.samples() >= seen + 20);
    }

    fn await_return(&self) {
        eventually("caller return", || self.returned.load(Ordering::SeqCst));
    }
}

/// Runs one prompt of the production runner. `drive` moves the clock and the fake client.
fn run(
    route: Route,
    fake: &Fake,
    pool: &'static ServerPool,
    limit_ms: u64,
    drive: impl FnOnce(&Timeline<'_>) + Send,
) -> Verdict {
    run_as(
        route,
        fake,
        pool,
        limit_ms,
        "/fixture/handfest-approver",
        drive,
    )
}

fn run_as(
    route: Route,
    fake: &Fake,
    pool: &'static ServerPool,
    limit_ms: u64,
    popup_bin: &str,
    drive: impl FnOnce(&Timeline<'_>) + Send,
) -> Verdict {
    let clock = Clock::controlled(ORIGIN, false);
    let returned = AtomicBool::new(false);
    let view = sample_view();
    let popup_bin = PathBuf::from(popup_bin);
    let timeline = Timeline {
        fake,
        clock: clock.clone(),
        returned: &returned,
    };
    std::thread::scope(|scope| {
        let driver = scope.spawn(move || drive(&timeline));
        let limit = Tick::from_ns((ORIGIN + limit_ms) * MS);
        let runner = SystemCommandRunner;
        let mut flow = CallerFlow::new(&runner, Some(&popup_bin), &view, clock, limit);
        flow.storage = fake.storage();
        flow.pool = pool;
        let outcome = run_tmux_prompt(&flow, |err| match route {
            Route::Explicit => err,
            Route::Automatic => no_prompt_available(),
        });
        returned.store(true, Ordering::SeqCst);
        if let Err(panic) = driver.join() {
            std::panic::resume_unwind(panic);
        }
        outcome
    })
}

fn command_failed(detail: &str) -> Verdict {
    Err(PromptError::CommandFailed {
        program: "tmux".to_string(),
        detail: detail.to_string(),
    })
}

/// Runs `body` for each route in a fresh process whose command path starts with the fake client.
fn on_both_routes(test: &str, label: &str, body: impl Fn(Route, PathBuf)) {
    for route in ROUTES {
        let test = format!("tmux::command_tests::{test}");
        isolated_in(&test, &format!("{label}_{route:?}"), |fixture| {
            body(route, fixture);
        });
    }
}

/// Decodes the double-quoted octal words of a submitted program.
fn decoded_words(program: &str) -> Vec<String> {
    let decode = |word: &str| {
        let digits = word.strip_prefix('\\')?.split('\\');
        let bytes = digits.map(|octal| u8::from_str_radix(octal, 8).ok());
        String::from_utf8(bytes.collect::<Option<Vec<u8>>>()?).ok()
    };
    program.split('"').filter_map(decode).collect()
}

/// Finishes the job of the submitted program with `decision` once its admission is open.
fn finish_job(fake: &Fake, decision: &[u8]) {
    eventually("complete program", || !fake.read("program").is_empty());
    let mut job = fake.job().expect("one attempt");
    eventually("admission", || job.is_state(ServerState::Admitted));
    job.finish(decision);
    fake.release("job");
}

/// Handles on the records of the current attempt that outlive its removal.
struct Watch {
    control: fs::File,
    lifetime: fs::File,
}

impl Watch {
    fn start(fake: &Fake) -> Self {
        fake.process();
        let job = fake.job().expect("one attempt");
        Self {
            control: fs::File::open(job.root.join("control")).unwrap(),
            lifetime: job.open(LIFETIME_FILE),
        }
    }

    /// Keeps the disposal pending until the handle is dropped.
    fn hold_disposal(self) -> Self {
        flock(&self.lifetime, FlockOperation::NonBlockingLockExclusive).unwrap();
        self
    }

    /// Offsets of E and C in milliseconds, as the caller recorded them.
    fn cutoff(&self) -> Option<(u64, u64)> {
        let mut slot = [0; 16];
        let offset = u64::try_from(SLOT_OFFSET).unwrap();
        self.control.read_exact_at(&mut slot, offset).ok()?;
        let offset_ms = |bytes: &[u8]| {
            let ns = u64::from_be_bytes(bytes.try_into().unwrap());
            (ns / MS).checked_sub(ORIGIN)
        };
        Some((offset_ms(&slot[..8])?, offset_ms(&slot[8..])?))
    }

    fn await_cutoff(&self, ended: u64) {
        eventually("cancellation record", || self.cutoff().is_some());
        assert_eq!(self.cutoff(), Some((ended, ended + 250)));
    }
}

fn charged(pool: &ServerPool) -> String {
    format!("{pool:?}")
}

const ORDERS: [[&str; 3]; 6] = [
    ["exit", "stdout", "stderr"],
    ["exit", "stderr", "stdout"],
    ["stdout", "exit", "stderr"],
    ["stdout", "stderr", "exit"],
    ["stderr", "exit", "stdout"],
    ["stderr", "stdout", "exit"],
];

/// One failed zero-transfer submission with E at 100 ms and disposal held through C at 350 ms.
struct EarlyFailure {
    limit: u64,
    status: &'static str,
    diagnostic: &'static str,
    ends: Vec<(&'static str, u64)>,
}

impl EarlyFailure {
    fn new(limit: u64, ends: Vec<(&'static str, u64)>) -> Self {
        Self {
            limit,
            status: "1",
            diagnostic: "fixture: submission peer closed\n",
            ends,
        }
    }

    fn run(&self, route: Route, directory: PathBuf) -> Verdict {
        let fake = Fake::new(directory, &format!("{PEER_CLOSED}{FAILING_END}"));
        fake.set("status", self.status);
        fake.set("diagnostic", self.diagnostic);
        let pool = new_pool();
        let missing: Vec<&str> = ["stdout", "stderr", "exit"]
            .into_iter()
            .filter(|gate| self.ends.iter().all(|(ended, _)| ended != gate))
            .collect();
        let outcome = run(route, &fake, pool, self.limit, |timeline| {
            let watch = Watch::start(&fake).hold_disposal();
            timeline.at(100);
            fake.release("ready");
            watch.await_cutoff(100);
            for (gate, at) in &self.ends {
                timeline.at(*at);
                timeline.complete(gate);
            }
            timeline.at(349);
            timeline.still_waiting();
            assert_eq!(charged(pool), "ServerPool(1)", "pending disposal");
            let job = fake.job().expect("ownership records stay");
            assert!(!job.root.join("result.txt").exists());
            timeline.at(350);
            timeline.await_return();
            assert_eq!(watch.cutoff(), Some((100, 350)));
            let [process, stdout, stderr] = fake.process();
            for gate in &missing {
                match *gate {
                    // The retained slot terminates and reaps the same child.
                    "exit" => {
                        eventually("late reap", || !Path::new("/proc").join(&process).exists())
                    }
                    "stdout" => assert!(!holds_descriptor(&stdout)),
                    _ => assert!(!holds_descriptor(&stderr)),
                }
            }
            assert_eq!(charged(pool), "ServerPool(1)", "charged through C");
            drop(watch);
            eventually("one credit", || charged(pool) == "ServerPool(0)");
            eventually("disposal", || fake.is_disposed());
        });
        for gate in missing.iter().filter(|&&gate| gate != "exit") {
            fake.release(gate);
        }
        assert_eq!(fake.calls("submission"), 1);
        assert_eq!(fake.read("program"), "", "no byte reached the peer");
        outcome
    }
}

fn at_steps(order: [&'static str; 3], steps: [u64; 3]) -> Vec<(&'static str, u64)> {
    order.into_iter().zip(steps).collect()
}

const PEER_CLOSED_DETAIL: &str = "'tmux' exited with status 1: fixture: submission peer closed";

#[test]
fn tmux_first_send_epipe_preserves_command_error_across_deadline() {
    let test = "tmux_first_send_epipe_preserves_command_error_across_deadline";
    on_both_routes(test, "orders", |route, fixture| {
        for limit in [150, 1_000] {
            for order in ORDERS {
                let failure = EarlyFailure::new(limit, at_steps(order, [170, 190, 210]));
                let outcome = failure.run(route, fixture.clone());
                assert_eq!(outcome, command_failed(PEER_CLOSED_DETAIL), "{order:?}");
            }
        }
        approve_with(route, fixture, new_pool());
    });
    on_both_routes(test, "cutoff", |route, fixture| {
        for order in [ORDERS[0], ORDERS[1], ORDERS[3]] {
            for (last, expected) in [(299, PEER_CLOSED_DETAIL), (300, EPIPE)] {
                let failure = EarlyFailure::new(150, at_steps(order, [170, 190, last]));
                let outcome = failure.run(route, fixture.clone());
                assert_eq!(outcome, command_failed(expected), "{order:?} at {last}");
            }
            // Without the last observation the transport failure is all that is known.
            let failure = EarlyFailure::new(150, vec![(order[0], 170), (order[1], 190)]);
            let outcome = failure.run(route, fixture.clone());
            assert_eq!(outcome, command_failed(EPIPE), "{order:?} incomplete");
        }
    });
    on_both_routes(test, "status", |route, fixture| {
        for (status, diagnostic, expected) in [
            ("0", "", EPIPE),
            ("1", "", "'tmux' exited with status 1"),
            ("143", "", "'tmux' exited with status 143"),
            (
                "1",
                "other text\n",
                "'tmux' exited with status 1: other text",
            ),
        ] {
            let mut failure = EarlyFailure::new(1_000, at_steps(ORDERS[0], [170, 190, 210]));
            failure.status = status;
            failure.diagnostic = diagnostic;
            let outcome = failure.run(route, fixture.clone());
            assert_eq!(outcome, command_failed(expected), "{status}");
        }
    });
}

/// Complete approval of a healthy server on `pool`.
fn approve_with(route: Route, directory: PathBuf, pool: &'static ServerPool) {
    let fake = Fake::new(directory, HEALTHY);
    let outcome = run(route, &fake, pool, 10_000, |_| {
        finish_job(&fake, b"approved\n")
    });
    assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
    assert!(fake.is_disposed());
}

#[test]
fn tmux_popup_status_is_separate_from_a_failed_submission() {
    let test = "tmux_popup_status_is_separate_from_a_failed_submission";
    on_both_routes(test, "status", |route, fixture| {
        for (status, expected) in [
            (
                "1",
                denied("tmux approval prompt cancelled or exited without approval"),
            ),
            ("143", timed_out()),
        ] {
            let fake = Fake::new(fixture.clone(), HEALTHY);
            fake.set("status", status);
            let outcome = run(route, &fake, new_pool(), 10_000, |_| {
                finish_job(&fake, b"denied\n");
            });
            assert_eq!(outcome, expected, "{status}");
            assert!(fake.is_disposed(), "a finished job returns its files");
        }
    });
}

/// Replaces the sender of the calling thread until the guard is gone.
struct Sending;

impl Sending {
    fn with(send: impl FnMut(&OwnedFd, &[u8]) -> Result<usize, Errno> + 'static) -> Self {
        SENDER.with(|sender| *sender.borrow_mut() = Some(Box::new(send) as SendStep));
        Self
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        SENDER.with(|sender| *sender.borrow_mut() = None);
    }
}

#[test]
fn tmux_expiry_preserves_timeout_through_failed_cli_completion() {
    let test = "tmux_expiry_preserves_timeout_through_failed_cli_completion";
    on_both_routes(test, "send_at_deadline", |route, fixture| {
        let fake = Fake::new(fixture, &format!("{PEER_CLOSED}{FAILING_END}"));
        fake.set("status", "1");
        fake.set("diagnostic", "fixture: submission connection failed\n");
        let pool = new_pool();
        // The send starts under a live permit. Its real error returns exactly at the deadline.
        let (started, starts) = mpsc::channel();
        let (resume, resumed) = mpsc::channel::<()>();
        let _sending = Sending::with(move |socket, bytes| {
            started.send(()).unwrap();
            resumed.recv().unwrap();
            let result = send_protected(socket, bytes);
            assert_eq!(result, Err(Errno::PIPE));
            result
        });
        let outcome = run(route, &fake, pool, 150, move |timeline| {
            let fake = timeline.fake;
            let watch = Watch::start(fake).hold_disposal();
            timeline.at(100);
            fake.release("ready");
            starts.recv().unwrap();
            // The failed client is already gone when the caller learns about its deadline.
            fake.release("exit");
            let [process, ..] = fake.process();
            let stat = format!("/proc/{process}/stat");
            eventually("unreaped exit", || {
                fs::read_to_string(&stat).is_ok_and(|stat| stat.contains(") Z "))
            });
            timeline.at(150);
            resume.send(()).unwrap();
            watch.await_cutoff(150);
            timeline.at(170);
            timeline.complete("stdout");
            timeline.at(190);
            timeline.complete("stderr");
            eventually("reap", || !Path::new(&stat).exists());
            timeline.at(399);
            timeline.still_waiting();
            assert_eq!(charged(pool), "ServerPool(1)");
            timeline.at(400);
            timeline.await_return();
            assert_eq!(watch.cutoff(), Some((150, 400)));
            drop(watch);
            eventually("one credit", || charged(pool) == "ServerPool(0)");
        });
        assert_eq!(outcome, timed_out());
    });
    on_both_routes(test, "live_client", |route, fixture| {
        let fake = Fake::new(fixture, HEALTHY);
        fake.set("hold-ready", "");
        let pool = new_pool();
        let outcome = run(route, &fake, pool, 150, |timeline| {
            let watch = Watch::start(&fake);
            let [process, ..] = fake.process();
            timeline.at(150);
            watch.await_cutoff(150);
            // Expiry terminates the client itself at once.
            eventually("termination", || {
                !Path::new("/proc").join(&process).exists()
            });
            timeline.await_return();
            assert_eq!(charged(pool), "ServerPool(0)", "nothing was submitted");
        });
        assert_eq!(outcome, timed_out());
        assert_eq!(fake.read("program"), "");
    });
}

/// Runs the strict-prefix failure with E at 100 ms on `pool`.
fn prefix_failure(
    route: Route,
    directory: PathBuf,
    pool: &'static ServerPool,
    order: [&'static str; 3],
) {
    let before = charged(pool);
    let fake = Fake::new(directory, &format!("{PREFIX_CLOSED}{FAILING_END}"));
    fake.set("status", "1");
    fake.set("diagnostic", "fixture: submission peer closed\n");
    let results = Rc::new(RefCell::new(Vec::new()));
    let (resume, resumed) = mpsc::channel::<()>();
    let _sending = Sending::with({
        let results = Rc::clone(&results);
        move |socket, bytes| {
            let slice = if results.borrow().is_empty() {
                &bytes[..8]
            } else {
                resumed.recv().unwrap();
                bytes
            };
            let result = send_protected(socket, slice);
            results.borrow_mut().push((bytes.len(), result));
            result
        }
    });
    let outcome = run(route, &fake, pool, 150, move |timeline| {
        let fake = timeline.fake;
        // The clock is at the first transfer before the program exists.
        let watch = Watch::start(fake);
        eventually("peer closure", || fake.has("closed") && fake.has("ending"));
        timeline.at(100);
        resume.send(()).unwrap();
        watch.await_cutoff(100);
        for (gate, at) in order.into_iter().zip([170, 190, 210]) {
            timeline.at(at);
            timeline.complete(gate);
        }
        timeline.at(349);
        timeline.still_waiting();
        timeline.at(350);
        timeline.await_return();
        assert_eq!(watch.cutoff(), Some((100, 350)));
        let job = fake.job().expect("quarantined ownership");
        assert_eq!(job.state(), ServerState::Closed, "admission is closed");
        assert!(!job.root.exists(), "nothing was published");
    });
    assert_eq!(outcome, command_failed(PEER_CLOSED_DETAIL), "{order:?}");
    let results = results.borrow();
    let [(whole, Ok(8)), (rest, Err(Errno::PIPE))] = results[..] else {
        panic!("one prefix and one failed suffix, got {results:?}");
    };
    assert_eq!(whole, rest + 8);
    assert_eq!(fake.read("program"), "if-shell");
    assert_ne!(charged(pool), before, "a possible job stays charged");
}

#[test]
fn tmux_strict_prefix_epipe_preserves_command_error_and_quarantine() {
    let test = "tmux_strict_prefix_epipe_preserves_command_error_and_quarantine";
    for first in ROUTES {
        let test = format!("tmux::command_tests::{test}");
        isolated_in(&test, &format!("first_{first:?}"), |fixture| {
            let second = if first == ROUTES[0] {
                ROUTES[1]
            } else {
                ROUTES[0]
            };
            for order in ORDERS {
                let pool = new_pool();
                prefix_failure(first, fixture.clone(), pool, order);
                prefix_failure(second, fixture.clone(), pool, order);
                assert_eq!(charged(pool), "ServerPool(2)");
                let fake = Fake::new(fixture.clone(), HEALTHY);
                let third = run(first, &fake, pool, 10_000, |_| {});
                let exhausted = "tmux server reservation capacity exhausted".to_string();
                assert_eq!(third, Err(PromptError::Io(exhausted)));
                assert_eq!((fake.calls("discovery"), fake.calls("submission")), (1, 0));
                assert!(fake.is_disposed());
            }
        });
    }
}

/// Healthy run with a scripted sender. Returns the outcome and the number of sends.
fn sent_with(
    route: Route,
    directory: PathBuf,
    mut script: impl FnMut(usize, &OwnedFd, &[u8]) -> Result<usize, Errno> + 'static,
) -> (Verdict, usize, Fake) {
    let fake = Fake::new(directory, HEALTHY);
    let calls = Rc::new(Cell::new(0));
    let count = Rc::clone(&calls);
    let _sending = Sending::with(move |socket, bytes| {
        let index = count.get();
        count.set(index + 1);
        script(index, socket, bytes)
    });
    let outcome = run(route, &fake, new_pool(), 10_000, |_| {
        finish_job(&fake, b"approved\n");
    });
    (outcome, calls.get(), fake)
}

/// What the scripted sender does at the deadline.
#[derive(Debug, Clone, Copy)]
enum AtDeadline {
    Retry(Errno),
    Prefix,
    Whole,
}

/// The clock reaches the deadline inside the send operation. No further operation may follow.
fn expire_in_send(route: Route, directory: PathBuf, prefix: usize, event: AtDeadline) {
    let fake = Fake::new(directory, HEALTHY);
    let calls = Rc::new(Cell::new(0));
    let count = Rc::clone(&calls);
    let (reached, reaches) = mpsc::channel();
    let (resume, resumed) = mpsc::channel::<()>();
    let _sending = Sending::with(move |socket, bytes| {
        count.set(count.get() + 1);
        if prefix > 0 && count.get() == 1 {
            return send_protected(socket, &bytes[..prefix]);
        }
        let result = match event {
            AtDeadline::Retry(errno) => Err(errno),
            AtDeadline::Prefix => send_protected(socket, &bytes[..8]),
            AtDeadline::Whole => {
                let sent = send_protected(socket, bytes);
                // The peer starts the job although this send did not return yet.
                shutdown(socket, Shutdown::Write).unwrap();
                sent
            }
        };
        reached.send(()).unwrap();
        resumed.recv().unwrap();
        result
    });
    let outcome = run(route, &fake, new_pool(), 150, move |timeline| {
        let fake = timeline.fake;
        let watch = Watch::start(fake);
        reaches.recv().unwrap();
        if matches!(event, AtDeadline::Whole) {
            eventually("queued start", || fake.has("started"));
        }
        timeline.at(150);
        resume.send(()).unwrap();
        watch.await_cutoff(150);
        // A retryable result proves no final accounting, so the slot stays charged as well.
        timeline.at(399);
        timeline.still_waiting();
        timeline.at(400);
        timeline.await_return();
        assert_eq!(watch.cutoff(), Some((150, 400)));
        let job = fake.job().expect("quarantined ownership");
        let state = job.state();
        assert_eq!(state, ServerState::Closed, "a queued start never admits");
    });
    assert_eq!(outcome, timed_out(), "{prefix} {event:?}");
    assert_eq!(
        calls.get(),
        1 + usize::from(prefix > 0),
        "{prefix} {event:?}"
    );
}

/// One retryable result before the deadline delays the program without repeating a byte.
fn retry_once(route: Route, directory: PathBuf, errno: Errno, prefix: usize) {
    let accepted = Rc::new(RefCell::new(Vec::new()));
    let sink = Rc::clone(&accepted);
    let retry = usize::from(prefix > 0);
    let (outcome, sends, fake) = sent_with(route, directory, move |index, socket, bytes| {
        if index == retry {
            return Err(errno);
        }
        let slice = if index < retry {
            &bytes[..prefix]
        } else {
            bytes
        };
        let sent = send_protected(socket, slice)?;
        sink.borrow_mut().extend_from_slice(&slice[..sent]);
        Ok(sent)
    });
    assert_eq!(outcome, Ok(ApprovalOutcome::Approved), "{errno} {prefix}");
    assert_eq!(sends, retry + 2);
    assert_eq!(fake.read("program").as_bytes(), &accepted.borrow()[..]);
}

#[test]
fn tmux_submission_checks_live_authority_at_each_operation() {
    let test = "tmux_submission_checks_live_authority_at_each_operation";
    on_both_routes(test, "retries", |route, fixture| {
        for errno in [Errno::INTR, Errno::AGAIN] {
            for prefix in [0, 8] {
                retry_once(route, fixture.clone(), errno, prefix);
            }
        }
    });
    on_both_routes(test, "deadline", |route, fixture| {
        for prefix in [0, 8] {
            for event in [
                AtDeadline::Retry(Errno::INTR),
                AtDeadline::Retry(Errno::AGAIN),
                AtDeadline::Prefix,
                AtDeadline::Whole,
            ] {
                expire_in_send(route, fixture.clone(), prefix, event);
            }
        }
    });
    on_both_routes(test, "terminal_failures", |route, fixture| {
        for (result, detail) in [
            (Ok(0), "zero progress"),
            (Err(Errno::IO), "errno 5"),
            (Err(Errno::CONNRESET), "errno 104"),
        ] {
            for prefix in [0, 8] {
                for is_silent in [true, false] {
                    fail_in_send(route, fixture.clone(), prefix, result, detail, is_silent);
                }
            }
        }
    });
}

/// A terminal send failure keeps its own detail unless the client reports one in time. A silent
/// client still runs at the cutoff.
fn fail_in_send(
    route: Route,
    directory: PathBuf,
    prefix: usize,
    result: Result<usize, Errno>,
    detail: &str,
    is_silent: bool,
) {
    let fake = Fake::new(directory, HEALTHY);
    fake.set("hold-ready", "");
    if is_silent {
        fake.set("hold-exit", "");
    }
    let calls = Rc::new(Cell::new(0));
    let count = Rc::clone(&calls);
    let _sending = Sending::with(move |socket, bytes| {
        count.set(count.get() + 1);
        if prefix > 0 && count.get() == 1 {
            return send_protected(socket, &bytes[..prefix]);
        }
        result
    });
    let pool = new_pool();
    let outcome = run(route, &fake, pool, 1_000, |timeline| {
        let watch = Watch::start(&fake).hold_disposal();
        timeline.at(100);
        fake.release("ready");
        watch.await_cutoff(100);
        if !is_silent {
            let [process, ..] = fake.process();
            let path = Path::new("/proc").join(process);
            eventually("own exit", || !path.exists());
            let seen = timeline.clock.samples();
            eventually("stamp", || timeline.clock.samples() >= seen + 20);
        }
        timeline.at(350);
        timeline.await_return();
        assert_eq!(watch.cutoff(), Some((100, 350)));
        drop(watch);
        let expected = if prefix > 0 {
            "ServerPool(1)"
        } else {
            "ServerPool(0)"
        };
        eventually("capacity", || charged(pool) == expected);
    });
    let transport = format!("failed to run 'tmux': popup submission failed: {detail}");
    let expected = if is_silent {
        transport.as_str()
    } else {
        "'tmux' exited with status 1"
    };
    assert_eq!(outcome, command_failed(expected), "{prefix} {detail}");
    assert_eq!(calls.get(), 1 + usize::from(prefix > 0));
}

/// Lets the attempt end and moves the clock to its cutoff.
fn reach_cutoff(timeline: &Timeline<'_>, watch: &Watch) {
    eventually("cancellation record", || watch.cutoff().is_some());
    timeline.at(watch.cutoff().unwrap().1);
}

/// `CLIENT` with one of its tab separated fields replaced.
fn client_with(field: usize, value: &str) -> String {
    let mut fields: Vec<&str> = CLIENT.trim_end().split('\t').collect();
    fields[field] = value;
    format!("{}\n", fields.join("\t"))
}

/// Marker with one of its six fields replaced.
fn marker_with(field: usize, value: &str) -> String {
    let marker = format!("{IDENTITY}-0-0");
    let mut fields: Vec<&str> = marker.split('-').collect();
    fields[field] = value;
    fields.join("-")
}

const NO_CLIENT: &str = "no attached tmux client found";
const MALFORMED: &str = "failed to run 'tmux': malformed tmux list-clients output";
const DUPLICATE: &str = "failed to run 'tmux': duplicate tmux client name";

#[test]
fn tmux_native_attachment_samples_control_actual_dispatch() {
    let test = "tmux_native_attachment_samples_control_actual_dispatch";
    on_both_routes(test, "discovery", |route, fixture| {
        let peer = "0\t0\t9\t4001\t1700000000\t4009\t1700000009\t/dev/pts/9\n";
        let refused = [
            (client_with(0, "1"), NO_CLIENT),
            (client_with(1, "1"), NO_CLIENT),
            (String::new(), NO_CLIENT),
            (client_with(0, "2"), MALFORMED),
            (client_with(3, "04001"), MALFORMED),
            (client_with(5, "0"), MALFORMED),
            (client_with(6, ""), MALFORMED),
            (format!("{CLIENT}extra\n"), MALFORMED),
            (format!("{CLIENT}{}", client_with(5, "4003")), DUPLICATE),
            (format!("{CLIENT}{peer}{peer}"), DUPLICATE),
        ];
        for (listed, detail) in refused {
            let fake = Fake::new(fixture.clone(), HEALTHY);
            fake.set("discovered", &listed);
            let outcome = run(route, &fake, new_pool(), 10_000, |_| {});
            let expected = match route {
                Route::Explicit => command_failed(detail),
                Route::Automatic => Err(no_prompt_available()),
            };
            assert_eq!(outcome, expected, "{listed}");
            assert_eq!((fake.calls("discovery"), fake.calls("submission")), (1, 0));
        }
    });
    on_both_routes(test, "connected", connected_samples);
    on_both_routes(test, "markers", marker_samples);
    on_both_routes(test, "selection", |route, fixture| {
        // Busier ineligible clients and an older eligible one do not win.
        let rows = [
            "1\t0\t90\t4001\t1700000000\t11\t1\t/dev/pts/1\n",
            "0\t1\t80\t4001\t1700000000\t12\t2\t/dev/pts/2\n",
            CLIENT,
            "0\t0\t40\t4001\t1700000000\t13\t3\t/dev/pts/3\n",
        ]
        .concat();
        let fake = Fake::new(fixture, HEALTHY);
        fake.set("discovered", &rows);
        fake.set("connected", &rows);
        let outcome = run(route, &fake, new_pool(), 10_000, |_| {
            finish_job(&fake, b"approved\n");
        });
        assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
        let program = fake.read("program");
        let targets = program.split(" -c ").skip(1).map(decoded_words);
        let targets: Vec<String> = targets.map(|words| words[0].clone()).collect();
        assert_eq!(targets, ["/dev/pts/7"; 3]);
    });
}

/// Refusals of the connected list. They send no byte and return their capacity.
fn connected_samples(route: Route, fixture: PathBuf) {
    let peer = "0\t0\t99\t4001\t1700000000\t4009\t1700000009\t/dev/pts/9\n";
    let mut cases = vec![(peer.to_string(), NO_CLIENT), (String::new(), NO_CLIENT)];
    for (field, value) in [
        (0, "1"),
        (1, "1"),
        (3, "4011"),
        (4, "1700000010"),
        (5, "4012"),
        (6, "1700000011"),
        (7, "/dev/pts/8"),
    ] {
        cases.push((format!("{peer}{}", client_with(field, value)), NO_CLIENT));
    }
    cases.push((client_with(1, "x"), MALFORMED));
    cases.push((client_with(6, "01"), MALFORMED));
    cases.push((format!("{CLIENT}{}", client_with(5, "4003")), DUPLICATE));
    cases.push((format!("{CLIENT}{peer}{peer}"), DUPLICATE));
    for (listed, detail) in cases {
        let fake = Fake::new(fixture.clone(), HEALTHY);
        fake.set("connected", &listed);
        let pool = new_pool();
        let outcome = run(route, &fake, pool, 10_000, |_| {});
        assert_eq!(outcome, command_failed(detail), "{listed}");
        assert_eq!((fake.calls("discovery"), fake.calls("submission")), (1, 1));
        assert_eq!(fake.read("program"), "", "no program byte");
        assert_eq!(charged(pool), "ServerPool(0)");
        assert!(fake.is_disposed());
    }
    // Only the activity may differ between both lists.
    let fake = Fake::new(fixture, HEALTHY);
    fake.set("connected", &client_with(2, "7777"));
    let outcome = run(route, &fake, new_pool(), 10_000, |_| {
        finish_job(&fake, b"denied\n");
    });
    assert_eq!(outcome, denied("operator denied tmux prompt"));
}

/// Refusals of the start and return records after the program was sent.
fn marker_samples(route: Route, fixture: PathBuf) {
    let changed = [
        (0, "4011"),
        (1, "1700000010"),
        (2, "4012"),
        (3, "1700000011"),
        (4, "1"),
        (5, "1"),
        (0, "04001"),
    ];
    for (field, value) in changed {
        let fake = Fake::new(fixture.clone(), HEALTHY);
        fake.set("start", &marker_with(field, value));
        let pool = new_pool();
        let outcome = run(route, &fake, pool, 10_000, |timeline| {
            let watch = Watch::start(&fake);
            reach_cutoff(timeline, &watch);
            timeline.await_return();
            let job = fake.job().expect("quarantined ownership");
            assert_eq!(job.state(), ServerState::Closed, "never admitted");
        });
        let detail = "failed to run 'tmux': tmux popup client changed before the popup started";
        assert_eq!(outcome, command_failed(detail), "start {field}");
        assert_eq!(charged(pool), "ServerPool(1)", "a job may exist");

        let fake = Fake::new(fixture.clone(), HEALTHY);
        fake.set("returned", &marker_with(field, value));
        let pool = new_pool();
        let outcome = run(route, &fake, pool, 10_000, |_| {
            finish_job(&fake, b"approved\n");
        });
        let detail = "failed to run 'tmux': tmux popup client changed while the popup was open";
        assert_eq!(outcome, command_failed(detail), "return {field}");
        assert_eq!(charged(pool), "ServerPool(0)", "the job finished");
        assert!(fake.is_disposed());
    }
}

#[test]
fn tmux_submission_carries_floored_remaining_budget() {
    let test = "tmux_submission_carries_floored_remaining_budget";
    on_both_routes(test, "floor", |route, fixture| {
        let fake = Fake::new(fixture, HEALTHY);
        fake.set("hold-ready", "");
        let outcome = run(route, &fake, new_pool(), 10_000, |timeline| {
            fake.process();
            timeline.at(700);
            // 1234.4 ms are gone when the server is ready, so 8765.6 ms are left.
            timeline.clock.set_ns((ORIGIN + 1_234) * MS + 400_000);
            fake.release("ready");
            finish_job(&fake, b"approved\n");
        });
        assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
        let words = decoded_words(&fake.read("program"));
        let budget = words.iter().position(|word| word == "--timeout-ms");
        assert_eq!(words[budget.unwrap() + 1], "8765");
    });
    on_both_routes(test, "exhausted", |route, fixture| {
        let fake = Fake::new(fixture, HEALTHY);
        fake.set("hold-ready", "");
        let pool = new_pool();
        let outcome = run(route, &fake, pool, 10_000, |timeline| {
            fake.process();
            timeline.clock.set_ns((ORIGIN + 10_000) * MS - 999_999);
            fake.release("ready");
        });
        assert_eq!(outcome, timed_out());
        assert_eq!(fake.read("program"), "", "no program byte");
        assert_eq!(charged(pool), "ServerPool(0)");
    });
}

#[test]
fn tmux_scoped_popup_requires_binding() {
    isolated_in(
        "tmux::command_tests::tmux_scoped_popup_requires_binding",
        "unbound",
        |fixture| {
            let fake = Fake::new(fixture, HEALTHY);
            let clock = Clock::controlled(ORIGIN, false);
            let attempt = Rc::new(Attempt::begin(&clock, Tick::from_ns(9_000 * MS)).unwrap());
            let scope = Rc::new(Scope::popup(&attempt, None));
            let args = ["display-popup", "-c", "/dev/pts/7", "--", "true"];
            let budget = Duration::from_secs(1);
            let run = || SystemCommandRunner.run_bounded("tmux", &args, budget);
            let BoundedCommandOutcome::Completed(Err(err)) = scope.enter(run) else {
                panic!("an unbound popup never completes");
            };
            assert_eq!(
                err.to_string(),
                "failed to run 'tmux': popup submission failed: no selected attachment binding"
            );
            assert_eq!(fake.read("calls"), "", "no client was launched");
        },
    );
}

#[test]
fn tmux_submission_arguments_and_program_are_exact() {
    let test = "tmux_submission_arguments_and_program_are_exact";
    on_both_routes(test, "exact", |route, fixture| {
        // Quoting, expansion and separators of tmux in the only free path.
        let popup_bin = "/fixture/a b;#{pid}\"$X\\'~é";
        let fake = Fake::new(fixture, HEALTHY);
        let drive = |_: &Timeline<'_>| finish_job(&fake, b"approved\n");
        let outcome = run_as(route, &fake, new_pool(), 10_000, popup_bin, drive);
        assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
        let argv = fake.read("argv");
        let argv: Vec<&str> = argv.trim_end_matches('\0').split('\0').collect();
        let tag = argv[4].strip_suffix("-hello-#{version}").unwrap();
        assert_eq!(argv, submission_args(tag).unwrap());
        assert_eq!(argv[8], NATIVE_CLIENT_FORMAT);
        let packed: usize = argv[1..].iter().map(|arg| arg.len() + 1).sum();
        assert!(packed <= 380, "{packed}");
        let words = decoded_words(&fake.read("program"));
        let start = words.iter().position(|word| word == popup_bin).unwrap();
        let job = &words[start..start + 8];
        assert_eq!(words.len(), start + 9, "only the return target follows");
        assert_eq!(job[1], "--internal-popup-prompt");
        assert_eq!(
            (job[2].as_str(), job[4].as_str()),
            ("--display-file", "--result-file")
        );
        assert!(job[3].ends_with("/proposal/display.txt"));
        assert!(job[5].ends_with("/proposal/result.txt"));
        assert_eq!(
            (job[6].as_str(), job[7].as_str()),
            ("--timeout-ms", "10000")
        );
        assert!(fake.read("program").is_ascii());
    });
}

#[test]
fn tmux_program_encoder_refuses_unusable_arguments() {
    let shape = |bin: &'static str, job: bool| {
        let mut args = vec![
            "display-popup",
            "-c",
            "/dev/pts/7",
            "-E",
            "-w",
            "85%",
            "-h",
            "70%",
            "-T",
            "T",
            "--",
        ];
        if job {
            args.push(bin);
        }
        args.extend(["--timeout-ms", "5"]);
        args
    };
    let tag = fresh_tag().unwrap();
    assert_ne!(tag, fresh_tag().unwrap());
    assert!(encode_program(&tag, &shape("/bin/x", true), 5).is_ok());
    assert!(encode_program(&tag, &shape("", true), 5).is_err());
    assert!(encode_program(&tag, &shape("a\0b", true), 5).is_err());
    assert!(encode_program(&tag, &shape("", false), 5).is_err());
    assert!(encode_program(&tag, &["display-popup"], 5).is_err());
    let long: &'static str = Box::leak("x".repeat(70_000).into_boxed_str());
    assert!(encode_program(&tag, &shape(long, true), 5).is_err());
    let longest_tag = "t".repeat(400);
    assert!(submission_args(&longest_tag).is_err());
}

fn sample_transcript() -> Transcript {
    let binding = parse_native_clients(CLIENT.as_bytes()).unwrap().remove(0);
    Transcript::new("t".to_string(), binding.binding)
}

#[test]
fn tmux_transcript_accepts_one_exact_sequence() {
    let whole = format!(
        "t-hello-3.6a\n{CLIENT}t-ready\nt-start-{IDENTITY}-0-0\nt-returned-{IDENTITY}-0-0\nt-done\nt-closed\n"
    );
    let mut bytewise = sample_transcript();
    for byte in whole.as_bytes().chunks(1) {
        assert!(!bytewise.is_complete());
        assert_eq!(bytewise.accept(byte), Ok(()));
    }
    assert!(bytewise.is_complete());
    assert_eq!(bytewise.accept(b"x"), Ok(()));
    assert!(
        !bytewise.is_complete(),
        "a tail without its end is incomplete"
    );

    let lines: Vec<&str> = whole.split_inclusive('\n').collect();
    for index in 0..lines.len() {
        let mut missing = lines.clone();
        missing.remove(index);
        let mut repeated = lines.clone();
        repeated.insert(index, lines[index]);
        for altered in [missing, repeated] {
            let mut transcript = sample_transcript();
            let accepted = transcript.accept(altered.concat().as_bytes());
            assert!(
                accepted.is_err() || !transcript.is_complete(),
                "{altered:?}"
            );
        }
    }
    for (version, is_accepted) in [
        ("3.3", true),
        ("3.3a", true),
        ("4.0", true),
        ("3.2a", false),
        ("3.03", false),
        ("next-3.6", false),
        ("3", false),
        ("", false),
    ] {
        let hello = format!("t-hello-{version}\n");
        let accepted = sample_transcript().accept(hello.as_bytes());
        assert_eq!(accepted.is_ok(), is_accepted, "{version}");
    }
    assert!(sample_transcript().accept(b"\xff\n").is_err());
}

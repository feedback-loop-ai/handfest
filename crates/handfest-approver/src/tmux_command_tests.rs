//! Native discovery, the protected sender, transcript samples and command evidence with a real
//! child process that plays the `tmux` client on both caller routes.

use std::cell::{Cell, RefCell};
use std::fs;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use handfest_anchors::{AnchorError, CommandOutput, CommandRunner, SystemCommandRunner};
use rustix::fs::{flock, FlockOperation, OFlags};
use rustix::io::Errno;
use rustix::net::{shutdown, Shutdown};

use super::caller::{run_tmux_prompt, CallerFlow};
use super::no_prompt_available;
use super::outcome_tests::{Route, ROUTES};
use super::tests::{free_slots, isolated_in, make_fifo, private_directory, sample_view, Job};
use super::tmux_attempt::{denied, timed_out, Attempt, Verdict};
use super::tmux_command::{BoundedCommandOutcome, BoundedCommandRunner, Scope};
use super::tmux_control::{send_protected, SLOT_OFFSET};
use super::tmux_deadline::{Clock, Tick};
use super::tmux_lifetime::{ServerState, StateLock, LIFETIME_FILE, STATE_FILE};
use super::tmux_protocol::{
    encode_program, fresh_tag, parse_native_clients, submission_args, Transcript,
    NATIVE_CLIENT_FORMAT,
};
use super::tmux_reservation::ServerPool;
use super::tmux_submission::seams::{SendStep, ADMITTED, ROUND, SENDER, STAMPS, WAITER};
use crate::prompt::{ApprovalOutcome, PromptError};

#[path = "tmux_admission_tests.rs"]
mod admission_tests;

/// Progress files that every new fixture starts without.
const STAGES: [&str; 8] = [
    "process",
    "program",
    "calls",
    "argv",
    "helper.stdout",
    "helper.stderr",
    "hold-ready",
    "started",
];

const MS: u64 = 1_000_000;
/// Start of every controlled run. All times below are offsets from it.
const ORIGIN: u64 = 1_000;
const IDENTITY: &str = "4001-1700000000-4002-1700000001";
const CLIENT: &str = "0\t0\t50\t4001\t1700000000\t4002\t1700000001\t/dev/pts/7\n";

/// Script of the fake client. `$D` is its directory, `$TAG` the marker prefix of the submission.
const PRELUDE: &str = r#"#!/bin/sh
D=${0%/*}
gate() { read -r _ < "$D/gate.$1"; }
mark() { printf '%s-%s\n' "$TAG" "$1"; }
# Keeps the stream on descriptor 1 open. The stream named in `flood` then exceeds its capture.
hold() { gate "$1"; [ "$(cat "$D/flood")" != "$1" ] || head -c 1100000 /dev/zero; }
# Leaves both streams to helpers and ends with the prepared status. The marker comes after the end.
leave() {
    cat "$D/diagnostic" >&2
    { [ -z "$1" ] || { gate "$1"; mark "$1"; }; hold stdout; } 2>/dev/null &
    echo $! > "$D/helper.stdout"
    { hold stderr; } >&2 &
    echo $! > "$D/helper.stderr"
    exit "$(cat "$D/status")"
}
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

/// Never reads its program and ends before the server is ready.
const PEER_CLOSED: &str = r#"
exec 0<&-
mark hello-3.6
cat "$D/connected"
leave ready
"#;

/// Receives exactly the first eight program bytes, closes the program connection and ends.
const PREFIX_CLOSED: &str = r#"
mark hello-3.6
cat "$D/connected"
gate ready
mark ready
head -c 8 > "$D/program"
exec 0<&-
leave
"#;

/// Fails to connect.
const UNCONNECTED: &str = "leave\n";

/// Fails to connect and leaves nothing behind that holds its streams.
const REFUSED: &str = "cat \"$D/diagnostic\" >&2\nexit 1\n";

/// Asks for the program behind the end of its connection, so not one byte of it is transferred. The
/// runner then terminates this client.
const REFUSED_PROGRAM: &str = r#"
exec 0<&-
mark hello-3.6
cat "$D/connected"
cat "$D/diagnostic" >&2
mark ready
gate exit
"#;

/// Starts the submitted popup and ends together with it.
const CANCELLED_POPUP: &str = r#"
mark hello-3.6
cat "$D/connected"
mark ready
cat > "$D/program.new"
mv "$D/program.new" "$D/program"
mark "start-$(cat "$D/start")"
gate job
leave
"#;

/// Closes its program connection and stays alive until it is terminated.
const ALIVE: &str = r#"
exec 0<&-
mark hello-3.6
cat "$D/connected"
gate ready
cat "$D/diagnostic" >&2
mark ready
gate exit
"#;

/// Decides when the runner observes the final wait of its client. Production termination stays
/// unaffected. Also tells whether the runner has seen the admission.
struct WaitGate(Arc<AtomicU8>, Arc<AtomicBool>);

impl WaitGate {
    const OPEN: u8 = 0;
    const HELD: u8 = 1;
    const BROKEN: u8 = 2;
    /// The runner received the error.
    const REPORTED: u8 = 3;
    /// Held, and the runner has asked: it has its client and observes it.
    const ASKED: u8 = 4;

    /// Installs an open gate for the calling thread.
    fn install() -> Self {
        let state = Arc::new(AtomicU8::new(Self::OPEN));
        let (seen, order) = (Arc::clone(&state), Ordering::SeqCst);
        let is_admitted = Arc::<AtomicBool>::default();
        let admitted = Arc::clone(&is_admitted);
        ADMITTED.set(false);
        WAITER.set(Some(Box::new(move || {
            admitted.store(ADMITTED.get(), order);
            // The fixture may change the gate meanwhile. Then its state stays.
            let _ = seen.compare_exchange(Self::HELD, Self::ASKED, order, order);
            match seen.load(order) {
                Self::OPEN => Ok(true),
                Self::ASKED => Ok(false),
                _ => {
                    seen.store(Self::REPORTED, order);
                    Err(io::Error::other("fixture wait error"))
                }
            }
        })));
        Self(state, is_admitted)
    }

    fn set(&self, state: u8) {
        self.0.store(state, Ordering::SeqCst);
    }

    fn is(&self, state: u8) -> bool {
        self.0.load(Ordering::SeqCst) == state
    }
}

/// Stops the runner inside a round of observations, after it checked its cutoff. What the test
/// prepares meanwhile is observed at exactly the time that the test sets.
struct Round(Arc<AtomicU8>);

impl Round {
    const RUNNING: u8 = 0;
    const REQUESTED: u8 = 1;
    const PARKED: u8 = 2;

    fn install() -> Self {
        let state = Arc::new(AtomicU8::new(Self::RUNNING));
        let seen = Arc::clone(&state);
        ROUND.set(Some(Box::new(move || {
            let requested = (Self::REQUESTED, Self::PARKED);
            let order = Ordering::SeqCst;
            if seen
                .compare_exchange(requested.0, requested.1, order, order)
                .is_ok()
            {
                eventually("resumed round", || seen.load(order) == Self::RUNNING);
            }
        })));
        Self(state)
    }

    fn park(&self) {
        self.request();
        self.await_parked();
    }

    fn request(&self) {
        self.0.store(Self::REQUESTED, Ordering::SeqCst);
    }

    fn await_parked(&self) {
        eventually("parked round", || {
            self.0.load(Ordering::SeqCst) == Self::PARKED
        });
    }

    fn resume(&self) {
        self.0.store(Self::RUNNING, Ordering::SeqCst);
    }
}

/// Directory of the fake client and private storage of its runs.
struct Fake {
    directory: PathBuf,
    storage: PathBuf,
    wait: WaitGate,
    round: Round,
}

impl Fake {
    fn new(directory: PathBuf, submission: &str) -> Self {
        // The owner of an earlier run may still remove its files, so every run has its own storage.
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        let run = RUNS.fetch_add(1, Ordering::SeqCst);
        let fake = Self {
            storage: directory.join(format!("storage.{run}")),
            directory,
            wait: WaitGate::install(),
            round: Round::install(),
        };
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
        fake.set("flood", "");
        private_directory(&fake.storage());
        fake
    }

    fn set(&self, name: &str, content: &str) {
        fs::write(self.directory.join(name), content).unwrap();
    }

    fn has(&self, name: &str) -> bool {
        self.directory.join(name).exists()
    }

    fn storage(&self) -> PathBuf {
        self.storage.clone()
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

    fn is_reaped(&self) -> bool {
        let [process, ..] = self.process();
        !Path::new("/proc").join(process).exists()
    }

    /// Waits until the client is gone while its status is still unobserved.
    fn await_unreaped_exit(&self) {
        let [process, ..] = self.process();
        eventually("unreaped exit", || {
            assert!(!self.is_reaped(), "observed too early");
            is_gone(&process)
        });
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

/// Whether the process ended, even if nobody reaped it yet.
fn is_gone(process: &str) -> bool {
    let stat = fs::read_to_string(format!("/proc/{process}/stat"));
    !stat.is_ok_and(|stat| !stat.contains(") Z "))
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
    caller: ThreadId,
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

    /// Waits until the caller has stamped whatever it just did, or is back.
    ///
    /// The effect becomes visible just before its stamp, which the caller takes. Two more samples
    /// of the caller show that the stamp is taken and that it has seen the present time. Samples of
    /// other threads show nothing about it.
    fn await_stamp(&self) {
        let samples = || self.clock.samples(Some(self.caller));
        let seen = samples();
        eventually("stamp of the caller", || {
            samples() >= seen + 2 || self.returned.load(Ordering::SeqCst)
        });
    }

    /// Lets production observe one end of the client at exactly `at`. A broken end reports an error
    /// in its place.
    fn observe(&self, gate: &str, at: u64, is_broken: bool) {
        let fake = self.fake;
        let [_, stdout, stderr] = fake.process();
        fake.round.park();
        self.at(at);
        if gate == "exit" {
            fake.wait.set(if is_broken {
                WaitGate::BROKEN
            } else {
                WaitGate::OPEN
            });
        } else {
            fake.release(gate);
            let helper = fake.read(&format!("helper.{gate}"));
            // The end of the stream is ready before the round continues. A flood needs its reader.
            eventually("stream end", || is_broken || is_gone(helper.trim()));
        }
        fake.round.resume();
        match gate {
            "exit" if is_broken => {
                eventually("wait error", || fake.wait.is(WaitGate::REPORTED));
            }
            "exit" => eventually("final wait", || fake.is_reaped()),
            "stdout" => eventually("stdout end", || !holds_descriptor(&stdout)),
            _ => eventually("stderr end", || !holds_descriptor(&stderr)),
        }
        self.await_stamp();
    }

    /// Waits until production has seen the end of a client that ends without the clock, if the run
    /// has one.
    fn await_client_ends(&self, clients: usize) {
        if clients == 0 {
            return;
        }
        let [_, stdout, stderr] = self.fake.process();
        eventually("end of the client", || {
            let is_open = holds_descriptor(&stdout) || holds_descriptor(&stderr);
            self.fake.is_reaped() && !is_open
        });
        self.await_stamp();
    }

    /// Lets the controlled time pass from `from` on until the caller is back. The caller sees each
    /// step, so a caller that is held up loses no time. Only the outcome is judged, not its time.
    fn pass_from(&self, from: u64) {
        let mut offset = from;
        while !self.returned.load(Ordering::SeqCst) {
            assert!(offset < from + 9_000, "never returned");
            self.at(offset);
            offset += 10;
            self.await_stamp();
        }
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
        &SystemCommandRunner,
        route,
        fake,
        pool,
        limit_ms,
        "/fixture/handfest-approver",
        drive,
    )
}

fn run_as(
    runner: &impl BoundedCommandRunner,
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
        caller: std::thread::current().id(),
    };
    std::thread::scope(|scope| {
        let driver = scope.spawn(move || drive(&timeline));
        let limit = Tick::from_ns((ORIGIN + limit_ms) * MS);
        let mut flow = CallerFlow::new(runner, Some(&popup_bin), &view, clock, limit);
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

/// Finishes the job of the submitted program with `decision` once its admission is open and the
/// runner knows it. A client that ends earlier is refused, however short that time is.
fn finish_job(fake: &Fake, decision: &[u8]) {
    eventually("complete program", || !fake.read("program").is_empty());
    let mut job = fake.job().expect("one attempt");
    eventually("admission", || job.is_state(ServerState::Admitted));
    eventually("seen admission", || fake.wait.1.load(Ordering::SeqCst));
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

/// First failure of a submission whose client is already gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The client never connects. Its own exit is the failure.
    Unconnected,
    PeerClosed,
    ZeroProgress,
    Code(i32),
    /// Error without a system code. Its text names another cause.
    Uncoded,
}

fn send_real(socket: &OwnedFd, bytes: &[u8]) -> io::Result<usize> {
    Ok(send_protected(socket, bytes)?)
}

impl Fault {
    fn send(self, socket: &OwnedFd, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unconnected => panic!("nothing is sent without a connection"),
            Self::PeerClosed => {
                let result = send_protected(socket, bytes);
                assert_eq!(result, Err(Errno::PIPE), "the real peer is gone");
                Ok(result?)
            }
            Self::ZeroProgress => Ok(0),
            Self::Code(code) => Err(io::Error::from_raw_os_error(code)),
            Self::Uncoded => Err(io::Error::other("Broken pipe (os error 32)")),
        }
    }

    /// Exact public detail without usable command evidence.
    fn detail(self) -> &'static str {
        match self {
            Self::Unconnected => "failed to run 'tmux': popup client output could not be captured",
            Self::PeerClosed => "failed to run 'tmux': popup submission failed: EPIPE",
            Self::ZeroProgress => "failed to run 'tmux': popup submission failed: zero progress",
            Self::Code(5) => "failed to run 'tmux': popup submission failed: errno 5",
            Self::Code(_) => "failed to run 'tmux': popup submission failed: errno 104",
            Self::Uncoded => "failed to run 'tmux': popup submission failed: transport error",
        }
    }
}

const PEER_CLOSED_TEXT: &str = "fixture: submission peer closed\n";
const PEER_CLOSED_DETAIL: &str = "'tmux' exited with status 1: fixture: submission peer closed";
const UNCONNECTED_TEXT: &str = "fixture: submission connection failed\n";
const UNCONNECTED_DETAIL: &str =
    "'tmux' exited with status 1: fixture: submission connection failed";

/// One failed submission. The client has written its diagnostic and exited before the failure, and
/// the runner observes its wait and both stream ends only at the chosen times.
#[derive(Clone)]
struct Failure {
    fault: Fault,
    /// Program bytes that the peer really received first.
    prefix: usize,
    limit: u64,
    fails_at: u64,
    status: &'static str,
    diagnostic: &'static str,
    /// Completed observations with their times. A missing one stays outstanding.
    ends: Vec<(&'static str, u64)>,
    /// Observation that reports an error when its turn comes.
    broken: Option<&'static str>,
    pool: &'static ServerPool,
}

impl Failure {
    fn new(fault: Fault, limit: u64, ends: Vec<(&'static str, u64)>) -> Self {
        Self {
            fault,
            prefix: 0,
            limit,
            fails_at: 100,
            status: "1",
            diagnostic: if fault == Fault::Unconnected {
                UNCONNECTED_TEXT
            } else {
                PEER_CLOSED_TEXT
            },
            ends,
            broken: None,
            pool: new_pool(),
        }
    }

    /// First terminal event E.
    fn ended(&self) -> u64 {
        self.fails_at.min(self.limit)
    }

    fn run(&self, route: Route, directory: PathBuf) -> Verdict {
        let script = match (self.fault, self.prefix) {
            (Fault::Unconnected, _) => UNCONNECTED,
            (_, 0) => PEER_CLOSED,
            _ => PREFIX_CLOSED,
        };
        let fake = Fake::new(directory, script);
        fake.set("status", self.status);
        fake.set("diagnostic", self.diagnostic);
        fake.set("flood", self.broken.unwrap_or_default());
        fake.wait.set(WaitGate::HELD);
        let (started, starts) = mpsc::channel();
        let (resume, resumed) = mpsc::channel::<()>();
        let sent = Rc::new(RefCell::new(Vec::new()));
        let _sending = Sending::with({
            let (fault, prefix, sent) = (self.fault, self.prefix, Rc::clone(&sent));
            move |socket, bytes| {
                sent.borrow_mut().push(bytes.len());
                if prefix > 0 && sent.borrow().len() == 1 {
                    return send_real(socket, &bytes[..prefix]);
                }
                started.send(()).unwrap();
                resumed.recv().unwrap();
                fault.send(socket, bytes)
            }
        });
        let outcome = run(route, &fake, self.pool, self.limit, move |timeline| {
            self.drive(timeline, &starts, &resume);
        });
        self.require_stamps(&fake);
        assert_eq!(fake.calls("submission"), 1);
        let program = &fake.read("program");
        assert_eq!(program, &"if-shell"[..self.prefix], "bytes at the peer");
        match (&sent.borrow()[..], self.fault) {
            ([], Fault::Unconnected) => {}
            ([_], _) if self.prefix == 0 => {}
            ([whole, rest], _) if self.prefix > 0 => assert_eq!(*whole, rest + self.prefix),
            (sent, _) => panic!("unexpected sends {sent:?}"),
        }
        outcome
    }

    /// Compares the times that production recorded with the planned ones and ends the helpers of
    /// every observation that stayed outstanding.
    fn require_stamps(&self, fake: &Fake) {
        for (gate, stamp) in ["exit", "stdout", "stderr"].into_iter().zip(STAMPS.take()) {
            let planned = self.ends.iter().find(|(ended, _)| *ended == gate);
            let expected = planned.map(|(_, at)| offset_tick(*at));
            assert_eq!(stamp, expected, "{gate} in {:?}", self.ends);
            if planned.is_none() && gate != "exit" {
                fake.release(gate);
            }
        }
    }

    fn drive(
        &self,
        timeline: &Timeline<'_>,
        starts: &mpsc::Receiver<()>,
        resume: &mpsc::Sender<()>,
    ) {
        let fake = timeline.fake;
        let mut watch = Watch::start(fake);
        if self.prefix == 0 {
            watch = watch.hold_disposal();
        }
        timeline.at(80);
        if self.prefix > 0 {
            fake.release("ready");
        }
        fake.await_unreaped_exit();
        if self.fault == Fault::Unconnected {
            eventually("observed client", || fake.wait.is(WaitGate::ASKED));
            timeline.at(self.fails_at);
            if self.fails_at < self.limit {
                fake.wait.set(WaitGate::OPEN);
            }
        } else {
            if self.prefix == 0 {
                fake.release("ready");
            }
            starts.recv().unwrap();
            timeline.at(self.fails_at);
            resume.send(()).unwrap();
        }
        let ended = self.ended();
        watch.await_cutoff(ended);
        let before = charged(self.pool);
        for (gate, at) in &self.ends {
            if *at > self.fails_at {
                timeline.observe(gate, *at, self.broken == Some(gate));
            }
        }
        timeline.at(ended + 249);
        timeline.still_waiting();
        assert_eq!(charged(self.pool), before, "pending disposal");
        let job = fake.job().expect("ownership records stay");
        assert!(!job.root.join("result.txt").exists());
        assert!(!job.proposal.join("result.txt").exists());
        if self.prefix > 0 {
            // The owner retires the storage in time that this clock does not show. The caller must
            // not need the cutoff for it.
            eventually("retirement before the cutoff", || !job.root.exists());
        }
        timeline.at(ended + 250);
        timeline.await_return();
        self.require_disposal(fake, watch, &before);
    }

    /// Requires the recovery after the public return. Only a proven non-submission frees its slot.
    fn require_disposal(&self, fake: &Fake, watch: Watch, before: &str) {
        let cutoff = Some((self.ended(), self.ended() + 250));
        assert_eq!(watch.cutoff(), cutoff);
        let [_, stdout, stderr] = fake.process();
        assert!(!holds_descriptor(&stdout) && !holds_descriptor(&stderr));
        // The retained slot reaps the same child when its wait stayed outstanding.
        eventually("final reap", || fake.is_reaped());
        assert_eq!(charged(self.pool), before, "charged after the cutoff");
        if self.prefix > 0 {
            let job = fake.job().expect("quarantined ownership");
            assert_eq!(job.state(), ServerState::Closed, "admission is closed");
            assert!(!job.root.exists(), "nothing was published");
            return;
        }
        assert_eq!(watch.lifetime.metadata().unwrap().len(), 0, "no claimant");
        flock(&watch.lifetime, FlockOperation::Unlock).unwrap();
        eventually("one credit", || charged(self.pool) != before);
        eventually("disposal", || fake.is_disposed());
        assert_eq!(watch.cutoff(), cutoff, "recovery changes nothing");
    }
}

fn offset_tick(at: u64) -> Tick {
    Tick::from_ns((ORIGIN + at) * MS)
}

fn at_steps(order: [&'static str; 3], steps: [u64; 3]) -> Vec<(&'static str, u64)> {
    order.into_iter().zip(steps).collect()
}

const STEPS: [u64; 3] = [170, 190, 210];
/// One order for each last observation.
const LAST: [[&str; 3]; 3] = [ORDERS[3], ORDERS[1], ORDERS[0]];

/// Runs `failure` with every way in which one observation supplies no command evidence.
fn require_fallback(route: Route, fixture: &Path, failure: &Failure) {
    let expected = command_failed(failure.fault.detail());
    let require = |label: &str, changed: Failure| {
        let changed = Failure {
            pool: new_pool(),
            ..changed
        };
        let outcome = changed.run(route, fixture.to_path_buf());
        assert_eq!(outcome, expected, "{label} {:?}", changed.ends);
    };
    for order in LAST {
        let ending = |ends| Failure {
            ends,
            ..failure.clone()
        };
        let last_at = |at| ending(at_steps(order, [170, 190, at]));
        require("pending", ending(vec![(order[0], 170), (order[1], 190)]));
        require("at the cutoff", last_at(300));
        require("after the cutoff", last_at(301));
        let broken = Some(order[2]);
        require(
            "broken",
            Failure {
                broken,
                ..last_at(210)
            },
        );
    }
    let succeeded = Failure {
        status: "0",
        ends: at_steps(ORDERS[0], STEPS),
        ..failure.clone()
    };
    require("successful", succeeded);
}

#[test]
fn tmux_first_send_epipe_preserves_command_error_across_deadline() {
    let test = "tmux_first_send_epipe_preserves_command_error_across_deadline";
    let detail = command_failed(PEER_CLOSED_DETAIL);
    on_both_routes(test, "orders", |route, fixture| {
        // All runs share one pool, so a lost credit refuses a later prompt.
        let pool = new_pool();
        for limit in [150, 1_000] {
            for order in ORDERS {
                let mut failure = Failure::new(Fault::PeerClosed, limit, at_steps(order, STEPS));
                failure.pool = pool;
                let outcome = failure.run(route, fixture.clone());
                assert_eq!(outcome, detail, "{order:?} with {limit}");
            }
        }
        approve_with(route, fixture, pool);
    });
    on_both_routes(test, "cutoff", |route, fixture| {
        for limit in [150, 1_000] {
            for order in LAST {
                let ends = at_steps(order, [170, 190, 299]);
                let failure = Failure::new(Fault::PeerClosed, limit, ends);
                let outcome = failure.run(route, fixture.clone());
                assert_eq!(outcome, detail, "{order:?} just in time");
            }
            let failure = Failure::new(Fault::PeerClosed, limit, Vec::new());
            require_fallback(route, &fixture, &failure);
        }
    });
    on_both_routes(test, "status", |route, fixture| {
        for (status, diagnostic, expected) in [
            ("1", "", "'tmux' exited with status 1"),
            ("143", "", "'tmux' exited with status 143"),
            ("1", "timed out\n", "'tmux' exited with status 1: timed out"),
        ] {
            let ends = at_steps(ORDERS[0], STEPS);
            let mut failure = Failure::new(Fault::PeerClosed, 1_000, ends);
            failure.status = status;
            failure.diagnostic = diagnostic;
            let outcome = failure.run(route, fixture.clone());
            assert_eq!(outcome, command_failed(expected), "{status}");
        }
    });
}

#[test]
fn tmux_undispatched_failures_return_both_slots() {
    let test = "tmux::command_tests::tmux_undispatched_failures_return_both_slots";
    let failures = [
        (Fault::Unconnected, 100, UNCONNECTED_DETAIL),
        (Fault::PeerClosed, 120, PEER_CLOSED_DETAIL),
    ];
    for (index, routes) in [ROUTES, [ROUTES[1], ROUTES[0]]].into_iter().enumerate() {
        isolated_in(test, &format!("order_{index}"), |fixture| {
            let pool = new_pool();
            for (route, (fault, exit, detail)) in routes.into_iter().zip(failures) {
                let ends = vec![("exit", exit), ("stdout", 150), ("stderr", 200)];
                let mut failure = Failure::new(fault, 1_000, ends);
                failure.pool = pool;
                let outcome = failure.run(route, fixture.clone());
                assert_eq!(outcome, command_failed(detail), "{route:?} {fault:?}");
            }
            approve_with(routes[0], fixture, pool);
        });
    }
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
    let cancelled = denied("tmux approval prompt cancelled or exited without approval");
    on_both_routes(test, "status", |route, fixture| {
        for (status, expected) in [("1", cancelled.clone()), ("143", timed_out())] {
            let fake = Fake::new(fixture.clone(), CANCELLED_POPUP);
            fake.set("status", status);
            fake.wait.set(WaitGate::HELD);
            let outcome = run(route, &fake, new_pool(), 1_000, |timeline| {
                let watch = Watch::start(&fake);
                finish_job(&fake, b"denied\n");
                fake.await_unreaped_exit();
                timeline.at(STEPS[0]);
                fake.wait.set(WaitGate::OPEN);
                // The unsuccessful exit is the first terminal event.
                watch.await_cutoff(STEPS[0]);
                timeline.observe("stdout", STEPS[1], false);
                timeline.observe("stderr", STEPS[2], false);
            });
            assert_eq!(outcome, expected, "{status}");
            let stamps = STEPS.map(|at| Some(offset_tick(at)));
            assert_eq!(STAMPS.take(), stamps, "as in the failed submission");
            assert!(fake.is_disposed(), "a finished job returns its files");
        }
        // The same silent exits before the program was sent are failures of the client.
        for (status, detail) in [
            ("1", "'tmux' exited with status 1"),
            ("143", "'tmux' exited with status 143"),
        ] {
            let ends = vec![("exit", 100), ("stdout", 190), ("stderr", 210)];
            let mut failure = Failure::new(Fault::Unconnected, 1_000, ends);
            (failure.status, failure.diagnostic) = (status, "");
            assert_eq!(failure.run(route, fixture.clone()), command_failed(detail));
        }
    });
}

/// Runner of an embedding program in front of the system runner. It forwards everything except what
/// `popup` answers itself.
struct Wrapper {
    popup: OwnPopup,
    /// Set once the popup was asked for.
    asked: AtomicBool,
}

type OwnPopup = fn(&[&str], Duration) -> BoundedCommandOutcome;

impl CommandRunner for Wrapper {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        _stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        panic!("unexpected unbounded run of {program} {args:?}");
    }
}

impl BoundedCommandRunner for Wrapper {
    fn run_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> BoundedCommandOutcome {
        assert_eq!(program, "tmux");
        if args[0] == "display-popup" {
            self.asked.store(true, Ordering::SeqCst);
            (self.popup)(args, timeout)
        } else {
            SystemCommandRunner.run_bounded(program, args, timeout)
        }
    }
}

/// The wrapper created a popup of its own and then lost it.
fn lose_own_popup(_: &[&str], _: Duration) -> BoundedCommandOutcome {
    BoundedCommandOutcome::Completed(Err(AnchorError::CommandIo {
        program: "tmux".to_string(),
        detail: "fixture lost its popup".to_string(),
    }))
}

fn expire_own_popup(_: &[&str], _: Duration) -> BoundedCommandOutcome {
    BoundedCommandOutcome::TimedOut
}

/// Nobody outside the wrapper knows what it did before it forwarded the popup.
fn forward_popup(args: &[&str], timeout: Duration) -> BoundedCommandOutcome {
    SystemCommandRunner.run_bounded("tmux", args, timeout)
}

#[test]
fn tmux_wrapped_system_runner_keeps_its_possible_jobs() {
    let test = "tmux::command_tests::tmux_wrapped_system_runner_keeps_its_possible_jobs";
    let cases: [(&str, OwnPopup, &str, usize, Verdict); 4] = [
        (
            "error",
            lose_own_popup,
            HEALTHY,
            0,
            command_failed("failed to run 'tmux': fixture lost its popup"),
        ),
        ("timeout", expire_own_popup, HEALTHY, 0, timed_out()),
        (
            "forwarded",
            forward_popup,
            REFUSED,
            1,
            command_failed(UNCONNECTED_DETAIL),
        ),
        (
            "forwarded_program",
            forward_popup,
            REFUSED_PROGRAM,
            1,
            command_failed("'tmux' terminated by signal: fixture: submission connection failed"),
        ),
    ];
    for (label, popup, script, submissions, expected) in cases {
        isolated_in(test, label, |fixture| {
            let (pool, popup_bin) = (new_pool(), "/fixture/handfest-approver");
            for route in ROUTES {
                let fake = Fake::new(fixture.clone(), script);
                fake.set("diagnostic", UNCONNECTED_TEXT);
                let asked = AtomicBool::new(false);
                let runner = Wrapper { popup, asked };
                let drive = |timeline: &Timeline<'_>| {
                    // The clock stands still for the discovery and for the client.
                    eventually("popup", || runner.asked.load(Ordering::SeqCst));
                    timeline.await_client_ends(submissions);
                    timeline.pass_from(1);
                };
                let outcome = run_as(&runner, route, &fake, pool, 10_000, popup_bin, drive);
                assert_eq!(outcome, expected, "{route:?}");
                // The native discovery ran, so the attempt had a client of its own.
                assert_eq!(fake.calls("discovery"), 1);
                assert_eq!(fake.calls("submission"), submissions);
            }
            assert_eq!(free_slots(pool), 0, "both possible jobs stay charged");
            let fake = Fake::new(fixture, HEALTHY);
            let refused = run(Route::Explicit, &fake, pool, 10_000, |_| {});
            let exhausted =
                "tmux server reservation capacity exhausted: two popups are open or could not be \
                confirmed closed; if none is open, restart this process"
                    .to_string();
            assert_eq!(refused, Err(PromptError::Io(exhausted)));
            assert_eq!(fake.calls("submission"), 0);
        });
    }
}

/// Replaces the sender of the calling thread until the guard is gone.
struct Sending;

impl Sending {
    fn with(send: impl FnMut(&OwnedFd, &[u8]) -> io::Result<usize> + 'static) -> Self {
        SENDER.set(Some(Box::new(send) as SendStep));
        Self
    }
}

impl Drop for Sending {
    fn drop(&mut self) {
        SENDER.set(None);
    }
}

#[test]
fn tmux_expiry_preserves_timeout_through_failed_cli_completion() {
    let test = "tmux_expiry_preserves_timeout_through_failed_cli_completion";
    on_both_routes(test, "at_deadline", |route, fixture| {
        // The same client fails in time first.
        let in_time = vec![("exit", 100), ("stdout", 190), ("stderr", 210)];
        let outcome = Failure::new(Fault::Unconnected, 1_000, in_time).run(route, fixture.clone());
        assert_eq!(outcome, command_failed(UNCONNECTED_DETAIL));
        for fault in [Fault::Unconnected, Fault::PeerClosed] {
            for (fails_at, ends) in [
                (150, at_steps(ORDERS[0], STEPS)),
                (151, at_steps(ORDERS[5], STEPS)),
                (150, vec![("stdout", 170), ("stderr", 190)]),
                (150, vec![("exit", 170), ("stdout", 190)]),
                (150, vec![("exit", 170), ("stderr", 190)]),
            ] {
                let mut failure = Failure::new(fault, 150, ends);
                failure.fails_at = fails_at;
                let outcome = failure.run(route, fixture.clone());
                assert_eq!(outcome, timed_out(), "{fault:?} {:?}", failure.ends);
            }
        }
    });
    on_both_routes(test, "live_client", |route, fixture| {
        let fake = Fake::new(fixture, HEALTHY);
        fake.set("hold-ready", "");
        let pool = new_pool();
        let outcome = run(route, &fake, pool, 150, |timeline| {
            let watch = Watch::start(&fake);
            timeline.at(150);
            watch.await_cutoff(150);
            // Expiry terminates the client itself at once.
            eventually("termination", || fake.is_reaped());
            timeline.await_return();
            assert_eq!(charged(pool), "ServerPool(0)", "nothing was submitted");
        });
        assert_eq!(outcome, timed_out());
        assert_eq!(fake.read("program"), "");
    });
}

/// Connected list in which only a peer of the selected client is still eligible.
fn ineligible_list() -> String {
    let peer = "0\t0\t99\t4001\t1700000000\t4009\t1700000009\t/dev/pts/9\n";
    format!("{peer}{}", client_with(1, "1"))
}

#[test]
fn tmux_failed_submission_terminates_a_live_client_at_once() {
    let test = "tmux_failed_submission_terminates_a_live_client_at_once";
    let refused = ineligible_list();
    on_both_routes(test, "alive", |route, fixture| {
        for (connected, diagnostic, expected) in [
            (CLIENT, "", "'tmux' terminated by signal"),
            (CLIENT, "kept\n", "'tmux' terminated by signal: kept"),
            (&refused, "", NO_CLIENT),
            (&refused, "kept\n", "'tmux' terminated by signal: kept"),
        ] {
            let fake = Fake::new(fixture.clone(), ALIVE);
            fake.set("connected", connected);
            fake.set("diagnostic", diagnostic);
            let pool = new_pool();
            let outcome = run(route, &fake, pool, 1_000, |timeline| {
                let watch = Watch::start(&fake).hold_disposal();
                timeline.at(100);
                fake.round.request();
                fake.release("ready");
                watch.await_cutoff(100);
                // The clock stands still, so no cutoff can have ended the client. The held round
                // then observes both ends together with the wait.
                fake.round.await_parked();
                fake.await_unreaped_exit();
                fake.round.resume();
                eventually("termination", || fake.is_reaped());
                timeline.await_stamp();
                timeline.still_waiting();
                timeline.at(350);
                timeline.await_return();
                drop(watch);
                eventually("one credit", || charged(pool) == "ServerPool(0)");
            });
            assert_eq!(outcome, command_failed(expected));
            assert_eq!(fake.read("program"), "");
        }
    });
    // A client that is already gone keeps its own clean status.
    on_both_routes(test, "gone", |route, fixture| {
        let fake = Fake::new(fixture, PEER_CLOSED);
        fake.set("connected", &refused);
        fake.set("status", "0");
        fake.wait.set(WaitGate::HELD);
        let outcome = run(route, &fake, new_pool(), 1_000, |timeline| {
            let watch = Watch::start(&fake).hold_disposal();
            fake.await_unreaped_exit();
            timeline.at(100);
            fake.release("ready");
            watch.await_cutoff(100);
            for (gate, at) in at_steps(ORDERS[0], STEPS) {
                timeline.observe(gate, at, false);
            }
            timeline.at(350);
        });
        assert_eq!(outcome, command_failed(NO_CLIENT));
        assert_eq!(STAMPS.take(), STEPS.map(|at| Some(offset_tick(at))));
        assert_eq!((fake.calls("discovery"), fake.calls("submission")), (1, 1));
        assert_eq!(fake.read("program"), "");
    });
}

#[test]
fn tmux_strict_prefix_epipe_preserves_command_error_and_quarantine() {
    let test = "tmux_strict_prefix_epipe_preserves_command_error_and_quarantine";
    for (index, routes) in [ROUTES, [ROUTES[1], ROUTES[0]]].into_iter().enumerate() {
        let test = format!("tmux::command_tests::{test}");
        isolated_in(&test, &format!("order_{index}"), |fixture| {
            for order in ORDERS {
                let pool = new_pool();
                for route in routes {
                    let mut failure = Failure::new(Fault::PeerClosed, 150, at_steps(order, STEPS));
                    failure.prefix = 8;
                    failure.pool = pool;
                    let outcome = failure.run(route, fixture.clone());
                    assert_eq!(outcome, command_failed(PEER_CLOSED_DETAIL), "{order:?}");
                }
                assert_eq!(charged(pool), "ServerPool(2)");
                let fake = Fake::new(fixture.clone(), HEALTHY);
                let third = run(routes[0], &fake, pool, 10_000, |_| {});
                let exhausted = "tmux server reservation capacity exhausted: two popups are open or could not be \
                    confirmed closed; if none is open, restart this process".to_string();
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
    mut script: impl FnMut(usize, &OwnedFd, &[u8]) -> io::Result<usize> + 'static,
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
            return send_real(socket, &bytes[..prefix]);
        }
        let result = match event {
            AtDeadline::Retry(errno) => Err(errno.into()),
            AtDeadline::Prefix => send_real(socket, &bytes[..8]),
            AtDeadline::Whole => {
                let sent = send_real(socket, bytes);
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
            return Err(errno.into());
        }
        let slice = if index < retry {
            &bytes[..prefix]
        } else {
            bytes
        };
        let sent = send_real(socket, slice)?;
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
}

#[test]
fn tmux_terminal_send_failures_keep_their_own_cause() {
    let test = "tmux_terminal_send_failures_keep_their_own_cause";
    // The bound of a process covers one check of one row only.
    let checks = [require_command_detail, require_fallback, require_expiry];
    let matrix = |label: &str, fault| {
        for (prefix, limit) in [(0, 150), (0, 1_000), (8, 150), (8, 1_000)] {
            for (at, check) in checks.iter().enumerate() {
                let label = format!("{label}_{prefix}_{limit}_{at}");
                on_both_routes(test, &label, |route, fixture| {
                    let mut failure = Failure::new(fault, limit, at_steps(ORDERS[0], STEPS));
                    failure.prefix = prefix;
                    check(route, &fixture, &failure);
                });
            }
        }
    };
    // Every cause has its own processes, so they can run side by side.
    std::thread::scope(|scope| {
        for (label, fault) in [
            ("zero_progress", Fault::ZeroProgress),
            ("errno_5", Fault::Code(5)),
            ("errno_104", Fault::Code(104)),
            ("uncoded", Fault::Uncoded),
            ("epipe", Fault::PeerClosed),
        ] {
            scope.spawn(move || matrix(label, fault));
        }
    });
}

/// Complete evidence of an unsuccessful client replaces the transport detail.
fn require_command_detail(route: Route, fixture: &Path, failure: &Failure) {
    for (diagnostic, detail) in [
        (PEER_CLOSED_TEXT, PEER_CLOSED_DETAIL),
        ("", "'tmux' exited with status 1"),
    ] {
        let failure = Failure {
            diagnostic,
            pool: new_pool(),
            ..failure.clone()
        };
        let outcome = failure.run(route, fixture.to_path_buf());
        assert_eq!(outcome, command_failed(detail), "{:?}", failure.fault);
    }
}

/// The same failure at or after the deadline stays the original timeout.
fn require_expiry(route: Route, fixture: &Path, failure: &Failure) {
    let limit = failure.limit;
    for fails_at in [limit, limit + 1] {
        let expired = Failure {
            fails_at,
            ends: at_steps(ORDERS[0], [limit + 20, limit + 40, limit + 60]),
            pool: new_pool(),
            ..failure.clone()
        };
        let outcome = expired.run(route, fixture.to_path_buf());
        assert_eq!(outcome, timed_out(), "{:?} at {fails_at}", failure.fault);
    }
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
        let runner = SystemCommandRunner;
        let outcome = run_as(&runner, route, &fake, new_pool(), 10_000, popup_bin, drive);
        assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
        let argv = fake.read("argv");
        let argv: Vec<&str> = argv.trim_end_matches('\0').split('\0').collect();
        let tag = argv[4].strip_suffix("-hello-#{version}").unwrap();
        assert_eq!(argv, submission_args(tag).unwrap());
        assert_eq!(argv[0], "-N", "the client never starts a server");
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
        let mut foreign = lines.clone();
        foreign[index] = "t-foreign\n";
        for altered in [missing, repeated, foreign] {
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

/// Prints a complete transcript at once and never reads its program.
const UNREAD: &str = r#"
{
    mark "hello-$(cat "$D/version")"
    cat "$D/connected"
    mark ready
    mark "start-$(cat "$D/start")"
    mark "returned-$(cat "$D/returned")"
    mark done
    mark closed
} > "$D/whole"
cat "$D/whole"
"#;

/// Waits until the client is gone and the runner saw both stream ends, but not its status.
fn await_drained_exit(fake: &Fake) {
    fake.await_unreaped_exit();
    let [_, stdout, stderr] = fake.process();
    let is_drained = || !holds_descriptor(&stdout) && !holds_descriptor(&stderr);
    eventually("both stream ends", is_drained);
}

#[test]
fn tmux_success_needs_its_program_status_and_time() {
    let test = "tmux_success_needs_its_program_status_and_time";
    let failed = |detail: &str| command_failed(&format!("failed to run 'tmux': {detail}"));
    on_both_routes(test, "unread_program", |route, fixture| {
        let (fake, pool) = (Fake::new(fixture, UNREAD), new_pool());
        fake.wait.set(WaitGate::HELD);
        let outcome = run(route, &fake, pool, 10_000, |_| {
            await_drained_exit(&fake);
            let job = fake.job().expect("one attempt");
            eventually("admission", || job.is_state(ServerState::Admitted));
            fake.wait.set(WaitGate::OPEN);
        });
        let detail = "popup client ended with an incomplete transcript";
        assert_eq!(outcome, failed(detail));
        eventually("returned slot", || charged(pool) == "ServerPool(0)");
    });
    on_both_routes(test, "no_admission", |route, fixture| {
        // The client reports a complete popup whose admission is still outstanding.
        let (fake, pool) = (Fake::new(fixture, HEALTHY), new_pool());
        fake.set("hold-ready", "");
        let outcome = run(route, &fake, pool, 10_000, |timeline| {
            let watch = Watch::start(&fake);
            let record = fake.job().expect("one attempt").open(STATE_FILE);
            let contended = StateLock::try_acquire(&record).unwrap();
            fake.release("ready");
            eventually("start", || fake.has("started"));
            fake.release("job");
            watch.await_cutoff(0);
            assert_eq!(contended.state(), Some(ServerState::Waiting));
            drop(contended);
            timeline.pass_from(1);
        });
        let detail = "popup client ended with an incomplete transcript";
        assert_eq!(outcome, failed(detail));
    });
    on_both_routes(test, "unobserved_status", |route, fixture| {
        let fake = Fake::new(fixture, HEALTHY);
        fake.wait.set(WaitGate::HELD);
        let outcome = run(route, &fake, new_pool(), 10_000, |_| {
            finish_job(&fake, b"approved\n");
            await_drained_exit(&fake);
            fake.wait.set(WaitGate::BROKEN);
        });
        assert_eq!(outcome, failed("popup client output could not be captured"));
    });
    on_both_routes(test, "expiry_at_the_wait", |route, fixture| {
        let fake = Fake::new(fixture, HEALTHY);
        // The last observation of a complete success is taken exactly at the deadline.
        let last = Arc::new(OnceLock::<Clock>::new());
        let (due, admitted) = (Arc::clone(&last), Arc::clone(&fake.wait.1));
        WAITER.set(Some(Box::new(move || {
            admitted.store(ADMITTED.get(), Ordering::SeqCst);
            if let Some(clock) = due.get() {
                clock.advance_to((ORIGIN + 10_000) * MS);
            }
            Ok(due.get().is_some())
        })));
        let outcome = run(route, &fake, new_pool(), 10_000, |timeline| {
            finish_job(&fake, b"approved\n");
            await_drained_exit(&fake);
            last.set(timeline.clock.clone()).unwrap();
        });
        assert_eq!(outcome, timed_out());
    });
}

#[test]
fn tmux_client_that_never_starts_keeps_its_own_cause() {
    let test = "tmux_client_that_never_starts_keeps_its_own_cause";
    on_both_routes(test, "launch", |route, fixture| {
        let (fake, pool) = (Fake::new(fixture, HEALTHY), new_pool());
        // The discovery removes the only `tmux` of this command path.
        for tool in ["cat", "rm"] {
            let own = fake.directory.join(tool);
            std::os::unix::fs::symlink(Path::new("/bin").join(tool), own).unwrap();
        }
        std::env::set_var("PATH", &fake.directory);
        let vanishing = "#!/bin/sh\nD=${0%/*}\nrm \"$D/tmux\"\ncat \"$D/discovered\"\n";
        fake.set("tmux", vanishing);
        let outcome = run(route, &fake, pool, 10_000, |_| {});
        let detail = format!("failed to run 'tmux': {}", io::Error::from(Errno::NOENT));
        assert_eq!(outcome, command_failed(&detail));
        eventually("returned slot", || charged(pool) == "ServerPool(0)");
        assert!(fake.is_disposed());
    });
    isolated_in(&format!("tmux::command_tests::{test}"), "late", |fixture| {
        let fake = Fake::new(fixture, HEALTHY);
        let clock = Clock::controlled(ORIGIN, false);
        let limit = Tick::from_ns((ORIGIN + 100) * MS);
        let attempt = Rc::new(Attempt::begin(&clock, limit).unwrap());
        let binding = parse_native_clients(CLIENT.as_bytes()).unwrap().remove(0);
        let scope = Rc::new(Scope::popup(&attempt, Some(binding.binding)));
        clock.advance_to(limit.ns());
        let args = ["display-popup", "--timeout-ms", "1"];
        let submit = || SystemCommandRunner.run_bounded("tmux", &args, Duration::from_secs(1));
        let outcome = scope.enter(submit);
        assert!(matches!(outcome, BoundedCommandOutcome::Completed(Err(_))));
        assert_eq!(attempt.conclude(), timed_out());
        assert_eq!(fake.calls("submission"), 0);
    });
}

#[test]
fn tmux_scope_keeps_ordinary_commands_and_failed_discovery() {
    let test = "tmux_scope_keeps_ordinary_commands_and_failed_discovery";
    let clock = Clock::default();
    let limit = clock.now().plus(Duration::from_secs(20)).unwrap();
    let scope = Rc::new(Scope::discovery(&clock, limit));
    let format = crate::tmux::TMUX_LIST_CLIENTS_FORMAT;
    for args in [["list-clients", "-F", format], ["other", "-F", format]] {
        let run = || SystemCommandRunner.run_bounded("echo", &args, Duration::from_secs(20));
        let BoundedCommandOutcome::Completed(Ok(output)) = scope.enter(run) else {
            panic!("{args:?} did not run");
        };
        let printed = String::from_utf8(output.stdout).unwrap();
        assert_eq!(printed, format!("{}\n", args.join(" ")));
    }
    isolated_in(
        &format!("tmux::command_tests::{test}"),
        "failed",
        |fixture| {
            let fake = Fake::new(fixture, HEALTHY);
            fake.set("tmux", "#!/bin/sh\necho 'no server' >&2\nexit 3\n");
            let outcome = run(Route::Explicit, &fake, new_pool(), 10_000, |_| {});
            assert_eq!(
                outcome,
                command_failed("'tmux' exited with status 3: no server")
            );
            assert_eq!(fake.calls("submission"), 0);
        },
    );
}

//! Ordinary command cases under one absolute deadline. They compile and run on every host.

use std::cell::RefCell;
use std::io::{self, Read};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use handfest_anchors::{AnchorError, CommandOutput};

use super::{CapturePipes, OrdinaryCommand};
use crate::tmux::tmux_command::BoundedCommandOutcome;
use crate::tmux::tmux_deadline::{Clock, Tick};
use crate::tmux::tmux_launch::{Launch, OwnedChild, Spawned, Taken, Waitable};

const MS: u64 = 1_000_000;
const ORIGIN: u64 = 1_000;
/// Budget of every case in milliseconds.
const BUDGET: u64 = 800;
const NEVER: u64 = u64::MAX;

#[cfg(unix)]
fn succeeded() -> ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    ExitStatus::from_raw(0)
}

#[cfg(not(unix))]
fn succeeded() -> ExitStatus {
    use std::os::windows::process::ExitStatusExt;
    ExitStatus::from_raw(0)
}

/// Event of a scripted child that happens at an offset of the controlled clock.
#[derive(Clone)]
struct Event {
    clock: Clock,
    at: u64,
    /// Ends every wait, so that no fixture thread outlives its case.
    released: Arc<AtomicBool>,
}

impl Event {
    fn has_happened(&self) -> bool {
        let reached = self.at != NEVER && !self.clock.now().is_before(tick(self.at));
        reached || self.released.load(Ordering::SeqCst)
    }
}

fn tick(offset: u64) -> Tick {
    Tick::from_ns((ORIGIN + offset) * MS)
}

struct Child {
    exits: Event,
    is_terminated: Arc<AtomicBool>,
    reaps: Arc<AtomicU64>,
}

impl Waitable for Child {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.exits.has_happened() || self.is_terminated.load(Ordering::SeqCst) {
            self.reaps.fetch_add(1, Ordering::SeqCst);
            return Ok(Some(succeeded()));
        }
        Ok(None)
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.is_terminated.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// Stream that delivers its bytes at once and ends with its event.
struct Stream {
    bytes: &'static [u8],
    ends: Event,
    closed: Arc<AtomicBool>,
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.bytes.is_empty() {
            return self.bytes.read(buffer);
        }
        while !self.ends.has_happened() {
            std::thread::sleep(Duration::from_micros(100));
        }
        Ok(0)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// Offsets at which the process is returned, exits and ends both streams.
#[derive(Debug, Clone, Copy)]
struct Script {
    launch: u64,
    exit: u64,
    stdout: u64,
    stderr: u64,
}

const PROMPT: Script = Script {
    launch: 0,
    exit: 0,
    stdout: 0,
    stderr: 0,
};

/// What remained after the caller returned.
struct Trace {
    outcome: BoundedCommandOutcome,
    /// Offset of the clock when the caller returned.
    returned: u64,
    is_terminated: bool,
}

fn eventually(what: &str, condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < Duration::from_secs(20), "{what}");
        std::thread::sleep(Duration::from_micros(200));
    }
}

const CALLER: &str = "fixture-caller";
/// Threads of one run that sample the clock, by the names under which they are started.
const THREADS: [&str; 4] = [
    CALLER,
    "handfest-launch",
    "handfest-stdout",
    "handfest-stderr",
];

/// Marks the end of the capture thread that holds it.
struct Ending(Arc<AtomicBool>);

impl Drop for Ending {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

thread_local! {
    static ENDING: RefCell<Option<Ending>> = const { RefCell::new(None) };
}

/// What the threads of one run have done so far.
#[derive(Default)]
struct Progress {
    /// Samples that each thread has begun. The next one of a thread shows that this was taken.
    begun: [AtomicU64; 4],
    is_handed_over: AtomicBool,
    /// A capture thread ends directly after it has sent its stamped result.
    ended: [Arc<AtomicBool>; 2],
}

impl Progress {
    fn count(&self, name: &str) {
        let Some(thread) = THREADS.iter().position(|&known| known == name) else {
            return;
        };
        if let Some(stream) = thread.checked_sub(2) {
            ENDING.with_borrow_mut(|ending| {
                ending.get_or_insert_with(|| Ending(Arc::clone(&self.ended[stream])));
            });
        }
        self.begun[thread].fetch_add(1, Ordering::SeqCst);
    }

    /// Waits until every waiting thread has sampled the step at `offset` and whatever happens at
    /// it has been recorded, or until the caller is back.
    fn settle(&self, script: Script, offset: u64, caller: &JoinHandle<()>) {
        let seen = [0, 1, 2, 3].map(|thread: usize| self.begun[thread].load(Ordering::SeqCst));
        let has_sampled =
            |thread: usize| self.begun[thread].load(Ordering::SeqCst) >= seen[thread] + 2;
        // An event that never comes is waited for without the clock.
        let still_waits =
            |thread: usize, at: u64| offset < at && (at == NEVER || has_sampled(thread));
        let is_captured = |stream: usize, ends: u64| {
            still_waits(2 + stream, ends) || self.ended[stream].load(Ordering::SeqCst)
        };
        eventually("samples of every waiting thread", || {
            let are_seen = if self.is_handed_over.load(Ordering::SeqCst) {
                is_captured(0, script.stdout) && is_captured(1, script.stderr)
            } else {
                still_waits(1, script.launch)
            };
            (has_sampled(0) && are_seen) || caller.is_finished()
        });
    }
}

/// Runs `script` on a clock that advances by one millisecond at a time.
fn run(script: Script) -> Trace {
    let source = Clock::controlled(ORIGIN, false);
    let progress = Arc::new(Progress::default());
    let counting = Arc::clone(&progress);
    let clock = source.watched(move |name| counting.count(name));
    let released = Arc::new(AtomicBool::new(false));
    let event = |at| Event {
        clock: clock.clone(),
        at,
        released: Arc::clone(&released),
    };
    let (is_terminated, reaps) = (Arc::new(AtomicBool::new(false)), Arc::default());
    let closed = [(); 2].map(|()| Arc::new(AtomicBool::new(false)));
    let child = Child {
        exits: event(script.exit),
        is_terminated: Arc::clone(&is_terminated),
        reaps: Arc::clone(&reaps),
    };
    let stream = |bytes, at, index: usize| Stream {
        bytes,
        ends: event(at),
        closed: Arc::clone(&closed[index]),
    };
    let (stdout, stderr) = (
        stream(b"out", script.stdout, 0),
        stream(b"err", script.stderr, 1),
    );
    let (spawned, launch) = (Arc::new(AtomicBool::new(false)), event(script.launch));
    let was_spawned = Arc::clone(&spawned);
    let handed_over = Arc::clone(&progress);
    let command = OrdinaryCommand {
        program: "fixture",
        clock: clock.clone(),
        deadline: tick(BUDGET),
        spawn: Box::new(move || {
            was_spawned.store(true, Ordering::SeqCst);
            while !launch.has_happened() {
                std::thread::sleep(Duration::from_micros(100));
            }
            let pipes: CapturePipes = (Box::new(stdout), Box::new(stderr));
            handed_over.is_handed_over.store(true, Ordering::SeqCst);
            Ok(Spawned {
                child: Box::new(child),
                pipes,
            })
        }),
    };
    let (done, finished) = mpsc::channel();
    let runner = std::thread::Builder::new()
        .name(CALLER.to_string())
        .spawn(move || drop(done.send(command.run())))
        .unwrap();
    eventually("the slot starts the process", || {
        spawned.load(Ordering::SeqCst)
    });
    let mut offset = 0;
    let outcome = loop {
        progress.settle(script, offset, &runner);
        if runner.is_finished() {
            break finished.recv().expect("outcome of the caller");
        }
        offset += 1;
        assert!(offset < 5 * BUDGET, "the caller never returned");
        source.set_ns((ORIGIN + offset) * MS);
    };
    runner.join().unwrap();
    let was_terminated = is_terminated.load(Ordering::SeqCst);
    // The retained owners finish on their own once the operations really return.
    released.store(true, Ordering::SeqCst);
    let is_closed = || closed.iter().all(|closed| closed.load(Ordering::SeqCst));
    eventually("both captures close", is_closed);
    eventually("one reap", || reaps.load(Ordering::SeqCst) == 1);
    Trace {
        outcome,
        returned: offset,
        is_terminated: was_terminated,
    }
}

fn require_output(trace: &Trace, script: Script) {
    let BoundedCommandOutcome::Completed(Ok(CommandOutput { stdout, stderr })) = &trace.outcome
    else {
        panic!("{script:?} gave {:?}", trace.outcome);
    };
    assert_eq!((&stdout[..], &stderr[..]), (&b"out"[..], &b"err"[..]));
    assert!(!trace.is_terminated);
}

/// Requires a timeout that the caller returned within a small step after its deadline.
fn require_timeout(trace: &Trace, script: Script) {
    assert!(
        matches!(trace.outcome, BoundedCommandOutcome::TimedOut),
        "{script:?} gave {:?}",
        trace.outcome
    );
    let window = BUDGET..BUDGET + 25;
    assert!(window.contains(&trace.returned), "{}", trace.returned);
}

#[test]
fn tmux_command_observations_share_absolute_cutoffs() {
    // late_handle: a slow process creation spends the same budget as everything after it.
    let late = |launch, last| Script {
        launch,
        exit: launch,
        stdout: launch,
        stderr: last,
    };
    for launch in [550, 600] {
        require_output(&run(late(launch, launch + 100)), late(launch, launch + 100));
        require_timeout(&run(late(launch, 950)), late(launch, 950));
    }
    let blocked = Script {
        launch: NEVER,
        exit: NEVER,
        ..PROMPT
    };
    require_timeout(&run(blocked), blocked);
    // held_child: a living child is terminated and reaped once.
    for exit in [950, NEVER] {
        let held = Script { exit, ..PROMPT };
        let trace = run(held);
        require_timeout(&trace, held);
        assert!(trace.is_terminated);
    }
    // held_eof: the second stream gets no fresh wait after the first one.
    let staggered = |stdout, stderr| Script {
        exit: 100,
        stdout,
        stderr,
        ..PROMPT
    };
    for (first, last) in [(425, 605), (425, 950), (425, NEVER)] {
        for script in [staggered(first, last), staggered(last, first)] {
            let trace = run(script);
            if last < BUDGET {
                require_output(&trace, script);
            } else {
                require_timeout(&trace, script);
            }
        }
    }
}

/// Runs a command whose wait and both ends are observed at the origin, and moves the clock to `now`
/// with the final selection. Also returns how many samples the caller took after the last wait.
fn select_at(now: u64) -> (BoundedCommandOutcome, u64) {
    let source = Clock::controlled(ORIGIN, false);
    let [reaps, captured, samples] = [(); 3].map(|()| Arc::new(AtomicU64::new(0)));
    let caller = std::thread::current().id();
    let (clock, reaped, taken) = (source.clone(), Arc::clone(&reaps), Arc::clone(&samples));
    let watched = source.watched(move |thread| {
        if std::thread::current().id() != caller {
            captured.fetch_add(
                u64::from(thread.starts_with("handfest-std")),
                Ordering::SeqCst,
            );
        } else if reaped.load(Ordering::SeqCst) > 0 {
            if taken.fetch_add(1, Ordering::SeqCst) == 0 {
                // This sample stamps the wait. It is held until both replies are on their way.
                eventually("both ends", || captured.load(Ordering::SeqCst) == 2);
                std::thread::sleep(Duration::from_millis(20));
            } else {
                clock.set_ns(now);
            }
        }
    });
    let event = Event {
        clock: source,
        at: 0,
        released: Arc::new(AtomicBool::new(true)),
    };
    let stream = |bytes| Stream {
        bytes,
        ends: event.clone(),
        closed: Arc::default(),
    };
    let pipes: CapturePipes = (Box::new(stream(b"out")), Box::new(stream(b"err")));
    let child = Child {
        exits: event.clone(),
        is_terminated: Arc::default(),
        reaps,
    };
    let outcome = OrdinaryCommand {
        program: "fixture",
        clock: watched,
        deadline: tick(BUDGET),
        spawn: Box::new(move || {
            Ok(Spawned {
                child: Box::new(child),
                pipes,
            })
        }),
    }
    .run();
    (outcome, samples.load(Ordering::SeqCst))
}

#[test]
fn tmux_command_selects_its_outcome_strictly_before_the_deadline() {
    let deadline = (ORIGIN + BUDGET) * MS;
    for (now, is_timely) in [
        (deadline - MS, true),
        (deadline - 1, true),
        (deadline, false),
        (deadline + MS, false),
    ] {
        // A reply that is still on its way costs another sample inside a wait. Such a trial never
        // reached the selection with complete evidence and says nothing.
        let outcome = loop {
            match select_at(now) {
                (outcome, 2) => break outcome,
                (_, samples) => assert!(samples > 2, "the clock was never moved"),
            }
        };
        match outcome {
            BoundedCommandOutcome::Completed(Ok(output)) if is_timely => {
                assert_eq!(
                    (&output.stdout[..], &output.stderr[..]),
                    (&b"out"[..], &b"err"[..])
                );
            }
            BoundedCommandOutcome::TimedOut if !is_timely => {}
            other => panic!("{now}: selected {other:?}"),
        }
    }
}

#[test]
fn tmux_command_reports_a_failed_launch_with_its_cause() {
    let clock = Clock::controlled(ORIGIN, false);
    let outcome = OrdinaryCommand {
        program: "fixture",
        clock,
        deadline: tick(BUDGET),
        spawn: Box::new(|| Err(io::Error::other("no process"))),
    }
    .run();
    let BoundedCommandOutcome::Completed(Err(AnchorError::CommandIo { program, detail })) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert_eq!(
        (program.as_str(), detail.as_str()),
        ("fixture", "no process")
    );
}

/// Result of an ordinary command with the given child and standard output.
fn run_with(child: Unobserved, stdout: impl Read + Send + 'static) -> String {
    let pipes: CapturePipes = (Box::new(stdout), Box::new(io::empty()));
    let clock = Clock::default();
    let outcome = OrdinaryCommand {
        program: "fixture",
        deadline: clock.now().plus(Duration::from_secs(20)).unwrap(),
        clock,
        spawn: Box::new(move || {
            Ok(Spawned {
                child: Box::new(child),
                pipes,
            })
        }),
    }
    .run();
    match outcome {
        BoundedCommandOutcome::Completed(Ok(output)) => format!("{} bytes", output.stdout.len()),
        BoundedCommandOutcome::Completed(Err(AnchorError::CommandIo { detail, .. })) => detail,
        outcome => panic!("{outcome:?}"),
    }
}

/// Child that reports `failures` wait errors with `code` before its status.
#[derive(Clone, Default)]
struct Unobserved {
    failures: u64,
    code: i32,
    terminations: Arc<AtomicU64>,
}

impl Waitable for Unobserved {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.failures == 0 {
            return Ok(Some(succeeded()));
        }
        self.failures -= 1;
        Err(io::Error::from_raw_os_error(self.code))
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.terminations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn tmux_command_reports_a_failed_capture_or_wait() {
    struct Panicking;
    impl Read for Panicking {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("fixture panic")
        }
    }
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("fixture read"))
        }
    }
    let exited = Unobserved::default;
    let zeros = |length| io::repeat(0).take(length);
    let maximum = 1024 * 1024;
    assert_eq!(run_with(exited(), zeros(maximum)), "1048576 bytes");
    let exceeded = "subprocess output exceeded maximum size of 1048576 bytes";
    assert_eq!(run_with(exited(), zeros(maximum + 1)), exceeded);
    assert_eq!(run_with(exited(), Failing), "fixture read");
    assert_eq!(
        run_with(exited(), Panicking),
        "subprocess stdout reader panicked"
    );

    let unobserved = Unobserved {
        failures: 2,
        code: 5,
        ..exited()
    };
    let detail = io::Error::from_raw_os_error(5).to_string();
    assert_eq!(run_with(unobserved.clone(), io::empty()), detail);
    assert_eq!(unobserved.terminations.load(Ordering::SeqCst), 1);
}

#[test]
fn tmux_launch_hands_its_child_over_once() {
    let clock = Clock::default();
    let limit = clock.now().plus(Duration::from_secs(20)).unwrap();
    let child = Unobserved::default();
    let offered = child.clone();
    let spawn = move || {
        let child = Box::new(offered) as _;
        Ok(Spawned { child, pipes: () })
    };
    let launch = Launch::start(&clock, limit, spawn).unwrap();
    let Taken::Child(mut owned, ()) = launch.take(&clock, limit) else {
        panic!("no child");
    };
    assert!(matches!(launch.take(&clock, limit), Taken::Expired));
    let status = |owned: &mut OwnedChild<()>| owned.poll_status(&clock).admit(limit).unwrap();
    assert_eq!(status(&mut owned).unwrap(), Some(succeeded()));
    // A reaped process is neither observed nor signalled again.
    let repeated = status(&mut owned).unwrap_err().to_string();
    assert_eq!(repeated, "child status was already observed");
    owned.terminate();
    assert_eq!(child.terminations.load(Ordering::SeqCst), 0);
}

/// Requires that the requester gives up on its own and returns the still living launch.
fn require_expiry(launch: Launch<()>, clock: Clock, limit: Tick) -> Launch<()> {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let is_expired = matches!(launch.take(&clock, limit), Taken::Expired);
        drop(done.send((is_expired, launch)));
    });
    let returned = finished.recv_timeout(Duration::from_secs(20));
    let (is_expired, launch) = returned.expect("the requester waits past its limit");
    assert!(is_expired);
    launch
}

#[test]
fn tmux_launch_creates_or_keeps_nothing_after_its_limit() {
    let clock = Clock::controlled(ORIGIN, false);
    clock.set_ns((ORIGIN + BUDGET) * MS);
    let launch = Launch::<()>::start(&clock, tick(BUDGET), || panic!("a late process")).unwrap();
    drop(require_expiry(launch, clock, tick(BUDGET)));

    // An offer that is seen only at the limit stays with the slot, which ends the child.
    let clock = Clock::controlled(ORIGIN, false);
    let (offered, samples) = (Arc::new(AtomicBool::new(false)), AtomicU64::new(0));
    let is_offered = Arc::clone(&offered);
    let watched = clock.watched(move |thread| {
        // The slot samples once before the creation and then only behind its offer.
        if thread == "handfest-launch" && samples.fetch_add(1, Ordering::SeqCst) == 1 {
            is_offered.store(true, Ordering::SeqCst);
        }
    });
    let child = Unobserved::default();
    let kept = child.clone();
    let spawn = move || {
        let child = Box::new(kept) as _;
        Ok(Spawned { child, pipes: () })
    };
    let launch = Launch::start(&watched, tick(BUDGET), spawn).unwrap();
    eventually("offer", || offered.load(Ordering::SeqCst));
    let _abandoned = require_expiry(launch, watched, tick(0));
    let is_ended = || child.terminations.load(Ordering::SeqCst) == 1;
    eventually("termination by the slot", is_ended);
}

#[cfg(unix)]
mod native {
    use std::process::{Command, Stdio};

    use rustix::io::Errno;

    use super::*;
    use crate::tmux::tests::isolated_in;
    use crate::tmux::tmux_capture::{classify_read, take_pipes, DrainStep};
    use crate::tmux::tmux_launch::{spawn_with, Disposition};

    #[test]
    fn tmux_drain_classifies_each_read() {
        let failed = |detail: &str| DrainStep::Failed(detail.to_string());
        let maximum = 1024 * 1024;
        let exceeded = failed("subprocess output exceeded maximum size of 1048576 bytes");
        for (read, captured, step) in [
            (Err(Errno::AGAIN), 0, DrainStep::Empty),
            (Err(Errno::INTR), 0, DrainStep::Bytes(0)),
            (Err(Errno::IO), 0, failed(&Errno::IO.to_string())),
            (Ok(0), maximum, DrainStep::End),
            (Ok(1), maximum - 1, DrainStep::Bytes(1)),
            (Ok(1), maximum, exceeded),
        ] {
            assert_eq!(classify_read(read, captured), step, "{read:?}");
        }
    }

    #[test]
    fn tmux_launch_records_a_process_without_a_waitable_child() {
        let clock = Clock::default();
        let limit = clock.now().plus(Duration::from_secs(20)).unwrap();
        // Any other wait error keeps the child, which is terminated again until its status arrives.
        for (code, terminations, expected) in [
            (Errno::CHILD, 1, Disposition::NotWaitable),
            (Errno::IO, 3, Disposition::Reaped(succeeded())),
        ] {
            let child = Unobserved {
                failures: 2,
                code: code.raw_os_error(),
                ..Unobserved::default()
            };
            let (abandoned, created) = (child.clone(), Arc::new(AtomicBool::new(false)));
            let is_created = Arc::clone(&created);
            let spawn = move || {
                is_created.store(true, Ordering::SeqCst);
                let child = Box::new(abandoned) as _;
                Ok(Spawned { child, pipes: () })
            };
            let launch = Launch::start(&clock, limit, spawn).unwrap();
            let disposition = launch.disposition();
            eventually("creation", || created.load(Ordering::SeqCst));
            drop(launch);
            let is_final = || disposition.disposition() != Disposition::Pending;
            eventually("final knowledge", is_final);
            assert_eq!(disposition.disposition(), expected, "{code:?}");
            let repeated = child.terminations.load(Ordering::SeqCst);
            assert_eq!(repeated, terminations, "{code:?}");
        }
    }

    #[test]
    fn tmux_launch_without_pipes_leaves_no_process() {
        for is_stdout_piped in [false, true] {
            let mut command = Command::new("sleep");
            command
                .arg("30")
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if is_stdout_piped {
                command.stdout(Stdio::piped());
            }
            let mut process = 0;
            let spawned = spawn_with(command, |child| {
                process = child.id();
                take_pipes(child)
            });
            let refusal = spawned.err().unwrap().to_string();
            assert_eq!(refusal, "subprocess pipe is missing");
            assert!(!std::path::Path::new(&format!("/proc/{process}")).exists());
        }
    }

    #[test]
    fn tmux_launch_capacity_is_bounded() {
        let test = "tmux::tmux_capture::tests::native::tmux_launch_capacity_is_bounded";
        isolated_in(test, "blocked", |_| {
            let clock = Clock::default();
            let limit = clock.now().plus(Duration::from_secs(20)).unwrap();
            let release = Arc::new(AtomicBool::new(false));
            let start = || {
                let released = Arc::clone(&release);
                Launch::<()>::start(&clock, limit, move || {
                    eventually("release", || released.load(Ordering::SeqCst));
                    Err(io::Error::other("no process"))
                })
            };
            let launches: Vec<_> = (0..64).map(|_| start().unwrap()).collect();
            let refusal = start().err().unwrap().to_string();
            assert_eq!(refusal, "launch capacity exhausted");
            // An expired command is a timeout, not a missing slot.
            let command = |deadline| OrdinaryCommand {
                program: "fixture",
                clock: clock.clone(),
                deadline,
                spawn: Box::new(|| panic!("no process without a slot")),
            };
            let expired = command(clock.now()).run();
            assert!(matches!(expired, BoundedCommandOutcome::TimedOut));
            let refused = command(limit).run();
            assert!(matches!(refused, BoundedCommandOutcome::Completed(Err(_))));
            release.store(true, Ordering::SeqCst);
            for launch in &launches {
                assert!(matches!(launch.take(&clock, limit), Taken::Failed(_)));
            }
            eventually("returned capacity", || start().is_ok());
        });
    }
}

/// Only the exact last observation before the limit completes the evidence of a native client.
#[cfg(unix)]
#[test]
fn tmux_command_evidence_requires_three_timely_ends() {
    use crate::tmux::tmux_capture::DrainStep;
    use crate::tmux::tmux_command::CommandEvidence;
    use crate::tmux::tmux_deadline::Observed;

    let clock = Clock::controlled(ORIGIN, false);
    let limit = tick(300);
    let at = |offset: u64| clock.set_ns((ORIGIN + offset) * MS);
    let evidence = |offsets: [Option<u64>; 3], end: &DrainStep, failed_wait: bool| {
        let status = offsets[0].map(|offset| {
            at(offset);
            Observed::after(&clock, || {
                if failed_wait {
                    Err(io::Error::other("wait"))
                } else {
                    Ok(Some(succeeded()))
                }
            })
        });
        let drain = |offset: Option<u64>, end: DrainStep| {
            offset.map(|offset| {
                at(offset);
                Observed::after(&clock, || end)
            })
        };
        CommandEvidence {
            status,
            stdout: drain(offsets[1], end.clone()),
            stderr: drain(offsets[2], DrainStep::End),
            output: CommandOutput {
                stdout: Vec::new(),
                stderr: b"kept".to_vec(),
            },
        }
    };
    let end = DrainStep::End;
    for last in 0..3 {
        for (offset, is_selected) in [(Some(299), true), (Some(300), false), (None, false)] {
            let mut offsets = [Some(170), Some(190), Some(210)];
            offsets[last] = offset;
            let selected = evidence(offsets, &end, false).select(limit);
            assert_eq!(selected.is_some(), is_selected, "{offsets:?}");
        }
    }
    let timely = [Some(170), Some(190), Some(210)];
    let failed = DrainStep::Failed("read".to_string());
    assert!(evidence(timely, &failed, false).select(limit).is_none());
    assert!(evidence(timely, &end, true).select(limit).is_none());
    let (_, output) = evidence(timely, &end, false).select(limit).unwrap();
    assert_eq!(output.stderr, b"kept");
}

/// Hosts without Unix terminals refuse the prompt and keep the desktop choice.
#[cfg(not(unix))]
#[test]
fn tmux_prompt_is_unsupported_on_non_unix() {
    use handfest_core::ast::KeyId;
    use handfest_core::cnl::{parse_mandate, try_render_canonical};

    use crate::prompt::{ApprovalPrompt, DesktopBackend, PromptError, WysiwysPromptView};
    use crate::tmux::{AutoPrompt, BoundedCommandRunner, DisplayDetector, TmuxPrompt};

    struct NoLaunch;
    impl handfest_anchors::CommandRunner for NoLaunch {
        fn run(&self, _: &str, _: &[&str], _: &[u8]) -> Result<CommandOutput, AnchorError> {
            panic!("no launch");
        }
    }
    impl BoundedCommandRunner for NoLaunch {
        fn run_bounded(&self, _: &str, _: &[&str], _: Duration) -> BoundedCommandOutcome {
            panic!("no launch");
        }
    }
    struct NoDisplay;
    impl DisplayDetector for NoDisplay {
        fn has_desktop_display(&self) -> bool {
            false
        }
    }
    let signer = KeyId::new("ed25519", "1".repeat(64)).unwrap();
    let agent = KeyId::new("ed25519", "2".repeat(64)).unwrap();
    let draft = format!(
        "HANDFEST v1\nFROM human \"V\" (key: {signer})\nTO agent \"B\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
    );
    let ast = parse_mandate(&draft).unwrap();
    let canonical = try_render_canonical(&ast).unwrap();
    let id = ast.try_mandate_id().unwrap();
    let anchor = "local-ed25519".to_string();
    let view = WysiwysPromptView::new(canonical, id, 1_760_000_000, 1_760_003_600, signer, anchor)
        .unwrap();
    let explicit = TmuxPrompt::new(NoLaunch).prompt(&view);
    let mut automatic = AutoPrompt::with_backend(NoLaunch, NoDisplay, DesktopBackend::Zenity);
    let unsupported = PromptError::Io("tmux approval prompts require a Unix host".to_string());
    for outcome in [explicit, automatic.prompt(&view)] {
        assert_eq!(outcome, Err(unsupported.clone()));
    }
}

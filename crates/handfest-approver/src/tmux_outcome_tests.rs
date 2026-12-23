//! Affirmative evidence, typed release outcomes, caller deadlines and preserved command errors on
//! both caller routes with an injected runner.

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use handfest_anchors::{AnchorError, CommandOutput, CommandRunner};
use rustix::fs::{flock, FlockOperation};

use super::caller::{run_tmux_prompt, CallerFlow};
use super::tests::{
    finished_process, free_slots, isolated_in, private_tempdir, sample_view, unlock, write_private,
    Job,
};
use super::tmux_attempt::{denied, timed_out, Attempt, Verdict};
use super::tmux_command::{BoundedCommandOutcome, BoundedCommandRunner};
use super::tmux_control::Cutoff;
use super::tmux_deadline::{Clock, Tick};
use super::tmux_lifetime::{ServerState, LIFETIME_FILE, STATE_FILE};
use super::tmux_outcome::resolve;
use super::tmux_reservation::{ServerPool, SERVERS};
use super::tmux_retirement::Dispatch;
use super::{no_prompt_available, AutoPrompt, DisplayDetector, TmuxPrompt};
use crate::prompt::{ApprovalOutcome, ApprovalPrompt, DesktopBackend, PromptError};

const INVALID: &str = "tmux approval prompt produced invalid confirmation file";
const DENIED: &str = "operator denied tmux prompt";
const CANCELLED: &str = "tmux approval prompt cancelled or exited without approval";

/// Explicit `tmux` route or automatic selection without a desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    Explicit,
    Automatic,
}

pub(super) const ROUTES: [Route; 2] = [Route::Explicit, Route::Automatic];

pub(super) struct NoDisplay;

impl DisplayDetector for NoDisplay {
    fn has_desktop_display(&self) -> bool {
        false
    }
}

impl Route {
    /// One prompt of `runner` on this route.
    pub(super) fn prompt(self, runner: impl BoundedCommandRunner, timeout: Duration) -> Verdict {
        let view = sample_view();
        let popup_bin = PathBuf::from("/fixture/handfest-approver");
        match self {
            Self::Explicit => TmuxPrompt::new(runner)
                .with_popup_bin(popup_bin)
                .prompt_with_timeout(&view, timeout),
            Self::Automatic => AutoPrompt::with_backend(runner, NoDisplay, DesktopBackend::Zenity)
                .with_popup_bin(popup_bin)
                .prompt_with_timeout(&view, timeout),
        }
    }
}

type PopupScript<'a> = dyn Fn(&Path) -> BoundedCommandOutcome + 'a;

/// Injected runner with one eligible client. `popup` receives the display path.
struct Injected<'a> {
    popup: Box<PopupScript<'a>>,
    calls: &'a Cell<usize>,
}

impl CommandRunner for Injected<'_> {
    fn run(
        &self,
        program: &str,
        _args: &[&str],
        _stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        panic!("unexpected unbounded run of {program}");
    }
}

fn output(stdout: &str) -> BoundedCommandOutcome {
    BoundedCommandOutcome::Completed(Ok(CommandOutput {
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }))
}

fn exited(status: i32, stderr: &str) -> BoundedCommandOutcome {
    BoundedCommandOutcome::Completed(Err(AnchorError::CommandFailed {
        program: "tmux".to_string(),
        status: Some(status),
        stderr: stderr.to_string(),
    }))
}

impl BoundedCommandRunner for Injected<'_> {
    fn run_bounded(&self, program: &str, args: &[&str], _: Duration) -> BoundedCommandOutcome {
        assert_eq!(program, "tmux");
        self.calls.set(self.calls.get() + 1);
        match args {
            ["list-clients", ..] => output("0\t0\t5\t/dev/pts/1\n"),
            ["display-popup", ..] => {
                let flag = args.iter().position(|&arg| arg == "--display-file");
                (self.popup)(Path::new(args[flag.unwrap() + 1]))
            }
            _ => panic!("unexpected command {args:?}"),
        }
    }
}

/// Runs one prompt whose popup command behaves like `popup`.
fn prompt_with(
    route: Route,
    timeout: Duration,
    popup: impl Fn(&Path) -> BoundedCommandOutcome,
) -> Verdict {
    let calls = Cell::new(0);
    let runner = Injected {
        popup: Box::new(popup),
        calls: &calls,
    };
    route.prompt(runner, timeout)
}

const AMPLE: Duration = Duration::from_secs(10);

/// Charges both slots with possible jobs and returns the outcome of a third prompt.
pub(super) fn two_charges_then_exhaustion(times_out: bool) -> Verdict {
    for route in ROUTES {
        let outcome = prompt_with(route, AMPLE, |_| {
            if times_out {
                BoundedCommandOutcome::TimedOut
            } else {
                exited(1, "fixture failure")
            }
        });
        let expected = if times_out {
            timed_out()
        } else {
            command_failed("'tmux' exited with status 1: fixture failure")
        };
        assert_eq!(outcome, expected, "{route:?}");
    }
    assert_eq!(free_slots(&SERVERS), 0, "both possible jobs stay charged");
    prompt_with(Route::Explicit, AMPLE, |_| {
        panic!("no popup without capacity")
    })
}

fn command_failed(detail: &str) -> Verdict {
    Err(PromptError::CommandFailed {
        program: "tmux".to_string(),
        detail: detail.to_string(),
    })
}

/// Runs `body` for each route in a fresh process.
fn on_both_routes(test: &str, label: &str, body: impl Fn(Route)) {
    for route in ROUTES {
        let test = format!("tmux::outcome_tests::{test}");
        isolated_in(&test, &format!("{label}_{route:?}"), |_| body(route));
    }
}

#[test]
fn tmux_affirmative_requires_complete_current_attempt_proof() {
    let test = "tmux_affirmative_requires_complete_current_attempt_proof";
    on_both_routes(test, "complete", |route| {
        let outcome = prompt_with(route, AMPLE, |display| {
            Job::of(display).finish(b"approved\n");
            output("")
        });
        assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
        assert_eq!(free_slots(&SERVERS), 2, "one credit after disposal");
    });

    // Every other recorded state beside otherwise valid affirmative files is conclusive.
    for state in [b"W", b"N", b"B", b"K", b"Z", b"X", b"Y"] {
        let label = format!("state_{}", char::from(state[0]));
        on_both_routes(test, &label, |route| {
            let outer = RefCell::new(PathBuf::new());
            let outcome = prompt_with(route, AMPLE, |display| {
                let mut job = Job::of(display);
                job.finish(b"approved\n");
                job.open(STATE_FILE).write_all_at(state, 0).unwrap();
                *outer.borrow_mut() = job.root.join("result.txt");
                output("")
            });
            assert_eq!(outcome, denied(INVALID));
            assert!(!outer.borrow().exists());
        });
    }

    type Withhold = fn(&mut Job);
    let withheld: [(&str, Withhold, &str, usize); 4] = [
        (
            "confirmation",
            |job| fs::remove_file(job.proposal.join("confirmed.v1")).unwrap(),
            INVALID,
            2,
        ),
        (
            "registration",
            |job| job.open(LIFETIME_FILE).set_len(20).unwrap(),
            INVALID,
            1,
        ),
        (
            "live_lock",
            |job| job.register(finished_process()),
            "tmux approval prompt timed out",
            1,
        ),
        (
            "live_process",
            |job| {
                job.register(i32::try_from(std::process::id()).unwrap());
                job.exit();
            },
            "tmux approval prompt timed out",
            1,
        ),
    ];
    for (label, withhold, reason, free) in withheld {
        on_both_routes(test, label, |route| {
            let held = RefCell::new(None);
            // Only a missing release has to wait for its deadline.
            let budget = if reason == INVALID {
                AMPLE
            } else {
                Duration::from_secs(2)
            };
            let outcome = prompt_with(route, budget, |display| {
                let mut job = Job::of(display);
                job.finish(b"approved\n");
                withhold(&mut job);
                held.replace(Some(job));
                output("")
            });
            assert!(held.borrow().is_some(), "the popup ran");
            assert_eq!(outcome, denied(reason));
            let (mut credited, started) = (0, Instant::now());
            while credited < free && started.elapsed() < AMPLE {
                credited += free_slots(&SERVERS);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(credited, free, "charge follows the release proof");
        });
    }
}

#[test]
fn tmux_outcome_uses_typed_cleanup_and_transport_evidence() {
    let test = "tmux_outcome_uses_typed_cleanup_and_transport_evidence";
    // Text that names another outcome changes neither the variant nor the charge.
    for (index, prose) in [
        "timed out",
        "approved",
        "status 143",
        "popup submission failed: EPIPE",
        "restored and released",
    ]
    .into_iter()
    .enumerate()
    {
        on_both_routes(test, &format!("prose_{index}"), |route| {
            let outcome = prompt_with(route, AMPLE, |_| exited(1, prose));
            let detail = format!("'tmux' exited with status 1: {prose}");
            assert_eq!(outcome, command_failed(&detail));
            assert_eq!(free_slots(&SERVERS), 1);
        });
    }
    on_both_routes(test, "silent_exits", |route| {
        assert_eq!(
            prompt_with(route, AMPLE, |_| exited(1, "")),
            denied(CANCELLED)
        );
        assert_eq!(prompt_with(route, AMPLE, |_| exited(143, "")), timed_out());
    });
    on_both_routes(test, "io_error", |route| {
        let outcome = prompt_with(route, AMPLE, |_| {
            BoundedCommandOutcome::Completed(Err(AnchorError::CommandIo {
                program: "tmux".to_string(),
                detail: "timed out".to_string(),
            }))
        });
        assert_eq!(outcome, command_failed("failed to run 'tmux': timed out"));
    });
}

#[test]
fn tmux_permission_error_keeps_diagnostic() {
    let test = "tmux_permission_error_keeps_diagnostic";
    let unreadable = "tmux approval prompt confirmation file unreadable";
    for (label, mode, reason) in [
        ("denied_open", 0o000, unreadable),
        ("wrong_mode", 0o640, INVALID),
    ] {
        on_both_routes(test, label, |route| {
            let outcome = prompt_with(route, AMPLE, |display| {
                Job::of(display).finish(b"approved\n");
                let result = display.with_file_name("result.txt");
                fs::set_permissions(result, fs::Permissions::from_mode(mode)).unwrap();
                output("")
            });
            assert_eq!(outcome, denied(reason));
        });
    }
    on_both_routes(test, "absent", |route| {
        let outcome = prompt_with(route, AMPLE, |_| output(""));
        assert_eq!(
            outcome,
            denied("tmux approval prompt completed without confirmation")
        );
    });
}

/// Attempt that waits for the result of an injected popup on `clock`.
fn submitted_attempt(clock: &Clock, budget: Duration) -> (tempfile::TempDir, Rc<Attempt>, Job) {
    attempt_in(&SERVERS, clock, budget)
}

fn attempt_in(
    pool: &'static ServerPool,
    clock: &Clock,
    budget: Duration,
) -> (tempfile::TempDir, Rc<Attempt>, Job) {
    let base = private_tempdir();
    let limit = clock.now().plus(budget).unwrap();
    let attempt = Rc::new(Attempt::begin(clock, limit).unwrap());
    let storage = base.path().to_path_buf();
    let paths = attempt.prepare(storage, "view\n".to_string(), ServerState::Admitted);
    let (display, _) = paths.unwrap().unwrap();
    attempt.reserve(pool).unwrap();
    attempt.record_dispatch(Dispatch::Possible);
    let job = Job::of(&display);
    (base, attempt, job)
}

#[test]
fn tmux_timely_denial_reaches_outer_result() {
    let test = "tmux::outcome_tests::tmux_timely_denial_reaches_outer_result";
    isolated_in(test, "managed", |_| {
        let (base, attempt, mut job) = submitted_attempt(&Clock::default(), AMPLE);
        job.finish(b"denied\n");
        let outer = job.root.join("result.txt");
        let (seen, observed) = mpsc::channel();
        attempt.observe(Box::new(move |event| {
            if event == "published" {
                let mode = fs::metadata(&outer).unwrap().permissions().mode() & 0o7777;
                seen.send((fs::read(&outer).unwrap(), mode)).unwrap();
            }
        }));
        assert_eq!(resolve(&attempt, output("")), denied(DENIED));
        assert_eq!(
            observed.try_recv(),
            Ok((b"denied\n".to_vec(), 0o600)),
            "exact outer bytes before the denial returned"
        );
        assert!(observed.try_recv().is_err(), "installed once");
        let left = fs::read_dir(base.path()).unwrap().count();
        assert_eq!(left, 0, "disposed before the denial returned");
        assert_eq!(free_slots(&SERVERS), 2);
    });
}

#[test]
fn tmux_observation_time_decides_expiry() {
    let test = "tmux::outcome_tests::tmux_observation_time_decides_expiry";
    let budget = Duration::from_secs(1);
    // The evidence is conclusive invalidity in every case. Only its time differs.
    for (label, probe_ends_ms, expected) in [
        ("probe_before_deadline", 1_999, denied(INVALID)),
        ("probe_at_deadline", 2_000, timed_out()),
        ("probe_after_deadline", 2_001, timed_out()),
    ] {
        isolated_in(test, label, |_| {
            let clock = Clock::controlled(1_000, false);
            let (_base, attempt, mut job) = submitted_attempt(&clock, budget);
            job.finish(b"approved\n");
            job.open(STATE_FILE).write_all_at(b"N", 0).unwrap();
            let owner_clock = clock.clone();
            attempt.observe(Box::new(move |event| {
                // The probe started in time and its evidence completes at the chosen time. The
                // cleanup that follows is not awaited on this clock.
                if event == "probed" {
                    let now = owner_clock.now().ns();
                    owner_clock.set_ns(now.max(probe_ends_ms * 1_000_000));
                }
            }));
            let (stop, stopped) = mpsc::channel::<()>();
            let cleanup_clock = clock.clone();
            let cleanup = std::thread::spawn(move || {
                // Moves the clock past the cutoff once the decision had ample real time.
                let _ = stopped.recv_timeout(Duration::from_millis(500));
                cleanup_clock.set_ns(3_000_000_000);
            });
            assert_eq!(resolve(&attempt, output("")), expected);
            let _ = stop.send(());
            cleanup.join().unwrap();
        });
    }
    // On both routes the first conclusive invalidity is known one tick early or at the deadline.
    for (label, known_at, expected) in [
        ("known_before_deadline", 1_999_999_999, denied(INVALID)),
        ("known_at_deadline", 2_000_000_000, timed_out()),
    ] {
        on_both_routes("tmux_observation_time_decides_expiry", label, |route| {
            assert_eq!(first_known_invalid(route, known_at), expected);
        });
    }
}

/// Prompt whose release stays pending until the state record is free. The record is `N` beside
/// complete affirmative files, and the owner first reports that at `known_at`.
fn first_known_invalid(route: Route, known_at: u64) -> Verdict {
    let base = private_tempdir();
    let source = Clock::controlled(1_000, false);
    let limit = Tick::from_ns(2_000_000_000);
    let held = Arc::new(Mutex::new(None::<fs::File>));
    let (locked, replies) = (Arc::clone(&held), Arc::new(AtomicUsize::new(0)));
    let (moved, seen) = (source.clone(), Arc::clone(&replies));
    let clock = source.watched(move |thread| {
        let mut held = locked.lock().unwrap();
        let is_owner = thread == "handfest-attempt";
        if !is_owner || (held.is_none() && seen.load(Ordering::SeqCst) == 0) {
            return;
        }
        // The owner samples once for each reply: the files, two pending probes, the invalid one.
        match seen.fetch_add(1, Ordering::SeqCst) {
            2 => unlock(held.take().unwrap()),
            3 => moved.set_ns(known_at),
            // Any later reply follows the recorded event and ends the cleanup interval.
            4.. => moved.advance_to(3_000_000_000),
            _ => {}
        }
    });
    let calls = Cell::new(0);
    let outer = RefCell::new(PathBuf::new());
    let runner = Injected {
        popup: Box::new(|display| {
            let mut job = Job::of(display);
            job.finish(b"approved\n");
            let record = job.open(STATE_FILE);
            flock(&record, FlockOperation::NonBlockingLockExclusive).unwrap();
            record.write_all_at(b"N", 0).unwrap();
            *outer.borrow_mut() = job.root.join("result.txt");
            held.lock().unwrap().replace(record);
            output("")
        }),
        calls: &calls,
    };
    let (view, popup_bin) = (sample_view(), Path::new("/fixture/handfest-approver"));
    let mut flow = CallerFlow::new(&runner, Some(popup_bin), &view, clock, limit);
    flow.storage = base.path().to_path_buf();
    let outcome = run_tmux_prompt(&flow, |err| match route {
        Route::Explicit => err,
        Route::Automatic => no_prompt_available(),
    });
    assert!(
        replies.load(Ordering::SeqCst) > 3,
        "invalidity was reported"
    );
    assert!(!outer.borrow().exists(), "nothing was published");
    assert_eq!(free_slots(&SERVERS), 1, "the slot stays charged");
    outcome
}

#[test]
fn tmux_lost_terminal_denial_publishes_without_credit() {
    let test = "tmux::outcome_tests::tmux_lost_terminal_denial_publishes_without_credit";
    let claim = |job: &mut Job, cleaned: bool| {
        job.register(finished_process());
        job.advance(ServerState::Admitted, ServerState::Claimed);
        if cleaned {
            job.advance(ServerState::Claimed, ServerState::Cleaned);
        }
    };
    isolated_in(test, "denials", |_| {
        let mut attempts = Vec::new();
        for cleaned in [false, true] {
            let (base, attempt, mut job) = submitted_attempt(&Clock::default(), AMPLE);
            claim(&mut job, cleaned);
            job.propose(b"denied\n");
            job.exit();
            assert_eq!(resolve(&attempt, output("")), denied(DENIED));
            assert!(attempt.is_live(), "returned before the deadline");
            assert_eq!(fs::read(job.root.join("result.txt")).unwrap(), b"denied\n");
            attempts.push((base, attempt, job));
        }
        for (_, _, job) in &attempts {
            assert!(matches!(
                job.state(),
                ServerState::Claimed | ServerState::Cleaned
            ));
        }
        drop(attempts);
        let calls = Cell::new(0);
        let runner = Injected {
            popup: Box::new(|_| panic!("no submission without capacity")),
            calls: &calls,
        };
        assert_eq!(
            Route::Explicit.prompt(runner, AMPLE),
            Err(PromptError::Io(
                "tmux server reservation capacity exhausted: two popups are open or could not be \
                confirmed closed; if none is open, restart this process"
                    .to_string()
            ))
        );
        assert_eq!(calls.get(), 1, "only the discovery ran");
    });
    for cleaned in [false, true] {
        let label = if cleaned {
            "approval_at_K"
        } else {
            "approval_at_B"
        };
        isolated_in(test, label, |_| {
            let (_base, attempt, mut job) = submitted_attempt(&Clock::default(), AMPLE);
            claim(&mut job, cleaned);
            job.propose(b"approved\n");
            job.confirm();
            job.exit();
            assert_eq!(resolve(&attempt, output("")), denied(INVALID));
            assert!(!job.root.join("result.txt").exists());
        });
    }
}

#[test]
fn tmux_prompt_revokes_attempt_before_cleanup() {
    let test = "tmux_prompt_revokes_attempt_before_cleanup";
    on_both_routes(test, "late_job", |route| {
        let paths = RefCell::new(PathBuf::new());
        let control = RefCell::new(None);
        let outcome = prompt_with(route, AMPLE, |display| {
            paths.replace(display.to_path_buf());
            control.replace(fs::File::open(Job::of(display).root.join("control")).ok());
            BoundedCommandOutcome::TimedOut
        });
        assert_eq!(outcome, timed_out());
        // The lease ended with the recorded event. A cleanup of its own would leave no cutoff.
        let mut slot = [0; 16];
        let control = control.into_inner().unwrap();
        control.read_exact_at(&mut slot, 16).unwrap();
        let ended = u64::from_be_bytes(slot[..8].try_into().unwrap());
        assert_ne!(ended, 0, "the lease ended before the revocation");
        assert_eq!(Cutoff::at(Tick::from_ns(ended)).encode(), slot);
        let display = paths.into_inner();
        let late = Job::of(&display);
        // The late job finds closed admission and no publication path.
        assert_eq!(late.state(), ServerState::Closed);
        assert!(!late.root.exists(), "retired before the caller returned");
        assert!(fs::write(display.with_file_name("result.txt"), "approved\n").is_err());

        // A fresh prompt has its own attempt and never sees the old one.
        let outcome = prompt_with(route, AMPLE, |fresh| {
            assert_ne!(fresh, display);
            Job::of(fresh).finish(b"denied\n");
            output("")
        });
        assert_eq!(outcome, denied(DENIED));
        assert_eq!(free_slots(&SERVERS), 1, "the late job stays charged");
    });
}

/// Desktop detection that takes `delay`.
struct SlowDetector {
    delay: Duration,
    found: bool,
}

impl DisplayDetector for SlowDetector {
    fn has_desktop_display(&self) -> bool {
        std::thread::sleep(self.delay);
        self.found
    }
}

/// Runner that answers the desktop dialog and records every program.
struct DesktopRunner<'a>(&'a RefCell<Vec<(String, Duration)>>);

impl CommandRunner for DesktopRunner<'_> {
    fn run(&self, program: &str, args: &[&str], _: &[u8]) -> Result<CommandOutput, AnchorError> {
        assert!(args.contains(&"--timeout=7"), "{args:?}");
        self.0
            .borrow_mut()
            .push((program.to_string(), Duration::MAX));
        Ok(CommandOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }
}

impl BoundedCommandRunner for DesktopRunner<'_> {
    fn run_bounded(&self, program: &str, _: &[&str], timeout: Duration) -> BoundedCommandOutcome {
        self.0.borrow_mut().push((program.to_string(), timeout));
        output("")
    }
}

#[test]
fn auto_prompt_spends_detection_time_from_its_own_deadline() {
    let calls = RefCell::new(Vec::new());
    let prompt = |delay, found, timeout| {
        calls.borrow_mut().clear();
        let detector = SlowDetector { delay, found };
        let runner = DesktopRunner(&calls);
        let outcome = AutoPrompt::with_backend(runner, detector, DesktopBackend::Zenity)
            .prompt_with_timeout(&sample_view(), timeout);
        (outcome, calls.borrow().clone())
    };
    let slow = Duration::from_millis(60);

    // Detection ends after the deadline. Nothing is launched.
    let started = Instant::now();
    let (outcome, launched) = prompt(slow, false, Duration::from_millis(40));
    assert_eq!((outcome, launched), (timed_out(), Vec::new()));
    assert!(started.elapsed() < slow + Duration::from_millis(200));
    // Detection in time leaves only the remainder for the discovery.
    let budget = Duration::from_millis(500);
    let (outcome, launched) = prompt(slow, false, budget);
    assert!(matches!(
        outcome,
        Err(PromptError::CommandFailed { ref program, .. }) if program == "auto"
    ));
    assert_eq!(launched.len(), 1);
    assert_eq!(launched[0].0, "tmux");
    assert!(launched[0].1 <= budget - slow, "{:?}", launched[0].1);
    // The desktop keeps its own unchanged timeout.
    let (outcome, launched) = prompt(slow, true, Duration::from_secs(7));
    assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
    assert_eq!(launched, [("zenity".to_string(), Duration::MAX)]);
}

/// Answers the discovery and lets `popup` act as the popup command of one flow on `clock`.
fn flow_on(clock: Clock, popup: impl Fn(&Path) -> BoundedCommandOutcome) -> Verdict {
    let storage = private_tempdir();
    let limit = Tick::from_ns(2_000_000_000);
    let (view, calls) = (sample_view(), Cell::new(0));
    let runner = Injected {
        popup: Box::new(popup),
        calls: &calls,
    };
    let flow = CallerFlow {
        popup_bin: Some(Path::new("/fixture/handfest-approver")),
        storage: storage.path().to_path_buf(),
        pool: Box::leak(Box::new(ServerPool::new())),
        ..CallerFlow::new(&runner, None, &view, clock, limit)
    };
    run_tmux_prompt(&flow, |err| err)
}

/// Clock that reaches the deadline at sample `due` of the calling thread and then moves on with
/// every further sample. The counter tells how many samples saw an expired clock.
fn expiring_at(due: usize) -> (Clock, Arc<AtomicUsize>) {
    let clock = Clock::controlled(1_000, false);
    let (late, taken) = (Arc::new(AtomicUsize::new(0)), AtomicUsize::new(0));
    let (expired, source) = (Arc::clone(&late), clock.clone());
    let caller = std::thread::current().id();
    let watched = clock.watched(move |_| {
        if std::thread::current().id() != caller {
            return;
        }
        // Real time for the owner keeps the number of samples of each wait small.
        std::thread::sleep(Duration::from_millis(2));
        if taken.fetch_add(1, Ordering::SeqCst) >= due {
            let past = u64::try_from(expired.fetch_add(1, Ordering::SeqCst)).unwrap();
            source.advance_to(2_000_000_000 + past * 5_000_000);
        }
    });
    (watched, late)
}

#[test]
fn tmux_prompt_expiry_wins_at_every_observation() {
    let approved = Ok(ApprovalOutcome::Approved);
    for (decision, decided) in [
        (b"approved\n".as_slice(), approved),
        (b"denied\n", denied(DENIED)),
    ] {
        let mut sample = 0;
        loop {
            let (clock, late) = expiring_at(sample);
            let outcome = flow_on(clock, |display| {
                Job::of(display).finish(decision);
                output("")
            });
            // The one sample behind the decision is taken when the attempt is dropped.
            if outcome == decided {
                assert!(
                    late.load(Ordering::SeqCst) <= 1,
                    "decided after the deadline"
                );
                break;
            }
            assert_eq!(outcome, timed_out(), "expired at sample {sample}");
            sample += 1;
        }
        // Selection, preparation, launch, evaluation, publication and disposal all sample.
        assert!(sample > 10, "{sample}");
    }
}

/// Finished job of a fresh attempt with its own pool.
fn finished_attempt(decision: &[u8]) -> (tempfile::TempDir, Rc<Attempt>, Job) {
    let pool = Box::leak(Box::new(ServerPool::new()));
    let (base, attempt, mut job) = attempt_in(pool, &Clock::default(), AMPLE);
    job.finish(decision);
    (base, attempt, job)
}

/// Moves the lease record away and leaves a file of somebody else under its name.
fn replace_control(base: &tempfile::TempDir, job: &Job) {
    let control = job.root.join("control");
    fs::rename(&control, base.path().join("kept")).unwrap();
    write_private(&control, b"foreign");
}

#[test]
fn tmux_disposal_fault_refuses_only_an_approval() {
    for (decision, expected) in [
        (
            b"approved\n".as_slice(),
            Err(PromptError::Io(
                "failed to dispose of the private tmux attempt: Faulted(Foreign)".to_string(),
            )),
        ),
        (b"denied\n", denied(DENIED)),
    ] {
        let (base, attempt, job) = finished_attempt(decision);
        replace_control(&base, &job);
        assert_eq!(resolve(&attempt, output("")), expected);
    }
    // A record that can never prove its release does not take a published denial back.
    let (_base, attempt, job) = finished_attempt(b"denied\n");
    let record = job.open(STATE_FILE);
    attempt.observe(Box::new(move |event| {
        if event == "published" {
            record.write_all_at(b"B", 0).unwrap();
        }
    }));
    assert_eq!(resolve(&attempt, output("")), denied(DENIED));
}

#[test]
fn tmux_denial_waits_for_exclusion_and_for_the_registered_process() {
    let (base, attempt, mut job) = finished_attempt(b"denied\n");
    job.register(finished_process());
    let has_exited = Arc::new(AtomicBool::new(false));
    let (exiting, exited) = (Arc::clone(&has_exited), Arc::new(OnceLock::new()));
    let published = Arc::clone(&exited);
    attempt.observe(Box::new(move |event| {
        if event == "published" {
            published.set(has_exited.load(Ordering::SeqCst)).unwrap();
        }
    }));
    let ends = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        exiting.store(true, Ordering::SeqCst);
        job.exit();
    });
    let started = Instant::now();
    assert_eq!(resolve(&attempt, output("")), denied(DENIED));
    assert!(started.elapsed() >= Duration::from_millis(50));
    ends.join().unwrap();
    assert_eq!(exited.get(), Some(&true), "published beside a running job");
    assert_eq!(fs::read_dir(base.path()).unwrap().count(), 0);

    let mut process = std::process::Command::new("sleep").arg("30").spawn();
    let process = process.as_mut().unwrap();
    let (base, attempt, mut job) = finished_attempt(b"denied\n");
    job.register(i32::try_from(process.id()).unwrap());
    job.exit();
    let killer = std::thread::scope(|scope| {
        let killer = scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(60));
            process.kill().unwrap();
            process.wait().unwrap();
            Instant::now()
        });
        assert_eq!(resolve(&attempt, output("")), denied(DENIED));
        killer.join().unwrap()
    });
    assert!(killer <= Instant::now());
    assert_eq!(fs::read_dir(base.path()).unwrap().count(), 0);
}

#[test]
fn tmux_approval_needs_the_finished_record_at_its_release() {
    // The record turns into a finished one only after another state proved the release.
    let (_base, attempt, job) = finished_attempt(b"approved\n");
    let record = job.open(STATE_FILE);
    record.write_all_at(b"Z", 0).unwrap();
    attempt.observe(Box::new(move |event| {
        if event == "probed" {
            record.write_all_at(b"F", 0).unwrap();
        }
    }));
    assert_eq!(resolve(&attempt, output("")), denied(INVALID));
}

/// Resolves a finished approval whose deadline passes at the caller sample `due` behind the
/// disposal. Also returns how many samples saw the expired clock before the result was final.
fn approve_with_late_samples(due: usize) -> (Verdict, usize) {
    let clock = Clock::controlled(1_000, false);
    let limit = 1_000_000_000 + u64::try_from(AMPLE.as_nanos()).unwrap();
    let (storage, late) = (Arc::new(OnceLock::<PathBuf>::new()), Arc::default());
    let (watched_storage, expired) = (Arc::clone(&storage), Arc::<AtomicUsize>::clone(&late));
    let (is_disposed, taken) = (AtomicBool::new(false), AtomicUsize::new(0));
    let (source, caller) = (clock.clone(), std::thread::current().id());
    let is_empty =
        |path: &PathBuf| fs::read_dir(path).is_ok_and(|mut names| names.next().is_none());
    let watched = clock.watched(move |_| {
        if std::thread::current().id() != caller {
            // The owner stamps its finished disposal only when the caller already waits for it.
            if watched_storage.get().is_some_and(is_empty)
                && !is_disposed.swap(true, Ordering::SeqCst)
            {
                while taken.load(Ordering::SeqCst) == 0 {
                    std::thread::sleep(Duration::from_micros(100));
                }
            }
        } else if is_disposed.load(Ordering::SeqCst) {
            let sample = taken.fetch_add(1, Ordering::SeqCst);
            if sample == 0 {
                // Time for the reply of the owner.
                std::thread::sleep(Duration::from_millis(5));
            }
            if sample >= due {
                let past = u64::try_from(expired.fetch_add(1, Ordering::SeqCst)).unwrap();
                source.advance_to(limit + past * 5_000_000);
            }
        }
    });
    let pool = Box::leak(Box::new(ServerPool::new()));
    let (base, attempt, mut job) = attempt_in(pool, &watched, AMPLE);
    job.finish(b"approved\n");
    storage.set(base.path().to_path_buf()).unwrap();
    let outcome = resolve(&attempt, output(""));
    let late = late.load(Ordering::SeqCst);
    (outcome, late)
}

#[test]
fn tmux_approval_needs_time_behind_its_disposal() {
    // The caller samples a few times between the disposal and its result, never equally often.
    for due in (0..6).cycle().take(24) {
        let (outcome, late) = approve_with_late_samples(due);
        let expected = match late {
            0 => Ok(ApprovalOutcome::Approved),
            _ => timed_out(),
        };
        assert_eq!(outcome, expected, "expired at sample {due}, {late} late");
    }
    assert_eq!(
        approve_with_late_samples(100),
        (Ok(ApprovalOutcome::Approved), 0)
    );
}

#[test]
fn tmux_result_needs_an_unused_name_in_the_live_tree() {
    for decision in [b"approved\n".as_slice(), b"denied\n"] {
        let (_base, attempt, job) = finished_attempt(decision);
        let outer = job.root.join("result.txt");
        write_private(&outer, b"approved\n");
        let detail = "failed to install private popup entry: the name is already in use";
        let refused = Err(PromptError::Io(detail.to_string()));
        assert_eq!(resolve(&attempt, output("")), refused);

        let (_base, attempt, job) = finished_attempt(decision);
        fs::rename(&job.root, job.root.with_file_name("moved")).unwrap();
        assert_eq!(resolve(&attempt, output("")), timed_out());
    }
}

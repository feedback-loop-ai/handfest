//! Affirmative evidence, typed release outcomes, caller deadlines and preserved command errors on
//! both caller routes with an injected runner.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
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
    Job, Paced,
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
        let (base, attempt, mut job) = submitted_attempt(&Paced::standing(), AMPLE);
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

/// Clock of an attempt whose caller finds its cutoff passed once the live tree is retired. Only a
/// recorded decision retires it. A tree that stays ends the wait after ample real time.
fn cleanup_behind_decision(source: &Clock, root: Arc<OnceLock<PathBuf>>) -> Clock {
    let (moved, made) = (source.clone(), Instant::now());
    let caller = std::thread::current().id();
    source.watched(move |_| {
        let is_decided = || root.get().is_some_and(|root| !root.exists());
        let is_caller = std::thread::current().id() == caller;
        if is_caller && (is_decided() || made.elapsed() > AMPLE) {
            moved.advance_to(3_000_000_000);
        }
    })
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
            let root = Arc::new(OnceLock::<PathBuf>::new());
            let watched = cleanup_behind_decision(&clock, Arc::clone(&root));
            let (_base, attempt, mut job) = submitted_attempt(&watched, budget);
            root.set(job.root.clone()).unwrap();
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
            assert_eq!(resolve(&attempt, output("")), expected);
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
            let (base, attempt, mut job) = submitted_attempt(&Paced::standing(), AMPLE);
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
            let (_base, attempt, mut job) = submitted_attempt(&Paced::standing(), AMPLE);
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

/// Desktop detection that takes `delay` on the clock of the prompt.
struct SlowDetector {
    clock: Clock,
    delay: Duration,
    found: bool,
}

impl DisplayDetector for SlowDetector {
    fn has_desktop_display(&self) -> bool {
        let ended = self.clock.now().plus(self.delay).unwrap();
        self.clock.advance_to(ended.ns());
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
        let clock = Clock::controlled(1_000, true);
        let detector = SlowDetector {
            clock: clock.clone(),
            delay,
            found,
        };
        let runner = DesktopRunner(&calls);
        let auto = AutoPrompt::with_backend(runner, detector, DesktopBackend::Zenity);
        let outcome = auto.run_on(clock.clone(), &sample_view(), timeout);
        // Any wait would move this clock on. Only the detection did.
        assert_eq!(clock.now().ns(), 1_060_000_000, "{timeout:?}");
        (outcome, calls.borrow().clone())
    };
    let slow = Duration::from_millis(60);

    // Detection ends after the deadline. Nothing is launched. The clock takes no real time, so a
    // wait that it does not see would make every prompt late.
    let is_quick = |_| {
        let started = Instant::now();
        let (outcome, launched) = prompt(slow, false, Duration::from_millis(40));
        let elapsed = started.elapsed();
        assert_eq!((outcome, launched), (timed_out(), Vec::new()));
        elapsed < Duration::from_millis(200)
    };
    assert!((0..20).any(is_quick), "every expired prompt was late");
    // Detection in time leaves only the remainder for the discovery.
    let (outcome, launched) = prompt(slow, false, Duration::from_millis(500));
    assert!(matches!(
        outcome,
        Err(PromptError::CommandFailed { ref program, .. }) if program == "auto"
    ));
    let remainder = Duration::from_millis(440);
    assert_eq!(launched, [("tmux".to_string(), remainder)]);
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

/// One runner call: its arguments and the timeout that it received.
type Call = (Vec<String>, Duration);
type Step<'a> = Box<dyn FnOnce(&[&str]) -> BoundedCommandOutcome + 'a>;

/// Runner that records every call and answers it with its next step.
struct Stepped<'a> {
    steps: RefCell<VecDeque<Step<'a>>>,
    calls: RefCell<Vec<Call>>,
}

impl CommandRunner for Stepped<'_> {
    fn run(&self, program: &str, _: &[&str], _: &[u8]) -> Result<CommandOutput, AnchorError> {
        panic!("unexpected unbounded run of {program}");
    }
}

impl BoundedCommandRunner for Stepped<'_> {
    fn run_bounded(&self, program: &str, args: &[&str], limit: Duration) -> BoundedCommandOutcome {
        assert_eq!(program, "tmux");
        let recorded = args.iter().map(ToString::to_string).collect();
        self.calls.borrow_mut().push((recorded, limit));
        let step = self.steps.borrow_mut().pop_front().expect("one more step");
        step(args)
    }
}

/// Runs one explicit prompt with `budget_ms` on `clock`. An approval must have disposed of the
/// attempt and of its private parent before it returns.
fn stepped_flow(clock: &Clock, budget_ms: u64, steps: Vec<Step<'_>>) -> (Verdict, Vec<Call>) {
    let (storage, view) = (private_tempdir(), sample_view());
    let runner = Stepped {
        steps: RefCell::new(steps.into()),
        calls: RefCell::default(),
    };
    let limit = Tick::from_ns((1_000 + budget_ms) * 1_000_000);
    let flow = CallerFlow {
        popup_bin: Some(Path::new("/fixture/handfest-approver")),
        storage: storage.path().to_path_buf(),
        pool: Box::leak(Box::new(ServerPool::new())),
        ..CallerFlow::new(&runner, None, &view, clock.clone(), limit)
    };
    let outcome = run_tmux_prompt(&flow, |err| err);
    if outcome == Ok(ApprovalOutcome::Approved) {
        let left = fs::read_dir(storage.path()).unwrap().count();
        assert_eq!(left, 0, "the attempt and its private parent are disposed");
    }
    (outcome, runner.calls.into_inner())
}

/// Answers the client selection with `clients`.
fn listing<'a>(clients: &'static str) -> Step<'a> {
    Box::new(move |args| {
        assert_eq!(
            args,
            ["list-clients", "-F", super::TMUX_LIST_CLIENTS_FORMAT]
        );
        output(clients)
    })
}

/// Popup job for `client` that finds the complete view of the prompt and approves it.
fn approving<'a>(client: &'static str) -> Step<'a> {
    Box::new(move |args| {
        assert_eq!(args[..4], ["display-popup", "-c", client, "-E"]);
        let flag = args.iter().position(|&arg| arg == "--display-file");
        let display = Path::new(args[flag.unwrap() + 1]);
        let shown = fs::read_to_string(display).unwrap();
        assert_eq!(shown, sample_view().format_display());
        Job::of(display).finish(b"approved\n");
        output("")
    })
}

/// Requires that `call` forwarded exactly `ms` to the popup program.
fn require_forwarded(call: &Call, ms: &str) {
    let (args, _) = call;
    assert_eq!(args[args.len() - 2..], ["--timeout-ms", ms]);
}

#[test]
fn tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent() {
    let clients = "\
        1\t0\t1760000999\t/dev/pts/1\n\
        0\t1\t1760000888\t/dev/pts/2\n\
        0\t0\t1760000100\t/dev/pts/3\n\
        0\t0\t1760000500\t/dev/pts/4\n\
        0\t0\t1760000200\t/dev/pts/5\n";
    let clock = Clock::controlled(1_000, false);
    let steps = vec![listing(clients), approving("/dev/pts/4")];
    let (outcome, calls) = stepped_flow(&clock, 250, steps);
    assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
    assert_eq!(calls.len(), 2);
    require_forwarded(&calls[1], "250");
}

#[test]
fn tmux_prompt_passes_millisecond_timeout_never_exceeding_remaining_budget() {
    let clock = Clock::controlled(1_000, false);
    let slow: Step<'_> = Box::new(|_| {
        clock.advance_to(1_060_000_000);
        output("0\t0\t500\t/dev/pts/3\n")
    });
    let (outcome, calls) = stepped_flow(&clock, 1_500, vec![slow, approving("/dev/pts/3")]);
    assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
    assert_eq!(calls.len(), 2);
    // What the discovery left, never rounded up to whole seconds.
    require_forwarded(&calls[1], "1440");
}

#[test]
fn tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup() {
    let budget = Duration::from_millis(120);
    // A hung step returns only once the timeout that it received has passed.
    let hung = |paced: &Paced| -> Step<'static> {
        let (clock, starts) = (paced.clock.clone(), paced.starter());
        Box::new(move |_| {
            clock.advance_to(1_120_000_000);
            starts();
            BoundedCommandOutcome::TimedOut
        })
    };
    let paced = Paced::at(1_000, |_, _| {});
    let (outcome, calls) = stepped_flow(&paced.clock, 120, vec![hung(&paced)]);
    assert_eq!(outcome, command_failed("tmux list-clients timed out"));
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, budget, "the discovery gets the whole budget");

    let paced = Paced::at(1_000, |_, _| {});
    let steps = vec![listing("0\t0\t100\t/dev/pts/1\n"), hung(&paced)];
    let (outcome, calls) = stepped_flow(&paced.clock, 120, steps);
    assert_eq!(outcome, timed_out());
    // Without a dismissal of the whole client.
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].1, budget, "the popup gets what is left");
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

/// Finished job of a fresh attempt with its own pool. A case that waits for an interval of the product
/// needs the clock of the system.
fn finished_attempt(clock: &Clock, decision: &[u8]) -> (tempfile::TempDir, Rc<Attempt>, Job) {
    let pool = Box::leak(Box::new(ServerPool::new()));
    let (base, attempt, mut job) = attempt_in(pool, clock, AMPLE);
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
        let (base, attempt, job) = finished_attempt(&Clock::default(), decision);
        replace_control(&base, &job);
        assert_eq!(resolve(&attempt, output("")), expected);
    }
    // A record that can never prove its release does not take a published denial back.
    let (_base, attempt, job) = finished_attempt(&Clock::default(), b"denied\n");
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
    let (base, attempt, mut job) = finished_attempt(&Paced::standing(), b"denied\n");
    job.register(finished_process());
    let has_exited = Arc::new(AtomicBool::new(false));
    let (exiting, exited) = (Arc::clone(&has_exited), Arc::new(OnceLock::new()));
    let published = Arc::clone(&exited);
    attempt.observe(Box::new(move |event| {
        if event == "published" {
            published.set(has_exited.load(Ordering::SeqCst)).unwrap();
        }
    }));
    let started = Instant::now();
    let ends = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        exiting.store(true, Ordering::SeqCst);
        job.exit();
    });
    assert_eq!(resolve(&attempt, output("")), denied(DENIED));
    assert!(started.elapsed() >= Duration::from_millis(50));
    ends.join().unwrap();
    assert_eq!(exited.get(), Some(&true), "published beside a running job");
    assert_eq!(fs::read_dir(base.path()).unwrap().count(), 0);

    let mut process = std::process::Command::new("sleep").arg("30").spawn();
    let process = process.as_mut().unwrap();
    let (base, attempt, mut job) = finished_attempt(&Paced::standing(), b"denied\n");
    job.register(i32::try_from(process.id()).unwrap());
    job.exit();
    let (killed_at, returned_at) = std::thread::scope(|scope| {
        let killer = scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(60));
            let killed_at = Instant::now();
            process.kill().unwrap();
            process.wait().unwrap();
            killed_at
        });
        assert_eq!(resolve(&attempt, output("")), denied(DENIED));
        let returned_at = Instant::now();
        (killer.join().unwrap(), returned_at)
    });
    assert!(killed_at <= returned_at, "returned beside a live process");
    assert_eq!(fs::read_dir(base.path()).unwrap().count(), 0);
}

#[test]
fn tmux_approval_needs_the_finished_record_at_its_release() {
    // The record turns into a finished one only after another state proved the release.
    let (_base, attempt, job) = finished_attempt(&Paced::standing(), b"approved\n");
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
/// disposal. Also returns how many samples saw the expired clock before the result was final. After
/// 20 s of real time the deadline passes, also when the disposal never ends, so no run hangs.
fn approve_with_late_samples(due: usize) -> (Verdict, usize) {
    let clock = Clock::controlled(1_000, false);
    let limit = 1_000_000_000 + u64::try_from(AMPLE.as_nanos()).unwrap();
    let (storage, late) = (Arc::new(OnceLock::<PathBuf>::new()), Arc::default());
    let (watched_storage, expired) = (Arc::clone(&storage), Arc::<AtomicUsize>::clone(&late));
    let (is_disposed, taken) = (AtomicBool::new(false), AtomicUsize::new(0));
    let gave_up = Arc::new(AtomicBool::new(false));
    let giving_up = Arc::clone(&gave_up);
    let (source, caller) = (clock.clone(), std::thread::current().id());
    let is_empty =
        |path: &PathBuf| fs::read_dir(path).is_ok_and(|mut names| names.next().is_none());
    let started = Instant::now();
    let watched = clock.watched(move |_| {
        let is_stuck = started.elapsed() > Duration::from_secs(20);
        if std::thread::current().id() != caller {
            // The owner stamps its finished disposal only when the caller already waits for it.
            if watched_storage.get().is_some_and(is_empty)
                && !is_disposed.swap(true, Ordering::SeqCst)
            {
                while taken.load(Ordering::SeqCst) == 0 {
                    std::thread::sleep(Duration::from_micros(100));
                }
            }
        } else if is_stuck || is_disposed.load(Ordering::SeqCst) {
            if !is_disposed.load(Ordering::SeqCst) {
                giving_up.store(true, Ordering::SeqCst);
            }
            let sample = taken.fetch_add(1, Ordering::SeqCst);
            if sample == 0 {
                // Time for the reply of the owner.
                std::thread::sleep(Duration::from_millis(5));
            }
            if is_stuck || sample >= due {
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
    assert!(!gave_up.load(Ordering::SeqCst), "the disposal never ended");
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
        approve_with_late_samples(usize::MAX),
        (Ok(ApprovalOutcome::Approved), 0)
    );
}

#[test]
fn tmux_result_needs_an_unused_name_in_the_live_tree() {
    for decision in [b"approved\n".as_slice(), b"denied\n"] {
        let (_base, attempt, job) = finished_attempt(&Clock::default(), decision);
        let outer = job.root.join("result.txt");
        write_private(&outer, b"approved\n");
        let detail = "failed to install private popup entry: the name is already in use";
        let refused = Err(PromptError::Io(detail.to_string()));
        assert_eq!(resolve(&attempt, output("")), refused);

        let (_base, attempt, job) = finished_attempt(&Clock::default(), decision);
        fs::rename(&job.root, job.root.with_file_name("moved")).unwrap();
        assert_eq!(resolve(&attempt, output("")), timed_out());
    }
}

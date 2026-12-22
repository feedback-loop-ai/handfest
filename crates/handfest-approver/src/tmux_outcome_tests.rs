//! Affirmative evidence, typed release outcomes, caller deadlines and preserved command errors on
//! both caller routes with an injected runner.

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use handfest_anchors::{AnchorError, CommandOutput, CommandRunner};

use super::tests::{finished_process, free_slots, isolated_in, sample_view, Job};
use super::tmux_attempt::{denied, timed_out, Attempt, Verdict};
use super::tmux_command::{BoundedCommandOutcome, BoundedCommandRunner};
use super::tmux_deadline::Clock;
use super::tmux_lifetime::{ServerState, LIFETIME_FILE, STATE_FILE};
use super::tmux_outcome::resolve;
use super::tmux_reservation::SERVERS;
use super::tmux_retirement::Dispatch;
use super::{AutoPrompt, DisplayDetector, TmuxPrompt};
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
            let outcome = prompt_with(route, Duration::from_millis(300), |display| {
                let mut job = Job::of(display);
                job.finish(b"approved\n");
                withhold(&mut job);
                held.replace(Some(job));
                output("")
            });
            assert_eq!(outcome, denied(reason));
            assert_eq!(
                free_slots(&SERVERS),
                free,
                "charge follows the release proof"
            );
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
    let base = tempfile::TempDir::new().unwrap();
    let limit = clock.now().plus(budget).unwrap();
    let attempt = Rc::new(Attempt::begin(clock, limit).unwrap());
    let storage = base.path().to_path_buf();
    let paths = attempt.prepare(storage, "view\n".to_string(), ServerState::Admitted);
    let (display, _) = paths.unwrap().unwrap();
    attempt.reserve(&SERVERS).unwrap();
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
                "tmux server reservation capacity exhausted".to_string()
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
        let outcome = prompt_with(route, AMPLE, |display| {
            paths.replace(display.to_path_buf());
            BoundedCommandOutcome::TimedOut
        });
        assert_eq!(outcome, timed_out());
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

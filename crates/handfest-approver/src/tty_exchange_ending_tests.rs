//! Ending, restoration, late results and failed terminal calls of the terminal prompt on real
//! pseudoterminals, with the trials of the exchange tests.

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
use rustix::termios::{tcgetattr, tcsetattr, InputModes, LocalModes, OptionalActions};

use super::terminal_tests::new_slot;
use super::tests::isolated_in;
use super::tmux_input::PopupDecision;
use super::tmux_stream_owner::Unavailable;
use super::tty_exchange::{answer_of, Refusal};
use super::tty_exchange_tests::{
    At, Probe, Screen, Trial, ACCEPTED, DENIED, EXPIRED, NOTICE, START_MS,
};
use crate::prompt::{ApprovalOutcome, PromptError};

/// The question while its line is not complete.
const OPEN_QUESTION: &str = "\nApprove and sign this mandate? [yes/N]:";
const UNFAITHFUL: &str = "terminal prompt stream does not have the required faithful settings";

/// Calls of `operation` in one approved exchange. The exchange is the same in every trial.
fn calls_of(operation: &str) -> usize {
    let ended = Trial::new(&Screen::open(|_| {})).answering(b"yes\n").run();
    ended.require_approved();
    ended.probe().count(operation)
}

/// Whether the settings are checked right after the answer was read.
fn is_recheck(probe: &Probe, at: At) -> bool {
    at == At::Before("flags") && probe.is_read()
}

/// Whether the original attributes are about to come back for the first time.
fn is_restoration(probe: &Probe, at: At) -> bool {
    at == At::Before("set_attributes") && probe.count("set_attributes") == 3
}

#[test]
fn tty_failed_restoration_decides_nothing_and_closes_the_terminal() {
    let unavailable = "terminal prompt is unavailable after a failed restoration, restart required";
    let restoration = "terminal prompt stream restoration failed";
    let denied = format!("{restoration}: {}", Errno::PERM);
    let lost = "terminal prompt lost its terminal".to_string();
    for (errno, detail) in [(Errno::PERM, &denied), (Errno::IO, &lost)] {
        for answer in [b"yes\n".as_slice(), b"no\n", b""] {
            let (screen, slot) = (Screen::open(|_| {}), new_slot());
            let trial = Trial::new(&screen).on(slot).answering(answer);
            let ended = trial.failing("set_attributes", 2, errno).run();
            ended.require_failed(detail);
            let next = Trial::new(&screen).on(slot).answering(b"yes\n").run();
            next.require_untouched(unavailable);
        }
    }
    // Settings that do not read back, and flags that cannot be set or read.
    let screen = Screen::open(|_| {});
    let mut trial = Trial::new(&screen).answering(b"yes\n");
    trial.misread = Some((calls_of("attributes") - 1, |original| {
        original.input_modes.toggle(InputModes::ICRNL);
    }));
    let differs = format!("{restoration}: readback differs from the original");
    trial.run().require_failed(&differs);
    let (sets, reads) = (calls_of("set_flags"), calls_of("flags"));
    for (operation, index) in [
        ("set_flags", sets - 2),
        ("set_flags", sets - 1),
        ("flags", reads - 2),
        ("flags", reads - 1),
    ] {
        let trial = Trial::new(&screen).answering(b"yes\n");
        let ended = trial.failing(operation, index, Errno::PERM).run();
        ended.require_failed(&denied);
    }
    // An earlier failure stays named beside the failed restoration.
    let ended = Trial::new(&screen)
        .scripted(|probe, at| {
            let is_failing = is_restoration(probe, at) || at == At::Before("discard_input");
            is_failing.then_some(Errno::PERM)
        })
        .run();
    let unarmed = format!(
        "failed to arm terminal prompt stream state: {}",
        Errno::PERM
    );
    ended.require_failed(&format!("{unarmed}; {denied}"));
}

#[test]
fn tty_settings_changed_by_someone_else_refuse_every_answer() {
    let screen = Screen::open(|_| {});
    // The last one is never completed, so its recheck follows the deadline.
    for answer in [b"yes\n".as_slice(), b"no\n", b"yes"] {
        let ended = Trial::new(&screen)
            .answering(answer)
            .once(|probe, at| {
                let is_due = is_recheck(probe, at);
                if is_due {
                    let mut settings = tcgetattr(&probe.screen.slave).unwrap();
                    settings.local_modes |= LocalModes::ECHO;
                    tcsetattr(&probe.screen.slave, OptionalActions::Now, &settings).unwrap();
                }
                is_due
            })
            .run();
        ended.require_failed(UNFAITHFUL);
    }
}

/// The change is gone again before the answer is judged, so only the checks around each written
/// text can see it. Each trial leaves its change to one of them.
#[test]
fn tty_settings_changed_for_a_moment_refuse_the_answer() {
    fn set_strip(probe: &Probe, is_on: bool) {
        let mut settings = tcgetattr(&probe.screen.slave).unwrap();
        settings.input_modes.set(InputModes::ISTRIP, is_on);
        tcsetattr(&probe.screen.slave, OptionalActions::Now, &settings).unwrap();
    }
    type Moment = fn(&Probe) -> bool;
    // The check behind the mandate has passed by then.
    let is_held: Moment = |probe| probe.now_ms() >= START_MS + 500 && probe.is_holding();
    let is_open: Moment = |probe| probe.screen.settled().ends_with(OPEN_QUESTION);
    let trials: [(Moment, Moment); 2] = [(is_held, is_open), (Probe::is_asking, Probe::is_read)];
    for (is_start, is_end) in trials {
        let steps = AtomicUsize::new(0);
        let screen = Screen::open(|_| {});
        let ended = Trial::new(&screen)
            .answering(b"yes\n")
            .scripted(move |probe, _| {
                let step = steps.load(Ordering::SeqCst);
                if (step == 0 && is_start(probe)) || (step == 1 && is_end(probe)) {
                    set_strip(probe, step == 0);
                    steps.store(step + 1, Ordering::SeqCst);
                }
                None
            })
            .run();
        ended.require_failed(UNFAITHFUL);
    }
}

#[test]
fn tty_panic_still_restores_the_terminal_and_frees_it() {
    type Moment = fn(&Probe, At) -> bool;
    let moments: [(&str, Moment); 3] = [
        ("conversation", |probe, at| {
            at == At::Before("discard_input") && probe.is_holding()
        }),
        ("recheck", is_recheck),
        ("ending clear", |probe, at| {
            at == At::Before("discard_input") && probe.is_read()
        }),
    ];
    let (screen, slot) = (Screen::open(|_| {}), new_slot());
    for (step, is_due) in moments {
        let has_panicked = Arc::new(AtomicBool::new(false));
        let panicked = Arc::clone(&has_panicked);
        let trial = Trial::new(&screen).on(slot).answering(b"yes\n");
        let ended = trial
            .scripted(move |probe, at| {
                let is_first = !panicked.load(Ordering::SeqCst) && is_due(probe, at);
                panicked.fetch_or(is_first, Ordering::SeqCst);
                assert!(!is_first, "fixture panic");
                None
            })
            .run();
        assert!(has_panicked.load(Ordering::SeqCst), "{step} was reached");
        ended.require_failed("terminal prompt panicked");
        slot.try_acquire().expect("the slot is free").cancel();
    }

    // From the restoration on a panic reaches the caller and closes the terminal.
    let trial = Trial::new(&screen).on(slot).answering(b"yes\n");
    let ended = trial
        .scripted(|probe, at| {
            assert!(!is_restoration(probe, at), "fixture panic");
            None
        })
        .run_to_a_panic();
    assert!(!ended.shown().contains(ACCEPTED));
    assert_eq!(slot.try_acquire().unwrap_err(), Unavailable::Lost);
}

#[test]
#[cfg(target_os = "linux")]
fn tty_hangup_while_waiting_is_a_disconnect() {
    let (screen, slot) = (Screen::open(|_| {}), new_slot());
    let ended = Trial::new(&screen)
        .on(slot)
        .once(|probe, at| {
            // The question comes 1025 ms after the start. Later the clock moves only in the wait.
            let is_waiting = at == At::Sample && probe.now_ms() >= START_MS + 2_000;
            if is_waiting {
                probe.screen.hang_up();
            }
            is_waiting
        })
        .run();
    let detail = "terminal prompt disconnected; terminal prompt lost its terminal";
    assert_eq!(ended.result, Err(PromptError::Io(detail.to_string())));
    assert_eq!(slot.try_acquire().unwrap_err(), Unavailable::Lost);
}

#[test]
#[cfg(target_os = "linux")]
fn tty_accepted_line_that_cannot_be_written_approves_nothing() {
    let last = calls_of("flags");
    let (screen, slot) = (Screen::open(|_| {}), new_slot());
    let ended = Trial::new(&screen)
        .on(slot)
        .answering(b"yes\n")
        .once(move |probe, at| {
            // The restoration is complete with the result of this call.
            let is_restored = at == At::After("flags") && probe.count("flags") == last;
            if is_restored {
                probe.screen.hang_up();
            }
            is_restored
        })
        .run();
    let detail = format!("failed to write terminal prompt output: {}", Errno::IO);
    assert_eq!(ended.result, Err(PromptError::Io(detail)));
    let reserved = slot.try_acquire();
    reserved.expect("the restoration was verified").cancel();
}

/// Stops the output with the last call of the restoration and runs `waiting` at each clock sample
/// behind it, with the number of that sample. The first samples belong to the decision and to the
/// first attempt to write.
fn stopping_the_outcome_line(
    trial: Trial,
    waiting: impl Fn(&Probe, usize) + Send + Sync + 'static,
) -> Trial {
    let last = calls_of("flags");
    let samples = AtomicUsize::new(0);
    let is_stopped = AtomicBool::new(false);
    trial.scripted(move |probe, at| {
        if at == At::After("flags") && probe.count("flags") == last {
            probe.screen.stop_output();
            is_stopped.store(true, Ordering::SeqCst);
        }
        if at == At::Sample && is_stopped.load(Ordering::SeqCst) {
            waiting(probe, samples.fetch_add(1, Ordering::SeqCst));
        }
        None
    })
}

/// Runs `blocked` once the outcome line is seen waiting. The output resumes behind it.
fn blocking_the_outcome_line(
    trial: Trial,
    blocked: impl Fn(&Probe) + Send + Sync + 'static,
) -> Trial {
    stopping_the_outcome_line(trial, move |probe, sample| {
        if sample == 5 {
            blocked(probe);
            probe.screen.resume_output();
        }
    })
}

#[test]
fn tty_accepted_line_that_comes_late_approves_nothing() {
    let screen = Screen::open(|_| {});
    let trial = Trial::new(&screen).answering(b"yes\n");
    let late = |probe: &Probe| probe.advance_to(START_MS + 5_000);
    let ended = blocking_the_outcome_line(trial, late).run();
    ended.require_denied(EXPIRED);

    // A line that waits and still comes in time keeps the approval.
    let trial = Trial::new(&screen).answering(b"yes\n");
    let ended = blocking_the_outcome_line(trial, |_| {}).run();
    ended.require_approved();
}

#[test]
fn tty_not_approved_line_is_given_up_after_its_own_grace() {
    // The answer comes long before the deadline, or never and the deadline has passed.
    for (answer, reason) in [(Some(b"no\n"), DENIED), (None, EXPIRED)] {
        let (screen, slot) = (Screen::open(|_| {}), new_slot());
        let mut trial = Trial::new(&screen).on(slot);
        if let Some(answer) = answer {
            trial = trial.answering(answer);
        }
        let stopped_ms = AtomicU64::new(0);
        let is_kept = Arc::new(AtomicBool::new(false));
        let is_overdue = Arc::new(AtomicBool::new(false));
        let (kept, overdue) = (Arc::clone(&is_kept), Arc::clone(&is_overdue));
        let ended = stopping_the_outcome_line(trial, move |probe, sample| {
            let grace_from = |ms| stopped_ms.load(Ordering::SeqCst) + ms;
            match sample {
                0 => stopped_ms.store(probe.now_ms(), Ordering::SeqCst),
                6 => probe.advance_to(grace_from(249)),
                // Several attempts later the line still waits. One millisecond more ends it.
                16 => {
                    kept.store(true, Ordering::SeqCst);
                    probe.advance_to(grace_from(250));
                }
                // A line without its bound is let out, so that the exchange ends and this fails.
                26 => {
                    overdue.store(true, Ordering::SeqCst);
                    probe.screen.resume_output();
                }
                _ => {}
            }
        })
        .run();
        screen.resume_output();
        let denied = ApprovalOutcome::Denied {
            reason: reason.to_string(),
        };
        assert_eq!(ended.result, Ok(denied));
        assert!(is_kept.load(Ordering::SeqCst), "{reason}: given up early");
        assert!(!is_overdue.load(Ordering::SeqCst), "{reason}: still held");
        assert!(ended.is_unchanged);
        assert!(!ended.shown().contains("Not approved"), "{reason}");
        slot.try_acquire().expect("the slot is free").cancel();
    }
}

#[test]
fn tty_terminal_is_held_until_its_outcome_line_is_written() {
    let (screen, slot) = (Screen::open(|_| {}), new_slot());
    let second = Arc::new(Mutex::new(None));
    let refused = Arc::clone(&second);
    let trial = Trial::new(&screen).on(slot).answering(b"no\n");
    let ended = blocking_the_outcome_line(trial, move |_| {
        let other = Screen::open(|_| {});
        let ended = Trial::new(&other).on(slot).within_ms(0).run();
        *refused.lock().unwrap() = Some(ended);
    })
    .run();
    ended.require_denied(DENIED);
    let second = second.lock().unwrap().take().expect("a second request");
    second.require_untouched("terminal prompt is already in use by this process");
    slot.try_acquire().expect("the slot is free").cancel();
}

#[test]
fn tty_restoration_past_the_deadline_is_a_timeout() {
    let screen = Screen::open(|_| {});
    for answer in [b"yes\n".as_slice(), b"no\n"] {
        let trial = Trial::new(&screen).answering(answer);
        let ended = trial
            .once(|probe, at| {
                let is_due = is_restoration(probe, at);
                if is_due {
                    probe.advance_to(START_MS + 5_000);
                }
                is_due
            })
            .run();
        ended.require_denied(EXPIRED);
    }
}

#[test]
fn tty_every_failed_terminal_call_refuses() {
    let detail = |action| {
        let errno = Errno::NOMEM;
        format!("failed to {action} terminal prompt stream state: {errno}")
    };
    let (screen, slot) = (Screen::open(|_| {}), new_slot());
    let failing = |operation, index| {
        let trial = Trial::new(&screen).on(slot).answering(b"yes\n");
        trial.failing(operation, index, Errno::NOMEM).run()
    };
    // Before the takeover nothing is touched and the next request is asked.
    for operation in ["flags", "attributes"] {
        for index in 0..2 {
            failing(operation, index).require_untouched(&detail("read"));
            let next = Trial::new(&screen).on(slot).answering(b"yes\n").run();
            next.require_approved();
        }
    }
    for operation in ["set_flags", "set_attributes"] {
        for index in 0..2 {
            let ended = failing(operation, index);
            ended.require_failed(&detail("change"));
            assert!(!ended.shown().contains(NOTICE), "{operation} {index}");
        }
    }
    // Every readback from the takeover to the ending. The last two belong to the restoration.
    for operation in ["flags", "attributes"] {
        for index in 2..calls_of(operation) - 2 {
            failing(operation, index).require_failed(&detail("verify"));
        }
    }
    for index in 0..calls_of("discard_input") {
        failing("discard_input", index).require_failed(&detail("arm"));
    }

    // Descriptors that do not serve their direction.
    let mut trial = Trial::new(&screen).on(slot);
    trial.channel.input = screen.direction(OFlags::WRONLY);
    let unreadable = format!("failed to read terminal prompt input: {}", Errno::BADF);
    trial.run().require_failed(&unreadable);
    let mut trial = Trial::new(&screen).on(slot);
    trial.channel.output = screen.direction(OFlags::RDONLY);
    let unwritable = format!("failed to write terminal prompt output: {}", Errno::BADF);
    let ended = trial.run();
    assert_eq!(ended.result, Err(PromptError::Io(unwritable)));
    assert!(ended.is_unchanged);
    assert_eq!(ended.shown(), "");
}

#[test]
fn tty_exhausted_descriptors_refuse_untouched() {
    // The limit applies to a whole process, so this case has one of its own.
    let test = "tmux::tty_exchange_ending_tests::tty_exhausted_descriptors_refuse_untouched";
    isolated_in(test, "descriptor_limit", |_| {
        let (screen, slot) = (Screen::open(|_| {}), new_slot());
        let before = getrlimit(Resource::Nofile);
        // First neither direction can be duplicated, then only the input.
        for spare in 0..=1 {
            let trial = Trial::new(&screen).on(slot);
            // The lowest free number is the first one that a limit without a spare excludes.
            let free = screen.slave.try_clone().unwrap().as_raw_fd();
            let current = Some(u64::try_from(free).unwrap() + spare);
            setrlimit(Resource::Nofile, Rlimit { current, ..before }).unwrap();
            let ended = trial.run();
            setrlimit(Resource::Nofile, before).unwrap();
            let detail = "terminal prompt descriptor could not be duplicated";
            ended.require_untouched(&format!("{detail}: {}", Errno::MFILE));
        }
        let next = Trial::new(&screen).on(slot).answering(b"yes\n").run();
        next.require_approved();
    });
}

#[test]
fn tty_cancelled_observation_never_approves() {
    // This source never cancels. If it did, that would be a failure.
    let refusal = Refusal::Failed("terminal prompt was cancelled".to_string());
    assert_eq!(answer_of(PopupDecision::Cancelled), Err(refusal));
}

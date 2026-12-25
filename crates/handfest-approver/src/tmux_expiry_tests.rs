//! Expiry at the question and a late refusal of the managed foreground on a clock that only the
//! test moves. The real program reads the system clock, so it cannot be led to either step.

use std::fs::File;
use std::os::unix::fs::FileExt;

use rustix::fs::{flock, FlockOperation};

use super::tests::{eventually, failed, faultless, Attempt, Family, EXPIRED};
use super::tmux::tmux_deadline::{Clock, Tick};

const REGISTRATION_BYTES: usize = 21;

/// Family of an attempt with one second left on a still clock.
fn still_family() -> (Family, Clock, Tick) {
    let clock = Clock::controlled(1_000, false);
    let limit = Tick::from_ns(2_000_000_000);
    let family = Family::new(Attempt::new(clock.clone(), limit));
    (family, clock, limit)
}

#[test]
fn tmux_managed_expiry_at_the_question_restores_and_leaves_nothing() {
    let (family, clock, limit) = still_family();
    let before = family.terminal.settings();
    let expiring = family
        .terminal
        .at_question(move |_| clock.set_ns(limit.ns()));
    assert_eq!(family.run(faultless()), EXPIRED);
    expiring.join().unwrap();
    family.attempt.require_no_proposal();
    assert_eq!(family.attempt.state(), "Z");
    assert_eq!(family.terminal.settings(), before);
    assert_eq!(family.attempt.registered().len(), REGISTRATION_BYTES);
}

#[test]
fn tmux_waiting_job_acknowledges_a_late_refusal() {
    let (family, clock, limit) = still_family();
    let before = family.terminal.settings();
    let path = family.attempt.ownership().join("server.state");
    let state = File::options().read(true).write(true).open(path).unwrap();
    state.write_all_at(b"W", 0).unwrap();
    let seen = clock.samples(None);
    let refusing = std::thread::spawn(move || {
        eventually("waiting job", || clock.samples(None) >= seen + 20);
        flock(&state, FlockOperation::LockExclusive).unwrap();
        let mut recorded = [0; 1];
        state.read_exact_at(&mut recorded, 0).unwrap();
        assert_eq!(&recorded, b"W", "the job still waits");
        state.write_all_at(b"X", 0).unwrap();
        flock(&state, FlockOperation::Unlock).unwrap();
        assert!(clock.now().is_before(limit), "refused in time");
    });
    let exit = family.run(faultless());
    refusing.join().unwrap();
    assert_eq!(exit, failed("popup job registration was refused"));
    assert_eq!(family.attempt.state(), "Y", "the refusal is acknowledged");
    family.attempt.require_no_proposal();
    assert_eq!(family.terminal.settings(), before);
    assert_eq!(family.attempt.registered().len(), REGISTRATION_BYTES);
}

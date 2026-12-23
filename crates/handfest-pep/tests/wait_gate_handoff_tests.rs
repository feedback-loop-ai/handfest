//! The one attempt of a handoff, and what each result of an attempt tells (HF-208).

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};

use handfest_core::gate::RevocationSnapshot;
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_pep::{
    EndCause, NotAttempted, Outcome, RegistrationId, RevocationSourceUnavailable,
    ServerRevocations, SourceFault, Withholding,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/wait_gate.rs"]
mod support;

use support::base::{caller, NOW};
use support::{
    chain_until, limits, only, patient, reading, At, Feed, Offer, Server, Used, Waits, WATCH,
};

const PERMIT: VerdictV2 = VerdictV2::Permit;

fn deny(byte: u8) -> VerdictV2 {
    VerdictV2::Deny(RefusalCode::from_u8(byte).unwrap())
}

fn stored_only(server: &Server) -> Waits {
    server.waits(limits(), ServerRevocations::StoredOnly)
}

/// A handoff with nothing unusual.
fn handoff() -> Offer<'static> {
    Offer {
        handoff: true,
        ..Offer::default()
    }
}

/// A fake provider that only counts what it was told to send.
#[derive(Default)]
struct Provider(Cell<u32>);

impl Provider {
    fn send(&self) -> Result<&'static str, &'static str> {
        self.0.set(self.0.get() + 1);
        Ok("sent")
    }
}

/// Hands the queued send of `id` to `provider`.
fn send(server: &Server, waits: &mut Waits, id: RegistrationId, provider: &Provider) -> Used {
    let offer = Offer {
        using: &|_| provider.send(),
        ..handoff()
    };
    server.offer(waits, id, offer)
}

#[track_caller]
fn not_attempted(attempt: &Used) -> NotAttempted {
    match &attempt.outcome {
        Outcome::NotAttempted(cause) => *cause,
        other => panic!("attempted: {other:?}"),
    }
}

/// Another handoff of `id` finds no registration and reaches neither the gate nor the provider.
/// Returns the endings of `id` that were still to be reported.
#[track_caller]
fn assert_closed(server: &Server, waits: &mut Waits, id: RegistrationId) -> Vec<EndCause> {
    server.script.calls();
    let provider = Provider::default();
    let attempt = send(server, waits, id, &provider);
    assert_eq!(not_attempted(&attempt), NotAttempted::NotOpen);
    assert_eq!(server.script.calls(), [""; 0]);
    assert_eq!(provider.0.get(), 0);
    let causes = attempt.ended.into_iter().map(|ended| {
        assert_eq!(ended.id, id);
        ended.cause
    });
    causes.collect()
}

#[test]
fn a_revoked_queued_send_stays_unsent_and_a_permitted_one_is_sent_once() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let permitted = server.register(&mut waits);
    let revoked = server.register(&mut waits);
    let provider = Provider::default();
    let attempt = send(&server, &mut waits, permitted, &provider);
    let Outcome::Used { used, record } = &attempt.outcome else {
        panic!("{attempt:?}");
    };
    assert_eq!((*used, provider.0.get()), (Ok("sent"), 1));
    assert_eq!(record.receipt.verdict(), PERMIT);
    assert_eq!(only(&attempt.ended, permitted), &EndCause::HandedOff);
    assert_eq!(assert_closed(&server, &mut waits, permitted), []);

    server.site.revoke(1, server.grant(1));
    let attempt = send(&server, &mut waits, revoked, &provider);
    let Outcome::Refused(refused) = &attempt.outcome else {
        panic!("{attempt:?}");
    };
    assert_eq!(refused.refusal.code.as_u8(), 9);
    let ending = EndCause::Refused(refused.refusal.clone());
    assert_eq!(only(&attempt.ended, revoked), &ending);
    assert_eq!(assert_closed(&server, &mut waits, revoked), []);
    assert_eq!(provider.0.get(), 1);
    assert_eq!(server.verdicts(), [PERMIT, deny(9)]);
    assert_eq!(server.charged(), vec![(1, "1.5".into()); 2]);
}

/// What the server can tell apart. An unknown state is not a promise that nothing was recorded.
fn kind(attempt: &Used) -> &'static str {
    match &attempt.outcome {
        Outcome::NotAttempted(_) => "not attempted",
        Outcome::Refused(_) => "refused",
        Outcome::LedgerUnknown(_) => "unknown",
        Outcome::Withheld { .. } => "withheld",
        Outcome::Used { used: Ok(_), .. } => "used",
        Outcome::Used { used: Err(_), .. } => "failed",
    }
}

#[test]
fn a_handoff_is_attempted_once_whatever_became_of_it() {
    type Prepare = fn(&Server);
    let quiet: Prepare = |_| {};
    let slow: Prepare = |server| {
        let time = server.time.clone();
        server.script.on("commit", At::After, move || time.pass(2));
    };
    let persists: Prepare = |server| server.script.fail("commit", At::After);
    let early: Prepare = |server| server.script.fail("screen", At::Before);
    let failing = Offer {
        using: &|_| Err("rejected"),
        ..handoff()
    };
    let shut = Offer {
        opens: false,
        ..handoff()
    };
    for (expected, prepare, offer, uses, held) in [
        ("used", quiet, handoff(), 1, vec![PERMIT]),
        ("failed", quiet, failing, 1, vec![PERMIT]),
        ("withheld", slow, handoff(), 0, vec![PERMIT]),
        ("refused", quiet, shut, 0, vec![deny(1)]),
        ("unknown", persists, handoff(), 0, vec![PERMIT]),
        ("unknown", early, handoff(), 0, vec![]),
    ] {
        let server = Server::new();
        let mut waits = stored_only(&server);
        let id = server.register(&mut waits);
        prepare(&server);
        let attempt = server.offer(&mut waits, id, offer);
        assert_eq!(kind(&attempt), expected);
        assert_eq!(only(&attempt.ended, id), &EndCause::HandedOff, "{expected}");
        assert_eq!(server.uses.get(), uses, "{expected}");
        assert_eq!(server.verdicts(), held, "{expected}");
        assert_eq!(assert_closed(&server, &mut waits, id), []);
    }
}

#[test]
fn a_panic_closes_a_handoff_and_the_next_call_reports_it() {
    let observing = Offer {
        during: &|| panic!("the view fails"),
        ..handoff()
    };
    let using = Offer {
        using: &|_| panic!("the provider fails"),
        ..handoff()
    };
    for (offer, held) in [(observing, vec![]), (using, vec![PERMIT])] {
        let server = Server::new();
        let mut waits = stored_only(&server);
        let id = server.register(&mut waits);
        let run = AssertUnwindSafe(|| server.offer(&mut waits, id, offer));
        assert!(catch_unwind(run).is_err());
        assert_eq!(server.verdicts(), held);
        let reported = assert_closed(&server, &mut waits, id);
        assert_eq!(reported, [EndCause::HandedOff]);
    }
}

#[test]
fn a_source_that_panics_closes_a_handoff_before_the_gate_is_asked() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let id = server.register(&mut waits);
    feed.answers(|| panic!("the source fails"));
    server.script.calls();
    let run = AssertUnwindSafe(|| server.offer(&mut waits, id, handoff()));
    assert!(catch_unwind(run).is_err());
    assert_eq!(server.script.calls(), [""; 0]);
    let reported = assert_closed(&server, &mut waits, id);
    assert_eq!(reported, [EndCause::HandedOff]);
}

#[test]
fn a_handoff_that_never_asked_the_gate_stays_open() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let id = server.register(&mut waits);
    let provider = Provider::default();
    feed.answers(|| Err(RevocationSourceUnavailable));
    let attempt = send(&server, &mut waits, id, &provider);
    let fault = NotAttempted::Revocations(SourceFault::Unavailable);
    assert_eq!(not_attempted(&attempt), fault);
    assert_eq!(attempt.ended, []);
    let outside = Offer {
        resource: "org/out/1",
        ..handoff()
    };
    let attempt = server.offer(&mut waits, id, outside);
    assert_eq!(not_attempted(&attempt), NotAttempted::Unwatched);
    assert_eq!(attempt.ended, []);
    feed.answers(|| Ok(reading(&RevocationSnapshot::new(), NOW)));
    let attempt = send(&server, &mut waits, id, &provider);
    assert_eq!(kind(&attempt), "used");
    assert_eq!(provider.0.get(), 1);
}

/// The causes that end any registration are listed instead of the attempt.
#[test]
fn a_handoff_that_a_lifetime_a_clock_or_a_window_ends_says_so() {
    let run = |server: &Server, after: u64| {
        let mut waits = server.waits(patient(), ServerRevocations::StoredOnly);
        let id = server.register(&mut waits);
        let time = server.time.clone();
        let act = move || match after {
            0 => time.set_wall(NOW - 1),
            seconds => time.pass(seconds),
        };
        server.script.on("commit", At::After, act);
        let attempt = send(server, &mut waits, id, &Provider::default());
        let ending = only(&attempt.ended, id).clone();
        let Outcome::Withheld { cause, .. } = attempt.outcome else {
            panic!("{:?}", attempt.outcome);
        };
        (cause, ending)
    };
    let lapsed = run(&Server::new(), 3_600);
    assert_eq!(lapsed, (Withholding::Lapsed, EndCause::Lapsed));
    let back = run(&Server::new(), 0);
    assert_eq!(back, (Withholding::ClockWentBack, EndCause::ClockWentBack));
    let server = Server::with(chain_until(&WATCH, NOW + 10));
    let (cause, ending) = run(&server, 20);
    let Withholding::Judgment(Some(refusal)) = cause else {
        panic!("{cause:?}");
    };
    assert_eq!(ending, EndCause::Unrecorded(refusal));
}

/// A host that stops between the commit and the use leaves what a withheld permit leaves.
#[test]
fn the_ledger_does_not_tell_a_withheld_permit_from_a_used_one() {
    let state = |slow: bool| {
        let server = Server::new();
        let mut waits = stored_only(&server);
        let id = server.register(&mut waits);
        if slow {
            let time = server.time.clone();
            server.script.on("commit", At::After, move || time.pass(2));
        }
        let attempt = send(&server, &mut waits, id, &Provider::default());
        assert_eq!(kind(&attempt), if slow { "withheld" } else { "used" });
        let ledger = server.site.open();
        let hashes = ledger.verified_chain_hashes().unwrap();
        (hashes, ledger.list_receipts().unwrap(), server.charged())
    };
    assert_eq!(state(true), state(false));
}

#[test]
fn a_cancelled_handoff_is_reported_to_its_canceller_alone() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    let canceller = waits.canceller();
    let offer = Offer {
        during: &|| assert!(canceller.cancel(&caller(), id).is_some()),
        ..handoff()
    };
    let attempt = server.offer(&mut waits, id, offer);
    let Outcome::Withheld { cause, .. } = &attempt.outcome else {
        panic!("{attempt:?}");
    };
    assert_eq!(*cause, Withholding::Cancelled);
    assert_eq!(attempt.ended, []);
    assert_eq!(assert_closed(&server, &mut waits, id), []);
}

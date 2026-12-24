//! Loss of contact with the ledger, the revocation source, the resource or the fact source, and
//! what may happen after it (HF-208).

use handfest_core::gate::{RefusalCause, RevocationSnapshot};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_ledger::LedgerError;
use handfest_pep::{
    EndCause, FactProvider, FactQuery, FactsUnavailable, GateOutcome, NotAttempted, NotRegistered,
    Outcome, RegistrationId, RevocationSourceUnavailable, ServerRevocations, SourceFault,
    Withholding,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/wait_gate.rs"]
mod support;

use support::base::{call, caller, Answer, END};
use support::{
    chain_until, check, limits, only, reading, watching, At, Feed, Offer, Server, Used, Waits,
    FACTLESS, FIRST, FOLDER,
};

const PERMIT: VerdictV2 = VerdictV2::Permit;

fn deny(byte: u8) -> VerdictV2 {
    VerdictV2::Deny(RefusalCode::from_u8(byte).unwrap())
}

fn stored_only(server: &Server) -> Waits {
    server.waits(limits(), ServerRevocations::StoredOnly)
}

#[track_caller]
fn assert_used(attempt: &Used) {
    assert_eq!(attempt.ended, []);
    let used = matches!(attempt.outcome, Outcome::Used { used: Ok(_), .. });
    assert!(used, "{attempt:?}");
}

/// After contact is back nothing has been disclosed, the ledger holds `before` and the wait is
/// open. Nothing is delivered later on its own: one newly offered event has its own receipt.
#[track_caller]
fn assert_resumes(server: &Server, waits: &mut Waits, id: RegistrationId, before: &[VerdictV2]) {
    assert_eq!(check(waits).ended, []);
    assert_eq!(server.uses.get(), 0);
    assert_eq!(server.verdicts(), before);
    assert_used(&server.deliver(waits, id));
    assert_eq!(server.uses.get(), 1);
    assert_eq!(server.verdicts(), [before, &[PERMIT]].concat());
}

#[test]
fn a_ledger_error_runs_no_use_and_leaves_the_wait_open() {
    // What the ledger holds depends on where it failed. The result does not claim to know it.
    for (method, at, opens, held) in [
        ("screen", At::Before, true, vec![]),
        ("screen", At::After, true, vec![]),
        ("unavailable", At::Before, false, vec![]),
        ("unavailable", At::After, false, vec![deny(1)]),
        ("commit", At::Before, true, vec![]),
        ("commit", At::After, true, vec![PERMIT]),
    ] {
        let server = Server::new();
        let mut waits = stored_only(&server);
        let id = server.register(&mut waits);
        server.script.fail(method, at);
        let offer = Offer {
            opens,
            ..Offer::default()
        };
        let attempt = server.offer(&mut waits, id, offer);
        assert_eq!(attempt.ended, []);
        let Outcome::LedgerUnknown(LedgerError::Storage(text)) = attempt.outcome else {
            panic!("{method} {at:?}: {:?}", attempt.outcome);
        };
        assert_eq!(text, "injected");
        assert_resumes(&server, &mut waits, id, &held);
    }
}

#[test]
fn a_ledger_error_at_registration_opens_nothing() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    server.script.fail("screen", At::After);
    let registering = server.watch(&mut waits, &caller(), FOLDER);
    let unknown = matches!(registering.outcome, Err(NotRegistered::LedgerUnknown(_)));
    assert!(unknown, "{registering:?}");
    let report = waits.check(|_| panic!("a registration is open"));
    assert_eq!(report.ended, []);
}

#[test]
fn a_source_that_is_unavailable_or_too_old_withholds_the_event_uncharged() {
    for fault in [SourceFault::Unavailable, SourceFault::TooOld] {
        let server = Server::new();
        let feed = Feed::current(&server.time, RevocationSnapshot::new());
        let mut waits = server.waits(limits(), feed.source());
        let id = server.register(&mut waits);
        let old = Ok(reading(&RevocationSnapshot::new(), server.time.wall() - 2));
        let unavailable = fault == SourceFault::Unavailable;
        feed.answers(move || {
            if unavailable {
                Err(RevocationSourceUnavailable)
            } else {
                old.clone()
            }
        });
        server.script.calls();
        let attempt = server.deliver(&mut waits, id);
        assert_eq!(attempt.ended, []);
        let shown = format!("NotAttempted(Revocations({fault:?}))");
        assert_eq!(format!("{:?}", attempt.outcome), shown);
        let Outcome::NotAttempted(cause) = attempt.outcome else {
            panic!("{:?}", attempt.outcome);
        };
        assert_eq!(cause, NotAttempted::Revocations(fault));
        assert_eq!(server.script.calls(), [""; 0]);
        let now = Ok(reading(&RevocationSnapshot::new(), server.time.wall()));
        feed.answers(move || now.clone());
        assert_resumes(&server, &mut waits, id, &[]);
    }
}

#[test]
fn a_view_that_cannot_open_or_answer_runs_no_use_and_leaves_the_wait_open() {
    // The grants need the facts here, so the gate itself refuses them as unknown.
    for (opens, answers, byte) in [(false, true, 1), (true, false, 38)] {
        let server = Server::new();
        let mut waits = stored_only(&server);
        let id = server.register(&mut waits);
        let offer = Offer {
            opens,
            answers,
            ..Offer::default()
        };
        let attempt = server.offer(&mut waits, id, offer);
        assert_eq!(attempt.ended, []);
        let Outcome::Refused(refused) = attempt.outcome else {
            panic!("{:?}", attempt.outcome);
        };
        assert_eq!(refused.refusal.code.as_u8(), byte);
        let unavailable = refused.refusal.cause == RefusalCause::ResourceUnavailable;
        assert_eq!(unavailable, !opens);
        assert_resumes(&server, &mut waits, id, &[deny(byte)]);
    }
}

struct Failing;

impl FactProvider for Failing {
    fn observe(&mut self, _: &FactQuery<'_>) -> Answer {
        Err(FactsUnavailable)
    }
}

/// The gate decides grants that need no fact as if the source had answered. A wait does not.
#[test]
fn a_failed_fact_source_withholds_the_event_also_where_no_grant_needs_a_fact() {
    let server = Server::with(chain_until(&[FACTLESS; 2], END));
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    let failing = Offer {
        answers: false,
        ..Offer::default()
    };
    let attempt = server.offer(&mut waits, id, failing);
    assert_eq!(attempt.ended, []);
    let Outcome::Withheld { cause, record } = attempt.outcome else {
        panic!("{:?}", attempt.outcome);
    };
    assert_eq!(cause, Withholding::FactSourceFailed);
    assert_eq!(record.receipt.verdict(), PERMIT);
    assert_eq!(server.charged()[1].0, 1);
    assert_resumes(&server, &mut waits, id, &[PERMIT]);

    let single = server.gate().enforce(
        call(&server.chain, &caller(), &watching(FIRST)),
        |_| Ok(Failing),
        |_, _| Ok::<_, ()>("shown"),
    );
    let used = matches!(single, Ok(GateOutcome::Permitted { used: Ok(_), .. }));
    assert!(used);
}

#[test]
fn a_revocation_recorded_during_an_outage_refuses_the_next_event() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    server.script.fail("screen", At::Before);
    let failed = server.deliver(&mut waits, id);
    assert!(matches!(failed.outcome, Outcome::LedgerUnknown(_)));
    server.site.revoke(1, server.grant(1));
    let attempt = server.deliver(&mut waits, id);
    let Outcome::Refused(refused) = &attempt.outcome else {
        panic!("{attempt:?}");
    };
    assert_eq!(refused.refusal.code.as_u8(), 9);
    let ending = EndCause::Refused(refused.refusal.clone());
    assert_eq!(only(&attempt.ended, id), &ending);
    assert_eq!(server.uses.get(), 0);
}

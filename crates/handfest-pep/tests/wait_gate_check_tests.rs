//! The recheck of idle registrations: what it reads, ends, records and reports (HF-208).

use std::time::Duration;

use handfest_core::gate::{RevocationSnapshot, VerifiedMandate};
use handfest_core::receipt::{EvidenceBlinding, RefusalCode, VerdictV2};
use handfest_ledger::LedgerError;
use handfest_pep::{
    CheckReport, EndCause, Ended, NotRegistered, Outcome, RegistrationId, RevocationSource,
    RevocationSourceUnavailable, ServerRevocations, SourceFault, SourceReading, WaitLimits,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/wait_gate.rs"]
mod support;

use support::base::{call, caller, END, NOW};
use support::{
    chain_until, check, known, limits, only, patient, reading, revocation_from, watching, At, Feed,
    Server, Time, Waits, FOLDER, WATCH,
};

/// The codes of an expired proof and of a revoked grant.
const EXPIRED: u8 = 6;
const REVOKED: u8 = 9;

fn deny(byte: u8) -> VerdictV2 {
    VerdictV2::Deny(RefusalCode::from_u8(byte).unwrap())
}

fn stored_only(server: &Server) -> Waits {
    server.waits(limits(), ServerRevocations::StoredOnly)
}

/// Registers the caller with a chain of their own.
fn register_chain(waits: &mut Waits, chain: &[VerifiedMandate]) -> RegistrationId {
    let registering = waits.register(call(chain, &caller(), &watching(FOLDER)));
    registering.outcome.unwrap()
}

/// A second grant of the same root to the same holder. It is not revoked with the first one.
fn sibling() -> Vec<VerifiedMandate> {
    let child = WATCH[1].replace("LIMIT 5 calls", "LIMIT 4 calls");
    chain_until(&[WATCH[0], &child], END)
}

/// The refusal codes of the endings that the ledger holds, each beside its one record.
#[track_caller]
fn recorded(report: &CheckReport) -> Vec<(RegistrationId, u8)> {
    let ended = report.ended.iter().map(|ended| match &ended.cause {
        EndCause::Refused(refusal) => (ended.id, refusal.code.as_u8()),
        other => panic!("{other:?}"),
    });
    let ended: Vec<_> = ended.collect();
    let records = report.records.iter().map(|(id, record)| {
        assert!(record.receipt.charges().is_empty());
        match record.receipt.verdict() {
            VerdictV2::Deny(code) => (*id, code.as_u8()),
            VerdictV2::Permit => panic!("a permit"),
        }
    });
    assert_eq!(ended, records.collect::<Vec<_>>());
    ended
}

#[track_caller]
fn assert_quiet(report: &CheckReport) {
    assert_eq!((report.ended.len(), report.records.len()), (0, 0));
    assert!(report.ledger_failure.is_none(), "{report:?}");
}

#[track_caller]
fn assert_open(server: &Server, waits: &mut Waits, id: RegistrationId) {
    let attempt = server.deliver(waits, id);
    assert!(
        matches!(attempt.outcome, Outcome::Used { .. }),
        "{attempt:?}"
    );
}

#[test]
fn a_check_that_ends_nothing_reads_once_and_writes_nothing() {
    let server = Server::new();
    let mut waits = server.waits(patient(), ServerRevocations::StoredOnly);
    let ids = [(); 3].map(|()| server.register(&mut waits));
    server.script.calls();
    let mut asked = Vec::new();
    let report = waits.check(|id| {
        asked.push(id);
        EvidenceBlinding::new([9; 32])
    });
    assert_quiet(&report);
    assert_eq!(report.source_failure, None);
    assert_eq!(asked, ids);
    assert_eq!(server.script.calls(), ["read"]);
    assert_eq!(server.verdicts(), []);
    let due = server.time.monotonic() + Duration::from_secs(60);
    assert_eq!(report.next_due, due);

    // The due time counts from the start of the check, however long it took.
    let time = server.time.clone();
    server.script.on("read", At::After, move || time.pass(5));
    assert_eq!(check(&mut waits).next_due, due);
}

/// Another handle holds SQLite's shared lock, which an exclusive transaction cannot pass.
#[test]
fn a_check_passes_a_lock_that_stops_an_exclusive_transaction() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    let reader = server.site.open();
    let held = reader.with_read_snapshot(|_| {
        let report = check(&mut waits);
        assert_quiet(&report);
        let busy = server.deliver(&mut waits, id).outcome;
        assert!(
            matches!(&busy, Outcome::LedgerUnknown(LedgerError::Storage(text)) if text.contains("locked")),
            "{busy:?}"
        );
        Ok(())
    });
    held.unwrap();
    assert_open(&server, &mut waits, id);
}

#[test]
fn an_expiry_or_a_stored_revocation_ends_each_idle_wait_with_one_denial() {
    for byte in [EXPIRED, REVOKED] {
        let server = Server::with(chain_until(&WATCH, NOW + 600));
        let mut waits = stored_only(&server);
        let first = server.register(&mut waits);
        let second = server.register(&mut waits);
        let unaffected = register_chain(&mut waits, &sibling());
        server.script.calls();
        if byte == EXPIRED {
            server.time.pass(600);
        } else {
            server.site.revoke(1, server.grant(1));
        }
        let report = check(&mut waits);
        assert_eq!(recorded(&report), [(first, byte), (second, byte)]);
        assert_eq!(
            (report.source_failure, report.ledger_failure.is_none()),
            (None, true)
        );
        assert_eq!(server.script.calls(), ["read", "screen", "screen"]);
        assert_eq!(server.verdicts(), [deny(byte); 2]);
        assert_eq!(server.charged(), vec![(0, "0".into()); 2]);

        // Nothing is ended, recorded or reported a second time.
        assert_quiet(&check(&mut waits));
        assert_eq!(server.script.calls(), ["read"]);
        assert_eq!(server.verdicts(), [deny(byte); 2]);
        assert_open(&server, &mut waits, unaffected);
        assert_eq!(server.uses.get(), 1);
    }
}

/// How a source fails, by the time that it states, or none where it does not answer.
type Stated = fn(&Time) -> Option<i64>;

#[test]
fn a_source_that_fails_is_reported_and_stops_no_ending_that_the_ledger_supports() {
    let cases: [(Stated, SourceFault); 3] = [
        (|_| None, SourceFault::Unavailable),
        (|time| Some(time.wall() - 2), SourceFault::TooOld),
        (|time| Some(time.wall() + 1), SourceFault::FromTheFuture),
    ];
    for (stated, fault) in cases {
        let server = Server::new();
        let feed = Feed::current(&server.time, RevocationSnapshot::new());
        let mut waits = server.waits(limits(), feed.source());
        let revoked = server.register(&mut waits);
        let permitted = register_chain(&mut waits, &sibling());
        server.site.revoke(1, server.grant(1));
        let time = server.time.clone();
        feed.answers(move || {
            let read_at = stated(&time).ok_or(RevocationSourceUnavailable)?;
            Ok(reading(&RevocationSnapshot::new(), read_at))
        });
        let report = check(&mut waits);
        assert_eq!(report.source_failure, Some(fault));
        assert!(report.ledger_failure.is_none());
        assert_eq!(recorded(&report), [(revoked, REVOKED)]);
        let time = server.time.clone();
        feed.answers(move || Ok(reading(&RevocationSnapshot::new(), time.wall())));
        assert_eq!(check(&mut waits).source_failure, None);
        assert_open(&server, &mut waits, permitted);
    }
    let text = "the revocation source could not answer";
    assert_eq!(RevocationSourceUnavailable.to_string(), text);
}

/// A source whose answer takes time on one clock.
struct Moving(Time, fn(&Time));

impl RevocationSource for Moving {
    fn read(&mut self) -> Result<SourceReading, RevocationSourceUnavailable> {
        (self.1)(&self.0);
        Ok(reading(&RevocationSnapshot::new(), self.0.wall()))
    }
}

#[test]
fn a_check_judges_an_answer_on_clocks_read_after_it() {
    let turning: fn(&Time) = |time| time.set_wall(time.wall() + 1);
    let slow: fn(&Time) = |time| time.set_monotonic(time.monotonic() + Duration::from_secs(2));
    for (moves, fault) in [(turning, None), (slow, Some(SourceFault::TooOld))] {
        let server = Server::new();
        let source = Box::new(Moving(server.time.clone(), moves));
        let mut waits = server.waits(limits(), ServerRevocations::Source(source));
        let report = check(&mut waits);
        assert_eq!(report.source_failure, fault);
    }
}

#[test]
fn a_revocation_that_only_the_source_reports_ends_an_idle_wait_and_refuses_a_new_one() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let id = server.register(&mut waits);
    let gone = known(&revocation_from(1, server.grant(1), NOW));
    let time = server.time.clone();
    feed.answers(move || Ok(reading(&gone, time.wall())));
    server.script.calls();
    let report = check(&mut waits);
    assert_eq!(recorded(&report), [(id, REVOKED)]);
    assert_eq!(report.source_failure, None);
    assert!(report.ledger_failure.is_none());
    assert_eq!(report.records[0].1.revocations.len(), 1);
    assert_eq!(server.script.calls(), ["read", "screen"]);

    let outcome = server.watch(&mut waits, &caller(), FOLDER).outcome;
    let Err(NotRegistered::Refused(refused)) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(refused.refusal.code.as_u8(), REVOKED);
    assert_eq!(server.verdicts(), [deny(REVOKED); 2]);
    assert_eq!(server.charged(), vec![(0, "0".into()); 2]);
}

/// The ledger judges again before it records, and has the last word.
#[test]
fn a_registration_that_the_recording_finds_clear_stays_open() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    server.script.calls();
    let gone = known(&revocation_from(1, server.grant(1), NOW));
    *server.script.read_beside.borrow_mut() = gone;
    assert_quiet(&check(&mut waits));
    assert_eq!(server.script.calls(), ["read", "screen"]);
    assert_eq!(server.verdicts(), []);
    assert_open(&server, &mut waits, id);
}

#[test]
fn a_failed_record_ends_every_refused_registration_and_writes_no_more() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let revoked = [(); 3].map(|()| server.register(&mut waits));
    let permitted = register_chain(&mut waits, &sibling());
    server.site.revoke(1, server.grant(1));
    feed.answers(|| Err(RevocationSourceUnavailable));
    server.script.fail("screen", At::Before);
    server.script.calls();
    let report = check(&mut waits);
    assert_eq!(server.script.calls(), ["read", "screen"]);
    assert_eq!(report.source_failure, Some(SourceFault::Unavailable));
    assert!(
        matches!(&report.ledger_failure, Some(LedgerError::Storage(text)) if text == "injected"),
        "{report:?}"
    );
    assert!(report.records.is_empty());
    let ended = report.ended.iter().map(|Ended { id, cause }| {
        assert!(
            matches!(cause, EndCause::Unrecorded(refusal) if refusal.code.as_u8() == REVOKED),
            "{cause:?}"
        );
        *id
    });
    assert_eq!(ended.collect::<Vec<_>>(), revoked);
    assert_eq!(server.verdicts(), []);
    let time = server.time.clone();
    feed.answers(move || Ok(reading(&RevocationSnapshot::new(), time.wall())));
    assert_open(&server, &mut waits, permitted);
}

#[test]
fn unreadable_stored_revocations_judge_nothing_and_lapsed_registrations_still_end() {
    let server = Server::new();
    let minute = WaitLimits::new(8, 8, 60).unwrap();
    let mut waits = server.waits(minute, ServerRevocations::StoredOnly);
    let old = server.register(&mut waits);
    server.time.pass(30);
    let young = server.register(&mut waits);
    server.site.revoke(1, server.grant(1));
    server.time.pass(30);
    server.script.fail("read", At::Before);
    server.script.calls();
    let report = waits.check(|_| panic!("a registration is judged"));
    assert!(matches!(
        report.ledger_failure,
        Some(LedgerError::Storage(_))
    ));
    assert_eq!(only(&report.ended, old), &EndCause::Lapsed);
    assert_eq!(server.script.calls(), ["read"]);
    assert_eq!(server.verdicts(), []);

    // Contact returns, and the revocation recorded during the outage ends the other one.
    assert_eq!(recorded(&check(&mut waits)), [(young, REVOKED)]);
}

#[test]
fn a_check_judges_on_the_clock_after_its_readings() {
    let server = Server::new();
    let mut waits = server.waits(patient(), ServerRevocations::StoredOnly);
    let chain = chain_until(&WATCH, NOW + 3);
    let id = register_chain(&mut waits, &chain);
    let time = server.time.clone();
    server.script.on("read", At::After, move || time.pass(5));
    assert_eq!(recorded(&check(&mut waits)), [(id, EXPIRED)]);
}

#[test]
fn a_registration_that_lapsed_before_a_check_keeps_that_cause_when_a_clock_goes_back() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    server.time.pass(3_601);
    let time = server.time.clone();
    server
        .script
        .on("read", At::After, move || time.set_wall(NOW));
    let report = check(&mut waits);
    assert_eq!(only(&report.ended, id), &EndCause::Lapsed);
}

//! The write path of a list gate: what each of its transactions reads, records and charges, beside a
//! witness too (HF-204).

use std::fs;
use std::path::PathBuf;

use handfest_core::ast::Decimal;
use handfest_core::gate::{
    authorize_list, refuse_list_source, screen_list, Candidate, ListCause, ListPage, ListRuling,
    ListScreen, ListSourceFault, QuotaSnapshot, RefusalCause, RefusedList, ResourceState, RowCause,
};
use handfest_core::profile::ProfileRefusalCode as Code;
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::{DenyReason, RevocationTarget};
use handfest_ledger::{
    AnchoredLedger, CheckpointWitness, LedgerCheckpoint, LedgerError, ListLedger, ListScreening,
    Recorded, SqliteLedger, WitnessError, WitnessPolicy, WitnessProof,
};

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;
#[path = "common/list.rs"]
mod list;

use common::{assert_intact, permit, raw, revocation_of, MockWitness, Site, NOW};
use list::{Inbox, JUDGED};

fn screen(
    inbox: &Inbox,
    ledger: &mut impl ListLedger,
) -> Result<Option<Recorded<RefusedList>>, LedgerError> {
    inbox.ask(|call| {
        Ok(match ledger.screen_list(call)? {
            ListScreening::Clear(_) => None,
            ListScreening::Refused(recorded) => Some(recorded),
        })
    })
}

fn fault(
    inbox: &Inbox,
    ledger: &mut impl ListLedger,
    fault: ListSourceFault,
) -> Result<Recorded<RefusedList>, LedgerError> {
    inbox.ask(|call| ledger.record_list_fault(call, fault))
}

#[track_caller]
fn page(inbox: &Inbox, ledger: &mut impl ListLedger) -> (ReceiptV2, ListPage) {
    match inbox.decide(ledger).unwrap().outcome {
        ListRuling::Permit { receipt, page, .. } => (receipt, page),
        ListRuling::Refused { refused, .. } => panic!("{refused:?}"),
    }
}

#[track_caller]
fn refusal(ruling: ListRuling) -> RefusedList {
    match ruling {
        ListRuling::Refused { refused, .. } => refused,
        ListRuling::Permit { .. } => panic!("permitted"),
    }
}

/// How many receipts the ledger holds, the call counters and the sum counters as text.
fn recorded(site: &Site) -> (i64, Vec<i64>, Vec<String>) {
    let conn = raw(&site.ledger);
    let count = "SELECT count(*) FROM receipts_v2";
    let receipts = conn.query_row(count, [], |row| row.get(0)).unwrap();
    let mut calls = conn
        .prepare("SELECT calls FROM quota_calls ORDER BY calls")
        .unwrap();
    let calls = calls.query_map([], |row| row.get(0)).unwrap();
    let mut sums = conn
        .prepare("SELECT field || ' ' || total FROM quota_sums ORDER BY field, total")
        .unwrap();
    let sums = sums.query_map([], |row| row.get(0)).unwrap();
    (
        receipts,
        calls.collect::<Result<_, _>>().unwrap(),
        sums.collect::<Result<_, _>>().unwrap(),
    )
}

#[test]
fn a_clear_screen_leaves_the_file_unchanged_and_a_refused_one_is_recorded() {
    let site = Site::with_permit();
    let inbox = Inbox::permitted();
    let before = site.save_ledger();
    assert!(screen(&inbox, &mut site.plain()).unwrap().is_none());
    assert!(screen(&inbox, &mut site.strict()).unwrap().is_none());
    assert_eq!(site.save_ledger(), before);

    let stranger = Inbox::of_another_tenant();
    let refused = screen(&stranger, &mut site.plain()).unwrap().unwrap();
    let mismatch = ListCause::Gate(RefusalCause::TenantMismatch);
    assert_eq!(refused.outcome.refusal.cause, mismatch);
    assert_eq!(recorded(&site).0, 2);
    let stored = site.plain().list_receipts().unwrap().pop().unwrap();
    common::assert_denied(&stored, "tenant_mismatch");
}

#[test]
fn a_page_charges_every_grant_one_call_and_its_totals_once() {
    let site = Site::new();
    let inbox = Inbox::permitted();
    let (receipt, first) = page(&inbox, &mut site.plain());
    assert_intact(&receipt);
    assert_eq!(first.rows.len(), 2);
    let both = |cost: &str, count: &str| {
        let cost = format!("message.cost {cost}");
        let count = format!("message.count {count}");
        [cost.clone(), cost, count.clone(), count]
    };
    assert_eq!(recorded(&site).2, both("3.0", "2.0"));

    // A page that is smaller than the limit, and an empty one.
    let partial = Inbox::with(|inbox| drop(inbox.candidates.pop()));
    assert_eq!(page(&partial, &mut site.plain()).1.rows.len(), 1);
    let empty = Inbox::with(|inbox| inbox.candidates.clear());
    assert_eq!(page(&empty, &mut site.plain()).1.rows.len(), 0);
    let (receipts, calls, sums) = recorded(&site);
    assert_eq!((receipts, calls), (3, vec![3, 3]));
    assert_eq!(sums, both("4.5", "3.0"));
}

#[test]
fn a_decision_returns_the_usage_of_every_grant_and_the_other_methods_none() {
    let site = Site::new();
    let inbox = Inbox::permitted();
    page(&inbox, &mut site.plain());
    let mut used = QuotaSnapshot::new();
    for hop in &inbox.chain {
        let id = hop.ast.mandate_id();
        used.set_calls(id, 1);
        for (unit, field, amount) in [
            ("USD", "message.cost", "3.0"),
            ("rows", "message.count", "2.0"),
        ] {
            used.set_sum(id, unit, field, Decimal::parse(amount).unwrap());
        }
    }
    let stranger = Inbox::of_another_tenant();
    let nothing = QuotaSnapshot::new();
    let refused = stranger.decide(&mut site.plain()).unwrap();
    assert!(refused.usage == used);
    refusal(refused.outcome);
    let screened = screen(&stranger, &mut site.plain()).unwrap().unwrap();
    assert!(screened.usage == nothing);
    let gone = fault(&inbox, &mut site.plain(), ListSourceFault::Unavailable).unwrap();
    assert!(gone.usage == nothing);
    // The refusals charged nothing, so a permit reads the same usage again.
    assert!(inbox.decide(&mut site.plain()).unwrap().usage == used);
}

#[test]
fn a_change_between_the_screen_and_the_decision_is_judged_at_the_decision() {
    // A revocation is recorded.
    let site = Site::new();
    let inbox = Inbox::permitted();
    assert!(screen(&inbox, &mut site.plain()).unwrap().is_none());
    let id = inbox.chain[0].ast.mandate_id();
    let gone = revocation_of(RevocationTarget::Mandate(id), NOW);
    let mut writer = site.plain();
    writer.record_revocation(&gone, &"ab".repeat(64)).unwrap();
    drop(writer);
    let decided = inbox.decide(&mut site.plain()).unwrap();
    let revoked = refusal(decided.outcome).refusal.cause;
    assert!(
        matches!(&revoked, ListCause::Gate(RefusalCause::Revoked(DenyReason::MandateRevoked { mandate_id, .. })) if *mandate_id == id),
        "{revoked:?}"
    );

    // The condition on the time stops holding.
    let site = Site::new();
    let mut late = Inbox::permitted();
    late.now = NOW + 99;
    assert!(screen(&late, &mut site.plain()).unwrap().is_none());
    late.now = NOW + 100;
    let refused = refusal(late.decide(&mut site.plain()).unwrap().outcome);
    assert_eq!(refused.refusal.reason, "profile_predicate_failed");
    assert_eq!(recorded(&site), (1, vec![], vec![]));
}

#[test]
fn a_fact_that_ages_before_the_decision_leaves_its_row_out_whichever_action_it_is_for() {
    let site = Site::new();
    let mut inbox = Inbox::permitted();
    inbox.now = NOW + 59;
    assert_eq!(page(&inbox, &mut site.plain()).1.rows.len(), 2);
    let left_out = |inbox: &Inbox| match inbox.decide(&mut site.plain()).unwrap().outcome {
        ListRuling::Permit { page, left_out, .. } => (page.rows.len(), left_out),
        ListRuling::Refused { refused, .. } => panic!("{refused:?}"),
    };
    let stale = |action: &str, cause: &RowCause| {
        matches!(cause, RowCause::Fact { action: named, refusal }
            if named == action && refusal.code == Code::FactStale)
    };
    inbox.now = NOW + 60;
    let (rows, hidden) = left_out(&inbox);
    assert_eq!((rows, hidden.len()), (0, 2));
    assert!(stale(JUDGED[0], &hidden[0].cause));
    // One set alone is as old, and every other one of the row is fresh.
    let sites = Site::new();
    for aged in JUDGED {
        for row in 0..2 {
            let id = inbox.candidates[row].row_id.clone();
            for action in JUDGED {
                let observed_at = NOW + if row == 0 && action == aged { 0 } else { 60 };
                let facts = inbox.facts(&id, observed_at);
                inbox.candidates[row].facts.insert(action.into(), facts);
            }
        }
        let ListRuling::Permit { page, left_out, .. } =
            inbox.decide(&mut sites.plain()).unwrap().outcome
        else {
            panic!("refused");
        };
        assert_eq!((page.rows.len(), left_out.len()), (1, 1), "{aged}");
        assert!(stale(aged, &left_out[0].cause), "{:?}", left_out[0].cause);
    }
}

#[test]
fn a_thousand_candidates_are_judged_in_one_call_and_one_more_is_a_recorded_fault() {
    let site = Site::new();
    let mut inbox = Inbox::permitted();
    let source = Inbox::permitted();
    let rows = |count: usize| -> Vec<Candidate> {
        let names = (0..count).map(|at| format!("{at:04}"));
        names.map(|name| source.row(&name)).collect()
    };
    inbox.candidates = rows(1_000);
    let (_, first) = page(&inbox, &mut site.strict());
    assert_eq!(first.rows[1].id, "box/in/0001");
    assert!(first.next.is_some());
    inbox.candidates = rows(1_001);
    let refused = refusal(inbox.decide(&mut site.strict()).unwrap().outcome);
    assert_eq!(refused.refusal.reason, "too_many_candidates");
    assert_eq!(recorded(&site).1, [1, 1]);
    site.audit().unwrap();
}

/// Without a checkpoint file the writer itself keeps each checkpoint, and nothing else holds it.
#[test]
fn a_list_permit_is_checkpointed_where_the_writer_keeps_its_checkpoints_in_memory() {
    let site = Site::new();
    let inbox = Inbox::permitted();
    let witness = site.witness.clone();
    let mut writer = AnchoredLedger::new(site.plain(), witness, WitnessPolicy::SyncStrict).unwrap();
    for permits in 1..=2 {
        page(&inbox, &mut writer);
        assert_eq!(writer.checkpoint_count().unwrap(), permits);
    }
    refusal(
        Inbox::of_another_tenant()
            .decide(&mut writer)
            .unwrap()
            .outcome,
    );
    assert_eq!(writer.verify_witness_checkpoints().unwrap(), 2);
    assert_eq!(site.witness.calls(), 2);
    assert_eq!(recorded(&site).0, 3);
}

/// The list counts in the transaction that charges, at the time that it decides on, and returns what
/// it counted, so that its receipt can be made again.
#[test]
fn hf206_a_list_holds_limits_over_a_period() {
    fn decide(ledger: &mut impl ListLedger, inbox: &Inbox) -> Option<String> {
        let recorded = inbox.decide(ledger).unwrap();
        let receipt = match &recorded.outcome {
            ListRuling::Permit { receipt, .. } => receipt,
            ListRuling::Refused { refused, .. } => &refused.receipt,
        };
        let state = state(&recorded, receipt);
        let again = authorize_list(&inbox.question(), &inbox.candidates, &state);
        assert!(again.unwrap() == recorded.outcome);
        match recorded.outcome {
            ListRuling::Permit { .. } => None,
            ListRuling::Refused { refused, .. } => Some(refused.refusal.reason),
        }
    }
    let rows = "4.0 rows sum(message.count) in any 30 seconds";
    for (limit, refused) in [
        ("2 calls in any 30 seconds", "profile_calls_exhausted"),
        (rows, "profile_sum_exceeded"),
    ] {
        for (is_witnessed, is_upgraded) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let site = Site::new();
            if is_upgraded {
                drop(site.plain());
                SqliteLedger::upgrade(&site.ledger, &common::UnverifiedStandIn).unwrap();
            }
            for (after, reason) in [(0, None), (10, None), (30, Some(refused)), (31, None)] {
                let mut inbox = Inbox::limited([limit; 2]);
                inbox.now = NOW + after;
                let decided = if is_witnessed {
                    decide(&mut site.strict(), &inbox)
                } else {
                    decide(&mut site.plain(), &inbox)
                };
                assert_eq!(decided.as_deref(), reason, "{limit} after {after} s");
            }
            let (receipts, calls, _) = recorded(&site);
            assert_eq!((receipts, calls), (4, vec![3, 3]));
            common::audited(&site.ledger).unwrap();
        }
    }
}

/// What a replay reads again: the recorded state of one call.
fn state<'a, T>(recorded: &'a Recorded<T>, receipt: &ReceiptV2) -> ResourceState<'a> {
    ResourceState {
        usage: &recorded.usage,
        revocations: &recorded.revocations,
        prev_receipt_hash: receipt.prev_receipt_hash(),
        now: receipt.timestamp(),
    }
}

#[test]
fn each_outcome_is_reproduced_from_what_was_recorded() {
    let site = Site::new();
    let inbox = Inbox::permitted();
    page(&inbox, &mut site.plain());
    let over = Inbox::with(|inbox| {
        inbox.scope.limit = 100;
        let names = (0..8).map(|at| format!("{at}"));
        inbox.candidates = names.map(|name| inbox.row(&name)).collect();
    });
    for (inbox, permitted) in [(&inbox, true), (&over, false)] {
        let recorded = inbox.decide(&mut site.plain()).unwrap();
        let receipt = match &recorded.outcome {
            ListRuling::Permit { receipt, .. } => receipt,
            ListRuling::Refused { refused, .. } => &refused.receipt,
        };
        let state = state(&recorded, receipt);
        let again = authorize_list(&inbox.question(), &inbox.candidates, &state).unwrap();
        assert!(again == recorded.outcome);
        assert_eq!(matches!(again, ListRuling::Permit { .. }), permitted);
    }
    for kind in [
        ListSourceFault::Unavailable,
        ListSourceFault::TooManyCandidates,
    ] {
        let recorded = fault(&inbox, &mut site.plain(), kind).unwrap();
        let state = state(&recorded, &recorded.outcome.receipt);
        let again = refuse_list_source(&inbox.question(), kind, &state).unwrap();
        assert_eq!(again, recorded.outcome);
    }
    let stranger = Inbox::of_another_tenant();
    let recorded = screen(&stranger, &mut site.plain()).unwrap().unwrap();
    let state = state(&recorded, &recorded.outcome.receipt);
    match screen_list(&stranger.question(), &state).unwrap() {
        ListScreen::Refused(again) => assert_eq!(again, recorded.outcome),
        ListScreen::Clear(_) => panic!("clear"),
    }
    assert_eq!(site.plain().verify_integrity().unwrap(), 6);
}

#[test]
fn a_page_is_checkpointed_and_a_later_witnessed_write_is_accepted() {
    let site = Site::new();
    let inbox = Inbox::permitted();
    page(&inbox, &mut site.strict());
    assert_eq!((site.log_lines().len(), site.witness.calls()), (1, 1));
    let anchored = site.witness.anchored.borrow()[0].clone();
    assert_eq!((anchored.receipt_seq, anchored.timestamp), (1, NOW));
    permit(&mut site.strict(), 1).unwrap();
    page(&inbox, &mut site.strict());
    assert_eq!((site.log_lines().len(), site.witness.calls()), (3, 3));
    // No refusal is anchored.
    let stranger = Inbox::of_another_tenant();
    refusal(stranger.decide(&mut site.strict()).unwrap().outcome);
    screen(&stranger, &mut site.strict()).unwrap().unwrap();
    fault(&inbox, &mut site.strict(), ListSourceFault::Unavailable).unwrap();
    assert_eq!((site.log_lines().len(), site.witness.calls()), (3, 3));
    assert_eq!(site.audit().unwrap().1.checkpoints, 3);
}

#[test]
fn every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none() {
    let site = Site::with_permit();
    let inbox = Inbox::permitted();
    page(&inbox, &mut site.strict());
    site.unpublish_last(true);
    let before = site.state();
    let calls = site.witness.calls();
    let stranger = Inbox::of_another_tenant();
    let gone = ListSourceFault::Unavailable;
    let results = [
        ("screen", screen(&stranger, &mut site.strict()).map(|_| ())),
        ("fault", fault(&inbox, &mut site.strict(), gone).map(|_| ())),
        ("refusal", stranger.decide(&mut site.strict()).map(|_| ())),
        ("permit", inbox.decide(&mut site.strict()).map(|_| ())),
    ];
    for (name, result) in results {
        assert!(
            matches!(&result, Err(LedgerError::RepairRequired { .. })),
            "{name}: {result:?}"
        );
    }
    assert!(screen(&inbox, &mut site.strict()).unwrap().is_none());
    assert_eq!(site.state(), before);

    // A disabled policy passes every method through and calls no witness.
    let mut writer = site.writer(WitnessPolicy::Disabled);
    assert!(screen(&inbox, &mut writer).unwrap().is_none());
    assert!(screen(&stranger, &mut writer).unwrap().is_some());
    fault(&inbox, &mut writer, gone).unwrap();
    refusal(stranger.decide(&mut writer).unwrap().outcome);
    page(&inbox, &mut writer);
    drop(writer);
    assert_eq!(recorded(&site).0, 6);
    assert_eq!(site.witness.calls(), calls);
}

/// A witness that puts a directory where the writer stages its checkpoint, so that the proof is there
/// and the record of it cannot be written.
struct Obstructing(MockWitness, PathBuf);

impl CheckpointWitness for Obstructing {
    fn witness_kind(&self) -> &str {
        self.0.witness_kind()
    }

    fn anchor(&self, checkpoint: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        fs::create_dir(&self.1).expect("obstruct the staged file");
        self.0.anchor(checkpoint)
    }

    fn verify(&self, cp: &LedgerCheckpoint, proof: &WitnessProof) -> Result<(), WitnessError> {
        self.0.verify(cp, proof)
    }
}

/// The failures between the commit and the published checkpoint need injected faults and are in
/// `src/write_list_tests.rs`.
#[test]
fn an_anchor_or_a_publication_that_fails_is_an_error_and_no_page() {
    let site = Site::with_permit();
    let inbox = Inbox::permitted();
    let before = site.state();
    site.witness.refuse.set(true);
    let refused = inbox.decide(&mut site.strict()).map(|_| ());
    assert!(
        matches!(&refused, Err(LedgerError::Witness(WitnessError::Backend(text))) if text == "mock witness refuses"),
        "{refused:?}"
    );
    assert_eq!(site.state(), before);
    site.witness.refuse.set(false);

    let obstacle = site.staged().pending;
    let witness = Obstructing(site.witness.clone(), obstacle.clone());
    let policy = WitnessPolicy::SyncStrict;
    let mut writer =
        AnchoredLedger::with_checkpoint_file(site.plain(), witness, policy, &site.log).unwrap();
    let unstaged = inbox.decide(&mut writer).map(|_| ());
    drop(writer);
    assert!(
        matches!(&unstaged, Err(LedgerError::Storage(_))),
        "{unstaged:?}"
    );
    fs::remove_dir(obstacle).unwrap();
    assert_eq!(site.state(), before);
    page(&inbox, &mut site.strict());
    site.audit().unwrap();
}

#[test]
fn an_extra_revocation_applies_beside_the_stored_ones() {
    let site = Site::new();
    let inbox = Inbox::with(|inbox| {
        let id = inbox.chain[1].ast.mandate_id();
        let gone = revocation_of(RevocationTarget::Mandate(id), NOW);
        inbox.extra.insert(gone).unwrap();
    });
    let screened = screen(&inbox, &mut site.plain()).unwrap().unwrap();
    assert!(screened.revocations == inbox.extra);
    let gone = fault(&inbox, &mut site.plain(), ListSourceFault::Unavailable).unwrap();
    let decided = refusal(inbox.decide(&mut site.plain()).unwrap().outcome);
    for refused in [screened.outcome, gone.outcome, decided] {
        assert!(matches!(
            refused.refusal.cause,
            ListCause::Gate(RefusalCause::Revoked(_))
        ));
    }
}

#[test]
fn a_clock_outside_the_receipt_range_is_an_error_where_no_evidence_is_judged() {
    let site = Site::with_permit();
    let before = site.save_ledger();
    let mut stranger = Inbox::of_another_tenant();
    stranger.now = i64::MAX;
    let gone = ListSourceFault::Unavailable;
    for result in [
        screen(&stranger, &mut site.strict()).map(|_| ()),
        fault(&stranger, &mut site.strict(), gone).map(|_| ()),
        stranger.decide(&mut site.strict()).map(|_| ()),
    ] {
        assert!(
            matches!(&result, Err(LedgerError::Integrity(_))),
            "{result:?}"
        );
    }
    assert_eq!(site.save_ledger(), before);
}

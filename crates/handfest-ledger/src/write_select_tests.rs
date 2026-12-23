//! A selection interleaved with another writer, and failures injected at each step of its record.

use handfest_core::gate::{RevocationSnapshot, VerifiedFacts, VerifiedMandate};
use handfest_core::select::{CandidateSet, Selection};
use handfest_core::Verdict;

use crate::log_files::faults::{self, Step};
use crate::test_common::{
    chain, key, passed_in_own_process, request, revoke, verified, Site, LEAF, NOW, ROOT,
};
use crate::{AtomicSelectRequest, LedgerError, SelectError, SelectionLedger};

const ONCE: [&str; 2] = ["LIMIT 1 calls\n"; 2];

/// Two chains with one call each: that of the fixtures and a root of its own.
fn chains() -> Vec<Vec<VerifiedMandate>> {
    let other = verified(&format!(
        "HANDFEST v1\nFROM org \"other\" (key: {ROOT})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\n{}",
        ONCE[0]
    ));
    vec![chain(ONCE), vec![other]]
}

fn select(
    ledger: &mut impl SelectionLedger,
    chains: Vec<Vec<VerifiedMandate>>,
) -> Result<Selection, SelectError> {
    ledger.select_and_record(AtomicSelectRequest {
        candidates: &CandidateSet::new(key(LEAF), chains).unwrap(),
        request: &request(),
        facts: &VerifiedFacts::new(),
        extra_revocations: &RevocationSnapshot::new(),
        trust: None,
        now: NOW,
    })
}

/// Another connection makes a whole selection after this one has begun and before it holds the
/// lock. It spends the last call of the chain that comes first.
#[test]
fn hf205_reads_usage_after_taking_the_lock() {
    let site = Site::new();
    let mut ledger = site.plain();
    let mut other = site.plain();
    faults::visit_at(Step::Begin, move || {
        let earlier = select(&mut other, chains()).unwrap();
        assert_eq!(earlier.ruling().verdict, Verdict::Permit);
    });
    let later = select(&mut ledger, chains()).unwrap();
    assert_eq!(later.ruling().verdict, Verdict::Permit);
    let receipts = site.plain().list_receipts().unwrap();
    let chosen: Vec<_> = receipts
        .iter()
        .map(|one| one.receipt().as_v2().unwrap().chain_ids().to_vec())
        .collect();
    let set = CandidateSet::new(key(LEAF), chains()).unwrap();
    let order: Vec<_> = set.candidates().iter().map(|one| one.chain_ids()).collect();
    assert_eq!(chosen, order);
}

/// The ledger cannot store a record or a charge of the chosen chain, and could store those of the
/// other one, which would permit.
#[test]
fn hf205_unrecordable_choice_is_not_replaced() {
    let set = CandidateSet::new(key(LEAF), chains()).unwrap();
    let first = set.candidates()[0].chain_ids()[0];
    let frame = first.as_bytes().iter().map(|byte| format!("{byte:02X}"));
    let frame = format!("instr(NEW.frame, X'{}')", frame.collect::<String>());
    for (table, chosen) in [
        ("receipts_v2", frame),
        ("quota_calls", format!("NEW.mandate_id = '{first}'")),
    ] {
        let site = Site::new();
        let mut ledger = site.plain();
        let trigger = format!(
            "CREATE TEMP TRIGGER refuse BEFORE INSERT ON main.{table} WHEN {chosen}
             BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
        );
        let (conn, _) = ledger.connection_mut().unwrap();
        conn.execute_batch(&trigger).unwrap();
        let before = site.state();
        let failed = select(&mut ledger, chains());
        assert!(
            matches!(&failed, Err(SelectError::Ledger(LedgerError::Storage(text))) if text.contains("refused by the test")),
            "{failed:?}"
        );
        assert_eq!(site.state(), before);
        // Alone, the other chain can still be recorded and charged on this connection.
        let other = chains()
            .into_iter()
            .filter(|chain| chain[0].ast.mandate_id() != first);
        let other = select(&mut ledger, other.collect()).unwrap();
        assert_eq!(other.ruling().verdict, Verdict::Permit);
    }
}

/// A failure at any step leaves nothing recorded or charged.
#[test]
fn hf205_failed_step_records_nothing() {
    if passed_in_own_process(module_path!(), "hf205_failed_step_records_nothing") {
        return;
    }
    for step in [
        Step::Begin,
        Step::RevocationsRead,
        Step::EntryInserted,
        Step::CountersApplied,
        Step::StageWrite,
        Step::Commit,
    ] {
        for witnessed in [false, true] {
            if step == Step::StageWrite && !witnessed {
                continue;
            }
            let site = Site::with_permit();
            revoke(&mut site.strict(), "unrelated").unwrap();
            let before = site.state();
            let (mut plain, mut strict) = (site.plain(), site.strict());
            faults::fail_at(&[step]);
            let failed = if witnessed {
                select(&mut strict, chains())
            } else {
                select(&mut plain, chains())
            };
            faults::clear();
            drop((plain, strict));
            let injected = format!("injected at {step:?}");
            assert!(
                matches!(&failed, Err(SelectError::Ledger(LedgerError::Storage(text))) if text.contains(&injected)),
                "{failed:?}"
            );
            assert_eq!(site.state(), before, "{step:?} {witnessed}");

            // Both last calls are still there.
            for _ in 0..2 {
                let ruling = select(&mut site.strict(), chains()).unwrap();
                assert_eq!(ruling.ruling().verdict, Verdict::Permit);
            }
        }
    }
}

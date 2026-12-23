//! Derivation of window usage: beside another writer, on contradicting history, for a chain that is
//! not linked, and how much it reads.

use std::collections::BTreeSet;
use std::path::Path;

use handfest_core::gate::{
    authorize_v2_with_reason, QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::select::CandidateSet;
use handfest_core::Verdict;

use super::reads::{self, Reads};
use super::track;
use crate::log_files::faults::{self, Step};
use crate::test_common::{
    amounts, edit_frame, forge_record, frame, key, permit, raw, request, verified, Site, LEAF,
    MIDDLE, NOW, ROOT,
};
use crate::{AtomicSelectRequest, LedgerError, ReceiptLedger, SelectionLedger};

const CALLS: &str = "LIMIT 2 calls in any 1 hour\n";
const SUM: &str = "LIMIT 9.0 USD sum(resource.amount) in any 1 hour\n";

/// A root grant by `name` to the holder of `to`.
fn root(name: &str, to: &str, limits: &str) -> VerifiedMandate {
    verified(&format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {ROOT})\nTO agent \"holder\" (key: {to})\nDELEGATION max 1 hop\nALLOW pay.transfer\nON account \"ops-*\"\n{limits}"
    ))
}

fn child(parent: &VerifiedMandate, limits: &str) -> VerifiedMandate {
    let id = parent.ast.mandate_id();
    verified(&format!(
        "HANDFEST v1\nPARENT {id}\nFROM agent \"holder\" (key: {MIDDLE})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\n{limits}"
    ))
}

fn ask(
    ledger: &mut impl ReceiptLedger,
    chain: &[VerifiedMandate],
    now: i64,
) -> Result<Verdict, LedgerError> {
    let facts = amounts("1.5", "0.5");
    let ruled = ledger.evaluate_and_record(chain, &request(), &facts, now);
    ruled.map(|(verdict, _)| verdict)
}

/// Another connection makes a whole decision after this one has begun and before it holds the lock.
#[test]
fn hf206_reads_history_after_taking_the_lock() {
    let site = Site::new();
    let grant = [root("acme", LEAF, CALLS)];
    let mut ledger = site.plain();
    let mut other = site.plain();
    assert_eq!(ask(&mut ledger, &grant, NOW).unwrap(), Verdict::Permit);

    let theirs = grant.clone();
    faults::visit_at(Step::Begin, move || {
        assert_eq!(ask(&mut other, &theirs, NOW).unwrap(), Verdict::Permit);
    });
    let reason = format!(
        "hop 0 ({}): call quota exhausted (2/2 in any 1 hour)",
        grant[0].ast.mandate_id()
    );
    assert_eq!(
        ask(&mut ledger, &grant, NOW).unwrap(),
        Verdict::Deny { reason }
    );
}

/// Every permit that charges the child names its parent too, so one ID finds the history of both.
#[test]
fn hf206_a_linked_chain_is_found_by_one_id() {
    let site = Site::new();
    drop(site.plain());
    let first = root("acme", MIDDLE, CALLS);
    let linked = [first.clone(), child(&first, CALLS)];
    let unlinked = [root("other", MIDDLE, CALLS), child(&first, CALLS)];
    let mut raw = raw(&site.ledger);
    let tx = raw.transaction().unwrap();
    for (chain, ids) in [(&linked, 1), (&unlinked, 2)] {
        let (mut tracked, mut heads) = (Vec::new(), BTreeSet::new());
        track(&tx, chain, &mut tracked, &mut heads).unwrap();
        assert_eq!((tracked.len(), heads.len()), (2, ids));
        assert!(heads.contains(&chain[0].ast.mandate_id()));
    }
}

/// Two permits of a grant with a windowed sum, then one permit of a chain without a window.
fn site_with_history(grant: &[VerifiedMandate]) -> Site {
    let site = Site::new();
    let mut ledger = site.plain();
    for _ in 0..2 {
        assert_eq!(ask(&mut ledger, grant, NOW).unwrap(), Verdict::Permit);
    }
    permit(&mut ledger, 0).unwrap();
    site
}

/// Changes one thing in the stored history.
type Contradict = Box<dyn Fn(&Path)>;

#[test]
fn hf206_contradicting_history_is_an_error() {
    const FIELD: &str = "resource.amount";
    let grant = [root("acme", LEAF, SUM)];
    let id = grant[0].ast.mandate_id();
    let text = |text: &str| {
        let len = u64::try_from(text.len()).unwrap().to_be_bytes();
        [&len[..], text.as_bytes()].concat()
    };
    let charge = [text("USD"), text(FIELD), text("1.5")].concat();
    let one_charge = [&1_u64.to_be_bytes()[..], &charge].concat();
    let sql = |statement: &str| {
        let statement = statement.replace("{id}", &id.to_string());
        Box::new(move |path: &Path| {
            assert_eq!(raw(path).execute(&statement, []).unwrap(), 1);
        }) as Contradict
    };
    let count = format!("the recorded permits under {id} do not number its call counter");
    let total =
        format!("the recorded charges under {id} do not add up to its USD sum({FIELD}) counter");
    let cases: [(Contradict, &str); 7] = [
        (
            sql("UPDATE quota_calls SET calls = 1 WHERE mandate_id = '{id}'"),
            &count,
        ),
        (
            sql("UPDATE quota_calls SET calls = 3 WHERE mandate_id = '{id}'"),
            &count,
        ),
        (
            sql("DELETE FROM quota_calls WHERE mandate_id = '{id}'"),
            &count,
        ),
        (sql("DELETE FROM receipts_v2 WHERE seq = 1"), &count),
        (
            sql("UPDATE quota_sums SET total = '3.1' WHERE mandate_id = '{id}'"),
            &total,
        ),
        (
            sql("DELETE FROM quota_sums WHERE mandate_id = '{id}'"),
            &total,
        ),
        (
            Box::new(move |path| {
                let raw = raw(path);
                let bare = edit_frame(&frame(&raw, 1), &one_charge, &0_u64.to_be_bytes());
                forge_record(&raw, 1, &bare);
            }),
            &format!("a recorded permit under {id} lacks its charge for USD sum({FIELD})"),
        ),
    ];
    for (contradict, message) in cases {
        let site = site_with_history(&grant);
        contradict(&site.ledger);
        let before = site.state();
        match ask(&mut site.plain(), &grant, NOW) {
            Err(LedgerError::QuotaAccounting(found)) => assert_eq!(found, message),
            other => panic!("expected '{message}': {other:?}"),
        }
        assert_eq!(site.state(), before);
        // Chains without a limit over a period do not read that history.
        assert_eq!(permit(&mut site.plain(), 1).unwrap().0, Verdict::Permit);
    }

    let site = site_with_history(&grant);
    let raw = raw(&site.ledger);
    let mut broken = frame(&raw, 1);
    *broken.last_mut().unwrap() ^= 1;
    forge_record(&raw, 1, &broken);
    let before = site.state();
    match ask(&mut site.plain(), &grant, NOW) {
        Err(LedgerError::Integrity(found)) => {
            assert!(found.starts_with("receipts_v2 seq 1 does not decode: "));
        }
        other => panic!("expected an integrity error: {other:?}"),
    }
    assert_eq!(site.state(), before);
}

/// The second grant has history under its own parent, and the chain puts it under another root.
#[test]
fn hf206_unlinked_chain_records_the_gate_denial() {
    let site = Site::new();
    let mut ledger = site.plain();
    let parent = root("acme", MIDDLE, CALLS);
    let grant = child(&parent, CALLS);
    let linked = [parent, grant.clone()];
    assert_eq!(ask(&mut ledger, &linked, NOW).unwrap(), Verdict::Permit);

    let unlinked = [root("other", MIDDLE, CALLS), grant.clone()];
    let (facts, none) = (amounts("1.5", "0.5"), RevocationSnapshot::new());
    let (request, usage) = (request(), QuotaSnapshot::new());
    let (expected, _) =
        authorize_v2_with_reason(&unlinked, &request, &facts, &usage, &none, NOW, None);
    let (verdict, receipt) = ledger
        .evaluate_and_record(&unlinked, &request, &facts, NOW)
        .unwrap();
    assert_eq!(verdict, expected);
    let code = VerdictV2::Deny(RefusalCode::Attenuation);
    assert_eq!(receipt.verdict(), code);
    assert_eq!(ledger.list_receipts().unwrap().len(), 2);

    let id = grant.ast.mandate_id();
    let contradiction = format!("UPDATE quota_calls SET calls = 2 WHERE mandate_id = '{id}'");
    raw(&site.ledger).execute(&contradiction, []).unwrap();
    let before = site.state();
    let result = ask(&mut ledger, &unlinked, NOW);
    assert!(
        matches!(result, Err(LedgerError::QuotaAccounting(ref found)) if found.contains(&id.to_string())),
        "{result:?}"
    );
    assert_eq!(site.state(), before);
}

#[test]
fn hf206_no_window_reads_no_history() {
    let site = Site::new();
    let mut ledger = site.plain();
    let windowed = [root("acme", LEAF, CALLS)];
    assert_eq!(ask(&mut ledger, &windowed, NOW).unwrap(), Verdict::Permit);
    reads::take();

    let lifetime = root(
        "acme",
        LEAF,
        "LIMIT 5 calls\n  AND 9.0 USD sum(resource.amount)\n",
    );
    let free = root("acme", LEAF, "");
    let first = [lifetime.clone()];
    assert_eq!(ask(&mut ledger, &first, NOW).unwrap(), Verdict::Permit);
    let chains = vec![vec![lifetime], vec![free]];
    let candidates = CandidateSet::new(key(LEAF), chains).unwrap();
    ledger
        .select_and_record(AtomicSelectRequest {
            candidates: &candidates,
            request: &request(),
            facts: &amounts("1.5", "0.5"),
            extra_revocations: &RevocationSnapshot::new(),
            trust: None,
            now: NOW,
        })
        .unwrap();
    assert_eq!(reads::take(), Reads::default());
}

#[test]
fn hf206_one_pass_decodes_only_naming_receipts() {
    let site = Site::new();
    let mut ledger = site.plain();
    let parent = root("acme", MIDDLE, "LIMIT 9 calls in any 1 hour\n");
    let (one, two) = (
        [parent.clone(), child(&parent, CALLS)],
        [
            parent.clone(),
            child(&parent, "LIMIT 3 calls in any 1 hour\n"),
        ],
    );
    let other = [root("other", LEAF, CALLS)];
    for offset in 0..5 {
        permit(&mut ledger, offset).unwrap();
    }
    assert_eq!(reads::take(), Reads::default());
    // Two permits and two denials name the root. The other grants do not.
    ask(&mut ledger, &one, NOW).unwrap();
    ask(&mut ledger, &two, NOW).unwrap();
    ask(&mut ledger, &other, NOW).unwrap();
    let mut elsewhere = request();
    elsewhere.resource_id = "elsewhere".into();
    let (refused, _) = ledger
        .evaluate_and_record(&two, &elsewhere, &VerifiedFacts::new(), NOW)
        .unwrap();
    assert_ne!(refused, Verdict::Permit);
    ledger
        .record_denial(vec![parent.ast.mandate_id()], &request(), NOW, "no".into())
        .unwrap();
    reads::take();

    let read = |decoded| Reads { passes: 1, decoded };
    assert_eq!(ask(&mut ledger, &one, NOW).unwrap(), Verdict::Permit);
    assert_eq!(reads::take(), read(4));
    assert_eq!(ask(&mut ledger, &other, NOW).unwrap(), Verdict::Permit);
    assert_eq!(reads::take(), read(1));

    // Several candidates are read in one pass, each receipt once.
    let chains = vec![one.to_vec(), two.to_vec(), other.to_vec()];
    let candidates = CandidateSet::new(key(LEAF), chains).unwrap();
    ledger
        .select_and_record(AtomicSelectRequest {
            candidates: &candidates,
            request: &request(),
            facts: &VerifiedFacts::new(),
            extra_revocations: &RevocationSnapshot::new(),
            trust: None,
            now: NOW,
        })
        .unwrap();
    assert_eq!(reads::take(), read(7));
}

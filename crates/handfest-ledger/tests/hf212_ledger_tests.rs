//! What the ledger hands out for a record and for a replay (HF-212). Signatures are placeholders
//! and all actors are synthetic.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::fs;
use std::path::Path;

use handfest_core::ast::{Decimal, MandateId};
use handfest_core::gate::{
    ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::revocation::RevocationTarget;
use handfest_core::trust::{TrustBinding, TrustPolicy, TrustRuling};
use handfest_core::Verdict;
use handfest_ledger::{
    AnchoredLedger, AtomicEvalRequest, DecisionReads, DecisionReadsLedger, LedgerError,
    ReceiptLedger, ReplayReadError, ReplaySnapshot, SqliteLedger, TrustPolicyLedger, WitnessPolicy,
};
use tempfile::TempDir;

use common::{
    amounts, chain, copy_fixture, every_second, listing, old_write, open_unverified,
    outside_request, raw, request, revocation, revocation_of, rows, upgrade, verified, Site,
    UnverifiedStandIn, LEAF, MIDDLE, NOW, ROOT, SUM_LIMITS,
};

fn binding(owner: &str) -> TrustBinding {
    let policy = format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"account","resource_pattern":"*","actions":["pay.transfer"],"owners":["{owner}"],"require":[]}}]}}"#
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    policy.bind(None).unwrap()
}

fn eval<'a>(
    chain: &'a [VerifiedMandate],
    request: &'a ActionRequest,
    facts: &'a VerifiedFacts,
    extra_revocations: &'a RevocationSnapshot,
) -> AtomicEvalRequest<'a> {
    AtomicEvalRequest {
        chain,
        request,
        facts,
        extra_revocations,
        now: NOW + 9,
    }
}

/// The ruling of the entry point that existed before HF-212.
fn rule_as_before(
    ledger: &mut impl TrustPolicyLedger,
    eval: AtomicEvalRequest<'_>,
    binding: Option<&TrustBinding>,
) -> (Verdict, Vec<u8>) {
    if let Some(binding) = binding {
        let ruling = ledger.evaluate_and_record_with_trust(eval, binding);
        let ruling = ruling.unwrap();
        return (ruling.verdict, ruling.receipt.encode());
    }
    let (verdict, receipt) = ledger
        .evaluate_and_record_with_revocations(
            eval.chain,
            eval.request,
            eval.facts,
            eval.extra_revocations,
            eval.now,
        )
        .unwrap();
    (verdict, receipt.encode())
}

/// A ledger with a permit that charged sums, a denial and two stored revocations.
fn used_site() -> Site {
    let site = Site::new();
    let mut ledger = site.strict();
    let chain = chain(SUM_LIMITS);
    let facts = amounts("2.0", "0.0");
    for request in [request(), outside_request()] {
        ledger
            .evaluate_and_record(&chain, &request, &facts, NOW)
            .unwrap();
    }
    for seed in ["first", "second"] {
        let revocation = revocation(seed, NOW);
        ledger
            .record_revocation(&revocation, &"ab".repeat(64))
            .unwrap();
    }
    site
}

fn copy_of(site: &Site) -> Site {
    let copy = Site::new();
    for entry in fs::read_dir(site.dir.path()).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), copy.dir.path().join(entry.file_name())).unwrap();
    }
    copy
}

/// The usage rows of the chain as the tables hold them, read without the ledger's own code.
fn stored_usage(path: &Path, chain: &[VerifiedMandate]) -> QuotaSnapshot {
    let conn = raw(path);
    let mut usage = QuotaSnapshot::new();
    for mandate in chain {
        let id = mandate.ast.mandate_id();
        let mut calls = conn
            .prepare("SELECT calls FROM quota_calls WHERE mandate_id = ?1")
            .unwrap();
        for calls in calls
            .query_map([id.to_string()], |row| row.get::<_, i64>(0))
            .unwrap()
        {
            usage.set_calls(id, u64::try_from(calls.unwrap()).unwrap());
        }
        let mut sums = conn
            .prepare("SELECT unit, field, total FROM quota_sums WHERE mandate_id = ?1")
            .unwrap();
        let mut found = sums.query([id.to_string()]).unwrap();
        while let Some(row) = found.next().unwrap() {
            let total: String = row.get(2).unwrap();
            usage.set_sum(
                id,
                row.get::<_, String>(0).unwrap(),
                row.get::<_, String>(1).unwrap(),
                Decimal::parse(&total).unwrap(),
            );
        }
    }
    usage
}

fn last_receipt_hash(path: &Path) -> Option<MandateId> {
    let ledger = SqliteLedger::open_read_only(path).unwrap();
    let last = ledger.list_receipts().unwrap().pop()?;
    Some(last.receipt().receipt_hash())
}

#[test]
fn hf212_the_reading_entry_point_records_what_the_existing_ones_record() {
    let used = used_site();
    let sum_chain = chain(SUM_LIMITS);
    let tight = chain(["LIMIT 10 calls\n", "LIMIT 5 calls\n"]);
    let facts = amounts("3.0", "1.0");
    let mut supplied = RevocationSnapshot::new();
    let target = RevocationTarget::Mandate(tight[1].ast.mandate_id());
    supplied.insert(revocation_of(target, NOW)).unwrap();
    let none = RevocationSnapshot::new();
    let (inside, outside) = (request(), outside_request());
    let cases = [
        (&sum_chain, &inside, &none),
        (&sum_chain, &outside, &none),
        (&tight, &inside, &none),
        (&tight, &inside, &supplied),
    ];
    let bindings = [None, Some(binding(ROOT)), Some(binding(LEAF))];
    let routes = [
        None,
        Some(WitnessPolicy::Disabled),
        Some(WitnessPolicy::SyncStrict),
        Some(every_second(true)),
    ];
    let mut permits = 0;
    for route in routes {
        for binding in &bindings {
            for (chain, request, supplied) in cases {
                let (before, reading) = (copy_of(&used), copy_of(&used));
                let stored = used.plain().list_stored_revocations().unwrap();
                assert_eq!(stored.len(), 2);
                let expected_reads = DecisionReads {
                    usage: stored_usage(&used.ledger, chain),
                    revocations: stored,
                    previous_receipt_hash: last_receipt_hash(&used.ledger),
                };
                let eval = || eval(chain, request, &facts, supplied);
                let binding = binding.as_ref();
                let (expected, read) = match route {
                    None => (
                        rule_as_before(&mut before.plain(), eval(), binding),
                        reading
                            .plain()
                            .evaluate_and_record_with_reads(eval(), binding),
                    ),
                    Some(policy) => (
                        rule_as_before(&mut before.writer(policy), eval(), binding),
                        reading
                            .writer(policy)
                            .evaluate_and_record_with_reads(eval(), binding),
                    ),
                };
                let (ruling, reads) = read.unwrap();
                permits += u32::from(ruling.verdict == Verdict::Permit);
                assert_eq!((ruling.verdict, ruling.receipt.encode()), expected);
                assert_eq!(rows(&reading.ledger), rows(&before.ledger));
                assert_eq!(fs::read(&reading.log).ok(), fs::read(&before.log).ok());
                assert_eq!(reading.witness.calls(), before.witness.calls());
                assert!(reads == expected_reads, "the reads differ");
            }
        }
    }
    assert_eq!(permits, 16);
}

#[test]
fn hf212_the_first_decision_reads_nothing_and_a_debug_form_shows_nothing() {
    let site = Site::new();
    let chain = chain(SUM_LIMITS);
    let (request, facts, none) = (request(), amounts("2.0", "0.0"), RevocationSnapshot::new());
    let mut ledger = site.plain();
    let mut read = || {
        let eval = eval(&chain, &request, &facts, &none);
        ledger.evaluate_and_record_with_reads(eval, None).unwrap()
    };
    let (first, reads) = read();
    assert_eq!(reads.usage, QuotaSnapshot::new());
    assert!(reads.revocations.is_empty());
    assert_eq!(reads.previous_receipt_hash, None);
    let (_, reads) = read();
    let expected = Some(first.receipt.receipt_hash());
    assert_eq!(reads.previous_receipt_hash, expected);
    assert_eq!(format!("{reads:?}"), "DecisionReads { .. }");
}

#[test]
fn hf212_a_call_that_fails_returns_no_reads_and_records_nothing() {
    let site = used_site();
    let state = site.state();
    let chain = chain(SUM_LIMITS);
    let (request, facts, none) = (request(), amounts("2.0", "0.0"), RevocationSnapshot::new());
    let eval = || eval(&chain, &request, &facts, &none);

    site.witness.refuse.set(true);
    let refused: Result<(TrustRuling, DecisionReads), _> =
        site.strict().evaluate_and_record_with_reads(eval(), None);
    assert!(matches!(refused, Err(LedgerError::Witness(_))));
    assert_eq!(site.state(), state);

    // The default verifier refuses the placeholder signatures of the stored revocations.
    let mut unverified = SqliteLedger::open(&site.ledger).unwrap();
    let refused = unverified.evaluate_and_record_with_reads(eval(), None);
    assert!(matches!(
        refused.map(|_| ()),
        Err(LedgerError::RevocationAuthentication { seq: 1, .. })
    ));
    drop(unverified);
    assert_eq!(site.state(), state);
}

fn snapshot(path: &Path) -> Result<ReplaySnapshot, ReplayReadError> {
    SqliteLedger::open_read_only(path)
        .unwrap()
        .with_revocation_authenticator(UnverifiedStandIn)
        .replay_snapshot()
}

/// A chain with the root of the first and a child that no version 1 permit charged.
fn sibling_chain() -> Vec<VerifiedMandate> {
    let root = chain(SUM_LIMITS).remove(0);
    let child = verified(&format!(
        "HANDFEST v1\nPARENT {}\nFROM agent \"treasury\" (key: {MIDDLE})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT 50.0 USD sum(resource.amount)\n  AND 9.0 GBP sum(resource.fee)\n",
        root.ast.mandate_id()
    ));
    vec![root, child]
}

/// Records decisions through three chains and requires that a snapshot gives each its own reads.
fn decide_and_compare(path: &Path) -> ReplaySnapshot {
    let (first, second) = (chain(SUM_LIMITS), sibling_chain());
    let calls = chain(["LIMIT 10 calls\n", "LIMIT 5 calls\n"]);
    let (inside, outside) = (request(), outside_request());
    let decisions = [
        (&second, &inside, amounts("1.0", "0.0")),
        (&first, &inside, amounts("0.0", "0.5")),
        (&first, &outside, amounts("1.0", "0.5")),
        (&calls, &inside, amounts("1.0", "0.5")),
        (&second, &inside, amounts("1.25", "2.0")),
        (&second, &inside, amounts("49.0", "2.0")),
        (&first, &inside, amounts("1.0", "0.5")),
        (&calls, &inside, amounts("1.0", "0.5")),
    ];
    let mut read = Vec::new();
    let none = RevocationSnapshot::new();
    let mut ledger = open_unverified(path);
    for (chain, request, facts) in &decisions {
        let eval = eval(chain, request, facts, &none);
        let (ruling, reads) = ledger.evaluate_and_record_with_reads(eval, None).unwrap();
        read.push((ruling.receipt.receipt_hash(), reads.usage));
    }
    drop(ledger);

    let snapshot = snapshot(path).unwrap();
    let all = SqliteLedger::open_read_only(path).unwrap().list_receipts();
    let all = all.unwrap();
    assert_eq!(snapshot.entries.len(), all.len());
    for (position, (entry, decision)) in (1..).zip(snapshot.entries.iter().zip(&all)) {
        assert_eq!(entry.position, position);
        assert_eq!(&entry.decision, decision);
    }
    let version_2: Vec<_> = snapshot
        .entries
        .iter()
        .filter(|entry| entry.decision.receipt().as_v2().is_some())
        .map(|entry| (entry.decision.receipt().receipt_hash(), entry.usage.clone()))
        .collect();
    assert_eq!(version_2, read);
    snapshot
}

#[test]
fn hf212_a_snapshot_gives_each_entry_the_usage_that_its_transaction_read() {
    let dir = TempDir::new().unwrap();
    let fresh = decide_and_compare(&dir.path().join("ledger.sqlite"));
    assert_eq!(fresh.entries[0].usage, QuotaSnapshot::new());
    assert!(fresh.v1_permitted.is_empty());
    assert!(fresh.unreconstructed_sums.is_empty());
    // An amount of zero left a row, which is not the same as none.
    let root = chain(SUM_LIMITS)[0].ast.mandate_id();
    let child = sibling_chain()[1].ast.mandate_id();
    let usage = &fresh.entries[4].usage.per_mandate[&child];
    let fee = ("GBP".to_string(), "resource.fee".to_string());
    assert_eq!(usage.sums.get(&fee), Some(&Decimal::ZERO));
    let second: Vec<_> = fresh.entries[1].usage.per_mandate.keys().collect();
    assert_eq!(second, [&root]);
}

#[test]
fn hf212_a_snapshot_continues_from_the_carried_rows_of_a_transitioned_ledger() {
    let dir = TempDir::new().unwrap();
    let old = chain(SUM_LIMITS);
    let old = [old[0].ast.mandate_id(), old[1].ast.mandate_id()];
    // The number of version 1 receipts, and whether one of them charged the sums of the chain.
    let fixtures = [
        ("v1_empty.sqlite", 0, false),
        ("v1_revoked.sqlite", 0, false),
        ("v1_calls.sqlite", 2, false),
        ("v1_sum_before_revocation.sqlite", 1, true),
        ("v1_sum.sqlite", 3, true),
    ];
    for (name, version_1, carried_sums) in fixtures {
        let path = copy_fixture(name, dir.path().join(name));
        upgrade(&path);
        let snapshot = decide_and_compare(&path);
        for entry in &snapshot.entries[..version_1] {
            assert_eq!(entry.usage, QuotaSnapshot::new());
            assert!(entry.decision.receipt().as_v1().is_some());
        }
        assert_eq!(snapshot.v1_permitted.is_empty(), version_1 == 0, "{name}");
        let counts: Vec<_> = snapshot.unreconstructed_sums.into_iter().collect();
        let mut expected = Vec::new();
        if carried_sums {
            assert!(old.iter().all(|id| snapshot.v1_permitted.contains(id)));
            expected = vec![(old[0], 1), (old[1], 2)];
            expected.sort_unstable();
        }
        assert_eq!(counts, expected, "{name}");
    }
}

/// A version 1 permit whose sum has no row leaves its amount unknown, which is not zero.
#[test]
fn hf212_a_sum_that_was_not_carried_stays_absent() {
    let dir = TempDir::new().unwrap();
    let path = copy_fixture("v1_sum.sqlite", dir.path().join("ledger.sqlite"));
    raw(&path).execute("DELETE FROM quota_sums", []).unwrap();
    upgrade(&path);
    let snapshot = decide_and_compare(&path);
    let root = chain(SUM_LIMITS)[0].ast.mandate_id();
    assert!(snapshot.v1_permitted.contains(&root));
    assert!(snapshot.unreconstructed_sums.contains_key(&root));
    let first = &snapshot.entries[3].usage.per_mandate[&root];
    assert!(first.calls > 0);
    assert!(first.sums.is_empty());
}

/// A version 1 denial charged nothing, so it leaves no sum unknown.
#[test]
fn hf212_a_version_1_denial_is_not_taken_for_a_charge() {
    let dir = TempDir::new().unwrap();
    let path = copy_fixture("v1_empty.sqlite", dir.path().join("ledger.sqlite"));
    let above = amounts("60.0", "0.0");
    let denied = old_write(&mut raw(&path), &chain(SUM_LIMITS), &above, NOW).unwrap();
    assert!(matches!(denied, Verdict::Deny { .. }));
    upgrade(&path);
    let snapshot = decide_and_compare(&path);
    assert!(snapshot.entries[0].decision.receipt().as_v1().is_some());
    assert!(snapshot.v1_permitted.is_empty());
    assert!(snapshot.unreconstructed_sums.is_empty());
}

/// A log in memory lives in the writer, so the writer must keep what it published.
#[test]
fn hf212_a_reading_writer_keeps_its_checkpoints_in_memory() {
    let site = Site::new();
    let (chain, request) = (chain(SUM_LIMITS), request());
    let (facts, none) = (amounts("2.0", "0.0"), RevocationSnapshot::new());
    let witness = site.witness.clone();
    let mut writer = AnchoredLedger::new(site.plain(), witness, WitnessPolicy::SyncStrict).unwrap();
    for permits in 1..=2 {
        let eval = eval(&chain, &request, &facts, &none);
        let (ruling, _) = writer.evaluate_and_record_with_reads(eval, None).unwrap();
        assert_eq!(ruling.verdict, Verdict::Permit);
        assert_eq!(writer.checkpoint_count().unwrap(), permits);
    }
    assert_eq!(writer.verify_witness_checkpoints().unwrap(), 2);
}

#[test]
fn hf212_a_version_1_ledger_is_read_without_a_transition() {
    let dir = TempDir::new().unwrap();
    let path = copy_fixture("v1_sum.sqlite", dir.path().join("ledger.sqlite"));
    let snapshot = snapshot(&path).unwrap();
    assert_eq!(snapshot.entries.len(), 3);
    assert_eq!(snapshot.v1_permitted.len(), 2);
}

/// The error starts with `words` and ends with the text of its source.
#[track_caller]
fn assert_named(error: &ReplayReadError, words: &str) {
    let source = std::error::Error::source(error).expect("a source");
    assert_eq!(error.to_string(), format!("{words}{source}"));
}

#[test]
fn hf212_content_that_fails_is_told_from_a_ledger_that_was_not_read() {
    let site = used_site();
    let before = listing(site.dir.path());
    assert!(snapshot(&site.ledger).is_ok());
    let reader = SqliteLedger::open_read_only(&site.ledger).unwrap();
    assert!(matches!(
        reader.replay_snapshot(),
        Err(ReplayReadError::Failed(
            LedgerError::RevocationAuthentication { seq: 1, .. }
        ))
    ));
    assert_eq!(listing(site.dir.path()), before);

    let tampered = copy_of(&site);
    raw(&tampered.ledger)
        .execute("UPDATE quota_calls SET calls = calls + 1", [])
        .unwrap();
    let failed = snapshot(&tampered.ledger).unwrap_err();
    assert_named(&failed, "the ledger failed its audit: ");
    assert!(matches!(
        failed,
        ReplayReadError::Failed(LedgerError::Integrity(_))
    ));

    // A journal that a killed writer left after the handle was opened.
    let reader = reader.with_revocation_authenticator(UnverifiedStandIn);
    let mut journal = site.ledger.clone().into_os_string();
    journal.push("-journal");
    let header = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7synthetic-journal-of-a-killed-writer";
    fs::write(journal, header).unwrap();
    let before = listing(site.dir.path());
    let not_read = reader.replay_snapshot().unwrap_err();
    assert_named(&not_read, "the ledger was not read: ");
    assert!(matches!(not_read, ReplayReadError::NotRead(_)));
    assert_eq!(listing(site.dir.path()), before);
}

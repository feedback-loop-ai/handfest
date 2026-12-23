//! The move of a v1 ledger to the v2 layout: what it keeps, what it refuses and what stays unknown.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Barrier;

use handfest_core::receipt::{ChargeKnowledge, EvidenceKnowledge};
use handfest_core::Verdict;
use handfest_ledger::{
    repair_checkpoint, BoundaryPosition, CommittedSum, HistoryState, LedgerError, LedgerFormat,
    NoRevocationAuthenticator, ReceiptLedger, RepairStatus, RevocationAuthError, SqliteLedger,
    TransitionRefusal, TransitionRequest, WitnessError, WitnessPolicy,
};
use rusqlite::Connection;

use common::{
    amounts, assert_denied, audited, chain, copy_fixture, copy_with_frames, dec, every_second,
    file_digest, fixture, old_write, outside_request, permit, published_copies, raw, request,
    revoke, upgrade, Site, UnverifiedStandIn, CALL_LIMITS, NOW, SUM_LIMITS,
};

/// A site that holds copies of a v1 fixture and of its log, where it has one.
fn v1_site(fixture_name: &str) -> Site {
    let site = Site::new();
    copy_fixture(fixture_name, site.ledger.clone());
    let log = format!("{fixture_name}.checkpoints.jsonl");
    if fixture(&log).exists() {
        copy_fixture(&log, site.log.clone());
    }
    site
}

fn transition_with(
    site: &Site,
    policy: WitnessPolicy,
    authenticated: bool,
) -> Result<(), LedgerError> {
    let request = TransitionRequest {
        ledger: &site.ledger,
        log: &site.log,
        registry: &site.registry(),
        policy,
    };
    if authenticated {
        SqliteLedger::transition(&request, &UnverifiedStandIn)
    } else {
        SqliteLedger::transition(&request, &NoRevocationAuthenticator)
    }
    .map(|_| ())
}

fn transition(site: &Site, policy: WitnessPolicy) -> Result<(), LedgerError> {
    transition_with(site, policy, true)
}

/// Requires a refusal of the transition that `expected` accepts and that changes no file and no row.
#[track_caller]
fn assert_refused(site: &Site, policy: WitnessPolicy, expected: impl Fn(&LedgerError) -> bool) {
    let before = site.state();
    let refusal = transition(site, policy).unwrap_err();
    assert!(expected(&refusal), "{refusal:?}");
    assert_eq!(site.state(), before);
    assert_eq!(
        audited(&site.ledger).unwrap().coverage.format,
        LedgerFormat::V1
    );
}

fn uncovered(receipts: [u64; 2], revocations: [u64; 2]) -> impl Fn(&LedgerError) -> bool {
    move |refusal| {
        matches!(
            refusal,
            LedgerError::TransitionRefused(TransitionRefusal::UncoveredCheckpointTail {
                covered_receipt_seq,
                covered_revocation_seq,
                latest_permit_seq,
                latest_revocation_seq,
            }) if [*covered_receipt_seq, *latest_permit_seq] == receipts
                && [*covered_revocation_seq, *latest_revocation_seq] == revocations
        )
    }
}

fn table(path: &Path, name: &str) -> Vec<String> {
    let conn = raw(path);
    let mut stmt = conn
        .prepare(&format!("SELECT * FROM {name} ORDER BY 1, 2"))
        .unwrap();
    let columns = stmt.column_count();
    let mut rows = stmt.query([]).unwrap();
    let mut found = Vec::new();
    while let Some(row) = rows.next().unwrap() {
        let cells: Vec<_> = (0..columns).map(|at| row.get_ref(at).unwrap()).collect();
        found.push(format!("{cells:?}"));
    }
    found
}

#[test]
fn transition_keeps_every_cell_and_hash() {
    for name in ["v1_empty", "v1_calls", "v1_sum", "v1_revoked"] {
        for with_frames in [false, true] {
            let site = v1_site(&format!("{name}.sqlite"));
            if with_frames {
                copy_with_frames(&fixture(&format!("{name}.sqlite")), &site.ledger);
            }
            let source = fixture(&format!("{name}.sqlite"));
            let before = audited(&source).unwrap();
            let old = [
                ("receipts", "receipts_v1"),
                ("revocations", "revocation_log"),
                ("quota_calls", "quota_calls"),
                ("quota_sums", "quota_sums"),
                ("quota_calls", "carried_calls"),
                ("quota_sums", "carried_sums"),
            ];
            let cells = old.map(|(old, _)| table(&source, old));
            let log = fs::read(&site.log).ok();
            transition(&site, WitnessPolicy::SyncStrict).unwrap();
            assert_eq!(
                old.map(|(_, new)| table(&site.ledger, new)),
                cells,
                "{name}"
            );
            assert_eq!(fs::read(&site.log).ok(), log);
            let mode: String = raw(&site.ledger)
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode, "delete");

            // It passes audit before any new write.
            let after = audited(&site.ledger).unwrap();
            let hashes = |snapshot: &handfest_ledger::AuditSnapshot| {
                let hashes = snapshot.chain_hashes.clone().unwrap();
                (hashes.receipt_hashes, hashes.revocation_hashes)
            };
            assert_eq!(hashes(&after), hashes(&before));
            assert_eq!(after.verified_receipts, before.verified_receipts);
            let receipts = u64::try_from(before.verified_receipts).unwrap();
            assert_eq!(
                after
                    .coverage
                    .boundary
                    .map(|at: BoundaryPosition| at.last_v1_seq),
                (receipts > 0).then_some(receipts)
            );
            let complete = after.coverage.history == HistoryState::Complete;
            assert_eq!(complete, receipts == 0, "{name}");
            if receipts == 0 {
                assert!(after.coverage.calls.is_empty() && after.coverage.sums.is_empty());
            }
            if log.is_some() {
                let audit = site.audit().unwrap().1;
                assert_eq!(audit.checkpoints, site.log_lines().len());
                assert!(!audit.includes_boundary);
            }
        }
    }
}

#[test]
fn carried_committed_and_stored_amounts_after_the_transition() {
    let site = v1_site("v1_sum.sqlite");
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    let chain = chain(SUM_LIMITS);
    let mut ledger = site.strict();
    let (permitted, _) = ledger
        .evaluate_and_record(&chain, &request(), &amounts("4.5", "0.5"), NOW + 10)
        .unwrap();
    assert_eq!(permitted, Verdict::Permit);
    let mut reasons = Vec::new();
    for (request, usd) in [(outside_request(), "1.0"), (request(), "45.0")] {
        let (verdict, _) = ledger
            .evaluate_and_record(&chain, &request, &amounts(usd, "0.5"), NOW + 11)
            .unwrap();
        let Verdict::Deny { reason } = verdict else {
            panic!("a permit of {usd}");
        };
        reasons.push(reason);
    }
    drop(ledger);
    let listed = site.plain().list_receipts().unwrap();
    for (decision, reason) in listed[4..].iter().zip(&reasons) {
        assert_denied(decision, reason);
    }
    let coverage = audited(&site.ledger).unwrap().coverage;
    let ids = [chain[0].ast.mandate_id(), chain[1].ast.mandate_id()];
    for (id, unit, carried, committed, stored) in [
        (ids[0], "USD", "5.5", "4.5", "10.0"),
        (ids[1], "USD", "5.5", "4.5", "10.0"),
        (ids[1], "EUR", "1.5", "0.5", "2.0"),
    ] {
        let sum = coverage
            .sums
            .iter()
            .find(|sum| sum.mandate_id == id && sum.unit == unit)
            .unwrap();
        assert_eq!(sum.history, HistoryState::Partial);
        assert_eq!(sum.carried, Some(dec(carried)));
        assert_eq!(sum.committed, CommittedSum::Exact(dec(committed)));
        assert_eq!(sum.stored, dec(stored));
    }
    for call in &coverage.calls {
        assert_eq!((call.carried, call.committed, call.stored), (2, 1, 3));
    }
}

#[test]
fn a_missing_v1_sum_row_is_not_a_zero() {
    for (statement, carried) in [
        ("DELETE FROM quota_sums WHERE unit = 'EUR'", None),
        (
            "UPDATE quota_sums SET total = '0.0' WHERE unit = 'EUR'",
            Some(dec("0.0")),
        ),
    ] {
        let site = Site::new();
        copy_fixture("v1_sum.sqlite", site.ledger.clone());
        assert_eq!(raw(&site.ledger).execute(statement, []).unwrap(), 1);
        // The v1 audit cannot tell.
        audited(&site.ledger).unwrap();
        transition(&site, WitnessPolicy::SyncStrict).unwrap();
        let (verdict, _) = site
            .plain()
            .evaluate_and_record(
                &chain(SUM_LIMITS),
                &request(),
                &amounts("1.0", "0.5"),
                NOW + 9,
            )
            .unwrap();
        assert_eq!(verdict, Verdict::Permit);
        let coverage = audited(&site.ledger).unwrap().coverage;
        let sum = coverage.sums.iter().find(|sum| sum.unit == "EUR").unwrap();
        assert_eq!(sum.carried, carried);
        assert_eq!(
            (sum.history, sum.stored),
            (HistoryState::Partial, dec("0.5"))
        );
    }
}

#[test]
fn nothing_is_inferred_for_a_v1_record() {
    let site = v1_site("v1_sum.sqlite");
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    let mut ledger = site.strict();
    let mut supplied = handfest_core::gate::RevocationSnapshot::new();
    supplied
        .insert(common::revocation("supplied later", NOW))
        .unwrap();
    ledger
        .evaluate_and_record_with_revocations(
            &chain(SUM_LIMITS),
            &request(),
            &amounts("1.0", "0.5"),
            &supplied,
            NOW + 10,
        )
        .unwrap();
    ledger
        .record_denial(vec![], &request(), NOW + 11, "before the gate".to_string())
        .unwrap();
    drop(ledger);
    let listed = site.plain().list_receipts().unwrap();
    assert_eq!(listed.len(), 5);
    for decision in &listed[..3] {
        assert!(decision.receipt().as_v1().is_some());
        assert!(matches!(
            decision.receipt().evidence(),
            EvidenceKnowledge::Unavailable
        ));
        assert!(matches!(
            decision.receipt().charges(),
            ChargeKnowledge::Unavailable
        ));
    }
    for (decision, charges) in listed[3..].iter().zip([2, 0]) {
        assert!(!matches!(
            decision.receipt().evidence(),
            EvidenceKnowledge::Unavailable
        ));
        match decision.receipt().charges() {
            ChargeKnowledge::Known(known) => assert_eq!(known.len(), charges),
            ChargeKnowledge::Unavailable => panic!("a v2 record without charges"),
        }
    }
}

/// Every operation of a current program on a file.
fn every_use(path: &Path) -> Vec<LedgerError> {
    let site = Site::new();
    let log = handfest_ledger::default_checkpoint_sidecar_path(path);
    let request = TransitionRequest {
        ledger: path,
        log: &log,
        registry: &site.registry(),
        policy: WitnessPolicy::SyncStrict,
    };
    vec![
        SqliteLedger::open(path).map(|_| ()).unwrap_err(),
        audited(path).map(|_| ()).unwrap_err(),
        SqliteLedger::transition(&request, &UnverifiedStandIn)
            .map(|_| ())
            .unwrap_err(),
    ]
}

#[test]
fn pre_revocation_ledgers_keep_their_bytes() {
    for name in ["calls.sqlite", "sum.sqlite", "both.sqlite"] {
        for with_frames in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ledger.sqlite");
            if with_frames {
                copy_with_frames(&fixture(name), &path);
            } else {
                copy_fixture(name, path.clone());
            }
            let digest = file_digest(&path);
            for refusal in every_use(&path) {
                // Audit reads nothing through frames that it would have to recover.
                let audit = with_frames && matches!(refusal, LedgerError::Integrity(_));
                assert!(
                    audit
                        || matches!(refusal, LedgerError::PreRevocation(ref named) if *named == path),
                    "{name}: {refusal:?}"
                );
                assert_eq!(file_digest(&path), digest, "{name}");
            }
        }
    }
}

#[test]
fn a_refused_writer_and_repair_keep_the_bytes_of_a_v1_ledger() {
    for with_frames in [false, true] {
        let site = Site::new();
        if with_frames {
            copy_with_frames(&fixture("v1_calls.sqlite"), &site.ledger);
        } else {
            copy_fixture("v1_calls.sqlite", site.ledger.clone());
        }
        let digest = file_digest(&site.ledger);
        let refusal = SqliteLedger::open(&site.ledger).map(|_| ()).unwrap_err();
        assert!(
            matches!(refusal, LedgerError::TransitionRequired(ref path) if *path == site.ledger)
        );
        assert_eq!(file_digest(&site.ledger), digest);
        fs::write(site.staged().pending, b"").unwrap();
        let outcome = repair_checkpoint(&site.ledger, &site.log, false).unwrap();
        assert_eq!(outcome.status, RepairStatus::SetAside);
        assert_eq!(file_digest(&site.ledger), digest);
        transition(&site, WitnessPolicy::SyncStrict).unwrap();
    }
}

/// Drops the last `count` lines of the log and returns the whole old log.
fn shorten_log(site: &Site, count: usize) -> Vec<u8> {
    let whole = fs::read(&site.log).unwrap();
    let mut lines = site.log_lines();
    lines.truncate(lines.len() - count);
    fs::write(&site.log, lines.concat()).unwrap();
    whole
}

#[test]
fn transition_without_log_claims_no_coverage() {
    let site = v1_site("v1_sum.sqlite");
    fs::remove_file(&site.log).unwrap();
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    assert!(!site.log.exists());
    let covered = site.audit().unwrap_err().coverage.unwrap();
    assert_eq!((covered.checkpoints, covered.through_seq), (0, 0));
    assert!(!covered.includes_boundary);
}

#[test]
fn transition_accepts_trailing_denials() {
    // The fixture ends in a denial that no checkpoint covers.
    let site = v1_site("v1_sum.sqlite");
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    let covered = site.audit().unwrap().1;
    assert_eq!(
        (covered.through_seq, covered.through_revocation_seq),
        (2, 1)
    );
}

#[test]
fn transition_refuses_uncovered_permit() {
    let site = v1_site("v1_sum.sqlite");
    let whole = shorten_log(&site, 1);
    assert_refused(&site, WitnessPolicy::SyncStrict, uncovered([1, 2], [1, 1]));

    // The way out for a short log: it is moved aside, and put back it still verifies.
    let short = fs::read(&site.log).unwrap();
    fs::remove_file(&site.log).unwrap();
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    fs::write(&site.log, short).unwrap();
    let failure = site.audit().unwrap_err();
    let covered = failure.coverage.unwrap();
    assert_eq!(
        (covered.through_seq, covered.through_revocation_seq),
        (1, 1)
    );
    fs::write(&site.log, whole).unwrap();
    site.audit().unwrap();
}

#[test]
fn transition_refuses_uncovered_revocation() {
    let site = v1_site("v1_revoked.sqlite");
    shorten_log(&site, 1);
    assert_refused(&site, WitnessPolicy::SyncStrict, uncovered([0, 0], [1, 2]));
}

#[test]
fn transition_refuses_empty_log() {
    let site = v1_site("v1_sum.sqlite");
    fs::write(&site.log, b"").unwrap();
    assert_refused(&site, WitnessPolicy::SyncStrict, uncovered([0, 2], [0, 1]));
}

#[test]
fn transition_refuses_log_ahead_of_ledger() {
    let site = v1_site("v1_sum.sqlite");
    fs::remove_file(&site.ledger).unwrap();
    copy_fixture("v1_sum_before_revocation.sqlite", site.ledger.clone());
    for policy in [WitnessPolicy::SyncStrict, every_second(false)] {
        assert_refused(
            &site,
            policy,
            |refusal| matches!(refusal, LedgerError::Integrity(text) if text.contains("rollback or truncation")),
        );
    }
}

fn unpublished(site: &Site) -> impl Fn(&LedgerError) -> bool + '_ {
    move |refusal| {
        matches!(
            refusal,
            LedgerError::TransitionRefused(TransitionRefusal::UnpublishedCheckpoint { log })
                if *log == site.log
        )
    }
}

#[test]
fn transition_refuses_unpublished_checkpoint() {
    for marked in [false, true] {
        let site = v1_site("v1_sum.sqlite");
        let staged = site.staged();
        let path = if marked {
            staged.committed
        } else {
            staged.pending
        };
        fs::write(path, b"").unwrap();
        assert_refused(&site, WitnessPolicy::SyncStrict, unpublished(&site));
    }
}

#[test]
fn transition_refuses_unverifying_policy() {
    let batch_of_none = WitnessPolicy::BatchEvery {
        every_n_receipts: 0,
        sync_revocations: true,
    };
    let refused_argument = |refusal: &LedgerError| {
        matches!(
            refusal,
            LedgerError::Witness(WitnessError::InvalidConfig(_))
        )
    };
    let shortened = v1_site("v1_sum.sqlite");
    shorten_log(&shortened, 1);
    let emptied = v1_site("v1_sum.sqlite");
    fs::write(&emptied.log, b"").unwrap();
    let with_frames = v1_site("v1_sum.sqlite");
    shorten_log(&with_frames, 1);
    copy_with_frames(&fixture("v1_sum.sqlite"), &with_frames.ledger);
    for site in [&shortened, &emptied, &with_frames] {
        for policy in [WitnessPolicy::Disabled, batch_of_none] {
            let before = common::listing(site.dir.path());
            let refusal = transition(site, policy).unwrap_err();
            assert!(refused_argument(&refusal), "{refusal:?}");
            assert_eq!(common::listing(site.dir.path()), before);
        }
    }
    assert_refused(
        &shortened,
        WitnessPolicy::SyncStrict,
        uncovered([1, 2], [1, 1]),
    );
}

#[test]
fn transition_with_an_empty_log_path_is_refused() {
    let mut site = v1_site("v1_calls.sqlite");
    site.log = PathBuf::new();
    let digest = file_digest(&site.ledger);
    let refusal = transition(&site, WitnessPolicy::SyncStrict).unwrap_err();
    assert!(matches!(refusal, LedgerError::Storage(_)), "{refusal:?}");
    assert_eq!(file_digest(&site.ledger), digest);
}

const fn batch(every_n_receipts: u64, sync_revocations: bool) -> WitnessPolicy {
    WitnessPolicy::BatchEvery {
        every_n_receipts,
        sync_revocations,
    }
}

/// A v1 ledger of `permits` permits, with the log of its first one or without a log.
fn batching_site(permits: i64, with_log: bool) -> Site {
    let site = v1_site("v1_sum_before_revocation.sqlite");
    if with_log {
        copy_fixture("v1_sum.sqlite.checkpoints.jsonl", site.log.clone());
        shorten_log(&site, 2);
    }
    let mut conn = raw(&site.ledger);
    for offset in 1..permits {
        let facts = amounts("0.5", "0.5");
        old_write(&mut conn, &chain(SUM_LIMITS), &facts, NOW + offset).unwrap();
    }
    site
}

#[test]
fn transition_batch_every_accepts_within_threshold() {
    // The latest permit is N-1 past the checkpoint, or there is no log below N.
    for (permits, with_log) in [(3, true), (2, false)] {
        let site = batching_site(permits, with_log);
        let log = fs::read(&site.log).ok();
        let policy = batch(3, true);
        transition(&site, policy).unwrap();
        assert_eq!(fs::read(&site.log).ok(), log);
        let before = site.log_lines().len();
        permit(&mut site.writer(policy), 20).unwrap();
        permit(&mut site.writer(policy), 21).unwrap();
        assert_eq!(site.log_lines().len(), before + 1);
    }
    // An uncovered revocation where the policy does not anchor revocations.
    let site = v1_site("v1_revoked.sqlite");
    shorten_log(&site, 1);
    transition(&site, batch(3, false)).unwrap();
}

#[test]
fn transition_batch_every_refuses_beyond_threshold() {
    let site = batching_site(4, true);
    assert_refused(&site, batch(3, true), uncovered([1, 4], [0, 0]));
    let site = batching_site(3, false);
    assert_refused(&site, batch(3, true), uncovered([0, 3], [0, 0]));
    let site = v1_site("v1_revoked.sqlite");
    shorten_log(&site, 1);
    assert_refused(&site, batch(3, true), uncovered([0, 0], [1, 2]));
}

#[test]
fn transition_checks_the_named_log() {
    let logs = tempfile::tempdir().unwrap();
    let mut site = v1_site("v1_sum.sqlite");
    let canonical = site.log.clone();
    site.log = logs.path().join("host.jsonl");
    fs::copy(&canonical, &site.log).unwrap();
    // A canonical log that would be refused is not read.
    fs::write(&canonical, b"").unwrap();
    let listed = |site: &Site| {
        let beside = site.log.parent().unwrap().to_path_buf();
        (site.state(), common::listing(&beside))
    };

    let staged = site.staged().pending;
    fs::write(&staged, b"").unwrap();
    let before = listed(&site);
    let refusal = transition(&site, WitnessPolicy::SyncStrict).unwrap_err();
    assert!(unpublished(&site)(&refusal), "{refusal:?}");
    assert_eq!(listed(&site), before);
    fs::remove_file(staged).unwrap();

    let lost = logs
        .path()
        .join(format!("host.jsonl.published-{}", "0".repeat(64)));
    fs::write(&lost, b"").unwrap();
    let before = listed(&site);
    let refusal = transition(&site, WitnessPolicy::SyncStrict).unwrap_err();
    assert!(
        matches!(refusal, LedgerError::PublishedRecordLost { .. }),
        "{refusal:?}"
    );
    assert_eq!(listed(&site), before);
    fs::remove_file(lost).unwrap();

    let whole = shorten_log(&site, 1);
    let refusal = transition(&site, WitnessPolicy::SyncStrict).unwrap_err();
    assert!(uncovered([1, 2], [1, 1])(&refusal), "{refusal:?}");
    fs::write(&site.log, whole).unwrap();
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    assert_eq!(published_copies(logs.path()).len(), 1);
    assert!(published_copies(site.dir.path()).is_empty());
}

#[test]
fn transition_keeps_copies_of_first_covering_records() {
    for (name, first_covering) in [
        ("v1_sum.sqlite", vec![1]),
        ("v1_revoked.sqlite", vec![0, 1]),
    ] {
        let site = v1_site(name);
        let log = fs::read(&site.log).unwrap();
        transition(&site, WitnessPolicy::SyncStrict).unwrap();
        assert_eq!(fs::read(&site.log).unwrap(), log);
        let lines = site.log_lines();
        let copies: BTreeSet<_> = published_copies(site.dir.path())
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        let expected: BTreeSet<_> = first_covering
            .iter()
            .map(|at: &usize| lines[*at].clone())
            .collect();
        assert_eq!(copies, expected, "{name}");
        assert_eq!(copies.len(), first_covering.len());
    }
}

#[test]
fn refused_transition_leaves_no_copy() {
    let refused = |site: &Site, authenticated: bool| {
        let before = common::listing(site.dir.path());
        transition_with(site, WitnessPolicy::SyncStrict, authenticated).unwrap_err();
        assert_eq!(common::listing(site.dir.path()), before);
        let beside = |name: &&String| name.contains(".published-") || name.contains(".copying");
        assert_eq!(before.keys().find(beside), None);
    };
    refused(&v1_site("v1_sum.sqlite"), false);
    let site = v1_site("v1_sum.sqlite");
    shorten_log(&site, 1);
    refused(&site, true);
    let site = v1_site("v1_sum.sqlite");
    fs::write(site.staged().committed, b"").unwrap();
    refused(&site, true);
    let site = v1_site("v1_sum.sqlite");
    raw(&site.ledger)
        .execute("UPDATE quota_calls SET calls = calls + 1", [])
        .unwrap();
    refused(&site, true);
    // A proof that its witness refuses.
    let site = v1_site("v1_sum.sqlite");
    let log = String::from_utf8(fs::read(&site.log).unwrap()).unwrap();
    let proof = serde_json::from_str::<serde_json::Value>(log.lines().next().unwrap()).unwrap();
    let proof = proof["proof"]["proof_bytes_b64"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(&site.log, log.replace(&proof, "AAAA")).unwrap();
    refused(&site, true);
}

#[test]
fn a_failing_source_is_refused_unchanged() {
    // The signature check of the host.
    let site = v1_site("v1_sum.sqlite");
    let before = site.state();
    let stored = SqliteLedger::open_read_only(&site.ledger)
        .unwrap()
        .list_stored_revocations()
        .unwrap();
    let refusal = transition_with(&site, WitnessPolicy::SyncStrict, false).unwrap_err();
    assert!(matches!(
        refusal,
        LedgerError::RevocationAuthentication {
            revocation_id,
            seq: 1,
            source: RevocationAuthError::NoAuthenticator,
        } if revocation_id == stored[0].revocation_id
    ));
    assert_eq!(site.state(), before);

    // A source that audit refuses.
    raw(&site.ledger)
        .execute(
            "UPDATE receipts SET verdict = 'deny', deny_reason = 'x' WHERE seq = 1",
            [],
        )
        .unwrap();
    let before = site.state();
    let refusal = transition(&site, WitnessPolicy::SyncStrict).unwrap_err();
    assert!(matches!(refusal, LedgerError::Integrity(_)), "{refusal:?}");
    assert_eq!(site.state(), before);

    // A checkpoint whose proof does not verify, with every hash renewed.
    let site = v1_site("v1_revoked.sqlite");
    let mut previous = None;
    let mut log = Vec::new();
    for line in site.log_lines() {
        let mut record: handfest_ledger::StoredCheckpoint = serde_json::from_slice(&line).unwrap();
        record.proof.proof_bytes_b64 = "AAAA".to_string();
        record.prev_record_hash = previous;
        record.record_hash = handfest_ledger::StoredCheckpoint::compute_record_hash(
            record.seq,
            record.prev_record_hash.as_deref(),
            &record.checkpoint,
            &record.proof,
        );
        previous = Some(record.record_hash.clone());
        serde_json::to_writer(&mut log, &record).unwrap();
        log.push(b'\n');
    }
    fs::write(&site.log, log).unwrap();
    assert_refused(&site, WitnessPolicy::SyncStrict, |refusal| {
        matches!(
            refusal,
            LedgerError::Witness(WitnessError::VerificationFailed(_))
        )
    });

    // A second run.
    let site = v1_site("v1_sum.sqlite");
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    let before = site.state();
    let refusal = transition(&site, WitnessPolicy::SyncStrict).unwrap_err();
    assert!(matches!(
        refusal,
        LedgerError::TransitionRefused(TransitionRefusal::AlreadyTransitioned)
    ));
    assert_eq!(site.state(), before);
}

#[test]
fn old_statements_fail_on_a_transitioned_ledger() {
    let site = v1_site("v1_calls.sqlite");
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    let before = site.state();
    let conn = raw(&site.ledger);
    let columns = "prev_receipt_hash, receipt_hash, chain_ids_json, actor_key, action, resource_kind, resource_id, timestamp, verdict";
    let revocation_columns = "prev_entry_hash, entry_hash, revocation_id, canonical_words, anchor_id, assurance, actor_kind, signer_key, valid_from, valid_until, signature_hex";
    let old_read = |conn: &Connection, statement: &str| {
        conn.query_row(statement, [], |r| r.get::<_, String>(0))
    };
    for statement in [
        format!("INSERT INTO receipts ({columns}) VALUES (NULL, 'h', '[]', 'k', 'a', 'r', 'i', 1, 'permit')"),
        format!("INSERT INTO revocations ({revocation_columns}) VALUES (NULL, 'h', 'i', 'w', 'a', 's', 'k', 'k', 1, 2, 's')"),
        "UPDATE receipts SET verdict = 'permit'".to_string(),
        "DELETE FROM revocations".to_string(),
        "CREATE TABLE receipts (seq INTEGER PRIMARY KEY)".to_string(),
        "CREATE TABLE revocations (seq INTEGER PRIMARY KEY)".to_string(),
        "CREATE INDEX IF NOT EXISTS idx_receipts_actor_key ON receipts (actor_key)".to_string(),
    ] {
        conn.execute(&statement, []).unwrap_err();
    }
    old_read(
        &conn,
        "SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1",
    )
    .unwrap_err();
    old_read(
        &conn,
        "SELECT entry_hash FROM revocations ORDER BY seq DESC LIMIT 1",
    )
    .unwrap_err();
    drop(conn);
    let mut conn = raw(&site.ledger);
    old_write(&mut conn, &chain(CALL_LIMITS), &amounts("0.0", "0.0"), NOW).unwrap_err();
    drop(conn);
    assert_eq!(site.state(), before);
}

/// Races one transition against a current writer and a program before HF-110.
fn race(path: &Path) -> (bool, bool, bool) {
    let barrier = Barrier::new(3);
    let wait = std::time::Duration::from_secs(5);
    std::thread::scope(|scope| {
        let transition = scope.spawn(|| {
            barrier.wait();
            let request = TransitionRequest {
                ledger: path,
                log: &handfest_ledger::default_checkpoint_sidecar_path(path),
                registry: &handfest_ledger::WitnessRegistry::new(),
                policy: WitnessPolicy::SyncStrict,
            };
            SqliteLedger::transition(&request, &UnverifiedStandIn).is_ok()
        });
        let current = scope.spawn(|| {
            barrier.wait();
            SqliteLedger::open(path)
                .and_then(|mut ledger| {
                    let facts = amounts("0.5", "0.5");
                    ledger.evaluate_and_record(&chain(SUM_LIMITS), &request(), &facts, NOW + 20)
                })
                .is_ok()
        });
        let old = scope.spawn(|| {
            let mut conn = raw(path);
            conn.busy_timeout(wait).unwrap();
            barrier.wait();
            old_write(
                &mut conn,
                &chain(SUM_LIMITS),
                &amounts("1.0", "0.5"),
                NOW + 21,
            )
            .is_ok()
        });
        (
            transition.join().unwrap(),
            current.join().unwrap(),
            old.join().unwrap(),
        )
    })
}

#[test]
fn transition_writer_races() {
    let mut counts = [0; 3];
    for _ in 0..24 {
        let dir = tempfile::tempdir().unwrap();
        let path = copy_fixture("v1_sum.sqlite", dir.path().join("ledger.sqlite"));
        let (transitioned, current, old) = race(&path);
        if !transitioned {
            upgrade(&path);
        }
        let snapshot = audited(&path).unwrap();
        let (current, old) = (usize::from(current), usize::from(old));
        assert_eq!(snapshot.verified_receipts, 3 + current + old);
        let boundary = snapshot.coverage.boundary.unwrap().last_v1_seq;
        assert_eq!(boundary, u64::try_from(3 + old).unwrap());
        for call in &snapshot.coverage.calls {
            assert_eq!(call.carried, u64::try_from(2 + old).unwrap());
            assert_eq!(call.committed, u64::try_from(current).unwrap());
        }
        for (count, hit) in counts
            .iter_mut()
            .zip([usize::from(transitioned), current, old])
        {
            *count += hit;
        }
    }
    let [transitioned, current, old] = counts;
    println!("transition_writer_races: 24 trials, {transitioned} transitions, {current} current and {old} old writes");
}

/// Uses a log that is named without a directory. The parent sets the working directory.
#[test]
fn relative_log_child() {
    if std::env::var_os("HF110_CHILD_LEDGER").is_none() {
        return;
    }
    let site = Site {
        ledger: PathBuf::from("ledger.sqlite"),
        log: PathBuf::from("ledger.sqlite.checkpoints.jsonl"),
        ..Site::new()
    };
    let lost = PathBuf::from(format!(
        "{}.published-{}",
        site.log.display(),
        "0".repeat(64)
    ));
    fs::write(&lost, b"").unwrap();
    let refusal = transition(&site, WitnessPolicy::SyncStrict).unwrap_err();
    assert!(
        matches!(refusal, LedgerError::PublishedRecordLost { .. }),
        "{refusal:?}"
    );
    fs::remove_file(lost).unwrap();
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    println!("CHILD done");
}

#[test]
fn a_log_without_a_directory_part_is_checked_where_it_is() {
    let site = v1_site("v1_sum.sqlite");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "relative_log_child", "--nocapture"])
        .env("HF110_CHILD_LEDGER", &site.ledger)
        .current_dir(site.dir.path())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("CHILD done"),
        "{text}"
    );
    assert_eq!(published_copies(site.dir.path()).len(), 1);
}

#[test]
fn revocations_go_on_after_the_transition() {
    let site = v1_site("v1_revoked.sqlite");
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
    revoke(&mut site.strict(), "third").unwrap();
    let covered = site.audit().unwrap().1;
    assert_eq!(
        (covered.through_revocation_seq, covered.includes_boundary),
        (3, true)
    );
}

#[test]
fn a_taken_copying_name_refuses_the_transition() {
    let site = v1_site("v1_sum.sqlite");
    let copying = site.staged().copying;
    fs::create_dir(&copying).unwrap();
    assert_refused(
        &site,
        WitnessPolicy::SyncStrict,
        |refusal| matches!(refusal, LedgerError::Storage(text) if text.contains("failed to remove")),
    );
    fs::remove_dir(copying).unwrap();
    transition(&site, WitnessPolicy::SyncStrict).unwrap();
}

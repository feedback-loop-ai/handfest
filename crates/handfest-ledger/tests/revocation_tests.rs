//! Transactional revocation enforcement, quota isolation, and tamper-evident audit tests.

use std::collections::BTreeMap;

use handfest_core::ast::{
    parse_rfc3339_utc, ActionPat, ActorDecl, HandfestAstBuilder, KeyId, MandateId, Quota,
    ResourceSel,
};
use handfest_core::gate::{
    ActionRequest, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
    VerifiedRevocation,
};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::{LedgerError, SqliteLedger};
use rusqlite::{Connection, OpenFlags};

fn ts(s: &str) -> i64 {
    parse_rfc3339_utc(s).expect("valid timestamp")
}

fn key(hex_char: char) -> KeyId {
    KeyId::new("ed25519", hex_char.to_string().repeat(64)).expect("valid key")
}

fn actor(kind: ActorKind, name: &str, key: KeyId) -> ActorDecl {
    ActorDecl::new(kind, name, key, BTreeMap::new()).expect("valid actor")
}

fn proof_for(actor: &ActorDecl, vf: i64, vu: i64) -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "local-ed25519".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: actor.key().clone(),
        actor_kind: actor.kind(),
        valid_from: vf,
        valid_until: vu,
    }
}

fn build_chain_with_quota() -> (ActorDecl, ActorDecl, Vec<VerifiedMandate>, ActionRequest) {
    let alice = actor(ActorKind::Human, "Alice", key('a'));
    let agent = actor(ActorKind::Agent, "Bot", key('b'));
    let vf = ts("2026-11-26T10:00:00Z");
    let vu = ts("2026-11-26T20:00:00Z");

    let ast = HandfestAstBuilder {
        profile: None,
        parent: None,
        from: alice.clone(),
        to: agent.clone(),
        max_hops: 1,
        allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
        on: vec![ResourceSel::new("repo", "feedback-loop-ai/*").unwrap()],
        where_clauses: vec![],
        limits: vec![Quota::Calls(5)],
    }
    .build()
    .unwrap();
    let vm = VerifiedMandate {
        proof: proof_for(&alice, vf, vu),
        ast,
    };
    let req = ActionRequest {
        actor_key: agent.key().clone(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    };
    (alice, agent, vec![vm], req)
}

fn build_verified_revocation(
    by: ActorDecl,
    target: RevocationTarget,
    effective_at: i64,
    reason: Option<&str>,
) -> VerifiedRevocation {
    let proof = proof_for(&by, effective_at, ts("2026-11-26T23:59:59Z"));
    let ast = RevocationAst::new(by, target, effective_at, reason.map(str::to_string)).unwrap();
    VerifiedRevocation { ast, proof }
}

#[test]
fn persisted_revocation_enforces_atomically_without_consuming_quota() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("ledger.sqlite");
    let mut ledger = SqliteLedger::open(&db_path).unwrap();

    let (alice, _agent, chain, req) = build_chain_with_quota();
    let m0_id = chain[0].ast.mandate_id();
    let t1 = ts("2026-11-26T12:00:00Z");
    let eff = ts("2026-11-26T13:00:00Z");

    // 1. First call permits (consumes 1/5 calls).
    let (v1, r1) = ledger
        .evaluate_and_record(&chain, &req, &VerifiedFacts::new(), t1)
        .unwrap();
    assert_eq!(v1, Verdict::Permit);
    assert!(r1.verify_hash());

    // 2. Record revocation effective at 13:00:00Z (idempotent on duplicate, does not consume quota).
    let rev = build_verified_revocation(
        alice,
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("finished early"),
    );
    let sig_hex = "ab".repeat(64);
    let rev_id = ledger.record_revocation(&rev, &sig_hex).unwrap();
    assert_eq!(rev_id, rev.ast.revocation_id());
    assert_eq!(ledger.record_revocation(&rev, &sig_hex).unwrap(), rev_id);

    // Conflicting envelope for same RevocationId fails closed.
    let conflict = ledger.record_revocation(&rev, &"cd".repeat(64));
    assert!(matches!(conflict, Err(LedgerError::Integrity(_))));

    // 3. Before effective_at (12:59:59Z) -> still Permit (consumes 2/5 calls).
    let (v2, _) = ledger
        .evaluate_and_record(&chain, &req, &VerifiedFacts::new(), eff - 1)
        .unwrap();
    assert_eq!(v2, Verdict::Permit);

    // 4. At effective_at (13:00:00Z) -> Deny due to revocation, records Deny receipt, quota stays 2!
    let (v3, r3) = ledger
        .evaluate_and_record(&chain, &req, &VerifiedFacts::new(), eff)
        .unwrap();
    match &v3 {
        Verdict::Deny { reason } => {
            assert!(
                reason.contains(&m0_id.to_string()) && reason.contains(&rev_id.to_string()),
                "unexpected deny reason: {reason}"
            );
        }
        Verdict::Permit => panic!("expected Deny after revocation"),
    }
    assert!(r3.verify_hash());
    assert_eq!(ledger.verify_integrity().unwrap(), 3);
    assert_eq!(ledger.list_stored_revocations().unwrap().len(), 1);
    assert_eq!(ledger.load_revocations().unwrap().len(), 1);

    // Verify quota_calls stayed at 2 (neither recording revocation nor denied attempt incremented it).
    let raw = Connection::open(&db_path).unwrap();
    let calls: i64 = raw
        .query_row(
            "SELECT calls FROM quota_calls WHERE mandate_id = ?1",
            [m0_id.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(calls, 2);

    // Read-only audit also succeeds.
    let ro = SqliteLedger::open_read_only(&db_path).unwrap();
    assert_eq!(ro.verify_integrity().unwrap(), 3);
    assert_eq!(ro.list_stored_revocations().unwrap().len(), 1);
}

#[test]
fn extra_revocations_merge_with_persisted_revocations() {
    let mut ledger = SqliteLedger::open_in_memory().unwrap();
    let (alice, _agent, chain, req) = build_chain_with_quota();
    let m0_id = chain[0].ast.mandate_id();
    let eff = ts("2026-11-26T13:00:00Z");

    let rev = build_verified_revocation(alice, RevocationTarget::Mandate(m0_id), eff, None);
    let mut extra = RevocationSnapshot::new();
    let rev_id = extra.insert(rev).unwrap();

    let (verdict, receipt) = ledger
        .evaluate_and_record_with_revocations(&chain, &req, &VerifiedFacts::new(), &extra, eff)
        .unwrap();
    assert!(
        matches!(verdict, Verdict::Deny { ref reason } if reason.contains(&rev_id.to_string()))
    );
    assert!(receipt.verify_hash());
    assert_eq!(ledger.verify_integrity().unwrap(), 1);
}

#[test]
fn deleting_or_tampering_revocations_fails_audit_and_subsequent_authorization() {
    let dir = tempfile::TempDir::new().unwrap();
    let (alice, agent, chain, req) = build_chain_with_quota();
    let m0_id = chain[0].ast.mandate_id();
    let eff = ts("2026-11-26T13:00:00Z");

    // Case 1: DELETE FROM revocations fails verify_integrity, evaluate_and_record, and record_revocation.
    let db_delete = dir.path().join("delete_rev.sqlite");
    {
        let mut ledger = SqliteLedger::open(&db_delete).unwrap();
        let rev = build_verified_revocation(
            alice.clone(),
            RevocationTarget::Mandate(m0_id),
            eff,
            Some("kill"),
        );
        ledger.record_revocation(&rev, &"aa".repeat(64)).unwrap();
        assert_eq!(ledger.verify_integrity().unwrap(), 0);
    }
    {
        let raw = Connection::open(&db_delete).unwrap();
        raw.execute("DELETE FROM revocations", []).unwrap();
    }
    let ro = SqliteLedger::open_read_only(&db_delete).unwrap();
    assert!(matches!(
        ro.verify_integrity(),
        Err(LedgerError::Integrity(_))
    ));
    assert!(matches!(
        ro.load_revocations(),
        Err(LedgerError::Integrity(_))
    ));
    drop(ro);

    let mut rw = SqliteLedger::open(&db_delete).unwrap();
    assert!(matches!(
        rw.evaluate_and_record(&chain, &req, &VerifiedFacts::new(), eff),
        Err(LedgerError::Integrity(_))
    ));
    let rev2 = build_verified_revocation(
        alice.clone(),
        RevocationTarget::Key(agent.key().clone()),
        eff,
        None,
    );
    assert!(matches!(
        rw.record_revocation(&rev2, &"bb".repeat(64)),
        Err(LedgerError::Integrity(_))
    ));
}

#[test]
fn updating_or_deleting_revocation_rows_fails_audit() {
    let dir = tempfile::TempDir::new().unwrap();
    let (alice, _agent, chain, _req) = build_chain_with_quota();
    let m0_id = chain[0].ast.mandate_id();
    let eff = ts("2026-11-26T13:00:00Z");
    for (name, sql) in [
        ("sig", "UPDATE revocations SET signature_hex = 'deadbeef' WHERE seq = 1"),
        ("window", "UPDATE revocations SET valid_until = valid_until + 1 WHERE seq = 1"),
        ("anchor", "UPDATE revocations SET anchor_id = 'tampered' WHERE seq = 1"),
        ("words", "UPDATE revocations SET canonical_words = 'HANDFEST REVOKE v1\n' WHERE seq = 1"),
        ("prev", "UPDATE revocations SET prev_entry_hash = 'sha256:0000000000000000000000000000000000000000000000000000000000000000' WHERE seq = 1"),
    ] {
        let db_upd = dir.path().join(format!("tamper_{name}.sqlite"));
        {
            let mut ledger = SqliteLedger::open(&db_upd).unwrap();
            let rev = build_verified_revocation(
                alice.clone(),
                RevocationTarget::Mandate(m0_id),
                eff,
                Some("original"),
            );
            ledger.record_revocation(&rev, &"aa".repeat(64)).unwrap();
        }
        {
            let raw = Connection::open(&db_upd).unwrap();
            raw.execute(sql, []).unwrap();
        }
        let ro = SqliteLedger::open_read_only(&db_upd).unwrap();
        assert!(
            matches!(ro.verify_integrity(), Err(LedgerError::Integrity(_))),
            "expected Integrity error for tamper case '{name}'"
        );
    }

    // Case 3: Deleting row 1 of 2 breaks seq contiguity & hash chain.
    let db_mid = dir.path().join("delete_mid.sqlite");
    {
        let mut ledger = SqliteLedger::open(&db_mid).unwrap();
        let r1 = build_verified_revocation(
            alice.clone(),
            RevocationTarget::Mandate(m0_id),
            eff,
            Some("first"),
        );
        let r2 = build_verified_revocation(
            alice,
            RevocationTarget::Mandate(MandateId::sha256(b"second")),
            eff,
            Some("second"),
        );
        ledger.record_revocation(&r1, &"aa".repeat(64)).unwrap();
        ledger.record_revocation(&r2, &"bb".repeat(64)).unwrap();
        assert_eq!(ledger.verify_integrity().unwrap(), 0);
    }
    {
        let raw = Connection::open(&db_mid).unwrap();
        raw.execute("DELETE FROM revocations WHERE seq = 1", [])
            .unwrap();
    }
    let ro = SqliteLedger::open_read_only(&db_mid).unwrap();
    assert!(matches!(
        ro.verify_integrity(),
        Err(LedgerError::Integrity(_))
    ));
}

#[test]
fn record_denial_with_revocations_enforces_precedence_and_tamper() {
    use handfest_ledger::ReceiptLedger;

    let (alice, _agent, chain, req) = build_chain_with_quota();
    let expected_chain_ids: Vec<MandateId> = chain.iter().map(|vm| vm.ast.mandate_id()).collect();
    let now = ts("2026-11-26T13:00:00Z");
    let expired = ts("2026-11-26T21:00:00Z");

    let rev = build_verified_revocation(
        alice,
        RevocationTarget::Mandate(expected_chain_ids[0]),
        now,
        Some("emergency"),
    );
    let mut extra = RevocationSnapshot::new();
    let rev_id = extra.insert(rev.clone()).unwrap();

    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("denial_rev.sqlite");
    let mut ledger = SqliteLedger::open(&db_path).unwrap();

    let (reason_ok, rec_ok) = ReceiptLedger::record_denial_with_revocations(
        &mut ledger,
        &chain,
        &req.actor_key,
        &req,
        &RevocationSnapshot::new(),
        now,
        "mapping failed".to_string(),
    )
    .unwrap();
    assert_eq!(reason_ok, "mapping failed");
    assert_eq!(rec_ok.chain_ids, expected_chain_ids);
    assert!(rec_ok.verify_hash());

    let (reason_extra, rec_extra) = ledger
        .record_denial_with_revocations(
            &chain,
            &req.actor_key,
            &req,
            &extra,
            now,
            "mapping failed".to_string(),
        )
        .unwrap();
    assert!(reason_extra.contains(&rev_id.to_string()));
    assert!(rec_extra.verify_hash());

    ledger.record_revocation(&rev, &"aa".repeat(64)).unwrap();
    let (reason_persisted, _) = ledger
        .record_denial_with_revocations(
            &chain,
            &req.actor_key,
            &req,
            &RevocationSnapshot::new(),
            now,
            "mapping failed".to_string(),
        )
        .unwrap();
    assert!(reason_persisted.contains(&rev_id.to_string()));

    let (reason_expired, _) = ledger
        .record_denial_with_revocations(
            &chain,
            &req.actor_key,
            &req,
            &RevocationSnapshot::new(),
            expired,
            "mapping failed".to_string(),
        )
        .unwrap();
    assert!(
        !reason_expired.contains(&rev_id.to_string()) && reason_expired != "mapping failed",
        "expected runtime chain error precedence, got '{reason_expired}'"
    );
    assert_eq!(ledger.verify_integrity().unwrap(), 4);
    drop(ledger);

    let raw = Connection::open(&db_path).unwrap();
    raw.execute(
        "UPDATE revocations SET anchor_id = 'tampered' WHERE seq = 1",
        [],
    )
    .unwrap();
    drop(raw);

    let mut tampered = SqliteLedger::open_existing(&db_path).unwrap();
    let err = tampered
        .record_denial_with_revocations(
            &chain,
            &req.actor_key,
            &req,
            &RevocationSnapshot::new(),
            expired,
            "mapping failed".to_string(),
        )
        .unwrap_err();
    assert!(matches!(err, LedgerError::Integrity(_)));
}

#[test]
fn record_denial_with_revocations_derives_chain_ids_and_validates_explicit_actor_key() {
    let (_alice, _agent, chain, req) = build_chain_with_quota();
    let expected_chain_ids: Vec<MandateId> = chain.iter().map(|vm| vm.ast.mandate_id()).collect();
    let now = ts("2026-11-26T13:00:00Z");

    let mut ledger = SqliteLedger::open_in_memory().unwrap();
    let wrong_actor =
        KeyId::parse("ed25519:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
            .unwrap();
    let (reason_actor, rec_actor) = ledger
        .record_denial_with_revocations(
            &chain,
            &wrong_actor,
            &req,
            &RevocationSnapshot::new(),
            now,
            "mapping failed".to_string(),
        )
        .unwrap();
    assert_ne!(reason_actor, "mapping failed");
    assert!(
        reason_actor.contains(&wrong_actor.to_string()),
        "expected actor-key mismatch citing wrong_actor, got '{reason_actor}'"
    );
    assert_eq!(rec_actor.actor_key, wrong_actor);
    assert_eq!(rec_actor.chain_ids, expected_chain_ids);
    assert!(rec_actor.verify_hash());
    assert_eq!(ledger.track_record(&wrong_actor).unwrap().denies, 1);
    assert_eq!(ledger.track_record(&req.actor_key).unwrap().denies, 0);
}
// The proofs are disjoint, but withdraw the same authorization permanently.
mod duplicate_cutoffs {
    use super::*;
    use handfest_core::ast::{Decimal, Scalar};
    use handfest_core::gate::DecisionReceipt;
    use std::path::{Path, PathBuf};

    const FALLBACK: &str = "unmapped tool";
    const BEFORE: i64 = 299;
    const GAP: i64 = 600;

    fn at(seconds: i64) -> i64 {
        ts("2026-11-26T10:00:00Z") + seconds
    }

    struct Case {
        chain: Vec<VerifiedMandate>,
        req: ActionRequest,
        facts: VerifiedFacts,
        proofs: [VerifiedRevocation; 2],
        reason: String,
    }

    fn two_hops() -> (Vec<VerifiedMandate>, ActionRequest) {
        let (alice, agent, _, mut req) = build_chain_with_quota();
        let worker = actor(ActorKind::Agent, "Worker", key('c'));
        req.actor_key = worker.key().clone();
        let grant = |parent: Option<MandateId>, from: ActorDecl, to: ActorDecl| {
            let proof = proof_for(&from, at(0), at(36_000));
            let ast = HandfestAstBuilder {
                profile: None,
                parent,
                from,
                to,
                max_hops: u32::from(parent.is_none()),
                allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
                on: vec![ResourceSel::new("repo", "feedback-loop-ai/*").unwrap()],
                where_clauses: vec![],
                limits: vec![
                    Quota::Calls(5),
                    Quota::sum(Decimal::parse("100.0").unwrap(), "USD", "resource.amount").unwrap(),
                ],
            }
            .build()
            .unwrap();
            VerifiedMandate { proof, ast }
        };
        let root = grant(None, alice, agent.clone());
        let child = grant(Some(root.ast.mandate_id()), agent, worker);
        (vec![root, child], req)
    }

    impl Case {
        fn new(by_key: bool) -> Self {
            let (chain, req) = two_hops();
            let issuer = chain[0].ast.from().clone();
            let id = chain[0].ast.mandate_id();
            let (target, label) = if by_key {
                (
                    RevocationTarget::Key(issuer.key().clone()),
                    format!("key {}", issuer.key()),
                )
            } else {
                (RevocationTarget::Mandate(id), format!("mandate {id}"))
            };
            let ast = RevocationAst::new(issuer.clone(), target, at(0), None).unwrap();
            let reason = format!("hop 0: {label} revoked by {}", ast.revocation_id());
            let proofs = [(300, 480), (900, 1500)].map(|(start, end)| VerifiedRevocation {
                ast: ast.clone(),
                proof: proof_for(&issuer, at(start), at(end)),
            });
            let facts = VerifiedFacts::new().with(
                "resource.amount",
                Scalar::Decimal(Decimal::parse("7.5").unwrap()),
            );
            Self {
                chain,
                req,
                facts,
                proofs,
                reason,
            }
        }

        fn snapshot(
            &self,
            ledger: &mut SqliteLedger,
            first: usize,
            persist: bool,
        ) -> RevocationSnapshot {
            let mut files = RevocationSnapshot::new();
            if persist {
                ledger
                    .record_revocation(&self.proofs[first], &"aa".repeat(64))
                    .unwrap();
            } else {
                files.insert(self.proofs[first].clone()).unwrap();
            }
            files.insert(self.proofs[1 - first].clone()).unwrap();
            files
        }

        fn decide(
            &self,
            ledger: &mut SqliteLedger,
            files: &RevocationSnapshot,
            now: i64,
            early: bool,
        ) -> Result<(Verdict, DecisionReceipt), LedgerError> {
            if early {
                let (reason, receipt) = ledger.record_denial_with_revocations(
                    &self.chain,
                    &self.req.actor_key,
                    &self.req,
                    files,
                    now,
                    FALLBACK.to_owned(),
                )?;
                Ok((Verdict::Deny { reason }, receipt))
            } else {
                ledger.evaluate_and_record_with_revocations(
                    &self.chain,
                    &self.req,
                    &self.facts,
                    files,
                    now,
                )
            }
        }

        fn assert_pair(
            &self,
            ledger: &mut SqliteLedger,
            files: &RevocationSnapshot,
            time: i64,
            deny: Option<&str>,
        ) {
            for early in [false, true] {
                let (verdict, receipt) = self.decide(ledger, files, at(time), early).unwrap();
                let expected = match deny.or(early.then_some(FALLBACK)) {
                    Some(reason) => Verdict::Deny {
                        reason: reason.into(),
                    },
                    None => Verdict::Permit,
                };
                assert_eq!(verdict, expected);
                assert_eq!(receipt.verdict, expected);
                assert!(receipt.verify_hash());
            }
        }

        fn assert_usage(&self, path: &Path, receipts: i64) {
            let raw = Connection::open(path).unwrap();
            let count: i64 = raw
                .query_row("SELECT count(*) FROM receipts", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, receipts);
            for vm in &self.chain {
                let (calls, total): (i64, String) = raw
                    .query_row(
                        "SELECT calls,total FROM quota_calls JOIN quota_sums USING(mandate_id)
                     WHERE mandate_id=?1 AND unit='USD' AND field='resource.amount'",
                        [vm.ast.mandate_id().to_string()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(calls, 1);
                assert_eq!(
                    Decimal::parse(&total).unwrap(),
                    Decimal::parse("7.5").unwrap()
                );
            }
        }

        /// Every quota row of the ledger, ordered, with its stored decimal spelling.
        fn quota_rows(path: &Path) -> (Vec<(String, i64)>, Vec<[String; 4]>) {
            let raw = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let mut calls = raw
                .prepare("SELECT mandate_id, calls FROM quota_calls ORDER BY mandate_id")
                .unwrap();
            let calls = calls
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let mut sums = raw
                .prepare(
                    "SELECT mandate_id, unit, field, total FROM quota_sums
                     ORDER BY mandate_id, unit, field",
                )
                .unwrap();
            let sums = sums
                .query_map([], |row| {
                    Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            (calls, sums)
        }

        fn assert_denial_only_receipts(&self, ledger: &SqliteLedger) {
            let expected = Verdict::Deny {
                reason: self.reason.clone(),
            };
            let receipts = ledger.list_receipts().unwrap();
            assert_eq!(receipts.len(), 2);
            for receipt in &receipts {
                assert_eq!(receipt.verdict, expected);
                assert!(receipt.verify_hash());
            }
        }

        fn denial_only_fixture(&self, file_name: &str) -> (tempfile::TempDir, PathBuf) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(file_name);
            {
                let mut ledger = SqliteLedger::open(&path).unwrap();
                let files = self.snapshot(&mut ledger, 0, false);
                self.assert_pair(&mut ledger, &files, 1500, Some(self.reason.as_str()));
            }
            let ledger = SqliteLedger::open_read_only(&path).unwrap();
            self.assert_denial_only_receipts(&ledger);
            (dir, path)
        }
    }

    #[test]
    fn both_decisions_share_the_earliest_cutoff_in_either_order_and_source() {
        for case in [Case::new(false), Case::new(true)] {
            for (first, persist) in [(0, false), (1, false), (0, true), (1, true)] {
                for time in [BEFORE, 300, 480, GAP, 900] {
                    let mut ledger = SqliteLedger::open_in_memory().unwrap();
                    let files = case.snapshot(&mut ledger, first, persist);
                    case.assert_pair(
                        &mut ledger,
                        &files,
                        time,
                        (time != BEFORE).then_some(case.reason.as_str()),
                    );
                    assert_eq!(ledger.verify_integrity().unwrap(), 2);
                }
                let mut ledger = SqliteLedger::open_in_memory().unwrap();
                let files = case.snapshot(&mut ledger, first, persist);
                case.assert_pair(&mut ledger, &files, 1500, Some(case.reason.as_str()));
                case.assert_denial_only_receipts(&ledger);
                case.assert_pair(&mut ledger, &files, BEFORE, None);
                assert_eq!(ledger.verify_integrity().unwrap(), 4);
            }
        }
    }

    #[test]
    fn reopening_preserves_the_original_envelope_without_promoting_transient_data() {
        for case in [Case::new(false), Case::new(true)] {
            for first in [0, 1] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("restart.sqlite");
                let mut ledger = SqliteLedger::open(&path).unwrap();
                let files = case.snapshot(&mut ledger, first, true);
                let stored = &case.proofs[first];
                let id = stored.ast.revocation_id();
                assert_eq!(
                    ledger.record_revocation(stored, &"aa".repeat(64)).unwrap(),
                    id
                );
                let err = ledger
                    .record_revocation(&case.proofs[1 - first], &"bb".repeat(64))
                    .unwrap_err();
                assert!(
                    matches!(err,LedgerError::Integrity(ref text) if *text==format!("revocation {id} already recorded with conflicting envelope metadata"))
                );
                case.assert_pair(&mut ledger, &files, GAP, Some(&case.reason));
                drop(ledger);
                let mut reopened = SqliteLedger::open_existing(&path).unwrap();
                case.assert_pair(&mut reopened, &files, GAP, Some(&case.reason));
                case.assert_pair(
                    &mut reopened,
                    &RevocationSnapshot::new(),
                    GAP,
                    (first == 0).then_some(case.reason.as_str()),
                );
                let history = reopened.list_stored_revocations().unwrap();
                assert_eq!(history.len(), 1);
                assert_eq!(history[0].verified, *stored);
                assert_eq!(history[0].signature_hex, "aa".repeat(64));
                assert_eq!(reopened.verify_integrity().unwrap(), 6);
            }
        }
    }

    #[test]
    fn corrupt_history_rejects_both_decisions_before_any_write() {
        let case = Case::new(false);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("damaged.sqlite");
        let mut ledger = SqliteLedger::open(&path).unwrap();
        let files = case.snapshot(&mut ledger, 1, true);
        assert_eq!(
            case.decide(&mut ledger, &files, at(BEFORE), false)
                .unwrap()
                .0,
            Verdict::Permit
        );
        drop(ledger);
        case.assert_usage(&path, 1);
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE revocations SET seq=2 WHERE seq=1", [])
            .unwrap();
        let mut ledger = SqliteLedger::open_existing(&path).unwrap();
        for early in [false, true] {
            let err = case
                .decide(&mut ledger, &files, at(GAP), early)
                .unwrap_err();
            assert!(
                matches!(&err,LedgerError::Integrity(text) if text=="non-contiguous revocation seq: expected 1, got 2"),
                "{err}"
            );
            case.assert_usage(&path, 1);
        }
    }

    #[test]
    fn each_denial_adds_one_attributed_receipt_and_preserves_every_hops_usage() {
        let case = Case::new(false);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("usage.sqlite");
        let mut ledger = SqliteLedger::open(&path).unwrap();
        let files = case.snapshot(&mut ledger, 1, true);
        assert_eq!(
            case.decide(&mut ledger, &files, at(BEFORE), false)
                .unwrap()
                .0,
            Verdict::Permit
        );
        case.assert_usage(&path, 1);
        let ids: Vec<_> = case.chain.iter().map(|vm| vm.ast.mandate_id()).collect();
        let mut ordered: Vec<_> = ids.iter().map(ToString::to_string).collect();
        ordered.sort();
        let sum = |id: &String| [id.as_str(), "USD", "resource.amount", "7.5"].map(String::from);
        let primed = (
            ordered.iter().map(|id| (id.clone(), 1)).collect(),
            ordered.iter().map(sum).collect(),
        );
        assert_eq!(Case::quota_rows(&path), primed);
        let expired = format!(
            "hop 0: timestamp {} outside anchor proof validity window [{}..{})",
            at(36_000),
            at(0),
            at(36_000)
        );
        for (time, early, reason) in [
            (BEFORE, true, FALLBACK),
            (GAP, false, &case.reason),
            (GAP, true, &case.reason),
            (36_000, false, &expired),
            (36_000, true, &expired),
        ] {
            assert_eq!(Case::quota_rows(&path), primed);
            let count = ledger.list_receipts().unwrap().len();
            let (verdict, receipt) = case.decide(&mut ledger, &files, at(time), early).unwrap();
            assert_eq!(Case::quota_rows(&path), primed);
            assert_eq!(
                verdict,
                Verdict::Deny {
                    reason: reason.into()
                }
            );
            assert_eq!(receipt.verdict, verdict);
            assert_eq!(receipt.chain_ids, ids);
            assert!(receipt.verify_hash());
            let rows = ledger.list_receipts().unwrap();
            assert_eq!(rows.len(), count + 1);
            assert_eq!(rows.last(), Some(&receipt));
            case.assert_usage(&path, i64::try_from(count + 1).unwrap());
        }
    }

    #[test]
    fn denial_only_audit_rejects_call_row_without_permit() {
        let case = Case::new(false);
        let (_dir, path) = case.denial_only_fixture("call-control.sqlite");
        let root_id = case.chain[0].ast.mandate_id();
        let root_id_str = root_id.to_string();

        {
            let raw = Connection::open(&path).unwrap();
            let inserted = raw
                .execute(
                    "INSERT INTO quota_calls (mandate_id, calls) VALUES (?1, ?2)",
                    (&root_id_str, 1_i64),
                )
                .unwrap();
            assert_eq!(inserted, 1);
        }

        let err = SqliteLedger::open_read_only(&path)
            .unwrap()
            .list_receipts()
            .unwrap_err();
        let expected =
            format!("unexpected quota_calls row for {root_id} (calls=1) with no persisted permits");
        assert!(
            matches!(&err, LedgerError::Integrity(msg) if msg == &expected),
            "expected Integrity({expected:?}), got {err:?}"
        );

        {
            let raw = Connection::open(&path).unwrap();
            let deleted = raw
                .execute(
                    "DELETE FROM quota_calls WHERE mandate_id = ?1",
                    [&root_id_str],
                )
                .unwrap();
            assert_eq!(deleted, 1);
        }

        let ledger = SqliteLedger::open_read_only(&path).unwrap();
        case.assert_denial_only_receipts(&ledger);
    }

    #[test]
    fn denial_only_audit_rejects_sum_row_without_permit() {
        let case = Case::new(false);
        let (_dir, path) = case.denial_only_fixture("sum-control.sqlite");
        let root_id = case.chain[0].ast.mandate_id();
        let root_id_str = root_id.to_string();

        {
            let raw = Connection::open(&path).unwrap();
            let call_rows: i64 = raw
                .query_row("SELECT count(*) FROM quota_calls", [], |row| row.get(0))
                .unwrap();
            assert_eq!(call_rows, 0);
            let inserted = raw
                .execute(
                    "INSERT INTO quota_sums (mandate_id, unit, field, total) VALUES (?1, ?2, ?3, ?4)",
                    (&root_id_str, "USD", "resource.amount", "7.5"),
                )
                .unwrap();
            assert_eq!(inserted, 1);
        }

        let err = SqliteLedger::open_read_only(&path)
            .unwrap()
            .list_receipts()
            .unwrap_err();
        let expected = format!(
            "unexpected quota_sums row for {root_id} (USD, resource.amount) with no persisted permits"
        );
        assert!(
            matches!(&err, LedgerError::Integrity(msg) if msg == &expected),
            "expected Integrity({expected:?}), got {err:?}"
        );

        {
            let raw = Connection::open(&path).unwrap();
            let deleted = raw
                .execute(
                    "DELETE FROM quota_sums WHERE mandate_id = ?1 AND unit = ?2 AND field = ?3",
                    (&root_id_str, "USD", "resource.amount"),
                )
                .unwrap();
            assert_eq!(deleted, 1);
        }

        let ledger = SqliteLedger::open_read_only(&path).unwrap();
        case.assert_denial_only_receipts(&ledger);
    }
}

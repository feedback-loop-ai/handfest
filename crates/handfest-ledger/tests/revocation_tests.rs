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
use handfest_ledger::{LedgerError, ReceiptLedger, SqliteLedger};
use rusqlite::Connection;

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
    let vm = {
        let proof = proof_for(&alice, vf, vu);
        VerifiedMandate::legacy(ast, proof)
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
    VerifiedRevocation::legacy(ast, proof)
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

mod hf107_ledger_compat {
    use super::*;
    use std::error::Error as StdError;

    use handfest_core::ast::Scalar;
    use handfest_core::cnl::parse_canonical;
    use handfest_core::envelope::{format_actor_kind, format_assurance};
    use handfest_core::evidence::{
        check_revocation_binding, CheckedRevocationEnvelopeView, EnvelopeProofView,
        EvidenceBindingError, EvidenceDecision, EvidenceRequirement, EvidenceStatus,
    };
    use handfest_core::revocation::{
        parse_canonical_revocation, render_canonical_revocation, RevocationId,
    };

    const PINNED_SQL: &str = include_str!("fixtures/hf107-v1-revocation.sql");
    const PINNED_HASH: &str =
        "sha256:c86b5d08377fef7ae391e80344c8cfbbe8c164872e58aeddab71b3753a8c3cb0";
    const PINNED_RID: &str =
        "sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7";
    const PINNED_SIG: &str = "b01ffeeae887df5bc901e982fb08ea0845e4c2ea72c9b5a072e031fa3067cc60d85f511ff0689cd90960375f5842723ba001940b717bf4d5f0a58149a7710e02";

    fn assert_pinned_row_fields(row: &handfest_ledger::StoredRevocation) {
        assert_eq!(row.revocation_id.to_string(), PINNED_RID);
        assert_eq!(row.verified.proof.anchor_id, "hf107-anchor-é🌲");
        assert_eq!(row.verified.proof.assurance, AssuranceLevel::LocalKey);
        assert_eq!(row.verified.proof.actor_kind, ActorKind::Human);
        assert_eq!(row.verified.proof.valid_from, 1_795_543_200);
        assert_eq!(row.verified.proof.valid_until, 1_795_568_400);
        assert_eq!(row.signature_hex, PINNED_SIG);
        assert!(!row.verified.has_evidence_attachment());
        let row_words = render_canonical_revocation(&row.verified.ast);
        let rv = CheckedRevocationEnvelopeView::new(
            &row_words,
            EnvelopeProofView::from_proof(&row.verified.proof),
            &row.signature_hex,
        )
        .unwrap();
        assert_eq!(
            check_revocation_binding(&rv, &row.verified),
            Err(EvidenceBindingError::Unattached)
        );
        assert_eq!(
            row.verified.inspect(EvidenceRequirement::Identity),
            Ok(EvidenceStatus::Absent)
        );
        assert_eq!(
            row.verified.satisfies(EvidenceRequirement::Identity),
            Ok(EvidenceDecision::Unsatisfied)
        );
    }

    fn assert_pinned_row_duplicate_and_conflict(
        ledger: &mut SqliteLedger,
        row: &handfest_ledger::StoredRevocation,
    ) {
        // Exact idempotent duplicate succeeds; different signature on same ID conflicts!
        assert_eq!(
            ledger
                .record_revocation(&row.verified, &row.signature_hex)
                .unwrap(),
            row.revocation_id
        );
        let mut alt_sig = row.signature_hex.clone();
        alt_sig.replace_range(0..2, "00");
        assert!(matches!(
            ledger.record_revocation(&row.verified, &alt_sig),
            Err(LedgerError::Integrity(_))
        ));
    }

    fn assert_pinned_row_rulings(ledger: &mut SqliteLedger) {
        // Evaluate historical grant before (1795543199 -> Permit) and at cutoff (1795543200 -> Revoked)
        let g_words = "HANDFEST v1\nFROM human \"Élodie🌲\" (key: ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc)\nTO agent \"brokkr:hf107-agent\" (key: ed25519:fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565)\nDELEGATION max 1 hop\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/*\"\nWHERE context.time >= 2026-11-24T17:00:00Z\n  AND context.time < 2026-11-25T01:00:00Z\n  AND resource.author == \"valentin\"\nLIMIT 2 calls\n";
        let g_ast = parse_canonical(g_words).unwrap();
        let vm = VerifiedMandate::legacy(
            g_ast,
            VerifiedAnchorProof {
                anchor_id: "hf107-anchor-é🌲".into(),
                assurance: AssuranceLevel::LocalKey,
                signer_key: KeyId::parse(
                    "ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc",
                )
                .unwrap(),
                actor_kind: ActorKind::Human,
                valid_from: 1_795_539_600,
                valid_until: 1_795_568_400,
            },
        );
        let req = ActionRequest {
            actor_key: KeyId::parse(
                "ed25519:fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565",
            )
            .unwrap(),
            action: "git.pr.merge".into(),
            resource_kind: "repo".into(),
            resource_id: "feedback-loop-ai/handfest".into(),
        };
        let mut facts = VerifiedFacts::new();
        facts.insert("resource.author", Scalar::Str("valentin".into()));
        let (v1, _) = ledger
            .evaluate_and_record(std::slice::from_ref(&vm), &req, &facts, 1_795_543_199)
            .unwrap();
        assert_eq!(v1, Verdict::Permit);
        let (v2, _) = ledger
            .evaluate_and_record(std::slice::from_ref(&vm), &req, &facts, 1_795_543_200)
            .unwrap();
        assert!(matches!(v2, Verdict::Deny { ref reason } if reason.contains(PINNED_RID)));
    }

    fn assert_binding_mismatch_display() {
        // Typed refusal Display & source
        let err = LedgerError::RevocationEvidenceBindingMismatch;
        assert_eq!(
            err.to_string(),
            "ledger integrity error: revocation evidence binding mismatch"
        );
        assert!(err.source().is_none());
    }

    #[test]
    fn hf107_row_compatibility_pinned_sql_duplicate_conflict_and_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("pinned.sqlite");
        {
            let _init = SqliteLedger::open(&db).unwrap();
        }
        Connection::open(&db)
            .unwrap()
            .execute_batch(PINNED_SQL)
            .unwrap();

        let mut ledger = SqliteLedger::open(&db).unwrap();
        let hashes = ledger.verified_chain_hashes().unwrap();
        assert_eq!(hashes.revocation_hashes.len(), 1);
        assert_eq!(
            format!(
                "sha256:{}",
                handfest_core::ast::encode_lower_hex(&hashes.revocation_hashes[0])
            ),
            PINNED_HASH
        );
        let stored = ledger.list_stored_revocations().unwrap();
        assert_eq!(stored.len(), 1);
        assert_pinned_row_fields(&stored[0]);
        assert_pinned_row_duplicate_and_conflict(&mut ledger, &stored[0]);
        assert_pinned_row_rulings(&mut ledger);
        assert_binding_mismatch_display();
    }

    fn assert_corrupt_precedence(
        conn: &Connection,
        reopened: &SqliteLedger,
        orig_kind: &str,
        orig_assur: &str,
        expected_proof: &VerifiedAnchorProof,
    ) {
        // Corrupt actor_kind only -> Integrity citing robot
        conn.execute(
            "UPDATE revocations SET actor_kind = 'robot' WHERE seq = 1",
            [],
        )
        .unwrap();
        let e_act = reopened.list_stored_revocations().unwrap_err();
        assert!(
            matches!(e_act, LedgerError::Integrity(ref s) if s.contains("robot")),
            "got {e_act:?}"
        );
        // Corrupt assurance only -> Integrity citing LOCAL_KEY
        conn.execute(
            "UPDATE revocations SET actor_kind = ?1, assurance = 'LOCAL_KEY' WHERE seq = 1",
            [orig_kind],
        )
        .unwrap();
        let e_ass = reopened.list_stored_revocations().unwrap_err();
        assert!(
            matches!(e_ass, LedgerError::Integrity(ref s) if s.contains("LOCAL_KEY")),
            "got {e_ass:?}"
        );
        // Corrupt BOTH while keeping original hash -> assurance wins before actor & hash!
        conn.execute(
            "UPDATE revocations SET actor_kind = 'robot', assurance = 'LOCAL_KEY' WHERE seq = 1",
            [],
        )
        .unwrap();
        let e_both = reopened.list_stored_revocations().unwrap_err();
        assert_eq!(e_both.to_string(), e_ass.to_string());
        // Restore both -> full original typed proof reopens cleanly
        conn.execute(
            "UPDATE revocations SET actor_kind = ?1, assurance = ?2 WHERE seq = 1",
            [orig_kind, orig_assur],
        )
        .unwrap();
        assert_eq!(
            reopened.list_stored_revocations().unwrap()[0]
                .verified
                .proof,
            *expected_proof
        );

        let (orig_entry, orig_rev_id, orig_signer): (String, String, String) = conn
            .query_row(
                "SELECT entry_hash, revocation_id, signer_key FROM revocations WHERE seq = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        conn.execute(
            "UPDATE revocations SET entry_hash = 'bad' WHERE seq = 1",
            [],
        )
        .unwrap();
        assert!(matches!(
            reopened.list_stored_revocations().unwrap_err(),
            LedgerError::Integrity(ref msg)
                if msg == "revocation seq 1: invalid entry_hash: invalid mandate id: must start with 'sha256:'"
        ));
        conn.execute(
            "UPDATE revocations SET entry_hash = ?1 WHERE seq = 1",
            [&orig_entry],
        )
        .unwrap();
        conn.execute(
            "UPDATE revocations SET revocation_id = 'bad' WHERE seq = 1",
            [],
        )
        .unwrap();
        assert!(matches!(
            reopened.list_stored_revocations().unwrap_err(),
            LedgerError::Integrity(ref msg)
                if msg == "revocation seq 1: invalid revocation_id: invalid revocation id: must start with 'sha256:'"
        ));
        conn.execute(
            "UPDATE revocations SET revocation_id = ?1 WHERE seq = 1",
            [&orig_rev_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE revocations SET signer_key = 'bad' WHERE seq = 1",
            [],
        )
        .unwrap();
        assert!(matches!(
            reopened.list_stored_revocations().unwrap_err(),
            LedgerError::Integrity(ref msg)
                if msg == "revocation seq 1: invalid signer_key: invalid key id: expected '<scheme>:<value>'"
        ));
        conn.execute(
            "UPDATE revocations SET signer_key = ?1 WHERE seq = 1",
            [&orig_signer],
        )
        .unwrap();
        assert_eq!(
            reopened.list_stored_revocations().unwrap()[0]
                .verified
                .proof,
            *expected_proof
        );
    }

    #[test]
    fn hf107_row_compatibility_20_pairs_and_corrupt_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("pairs.sqlite");
        let mut ledger = SqliteLedger::open(&db).unwrap();
        let kinds = [
            ActorKind::Human,
            ActorKind::Org,
            ActorKind::Agent,
            ActorKind::Service,
        ];
        let levels = [
            AssuranceLevel::LocalKey,
            AssuranceLevel::CryptoWallet,
            AssuranceLevel::Passkey,
            AssuranceLevel::SubstantialEidas,
            AssuranceLevel::QualifiedQes,
        ];
        let mut expected = Vec::new();
        for (ki, kind) in kinds.into_iter().enumerate() {
            for (li, level) in levels.into_iter().enumerate() {
                let k = key(char::from_digit((ki * 2 + 1) as u32, 16).unwrap());
                let words = format!(
                    "HANDFEST REVOKE v1\nBY {} \"Actor{ki}_{li}\" (key: {k})\nTARGET mandate {}\nEFFECTIVE 2026-11-26T17:15:00Z\n",
                    format_actor_kind(kind),
                    MandateId::sha256(format!("m-{ki}-{li}").as_bytes())
                );
                let ast = parse_canonical_revocation(&words).unwrap();
                let proof = VerifiedAnchorProof {
                    anchor_id: format!("a-{ki}-{li}"),
                    assurance: level,
                    signer_key: k,
                    actor_kind: kind,
                    valid_from: 100,
                    valid_until: 200,
                };
                let vr = VerifiedRevocation::legacy(ast, proof.clone());
                let rid = ledger.record_revocation(&vr, &"ab".repeat(64)).unwrap();
                expected.push((rid, kind, level, proof));
            }
        }
        assert_eq!(expected.len(), 20);
        drop(ledger);

        let reopened = SqliteLedger::open(&db).unwrap();
        let rows = reopened.list_stored_revocations().unwrap();
        assert_eq!(rows.len(), 20);
        for (i, (rid, kind, level, proof)) in expected.iter().enumerate() {
            assert_eq!(&rows[i].revocation_id, rid);
            assert_eq!(rows[i].verified.proof, *proof);
            assert_eq!(rows[i].verified.proof.actor_kind, *kind);
            assert_eq!(rows[i].verified.proof.assurance, *level);
        }
        let orig_kind = format_actor_kind(expected[0].1);
        let orig_assur = format_assurance(expected[0].2);
        let conn = Connection::open(&db).unwrap();
        assert_corrupt_precedence(&conn, &reopened, orig_kind, orig_assur, &expected[0].3);
        let _ = RevocationId::sha256(b"x");
    }
}

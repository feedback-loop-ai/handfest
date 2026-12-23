//! Transactional revocation enforcement, quota isolation, and tamper-evident audit tests.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::collections::BTreeMap;

use handfest_core::ast::{
    encode_lower_hex, parse_rfc3339_utc, ActionPat, ActorDecl, HandfestAstBuilder, KeyId,
    MandateId, Quota, ResourceSel,
};
use handfest_core::gate::{
    ActionRequest, ProofShapeError, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts,
    VerifiedMandate, VerifiedRevocation,
};
use handfest_core::revocation::{
    RevocationAst, RevocationId, RevocationProofError, RevocationTarget,
};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::{LedgerError, ReceiptLedger, SqliteLedger};
use rusqlite::{Connection, OpenFlags};

use common::{
    assert_denied, assert_intact, assert_recorded, copy_fixture, upgrade, UnverifiedStandIn,
};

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
    let mut ledger = SqliteLedger::open(&db_path)
        .unwrap()
        .with_revocation_authenticator(UnverifiedStandIn);

    let (alice, _agent, chain, req) = build_chain_with_quota();
    let m0_id = chain[0].ast.mandate_id();
    let t1 = ts("2026-11-26T12:00:00Z");
    let eff = ts("2026-11-26T13:00:00Z");

    // 1. First call permits (consumes 1/5 calls).
    let (v1, r1) = ledger
        .evaluate_and_record(&chain, &req, &VerifiedFacts::new(), t1)
        .unwrap();
    assert_eq!(v1, Verdict::Permit);
    assert_intact(&r1);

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
    assert_intact(&r3);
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
    assert_intact(&receipt);
    assert_eq!(ledger.verify_integrity().unwrap(), 1);
}

#[test]
fn deleting_or_tampering_revocations_fails_audit_and_subsequent_authorization() {
    let dir = tempfile::TempDir::new().unwrap();
    let (alice, agent, chain, req) = build_chain_with_quota();
    let m0_id = chain[0].ast.mandate_id();
    let eff = ts("2026-11-26T13:00:00Z");

    // Case 1: DELETE FROM revocation_log fails verify_integrity, evaluate_and_record, and record_revocation.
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
        raw.execute("DELETE FROM revocation_log", []).unwrap();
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

/// Opens `path` read-only and returns the exact integrity refusal of the audit.
fn audit_refusal(path: &std::path::Path) -> String {
    let ro = SqliteLedger::open_read_only(path).unwrap();
    match ro.verify_integrity() {
        Err(LedgerError::Integrity(message)) => message,
        other => panic!("{}: {other:?}", path.display()),
    }
}

#[test]
fn updating_or_deleting_revocation_rows_fails_audit() {
    let dir = tempfile::TempDir::new().unwrap();
    let (alice, _agent, chain, _req) = build_chain_with_quota();
    let m0_id = chain[0].ast.mandate_id();
    let eff = ts("2026-11-26T13:00:00Z");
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
    let entry_hashes = |revocations: &[&VerifiedRevocation]| -> Vec<MandateId> {
        let mut twin = SqliteLedger::open_in_memory().unwrap();
        for rev in revocations {
            twin.record_revocation(rev, &"aa".repeat(64)).unwrap();
        }
        let hashes = twin.verified_chain_hashes().unwrap().revocation_hashes;
        hashes
            .iter()
            .map(|h| MandateId::parse(&format!("sha256:{}", encode_lower_hex(h))).unwrap())
            .collect()
    };
    let chained = entry_hashes(&[&r1, &r2]);
    let r2_alone = entry_hashes(&[&r2])[0];
    let zero = MandateId::parse(&format!("sha256:{}", "0".repeat(64))).unwrap();
    let (r1_id, r2_id) = (r1.ast.revocation_id(), r2.ast.revocation_id());
    let rehashed = format!(
        "revocation seq 1: entry_hash mismatch (stored {}, computed ",
        chained[0]
    );

    // Each guard overlaps the entry hash, so only the exact refusal shows which one ran.
    for (name, sql, refusal) in [
        ("sig", "UPDATE revocation_log SET signature_hex = 'deadbeef' WHERE seq = 1".to_string(), rehashed.clone()),
        ("window", "UPDATE revocation_log SET valid_until = valid_until + 1 WHERE seq = 1".to_string(), rehashed.clone()),
        ("anchor", "UPDATE revocation_log SET anchor_id = 'tampered' WHERE seq = 1".to_string(), rehashed),
        (
            "words",
            "UPDATE revocation_log SET canonical_words = 'HANDFEST REVOKE v1\n' WHERE seq = 1".to_string(),
            "revocation seq 1: non-canonical or invalid revocation text: line 2: expected 'BY' clause, found end of input".to_string(),
        ),
        (
            "id",
            format!("UPDATE revocation_log SET revocation_id = '{}' WHERE seq = 1", RevocationId::sha256(b"other")),
            format!("revocation seq 1: revocation_id mismatch (stored {}, computed {r1_id})", RevocationId::sha256(b"other")),
        ),
        (
            "other_words",
            "UPDATE revocation_log SET canonical_words = (SELECT canonical_words FROM revocation_log WHERE seq = 2) WHERE seq = 1".to_string(),
            format!("revocation seq 1: revocation_id mismatch (stored {r1_id}, computed {r2_id})"),
        ),
        (
            "prev",
            format!("UPDATE revocation_log SET prev_entry_hash = '{zero}' WHERE seq = 1"),
            format!("revocation seq 1: broken prev_entry_hash link (expected None, got {:?})", Some(zero)),
        ),
        (
            // Row 2 is self-consistent as the first row of another chain: only the link refuses it.
            "spliced",
            format!("UPDATE revocation_log SET prev_entry_hash = NULL, entry_hash = '{r2_alone}' WHERE seq = 2"),
            format!("revocation seq 2: broken prev_entry_hash link (expected {:?}, got None)", Some(chained[0])),
        ),
        (
            "delete_first",
            "DELETE FROM revocation_log WHERE seq = 1".to_string(),
            "non-contiguous revocation seq: expected 1, got 2".to_string(),
        ),
    ] {
        let db = dir.path().join(format!("tamper_{name}.sqlite"));
        {
            let mut ledger = SqliteLedger::open(&db).unwrap();
            ledger.record_revocation(&r1, &"aa".repeat(64)).unwrap();
            ledger.record_revocation(&r2, &"aa".repeat(64)).unwrap();
            assert_eq!(ledger.verify_integrity().unwrap(), 0);
        }
        let raw = Connection::open(&db).unwrap();
        assert_eq!(raw.execute(&sql, []).unwrap(), 1);
        drop(raw);
        let actual = audit_refusal(&db);
        // Compared whole, except that the recomputed entry hash is left open.
        assert!(actual.starts_with(&refusal), "{name}: {actual}");
    }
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
    let mut ledger = SqliteLedger::open(&db_path)
        .unwrap()
        .with_revocation_authenticator(UnverifiedStandIn);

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
    assert_eq!(rec_ok.chain_ids(), expected_chain_ids);
    assert_intact(&rec_ok);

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
    assert_intact(&rec_extra);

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
        "UPDATE revocation_log SET anchor_id = 'tampered' WHERE seq = 1",
        [],
    )
    .unwrap();
    drop(raw);

    let mut tampered = SqliteLedger::open_existing(&db_path)
        .unwrap()
        .with_revocation_authenticator(UnverifiedStandIn);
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
    assert_eq!(rec_actor.actor_key(), &wrong_actor);
    assert_eq!(rec_actor.chain_ids(), expected_chain_ids);
    assert_intact(&rec_actor);
    assert_eq!(ledger.track_record(&wrong_actor).unwrap().denies, 1);
    assert_eq!(ledger.track_record(&req.actor_key).unwrap().denies, 0);
}

mod hf107_ledger_compat {
    use super::*;
    use std::error::Error as StdError;

    use handfest_core::ast::Scalar;
    use handfest_core::cnl::parse_canonical;
    use handfest_core::envelope::format_actor_kind;
    use handfest_core::evidence::{
        check_revocation_binding, CheckedRevocationEnvelopeView, EnvelopeProofView,
        EvidenceBindingError, EvidenceDecision, EvidenceRequirement, EvidenceStatus,
    };
    use handfest_core::revocation::{
        parse_canonical_revocation, render_canonical_revocation, RevocationId,
    };
    use rusqlite::types::Value;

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
        ledger: &mut SqliteLedger<UnverifiedStandIn>,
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

    fn assert_pinned_row_rulings(ledger: &mut SqliteLedger<UnverifiedStandIn>) {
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
        let db = copy_fixture("v1_empty.sqlite", dir.path().join("pinned.sqlite"));
        Connection::open(&db)
            .unwrap()
            .execute_batch(PINNED_SQL)
            .unwrap();

        // A v1 ledger is read as it is. Only its transitioned copy accepts the later writes.
        fn assert_pinned<A>(ledger: &SqliteLedger<A>) -> Vec<handfest_ledger::StoredRevocation> {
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
            stored
        }
        assert_pinned(&SqliteLedger::open_read_only(&db).unwrap());
        upgrade(&db);
        let mut ledger = SqliteLedger::open(&db)
            .unwrap()
            .with_revocation_authenticator(UnverifiedStandIn);
        let stored = assert_pinned(&ledger);
        assert_pinned_row_duplicate_and_conflict(&mut ledger, &stored[0]);
        assert_pinned_row_rulings(&mut ledger);
        assert_binding_mismatch_display();
    }

    fn first_row_value(conn: &Connection, column: &str) -> Value {
        conn.query_row(
            &format!("SELECT {column} FROM revocation_log WHERE seq = 1"),
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn set_first_row(conn: &Connection, column: &str, value: &Value) {
        let sql = format!("UPDATE revocation_log SET {column} = ?1 WHERE seq = 1");
        assert_eq!(conn.execute(&sql, [value]).unwrap(), 1);
    }

    /// Stores `edits` in the first row, returns the exact integrity refusal, and restores the row.
    fn corrupted_refusal(
        conn: &Connection,
        reopened: &SqliteLedger,
        edits: &[(&str, Value)],
        expected_proof: &VerifiedAnchorProof,
    ) -> String {
        let original: Vec<Value> = edits
            .iter()
            .map(|(column, _)| first_row_value(conn, column))
            .collect();
        for (column, value) in edits {
            set_first_row(conn, column, value);
        }
        let refusal = reopened.list_stored_revocations().unwrap_err();
        for ((column, _), value) in edits.iter().zip(&original) {
            set_first_row(conn, column, value);
        }
        let restored = reopened.list_stored_revocations().unwrap();
        assert_eq!(restored[0].verified.proof, *expected_proof);
        match refusal {
            LedgerError::Integrity(message) => message,
            other => panic!("{edits:?}: {other:?}"),
        }
    }

    fn assert_corrupt_precedence(
        conn: &Connection,
        reopened: &SqliteLedger,
        expected_proof: &VerifiedAnchorProof,
    ) {
        let text = |value: &str| Value::Text(value.into());
        let refusal =
            |edits: &[(&str, Value)]| corrupted_refusal(conn, reopened, edits, expected_proof);
        for (column, value, message) in [
            ("actor_kind", "robot", "unknown revocation actor_kind 'robot'"),
            ("assurance", "LOCAL_KEY", "unknown revocation assurance 'LOCAL_KEY'"),
            ("prev_entry_hash", "bad", "seq 1: invalid revocations.prev_entry_hash: invalid mandate id: must start with 'sha256:'"),
            ("entry_hash", "bad", "revocation seq 1: invalid entry_hash: invalid mandate id: must start with 'sha256:'"),
            ("revocation_id", "bad", "revocation seq 1: invalid revocation_id: invalid revocation id: must start with 'sha256:'"),
            ("signer_key", "bad", "revocation seq 1: invalid signer_key: invalid key id: expected '<scheme>:<value>'"),
            ("signature_hex", "zz", "invalid revocation signature_hex: expected non-empty even lowercase hex"),
        ] {
            assert_eq!(refusal(&[(column, text(value))]), message);
        }
        // Both spellings corrupt under the original entry hash: assurance is reported first.
        assert_eq!(
            refusal(&[
                ("actor_kind", text("robot")),
                ("assurance", text("LOCAL_KEY")),
            ]),
            "unknown revocation assurance 'LOCAL_KEY'"
        );
        // A value of the wrong storage class is refused by the column that holds it.
        for (index, column, kind) in [
            (1, "prev_entry_hash", "nullable TEXT"),
            (2, "entry_hash", "TEXT"),
            (3, "revocation_id", "TEXT"),
            (4, "canonical_words", "TEXT"),
            (5, "anchor_id", "TEXT"),
            (6, "assurance", "TEXT"),
            (7, "actor_kind", "TEXT"),
            (8, "signer_key", "TEXT"),
            (9, "valid_from", "INTEGER"),
            (10, "valid_until", "INTEGER"),
            (11, "signature_hex", "TEXT"),
        ] {
            assert_eq!(
                refusal(&[(column, Value::Blob(vec![0]))]),
                format!("invalid {kind} value in revocations.{column}: Invalid column type Blob at index: {index}, name: {column}")
            );
        }
    }

    /// Recording must stop on damage it meets on the way, and must leave the table as it was.
    #[test]
    fn hf107_row_record_refuses_damaged_ledger_state() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("damaged.sqlite");
        let row = |seed: &str| {
            let by = actor(ActorKind::Human, "Alice", key('a'));
            let target = RevocationTarget::Mandate(MandateId::sha256(seed.as_bytes()));
            let proof = proof_for(&by, 100, 200);
            VerifiedRevocation::legacy(RevocationAst::new(by, target, 100, None).unwrap(), proof)
        };
        let sig = "ab".repeat(64);
        // The entry hash the third row will have, computed on an identical twin ledger.
        let mut twin = SqliteLedger::open_in_memory().unwrap();
        for seed in ["one", "two", "three"] {
            twin.record_revocation(&row(seed), &sig).unwrap();
        }
        let third = twin.verified_chain_hashes().unwrap().revocation_hashes[2];
        let third_hash = format!("sha256:{}", handfest_core::ast::encode_lower_hex(&third));

        let mut ledger = SqliteLedger::open(&db).unwrap();
        ledger.record_revocation(&row("one"), &sig).unwrap();
        ledger.record_revocation(&row("two"), &sig).unwrap();
        let conn = Connection::open(&db).unwrap();
        let count = || -> i64 {
            conn.query_row("SELECT COUNT(*) FROM revocation_log", [], |r| r.get(0))
                .unwrap()
        };

        let anchor = first_row_value(&conn, "anchor_id");
        set_first_row(&conn, "anchor_id", &Value::Blob(vec![0]));
        assert!(matches!(
            ledger.record_revocation(&row("one"), &sig),
            Err(LedgerError::Integrity(m)) if m.starts_with("invalid TEXT value in revocations.anchor_id: ")
        ));
        set_first_row(&conn, "anchor_id", &anchor);

        let first_hash = first_row_value(&conn, "entry_hash");
        set_first_row(&conn, "entry_hash", &Value::Text(third_hash));
        assert!(matches!(
            ledger.record_revocation(&row("three"), &sig),
            Err(LedgerError::Storage(m)) if m == "UNIQUE constraint failed: revocation_log.entry_hash"
        ));
        set_first_row(&conn, "entry_hash", &first_hash);

        let latest: String = conn
            .query_row(
                "SELECT entry_hash FROM revocation_log WHERE seq = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let set_latest = |value: &str| {
            conn.execute(
                "UPDATE revocation_log SET entry_hash = ?1 WHERE seq = 2",
                [value],
            )
            .unwrap()
        };
        set_latest("bad");
        assert!(matches!(
            ledger.record_revocation(&row("three"), &sig),
            Err(LedgerError::Integrity(m)) if m == "corrupt latest revocation entry_hash: invalid mandate id: must start with 'sha256:'"
        ));
        assert_eq!(count(), 2);
        set_latest(&latest);

        ledger.record_revocation(&row("three"), &sig).unwrap();
        assert_eq!(ledger.list_stored_revocations().unwrap().len(), 3);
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
        let conn = Connection::open(&db).unwrap();
        assert_corrupt_precedence(&conn, &reopened, &expected[0].3);
        let _ = RevocationId::sha256(b"x");
    }
}

// The proofs are disjoint, but withdraw the same authorization permanently.
mod duplicate_cutoffs {
    use super::*;
    use handfest_core::ast::{Decimal, Scalar};
    use handfest_core::receipt::ReceiptV2;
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
            VerifiedMandate::legacy(ast, proof)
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
            let proofs = [(300, 480), (900, 1500)].map(|(start, end)| {
                VerifiedRevocation::legacy(ast.clone(), proof_for(&issuer, at(start), at(end)))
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
            ledger: &mut SqliteLedger<UnverifiedStandIn>,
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
            ledger: &mut SqliteLedger<UnverifiedStandIn>,
            files: &RevocationSnapshot,
            now: i64,
            early: bool,
        ) -> Result<(Verdict, ReceiptV2), LedgerError> {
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
            ledger: &mut SqliteLedger<UnverifiedStandIn>,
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
                assert_recorded(&receipt, &expected);
            }
        }

        fn assert_usage(&self, path: &Path, receipts: i64) {
            let raw = Connection::open(path).unwrap();
            let count: i64 = raw
                .query_row("SELECT count(*) FROM receipts_v2", [], |row| row.get(0))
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

        fn assert_denial_only_receipts<A>(&self, ledger: &SqliteLedger<A>) {
            let receipts = ledger.list_receipts().unwrap();
            assert_eq!(receipts.len(), 2);
            for receipt in &receipts {
                assert_denied(receipt, &self.reason);
            }
        }

        fn denial_only_fixture(&self, file_name: &str) -> (tempfile::TempDir, PathBuf) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(file_name);
            {
                let mut ledger = SqliteLedger::open(&path)
                    .unwrap()
                    .with_revocation_authenticator(UnverifiedStandIn);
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
                    let mut ledger = SqliteLedger::open_in_memory()
                        .unwrap()
                        .with_revocation_authenticator(UnverifiedStandIn);
                    let files = case.snapshot(&mut ledger, first, persist);
                    case.assert_pair(
                        &mut ledger,
                        &files,
                        time,
                        (time != BEFORE).then_some(case.reason.as_str()),
                    );
                    assert_eq!(ledger.verify_integrity().unwrap(), 2);
                }
                let mut ledger = SqliteLedger::open_in_memory()
                    .unwrap()
                    .with_revocation_authenticator(UnverifiedStandIn);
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
                let mut ledger = SqliteLedger::open(&path)
                    .unwrap()
                    .with_revocation_authenticator(UnverifiedStandIn);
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
                let mut reopened = SqliteLedger::open_existing(&path)
                    .unwrap()
                    .with_revocation_authenticator(UnverifiedStandIn);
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
                assert_eq!(
                    history[0].verified.has_evidence_attachment(),
                    stored.has_evidence_attachment()
                );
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
        let mut ledger = SqliteLedger::open(&path)
            .unwrap()
            .with_revocation_authenticator(UnverifiedStandIn);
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
            .execute("UPDATE revocation_log SET seq=2 WHERE seq=1", [])
            .unwrap();
        let mut ledger = SqliteLedger::open_existing(&path)
            .unwrap()
            .with_revocation_authenticator(UnverifiedStandIn);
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
        let mut ledger = SqliteLedger::open(&path)
            .unwrap()
            .with_revocation_authenticator(UnverifiedStandIn);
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
            assert_recorded(&receipt, &verdict);
            assert_eq!(receipt.chain_ids(), ids);
            let rows = ledger.list_receipts().unwrap();
            assert_eq!(rows.len(), count + 1);
            let last = rows.last().unwrap();
            assert_eq!(last.receipt().as_v2(), Some(&receipt));
            assert_eq!(last.reason(), Some(reason));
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

/// Recomputes a revocation row's entry hash from the documented encoding, not the product's code.
fn row_entry_hash(conn: &Connection, seq: i64) -> MandateId {
    conn.query_row(
        "SELECT revocation_id, canonical_words, anchor_id, assurance, actor_kind, signer_key,
                valid_from, valid_until, signature_hex
         FROM revocation_log WHERE seq = ?1 AND prev_entry_hash IS NULL",
        [seq],
        |row| {
            let text = |idx: usize| row.get::<_, String>(idx);
            let mut buf = b"HANDFEST-REVOCATION-ENTRY-v1\0\0".to_vec();
            buf.extend_from_slice(RevocationId::parse(&text(0)?).unwrap().as_bytes());
            let mut push = |value: String| {
                buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
                buf.extend_from_slice(value.as_bytes());
            };
            for idx in 1..=5 {
                push(text(idx)?);
            }
            buf.extend_from_slice(&row.get::<_, i64>(6)?.to_be_bytes());
            buf.extend_from_slice(&row.get::<_, i64>(7)?.to_be_bytes());
            let signature = text(8)?;
            buf.extend_from_slice(&(signature.len() as u64).to_be_bytes());
            buf.extend_from_slice(signature.as_bytes());
            Ok(MandateId::sha256(&buf))
        },
    )
    .unwrap()
}

#[test]
fn rehashed_revocation_row_with_invalid_proof_binding_is_refused_not_dropped() {
    let dir = tempfile::TempDir::new().unwrap();
    let (alice, _agent, chain, _req) = build_chain_with_quota();
    let eff = ts("2026-11-26T13:00:00Z");
    let target = RevocationTarget::Mandate(chain[0].ast.mandate_id());
    let revocation = build_verified_revocation(alice.clone(), target, eff, None);
    let other = key('c');

    for (name, sql, refusal) in [
        (
            "zero_width",
            "UPDATE revocation_log SET valid_until = valid_from".to_string(),
            RevocationProofError::ProofShape(ProofShapeError::InvertedValidityWindow {
                valid_from: eff,
                valid_until: eff,
            }),
        ),
        (
            "signer",
            format!("UPDATE revocation_log SET signer_key = '{other}'"),
            RevocationProofError::SignerMismatch {
                proof_key: other.clone(),
                by_key: alice.key().clone(),
            },
        ),
        (
            "kind",
            "UPDATE revocation_log SET actor_kind = 'agent'".to_string(),
            RevocationProofError::ActorKindMismatch {
                proof_kind: ActorKind::Agent,
                by_kind: ActorKind::Human,
            },
        ),
    ] {
        let db = dir.path().join(format!("binding_{name}.sqlite"));
        let mut ledger = SqliteLedger::open(&db).unwrap();
        ledger
            .record_revocation(&revocation, &"aa".repeat(64))
            .unwrap();
        drop(ledger);

        let raw = Connection::open(&db).unwrap();
        let stored: String = raw
            .query_row("SELECT entry_hash FROM revocation_log", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(row_entry_hash(&raw, 1).to_string(), stored);
        assert_eq!(raw.execute(&sql, []).unwrap(), 1);
        // With a matching hash the row is consistent, so only the proof binding can refuse it.
        let rehashed = row_entry_hash(&raw, 1).to_string();
        assert_ne!(rehashed, stored);
        raw.execute("UPDATE revocation_log SET entry_hash = ?1", [&rehashed])
            .unwrap();
        drop(raw);

        let expected = format!("revocation seq 1: invalid proof binding: {refusal}");
        assert_eq!(audit_refusal(&db), expected, "{name}");
        let reopened = SqliteLedger::open_read_only(&db).unwrap();
        match reopened.load_revocations() {
            Err(LedgerError::Integrity(message)) => assert_eq!(message, expected, "{name}"),
            other => panic!("{name}: the row was not refused: {other:?}"),
        }
    }
}

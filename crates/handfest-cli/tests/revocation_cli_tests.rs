//! End-to-end CLI tests for `handfest revoke`, `verify --revocation`, `check --revocation`, and `audit`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use handfest_anchors::{Ed25519Keypair, SignedRevocation};
use handfest_core::ast::MandateId;
use handfest_core::cnl::parse_mandate;
use serde_json::Value;

fn handfest_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_handfest"))
}

fn write_keypair(dir: &Path, name: &str, seed: [u8; 32]) -> (Ed25519Keypair, PathBuf) {
    let kp = Ed25519Keypair::from_secret_bytes(seed);
    let path = dir.join(format!("{name}.key.json"));
    fs::write(
        &path,
        serde_json::to_string_pretty(&kp.to_key_file()).unwrap(),
    )
    .unwrap();
    (kp, path)
}

struct CliFixture {
    _dir: tempfile::TempDir,
    root_id: MandateId,
    alice_key_path: PathBuf,
    eve_key_path: PathBuf,
    agent: Ed25519Keypair,
    root_signed: PathBuf,
    child_signed: PathBuf,
    ledger_path: PathBuf,
}

impl CliFixture {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let (alice, alice_key_path) = write_keypair(dir.path(), "alice", [0x11; 32]);
        let (bob, bob_key_path) = write_keypair(dir.path(), "bob", [0x22; 32]);
        let (agent, _) = write_keypair(dir.path(), "agent", [0x33; 32]);
        let (_, eve_key_path) = write_keypair(dir.path(), "eve", [0x44; 32]);

        let root_words = format!(
            "HANDFEST v1\n\
             FROM human \"Alice\" (key: {})\n\
             TO org \"Bob\" (key: {})\n\
             DELEGATION max 1 hop\n\
             ALLOW git.pr.merge\n\
             ON repo \"feedback-loop-ai/*\"\n\
             LIMIT 5 calls\n",
            alice.key_id(),
            bob.key_id()
        );
        let root_id = parse_mandate(&root_words).unwrap().mandate_id();
        let root_txt = dir.path().join("root.hf");
        fs::write(&root_txt, &root_words).unwrap();

        let child_words = format!(
            "HANDFEST v1\n\
             PARENT {root_id}\n\
             FROM org \"Bob\" (key: {})\n\
             TO agent \"Agent\" (key: {})\n\
             DELEGATION max 0 hops\n\
             ALLOW git.pr.merge\n\
             ON repo \"feedback-loop-ai/handfest\"\n\
             LIMIT 3 calls\n",
            bob.key_id(),
            agent.key_id()
        );
        let child_txt = dir.path().join("child.hf");
        fs::write(&child_txt, &child_words).unwrap();

        let root_signed = dir.path().join("root.signed.json");
        let child_signed = dir.path().join("child.signed.json");
        for (m_txt, k_path, out_path) in [
            (&root_txt, &alice_key_path, &root_signed),
            (&child_txt, &bob_key_path, &child_signed),
        ] {
            let out = handfest_bin()
                .args([
                    "sign",
                    "--mandate",
                    m_txt.to_str().unwrap(),
                    "--key",
                    k_path.to_str().unwrap(),
                    "--valid-from",
                    "2026-11-26T10:00:00Z",
                    "--valid-until",
                    "2026-11-26T20:00:00Z",
                    "--out",
                    out_path.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "sign failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let ledger_path = dir.path().join("ledger.sqlite");
        Self {
            _dir: dir,
            root_id,
            alice_key_path,
            eve_key_path,
            agent,
            root_signed,
            child_signed,
            ledger_path,
        }
    }

    fn run_check(
        &self,
        ledger: &Path,
        now: &str,
        extra_rev: Option<&Path>,
    ) -> std::process::Output {
        let mut cmd = handfest_bin();
        cmd.args([
            "check",
            "--ledger",
            ledger.to_str().unwrap(),
            "--chain",
            self.root_signed.to_str().unwrap(),
            self.child_signed.to_str().unwrap(),
            "--actor-key",
            &self.agent.key_id().to_string(),
            "--action",
            "git.pr.merge",
            "--resource-kind",
            "repo",
            "--resource-id",
            "feedback-loop-ai/handfest",
            "--now",
            now,
        ]);
        if let Some(rev) = extra_rev {
            cmd.args(["--revocation", rev.to_str().unwrap()]);
        }
        cmd.output().unwrap()
    }
}

#[test]
fn cli_revoke_verify_check_and_audit_end_to_end() {
    let f = CliFixture::new();

    // 1. Check before revocation -> Permit.
    let c1 = f.run_check(&f.ledger_path, "2026-11-26T12:00:00Z", None);
    assert!(c1.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&c1.stdout).unwrap()["verdict"],
        "permit"
    );

    // 2. Alice revokes root effective 14:00:00Z into ledger AND portable file.
    let rev_file = f._dir.path().join("alice.rev.json");
    let rev_out = handfest_bin()
        .args([
            "revoke",
            "--mandate",
            f.root_signed.to_str().unwrap(),
            "--key",
            f.alice_key_path.to_str().unwrap(),
            "--effective",
            "2026-11-26T14:00:00Z",
            "--reason",
            "Task finished early",
            "--ledger",
            f.ledger_path.to_str().unwrap(),
            "--out",
            rev_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rev_out.status.success(),
        "revoke failed: {}",
        String::from_utf8_lossy(&rev_out.stderr)
    );
    let summary: Value = serde_json::from_slice(&rev_out.stdout).unwrap();
    assert_eq!(summary["status"], "revoked");
    assert_eq!(summary["recorded_in_ledger"], true);
    let rev_id = summary["revocation_id"].as_str().unwrap().to_string();

    let portable: SignedRevocation =
        serde_json::from_str(&fs::read_to_string(&rev_file).unwrap()).unwrap();
    assert!(portable.canonical_words.contains("BY human \"Alice\""));

    // 3. Check after effective_at against ledger -> Deny (cascades to leaf!).
    let c2 = f.run_check(&f.ledger_path, "2026-11-26T14:00:00Z", None);
    assert!(!c2.status.success());
    let c2_json: Value = serde_json::from_slice(&c2.stdout).unwrap();
    assert_eq!(c2_json["verdict"], "deny");
    assert!(c2_json["reason"].as_str().unwrap().contains(&rev_id));

    // 4. Check on fresh ledger with --revocation portable file -> Deny!
    let fresh = f._dir.path().join("fresh.sqlite");
    let c3 = f.run_check(&fresh, "2026-11-26T14:00:00Z", Some(&rev_file));
    assert!(!c3.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&c3.stdout).unwrap()["verdict"],
        "deny"
    );

    // 5. Audit passes with 2 verified receipts (1 permit + 1 deny).
    let audit = handfest_bin()
        .args(["audit", "--ledger", f.ledger_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        audit.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let audit_json: Value = serde_json::from_slice(&audit.stdout).unwrap();
    assert_eq!(audit_json["status"], "ok");
    assert_eq!(audit_json["verified_receipts"], 2);
}

#[test]
fn cli_verify_effective_time_third_party_dos_and_target_key_stdout() {
    let f = CliFixture::new();

    // Unauthorized Eve revocation must not fail verify.
    let eve_rev = f._dir.path().join("eve.rev.json");
    assert!(handfest_bin()
        .args([
            "revoke",
            "--target-mandate",
            &f.root_id.to_string(),
            "--key",
            f.eve_key_path.to_str().unwrap(),
            "--effective",
            "2026-11-26T11:00:00Z",
            "--out",
            eve_rev.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());

    assert!(handfest_bin()
        .args([
            "verify",
            f.root_signed.to_str().unwrap(),
            f.child_signed.to_str().unwrap(),
            "--revocation",
            eve_rev.to_str().unwrap(),
            "--now",
            "2026-11-26T12:30:00Z",
        ])
        .output()
        .unwrap()
        .status
        .success());

    // Authoritative Alice revocation: verify passes before effective_at, fails at effective_at.
    let alice_rev = f._dir.path().join("alice.rev.json");
    assert!(handfest_bin()
        .args([
            "revoke",
            "--mandate",
            f.root_signed.to_str().unwrap(),
            "--key",
            f.alice_key_path.to_str().unwrap(),
            "--effective",
            "2026-11-26T14:00:00Z",
            "--ledger",
            f.ledger_path.to_str().unwrap(),
            "--out",
            alice_rev.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());

    assert!(handfest_bin()
        .args([
            "verify",
            f.root_signed.to_str().unwrap(),
            f.child_signed.to_str().unwrap(),
            "--revocation",
            alice_rev.to_str().unwrap(),
            "--now",
            "2026-11-26T13:59:59Z",
        ])
        .output()
        .unwrap()
        .status
        .success());

    assert!(!handfest_bin()
        .args([
            "verify",
            f.root_signed.to_str().unwrap(),
            f.child_signed.to_str().unwrap(),
            "--revocation",
            alice_rev.to_str().unwrap(),
            "--now",
            "2026-11-26T14:00:00Z",
        ])
        .output()
        .unwrap()
        .status
        .success());

    assert!(!handfest_bin()
        .args([
            "verify",
            f.root_signed.to_str().unwrap(),
            f.child_signed.to_str().unwrap(),
            "--ledger",
            f.ledger_path.to_str().unwrap(),
            "--now",
            "2026-11-26T14:00:00Z",
        ])
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn cli_revoke_target_key_effective_now_stdout() {
    let f = CliFixture::new();
    let key_out = handfest_bin()
        .args([
            "revoke",
            "--target-key",
            &f.agent.key_id().to_string(),
            "--key",
            f.alice_key_path.to_str().unwrap(),
            "--effective",
            "now",
            "--reason",
            "key compromise",
        ])
        .output()
        .unwrap();
    assert!(key_out.status.success());
    let key_env: SignedRevocation = serde_json::from_slice(&key_out.stdout).unwrap();
    assert!(key_env
        .canonical_words
        .contains(&format!("TARGET key {}", f.agent.key_id())));
}

#[expect(
    dead_code,
    reason = "issuer-statement helpers in shared_fixtures are consumed by MCP and approver targets"
)]
#[path = "../../handfest-anchors/tests/verified_evidence/shared_fixtures.rs"]
mod shared_fixtures;

mod hf107_cli_int {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use handfest_anchors::{
        attach_revocation_evidence, authenticate_revocation_evidence, format_fido2_ed25519_key_id,
        revocation_signing_payload, signing_payload, verify_ed25519, verify_fido2_ed25519,
        verify_revocation_ed25519, verify_revocation_fido2_ed25519, SignedMandate,
        DEFAULT_FIDO2_RP_ID,
    };
    use handfest_core::ast::{ActionPat, ActorDecl, HandfestAstBuilder, ResourceSel};
    use handfest_core::cnl::render_canonical;
    use handfest_core::evidence::{
        check_revocation_binding, AuthenticatedClaims, CheckedRevocationEnvelopeView, ClaimSource,
        ClaimedProperty, EnvelopeProofView, EvidenceBindingError, EvidenceDecision,
        EvidenceRequirement, EvidenceStatus, VerifiedProperties,
    };
    use handfest_core::gate::VerifiedRevocation;
    use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
    use handfest_core::ActorKind;
    use handfest_ledger::{LedgerError, SqliteLedger};

    use crate::shared_fixtures::build_fido2_assertion_hex;

    const T_CUTOFF: i64 = 1_795_543_200;

    fn kp(seed: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_secret_bytes([seed; 32])
    }

    fn make_fido_grant(
        fido: &Ed25519Keypair,
        agent: &Ed25519Keypair,
        vf: i64,
        vu: i64,
    ) -> SignedMandate {
        let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
        let ast = HandfestAstBuilder {
            parent: None,
            from: ActorDecl::new(ActorKind::Human, "Alice", key.clone(), BTreeMap::new()).unwrap(),
            to: ActorDecl::new(ActorKind::Agent, "Bot", agent.key_id(), BTreeMap::new()).unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let mut g = SignedMandate {
            canonical_words: render_canonical(&ast),
            anchor_id: "fido-cli-int".into(),
            assurance: "passkey".into(),
            actor_kind: "human".into(),
            signer_key: key.to_string(),
            valid_from: vf,
            valid_until: vu,
            signature_hex: String::new(),
        };
        g.signature_hex =
            build_fido2_assertion_hex(fido, DEFAULT_FIDO2_RP_ID, 0x05, 1, &signing_payload(&g));
        g
    }

    fn make_fido_rev(
        fido: &Ed25519Keypair,
        target: MandateId,
        reason: &str,
        flags: u8,
        counter: u32,
        vf: i64,
        vu: i64,
    ) -> SignedRevocation {
        let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
        let ast = RevocationAst::new(
            ActorDecl::new(ActorKind::Human, "Alice", key.clone(), BTreeMap::new()).unwrap(),
            RevocationTarget::Mandate(target),
            T_CUTOFF,
            Some(reason.into()),
        )
        .unwrap();
        let mut r = SignedRevocation {
            canonical_words: render_canonical_revocation(&ast),
            anchor_id: "fido-cli-int".into(),
            assurance: "passkey".into(),
            actor_kind: "human".into(),
            signer_key: key.to_string(),
            valid_from: vf,
            valid_until: vu,
            signature_hex: String::new(),
        };
        r.signature_hex = build_fido2_assertion_hex(
            fido,
            DEFAULT_FIDO2_RP_ID,
            flags,
            counter,
            &revocation_signing_payload(&r),
        );
        r
    }

    fn make_claims_only_pair(
        fido: &Ed25519Keypair,
        issuer: &Ed25519Keypair,
        target: MandateId,
    ) -> (
        (SignedRevocation, VerifiedRevocation),
        (SignedRevocation, VerifiedRevocation),
    ) {
        let ra = make_fido_rev(
            fido,
            target,
            "claims",
            0x01,
            10,
            T_CUTOFF - 60,
            T_CUTOFF + 60,
        );
        let rb = make_fido_rev(
            fido,
            target,
            "claims",
            0x05,
            11,
            T_CUTOFF - 60,
            T_CUTOFF + 60,
        );
        let mk = |r: &SignedRevocation| {
            let tok = authenticate_revocation_evidence(r, |s| {
                let vf = verify_revocation_fido2_ed25519(s)?;
                let subj = vf.ast.by().clone();
                let c = AuthenticatedClaims {
                    identity: Some(ClaimedProperty {
                        subject: subj,
                        source: ClaimSource::AuthenticatedStatement {
                            issuer: issuer.key_id(),
                        },
                    }),
                    ..Default::default()
                };
                Ok((
                    VerifiedRevocation::legacy(vf.ast, vf.proof),
                    Default::default(),
                    c,
                ))
            })
            .unwrap();
            attach_revocation_evidence(r, tok).unwrap()
        };
        let (va, vb) = (mk(&ra), mk(&rb));
        ((ra, va), (rb, vb))
    }

    fn atomic_attempt(
        ledger: &mut SqliteLedger,
        vr: &VerifiedRevocation,
        sig_hex: &str,
    ) -> (Result<Option<[u8; 32]>, LedgerError>, usize, usize) {
        let pre = AtomicUsize::new(0);
        let post = AtomicUsize::new(0);
        let res = ledger.record_revocation_atomic(
            vr,
            sig_hex,
            |_| {
                pre.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            |(), inserted, _| {
                post.fetch_add(1, Ordering::SeqCst);
                Ok(inserted)
            },
        );
        (
            res.map(|(_, h)| h),
            pre.load(Ordering::SeqCst),
            post.load(Ordering::SeqCst),
        )
    }

    fn exercise_authenticated_pair(
        ra: &SignedRevocation,
        va: &VerifiedRevocation,
        rb: &SignedRevocation,
        vb: &VerifiedRevocation,
        alt_ast: RevocationAst,
    ) {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("auth_writes.sqlite");
        let mut ledger = SqliteLedger::open(&db).unwrap();
        let init_hashes = ledger.verified_chain_hashes().unwrap();

        // 1. First write swaps (both orders) -> RevocationEvidenceBindingMismatch, pre=1, post=0
        for (v, sig) in [(va, &rb.signature_hex), (vb, &ra.signature_hex)] {
            let (res, pre, post) = atomic_attempt(&mut ledger, v, sig);
            assert!(matches!(
                res.unwrap_err(),
                LedgerError::RevocationEvidenceBindingMismatch
            ));
            assert_eq!((pre, post), (1, 0));
        }
        // Mutated valid proof start & mutated valid AST on attached result -> RevocationEvidenceBindingMismatch
        let mut bad_start = va.clone();
        bad_start.proof.valid_from += 1;
        let (res, pre, post) = atomic_attempt(&mut ledger, &bad_start, &ra.signature_hex);
        assert!(matches!(
            res.unwrap_err(),
            LedgerError::RevocationEvidenceBindingMismatch
        ));
        assert_eq!((pre, post), (1, 0));
        let mut bad_ast = va.clone();
        bad_ast.ast = alt_ast;
        let (res, pre, post) = atomic_attempt(&mut ledger, &bad_ast, &ra.signature_hex);
        assert!(matches!(
            res.unwrap_err(),
            LedgerError::RevocationEvidenceBindingMismatch
        ));
        assert_eq!((pre, post), (1, 0));
        drop(ledger);
        let reopened = SqliteLedger::open(&db).unwrap();
        assert!(reopened.list_stored_revocations().unwrap().is_empty());
        assert_eq!(reopened.verified_chain_hashes().unwrap(), init_hashes);
        drop(reopened);

        // 2. Validation order before attachment check on FRESH DB
        let mut ledger = SqliteLedger::open(&db).unwrap();
        check_validation_order(&mut ledger, &db, va, &ra.signature_hex, false);

        // 3. Matched first write -> Ok(Some(hash)), pre=1, post=1; structural reopen is evidence-free
        let (res, pre, post) = atomic_attempt(&mut ledger, va, &ra.signature_hex);
        assert!(res.unwrap().is_some());
        assert_eq!((pre, post), (1, 1));
        let after_hashes = ledger.verified_chain_hashes().unwrap();
        assert_eq!(after_hashes.revocation_hashes.len(), 1);

        // 4. Would-be duplicate swap -> RevocationEvidenceBindingMismatch, pre=1, post=0
        let (res, pre, post) = atomic_attempt(&mut ledger, va, &rb.signature_hex);
        assert!(matches!(
            res.unwrap_err(),
            LedgerError::RevocationEvidenceBindingMismatch
        ));
        assert_eq!((pre, post), (1, 0));

        // 5. Validation order on RETRY, then exact matched retry -> Ok(None), pre=1, post=1
        check_validation_order(&mut ledger, &db, va, &ra.signature_hex, true);
        let (res, pre, post) = atomic_attempt(&mut ledger, va, &ra.signature_hex);
        assert_eq!(res.unwrap(), None);
        assert_eq!((pre, post), (1, 1));
        drop(ledger);

        let reopened = SqliteLedger::open(&db).unwrap();
        assert_eq!(reopened.verified_chain_hashes().unwrap(), after_hashes);
        let row = &reopened.list_stored_revocations().unwrap()[0];
        assert!(!row.verified.has_evidence_attachment());
        let words = render_canonical_revocation(&row.verified.ast);
        let view = CheckedRevocationEnvelopeView::new(
            &words,
            EnvelopeProofView::from_proof(&row.verified.proof),
            &row.signature_hex,
        )
        .unwrap();
        assert_eq!(
            check_revocation_binding(&view, &row.verified),
            Err(EvidenceBindingError::Unattached)
        );
    }

    fn check_validation_order(
        ledger: &mut SqliteLedger,
        db: &Path,
        va: &VerifiedRevocation,
        sig_hex: &str,
        is_retry: bool,
    ) {
        let before = ledger.verified_chain_hashes().unwrap();
        let mut empty_anchor = va.clone();
        empty_anchor.proof.anchor_id.clear();
        let e_anchor =
            "invalid revocation: invalid revocation proof shape: anchor_id must not be empty";
        let e_hex = "invalid revocation signature_hex: expected non-empty even lowercase hex";

        for (v, sig, exp) in [
            (&empty_anchor, sig_hex, e_anchor),
            (va, "0G", e_hex),
            (&empty_anchor, "0G", e_anchor),
        ] {
            let (res, pre, post) = atomic_attempt(ledger, v, sig);
            assert!(
                matches!(res.unwrap_err(), LedgerError::Integrity(ref s) if s == exp),
                "is_retry={is_retry}"
            );
            assert_eq!((pre, post), (1, 0));
        }
        assert_eq!(
            SqliteLedger::open(db)
                .unwrap()
                .verified_chain_hashes()
                .unwrap(),
            before
        );
    }

    #[test]
    fn hf107_authenticated_writes_fido2_and_claims_only() {
        let (fido, issuer) = (kp(0x41), kp(0x55));
        let target = MandateId::sha256(b"m-auth-write");
        let ra = make_fido_rev(&fido, target, "fido", 0x01, 1, T_CUTOFF - 60, T_CUTOFF + 60);
        let rb = make_fido_rev(&fido, target, "fido", 0x05, 2, T_CUTOFF - 60, T_CUTOFF + 60);
        let va = verify_revocation_fido2_ed25519(&ra).unwrap();
        let vb = verify_revocation_fido2_ed25519(&rb).unwrap();
        let alt_r = make_fido_rev(
            &fido,
            target,
            "other-reason",
            0x01,
            3,
            T_CUTOFF - 60,
            T_CUTOFF + 60,
        );
        let alt_ast = verify_revocation_fido2_ed25519(&alt_r).unwrap().ast;
        exercise_authenticated_pair(&ra, &va, &rb, &vb, alt_ast.clone());

        let ((ca, cva), (cb, cvb)) = make_claims_only_pair(&fido, &issuer, target);
        exercise_authenticated_pair(&ca, &cva, &cb, &cvb, alt_ast);
    }

    #[test]
    fn hf107_write_and_read_row() {
        let dir = tempfile::TempDir::new().unwrap();
        let (alice, fido, agent) = (kp(0x11), kp(0x41), kp(0x99));
        let ed_db = std::env::var_os("HF107_NEW_DB")
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.path().join("hf107_ed_row.sqlite"));
        let fido_db = std::env::var_os("HF107_NEW_FIDO_DB")
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.path().join("hf107_fido_row.sqlite"));

        // 1. Freshly verified fixture-identity Ed25519 v1 row
        let g_ast = HandfestAstBuilder {
            parent: None,
            from: ActorDecl::new(ActorKind::Human, "Alice", alice.key_id(), BTreeMap::new())
                .unwrap(),
            to: ActorDecl::new(ActorKind::Agent, "Bot", agent.key_id(), BTreeMap::new()).unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let r_ast = RevocationAst::new(
            ActorDecl::new(ActorKind::Human, "Alice", alice.key_id(), BTreeMap::new()).unwrap(),
            RevocationTarget::Mandate(g_ast.mandate_id()),
            T_CUTOFF,
            Some("hf107-ed-row".into()),
        )
        .unwrap();
        let signed_r = alice
            .sign_revocation(
                &render_canonical_revocation(&r_ast),
                "hf107-ed",
                T_CUTOFF,
                T_CUTOFF + 3600,
            )
            .unwrap();
        let legacy_r = verify_revocation_ed25519(&signed_r).unwrap();
        let subj = legacy_r.ast.by().clone();
        let tok = authenticate_revocation_evidence(&signed_r, |s| {
            Ok((
                verify_revocation_ed25519(s)?,
                VerifiedProperties {
                    identity: Some(subj.clone()),
                    ..Default::default()
                },
                Default::default(),
            ))
        })
        .unwrap();
        let attached_r = attach_revocation_evidence(&signed_r, tok).unwrap();
        let rv = CheckedRevocationEnvelopeView::new(
            &signed_r.canonical_words,
            EnvelopeProofView::from_proof(&attached_r.proof),
            &signed_r.signature_hex,
        )
        .unwrap();
        assert_eq!(check_revocation_binding(&rv, &attached_r), Ok(()));
        assert_eq!(
            check_revocation_binding(&rv, &legacy_r),
            Err(EvidenceBindingError::Unattached)
        );
        assert_eq!(
            attached_r.inspect(EvidenceRequirement::Identity),
            Ok(EvidenceStatus::Verified)
        );
        assert_eq!(
            attached_r.satisfies(EvidenceRequirement::Identity),
            Ok(EvidenceDecision::Satisfied)
        );

        {
            let mut ledger = SqliteLedger::open(&ed_db).unwrap();
            ledger
                .record_revocation(&attached_r, &signed_r.signature_hex)
                .unwrap();
        }
        let reopened = SqliteLedger::open(&ed_db).unwrap();
        let row = &reopened.list_stored_revocations().unwrap()[0];
        assert_eq!(row.verified.proof, attached_r.proof);
        assert_eq!(row.signature_hex, signed_r.signature_hex);
        assert!(!row.verified.has_evidence_attachment());
        assert_eq!(
            row.verified.inspect(EvidenceRequirement::Identity),
            Ok(EvidenceStatus::Absent)
        );
        assert_eq!(
            row.verified.satisfies(EvidenceRequirement::Identity),
            Ok(EvidenceDecision::Unsatisfied)
        );

        write_and_read_fido_up_row(&fido, &agent, &fido_db);
    }

    fn write_and_read_fido_up_row(fido: &Ed25519Keypair, agent: &Ed25519Keypair, fido_db: &Path) {
        // 2. Separate fresh FIDO2 UP v1 row
        let fido_g = make_fido_grant(fido, agent, T_CUTOFF - 60, T_CUTOFF + 3600);
        let fido_mid = verify_fido2_ed25519(&fido_g).unwrap().ast.mandate_id();
        let fido_r = make_fido_rev(
            fido,
            fido_mid,
            "hf107-fido-up",
            0x01,
            1,
            T_CUTOFF,
            T_CUTOFF + 3600,
        );
        let attached_f = verify_revocation_fido2_ed25519(&fido_r).unwrap();
        let frv = CheckedRevocationEnvelopeView::new(
            &fido_r.canonical_words,
            EnvelopeProofView::from_proof(&attached_f.proof),
            &fido_r.signature_hex,
        )
        .unwrap();
        assert_eq!(check_revocation_binding(&frv, &attached_f), Ok(()));
        assert_eq!(
            attached_f.inspect(EvidenceRequirement::UserPresence),
            Ok(EvidenceStatus::Verified)
        );
        assert_eq!(
            attached_f.satisfies(EvidenceRequirement::UserPresence),
            Ok(EvidenceDecision::Satisfied)
        );
        {
            let mut ledger = SqliteLedger::open(fido_db).unwrap();
            ledger
                .record_revocation(&attached_f, &fido_r.signature_hex)
                .unwrap();
        }
        let reopened_f = SqliteLedger::open(fido_db).unwrap();
        let frow = &reopened_f.list_stored_revocations().unwrap()[0];
        assert!(!frow.verified.has_evidence_attachment());
        assert_eq!(
            frow.verified.inspect(EvidenceRequirement::UserPresence),
            Ok(EvidenceStatus::Absent)
        );
        assert_eq!(
            frow.verified.satisfies(EvidenceRequirement::UserPresence),
            Ok(EvidenceDecision::Unsatisfied)
        );
    }

    #[test]
    fn hf107_prepare_reads_candidate() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("cand_read.sqlite");
        let (alice, agent) = (kp(0x11), kp(0x99));
        let g_ast = HandfestAstBuilder {
            parent: None,
            from: ActorDecl::new(ActorKind::Human, "Alice", alice.key_id(), BTreeMap::new())
                .unwrap(),
            to: ActorDecl::new(ActorKind::Agent, "Bot", agent.key_id(), BTreeMap::new()).unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let sg = alice
            .sign_mandate(
                &render_canonical(&g_ast),
                "hf107-ed",
                T_CUTOFF - 60,
                T_CUTOFF + 3600,
            )
            .unwrap();
        let vg = verify_ed25519(&sg).unwrap();
        let r_ast = RevocationAst::new(
            ActorDecl::new(ActorKind::Human, "Alice", alice.key_id(), BTreeMap::new()).unwrap(),
            RevocationTarget::Mandate(g_ast.mandate_id()),
            T_CUTOFF,
            Some("hf107-ed-row".into()),
        )
        .unwrap();
        let sr = alice
            .sign_revocation(
                &render_canonical_revocation(&r_ast),
                "hf107-ed",
                T_CUTOFF,
                T_CUTOFF + 3600,
            )
            .unwrap();
        let subj = vg.ast.from().clone();
        let tok = authenticate_revocation_evidence(&sr, |s| {
            Ok((
                verify_revocation_ed25519(s)?,
                VerifiedProperties {
                    identity: Some(subj.clone()),
                    ..Default::default()
                },
                Default::default(),
            ))
        })
        .unwrap();
        let attached = attach_revocation_evidence(&sr, tok).unwrap();
        let mut ledger = SqliteLedger::open(&db).unwrap();
        let rid = ledger
            .record_revocation(&attached, &sr.signature_hex)
            .unwrap();
        let expected_hash = ledger.verified_chain_hashes().unwrap().revocation_hashes[0];
        drop(ledger);

        // Reopen structurally, verify cutoff & receipt hashes, and assert changed hash fails
        let reopened = SqliteLedger::open_read_only(&db).unwrap();
        let got_hash = reopened.verified_chain_hashes().unwrap().revocation_hashes[0];
        assert_eq!(got_hash, expected_hash);
        let mut wrong_hash = expected_hash;
        wrong_hash[0] ^= 0xff;
        assert_ne!(got_hash, wrong_hash);
        let snap = reopened.load_revocations().unwrap();
        assert!(handfest_core::revocation::check_chain_revocations(
            std::slice::from_ref(&vg),
            &snap,
            T_CUTOFF - 1
        )
        .is_ok());
        assert_eq!(
            handfest_core::revocation::check_chain_revocations(
                std::slice::from_ref(&vg),
                &snap,
                T_CUTOFF
            ),
            Err(handfest_core::gate::DenyReason::MandateRevoked {
                hop: 0,
                mandate_id: vg.ast.mandate_id(),
                revocation_id: rid
            })
        );
    }

    fn run_cli_verify(
        grant_path: &Path,
        rev_file: Option<&Path>,
        ledger_path: Option<&Path>,
        now: i64,
    ) -> (bool, String, String) {
        let mut cmd = handfest_bin();
        cmd.arg("verify")
            .arg(grant_path)
            .arg("--now")
            .arg(now.to_string());
        if let Some(rf) = rev_file {
            cmd.arg("--revocation").arg(rf);
        }
        if let Some(lp) = ledger_path {
            cmd.arg("--ledger").arg(lp);
        }
        let out = cmd.output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    type RevSpec = (u8, u32, i64, i64);

    struct CutoffScenario {
        name: &'static str,
        file: RevSpec,
        ledger: RevSpec,
        checks: &'static [(i64, bool, bool, bool)],
    }

    fn run_cutoff_scenarios(
        dir: &tempfile::TempDir,
        fido: &Ed25519Keypair,
        mid: MandateId,
        g_path: &Path,
        scenarios: &[CutoffScenario],
    ) {
        for sc in scenarios {
            let (ff, fc, fvf, fvu) = sc.file;
            let (lf, lc, lvf, lvu) = sc.ledger;
            let f_rev = make_fido_rev(fido, mid, sc.name, ff, fc, fvf, fvu);
            let l_rev = make_fido_rev(fido, mid, sc.name, lf, lc, lvf, lvu);
            let f_path = dir.path().join(format!("{}.json", sc.name));
            let l_path = dir.path().join(format!("{}.sqlite", sc.name));
            fs::write(&f_path, serde_json::to_string(&f_rev).unwrap()).unwrap();
            let mut ledger = SqliteLedger::open(&l_path).unwrap();
            let vr_l = verify_revocation_fido2_ed25519(&l_rev).unwrap();
            ledger
                .record_revocation(&vr_l, &l_rev.signature_hex)
                .unwrap();
            drop(ledger);
            for &(now, exp_f, exp_l, exp_c) in sc.checks {
                let (ok_f, _, _) = run_cli_verify(g_path, Some(&f_path), None, now);
                let (ok_l, _, _) = run_cli_verify(g_path, None, Some(&l_path), now);
                let (ok_c, _, _) = run_cli_verify(g_path, Some(&f_path), Some(&l_path), now);
                assert_eq!(
                    (ok_f, ok_l, ok_c),
                    (exp_f, exp_l, exp_c),
                    "{} at {now}",
                    sc.name
                );
            }
        }
    }

    fn cutoff_scenarios() -> [CutoffScenario; 8] {
        let mk = |name, file, ledger, checks| CutoffScenario {
            name,
            file,
            ledger,
            checks,
        };
        [
            mk(
                "orig_lf",
                (0x01, 1, T_CUTOFF + 60, T_CUTOFF + 120),
                (0x05, 2, T_CUTOFF, T_CUTOFF + 120),
                &[
                    (T_CUTOFF - 1, true, true, true),
                    (T_CUTOFF, true, false, false),
                    (T_CUTOFF + 30, true, false, false),
                    (T_CUTOFF + 60, false, false, false),
                ],
            ),
            mk(
                "orig_ff",
                (0x01, 1, T_CUTOFF, T_CUTOFF + 120),
                (0x05, 2, T_CUTOFF + 60, T_CUTOFF + 120),
                &[
                    (T_CUTOFF - 1, true, true, true),
                    (T_CUTOFF, false, true, true),
                    (T_CUTOFF + 30, false, true, true),
                    (T_CUTOFF + 60, false, false, false),
                ],
            ),
            mk(
                "comp_lf",
                (0x05, 1, T_CUTOFF + 60, T_CUTOFF + 90),
                (0x01, 2, T_CUTOFF, T_CUTOFF + 90),
                &[
                    (T_CUTOFF - 1, true, true, true),
                    (T_CUTOFF, true, false, false),
                    (T_CUTOFF + 89, false, false, false),
                    (T_CUTOFF + 91, false, false, false),
                ],
            ),
            mk(
                "comp_ff",
                (0x05, 1, T_CUTOFF, T_CUTOFF + 90),
                (0x01, 2, T_CUTOFF + 60, T_CUTOFF + 90),
                &[
                    (T_CUTOFF - 1, true, true, true),
                    (T_CUTOFF, false, true, true),
                    (T_CUTOFF + 89, false, false, false),
                    (T_CUTOFF + 91, false, false, false),
                ],
            ),
            mk(
                "uneq_early",
                (0x05, 1, T_CUTOFF, T_CUTOFF + 100),
                (0x01, 2, T_CUTOFF, T_CUTOFF + 95),
                &[
                    (T_CUTOFF - 1, true, true, true),
                    (T_CUTOFF, false, false, false),
                    (T_CUTOFF + 95, false, false, false),
                    (T_CUTOFF + 105, false, false, false),
                ],
            ),
            mk(
                "uneq_late",
                (0x05, 1, T_CUTOFF, T_CUTOFF + 100),
                (0x01, 2, T_CUTOFF, T_CUTOFF + 105),
                &[
                    (T_CUTOFF - 1, true, true, true),
                    (T_CUTOFF, false, false, false),
                    (T_CUTOFF + 95, false, false, false),
                    (T_CUTOFF + 105, false, false, false),
                ],
            ),
            mk(
                "ident_ab",
                (0x01, 10, T_CUTOFF, T_CUTOFF + 100),
                (0x05, 11, T_CUTOFF, T_CUTOFF + 100),
                &[
                    (T_CUTOFF - 1, true, true, true),
                    (T_CUTOFF, false, false, false),
                    (T_CUTOFF + 60, false, false, false),
                ],
            ),
            mk(
                "ident_ba",
                (0x05, 11, T_CUTOFF, T_CUTOFF + 100),
                (0x01, 10, T_CUTOFF, T_CUTOFF + 100),
                &[
                    (T_CUTOFF - 1, true, true, true),
                    (T_CUTOFF, false, false, false),
                    (T_CUTOFF + 60, false, false, false),
                ],
            ),
        ]
    }

    fn run_cutoffs_slice(indices: &[usize], check_empty: bool) {
        let dir = tempfile::TempDir::new().unwrap();
        let (fido, agent) = (kp(0x41), kp(0x99));
        let grant = make_fido_grant(&fido, &agent, T_CUTOFF - 60, T_CUTOFF + 200);
        let mid = verify_fido2_ed25519(&grant).unwrap().ast.mandate_id();
        let g_path = dir.path().join("grant.json");
        fs::write(&g_path, serde_json::to_string(&grant).unwrap()).unwrap();
        if check_empty {
            for now in [
                T_CUTOFF - 1,
                T_CUTOFF,
                T_CUTOFF + 30,
                T_CUTOFF + 60,
                T_CUTOFF + 100,
                T_CUTOFF + 119,
            ] {
                let (ok, stdout, _) = run_cli_verify(&g_path, None, None, now);
                assert!(ok, "empty control at {now} must verify");
                assert!(stdout.contains("\"status\": \"verified\""));
            }
        }
        let all = cutoff_scenarios();
        let subset: Vec<_> = indices
            .iter()
            .map(|&idx| CutoffScenario {
                name: all[idx].name,
                file: all[idx].file,
                ledger: all[idx].ledger,
                checks: all[idx].checks,
            })
            .collect();
        run_cutoff_scenarios(&dir, &fido, mid, &g_path, &subset);
    }

    #[test]
    fn hf107_cli_cutoffs_orig_and_empty() {
        run_cutoffs_slice(&[0, 1], true);
    }

    #[test]
    fn hf107_cli_cutoffs_companion() {
        run_cutoffs_slice(&[2, 3], false);
    }

    #[test]
    fn hf107_cli_cutoffs_unequal_ends() {
        run_cutoffs_slice(&[4, 5], false);
    }

    #[test]
    fn hf107_cli_cutoffs_identical_proofs() {
        run_cutoffs_slice(&[6, 7], false);
    }
}

// The same reader runs against both product revisions. The prepare harness
// copies only the marked module and supplies its own independent expectations.
// BEGIN HF107_PREPARE_READER
mod hf107_prepare_reader {
    use std::fs;
    use std::path::Path;

    use handfest_anchors::{verify_ed25519, SignedMandate};
    use handfest_core::ast::Scalar;
    use handfest_core::gate::{
        authorize_with_revocations, ActionRequest, DecisionReceipt, QuotaSnapshot,
        RevocationSnapshot, VerifiedFacts,
    };
    use handfest_core::revocation::RevocationTarget;
    use handfest_core::{ActorKind, AssuranceLevel, Verdict};
    use handfest_ledger::SqliteLedger;

    pub(super) struct PrepareRowExpect<'a> {
        pub(super) anchor_id: &'a str,
        pub(super) assurance: &'a str,
        pub(super) actor_kind: &'a str,
        pub(super) signer_key: &'a str,
        pub(super) valid_from: i64,
        pub(super) valid_until: i64,
        pub(super) signature_hex: &'a str,
        pub(super) expected_entry_hash_hex: &'a str,
        pub(super) expected_rev_id: &'a str,
        pub(super) cutoff_unix: i64,
    }

    pub(super) struct PrepareReadSummary {
        pub(super) pre_receipt_json: String,
        pub(super) pre_receipt_hash: String,
        pub(super) at_receipt_json: String,
        pub(super) at_receipt_hash: String,
    }

    fn assurance_str(a: AssuranceLevel) -> &'static str {
        match a {
            AssuranceLevel::LocalKey => "local_key",
            AssuranceLevel::CryptoWallet => "crypto_wallet",
            AssuranceLevel::Passkey => "passkey",
            AssuranceLevel::SubstantialEidas => "substantial_eidas",
            AssuranceLevel::QualifiedQes => "qualified_qes",
        }
    }

    fn actor_kind_str(k: ActorKind) -> &'static str {
        match k {
            ActorKind::Human => "human",
            ActorKind::Org => "org",
            ActorKind::Service => "service",
            ActorKind::Agent => "agent",
        }
    }

    fn receipt_json(r: &DecisionReceipt) -> String {
        let verdict = match &r.verdict {
            Verdict::Permit => serde_json::json!({"kind": "Permit"}),
            Verdict::Deny { reason } => serde_json::json!({"kind": "Deny", "reason": reason}),
        };
        serde_json::to_string(&serde_json::json!({
            "chain_ids": r.chain_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "actor_key": r.actor_key.to_string(),
            "action": r.action,
            "resource": r.resource,
            "timestamp": r.timestamp,
            "verdict": verdict,
            "receipt_hash": r.receipt_hash.to_string(),
            "prev_receipt_hash": r.prev_receipt_hash.as_ref().map(ToString::to_string),
        }))
        .expect("serialize receipt")
    }

    pub(super) fn verify_candidate_db_with_prepare_apis(
        db_path: &Path,
        grant_path: &Path,
        exp: &PrepareRowExpect<'_>,
    ) -> PrepareReadSummary {
        let grant_json = fs::read_to_string(grant_path).expect("read signed grant");
        let signed_grant: SignedMandate =
            serde_json::from_str(&grant_json).expect("decode signed grant");
        let verified_grant = verify_ed25519(&signed_grant).expect("verify ed25519 grant");
        let grant_id = verified_grant.ast.mandate_id();

        let ledger = SqliteLedger::open_read_only(db_path).expect("open candidate ledger");
        let stored = ledger
            .list_stored_revocations()
            .expect("list stored revocations");
        assert_eq!(stored.len(), 1);
        let row = &stored[0];
        assert_eq!(row.revocation_id.to_string(), exp.expected_rev_id);
        assert_eq!(row.signature_hex, exp.signature_hex);
        assert_eq!(row.verified.proof.anchor_id, exp.anchor_id);
        assert_eq!(assurance_str(row.verified.proof.assurance), exp.assurance);
        assert_eq!(
            actor_kind_str(row.verified.proof.actor_kind),
            exp.actor_kind
        );
        assert_eq!(row.verified.proof.signer_key.to_string(), exp.signer_key);
        assert_eq!(row.verified.proof.valid_from, exp.valid_from);
        assert_eq!(row.verified.proof.valid_until, exp.valid_until);
        assert_eq!(
            row.verified.ast.target(),
            &RevocationTarget::Mandate(grant_id),
        );
        let hashes = ledger
            .verified_chain_hashes()
            .expect("verified chain hashes");
        assert_eq!(hashes.revocation_hashes.len(), 1);
        let actual_hex = hex::encode(hashes.revocation_hashes[0]);
        assert_eq!(actual_hex, exp.expected_entry_hash_hex);
        assert_eq!(
            hex::encode(hashes.revocation_hashes.last().unwrap()),
            exp.expected_entry_hash_hex
        );

        let mut snap = RevocationSnapshot::new();
        snap.insert(row.verified.clone())
            .expect("insert decoded revocation");
        let req = ActionRequest {
            actor_key: verified_grant.ast.to().key().clone(),
            action: "git.pr.merge".to_string(),
            resource_kind: "repo".to_string(),
            resource_id: "feedback-loop-ai/handfest".to_string(),
        };
        let facts = VerifiedFacts::new().with("resource.author", Scalar::Str("valentin".into()));
        let quotas = QuotaSnapshot::new();

        let (v_pre, r_pre) = authorize_with_revocations(
            std::slice::from_ref(&verified_grant),
            &req,
            &facts,
            &quotas,
            &snap,
            exp.cutoff_unix - 1,
            None,
        );
        assert_eq!(v_pre, Verdict::Permit);
        assert!(r_pre.verify_hash());

        let (v_at, r_at) = authorize_with_revocations(
            std::slice::from_ref(&verified_grant),
            &req,
            &facts,
            &quotas,
            &snap,
            exp.cutoff_unix,
            None,
        );
        assert_eq!(
            v_at,
            Verdict::Deny {
                reason: format!(
                    "hop 0: mandate {grant_id} revoked by {}",
                    exp.expected_rev_id
                )
            }
        );
        assert!(r_at.verify_hash());
        assert_ne!(r_pre.receipt_hash, r_at.receipt_hash);
        PrepareReadSummary {
            pre_receipt_json: receipt_json(&r_pre),
            pre_receipt_hash: r_pre.receipt_hash.to_string(),
            at_receipt_json: receipt_json(&r_at),
            at_receipt_hash: r_at.receipt_hash.to_string(),
        }
    }
}
// END HF107_PREPARE_READER

mod hf107_reverse {
    use super::*;
    use handfest_anchors::{
        attach_revocation_evidence, authenticate_revocation_evidence, format_fido2_ed25519_key_id,
        revocation_signing_payload, verify_ed25519, verify_revocation_ed25519,
        verify_revocation_fido2_ed25519, SignedMandate, DEFAULT_FIDO2_RP_ID,
    };
    use handfest_core::evidence::{
        check_revocation_binding, CheckedRevocationEnvelopeView, ClaimSource, EnvelopeProofView,
        EvidenceBindingError, EvidenceDecision, EvidenceRequirement, EvidenceStatus,
        VerifiedProperties,
    };
    use handfest_core::revocation::{RevocationTarget, VerifiedRevocation};
    use handfest_ledger::SqliteLedger;

    pub(super) const T: i64 = 1_795_543_200;
    const ED_ENTRY: &str = "c86b5d08377fef7ae391e80344c8cfbbe8c164872e58aeddab71b3753a8c3cb0";
    const FIDO_ENTRY: &str = "897f9bd7397331acb97336f0bc66bb0c868785bb588a5382cd80943aa51a0655";
    const ED_ID: &str = "sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7";
    const FIDO_ID: &str = "sha256:18a2ac6c0506599c3d86433830bf73f1e614af3dc338639da23b424d7d557e73";
    const ED_GRANT: &str =
        include_str!("../../handfest-anchors/tests/fixtures/hf107-v1-grant.json");
    const ED_REV: &str =
        include_str!("../../handfest-anchors/tests/fixtures/hf107-v1-revocation.json");

    pub(super) fn grant() -> SignedMandate {
        let issuer = Ed25519Keypair::from_secret_bytes([0x11; 32]);
        let revoker = Ed25519Keypair::from_secret_bytes([0x41; 32]);
        let fido = format_fido2_ed25519_key_id(&revoker.public_key_bytes()).unwrap();
        let words = format!(
            "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO human \"Fido\" (key: {fido})\nDELEGATION max 1 hop\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/*\"\nLIMIT 2 calls\n",
            issuer.key_id()
        );
        issuer
            .sign_mandate(&words, "hf107-grant", T - 120, T + 120)
            .unwrap()
    }

    pub(super) fn revocation(start: i64, end: i64, flags: u8, counter: u32) -> SignedRevocation {
        let revoker = Ed25519Keypair::from_secret_bytes([0x41; 32]);
        let key = format_fido2_ed25519_key_id(&revoker.public_key_bytes()).unwrap();
        let words = format!(
            "HANDFEST REVOKE v1\nBY human \"Fido\" (key: {key})\nTARGET mandate sha256:9f6dd4f4e5d852930f26bbe4e3d3d16c2c7907a3d1b3757b35ec34e57d7cdc93\nEFFECTIVE 2026-11-24T18:00:00Z\nREASON \"hf107 cutoff\"\n"
        );
        let mut signed = SignedRevocation {
            canonical_words: words,
            anchor_id: "hf107-cutoff".into(),
            assurance: "passkey".into(),
            actor_kind: "human".into(),
            signer_key: key.to_string(),
            valid_from: start,
            valid_until: end,
            signature_hex: String::new(),
        };
        signed.signature_hex = shared_fixtures::build_fido2_assertion_hex(
            &revoker,
            DEFAULT_FIDO2_RP_ID,
            flags,
            counter,
            &revocation_signing_payload(&signed),
        );
        signed
    }

    fn authenticate(signed: &SignedRevocation, fido: bool) -> VerifiedRevocation {
        if fido {
            return verify_revocation_fido2_ed25519(signed).unwrap();
        }
        let pinned = verify_revocation_ed25519(&serde_json::from_str(ED_REV).unwrap()).unwrap();
        let token = authenticate_revocation_evidence(signed, |input| {
            let authenticated = verify_revocation_ed25519(input)?;
            assert_eq!(authenticated.ast, pinned.ast);
            assert_eq!(authenticated.proof, pinned.proof);
            let properties = VerifiedProperties {
                identity: Some(pinned.ast.by().clone()),
                ..Default::default()
            };
            Ok((authenticated, properties, Default::default()))
        })
        .unwrap();
        attach_revocation_evidence(signed, token).unwrap()
    }

    fn write(db: &Path, signed: &SignedRevocation, value: &VerifiedRevocation, fido: bool) {
        let view = CheckedRevocationEnvelopeView::new(
            &signed.canonical_words,
            EnvelopeProofView::from_proof(&value.proof),
            &signed.signature_hex,
        )
        .unwrap();
        let legacy = VerifiedRevocation::legacy(value.ast.clone(), value.proof.clone());
        assert_eq!(
            check_revocation_binding(&view, &legacy),
            Err(EvidenceBindingError::Unattached)
        );
        let req = if fido {
            EvidenceRequirement::UserPresence
        } else {
            EvidenceRequirement::Identity
        };
        let uv = EvidenceRequirement::UserVerification;
        assert_eq!(legacy.inspect(req), Ok(EvidenceStatus::Absent));
        assert_eq!(legacy.satisfies(req), Ok(EvidenceDecision::Unsatisfied));

        assert!(!db.try_exists().unwrap(), "T028 requires a fresh database");
        {
            let mut ledger = SqliteLedger::open(db).unwrap();
            assert_eq!(check_revocation_binding(&view, value), Ok(()));
            assert_eq!(value.inspect(req), Ok(EvidenceStatus::Verified));
            assert_eq!(value.satisfies(req), Ok(EvidenceDecision::Satisfied));
            if fido {
                let source = ClaimSource::SignedAuthenticatorFlag {
                    signer_key: value.proof.signer_key.clone(),
                    anchor_id: "hf107-cutoff".into(),
                };
                assert_eq!(
                    value.inspect(uv),
                    Ok(EvidenceStatus::ClaimedOnly { source })
                );
                assert_eq!(value.satisfies(uv), Ok(EvidenceDecision::Unsatisfied));
            }
            ledger
                .record_revocation(value, &signed.signature_hex)
                .unwrap();
        }
        let reopened = SqliteLedger::open_read_only(db).unwrap();
        let rows = reopened.list_stored_revocations().unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(value.ast, row.verified.ast);
        assert_eq!(value.proof, row.verified.proof);
        assert_eq!(row.signature_hex, signed.signature_hex);
        assert!(!row.verified.has_evidence_attachment());
        for inquiry in [req, uv] {
            assert_eq!(row.verified.inspect(inquiry), Ok(EvidenceStatus::Absent));
            assert_eq!(
                row.verified.satisfies(inquiry),
                Ok(EvidenceDecision::Unsatisfied)
            );
        }
    }

    fn read(db: &Path, file: &Path, signed: &SignedRevocation, fido: bool) {
        let (entry, id) = if fido {
            (FIDO_ENTRY, FIDO_ID)
        } else {
            (ED_ENTRY, ED_ID)
        };
        let expected = hf107_prepare_reader::PrepareRowExpect {
            anchor_id: &signed.anchor_id,
            assurance: &signed.assurance,
            actor_kind: &signed.actor_kind,
            signer_key: &signed.signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
            signature_hex: &signed.signature_hex,
            expected_entry_hash_hex: entry,
            expected_rev_id: id,
            cutoff_unix: T,
        };
        let report =
            hf107_prepare_reader::verify_candidate_db_with_prepare_apis(db, file, &expected);
        let (pre, at) = if fido {
            (
                "sha256:c87d70d484c512ac8818fe7c839521c99ca2dbd9b46b5535207c885b062ea27c",
                "sha256:801f7c4ee83c6efa6dcdd963e708737010c24f01af7b6f0a536a665ef644df1d",
            )
        } else {
            (
                "sha256:570faed7277ae0a58f2dcde98bfa7adb9b93446ac41d5140326f38812164b18b",
                "sha256:31f426540bd2ae12e347d70f330b74b755b4c183bdd467a13a15f80f943e2f4b",
            )
        };
        assert_eq!(report.pre_receipt_hash, pre);
        assert_eq!(report.at_receipt_hash, at);
        if let Some(output) = std::env::var_os("HF107_RECEIPT_OUT") {
            let content = serde_json::json!({
                "pre_receipt_json": report.pre_receipt_json,
                "pre_receipt_hash": report.pre_receipt_hash,
                "at_receipt_json": report.at_receipt_json,
                "at_receipt_hash": report.at_receipt_hash,
            });
            fs::write(output, serde_json::to_string_pretty(&content).unwrap()).unwrap();
        }
    }

    pub(super) fn case(db: &Path, file: &Path, new: bool) {
        let input: SignedMandate = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        let checked = verify_ed25519(&input).unwrap();
        let original: SignedMandate = serde_json::from_str(ED_GRANT).unwrap();
        let fido = input.signature_hex != original.signature_hex;
        let signed: SignedRevocation = if fido {
            assert_eq!(
                serde_json::to_value(&input).unwrap(),
                serde_json::to_value(grant()).unwrap()
            );
            revocation(T, T + 120, 5, 2)
        } else {
            assert_eq!(
                serde_json::to_value(&input).unwrap(),
                serde_json::to_value(original).unwrap()
            );
            serde_json::from_str(ED_REV).unwrap()
        };
        let attached = authenticate(&signed, fido);
        let owner = if fido {
            checked.ast.to()
        } else {
            checked.ast.from()
        };
        assert_eq!(attached.ast.by().key(), owner.key());
        assert_eq!(
            attached.ast.target(),
            &RevocationTarget::Mandate(checked.ast.mandate_id())
        );
        if new {
            write(db, &signed, &attached, fido);
        }
        read(db, file, &signed, fido);
    }

    pub(super) fn local_case(fido: bool) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grant.json");
        if fido {
            fs::write(&path, serde_json::to_vec_pretty(&grant()).unwrap()).unwrap();
        } else {
            fs::write(&path, ED_GRANT).unwrap();
        }
        case(&dir.path().join("fresh.sqlite"), &path, true);
    }
}

#[test]
fn hf107_write_and_read_row() {
    let Some(db) = std::env::var_os("HF107_NEW_DB") else {
        hf107_reverse::local_case(false);
        hf107_reverse::local_case(true);
        return;
    };
    let grant = std::env::var_os("HF107_SIGNED_GRANT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../handfest-anchors/tests/fixtures/hf107-v1-grant.json")
        });
    hf107_reverse::case(Path::new(&db), &grant, true);
}

#[test]
fn hf107_prepare_reads_candidate() {
    if let Some(db) = std::env::var_os("HF107_NEW_DB") {
        let grant = std::env::var_os("HF107_SIGNED_GRANT").unwrap();
        hf107_reverse::case(Path::new(&db), Path::new(&grant), false);
    } else {
        hf107_reverse::local_case(false);
        hf107_reverse::local_case(true);
    }
}

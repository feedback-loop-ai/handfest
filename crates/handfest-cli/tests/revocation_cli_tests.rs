//! End-to-end CLI tests for `handfest revoke`, `verify --revocation`, `check --revocation`, and `audit`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use handfest_anchors::{Ed25519Keypair, SignedRevocation};
use handfest_core::ast::MandateId;
use handfest_core::cnl::parse_mandate;
use handfest_core::revocation::parse_canonical_revocation;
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
            "--unpinned",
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

fn assert_verify(args: &[&str], refusal: Option<&str>) {
    let out = handfest_bin().arg("verify").args(args).output().unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    match refusal {
        None => assert!(out.status.success(), "{args:?}: {stderr}"),
        Some(text) => {
            assert!(!out.status.success(), "{args:?} must refuse");
            assert!(out.stdout.is_empty(), "{args:?} must not report success");
            assert_eq!(stderr, format!("error: {text}\n"));
        }
    }
}

#[test]
fn hf107_verify_refuses_parented_root_missing_input_and_bad_now() {
    let f = CliFixture::new();
    let (root, child) = (
        f.root_signed.to_str().unwrap(),
        f.child_signed.to_str().unwrap(),
    );
    assert_verify(&[root, child], None);
    // The child alone is authentically signed, yet cannot stand as the root of a chain.
    let parented = "root mandate must not declare a PARENT digest";
    assert_verify(&[child], Some(parented));
    let missing = f._dir.path().join("absent.json");
    let missing = missing.to_str().unwrap();
    let absent = format!("failed to read '{missing}': No such file or directory (os error 2)");
    assert_verify(&[missing], Some(&absent));
    assert_verify(
        &[root, child, "--now", "soon"],
        Some("invalid --now 'soon': expected RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ) or Unix seconds"),
    );
}

/// Without `--now` a supplied revocation is judged by the system clock, never skipped. The two
/// effective times lie decades or more on either side of any plausible clock.
#[test]
fn hf107_verify_judges_revocations_by_system_clock_without_now() {
    let f = CliFixture::new();
    for (effective, revoked) in [
        ("2001-01-01T00:00:00Z", true),
        ("9999-01-01T00:00:00Z", false),
    ] {
        let path = f._dir.path().join(format!("{revoked}.rev.json"));
        let path = path.to_str().unwrap();
        let out = handfest_bin()
            .args(["revoke", "--target-mandate", &f.root_id.to_string()])
            .args(["--key", f.alice_key_path.to_str().unwrap()])
            .args(["--effective", effective, "--out", path])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let signed: SignedRevocation = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let words = parse_canonical_revocation(&signed.canonical_words).unwrap();
        let refusal = format!(
            "mandate chain revoked: hop 0: mandate {} revoked by {}",
            f.root_id,
            words.revocation_id()
        );
        let args = [
            f.root_signed.to_str().unwrap(),
            f.child_signed.to_str().unwrap(),
            "--revocation",
            path,
        ];
        assert_verify(&args, revoked.then_some(refusal.as_str()));
    }
}

#[test]
fn hf107_check_refuses_bad_facts_and_missing_chain() {
    let f = CliFixture::new();
    let missing = f._dir.path().join("absent.json");
    let missing = missing.to_str().unwrap();
    let absent = format!("failed to read '{missing}': No such file or directory (os error 2)");
    let root = f.root_signed.to_str().unwrap();
    for (chain, facts, refusal) in [
        (root, "[]", "facts JSON must be a top-level object"),
        (missing, "{}", absent.as_str()),
    ] {
        let out = handfest_bin()
            .args(["check", "--unpinned", "--ledger"])
            .arg(f.ledger_path.to_str().unwrap())
            .args(["--chain", chain, "--facts", facts])
            .args(["--actor-key", &f.agent.key_id().to_string()])
            .args(["--action", "git.pr.merge", "--resource-kind", "repo"])
            .args(["--resource-id", "feedback-loop-ai/handfest"])
            .args(["--now", "2026-11-26T12:00:00Z"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(stderr, format!("error: {refusal}\n"));
        assert!(!f.ledger_path.exists(), "refused before opening the ledger");
    }
}

#[expect(
    dead_code,
    reason = "bounded workers run in the anchors, MCP and approver targets; the Cargo artifact resolver runs in the anchors, approver and CLI unit targets"
)]
#[path = "../../handfest-anchors/tests/verified_evidence/shared_fixtures.rs"]
mod shared_fixtures;

mod hf107_cli_int {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use handfest_anchors::{
        attach_revocation_evidence, authenticate_revocation_evidence, format_fido2_ed25519_key_id,
        revocation_signing_payload, verify_ed25519, verify_revocation_fido2_ed25519,
        DEFAULT_FIDO2_RP_ID,
    };
    use handfest_core::ast::ActorDecl;

    use handfest_core::evidence::{
        check_revocation_binding, AuthenticatedClaims, CheckedRevocationEnvelopeView, ClaimSource,
        ClaimedProperty, EnvelopeProofView, EvidenceBindingError, EvidenceDecision,
        EvidenceRequirement, EvidenceStatus,
    };
    use handfest_core::gate::VerifiedRevocation;
    use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
    use handfest_core::ActorKind;
    use handfest_ledger::{
        checkpoint_staged_paths, AnchoredLedger, CheckpointWitness, LedgerCheckpoint, LedgerError,
        ReceiptLedger, SqliteLedger, WitnessError, WitnessPolicy, WitnessProof,
    };

    use crate::shared_fixtures::build_fido2_assertion_hex;

    const T_CUTOFF: i64 = 1_795_543_200;

    fn kp(seed: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_secret_bytes([seed; 32])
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

    fn attach_claims_only_revocation(
        fido: &Ed25519Keypair,
        issuer: &Ed25519Keypair,
        r: &SignedRevocation,
        other: &SignedRevocation,
    ) -> VerifiedRevocation {
        use crate::shared_fixtures::{
            authenticate_issuer_statement, sign_issuer_statement, IssuerStatementPurpose,
        };
        let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
        let subject = ActorDecl::new(ActorKind::Human, "Alice", key, BTreeMap::new()).unwrap();
        let purpose = IssuerStatementPurpose::IdentityClaimed;
        let statement = sign_issuer_statement(
            issuer,
            &subject,
            purpose,
            &revocation_signing_payload(r),
            &r.signature_hex,
            r.valid_from,
            r.valid_until,
        );
        let verify_claim = |s: &SignedRevocation| {
            authenticate_issuer_statement(
                &statement,
                &issuer.key_id(),
                &subject,
                purpose,
                &revocation_signing_payload(s),
                &s.signature_hex,
            )
        };
        assert!(
            matches!(verify_claim(other), Err(handfest_anchors::AnchorError::InvalidSignature(m))
            if m=="fixture issuer assertion mismatch")
        );
        let tok = authenticate_revocation_evidence(r, |s| {
            let vf = verify_revocation_fido2_ed25519(s)?;
            let verified = verify_claim(s)?;
            assert_eq!(verified.subject, *vf.ast.by());
            assert_eq!(verified.purpose, purpose);
            let c = AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: verified.subject,
                    source: ClaimSource::AuthenticatedStatement {
                        issuer: verified.issuer,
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
        let attached = attach_revocation_evidence(r, tok).unwrap();
        let source = ClaimSource::AuthenticatedStatement {
            issuer: issuer.key_id(),
        };
        assert_eq!(
            attached.inspect(EvidenceRequirement::Identity),
            Ok(EvidenceStatus::ClaimedOnly { source })
        );
        assert_eq!(
            attached.satisfies(EvidenceRequirement::Identity),
            Ok(EvidenceDecision::Unsatisfied)
        );
        for req in [
            EvidenceRequirement::UserPresence,
            EvidenceRequirement::UserVerification,
        ] {
            assert_eq!(attached.inspect(req), Ok(EvidenceStatus::Absent));
            assert_eq!(attached.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
        }
        attached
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
        let va = attach_claims_only_revocation(fido, issuer, &ra, &rb);
        let vb = attach_claims_only_revocation(fido, issuer, &rb, &ra);
        ((ra, va), (rb, vb))
    }

    fn atomic_attempt(
        ledger: &mut SqliteLedger,
        vr: &VerifiedRevocation,
        sig_hex: &str,
    ) -> (Result<Option<[u8; 32]>, LedgerError>, usize, usize) {
        let pre = AtomicUsize::new(0);
        let post = AtomicUsize::new(0);
        let recorded = std::cell::Cell::new(None);
        let res = ledger.record_revocation_atomic(
            vr,
            sig_hex,
            |_| {
                pre.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            |(), inserted, _| {
                post.fetch_add(1, Ordering::SeqCst);
                recorded.set(inserted);
                Ok(None)
            },
            |(), _| Ok(()),
        );
        (
            res.map(|_| recorded.get()),
            pre.load(Ordering::SeqCst),
            post.load(Ordering::SeqCst),
        )
    }

    fn persisted(
        db: &Path,
    ) -> (
        Vec<handfest_ledger::StoredRevocation>,
        handfest_ledger::LedgerChainHashes,
    ) {
        let handle = SqliteLedger::open_read_only(db).unwrap();
        (
            handle.list_stored_revocations().unwrap(),
            handle.verified_chain_hashes().unwrap(),
        )
    }

    fn assert_refused(
        db: &Path,
        value: &VerifiedRevocation,
        signature: &str,
        detail: Option<&str>,
    ) {
        use std::error::Error;
        let before = persisted(db);
        let (result, pre, post) =
            atomic_attempt(&mut SqliteLedger::open(db).unwrap(), value, signature);
        let error = result.unwrap_err();
        assert_eq!((pre, post), (1, 0));
        match detail {
            Some(m) => {
                assert!(
                    matches!(&error,LedgerError::Integrity(actual) if actual==m),
                    "{error:?}"
                );
                assert_eq!(error.to_string(), format!("ledger integrity error: {m}"));
            }
            None => {
                assert!(matches!(
                    error,
                    LedgerError::RevocationEvidenceBindingMismatch
                ));
                assert_eq!(
                    error.to_string(),
                    "ledger integrity error: revocation evidence binding mismatch"
                );
            }
        }
        assert!(error.source().is_none());
        assert_eq!(persisted(db), before);
    }

    /// A witness that is never asked: the mismatch is found before anything is staged.
    struct UncalledWitness;

    impl CheckpointWitness for UncalledWitness {
        fn witness_kind(&self) -> &'static str {
            "mock"
        }

        fn anchor(&self, _: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
            panic!("a mismatched revocation reached the witness");
        }

        fn verify(&self, _: &LedgerCheckpoint, _: &WitnessProof) -> Result<(), WitnessError> {
            Ok(())
        }
    }

    fn assert_witnessed_mismatch(db: &Path, value: &VerifiedRevocation, signature: &str) {
        let dir = db.parent().unwrap();
        // Only a ledger without a revocation is strictly covered by no log.
        let fresh = dir.join("witnessed.sqlite");
        let log = dir.join("witnessed.jsonl");
        let ledger = SqliteLedger::open(&fresh).unwrap();
        let before = persisted(&fresh);
        let policy = WitnessPolicy::SyncStrict;
        let mut writer =
            AnchoredLedger::with_checkpoint_file(ledger, UncalledWitness, policy, &log).unwrap();
        assert!(matches!(
            writer.record_revocation(value, signature),
            Err(LedgerError::RevocationEvidenceBindingMismatch)
        ));
        assert_eq!(persisted(&fresh), before);
        let staged = checkpoint_staged_paths(&log);
        assert!(!log.exists() && !staged.pending.exists() && !staged.committed.exists());
    }

    fn matched(db: &Path, v: &VerifiedRevocation, sig: &str, retry: bool) {
        let before = persisted(db);
        let (result, pre, post) = atomic_attempt(&mut SqliteLedger::open(db).unwrap(), v, sig);
        let callback = result.unwrap();
        assert_eq!((pre, post), (1, 1));
        let (rows, hashes) = persisted(db);
        assert_eq!(rows.len(), 1);
        assert_eq!(hashes.revocation_hashes.len(), 1);
        if retry {
            assert_eq!(callback, None);
            assert_eq!((&rows, &hashes), (&before.0, &before.1));
        } else {
            assert_eq!(callback, Some(hashes.revocation_hashes[0]));
            assert!(before.0.is_empty() && before.1.revocation_hashes.is_empty());
        }
        let row = &rows[0];
        assert_eq!(row.signature_hex, sig);
        assert_eq!(row.verified.ast, v.ast);
        assert_eq!(row.verified.proof, v.proof);
        assert!(!row.verified.has_evidence_attachment());
        let words = render_canonical_revocation(&row.verified.ast);
        let view = CheckedRevocationEnvelopeView::new(
            &words,
            EnvelopeProofView::from_proof(&v.proof),
            sig,
        )
        .unwrap();
        assert_eq!(
            check_revocation_binding(&view, &row.verified),
            Err(EvidenceBindingError::Unattached)
        );
    }

    fn exercise_authenticated_pair(
        ra: &SignedRevocation,
        va: &VerifiedRevocation,
        rb: &SignedRevocation,
        vb: &VerifiedRevocation,
        alt_ast: RevocationAst,
    ) {
        for (r, value, other, peer) in [(ra, va, rb, vb), (rb, vb, ra, va)] {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("auth_writes.sqlite");
            drop(SqliteLedger::open(&db).unwrap());
            let view = CheckedRevocationEnvelopeView::new(
                &r.canonical_words,
                EnvelopeProofView::from_proof(&value.proof),
                &r.signature_hex,
            )
            .unwrap();
            assert_eq!(check_revocation_binding(&view, value), Ok(()));
            assert_eq!(
                check_revocation_binding(&view, peer),
                Err(EvidenceBindingError::WrongEnvelope)
            );
            let mut proof = value.clone();
            proof.proof.valid_from += 1;
            let mut act = value.clone();
            act.ast = alt_ast.clone();
            let mut bad = value.clone();
            bad.proof.anchor_id.clear();
            let malformed =
                "invalid revocation: invalid revocation proof shape: anchor_id must not be empty";
            let bad_hex = "invalid revocation signature_hex: expected non-empty even lowercase hex";
            for retry in [false, true] {
                assert_refused(&db, value, &other.signature_hex, None);
                assert_witnessed_mismatch(&db, value, &other.signature_hex);
                assert_refused(&db, peer, &r.signature_hex, None);
                assert_refused(&db, &act, &r.signature_hex, None);
                assert_refused(&db, &proof, &r.signature_hex, None);
                assert_refused(&db, &bad, &r.signature_hex, Some(malformed));
                assert_refused(&db, value, "0G", Some(bad_hex));
                assert_refused(&db, &bad, "0G", Some(malformed));
                assert_refused(&db, value, "0G", Some(bad_hex));
                matched(&db, value, &r.signature_hex, retry);
            }
            let conflict = format!(
                "revocation {} already recorded with conflicting envelope metadata",
                value.ast.revocation_id()
            );
            assert_refused(&db, peer, &other.signature_hex, Some(&conflict));
        }
    }

    #[test]
    fn hf107_authenticated_writes_fido2_and_claims_only() {
        let (fido, issuer) = (kp(0x41), kp(0x55));
        let target = MandateId::sha256(b"m-auth-write");
        let ra = make_fido_rev(&fido, target, "fido", 0x01, 1, T_CUTOFF - 60, T_CUTOFF + 60);
        let rb = make_fido_rev(&fido, target, "fido", 0x05, 2, T_CUTOFF - 60, T_CUTOFF + 60);
        let va = verify_revocation_fido2_ed25519(&ra).unwrap();
        let vb = verify_revocation_fido2_ed25519(&rb).unwrap();
        for v in [&va, &vb] {
            assert_eq!(
                v.inspect(EvidenceRequirement::UserPresence),
                Ok(EvidenceStatus::Verified)
            );
            assert_eq!(
                v.satisfies(EvidenceRequirement::UserPresence),
                Ok(EvidenceDecision::Satisfied)
            );
        }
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

    fn frozen(name: &str, generated: Vec<u8>) -> Vec<u8> {
        let Some(dir) = std::env::var_os("HF107_CUTOFF_DIR") else {
            return generated;
        };
        let raw = fs::read(Path::new(&dir).join(format!("{name}.json"))).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&raw).unwrap(),
            serde_json::from_slice::<Value>(&generated).unwrap(),
            "{name}"
        );
        raw
    }

    fn assert_ruling(
        grant: &Path,
        file: Option<&Path>,
        db: Option<&Path>,
        now: i64,
        revoked: bool,
    ) {
        const TARGET: &str =
            "sha256:9f6dd4f4e5d852930f26bbe4e3d3d16c2c7907a3d1b3757b35ec34e57d7cdc93";
        const ID: &str = "sha256:18a2ac6c0506599c3d86433830bf73f1e614af3dc338639da23b424d7d557e73";
        let mut cmd = handfest_bin();
        cmd.arg("verify")
            .arg(grant)
            .arg("--now")
            .arg(now.to_string());
        if let Some(rev) = file {
            cmd.arg("--revocation").arg(rev);
        }
        if let Some(ledger) = db {
            cmd.arg("--ledger").arg(ledger);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(i32::from(revoked)), "{cmd:?}");
        if revoked {
            assert!(out.stdout.is_empty());
            let expected =
                format!("error: mandate chain revoked: hop 0: mandate {TARGET} revoked by {ID}\n");
            assert_eq!(out.stderr, expected.as_bytes());
        } else {
            assert!(out.stderr.is_empty());
            let expected=format!("{{\n  \"chain_ids\": [\n    \"{TARGET}\"\n  ],\n  \"hops\": 1,\n  \"status\": \"verified\"\n}}\n");
            assert_eq!(out.stdout, expected.as_bytes());
        }
    }

    fn run_cutoffs_slice(indices: &[usize], check_empty: bool) {
        use super::shared_fixtures::cutoffs::{cases, signed, T};
        let dir = tempfile::tempdir().unwrap();
        let g = super::hf107_reverse::grant();
        let grant = dir.path().join("grant.json");
        fs::write(
            &grant,
            frozen("fido2-grant", serde_json::to_vec_pretty(&g).unwrap()),
        )
        .unwrap();
        let verified_grant = verify_ed25519(&g).unwrap();
        if check_empty {
            for at in [89, 90, 91, 95, 105, 119] {
                assert_ruling(&grant, None, None, T + at, false);
            }
        }
        let all = cases();
        for &idx in indices {
            let pair = &all[idx];
            let file = dir.path().join(format!("{}.json", pair.name));
            let db = dir.path().join(format!("{}.sqlite", pair.name));
            for (name, fields) in [("file", pair.file), ("ledger", pair.ledger)] {
                let frame = frozen(
                    &format!("{}-{name}", pair.name),
                    serde_json::to_vec_pretty(&signed(fields)).unwrap(),
                );
                let rev: SignedRevocation = serde_json::from_slice(&frame).unwrap();
                let verified = verify_revocation_fido2_ed25519(&rev).unwrap();
                assert_eq!(verified.ast.by().key(), verified_grant.ast.to().key());
                assert_eq!(
                    verified.ast.target(),
                    &RevocationTarget::Mandate(verified_grant.ast.mandate_id())
                );
                if name == "file" {
                    fs::write(&file, frame).unwrap();
                } else {
                    let mut ledger = SqliteLedger::open(&db).unwrap();
                    ledger
                        .record_revocation(&verified, &rev.signature_hex)
                        .unwrap();
                    let hashes = ledger.verified_chain_hashes().unwrap();
                    assert_eq!(hashes.revocation_hashes.len(), 1);
                    assert_eq!(hex::encode(hashes.revocation_hashes[0]), pair.entry);
                }
            }
            // Together, the earliest cutoff decides, whichever source holds it.
            let earliest = pair.file.0.min(pair.ledger.0);
            for &at in pair.times {
                assert_ruling(&grant, Some(&file), None, T + at, at >= pair.file.0);
                assert_ruling(&grant, None, Some(&db), T + at, at >= pair.ledger.0);
                assert_ruling(&grant, Some(&file), Some(&db), T + at, at >= earliest);
            }
        }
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
        verify_ed25519, verify_revocation_ed25519, verify_revocation_fido2_ed25519, SignedMandate,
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

    use super::shared_fixtures::cutoffs::revocation;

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

mod duplicate_cutoffs {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use handfest_anchors::{revocation_signing_payload, verify_revocation, AnchorError};
    use handfest_core::ast::parse_rfc3339_utc;
    use handfest_core::gate::{ProofShapeError, RevocationProofError, RevocationSnapshot};
    use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
    use handfest_ledger::SqliteLedger;
    use std::process::Output;

    const GAP: &str = "10:10:00";
    const BEFORE: &str = "10:04:59";

    struct Inputs {
        f: CliFixture,
        proofs: [SignedRevocation; 2],
        paths: [PathBuf; 2],
        reason: String,
    }

    impl Inputs {
        fn new(by_key: bool) -> Self {
            let f = CliFixture::new();
            let alice = Ed25519Keypair::from_secret_bytes([0x11; 32]);
            let target = if by_key {
                format!("key {}", alice.key_id())
            } else {
                format!("mandate {}", f.root_id)
            };
            let words=format!("HANDFEST REVOKE v1\nBY human \"Alice\" (key: {})\nTARGET {target}\nEFFECTIVE 2026-11-26T10:00:00Z\n",alice.key_id());
            let start = parse_rfc3339_utc("2026-11-26T10:00:00Z").unwrap();
            let proofs = [(300, 480), (900, 1500)].map(|(from, to)| {
                alice
                    .sign_revocation(&words, "ed25519", start + from, start + to)
                    .unwrap()
            });
            let paths = [0, 1].map(|i| {
                let path = f._dir.path().join(format!("proof-{i}.json"));
                fs::write(&path, serde_json::to_vec(&proofs[i]).unwrap()).unwrap();
                path
            });
            let id = verify_revocation(&proofs[0]).unwrap().ast.revocation_id();
            let reason = format!("hop 0: {target} revoked by {id}");
            Self {
                f,
                proofs,
                paths,
                reason,
            }
        }

        fn db(&self, which: Option<usize>) -> tempfile::TempDir {
            let temp = tempfile::tempdir().unwrap();
            let mut db = SqliteLedger::open(temp.path().join("test.db")).unwrap();
            if let Some(i) = which {
                let proof = &self.proofs[i];
                db.record_revocation(&verify_revocation(proof).unwrap(), &proof.signature_hex)
                    .unwrap();
            }
            temp
        }

        fn run(&self, mode: &str, db: &Path, time: &str, files: &[&Path]) -> Output {
            let mut cmd = handfest_bin();
            cmd.arg(mode);
            if mode == "check" {
                cmd.args([
                    "--unpinned",
                    "--actor-key",
                    &self.f.agent.key_id().to_string(),
                    "--action",
                    "git.pr.merge",
                    "--resource-kind",
                    "repo",
                    "--resource-id",
                    "feedback-loop-ai/handfest",
                    "--chain",
                ]);
            }
            cmd.arg(&self.f.root_signed)
                .arg(&self.f.child_signed)
                .arg("--ledger")
                .arg(db)
                .arg("--now")
                .arg(format!("2026-11-26T{time}Z"));
            for path in files {
                cmd.arg("--revocation").arg(path);
            }
            cmd.output().unwrap()
        }

        fn assert_ruling(&self, db: &Path, time: &str, files: &[&Path], deny: bool) {
            let verify = self.run("verify", db, time, files);
            let check = self.run("check", db, time, files);
            for out in [&verify, &check] {
                assert_eq!(out.status.code(), Some(i32::from(deny)), "{out:?}");
            }
            let decision: Value =
                serde_json::from_slice(&check.stdout).unwrap_or_else(|_| panic!("{check:?}"));
            if deny {
                assert!(verify.stdout.is_empty());
                assert_eq!(
                    String::from_utf8(verify.stderr).unwrap().trim(),
                    format!("error: mandate chain revoked: {}", self.reason)
                );
                assert_eq!(decision["verdict"], "deny");
                assert_eq!(decision["reason"], self.reason);
            } else {
                let result: Value = serde_json::from_slice(&verify.stdout).unwrap();
                assert_eq!(result["status"], "verified");
                assert_eq!(result["hops"], 2);
                assert_eq!(decision["verdict"], "permit");
            }
        }

        fn assert_failure(&self, mode: &str, db: &Path, files: &[&Path], diagnostic: &str) {
            let before = fs::read(db).unwrap();
            let out = self.run(mode, db, GAP, files);
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            assert!(out.stdout.is_empty(), "{out:?}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(diagnostic),
                "{out:?}"
            );
            assert!(
                before == fs::read(db).unwrap(),
                "rejection changed the ledger"
            );
        }
    }

    #[test]
    fn verify_and_check_agree_for_each_target_file_order_and_storage_assignment() {
        for (case, code) in [
            (Inputs::new(false), RefusalCode::RevokedMandate),
            (Inputs::new(true), RefusalCode::RevokedKey),
        ] {
            for (first, persist) in [(0, false), (1, false), (0, true), (1, true)] {
                let mut files = vec![case.paths[1 - first].as_path()];
                if !persist {
                    files.insert(0, &case.paths[first]);
                }
                for time in [BEFORE, "10:05:00", "10:08:00", GAP, "10:15:00"] {
                    let dir = case.db(persist.then_some(first));
                    case.assert_ruling(&dir.path().join("test.db"), time, &files, time != BEFORE);
                }
                let rewind_dir = case.db(persist.then_some(first));
                let rewind_db = rewind_dir.path().join("test.db");
                case.assert_ruling(&rewind_db, "10:25:00", &files, true);
                let receipts = SqliteLedger::open_read_only(&rewind_db)
                    .unwrap()
                    .list_receipts()
                    .unwrap();
                assert_eq!(receipts.len(), 1);
                let receipt = receipts[0].receipt().as_v2().expect("a v2 record");
                assert_eq!(receipt.verdict(), VerdictV2::Deny(code));
                assert_eq!(receipts[0].reason(), Some(case.reason.as_str()));
                assert_eq!(ReceiptV2::decode(&receipt.encode()).as_ref(), Ok(receipt));
                case.assert_ruling(&rewind_db, BEFORE, &files, false);
                assert_eq!(
                    SqliteLedger::open_read_only(&rewind_db)
                        .unwrap()
                        .verify_integrity()
                        .unwrap(),
                    2
                );
            }
        }
    }

    #[test]
    fn restarting_does_not_promote_the_transient_file() {
        for case in [Inputs::new(false), Inputs::new(true)] {
            for first in [0, 1] {
                let dir = case.db(Some(first));
                let db = dir.path().join("test.db");
                for _ in 0..2 {
                    case.assert_ruling(&db, GAP, &[&case.paths[1 - first]], true);
                }
                case.assert_ruling(&db, GAP, &[], first == 0);
                let stored = SqliteLedger::open_read_only(&db)
                    .unwrap()
                    .list_stored_revocations()
                    .unwrap();
                assert_eq!(stored.len(), 1);
                assert_eq!(
                    stored[0].verified,
                    verify_revocation(&case.proofs[first]).unwrap()
                );
                assert_eq!(stored[0].signature_hex, case.proofs[first].signature_hex);
                let audit = handfest_bin()
                    .args(["audit", "--ledger"])
                    .arg(&db)
                    .output()
                    .unwrap();
                assert!(audit.status.success(), "{audit:?}");
                let report: Value = serde_json::from_slice(&audit.stdout).unwrap();
                assert_eq!(report["status"], "ok");
                assert_eq!(report["verified_receipts"], 3);
            }
        }
    }

    fn resign(proof: &mut SignedRevocation, byte: u8) {
        let key = SigningKey::from_bytes(&[byte; 32]);
        let payload = revocation_signing_payload(proof);
        let sig = key.sign(&payload);
        key.verifying_key().verify_strict(&payload, &sig).unwrap();
        proof.signature_hex = hex::encode(sig.to_bytes());
    }

    #[test]
    fn same_id_does_not_skip_signature_binding_or_window_validation() {
        let case = Inputs::new(false);
        let [mut invalid, mut empty, mut wrong] = std::array::from_fn(|_| case.proofs[1].clone());
        invalid.signature_hex = "00".repeat(64);
        assert!(matches!(
            verify_revocation(&invalid),
            Err(AnchorError::InvalidSignature(_))
        ));
        empty.valid_until = empty.valid_from;
        resign(&mut empty, 0x11);
        let authenticated = verify_revocation(&empty).unwrap();
        assert_eq!(
            RevocationSnapshot::new().insert(authenticated).unwrap_err(),
            RevocationProofError::ProofShape(ProofShapeError::InvertedValidityWindow {
                valid_from: empty.valid_from,
                valid_until: empty.valid_until
            })
        );
        wrong.signer_key = Ed25519Keypair::from_secret_bytes([0x44; 32])
            .key_id()
            .to_string();
        resign(&mut wrong, 0x44);
        assert!(
            matches!(verify_revocation(&wrong),Err(AnchorError::SignerMismatch{expected,actual}) if expected==invalid.signer_key && actual==wrong.signer_key)
        );
        let dir = case.db(None);
        let db = dir.path().join("test.db");
        let bad = dir.path().join("bad.json");
        for proof in [invalid, empty, wrong] {
            fs::write(&bad, serde_json::to_vec(&proof).unwrap()).unwrap();
            let kind = if proof.valid_from == proof.valid_until {
                "invalid revocation proof in"
            } else {
                "revocation signature verification failed for"
            };
            let expected = format!("{kind} '{}'", bad.display());
            for files in [[&bad, &case.paths[0]], [&case.paths[0], &bad]] {
                for mode in ["verify", "check"] {
                    case.assert_failure(mode, &db, &[files[0], files[1]], &expected);
                }
            }
        }
        assert_eq!(
            SqliteLedger::open_read_only(&db)
                .unwrap()
                .verify_integrity()
                .unwrap(),
            0
        );
    }

    #[test]
    fn valid_file_cannot_hide_corrupt_history_or_unauthenticated_stored_signature() {
        let case = Inputs::new(false);
        let dir = case.db(Some(1));
        let db = dir.path().join("test.db");
        let files = [case.paths[0].as_path()];
        let original = fs::read(&db).unwrap();
        let sig = case.proofs[1].signature_hex.as_bytes();
        let offsets: Vec<_> = original
            .windows(sig.len())
            .enumerate()
            .filter(|(_, bytes)| *bytes == sig)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(offsets.len(), 1);
        let mut damaged = original.clone();
        let byte = &mut damaged[offsets[0]];
        *byte = if *byte == b'0' { b'1' } else { b'0' };
        fs::write(&db, damaged).unwrap();
        for mode in ["verify", "check"] {
            case.assert_failure(mode, &db, &files, "revocation seq 1: entry_hash mismatch");
        }
        fs::write(&db, original).unwrap();
        assert_eq!(
            SqliteLedger::open_read_only(&db)
                .unwrap()
                .verify_integrity()
                .unwrap(),
            0
        );

        let other = case.db(None);
        let db = other.path().join("test.db");
        let verified = verify_revocation(&case.proofs[1]).unwrap();
        let mut ledger = SqliteLedger::open_existing(&db).unwrap();
        let id = ledger
            .record_revocation(&verified, &"00".repeat(64))
            .unwrap();
        assert_eq!(ledger.verify_integrity().unwrap(), 0);
        drop(ledger);
        case.assert_failure(
            "verify",
            &db,
            &files,
            &format!("stored revocation {id} failed cryptographic verification"),
        );
    }
}

#[test]
fn cli_revoke_refuses_absent_ledger_and_sidecar_out_paths_before_any_write() {
    let f = CliFixture::new();
    let ledger = f.ledger_path.to_str().unwrap();
    for suffix in ["", ".checkpoints.jsonl", "-wal", "-shm", "-journal"] {
        // An absent file has no inode to compare, so only the path comparison can refuse it early.
        let forbidden = format!("{ledger}{suffix}");
        assert!(!Path::new(&forbidden).exists());
        let refused = handfest_bin()
            .args(["revoke", "--mandate", f.root_signed.to_str().unwrap()])
            .args(["--key", f.alice_key_path.to_str().unwrap()])
            .args(["--effective", "2026-11-26T14:00:00Z"])
            .args(["--ledger", ledger, "--out", &forbidden])
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(
            String::from_utf8(refused.stderr).unwrap(),
            format!(
                "error: --out '{forbidden}' must not point to --ledger '{ledger}' or its sidecar files\n"
            )
        );
        assert!(!Path::new(&forbidden).exists(), "created '{forbidden}'");
        assert!(!f.ledger_path.exists(), "'{suffix}' touched the ledger");
    }
}

/// Runs `revoke` with `--out` and requires that it writes nothing, neither there nor to the ledger.
#[cfg(unix)]
#[track_caller]
fn assert_out_refused(f: &CliFixture, ledger: &Path, out: &Path, text: &str) {
    let before = fs::read(ledger).unwrap();
    let held = fs::read(out).ok();
    let refused = handfest_bin()
        .args(["revoke", "--mandate", f.root_signed.to_str().unwrap()])
        .args(["--key", f.alice_key_path.to_str().unwrap()])
        .args(["--effective", "2026-11-26T14:00:00Z"])
        .arg("--ledger")
        .arg(ledger)
        .arg("--out")
        .arg(out)
        .output()
        .unwrap();
    let message = String::from_utf8(refused.stderr).unwrap();
    assert_eq!(
        refused.status.code(),
        Some(1),
        "{}: {message}",
        out.display()
    );
    assert!(refused.stdout.is_empty());
    assert!(message.contains(text), "{}: {message}", out.display());
    assert_eq!(fs::read(out).ok(), held, "{}", out.display());
    assert_eq!(fs::read(ledger).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn revoke_out_refuses_staged_checkpoint() {
    use std::os::unix::fs::symlink;

    let f = CliFixture::new();
    drop(handfest_ledger::SqliteLedger::open(&f.ledger_path).unwrap());
    let linked_ledger = f._dir.path().join("linked.sqlite");
    symlink(&f.ledger_path, &linked_ledger).unwrap();
    let log = handfest_ledger::default_checkpoint_sidecar_path(&f.ledger_path);
    let staged = handfest_ledger::checkpoint_staged_paths(&log);
    let hashed = |prefix: &Path| PathBuf::from(format!("{}{}", prefix.display(), "a".repeat(64)));
    let refusal = "must not point to --ledger";
    for (at, name) in [
        staged.pending,
        staged.committed,
        staged.copying,
        hashed(&staged.published_prefix),
        hashed(&staged.set_aside_prefix),
    ]
    .iter()
    .enumerate()
    {
        for ledger in [&f.ledger_path, &linked_ledger] {
            assert_out_refused(&f, ledger, name, refusal);
            assert!(!name.exists());
        }
        fs::write(name, b"held").unwrap();
        let soft = f._dir.path().join(format!("soft-{at}"));
        let hard = f._dir.path().join(format!("hard-{at}"));
        symlink(name, &soft).unwrap();
        fs::hard_link(name, &hard).unwrap();
        for ledger in [&f.ledger_path, &linked_ledger] {
            for out in [name, &soft, &hard] {
                assert_out_refused(&f, ledger, out, refusal);
            }
        }
        for path in [name, &soft, &hard] {
            fs::remove_file(path).unwrap();
        }
    }
}

#[cfg(unix)]
#[test]
fn revoke_out_refuses_a_log_directory_that_cannot_be_listed() {
    use std::os::unix::fs::PermissionsExt;

    let f = CliFixture::new();
    let folder = f._dir.path().join("unlistable");
    fs::create_dir(&folder).unwrap();
    let ledger = folder.join("ledger.sqlite");
    drop(handfest_ledger::SqliteLedger::open(&ledger).unwrap());
    let mode = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o300);
    fs::read_dir(&folder).expect_err("run as a user that the mode binds");
    let out = f._dir.path().join("out.json");
    assert_out_refused(&f, &ledger, &out, "list");
    mode(0o700);
    assert!(!out.exists());
}

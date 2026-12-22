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
mod duplicate_cutoffs {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use handfest_anchors::{revocation_signing_payload, verify_revocation, AnchorError};
    use handfest_core::ast::parse_rfc3339_utc;
    use handfest_core::gate::{ProofShapeError, RevocationProofError, RevocationSnapshot};
    use handfest_core::Verdict;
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
        for case in [Inputs::new(false), Inputs::new(true)] {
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
                assert_eq!(
                    receipts[0].verdict,
                    Verdict::Deny {
                        reason: case.reason.clone(),
                    }
                );
                assert!(receipts[0].verify_hash());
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

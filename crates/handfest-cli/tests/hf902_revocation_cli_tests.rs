//! HF-902: actor-kind text given to `handfest revoke --by-kind`, and stored records that
//! `handfest verify --ledger` rebuilds into signed envelopes and verifies again.
//!
//! Keys and ledgers are disposable. The two helpers repeat those of `revocation_cli_tests.rs`, so
//! that no existing test file changes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_anchors::{
    verify_revocation, AnchorError, Ed25519Keypair, SignedMandate, SignedRevocation,
};
use handfest_core::evidence::{EvidenceRequirement, EvidenceStatus};
use handfest_ledger::SqliteLedger;

const VALID_FROM: i64 = 1_795_600_000;
const NOW: &str = "1795650000";
const VALID_UNTIL: i64 = 1_795_700_000;

const ACTOR_KINDS: [&str; 4] = ["human", "org", "agent", "service"];

fn handfest_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_handfest"))
}

fn write_keypair(dir: &Path, seed: u8) -> (Ed25519Keypair, PathBuf) {
    let keypair = Ed25519Keypair::from_secret_bytes([seed; 32]);
    let path = dir.join("signer.key.json");
    let json = serde_json::to_string_pretty(&keypair.to_key_file()).unwrap();
    fs::write(&path, json).unwrap();
    (keypair, path)
}

/// A key that signs and grants nothing in these tests.
fn unrelated_key() -> String {
    Ed25519Keypair::from_secret_bytes([0x7f; 32])
        .key_id()
        .to_string()
}

fn revoke_by_kind(key: &Path, by_kind: &str) -> Command {
    let mut command = handfest_bin();
    command
        .args(["revoke", "--target-key", &unrelated_key()])
        .args(["--effective", "2026-11-26T12:00:00Z"])
        .args(["--by-name", "Signer", "--by-kind", by_kind, "--key"])
        .arg(key);
    command
}

#[test]
fn hf902_by_kind_accepts_canonical_actor_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let (signer, key) = write_keypair(dir.path(), 0x71);
    for kind in ACTOR_KINDS {
        let out = revoke_by_kind(&key, kind).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let signed: SignedRevocation = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(signed.actor_kind, kind);
        assert_eq!(
            signed.canonical_words.lines().nth(1).unwrap(),
            format!("BY {kind} \"Signer\" (key: {})", signer.key_id())
        );
        verify_revocation(&signed).unwrap();
    }
}

#[test]
fn hf902_by_kind_refuses_noncanonical_actor_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let (_, key) = write_keypair(dir.path(), 0x71);
    let file = dir.path().join("revocation.json");
    let ledger = dir.path().join("ledger.sqlite");
    // A process argument cannot hold a NUL, so that case is left to the library boundaries.
    for raw in [
        "",
        "Human",
        "HUMAN",
        " human",
        "human ",
        "human\n",
        "hu-man",
        "huma",
        "hum\u{0430}n",
        "local_key",
    ] {
        let mut command = revoke_by_kind(&key, raw);
        command.arg("--out").arg(&file).arg("--ledger").arg(&ledger);
        let out = command.output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{raw:?} {out:?}");
        assert!(out.stdout.is_empty(), "{raw:?} {out:?}");
        assert_eq!(
            String::from_utf8(out.stderr).unwrap(),
            format!("error: invalid --by-kind: unknown actor kind '{raw}'\n")
        );
        assert!(!file.exists() && !ledger.exists(), "{raw:?}");
    }
    // The same command with a canonical kind does write both.
    let mut command = revoke_by_kind(&key, "human");
    command.arg("--out").arg(&file).arg("--ledger").arg(&ledger);
    assert_eq!(command.output().unwrap().status.code(), Some(0));
    assert!(file.exists() && ledger.exists());
}

/// A valid grant that none of the stored revocations touches.
fn write_grant(dir: &Path) -> PathBuf {
    let grantor = Ed25519Keypair::from_secret_bytes([0x72; 32]);
    let bot = Ed25519Keypair::from_secret_bytes([0x73; 32]);
    let words = format!(
        "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n",
        grantor.key_id(),
        bot.key_id()
    );
    let signed: SignedMandate = grantor
        .sign_mandate(&words, "hf902", VALID_FROM, VALID_UNTIL)
        .unwrap();
    let path = dir.join("grant.json");
    fs::write(&path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();
    path
}

fn verify_with_ledger(grant: &Path, ledger: &Path) -> Output {
    handfest_bin()
        .arg("verify")
        .arg(grant)
        .args(["--now", NOW, "--ledger"])
        .arg(ledger)
        .output()
        .unwrap()
}

fn assert_verified(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "verified");
}

fn record(ledger: &Path, signed: &SignedRevocation) {
    let verified = verify_revocation(signed).unwrap();
    SqliteLedger::open(ledger)
        .unwrap()
        .record_revocation(&verified, &signed.signature_hex)
        .unwrap();
}

#[test]
fn hf902_stored_records_verify_through_binary() {
    let dir = tempfile::tempdir().unwrap();
    let grant = write_grant(dir.path());
    let together = dir.path().join("all.sqlite");
    let signer = Ed25519Keypair::from_secret_bytes([0x74; 32]);
    for kind in ACTOR_KINDS {
        let words = format!(
            "HANDFEST REVOKE v1\nBY {kind} \"Signer\" (key: {})\nTARGET key {}\nEFFECTIVE 2026-11-26T12:00:00Z\n",
            signer.key_id(),
            unrelated_key()
        );
        let signed = signer
            .sign_revocation(&words, "hf902", VALID_FROM, VALID_UNTIL)
            .unwrap();
        let alone = dir.path().join(format!("{kind}.sqlite"));
        record(&alone, &signed);
        assert_verified(&verify_with_ledger(&grant, &alone));
        record(&together, &signed);
    }
    let stored = SqliteLedger::open_read_only(&together)
        .unwrap()
        .list_stored_revocations()
        .unwrap();
    assert_eq!(stored.len(), 4);
    assert_verified(&verify_with_ledger(&grant, &together));
}

/// Whole diagnostic of `verify` for a refusal that quotes a line feed. The text is not shown
/// (HF-201). The code still names the failed verification, and for a grant its hop.
fn suppressed(grant: bool) -> String {
    let (code, hop) = if grant {
        ("signature_verification_failed", ",\"hop\":0")
    } else {
        ("revocation_verification_failed", "")
    };
    format!("{{\"code\":\"{code}\",\"message\":\"Unsafe diagnostic suppressed\"{hop}}}\n")
}

/// `handfest verify` hands the text of both files to the verifiers as it stands.
#[test]
fn hf902_verify_refuses_noncanonical_text_in_files() {
    let dir = tempfile::tempdir().unwrap();
    let grant = write_grant(dir.path());
    let signer = Ed25519Keypair::from_secret_bytes([0x74; 32]);
    let words = format!(
        "HANDFEST REVOKE v1\nBY human \"Signer\" (key: {})\nTARGET key {}\nEFFECTIVE 2026-11-26T12:00:00Z\n",
        signer.key_id(),
        unrelated_key()
    );
    let signed = signer
        .sign_revocation(&words, "hf902", VALID_FROM, VALID_UNTIL)
        .unwrap();
    let revocation = dir.path().join("revocation.json");
    fs::write(&revocation, serde_json::to_vec(&signed).unwrap()).unwrap();
    let verify = |grant: &Path, revocation: &Path| {
        let mut command = handfest_bin();
        command.arg("verify").arg(grant).args(["--now", NOW]);
        command.arg("--revocation").arg(revocation);
        command.output().unwrap()
    };
    assert_verified(&verify(&grant, &revocation));

    let edited = dir.path().join("edited.json");
    for source in [&grant, &revocation] {
        let valid: serde_json::Value = serde_json::from_slice(&fs::read(source).unwrap()).unwrap();
        for field in ["actor_kind", "assurance", "signature_hex"] {
            let text = valid[field].as_str().unwrap();
            let length = text.len() + 1;
            for value in [format!(" {text}"), format!("{text}\n"), text.to_uppercase()] {
                let mut envelope = valid.clone();
                envelope[field] = value.clone().into();
                fs::write(&edited, serde_json::to_vec(&envelope).unwrap()).unwrap();
                let out = if source == &grant {
                    verify(&edited, &revocation)
                } else {
                    verify(&grant, &edited)
                };
                assert_eq!(out.status.code(), Some(1), "{value:?} {out:?}");
                assert!(out.stdout.is_empty(), "{value:?} {out:?}");
                let refusal = match field {
                    "actor_kind" => format!("unknown actor kind '{value}'"),
                    "assurance" => format!("unknown assurance level '{value}'"),
                    _ if value.len() == length => {
                        format!("expected 128 lowercase hex chars, got {length}")
                    }
                    _ => "expected lowercase hexadecimal digits only".to_string(),
                };
                let stderr = String::from_utf8(out.stderr).unwrap();
                if refusal.contains('\n') {
                    assert_eq!(stderr, suppressed(source == &grant), "{value:?}");
                    continue;
                }
                assert!(stderr.ends_with(&format!("{refusal}\n")), "{stderr:?}");
            }
        }
    }
}

#[test]
fn hf902_inauthentic_row_loads_but_never_verifies() {
    const REVOCATION_ID: &str =
        "sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7";
    /// The text `ed25519-dalek` gives a signature that does not verify.
    const REFUSAL: &str = "signature error";
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../handfest-anchors/tests/fixtures/hf107-v1-revocation.json");
    let valid: SignedRevocation = serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
    // Only the signature text differs: one digit of its second half, still canonical text.
    let mut inauthentic = valid.clone();
    assert_eq!(&inauthentic.signature_hex[64..65], "d");
    inauthentic.signature_hex.replace_range(64..65, "c");

    let dir = tempfile::tempdir().unwrap();
    let grant = write_grant(dir.path());
    let ledger = dir.path().join("inauthentic.sqlite");
    SqliteLedger::open(&ledger)
        .unwrap()
        .record_revocation(
            &verify_revocation(&valid).unwrap(),
            &inauthentic.signature_hex,
        )
        .unwrap();

    // The row is consistent, so it loads. Loading reports stored data and no evidence.
    let reopened = SqliteLedger::open_read_only(&ledger).unwrap();
    assert_eq!(reopened.verify_integrity().unwrap(), 0);
    let stored = reopened.list_stored_revocations().unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].revocation_id.to_string(), REVOCATION_ID);
    assert_eq!(stored[0].signature_hex, inauthentic.signature_hex);
    assert!(!stored[0].verified.has_evidence_attachment());
    for requirement in [
        EvidenceRequirement::Identity,
        EvidenceRequirement::HumanSignature,
        EvidenceRequirement::QualifiedHumanSignature,
        EvidenceRequirement::OrganizationalSeal,
        EvidenceRequirement::UserPresence,
        EvidenceRequirement::UserVerification,
    ] {
        assert_eq!(
            stored[0].verified.inspect(requirement),
            Ok(EvidenceStatus::Absent)
        );
    }

    // A verifier call refuses the same envelope, and so does the binary, naming the record.
    assert_eq!(
        verify_revocation(&inauthentic),
        Err(AnchorError::InvalidSignature(REFUSAL.to_string()))
    );
    let out = verify_with_ledger(&grant, &ledger);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        format!(
            "error: stored revocation {REVOCATION_ID} failed cryptographic verification: invalid anchor signature: {REFUSAL}\n"
        )
    );

    // The valid record passes both.
    let authentic = dir.path().join("authentic.sqlite");
    record(&authentic, &valid);
    assert_verified(&verify_with_ledger(&grant, &authentic));
}

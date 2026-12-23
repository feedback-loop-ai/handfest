//! HF-903: the exec program runs a command only on a ledger whose every stored revocation
//! authenticates.
//!
//! Every case runs the built program. Only library APIs that predate HF-903 are used, so that this
//! file also runs on the revision before it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_anchors::{
    revocation_signing_payload, verify_revocation, Ed25519Keypair, MandateSigner, SignedRevocation,
};
use handfest_core::ast::{encode_lower_hex, format_rfc3339_utc, ActorDecl, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use serde_json::{json, Value};

const NOW: i64 = 1_795_600_000;
const BEFORE: i64 = NOW - 500;
const START: i64 = NOW - 1_000;
const END: i64 = NOW + 1_000;
const MAPPED: [&str; 2] = ["merge", "--repo=org/app"];
const UNMAPPED: [&str; 2] = ["absent", "--repo=org/app"];
const SIGNATURE_ERROR: &str = "invalid anchor signature: signature error";

fn kp(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn revocation(signer: &Ed25519Keypair, target: RevocationTarget) -> SignedRevocation {
    let by = ActorDecl::new(ActorKind::Human, "Signer", signer.key_id(), BTreeMap::new()).unwrap();
    let ast = RevocationAst::new(by, target, NOW, None).unwrap();
    signer
        .sign_revocation(&render_canonical_revocation(&ast), "local", NOW, END)
        .unwrap()
}

fn altered(signature: &str) -> String {
    let first = if signature.starts_with('0') { "1" } else { "0" };
    format!("{first}{}", &signature[1..])
}

/// Records `signed` under `signature`, whatever that signature is, and returns the record's ID.
fn record(db: &Path, signed: &SignedRevocation, signature: &str) -> String {
    let verified = verify_revocation(signed).unwrap();
    let mut ledger = SqliteLedger::open(db).unwrap();
    let id = ledger.record_revocation(&verified, signature).unwrap();
    ledger.verify_integrity().unwrap();
    id.to_string()
}

/// A correctly signed statement whose target is not a mandate digest.
fn invalid_target() -> SignedRevocation {
    let signer = kp(0x44);
    let mut signed = revocation(&signer, RevocationTarget::Key(signer.key_id()));
    let words = signed
        .canonical_words
        .replace("TARGET key", "TARGET mandate");
    assert_ne!(words, signed.canonical_words);
    signed.canonical_words = words;
    let signature = signer.sign_payload(&revocation_signing_payload(&signed));
    signed.signature_hex = encode_lower_hex(&signature.unwrap());
    signed
}

/// Alters one stored signature digit in the file, so that the recorded hash no longer matches.
fn damage(db: &Path, signature: &str) {
    let mut bytes = fs::read(db).unwrap();
    let wanted = signature.as_bytes();
    let at = bytes.windows(wanted.len()).position(|part| part == wanted);
    let byte = &mut bytes[at.unwrap()];
    *byte = if *byte == b'0' { b'1' } else { b'0' };
    fs::write(db, bytes).unwrap();
}

struct BadRow {
    kind: &'static str,
    signed: SignedRevocation,
    signature: String,
}

struct Fixture {
    dir: tempfile::TempDir,
    id: MandateId,
    /// The explicit trust choice that every run passes.
    trust: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let alice = kp(0x11);
        let words = format!(
            "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\nLIMIT 2 calls\n",
            alice.key_id(),
            kp(0x22).key_id()
        );
        let signed = alice.sign_mandate(&words, "local", START, END).unwrap();
        let grant = serde_json::to_vec(&signed).unwrap();
        fs::write(dir.path().join("grant.json"), grant).unwrap();
        let id = parse_mandate(&words).unwrap().mandate_id();
        Self {
            dir,
            id,
            trust: "--unpinned".to_string(),
        }
    }

    /// The same fixture, run under a trust policy that takes Alice's grants.
    fn pinned() -> Self {
        let mut fixture = Self::new();
        let policy = json!({
            "schema": "handfest.trust-policy/v1",
            "tenancy": "single",
            "rules": [{
                "resource_kind": "repo",
                "resource_pattern": "*",
                "actions": ["git.pr.merge"],
                "owners": [kp(0x11).key_id().to_string()],
                "require": []
            }]
        });
        let path = fixture.path("trust.json");
        fs::write(&path, policy.to_string()).unwrap();
        fixture.trust = format!("--trust-policy={}", path.display());
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn genuine(&self) -> SignedRevocation {
        revocation(&kp(0x11), RevocationTarget::Mandate(self.id))
    }

    fn bad_rows(&self) -> [BadRow; 4] {
        let genuine = self.genuine();
        let payload = revocation_signing_payload(&genuine);
        let forged = encode_lower_hex(&kp(0x66).sign_payload(&payload).unwrap());
        let other = revocation(&kp(0x11), RevocationTarget::Key(kp(0x55).key_id()));
        let elsewhere = RevocationTarget::Mandate(MandateId::sha256(b"another mandate"));
        let unrelated = revocation(&kp(0x44), elsewhere);
        let row = |kind, signed: &SignedRevocation, signature| BadRow {
            kind,
            signed: signed.clone(),
            signature,
        };
        [
            row("forged", &genuine, forged),
            row(
                "altered signature",
                &genuine,
                altered(&genuine.signature_hex),
            ),
            row("altered target", &genuine, other.signature_hex),
            row("unrelated", &unrelated, altered(&unrelated.signature_hex)),
        ]
    }

    /// The wrapped command leaves `marker` behind; its credential comes from `secret`.
    fn policy(&self, marker: &Path, secret: &Path) -> PathBuf {
        let policy = json!({"commands": {"merge": {
            "executable": "/bin/sh",
            "fixed_args": ["-c", format!("echo ran >> '{}'", marker.display()), "merge"],
            "action": "git.pr.merge",
            "resource_kind": "repo",
            "resource_id_flag": "--repo",
            "allowed_flags": {"--repo": {"kind": {"value": "str"}, "required": true}},
            "env_secrets": {"TOKEN": {"file": {"path": secret}}}
        }}});
        let path = self.path("policy.json");
        fs::write(&path, serde_json::to_vec(&policy).unwrap()).unwrap();
        path
    }

    fn run(&self, db: &Path, policy: &Path, now: i64, extra: &[&str], call: [&str; 2]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_handfest-exec"))
            .arg("--ledger")
            .arg(db)
            .arg("--chain")
            .arg(self.path("grant.json"))
            .arg("--policy-map")
            .arg(policy)
            .args(["--actor-key", &kp(0x22).key_id().to_string()])
            .args(["--now", &format_rfc3339_utc(now)])
            .arg(&self.trust)
            .args(extra)
            .args(["--command", call[0], "--", call[1]])
            .output()
            .unwrap()
    }
}

fn error(out: &Output) -> Value {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    serde_json::from_slice(&out.stderr).unwrap_or_else(|_| panic!("{out:?}"))
}

fn secret_file(path: &Path) {
    fs::write(path, "token\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn runs(marker: &Path) -> usize {
    fs::read_to_string(marker).map_or(0, |text| text.lines().count())
}

#[test]
fn genuine_stored_revocation_denies_mapped_and_unmapped_commands_in_every_process() {
    assert_genuine_row_denies(&Fixture::new());
}

#[test]
fn a_trust_policy_keeps_the_denial_of_a_genuine_stored_revocation() {
    assert_genuine_row_denies(&Fixture::pinned());
}

fn assert_genuine_row_denies(f: &Fixture) {
    let (db, marker, secret) = (f.path("db"), f.path("marker"), f.path("secret"));
    secret_file(&secret);
    let policy = f.policy(&marker, &secret);
    let run = |now, call| f.run(&db, &policy, now, &[], call);
    assert!(run(BEFORE, MAPPED).status.success());
    let genuine = f.genuine();
    let id = record(&db, &genuine, &genuine.signature_hex);
    let reason = format!("hop 0: mandate {} revoked by {id}", f.id);
    // Every command is a new process over the same ledger.
    for call in [MAPPED, UNMAPPED, MAPPED, UNMAPPED] {
        let denied = error(&run(NOW, call));
        assert_eq!(denied["error"], "handfest_denied");
        assert_eq!(denied["reason"], reason, "{call:?}");
    }
    assert_eq!(runs(&marker), 1);
    // Two calls are allowed: the denials left exactly one, and it is spent before the cutoff.
    assert!(run(BEFORE, MAPPED).status.success());
    let spent = error(&run(BEFORE, MAPPED));
    assert!(spent["reason"].as_str().unwrap().contains("quota"));
    assert_eq!(runs(&marker), 2);
}

#[test]
fn genuine_unrelated_rows_let_commands_run_and_charge_them() {
    assert_unrelated_rows_permit(&Fixture::new());
}

#[test]
fn a_trust_policy_permits_and_charges_beside_genuine_unrelated_rows() {
    assert_unrelated_rows_permit(&Fixture::pinned());
}

fn assert_unrelated_rows_permit(f: &Fixture) {
    let (db, marker, secret) = (f.path("db"), f.path("marker"), f.path("secret"));
    secret_file(&secret);
    let policy = f.policy(&marker, &secret);
    let elsewhere = MandateId::sha256(b"another mandate");
    for target in [
        RevocationTarget::Mandate(elsewhere),
        RevocationTarget::Key(kp(0x55).key_id()),
    ] {
        let signed = revocation(&kp(0x44), target);
        record(&db, &signed, &signed.signature_hex);
    }
    for _ in 0..2 {
        let ran = f.run(&db, &policy, NOW, &[], MAPPED);
        assert!(ran.status.success(), "{ran:?}");
    }
    let spent = error(&f.run(&db, &policy, NOW, &[], MAPPED));
    assert!(spent["reason"].as_str().unwrap().contains("quota"));
    assert_eq!(runs(&marker), 2);
}

#[test]
fn each_bad_row_ends_mapped_and_unmapped_commands_before_any_effect() {
    assert_bad_rows_refused(&Fixture::new());
}

#[test]
fn each_bad_row_is_refused_alike_under_a_trust_policy() {
    assert_bad_rows_refused(&Fixture::pinned());
}

fn assert_bad_rows_refused(f: &Fixture) {
    let (marker, absent) = (f.path("marker"), f.path("absent-secret"));
    // The credential source is absent, so reading it would report `secret_load` instead.
    let policy = f.policy(&marker, &absent);
    let clean = error(&f.run(&f.path("clean"), &policy, NOW, &[], MAPPED));
    assert_eq!(clean["code"], "secret_load");
    for row in f.bad_rows() {
        let db = f.path(row.kind);
        let id = record(&db, &row.signed, &row.signature);
        let before = fs::read(&db).unwrap();
        for call in [MAPPED, UNMAPPED] {
            let refused = error(&f.run(&db, &policy, NOW, &[], call));
            let expected = json!({
                "error": "exec_error",
                "code": "runtime_error",
                "message": format!("ledger error: ledger integrity error: stored revocation {id} at seq 1 failed authentication: {SIGNATURE_ERROR}"),
            });
            assert_eq!(refused, expected, "{} {call:?}", row.kind);
        }
        assert!(before == fs::read(&db).unwrap(), "{} changed", row.kind);
        let ledger = SqliteLedger::open_read_only(&db).unwrap();
        assert_eq!(ledger.list_receipts().unwrap().len(), 0, "{}", row.kind);
    }
    assert_eq!(runs(&marker), 0);
}

#[test]
fn structural_failure_and_invalid_startup_target_keep_their_own_refusals() {
    let f = Fixture::new();
    let (marker, absent) = (f.path("marker"), f.path("absent-secret"));
    let policy = f.policy(&marker, &absent);
    let db = f.path("damaged");
    let genuine = f.genuine();
    record(&db, &genuine, &genuine.signature_hex);
    damage(&db, &genuine.signature_hex);
    for call in [MAPPED, UNMAPPED] {
        let refused = error(&f.run(&db, &policy, NOW, &[], call));
        assert_eq!(refused["code"], "runtime_error");
        let start = "ledger error: ledger integrity error: revocation seq 1: entry_hash mismatch (";
        let message = refused["message"].as_str().unwrap();
        assert!(message.starts_with(start), "{message}");
    }

    let file = f.path("target.json");
    fs::write(&file, serde_json::to_vec(&invalid_target()).unwrap()).unwrap();
    let unused = f.path("unused");
    let extra = ["--revocation", file.to_str().unwrap()];
    let refused = error(&f.run(&unused, &policy, NOW, &extra, MAPPED));
    assert_eq!(refused["code"], "chain_invalid");
    let message = refused["message"].as_str().unwrap();
    let start = "startup revocation verification failed: mandate signature verification failed: invalid or non-canonical revocation: ";
    assert!(message.starts_with(start), "{message}");
    assert!(!unused.exists(), "startup failed before opening the ledger");
    assert_eq!(runs(&marker), 0);
}

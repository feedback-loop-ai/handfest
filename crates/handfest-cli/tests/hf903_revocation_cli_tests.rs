//! HF-903: `handfest check` decides only on a ledger whose every stored revocation authenticates,
//! and `verify`, `audit`, `init` and `revoke` keep their own refusals.
//!
//! Keys and ledgers are disposable. A bad row is recorded through the library, which does not
//! authenticate, so each ledger is structurally coherent and differs from a genuine one only in the
//! signature it holds. Only library APIs that predate HF-903 are used, so that this file also runs
//! on the revision before it.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_anchors::{
    revocation_signing_payload, verify_revocation, verify_revocation_fido2_ed25519, Ed25519Keypair,
    MandateSigner, SignedMandate, SignedRevocation,
};
use handfest_core::ast::{format_rfc3339_utc, ActorDecl, KeyId, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::receipt::VerdictV2;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use serde_json::Value;

#[cfg(all(feature = "witness-ots", unix))]
use program::write_program;

#[cfg(all(feature = "witness-ots", unix))]
#[path = "../../handfest-approver/tests/support/program.rs"]
mod program;

const NOW: i64 = 1_795_600_000;
const BEFORE: i64 = NOW - 500;
const START: i64 = NOW - 1_000;
const END: i64 = NOW + 1_000;
const SIGNATURE_ERROR: &str = "invalid anchor signature: signature error";

fn kp(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn run<S: AsRef<OsStr>>(args: impl IntoIterator<Item = S>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_handfest"))
        .args(args)
        .output()
        .unwrap()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn stderr(out: &Output) -> &str {
    std::str::from_utf8(&out.stderr).unwrap()
}

/// The command must have stopped with exactly this line, no output and no JSON code.
fn assert_refused(out: &Output, line: &str, context: &str) {
    assert_eq!(out.status.code(), Some(1), "{context}: {out:?}");
    assert!(out.stdout.is_empty(), "{context}: {out:?}");
    assert_eq!(stderr(out), format!("error: {line}\n"), "{context}");
}

/// Signs a revocation by `signer`, effective at `NOW`.
fn revocation(signer: &Ed25519Keypair, target: RevocationTarget) -> SignedRevocation {
    let by = ActorDecl::new(ActorKind::Human, "Signer", signer.key_id(), BTreeMap::new()).unwrap();
    let ast = RevocationAst::new(by, target, NOW, None).unwrap();
    signer
        .sign_revocation(&render_canonical_revocation(&ast), "local", NOW, END)
        .unwrap()
}

/// Records `signed` under `signature`, whatever that signature is, and returns the record's ID.
fn record(db: &Path, signed: &SignedRevocation, signature: &str) -> String {
    let verified = verify_revocation(signed).unwrap();
    let mut ledger = SqliteLedger::open(db).unwrap();
    ledger.record_revocation(&verified, signature).unwrap();
    ledger.verify_integrity().unwrap();
    verified.ast.revocation_id().to_string()
}

fn altered(signature: &str) -> String {
    let first = if signature.starts_with('0') { "1" } else { "0" };
    format!("{first}{}", &signature[1..])
}

fn refusal(id: &str) -> String {
    format!("ledger evaluation failed: ledger integrity error: stored revocation {id} at seq 1 failed authentication: {SIGNATURE_ERROR}")
}

struct BadRow {
    kind: &'static str,
    signed: SignedRevocation,
    signature: String,
}

struct Fixture {
    dir: tempfile::TempDir,
    alice: Ed25519Keypair,
    alice_key: PathBuf,
    grant: PathBuf,
    id: MandateId,
    /// The explicit trust choice that every `check` passes.
    trust: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (alice, agent) = (kp(0x11), kp(0x22));
        let words = format!(
            "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\nLIMIT 2 calls\n",
            alice.key_id(),
            agent.key_id()
        );
        let id = parse_mandate(&words).unwrap().mandate_id();
        let signed = alice.sign_mandate(&words, "local", START, END).unwrap();
        let grant = dir.path().join("grant.json");
        fs::write(&grant, serde_json::to_vec(&signed).unwrap()).unwrap();
        let alice_key = dir.path().join("alice.key.json");
        fs::write(
            &alice_key,
            serde_json::to_vec(&alice.to_key_file()).unwrap(),
        )
        .unwrap();
        Self {
            dir,
            alice,
            alice_key,
            grant,
            id,
            trust: "--unpinned".to_string(),
        }
    }

    /// The same fixture, run under a trust policy that takes Alice's grants.
    fn pinned() -> Self {
        let mut fixture = Self::new();
        let policy = serde_json::json!({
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
        revocation(&self.alice, RevocationTarget::Mandate(self.id))
    }

    /// Two genuine revocations that concern neither the grant nor its keys.
    fn unrelated(&self) -> [SignedRevocation; 2] {
        let stranger = kp(0x44);
        [
            RevocationTarget::Mandate(MandateId::sha256(b"another mandate")),
            RevocationTarget::Key(kp(0x55).key_id()),
        ]
        .map(|target| revocation(&stranger, target))
    }

    fn bad_rows(&self) -> [BadRow; 4] {
        let genuine = self.genuine();
        let forged = kp(0x66)
            .sign_payload(&revocation_signing_payload(&genuine))
            .unwrap();
        let other_target = revocation(&self.alice, RevocationTarget::Key(kp(0x55).key_id()));
        let [unrelated, _] = self.unrelated();
        let row = |kind, signed: &SignedRevocation, signature| BadRow {
            kind,
            signed: signed.clone(),
            signature,
        };
        [
            row("forged", &genuine, hex::encode(forged)),
            row(
                "altered signature",
                &genuine,
                altered(&genuine.signature_hex),
            ),
            row("altered target", &genuine, other_target.signature_hex),
            row("unrelated", &unrelated, altered(&unrelated.signature_hex)),
        ]
    }

    fn check(&self, db: &Path, now: i64, extra: &[&str]) -> Output {
        let extra = [&[self.trust.as_str()][..], extra].concat();
        check(&self.grant, &kp(0x22).key_id(), db, now, &extra)
    }

    fn verify(&self, source: &str, path: &Path) -> Output {
        let now = format_rfc3339_utc(NOW);
        run([
            "verify",
            text(&self.grant),
            "--now",
            &now,
            source,
            text(path),
        ])
    }
}

fn check(grant: &Path, actor: &KeyId, db: &Path, now: i64, extra: &[&str]) -> Output {
    let (actor, now) = (actor.to_string(), format_rfc3339_utc(now));
    let mut args = vec!["check", "--ledger", text(db), "--chain", text(grant)];
    args.extend(["--actor-key", &actor, "--action", "git.pr.merge"]);
    args.extend(["--resource-kind", "repo", "--resource-id", "org/app"]);
    args.extend(["--now", &now]);
    args.extend(extra);
    run(args)
}

/// The verdict and reason `check` printed, with the exit status that belongs to it.
fn ruling(out: &Output) -> (String, Option<String>) {
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    let verdict = json["verdict"].as_str().unwrap().to_string();
    assert_eq!(out.status.code(), Some(i32::from(verdict == "deny")));
    (verdict, json["reason"].as_str().map(str::to_string))
}

fn denied(reason: &str) -> (String, Option<String>) {
    ("deny".to_string(), Some(reason.to_string()))
}

#[test]
fn genuine_stored_revocation_denies_check_again_after_reopening_and_charges_nothing() {
    assert_genuine_row_denies(&Fixture::new());
}

#[test]
fn a_trust_policy_keeps_the_denial_of_a_genuine_stored_revocation() {
    assert_genuine_row_denies(&Fixture::pinned());
}

fn assert_genuine_row_denies(f: &Fixture) {
    let db = f.path("ledger.sqlite");
    assert_eq!(ruling(&f.check(&db, BEFORE, &[])).0, "permit");
    let genuine = f.genuine();
    let id = record(&db, &genuine, &genuine.signature_hex);

    // Each run is a new process, so the second and third read the revocation after reopening.
    let expected = format!("hop 0: mandate {} revoked by {id}", f.id);
    for extra in [&[][..], &["--require-existing-ledger"][..], &[][..]] {
        assert_eq!(ruling(&f.check(&db, NOW, extra)), denied(&expected));
    }
    // Two calls are allowed: the denials left exactly one, and it is spent before the cutoff.
    assert_eq!(ruling(&f.check(&db, BEFORE, &[])).0, "permit");
    let (verdict, reason) = ruling(&f.check(&db, BEFORE, &[]));
    assert_eq!(verdict, "deny");
    assert!(reason.unwrap().contains("quota"));
    let receipts = SqliteLedger::open_read_only(&db).unwrap().list_receipts();
    assert_eq!(receipts.unwrap().len(), 6);
}

#[test]
fn genuine_unrelated_rows_permit_and_charge_check() {
    assert_unrelated_rows_permit(&Fixture::new());
}

#[test]
fn a_trust_policy_permits_and_charges_beside_genuine_unrelated_rows() {
    assert_unrelated_rows_permit(&Fixture::pinned());
}

fn assert_unrelated_rows_permit(f: &Fixture) {
    let db = f.path("ledger.sqlite");
    for signed in f.unrelated() {
        record(&db, &signed, &signed.signature_hex);
    }
    for _ in 0..2 {
        assert_eq!(ruling(&f.check(&db, NOW, &[])).0, "permit");
    }
    let (verdict, reason) = ruling(&f.check(&db, NOW, &[]));
    assert_eq!(verdict, "deny");
    assert!(reason.unwrap().contains("quota"));
    let receipts = SqliteLedger::open_read_only(&db).unwrap().list_receipts();
    let receipts = receipts.unwrap();
    assert_eq!(receipts.len(), 3);
    let first = receipts[0].receipt().as_v2().unwrap();
    assert_eq!(first.verdict(), VerdictV2::Permit);
}

#[path = "../../handfest-anchors/tests/verified_evidence/shared_fixtures.rs"]
#[expect(dead_code, reason = "only the shared cutoff cases are used here")]
mod shared_fixtures;

/// The grant that the shared cutoff revocations name.
fn cutoff_grant() -> SignedMandate {
    use shared_fixtures::cutoffs::{signed, T};
    let issuer = kp(0x11);
    let words = format!(
        "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO human \"Fido\" (key: {})\nDELEGATION max 1 hop\nALLOW git.pr.merge\nON repo \"feedback-loop-ai/*\"\nLIMIT 2 calls\n",
        issuer.key_id(),
        signed((0, 120, 1, 1)).signer_key
    );
    issuer
        .sign_mandate(&words, "hf107-grant", T - 120, T + 120)
        .unwrap()
}

/// `check` and `verify` over the same grant, file and ledger.
fn cutoff_rulings(paths: [&Path; 3], actor: &KeyId, now: i64) -> [Output; 2] {
    let [grant, file, db] = paths.map(text);
    let (actor, now) = (actor.to_string(), format_rfc3339_utc(now));
    let sources = ["--ledger", db, "--revocation", file, "--now", &now];
    let mut args = vec![
        "check",
        "--unpinned",
        "--chain",
        grant,
        "--actor-key",
        &actor,
    ];
    args.extend(["--action", "git.pr.merge", "--resource-kind", "repo"]);
    args.extend(["--resource-id", "feedback-loop-ai/handfest"]);
    [
        run(args.into_iter().chain(sources)),
        run(["verify", grant].into_iter().chain(sources)),
    ]
}

#[test]
fn file_and_stored_copies_take_the_earlier_cutoff_in_both_source_orders() {
    use shared_fixtures::cutoffs::{cases, signed, T};
    let dir = tempfile::tempdir().unwrap();
    let grant = dir.path().join("grant.json");
    fs::write(&grant, serde_json::to_vec(&cutoff_grant()).unwrap()).unwrap();
    // Different cutoffs with the earlier one in each source, then the two ties.
    let all = cases();
    let names: Vec<_> = [0, 1, 6, 7].map(|index| &all[index]).into();
    let starts: Vec<_> = names.iter().map(|p| (p.file.0, p.ledger.0)).collect();
    assert_eq!(starts, [(60, 0), (0, 60), (0, 0), (0, 0)]);
    for pair in names {
        let file = dir.path().join(format!("{}.json", pair.name));
        fs::write(&file, serde_json::to_vec(&signed(pair.file)).unwrap()).unwrap();
        let db = dir.path().join(format!("{}.sqlite", pair.name));
        let stored = signed(pair.ledger);
        let verified = verify_revocation_fido2_ed25519(&stored).unwrap();
        SqliteLedger::open(&db)
            .unwrap()
            .record_revocation(&verified, &stored.signature_hex)
            .unwrap();
        let actor = verified.ast.by().key();
        let id = verified.ast.revocation_id();
        let RevocationTarget::Mandate(target) = verified.ast.target() else {
            panic!("the shared cases revoke a mandate");
        };
        let reason = format!("hop 0: mandate {target} revoked by {id}");
        for at in [-1, 0, 30, 60] {
            let context = format!("{} at {at}", pair.name);
            let [decided, verified] = cutoff_rulings([&grant, &file, &db], actor, T + at);
            if at < 0 {
                assert_eq!(ruling(&decided).0, "permit", "{context}");
                assert!(verified.status.success(), "{context}: {verified:?}");
            } else {
                assert_eq!(ruling(&decided), denied(&reason), "{context}");
                let line = format!("mandate chain revoked: {reason}");
                assert_refused(&verified, &line, &context);
            }
        }
    }
}

#[test]
fn check_refuses_each_bad_row_by_name_without_receipt_or_charge() {
    assert_bad_rows_refused(&Fixture::new());
}

#[test]
fn each_bad_row_is_refused_alike_under_a_trust_policy() {
    assert_bad_rows_refused(&Fixture::pinned());
}

fn assert_bad_rows_refused(f: &Fixture) {
    for row in f.bad_rows() {
        let db = f.path(&format!("{}.sqlite", row.kind));
        assert_eq!(ruling(&f.check(&db, BEFORE, &[])).0, "permit");
        let id = record(&db, &row.signed, &row.signature);
        let before = fs::read(&db).unwrap();
        // Neither the time of the request nor the requirement of an existing ledger matters.
        for (now, extra) in [
            (BEFORE, &[][..]),
            (NOW, &[][..]),
            (NOW, &["--require-existing-ledger"][..]),
        ] {
            assert_refused(&f.check(&db, now, extra), &refusal(&id), row.kind);
        }
        assert!(before == fs::read(&db).unwrap(), "{} changed", row.kind);
    }
}

#[test]
fn verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged() {
    let f = Fixture::new();
    for (index, row) in f.bad_rows().into_iter().enumerate() {
        let home = f.path(&format!("home-{index}"));
        let args = ["init", "--dir", text(&home), "--principal-name", "Alice"];
        let init = || run(args.into_iter().chain(["--key", text(&f.alice_key)]));
        assert!(init().status.success());
        let db = home.join("state/handfest-ledger.sqlite");
        let id = record(&db, &row.signed, &row.signature);
        let before = fs::read(&db).unwrap();
        let named =
            format!("stored revocation {id} failed cryptographic verification: {SIGNATURE_ERROR}");
        assert_refused(&f.verify("--ledger", &db), &named, row.kind);
        assert_refused(
            &run(["audit", "--ledger", text(&db)]),
            &format!("audit revocation signature check failed: {named}"),
            row.kind,
        );
        let line = format!(
            "existing ledger '{}' failed revocation signature verification: {named}",
            db.display()
        );
        assert_refused(&init(), &line, row.kind);
        assert!(before == fs::read(&db).unwrap(), "{} changed", row.kind);
    }
}

#[test]
fn init_accepts_an_existing_ledger_with_a_genuine_stored_revocation() {
    let f = Fixture::new();
    let home = f.path("home");
    let args = ["init", "--dir", text(&home), "--principal-name", "Alice"];
    let init = || run(args.into_iter().chain(["--key", text(&f.alice_key)]));
    assert!(init().status.success());
    let db = home.join("state/handfest-ledger.sqlite");
    let genuine = f.genuine();
    record(&db, &genuine, &genuine.signature_hex);
    let again = init();
    assert!(again.status.success(), "{again:?}");
    let summary: Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(summary["ledger_created"], false);
    let stored = SqliteLedger::open_read_only(&db).unwrap();
    assert_eq!(stored.list_stored_revocations().unwrap().len(), 1);
}

/// `revoke` with a ledger that exists and one that does not. A refusal must leave no trace in
/// either, and nothing at `out`.
fn assert_revoke_refused(f: &Fixture, args: &[&str], out: &Path, expected: &str) {
    let (absent, db) = (f.path("absent.sqlite"), f.path("ledger.sqlite"));
    let before = fs::read(&db).unwrap();
    for ledger in [&absent, &db] {
        let refused = run(["revoke", "--ledger", text(ledger)].iter().chain(args));
        assert!(!refused.status.success(), "{args:?}");
        assert!(refused.stdout.is_empty(), "{args:?}: {refused:?}");
        assert!(stderr(&refused).contains(expected), "{args:?}: {refused:?}");
    }
    assert!(!absent.exists(), "{args:?} created a ledger");
    assert!(!out.exists(), "{args:?} wrote its output");
    assert!(before == fs::read(&db).unwrap(), "{args:?} recorded");
}

#[test]
fn revoke_refuses_each_flag_fault_before_recording() {
    const AT: &str = "2026-11-26T12:00:00Z";
    let f = Fixture::new();
    let db = f.path("ledger.sqlite");
    drop(SqliteLedger::open(&db).unwrap());
    let out = f.path("out.json");
    let id = f.id.to_string();
    let target = ["--mandate", text(&f.grant)];
    let signer = ["--key", text(&f.alice_key)];
    let at = ["--effective", AT];
    let both = "cannot be used with";
    // Each case leaves out one of the three required groups, or adds or replaces one argument.
    let cases: [([&[&str]; 4], &str); 15] = [
        ([&[], &signer, &at, &[]], "--mandate"),
        ([&target, &[], &at, &[]], "--key"),
        ([&target, &signer, &[], &[]], "--effective"),
        ([&target, &signer, &at, &["--target-mandate", &id]], both),
        ([&target, &signer, &at, &["--target-key", "x"]], both),
        ([&target, &signer, &at, &["--gpg-key", "x"]], both),
        (
            [&target, &[], &at, &["--fido2-device", "x"]],
            "--fido2-cred",
        ),
        ([&target, &[], &at, &["--piv-module", "x"]], "--piv-pubkey"),
        ([&target, &[], &at, &["--piv-id", "01"]], "--piv-pubkey"),
        (
            [&target, &signer, &["--effective", "later"], &[]],
            "effective",
        ),
        (
            [&target, &signer, &at, &["--valid-from", "later"]],
            "valid-from",
        ),
        (
            [&target, &signer, &at, &["--valid-until", "later"]],
            "valid-until",
        ),
        (
            [&target, &signer, &at, &["--valid-until", AT]],
            "invalid revocation validity window",
        ),
        (
            [&["--target-mandate", "sha256:00"], &signer, &at, &[]],
            "invalid --target-mandate 'sha256:00'",
        ),
        (
            [&["--target-key", "nokey"], &signer, &at, &[]],
            "invalid --target-key 'nokey'",
        ),
    ];
    for (groups, expected) in cases {
        let args = [&groups.concat()[..], &["--out", text(&out)]].concat();
        assert_revoke_refused(&f, &args, &out, expected);
    }
    // The three required groups alone are recorded.
    let ledger = ["revoke", "--ledger", text(&db), "--out", text(&out)];
    let recorded = run([&ledger[..], &target, &signer, &at].concat());
    assert!(recorded.status.success(), "{recorded:?}");
    assert!(out.exists());
    let stored = SqliteLedger::open_read_only(&db).unwrap();
    assert_eq!(stored.list_stored_revocations().unwrap().len(), 1);
}

#[test]
fn revoke_refuses_an_altered_mandate_and_an_unwritable_output_before_recording() {
    let f = Fixture::new();
    drop(SqliteLedger::open(f.path("ledger.sqlite")).unwrap());
    let mut signed: SignedMandate = serde_json::from_slice(&fs::read(&f.grant).unwrap()).unwrap();
    signed.signature_hex = altered(&signed.signature_hex);
    let bad = f.path("altered.json");
    fs::write(&bad, serde_json::to_vec(&signed).unwrap()).unwrap();
    let out = f.path("out.json");
    let unwritable = f.path("absent-directory").join("out.json");
    let named = format!(
        "mandate signature verification failed for '{}'",
        bad.display()
    );
    let place = format!("'{}'", unwritable.display());
    for (mandate, out, expected) in [(&bad, &out, &named), (&f.grant, &unwritable, &place)] {
        let mut args = vec!["--mandate", text(mandate), "--key", text(&f.alice_key)];
        args.extend(["--effective", "2026-11-26T12:00:00Z", "--out", text(out)]);
        assert_revoke_refused(&f, &args, out, expected);
    }
}

#[test]
fn structural_reads_accept_the_ledger_that_check_verify_and_audit_name_as_bad() {
    let f = Fixture::new();
    for row in f.bad_rows() {
        let db = f.path(&format!("{}.sqlite", row.kind));
        let id = record(&db, &row.signed, &row.signature);

        let ledger = SqliteLedger::open_read_only(&db).unwrap();
        assert_eq!(ledger.verify_integrity().unwrap(), 0);
        let stored = ledger.list_stored_revocations().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].signature_hex, row.signature);
        let hashes = ledger.verified_chain_hashes().unwrap();
        assert_eq!(hashes.revocation_hashes.len(), 1);
        let audit = ledger.audit_full_snapshot(None, true).unwrap();
        assert_eq!(audit.stored_revocations, stored);
        drop(ledger);

        let named = format!("stored revocation {id} ");
        for out in [
            f.check(&db, NOW, &[]),
            f.verify("--ledger", &db),
            run(["audit", "--ledger", text(&db)]),
        ] {
            assert_eq!(out.status.code(), Some(1), "{}: {out:?}", row.kind);
            assert!(stderr(&out).contains(&named), "{}: {out:?}", row.kind);
        }
    }
}

#[test]
fn default_registry_refuses_the_same_fault_in_a_file_and_in_a_stored_row() {
    let f = Fixture::new();
    for row in f.bad_rows() {
        let file = f.path(&format!("{}.json", row.kind));
        let mut signed = row.signed.clone();
        signed.signature_hex.clone_from(&row.signature);
        fs::write(&file, serde_json::to_vec(&signed).unwrap()).unwrap();
        let clean = f.path(&format!("{}-clean.sqlite", row.kind));
        let line = format!(
            "revocation signature verification failed for '{}': {SIGNATURE_ERROR}",
            file.display()
        );
        let extra = ["--revocation", text(&file)];
        assert_refused(&f.check(&clean, NOW, &extra), &line, row.kind);
        assert_refused(&f.verify("--revocation", &file), &line, row.kind);

        let db = f.path(&format!("{}.sqlite", row.kind));
        let id = record(&db, &row.signed, &row.signature);
        assert_refused(&f.check(&db, NOW, &[]), &refusal(&id), row.kind);
    }
}

#[cfg(all(feature = "witness-ots", unix))]
mod witnessed {
    use super::*;
    use handfest_ledger::{
        canonical_checkpoint_sidecar_path, AnchoredLedger, OtsWitness, ReceiptLedger, WitnessPolicy,
    };

    /// Stamps and verifies the digest it is given; it contacts nothing.
    const OTS: &str = r#"#!/bin/sh
set -eu
proof() {
    printf '\000OpenTimestamps\000\000Proof\000\277\211\342\350\204\350\222\224\001\010'
    cat "$1"
    printf '\000'
}
case "$1" in
    stamp) proof "$2" > "$2.ots" ;;
    verify) proof "$3" > "$3.expected"; cmp -s "$3.expected" "$4"; rm "$3.expected" ;;
    *) exit 2 ;;
esac
"#;

    struct Witness {
        program: PathBuf,
        search_path: String,
    }

    impl Witness {
        fn install(f: &Fixture) -> Self {
            let bin = f.path("bin");
            fs::create_dir(&bin).unwrap();
            let program = bin.join("ots");
            write_program(&program, OTS);
            let inherited = std::env::var("PATH").unwrap();
            Self {
                search_path: format!("{}:{inherited}", bin.display()),
                program,
            }
        }

        fn record(&self, db: &Path, signed: &SignedRevocation, signature: &str) -> String {
            let witness = OtsWitness::new().with_program(text(&self.program)).unwrap();
            let mut ledger = AnchoredLedger::with_checkpoint_file(
                SqliteLedger::open(db).unwrap(),
                witness,
                WitnessPolicy::SyncStrict,
                canonical_checkpoint_sidecar_path(db).unwrap(),
            )
            .unwrap();
            let verified = verify_revocation(signed).unwrap();
            ledger.record_revocation(&verified, signature).unwrap();
            verified.ast.revocation_id().to_string()
        }

        fn run(&self, args: &[&str]) -> Output {
            Command::new(env!("CARGO_BIN_EXE_handfest"))
                .env("PATH", &self.search_path)
                .args(args)
                .output()
                .unwrap()
        }

        fn check(&self, f: &Fixture, db: &Path) -> Output {
            let (actor, now) = (kp(0x22).key_id().to_string(), format_rfc3339_utc(NOW));
            let mut args = vec!["check", "--ledger", text(db), "--chain", text(&f.grant)];
            args.extend(["--actor-key", &actor, "--action", "git.pr.merge"]);
            args.extend(["--resource-kind", "repo", "--resource-id", "org/app"]);
            args.extend(["--now", &now, "--witness", "ots", f.trust.as_str()]);
            self.run(&args)
        }
    }

    #[test]
    fn witnessed_check_refuses_a_bad_row_that_its_checkpoints_cover() {
        assert_covered_bad_rows_refused(&Fixture::new());
    }

    #[test]
    fn witnessed_check_refuses_it_under_a_trust_policy_too() {
        assert_covered_bad_rows_refused(&Fixture::pinned());
    }

    fn assert_covered_bad_rows_refused(f: &Fixture) {
        let witness = Witness::install(f);
        for row in f.bad_rows() {
            let db = f.path(&format!("{}.sqlite", row.kind));
            let id = witness.record(&db, &row.signed, &row.signature);
            let sidecar = canonical_checkpoint_sidecar_path(&db).unwrap();
            let before = (fs::read(&db).unwrap(), fs::read(&sidecar).unwrap());
            assert_refused(&witness.check(f, &db), &refusal(&id), row.kind);

            // The checkpoint itself verifies; the audit then stops at the same record.
            let audit = witness.run(&["audit", "--ledger", text(&db), "--verify-witness"]);
            assert_eq!(audit.status.code(), Some(1), "{}: {audit:?}", row.kind);
            let error: Value = serde_json::from_slice(&audit.stderr).unwrap();
            assert_eq!(error["code"], "invalid_revocation_signature");
            assert!(stderr(&audit).contains(&id), "{}", row.kind);
            assert!(before == (fs::read(&db).unwrap(), fs::read(&sidecar).unwrap()));
        }
    }

    #[test]
    fn witnessed_check_permits_with_a_genuine_unrelated_row() {
        let f = Fixture::new();
        let witness = Witness::install(&f);
        let db = f.path("ledger.sqlite");
        let [signed, _] = f.unrelated();
        witness.record(&db, &signed, &signed.signature_hex);
        assert_eq!(ruling(&witness.check(&f, &db)).0, "permit");
    }
}

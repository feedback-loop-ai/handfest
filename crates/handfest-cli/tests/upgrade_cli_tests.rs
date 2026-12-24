//! `handfest upgrade-ledger`, the answer of `transition-ledger` afterwards, and what `audit` prints
//! about operation identities.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use handfest_anchors::{AnchorRevocationAuthenticator, Ed25519Keypair};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::select::CandidateSet;
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    authorize_operation, verify_mandate_chain, Authorization, FixedClock, OperationCall,
};
use serde_json::{json, Value};
use tempfile::TempDir;

const NOW: i64 = 1_764_000_000;

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn words() -> String {
    let [owner, actor] = [1, 2].map(|seed| key(seed).key_id());
    format!(
        "HANDFEST v1\nFROM org \"acme\" (key: {owner})\nTO agent \"bot\" (key: {actor})\nDELEGATION max 0 hops\nALLOW mail.send\nON mailbox \"ops-*\"\nLIMIT 5 calls\n"
    )
}

/// A ledger in a directory of its own.
struct Site {
    dir: TempDir,
    ledger: PathBuf,
}

impl Site {
    fn empty() -> Self {
        let dir = TempDir::new().unwrap();
        let ledger = dir.path().join("ledger.sqlite");
        Self { dir, ledger }
    }

    /// A v2 ledger that a check created with one permit.
    fn with_permit() -> Self {
        let site = Self::empty();
        assert_eq!(success(&site.check())["verdict"], "permit");
        site
    }

    /// A copy of a frozen v1 ledger.
    fn frozen(name: &str) -> Self {
        let site = Self::empty();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixtures = fixtures.join("../handfest-ledger/tests/fixtures/hf110");
        fs::copy(fixtures.join(name), &site.ledger).unwrap();
        site
    }

    fn run(&self, command: &str, rest: &[String]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_handfest"))
            .args([command, "--ledger"])
            .arg(&self.ledger)
            .args(rest)
            .output()
            .unwrap()
    }

    fn check(&self) -> Output {
        let grant = key(1).sign_mandate(&words(), "local-ed25519", NOW - 100, NOW + 100);
        let chain = self.dir.path().join("grant.json");
        fs::write(&chain, serde_json::to_vec(&grant.unwrap()).unwrap()).unwrap();
        let actor = format!("--actor-key={}", key(2).key_id());
        let chain = format!("--chain={}", chain.display());
        let rest = [
            "--action=mail.send",
            "--resource-kind=mailbox",
            "--resource-id=ops-main",
            "--now=2025-11-24T16:00:00Z",
            "--unpinned",
        ];
        let rest = rest.map(String::from).into_iter().chain([actor, chain]);
        self.run("check", &rest.collect::<Vec<_>>())
    }

    /// Records one permit under an identity.
    fn identified_permit(&self) {
        let grant = key(1).sign_mandate(&words(), "local-ed25519", NOW - 100, NOW + 100);
        let actor = key(2).key_id();
        let chain = verify_mandate_chain(&[grant.unwrap()]).unwrap();
        let mut ledger = SqliteLedger::open(&self.ledger)
            .unwrap()
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
        let call = OperationCall {
            operation: &OperationId::parse("mail-0001").unwrap(),
            key: &CommitmentKey::new([7; 32]),
            payload: Payload::Absent,
            candidates: &CandidateSet::new(actor.clone(), vec![chain]).unwrap(),
            request: &ActionRequest {
                actor_key: actor,
                action: "mail.send".into(),
                resource_kind: "mailbox".into(),
                resource_id: "ops-main".into(),
            },
            facts: &VerifiedFacts::new(),
            extra_revocations: &RevocationSnapshot::new(),
            trust: None,
        };
        let result = authorize_operation(&mut ledger, call, &FixedClock::new(NOW)).unwrap();
        assert!(matches!(result, Authorization::Permitted(_)));
    }

    /// Runs SQL statements in a process of its own.
    fn sql(&self, statements: &str) {
        let script = "import sqlite3, sys\nc = sqlite3.connect(sys.argv[1])\nc.executescript(sys.argv[2])\nc.close()";
        let changed = Command::new("python3")
            .args(["-I", "-c", script])
            .arg(&self.ledger)
            .arg(statements)
            .status();
        assert!(changed.unwrap().success());
    }

    /// The name and the bytes of every file.
    fn state(&self) -> BTreeMap<OsString, Vec<u8>> {
        fs::read_dir(self.dir.path())
            .unwrap()
            .map(Result::unwrap)
            .map(|entry| (entry.file_name(), fs::read(entry.path()).unwrap()))
            .collect()
    }

    /// Requires that `command` fails with this error and code and changes no file.
    #[track_caller]
    fn assert_fails(&self, command: &str, error: &str, code: &str) -> String {
        let before = self.state();
        let output = self.run(command, &[]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stderr).expect("one JSON object");
        let message = report["message"].as_str().expect("a message").to_string();
        assert_eq!(
            report,
            json!({"error": error, "code": code, "message": message})
        );
        assert_eq!(self.state(), before);
        message
    }

    #[track_caller]
    fn assert_refused(&self, code: &str) -> String {
        self.assert_fails("upgrade-ledger", "ledger_upgrade_failed", code)
    }
}

#[track_caller]
fn success(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("one JSON object")
}

#[test]
fn hf207_upgrade_prints_the_coverage_and_audit_counts_identities() {
    let site = Site::with_permit();
    let before = success(&site.run("audit", &[]));
    assert_eq!(before["verified_receipts"], 1);

    let upgraded = site.run("upgrade-ledger", &[]);
    assert_eq!(
        success(&upgraded),
        json!({"status": "upgraded", "coverage": before["coverage"]})
    );
    assert_eq!(upgraded.stdout.iter().filter(|b| **b == b'\n').count(), 1);
    // Without an identified call the audit prints what it printed before.
    assert_eq!(success(&site.run("audit", &[])), before);
    assert_eq!(success(&site.check())["verdict"], "permit");
    let plain = success(&site.run("audit", &[]));
    assert_eq!(plain["verified_receipts"], 2);
    assert_eq!(plain.get("identified_operations"), None);

    site.identified_permit();
    let mut audit = success(&site.run("audit", &[]));
    assert_eq!(audit["verified_receipts"], 3);
    let counted = audit.as_object_mut().unwrap();
    assert_eq!(counted.remove("identified_operations"), Some(json!(1)));
    // Nothing else is new in the output.
    let names =
        |value: &Value| -> Vec<String> { value.as_object().unwrap().keys().cloned().collect() };
    assert_eq!(names(&audit), names(&before));
}

#[test]
fn hf207_upgraded_ledger_is_not_changed_again() {
    let site = Site::with_permit();
    success(&site.run("upgrade-ledger", &[]));
    let message = site.assert_refused("already_upgraded");
    assert_eq!(
        message,
        "the ledger already takes identified calls; nothing was changed"
    );
    site.assert_fails(
        "transition-ledger",
        "ledger_transition_failed",
        "already_transitioned",
    );
}

#[test]
fn hf207_every_upgrade_failure_has_its_code() {
    let site = Site::empty();
    site.assert_refused("missing_ledger");
    assert!(!site.ledger.exists());

    let site = Site::frozen("v1_calls.sqlite");
    let message = site.assert_refused("transition_required");
    assert!(message.contains("handfest transition-ledger"), "{message}");
    success(&site.run("transition-ledger", &[]));
    assert_eq!(
        success(&site.run("upgrade-ledger", &[]))["status"],
        "upgraded"
    );

    Site::frozen("both.sqlite").assert_refused("pre_revocation_ledger");

    // An unknown layout, and a history that does not verify.
    for change in [
        "CREATE TABLE operations (entry_seq INTEGER PRIMARY KEY);",
        "UPDATE quota_calls SET calls = calls + 1;",
    ] {
        let site = Site::with_permit();
        site.sql(change);
        site.assert_refused("invalid_ledger");
    }

    let site = Site::empty();
    fs::create_dir(&site.ledger).unwrap();
    let output = site.run("upgrade-ledger", &[]);
    let report: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report["code"], "storage_error", "{report}");
}

#[test]
fn hf207_upgrade_refuses_a_forged_revocation() {
    let site = Site::with_permit();
    let grant = parse_mandate(&words()).unwrap();
    let target = RevocationTarget::Mandate(grant.mandate_id());
    let ast = RevocationAst::new(grant.from().clone(), target, NOW, None).unwrap();
    let words = render_canonical_revocation(&ast);
    let signed = key(1).sign_revocation(&words, "local-ed25519", NOW - 100, NOW + 100);
    let verified = handfest_anchors::verify_revocation(&signed.unwrap()).unwrap();
    SqliteLedger::open(&site.ledger)
        .unwrap()
        .record_revocation(&verified, &"0".repeat(128))
        .unwrap();
    let message = site.assert_refused("revocation_rejected");
    let id = ast.revocation_id().to_string();
    assert!(message.contains(&id), "{message}");
}

/// Another process that holds the write lock until it is told to end.
struct Holder(Child);

impl Holder {
    fn of(ledger: &Path) -> Self {
        let script = "import sqlite3, sys\nc = sqlite3.connect(sys.argv[1])\nc.execute('BEGIN EXCLUSIVE')\nprint('held', flush=True)\nsys.stdin.readline()";
        let mut child = Command::new("python3")
            .args(["-I", "-c", script])
            .arg(ledger)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let printed = child.stdout.take().unwrap();
        BufReader::new(printed).read_line(&mut line).unwrap();
        assert_eq!(line, "held\n");
        Self(child)
    }

    fn release(mut self) {
        let mut input = self.0.stdin.take().unwrap();
        input.write_all(b"\n").unwrap();
        assert!(self.0.wait().unwrap().success());
    }
}

#[test]
fn hf207_upgrade_of_a_ledger_in_use_is_a_storage_error() {
    let site = Site::with_permit();
    let holder = Holder::of(&site.ledger);
    site.assert_refused("storage_error");
    holder.release();
    success(&site.run("upgrade-ledger", &[]));
}

//! The command proxy on a v1 ledger: it starts no command and loads no credential.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_anchors::Ed25519Keypair;
use handfest_ledger::{LedgerError, SqliteLedger};
use serde_json::{json, Value};

/// The second name would break a message that did not quote it over two lines.
const LEDGER_NAMES: [&str; 2] = ["ledger.sqlite", "two\nlines.sqlite"];

fn v1_ledger(dir: &Path, name: &str) -> PathBuf {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../handfest-ledger/tests/fixtures/hf110/v1_calls.sqlite");
    let ledger = dir.join(name);
    fs::copy(fixture, &ledger).unwrap();
    ledger
}

/// Writes a signed root mandate and returns it with the key of its agent.
fn signed_chain(dir: &Path) -> (PathBuf, String) {
    let issuer = Ed25519Keypair::from_secret_bytes([0x61; 32]);
    let agent = Ed25519Keypair::from_secret_bytes([0x62; 32])
        .key_id()
        .to_string();
    let words = format!(
        "HANDFEST v1\nFROM human \"Root\" (key: {})\nTO agent \"Agent\" (key: {agent})\nDELEGATION max 0 hops\nALLOW ops.run\nON target \"staging\"\nLIMIT 5 calls\n",
        issuer.key_id()
    );
    let signed = issuer
        .sign_mandate(&words, "local-ed25519", 1_760_000_000, 1_760_086_400)
        .unwrap();
    let path = dir.join("root.signed.json");
    fs::write(&path, serde_json::to_string(&signed).unwrap()).unwrap();
    (path, agent)
}

/// Requires the typed startup refusal and nothing on stdout.
#[track_caller]
fn assert_refused(output: &Output, ledger: &Path) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(
        report["error"]["code"].as_str().or(report["code"].as_str()),
        Some("ledger_open"),
        "{report}"
    );
    let Err(refusal) = SqliteLedger::open(ledger) else {
        panic!("the ledger opened");
    };
    assert!(matches!(refusal, LedgerError::TransitionRequired(_)));
    assert!(
        report
            .to_string()
            .contains("handfest transition-ledger --ledger"),
        "{report}"
    );
    let message = report["message"]
        .as_str()
        .or(report["error"]["message"].as_str())
        .unwrap();
    assert_eq!(message, refusal.to_string());
    assert_eq!(message.lines().count(), 1, "{message}");
}

fn run(dir: &Path, ledger: &Path) -> Output {
    let (chain, agent) = signed_chain(dir);
    let policy = dir.join("policy.json");
    let marker = dir.join("marker");
    let commands = json!({"commands": {"probe": {
        "executable": "/usr/bin/touch",
        "fixed_args": [marker],
        "action": "ops.run",
        "resource_kind": "target",
        "resource_id_flag": null,
        "static_resource_id": "staging",
        "allowed_flags": {},
        "static_facts": {},
        "pass_env": [],
        "env_secrets": {"TOKEN": {"file": {"path": dir.join("absent.secret")}}},
    }}});
    fs::write(&policy, commands.to_string()).unwrap();
    Command::new(env!("CARGO_BIN_EXE_handfest-exec"))
        .args([
            "--unpinned",
            "--actor-key",
            &agent,
            "--now",
            "2025-10-09T09:01:40Z",
            "--command",
            "probe",
        ])
        .arg("--chain")
        .arg(chain)
        .arg("--ledger")
        .arg(ledger)
        .arg("--policy-map")
        .arg(policy)
        .output()
        .unwrap()
}

#[test]
fn v1_ledger_stops_the_command_before_its_credential() {
    let dir = tempfile::tempdir().unwrap();
    for name in LEDGER_NAMES {
        let ledger = v1_ledger(dir.path(), name);
        let before = fs::read(&ledger).unwrap();
        assert_refused(&run(dir.path(), &ledger), &ledger);
        assert_eq!(fs::read(&ledger).unwrap(), before);
        assert!(!dir.path().join("marker").exists());
    }

    // The control reaches the credential, which does not exist.
    let output = run(dir.path(), &dir.path().join("new.sqlite"));
    let report = String::from_utf8(output.stderr).unwrap();
    assert!(report.contains("absent.secret"), "{report}");
    assert!(!dir.path().join("marker").exists());
}

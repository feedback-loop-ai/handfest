//! The `handfest-exec` binary on chains that pin a profile it has no definition for (HF-201).

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use handfest_anchors::SignedMandate;
use handfest_core::Verdict;
use handfest_ledger::SqliteLedger;
use serde_json::{json, Value};

#[path = "../../handfest-pep/tests/common/profiled_chains.rs"]
mod profiled_chains;

/// Runs the wrapped command, which appends one line to `marker`, under `chain`.
fn run(dir: &Path, chain: &[SignedMandate]) -> Output {
    let [action, resource_kind, resource_id] = profiled_chains::REQUEST;
    let marker = dir.join("marker");
    let policy = json!({ "commands": { "send": {
        "executable": "/bin/sh",
        "fixed_args": ["-c", format!("echo ran >> '{}'", marker.display())],
        "action": action,
        "resource_kind": resource_kind,
        "static_resource_id": resource_id,
    } } });
    fs::write(dir.join("policy.json"), policy.to_string()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-exec"));
    command.current_dir(dir).arg("--chain");
    for (hop, signed) in chain.iter().enumerate() {
        let name = format!("hop{hop}.json");
        fs::write(dir.join(&name), serde_json::to_string(signed).unwrap()).unwrap();
        command.arg(name);
    }
    let actor = profiled_chains::key(3).key_id().to_string();
    command
        .args(["--ledger", "ledger.sqlite", "--policy-map", "policy.json"])
        .args(["--actor-key", &actor, "--now", profiled_chains::NOW])
        .args(["--command", "send"])
        .output()
        .unwrap()
}

#[test]
fn a_chain_with_a_profiled_hop_runs_no_command_and_opens_no_ledger() {
    for refused in profiled_chains::refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let output = run(dir.path(), &refused.signed);
        assert_eq!(output.status.code(), Some(1), "{}", refused.shape);
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], "chain_invalid", "{error}");
        let message = format!(
            "startup mandate chain verification failed: invalid mandate chain: {}",
            refused.error
        );
        assert_eq!(error["message"], message);
        assert!(!dir.path().join("marker").exists(), "{}", refused.shape);
        assert!(!dir.path().join("ledger.sqlite").exists());
    }

    let dir = tempfile::TempDir::new().unwrap();
    let output = run(dir.path(), &profiled_chains::control(5));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!((output.status.code(), stderr.as_str()), (Some(0), ""));
    let marker = fs::read_to_string(dir.path().join("marker")).unwrap();
    assert_eq!(marker, "ran\n");
    let ledger = SqliteLedger::open(dir.path().join("ledger.sqlite")).unwrap();
    let receipts = ledger.list_receipts().unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].verdict, Verdict::Permit);
}

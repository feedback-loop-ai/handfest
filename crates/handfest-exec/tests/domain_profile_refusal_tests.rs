//! The `handfest-exec` binary on chains that pin a profile it has no definition for (HF-201).

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use handfest_anchors::SignedMandate;
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_ledger::{RecordedDecision, SqliteLedger};
use serde_json::{json, Value};

#[path = "../../handfest-pep/tests/common/profiled_chains.rs"]
mod profiled_chains;
#[path = "../../handfest-pep/tests/common/profiled_trust.rs"]
mod profiled_trust;

/// Runs the wrapped command, which appends one line to `marker`, under `chain` and the trust
/// policy of `owner`.
fn run(dir: &Path, chain: &[SignedMandate], owner: Option<u8>) -> Output {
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
        .args(profiled_trust::options(dir, owner))
        .output()
        .unwrap()
}

/// Requires `record` to hold a version 2 receipt of the ruling that `denied` describes: a permit
/// without a reason, or a refusal with its code and its reason and no charge.
fn assert_ruled(record: &RecordedDecision, denied: Option<(RefusalCode, &str)>) {
    let receipt = record.receipt().as_v2().expect("a version 2 receipt");
    assert_eq!(record.reason(), denied.map(|(_, reason)| reason));
    let Some((code, _)) = denied else {
        assert_eq!(receipt.verdict(), VerdictV2::Permit);
        return;
    };
    assert_eq!(receipt.verdict(), VerdictV2::Deny(code));
    assert_eq!(receipt.charges(), []);
}

#[test]
fn a_chain_with_a_profiled_hop_runs_no_command_and_opens_no_ledger() {
    let trials = profiled_trust::OWNERS.into_iter();
    for (owner, refused) in
        trials.flat_map(|owner| profiled_chains::refused().map(|refused| (owner, refused)))
    {
        let dir = tempfile::TempDir::new().unwrap();
        let output = run(dir.path(), &refused.signed, owner);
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

    for owner in profiled_trust::OWNERS {
        let dir = tempfile::TempDir::new().unwrap();
        let output = run(dir.path(), &profiled_chains::control(5), owner);
        let ledger = SqliteLedger::open(dir.path().join("ledger.sqlite")).unwrap();
        let receipts = ledger.list_receipts().unwrap();
        assert_eq!(receipts.len(), 1);
        let marker = fs::read_to_string(dir.path().join("marker"));
        if owner == Some(9) {
            // The policy does apply: it alone refuses the unprofiled chain.
            assert!(marker.is_err() && !output.status.success(), "{output:?}");
            let reason = receipts[0].reason().expect("a refusal").to_string();
            assert!(reason.ends_with(" cause=untrusted_owner_root"), "{reason}");
            assert_ruled(&receipts[0], Some((RefusalCode::TrustPolicy, &reason)));
            continue;
        }
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!((output.status.code(), stderr.as_str()), (Some(0), ""));
        assert_eq!(marker.unwrap(), "ran\n");
        assert_ruled(&receipts[0], None);
    }
}

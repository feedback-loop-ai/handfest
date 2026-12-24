//! Capture by `handfest-exec` (HF-212), over the HF-108 case table. All keys are synthetic.
#![cfg(unix)]

#[expect(
    dead_code,
    reason = "the table also serves surfaces that take a verified chain"
)]
#[path = "../../handfest-pep/tests/common/trust_cases.rs"]
mod trust_cases;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use handfest_ledger::{AuditSnapshot, SqliteLedger};
use handfest_pep::{replay_ledger, AcceptedTrust, DirectoryRecords, ReplayResult};
use serde_json::{json, Map, Value};
use trust_cases::{case, run, Case, Files, ALTERED, TOOLS};

const CREDENTIAL: &str = "CANARY-credential";

/// Directory with owner access only, as `--capture` requires.
fn records_dir(files: &Files) -> PathBuf {
    let path = files.dir.path().join("records");
    if !path.exists() {
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    path
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).unwrap();
    entries.map(|entry| entry.unwrap().path()).collect()
}

/// Receipts, reasons, counters and entry hashes.
fn content(ledger: &Path) -> (Vec<String>, AuditSnapshot) {
    let ledger = SqliteLedger::open_read_only(ledger).unwrap();
    let receipts = ledger.list_receipts().unwrap();
    let receipts = receipts
        .iter()
        .map(|receipt| format!("{receipt:?} {:?}", receipt.reason()));
    (
        receipts.collect(),
        ledger.audit_full_snapshot(None, true).unwrap(),
    )
}

/// File that the wrapped command appends one line to.
fn commands_run(files: &Files) -> usize {
    let log = files.dir.path().join("commands");
    fs::read_to_string(log).map_or(0, |log| log.lines().count())
}

/// Policy map with every command name of the table and a credential for each.
fn policy_map(files: &Files) -> PathBuf {
    let dir = files.dir.path();
    let secret = dir.join("secret");
    fs::write(&secret, CREDENTIAL).unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    let commands: Map<String, Value> = TOOLS
        .into_iter()
        .map(|(name, action, kind)| {
            let command = json!({
                "executable": "/bin/sh",
                "fixed_args": ["-c", "echo run >> \"$0\"; echo ran", dir.join("commands")],
                "action": action,
                "resource_kind": kind,
                "resource_id_flag": "--id",
                "allowed_flags": {
                    "--id": { "kind": { "value": "str" }, "fact_field": null },
                    "--note": { "kind": { "value": "str" }, "fact_field": null },
                    "--label": { "kind": { "value": "str" }, "fact_field": "label" }
                },
                "env_secrets": { "TOKEN": { "file": { "path": secret } } }
            });
            (name.to_string(), command)
        })
        .collect();
    let path = dir.join("policy-map.json");
    fs::write(&path, json!({ "commands": commands }).to_string()).unwrap();
    path
}

fn start(case: &Case, files: &Files, capture: Option<&Path>, extra: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-exec"));
    command.args(files.options(case));
    command.arg("--policy-map").arg(policy_map(files));
    if let Some(records) = capture {
        command.arg("--capture").arg(records);
    }
    command.args(["--command", case.tool, "--"]);
    command.arg(format!("--id={}", case.request.resource_id));
    command.args(extra).output().unwrap()
}

/// Requires every entry of the ledger to be reproduced from its record.
fn assert_reproduced(case: &Case, files: &Files, records: &Path) {
    let accepted = AcceptedTrust::new(false, vec![case.binding()]);
    let store = DirectoryRecords::for_replay(records);
    let report = replay_ledger(&files.ledger, &store, &accepted, None);
    assert_eq!(report.result(), ReplayResult::Reproduced, "{report:?}");
    assert_eq!(report.entries().len(), content(&files.ledger).0.len());
    assert_eq!(files_in(records).len(), report.entries().len());
}

fn line(output: &Output) -> Value {
    serde_json::from_slice(&output.stderr).unwrap()
}

#[test]
fn hf212_exec_decides_alike_with_capture_and_each_record_replays() {
    let mut plain: BTreeMap<&str, Files> = BTreeMap::new();
    run(&ALTERED, |case, files| {
        let off = plain.entry(case.name).or_insert_with(|| case.files());
        let expected = start(case, off, None, &[]);
        let records = records_dir(files);
        let output = start(case, files, Some(&records), &[]);
        assert_eq!(output, expected, "{}", case.name);
        assert_eq!(commands_run(files), commands_run(off), "{}", case.name);
        assert_eq!(content(&files.ledger), content(&off.ledger));
        assert!(!off.dir.path().join("records").exists());
        assert_reproduced(case, files, &records);
        if output.status.success() {
            return None;
        }
        Some(line(&output)["reason"].as_str().unwrap().to_string())
    });
}

/// The receipt that a call of `case` makes. The clock is fixed, so another run makes the same one.
fn receipt_of(case: &Case) -> (String, Output, Files) {
    let files = case.files();
    let output = start(case, &files, None, &[]);
    let ledger = SqliteLedger::open_read_only(&files.ledger).unwrap();
    let hash = ledger.list_receipts().unwrap()[0].receipt().receipt_hash();
    (hash.to_string(), output, files)
}

fn take_name(records: &Path, receipt_hash: &str) {
    let hex = receipt_hash.strip_prefix("sha256:").unwrap();
    fs::write(records.join(format!("{hex}.json")), "taken").unwrap();
}

#[test]
fn hf212_exec_runs_nothing_when_the_record_of_its_permit_fails() {
    let case = case("permit_one");
    let (receipt_hash, _, off) = receipt_of(&case);
    let files = case.files();
    let records = records_dir(&files);
    take_name(&records, &receipt_hash);
    let output = start(&case, &files, Some(&records), &["--label=CANARY-fact"]);
    let expected = json!({
        "error": "exec_error",
        "code": "capture_write_failed",
        "message": "the decision is recorded and charged but not captured; nothing ran",
        "receipt_hash": receipt_hash,
    });
    assert_eq!(line(&output), expected);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert_eq!((commands_run(&off), commands_run(&files)), (1, 0));
    // The charge of the withheld permit stays.
    assert_eq!(content(&files.ledger), content(&off.ledger));
}

#[test]
fn hf212_exec_reports_the_failed_record_of_a_denial_beside_it() {
    let case = case("other_owner");
    let (receipt_hash, expected, off) = receipt_of(&case);
    let files = case.files();
    let records = records_dir(&files);
    take_name(&records, &receipt_hash);
    let output = start(&case, &files, Some(&records), &[]);
    let failure = json!({
        "error": "capture_failed",
        "code": "capture_write_failed",
        "receipt_hash": receipt_hash,
        "message": "the denial is recorded but not captured",
    });
    let stderr = String::from_utf8(output.stderr).unwrap();
    let (first, rest) = stderr.split_once('\n').unwrap();
    assert_eq!(serde_json::from_str::<Value>(first).unwrap(), failure);
    assert_eq!(rest.as_bytes(), expected.stderr);
    assert_eq!(
        (output.status, output.stdout),
        (expected.status, expected.stdout)
    );
    assert_eq!(content(&files.ledger), content(&off.ledger));
}

#[test]
fn hf212_exec_refuses_a_directory_before_the_ledger_exists() {
    let case = case("permit_one");
    let files = case.files();
    fs::remove_file(&files.ledger).unwrap();
    let open = records_dir(&files);
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let absent = files.dir.path().join("absent");
    // The chain is unusable as well, which is found out later.
    fs::write(&files.chain[0], "not a grant").unwrap();
    for (directory, code) in [
        (&absent, "capture_dir_missing"),
        (&files.policy, "capture_dir_not_directory"),
        (&open, "capture_dir_open"),
    ] {
        let output = start(&case, &files, Some(directory), &[]);
        assert_eq!(output.status.code(), Some(1));
        let line = line(&output);
        assert_eq!(
            (&line["error"], &line["code"]),
            (&json!("exec_error"), &json!(code))
        );
        assert!(!files.ledger.exists(), "{code}");
        assert_eq!(commands_run(&files), 0);
    }
}

/// A denied mapping never reaches the evaluation, so it has no record.
#[test]
fn hf212_exec_records_neither_secrets_nor_unmapped_text() {
    let case = case("permit_one");
    let files = case.files();
    let records = records_dir(&files);
    let mapped = ["--label=CANARY-fact", "--note=CANARY-unmapped"];
    let output = start(&case, &files, Some(&records), &mapped);
    assert_eq!(output.stdout, b"ran\n");
    let refused = start(&case, &files, Some(&records), &["--unknown=CANARY-flag"]);
    assert_eq!(line(&refused)["error"], "handfest_denied");
    let [record] = &files_in(&records)[..] else {
        panic!("one record")
    };
    let record = fs::read_to_string(record).unwrap();
    assert!(record.contains("CANARY-fact"), "a mapped fact is an input");
    let hexed = CREDENTIAL.bytes().map(|byte| format!("{byte:02x}"));
    for absent in [
        CREDENTIAL,
        "CANARY-unmapped",
        "CANARY-flag",
        &hexed.collect::<String>(),
    ] {
        assert!(!record.contains(absent), "{absent}");
    }
}

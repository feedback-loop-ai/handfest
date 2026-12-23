//! Capture by `handfest check` (HF-212), over the HF-108 case table. All keys are synthetic.
#![cfg(unix)]

#[expect(
    dead_code,
    reason = "the table also serves surfaces that take a verified chain"
)]
#[path = "../../handfest-pep/tests/common/trust_cases.rs"]
mod trust_cases;

#[cfg(feature = "witness-ots")]
#[path = "common/fake_ots.rs"]
mod fake_ots;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use handfest_ledger::{AuditSnapshot, SqliteLedger};
use serde_json::{json, Value};
use tempfile::TempDir;
use trust_cases::{case, run, Case, Files, ALTERED, TOOLS};

/// Directory with owner access only, as `--capture` requires.
fn owner_only(path: PathBuf) -> PathBuf {
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn records_dir(files: &Files) -> PathBuf {
    let path = files.dir.path().join("records");
    if path.exists() {
        return path;
    }
    owner_only(path)
}

/// `handfest check` on the request of `case`, started in an empty working directory.
struct Check {
    command: Command,
    cwd: TempDir,
}

impl Check {
    fn new(case: &Case, files: &Files) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
        let cwd = TempDir::new().unwrap();
        command.current_dir(cwd.path());
        command.arg("check").args(files.options(case)).args([
            format!("--action={}", case.request.action),
            format!("--resource-kind={}", case.request.resource_kind),
            format!("--resource-id={}", case.request.resource_id),
        ]);
        Self { command, cwd }
    }

    fn capture(mut self, dir: &Path) -> Self {
        self.command.arg("--capture").arg(dir);
        self
    }

    fn arg(mut self, arg: &str) -> Self {
        self.command.arg(arg);
        self
    }

    fn output(mut self) -> Output {
        let output = self.command.output().unwrap();
        assert_eq!(
            names_in(self.cwd.path()),
            BTreeSet::new(),
            "working directory"
        );
        output
    }
}

fn names_in(dir: &Path) -> BTreeSet<String> {
    let entries = fs::read_dir(dir).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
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

/// `handfest replay` of everything in `records` under the policy and tenant of `case`.
fn replay(case: &Case, files: &Files, records: &Path) -> (Option<i32>, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.arg("replay").arg("--ledger").arg(&files.ledger);
    command.arg("--records").arg(records);
    command.arg("--accept-trust-policy").arg(&files.policy);
    command.args(case.tenant.map(|tenant| format!("--tenant={tenant}")));
    let output = command.output().unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    (
        output.status.code(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

/// Requires `calls` entries that are all reproduced, with nothing left beside their records.
fn assert_reproduced(case: &Case, files: &Files, records: &Path) {
    let calls = content(&files.ledger).0.len();
    let (status, report) = replay(case, files, records);
    assert_eq!(status, Some(0), "{}: {report}", case.name);
    let entries = report["entries"].as_array().unwrap();
    assert_eq!(entries.len(), calls, "{}", case.name);
    let reproduced = |entry: &Value| entry["cause"] == "reproduced";
    assert!(entries.iter().all(reproduced), "{}: {report}", case.name);
    assert_eq!(names_in(records).len(), calls, "{}", case.name);
    assert_eq!(report["other_files"], 0);
}

fn decision_reason(output: &Output) -> Option<String> {
    let decision: Value = serde_json::from_slice(&output.stdout).unwrap();
    decision["reason"].as_str().map(str::to_string)
}

/// Runs the case table with and without capture, each on files of its own. `start` prepares one
/// call.
fn compare_with_and_without(start: impl Fn(&Case, &Files) -> Check) {
    let mut plain: BTreeMap<&str, Files> = BTreeMap::new();
    let mut calls = 0;
    run(&ALTERED, |case, files| {
        let off = plain.entry(case.name).or_insert_with(|| case.files());
        let before = names_in(off.dir.path());
        let expected = start(case, off).output();
        let records = records_dir(files);
        let output = start(case, files).capture(&records).output();
        assert_eq!(output, expected, "{}", case.name);
        assert_eq!(output.stderr, b"", "{}", case.name);
        assert_eq!(content(&files.ledger), content(&off.ledger));
        let mut after = names_in(off.dir.path());
        after.remove("ledger.sqlite.checkpoints.jsonl");
        assert_eq!(after, before, "{}: files without capture", case.name);
        assert_reproduced(case, files, &records);
        calls += 1;
        decision_reason(&output)
    });
    assert!(calls > 20, "the table was run");
}

#[test]
fn hf212_check_decides_alike_with_capture_and_each_record_replays() {
    compare_with_and_without(Check::new);
}

/// With the witness, the checkpoint is part of what must be equal.
#[cfg(feature = "witness-ots")]
#[test]
fn hf212_witnessed_check_records_what_it_decides() {
    let (_bin_dir, path) = fake_ots::install_fake_ots_path();
    for name in ["permit_two_tenants", "other_owner", "revoked_static"] {
        let case = case(name);
        let (off, on) = (case.files(), case.files());
        let records = records_dir(&on);
        let witnessed = |files| {
            let mut check = Check::new(&case, files).arg("--witness=ots");
            check.command.env("PATH", &path);
            check
        };
        let expected = witnessed(&off).output();
        let output = witnessed(&on).capture(&records).output();
        assert_eq!(output, expected, "{name}");
        assert_eq!(decision_reason(&output), case.reason(), "{name}");
        assert_eq!(content(&on.ledger), content(&off.ledger), "{name}");
        // The proof also states the time of the machine, so only the checkpoint is compared.
        let log = |files: &Files| -> Option<Value> {
            let path = files.dir.path().join("ledger.sqlite.checkpoints.jsonl");
            let text = fs::read_to_string(path).ok()?;
            let line: Value = serde_json::from_str(&text).unwrap();
            assert_ne!(line["checkpoint"], Value::Null);
            Some(line["checkpoint"].clone())
        };
        assert_eq!(log(&on), log(&off), "{name}");
        assert_eq!(log(&on).is_some(), case.reason().is_none(), "{name}");
        assert_reproduced(&case, &on, &records);
    }
}

/// A policy map resolves the request to the one that direct flags name.
#[test]
fn hf212_check_records_a_request_that_a_policy_map_resolved() {
    let case = case("permit_one");
    let files = case.files();
    let records = records_dir(&files);
    let (tool, action, kind) = TOOLS[0];
    assert_eq!(tool, case.tool);
    let map = json!({ "tools": { tool: {
        "action": action, "resource_kind": kind, "resource_id_arg": "id"
    } } });
    let map_path = files.dir.path().join("map.json");
    fs::write(&map_path, map.to_string()).unwrap();
    // The argument is not mapped, so it is no input of the decision.
    let input = json!({ "id": case.request.resource_id, "note": "CANARY-unmapped" });
    let output = Command::new(env!("CARGO_BIN_EXE_handfest"))
        .arg("check")
        .args(files.options(&case))
        .arg(format!("--policy-map={}", map_path.display()))
        .arg(format!("--tool-name={tool}"))
        .arg(format!("--tool-input={input}"))
        .arg("--capture")
        .arg(&records)
        .output()
        .unwrap();
    assert_eq!(decision_reason(&output), None);
    assert_reproduced(&case, &files, &records);
    let record = fs::read_to_string(record_files(&records).pop().unwrap()).unwrap();
    assert!(record.contains(&case.request.resource_id));
    assert!(!record.contains("CANARY"), "{record}");
}

fn record_files(records: &Path) -> Vec<PathBuf> {
    let names = names_in(records);
    names.iter().map(|name| records.join(name)).collect()
}

/// The name under which the record of `receipt_hash` is published.
fn record_name(receipt_hash: &str) -> String {
    let hex = receipt_hash.strip_prefix("sha256:").unwrap();
    format!("{hex}.json")
}

#[test]
fn hf212_check_withholds_a_permit_and_keeps_a_denial_when_the_record_fails() {
    for (name, message) in [
        (
            "permit_one",
            "the decision is recorded and charged but not captured; nothing ran",
        ),
        ("other_owner", "the denial is recorded but not captured"),
    ] {
        let case = case(name);
        // The clock is fixed, so the first run tells the receipt that the second one will have.
        let (off, on) = (case.files(), case.files());
        let expected = Check::new(&case, &off).output();
        let decision: Value = serde_json::from_slice(&expected.stdout).unwrap();
        let receipt_hash = decision["receipt_hash"].as_str().unwrap();
        let records = records_dir(&on);
        let taken = records.join(record_name(receipt_hash));
        fs::write(&taken, "another program's file").unwrap();

        let output = Check::new(&case, &on).capture(&records).output();
        let line: Value = serde_json::from_slice(&output.stderr).unwrap();
        let failure = json!({
            "error": "capture_failed",
            "code": "capture_write_failed",
            "receipt_hash": receipt_hash,
            "message": message,
        });
        assert_eq!(line, failure, "{name}");
        assert_eq!(
            output.stderr.iter().filter(|byte| **byte == b'\n').count(),
            1
        );
        assert_eq!(output.status.code(), Some(1), "{name}");
        let is_permit = case.reason().is_none();
        let stdout = if is_permit {
            &b""[..]
        } else {
            &expected.stdout
        };
        assert_eq!(output.stdout, stdout, "{name}");
        // The decision and its charges stay in the ledger.
        assert_eq!(content(&on.ledger), content(&off.ledger), "{name}");
        assert_eq!(fs::read(&taken).unwrap(), b"another program's file");
        assert_eq!(names_in(&records).len(), 1, "nothing else is left behind");
    }
}

/// Directories that `--capture` refuses, with the code of each.
/// A ledger that refuses the write gives the same line, status and content with capture.
fn assert_refused_alike(files: &Files, line: &str, start: impl Fn() -> Check) {
    let records = records_dir(files);
    let before = fs::read(&files.ledger).unwrap();
    let expected = start().output();
    let output = start().capture(&records).output();
    assert_eq!(output, expected);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(line), "{stderr}");
    assert_eq!((output.status.code(), output.stdout), (Some(1), vec![]));
    assert_eq!(fs::read(&files.ledger).unwrap(), before);
    assert_eq!(names_in(&records), BTreeSet::new());
}

#[test]
fn hf212_check_reports_a_ledger_that_refuses_alike_with_capture() {
    let case = case("revoked_ledger");
    let files = case.files();
    let script = r#"import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("UPDATE revocation_log SET signature_hex = ?", ("ab" * 64,))
c.commit()"#;
    let mut edit = Command::new("python3");
    edit.args(["-I", "-c", script]).arg(&files.ledger);
    assert!(edit.status().unwrap().success());
    let line = "ledger evaluation failed: ";
    assert_refused_alike(&files, line, || Check::new(&case, &files));
}

/// The line that names the repair command is chosen from the typed error of the ledger.
#[cfg(feature = "witness-ots")]
#[test]
fn hf212_witnessed_check_names_the_repair_command_with_capture() {
    let (_bin_dir, path) = fake_ots::install_fake_ots_path();
    let case = case("permit_one");
    let files = case.files();
    let log = handfest_ledger::default_checkpoint_sidecar_path(&files.ledger);
    let staged = handfest_ledger::checkpoint_staged_paths(&log);
    fs::write(staged.pending, "synthetic").unwrap();
    assert_refused_alike(&files, "handfest repair-checkpoint", || {
        let mut check = Check::new(&case, &files).arg("--witness=ots");
        check.command.env("PATH", &path);
        check
    });
}

/// A revocation can come from a pipe, which gives its content once.
#[test]
fn hf212_check_reads_each_revocation_file_once() {
    let case = case("revoked_static");
    let (mut off, mut on) = (case.files(), case.files());
    let records = records_dir(&on);
    let through_a_pipe = |files: &mut Files, capture: Option<&Path>| {
        let revocation = files.revocation.replace("/dev/stdin".into()).unwrap();
        let mut check = Check::new(&case, files);
        let mut cat = Command::new("cat");
        let mut cat = cat.arg(revocation).stdout(Stdio::piped()).spawn().unwrap();
        check.command.stdin(cat.stdout.take().unwrap());
        if let Some(records) = capture {
            check = check.capture(records);
        }
        let output = check.output();
        assert!(cat.wait().unwrap().success());
        output
    };
    let expected = through_a_pipe(&mut off, None);
    let output = through_a_pipe(&mut on, Some(&records));
    assert_eq!(decision_reason(&output), case.reason());
    assert_eq!(output, expected);
    assert_reproduced(&case, &on, &records);
}

#[test]
fn hf212_check_refuses_an_unusable_revocation_alike_with_capture() {
    let case = case("revoked_static");
    let files = case.files();
    let revocation = files.revocation.clone().unwrap();
    let text = fs::read_to_string(&revocation).unwrap();
    let mut signed: Value = serde_json::from_str(&text).unwrap();
    signed["signature_hex"] = json!("ab".repeat(64));
    let line = "revocation signature verification failed for '";
    fs::write(&revocation, signed.to_string()).unwrap();
    assert_refused_alike(&files, line, || Check::new(&case, &files));
    fs::write(&revocation, "{").unwrap();
    let line = revocation.to_str().unwrap();
    assert_refused_alike(&files, line, || Check::new(&case, &files));
}

/// A denial is delivered although nobody can read that it has no record.
#[cfg(target_os = "linux")]
#[test]
fn hf212_check_delivers_a_denial_when_its_failed_record_cannot_be_reported() {
    let case = case("other_owner");
    let (off, on) = (case.files(), case.files());
    let expected = Check::new(&case, &off).output();
    let decision: Value = serde_json::from_slice(&expected.stdout).unwrap();
    let records = records_dir(&on);
    let name = record_name(decision["receipt_hash"].as_str().unwrap());
    fs::write(records.join(name), "another program's file").unwrap();
    let mut check = Check::new(&case, &on).capture(&records);
    let full = fs::OpenOptions::new().write(true).open("/dev/full");
    check.command.stderr(full.unwrap());
    assert_eq!(check.output(), expected);
}

fn refused_directories(at: &Path) -> Vec<(PathBuf, &'static str)> {
    let good = owner_only(at.join("good"));
    let link = at.join("link");
    symlink(&good, &link).unwrap();
    let file = at.join("file");
    fs::write(&file, "").unwrap();
    let open = owner_only(at.join("open"));
    fs::set_permissions(&open, fs::Permissions::from_mode(0o750)).unwrap();
    let read_only = owner_only(at.join("read-only"));
    fs::set_permissions(&read_only, fs::Permissions::from_mode(0o500)).unwrap();
    vec![
        (at.join("absent"), "capture_dir_missing"),
        (file.clone(), "capture_dir_not_directory"),
        (link, "capture_dir_not_directory"),
        (file.join("below"), "capture_dir_unreadable"),
        (open, "capture_dir_open"),
        (read_only, "capture_dir_unwritable"),
    ]
}

fn config_line(output: &Output) -> (String, String) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    let line: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_ne!(line["message"].as_str().unwrap(), "");
    let text = |field: &str| line[field].as_str().unwrap().to_string();
    (text("error"), text("code"))
}

#[test]
fn hf212_check_refuses_a_directory_before_the_ledger_exists() {
    let case = case("permit_one");
    let files = case.files();
    fs::remove_file(&files.ledger).unwrap();
    let directories = refused_directories(files.dir.path());
    for (directory, code) in &directories {
        let output = Check::new(&case, &files).capture(directory).output();
        let expected = ("capture_config_failed".to_string(), (*code).to_string());
        assert_eq!(config_line(&output), expected, "{directory:?}");
        assert!(!files.ledger.exists(), "{directory:?}");
    }

    // The trust choice is judged before the directory, and the directory before the rest.
    let (absent, _) = &directories[0];
    let conflict = Check::new(&case, &files).arg("--unpinned").capture(absent);
    let expected = ("trust_config_failed", "trust_choice_conflict");
    let (error, code) = config_line(&conflict.output());
    assert_eq!((error.as_str(), code.as_str()), expected);
    fs::write(&files.chain[0], "not a grant").unwrap();
    let (error, _) = config_line(&Check::new(&case, &files).capture(absent).output());
    assert_eq!(error, "capture_config_failed");
    assert!(!files.ledger.exists());
}

/// A record holds one chain, so a choice among several cannot be captured.
#[test]
fn hf212_check_refuses_capture_of_a_choice_among_candidates() {
    let case = case("permit_one");
    let files = case.files();
    fs::remove_file(&files.ledger).unwrap();
    let records = records_dir(&files);
    let offered = |capture: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
        let options = files.options(&case);
        let options = options
            .iter()
            .filter(|option| !option.starts_with("--chain="));
        command.arg("check").args(options).args([
            format!("--action={}", case.request.action),
            format!("--resource-kind={}", case.request.resource_kind),
            format!("--resource-id={}", case.request.resource_id),
        ]);
        command.arg("--candidate").args(&files.chain);
        if capture {
            command.arg("--capture").arg(&records);
        }
        command.output().unwrap()
    };
    let refused = offered(true);
    let message = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{message}");
    let named = ["cannot be used with", "--candidate", "--capture"];
    assert!(named.iter().all(|part| message.contains(part)), "{message}");
    assert!(refused.stdout.is_empty());
    assert!(!files.ledger.exists());
    assert_eq!(names_in(&records), BTreeSet::new());

    let permitted = offered(false);
    assert_eq!(permitted.status.code(), Some(0), "{permitted:?}");
}

/// Every record is 0600, whatever the creation mask is.
#[test]
fn hf212_check_writes_records_for_the_owner_only() {
    for mask in ["000", "077", "277"] {
        let case = case("permit_one");
        let files = case.files();
        let records = records_dir(&files);
        let mut masked = Command::new("sh");
        masked.args(["-c", "umask \"$0\" && exec \"$@\"", mask]);
        let check = Check::new(&case, &files).capture(&records);
        masked.arg(check.command.get_program());
        let output = masked.args(check.command.get_args()).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{mask}: {output:?}");
        let [record] = &record_files(&records)[..] else {
            panic!("{mask}: one record")
        };
        let mode = fs::metadata(record).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o600, "{mask}");
    }
}

/// Text that a record holds, and text that no record may hold, reach no report and no error line.
#[test]
fn hf212_check_and_replay_print_no_input_beyond_the_decision() {
    let case = case("permit_one");
    let files = case.files();
    let records = records_dir(&files);
    let facts = r#"{"note":"CANARY-fact","CANARY-name":1}"#;
    let started = || {
        let mut check = Check::new(&case, &files).arg("--facts").arg(facts);
        check.command.env("CANARY_VALUE", "CANARY-environment");
        check.capture(&records)
    };
    assert_eq!(started().output().status.code(), Some(0));
    let [record] = &record_files(&records)[..] else {
        panic!("one record")
    };
    let text = fs::read_to_string(record).unwrap();
    assert!(text.contains("CANARY-fact") && text.contains("CANARY-name"));
    assert!(!text.contains("CANARY-environment"));
    let secret = hex::encode([1u8; 32]);
    assert!(!text.contains(&secret), "a signing key is in the record");

    let assert_silent = |text: &str| {
        let hexed = hex::encode("CANARY");
        assert!(!text.contains("CANARY") && !text.contains(&hexed), "{text}");
        assert!(!text.contains(&case.request.resource_id), "{text}");
    };
    let (status, report) = replay(&case, &files, &records);
    assert_eq!(status, Some(0));
    assert_silent(&report.to_string());
    // An unreadable record and a changed one, each of which quotes the input.
    for (changed, cause) in [
        (text.replacen('{', "{CANARY", 1), "record_unreadable"),
        (text.replace("acme-app", "acme-apq"), "receipt_differs"),
    ] {
        fs::write(record, changed).unwrap();
        let (_, report) = replay(&case, &files, &records);
        assert_eq!(report["entries"][0]["cause"], cause);
        assert_silent(&report.to_string());
    }
    // The next permit has no record.
    fs::set_permissions(&records, fs::Permissions::from_mode(0o500)).unwrap();
    let refused = started().output();
    assert_silent(&String::from_utf8_lossy(&refused.stderr));
    assert_eq!(config_line(&refused).1, "capture_dir_unwritable");
}

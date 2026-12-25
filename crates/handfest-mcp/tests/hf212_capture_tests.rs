//! Capture by `handfest-mcp` (HF-212), over the HF-108 case table. All keys are synthetic.
#![cfg(unix)]

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
#[path = "support/held_client.rs"]
mod held_client;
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
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use handfest_ledger::{AuditSnapshot, SqliteLedger};
use handfest_pep::{replay_ledger, AcceptedTrust, DirectoryRecords, EntryCause, ReplayResult};
use held_client::HeldChild;
use serde_json::{json, Map, Value};
use trust_cases::{case, run, Case, Files, ALTERED, TOOLS};

/// Upstream server that leaves a file when it starts and answers every request.
const UPSTREAM: &str = r#"
    : > "$0"
    while IFS= read -r line; do
        printf '%s\n' "$line" >> "$0"
        printf '{"jsonrpc":"2.0","id":1,"result":{}}\n'
    done"#;

/// Directory with owner access only, as `--capture` requires.
fn records_dir(files: &Files) -> PathBuf {
    let path = files.dir.path().join("records");
    if !path.exists() {
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    path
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

/// Policy map with every tool name of the table. `labels` arguments are facts.
fn policy_map(files: &Files, labels: usize) -> PathBuf {
    let facts: Map<String, Value> = (0..labels)
        .map(|at| {
            let name = format!("label{at}");
            (name.clone(), json!({ "field": name, "type": "str" }))
        })
        .collect();
    let tools: Map<String, Value> = TOOLS
        .into_iter()
        .map(|(name, action, kind)| {
            let tool = json!({
                "action": action,
                "resource_kind": kind,
                "resource_id_arg": "id",
                "arg_facts": facts,
            });
            (name.to_string(), tool)
        })
        .collect();
    let path = files.dir.path().join("policy-map.json");
    fs::write(&path, json!({ "tools": tools }).to_string()).unwrap();
    path
}

/// A running proxy that is asked one request at a time.
struct Session {
    client: HeldChild,
    asked: usize,
    sentinel: PathBuf,
}

impl Session {
    fn start(case: &Case, files: &Files, capture: Option<&Path>, labels: usize) -> Self {
        let sentinel = files.dir.path().join("upstream");
        // A case with two calls uses its files twice, and the count of the first would still be read.
        let _ = fs::remove_file(&sentinel);
        let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"));
        command.args(files.options(case));
        command.arg("--policy-map").arg(policy_map(files, labels));
        if let Some(records) = capture {
            command.arg("--capture").arg(records);
        }
        command.args(["--", "sh", "-c", UPSTREAM]).arg(&sentinel);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let child = command.stderr(Stdio::piped()).spawn().unwrap();
        Self {
            client: HeldChild::new(child),
            asked: 0,
            sentinel,
        }
    }

    /// The answer to one call with these arguments beside the resource, or nothing if it ended.
    fn call(&mut self, case: &Case, arguments: Value) -> Option<Value> {
        let mut arguments = arguments;
        arguments["id"] = json!(case.request.resource_id);
        let params = json!({ "name": case.tool, "arguments": arguments });
        let call = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params });
        // A proxy that has ended reads nothing.
        self.client.send(format!("{call}\n").as_bytes());
        self.asked += 1;
        let answer = self.client.frame(self.asked)?;
        Some(serde_json::from_str(&answer).unwrap())
    }

    /// Requests that reached the upstream server. The proxy can answer before its upstream runs,
    /// so this waits for the start.
    fn forwarded(&self) -> Option<usize> {
        held_client::wait_for_file(&self.sentinel);
        let received = fs::read_to_string(&self.sentinel).ok()?;
        Some(received.lines().count())
    }

    /// Ends the input and waits for the exit. The output is what followed the answers.
    fn end(mut self) -> Output {
        self.client.finish_input(Vec::new());
        let mut output = self.client.ended_within(Duration::from_secs(60));
        let mut lines = output.stdout.split_inclusive(|byte| *byte == b'\n');
        output.stdout = lines.by_ref().skip(self.asked).flatten().copied().collect();
        output
    }
}

fn no_arguments() -> Value {
    json!({})
}

fn reason(answer: &Value) -> Option<String> {
    let error = answer.get("error")?;
    assert_eq!(error["code"], -32001, "{answer}");
    Some(error["data"]["reason"].as_str().unwrap().to_string())
}

fn causes(case: &Case, files: &Files, records: &Path) -> Vec<EntryCause> {
    let accepted = AcceptedTrust::new(false, vec![case.binding()]);
    let store = DirectoryRecords::for_replay(records);
    let report = replay_ledger(&files.ledger, &store, &accepted, None);
    let all = report
        .entries()
        .iter()
        .all(|entry| entry.cause == EntryCause::Reproduced);
    assert_eq!(report.result() == ReplayResult::Reproduced, all);
    report.entries().iter().map(|entry| entry.cause).collect()
}

#[test]
fn hf212_mcp_decides_alike_with_capture_and_each_record_replays() {
    let mut plain: BTreeMap<&str, Files> = BTreeMap::new();
    let mut left_out = ALTERED.to_vec();
    // The proxy refuses to start for another actor than that of the chain.
    left_out.push("wrong_actor");
    run(&left_out, |case, files| {
        let off = plain.entry(case.name).or_insert_with(|| case.files());
        let records = records_dir(files);
        let mut sessions = [
            Session::start(case, off, None, 0),
            Session::start(case, files, Some(&records), 0),
        ];
        let answers = sessions
            .each_mut()
            .map(|session| session.call(case, no_arguments()).unwrap());
        assert_eq!(answers[0], answers[1], "{}", case.name);
        let reason = reason(&answers[0]);
        for session in sessions {
            let forwarded = session.forwarded();
            assert_eq!(forwarded, Some(usize::from(reason.is_none())));
            let output = session.end();
            assert_eq!(output.status.code(), Some(0), "{}", case.name);
            assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        }
        assert_eq!(content(&files.ledger), content(&off.ledger));
        assert!(!off.dir.path().join("records").exists());
        let causes = causes(case, files, &records);
        let decisions = content(&files.ledger).0.len();
        assert_eq!(causes, vec![EntryCause::Reproduced; decisions]);
        assert_eq!(fs::read_dir(&records).unwrap().count(), decisions);
        reason
    });
}

/// Replaces the grants of `files` by those of `next`, each in one step.
fn replace_chain(files: &Files, next: &Files) {
    for (current, replacement) in files.chain.iter().zip(&next.chain) {
        fs::rename(replacement, current).unwrap();
    }
}

#[test]
fn hf212_mcp_records_a_reloaded_chain_with_its_own_envelopes() {
    // Two chains of two grants, by the same root signer and to the same agent.
    let (first, second) = (case("limit_used"), case("revoked_ledger"));
    let (files, next) = (first.files(), second.files());
    let first_words = fs::read_to_string(&files.chain[0]).unwrap();
    let second_words = fs::read_to_string(&next.chain[0]).unwrap();
    assert_ne!(first_words, second_words);
    let records = records_dir(&files);
    let mut session = Session::start(&first, &files, Some(&records), 0);
    let answer = session.call(&first, no_arguments()).unwrap();
    assert_eq!(answer.get("error"), None);
    replace_chain(&files, &next);
    let answer = session.call(&first, no_arguments()).unwrap();
    assert_eq!(answer.get("error"), None, "{answer}");
    assert_eq!(session.forwarded(), Some(2));
    assert_eq!(session.end().status.code(), Some(0));
    assert_eq!(
        causes(&first, &files, &records),
        [EntryCause::Reproduced; 2]
    );
}

#[test]
fn hf212_mcp_ends_when_the_record_of_a_permit_cannot_be_written() {
    let case = case("permit_one");
    let files = case.files();
    let records = records_dir(&files);
    let mut session = Session::start(&case, &files, Some(&records), 0);
    let first = session.call(&case, no_arguments()).unwrap();
    assert_eq!(first.get("error"), None);
    let moved = files.dir.path().join("moved");
    fs::rename(&records, &moved).unwrap();
    let withheld = session.call(&case, no_arguments()).unwrap();
    let receipts = SqliteLedger::open_read_only(&files.ledger)
        .unwrap()
        .list_receipts()
        .unwrap();
    assert_eq!(receipts.len(), 2);
    let expected = json!({
        "code": -32603,
        "message": "the decision is recorded and charged but not captured; nothing ran",
        "data": {
            "code": "capture_write_failed",
            "receipt_hash": receipts[1].receipt().receipt_hash().to_string(),
        },
    });
    assert_eq!(withheld["error"], expected);
    assert_eq!(session.forwarded(), Some(1), "the permit was not forwarded");
    // The input is still open, so the proxy ends by itself.
    assert_eq!(session.call(&case, no_arguments()), None);
    let output = session.end();
    assert_eq!(output.status.code(), Some(1));
    let line: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(line["error"], "startup_failed");
    assert_eq!(content(&files.ledger).0.len(), 2, "no third decision");
    let replayed = causes(&case, &files, &moved);
    assert_eq!(replayed, [EntryCause::Reproduced, EntryCause::NoRecord]);
}

#[test]
fn hf212_mcp_serves_on_after_a_denial_without_a_record() {
    let case = case("other_owner");
    let files = case.files();
    let records = records_dir(&files);
    let mut session = Session::start(&case, &files, Some(&records), 0);
    // The first answer also shows that the directory passed its check at the start.
    for call in 0..3 {
        let answer = session.call(&case, no_arguments()).unwrap();
        assert_eq!(reason(&answer), case.reason());
        if call == 0 {
            fs::rename(&records, files.dir.path().join("moved")).unwrap();
        }
    }
    assert_eq!(session.forwarded(), Some(0));
    let output = session.end();
    assert_eq!(output.status.code(), Some(0));
    let ledger = SqliteLedger::open_read_only(&files.ledger).unwrap();
    let receipts = ledger.list_receipts().unwrap();
    let expected: Vec<Value> = receipts
        .iter()
        .skip(1)
        .map(|receipt| {
            json!({
                "error": "capture_failed",
                "code": "capture_write_failed",
                "receipt_hash": receipt.receipt().receipt_hash().to_string(),
                "message": "the denial is recorded but not captured",
            })
        })
        .collect();
    assert_eq!(expected.len(), 2);
    let stderr = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines, expected);
}

#[test]
fn hf212_mcp_serves_on_after_a_permit_that_is_too_large_to_record() {
    let case = case("permit_one");
    let files = case.files();
    let records = records_dir(&files);
    // One fact more than a record holds, each with a canary as its value.
    let labels = handfest_pep::MAX_RECORD_FACTS + 1;
    let mut session = Session::start(&case, &files, Some(&records), labels);
    let arguments: Map<String, Value> = (0..labels)
        .map(|at| (format!("label{at}"), json!("CANARY-fact")))
        .collect();
    let withheld = session.call(&case, Value::Object(arguments)).unwrap();
    assert_eq!(withheld["error"]["code"], -32603, "{withheld}");
    let data = &withheld["error"]["data"];
    assert_eq!(data["code"], "capture_record_too_large");
    assert!(!withheld.to_string().contains("CANARY"));
    assert_eq!(session.forwarded(), Some(0));

    let next = session.call(&case, no_arguments());
    let served = session.end();
    assert_eq!(served.status.code(), Some(0), "{served:?}");
    assert!(!String::from_utf8_lossy(&served.stderr).contains("CANARY"));
    let answer = next.expect("the proxy still serves");
    // Without its mapped arguments the next call is a pre-gate denial, which has no record.
    assert_eq!(answer["error"]["code"], -32001);
    let expected = [EntryCause::NoRecord, EntryCause::PreGateDenial];
    assert_eq!(causes(&case, &files, &records), expected);
}

#[test]
fn hf212_mcp_refuses_a_directory_before_the_ledger_and_the_upstream() {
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
        let session = Session::start(&case, &files, Some(directory), 0);
        let sentinel = session.sentinel.clone();
        let output = session.end();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
        let line: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(line["error"], "startup_failed");
        assert_eq!(line["code"], code);
        assert!(!files.ledger.exists(), "{code}");
        assert!(!sentinel.exists(), "{code}: upstream started");
    }
}

/// An argument that the map does not name is no input of the decision and is in no record.
#[test]
fn hf212_mcp_records_mapped_arguments_only() {
    let case = case("permit_one");
    let files = case.files();
    let records = records_dir(&files);
    let mut session = Session::start(&case, &files, Some(&records), 1);
    let arguments = json!({ "label0": "CANARY-fact", "note": "CANARY-unmapped" });
    let answer = session.call(&case, arguments).unwrap();
    assert_eq!(answer.get("error"), None, "{answer}");
    assert_eq!(session.end().status.code(), Some(0));
    let entry = fs::read_dir(&records).unwrap().next().unwrap().unwrap();
    let record = fs::read_to_string(entry.path()).unwrap();
    assert!(record.contains("CANARY-fact"));
    assert!(!record.contains("CANARY-unmapped"));
    assert_eq!(
        entry.metadata().unwrap().permissions().mode() & 0o7777,
        0o600
    );
}

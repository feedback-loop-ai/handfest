//! Tests that start the `handfest-mcp` binary with a scripted upstream process.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use handfest_core::ast::parse_rfc3339_utc;
use handfest_core::cnl::parse_mandate;
use handfest_ledger::SqliteLedger;
use handfest_mcp::HANDFEST_DENIED_ERROR_CODE;
use serde_json::{json, Value};
use tempfile::tempdir;

#[expect(
    dead_code,
    reason = "shared test utilities used selectively across integration test binaries"
)]
mod common;
use common::{sign_text, write_pr_chain_fixtures};

#[test]
fn subprocess_binary_smoke_test() {
    let dir = tempdir().unwrap();
    let (root_path, child_path, policy_path, ledger_path, _mid_kp, agent_kp, _chain) =
        write_pr_chain_fixtures(dir.path());
    let calls_log = dir.path().join("upstream_calls.log");

    let upstream_script = format!(
        "echo 'upstream diagnostic on stderr' >&2\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             *'\"method\":\"initialize\"'*) printf '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"capabilities\":{{}}}}}}\\n' ;;\n\
             *'\"method\":\"notifications/initialized\"'*) : ;;\n\
             *'\"method\":\"tools/list\"'*) printf '{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"tools\":[{{\"name\":\"merge_pr\"}},{{\"name\":\"delete_repo\"}},{{\"name\":\"unmapped_tool\"}}]}}}}\\n' ;;\n\
             *'\"method\":\"tools/call\"'*) echo \"$line\" >> '{}'; printf '{{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{{\"ok\":true}}}}\\n' ;;\n\
           esac\n\
         done",
        calls_log.display()
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"))
        .args([
            "--chain",
            root_path.to_str().unwrap(),
            child_path.to_str().unwrap(),
            "--ledger",
            ledger_path.to_str().unwrap(),
            "--unpinned",
            "--actor-key",
            &agent_kp.key_id().to_string(),
            "--policy-map",
            policy_path.to_str().unwrap(),
            "--now",
            "2026-06-01T00:00:00Z",
            "--",
            "sh",
            "-c",
            &upstream_script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn handfest-mcp binary");

    write_smoke_session_frames(child.stdin.take().unwrap());

    let output = child.wait_with_output().expect("wait handfest-mcp");
    assert!(
        output.status.success(),
        "handfest-mcp failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("upstream diagnostic on stderr"));

    let stdout_lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("stdout line is pure JSON-RPC"))
        .collect();
    assert_eq!(stdout_lines.len(), 4);
    assert_eq!(
        stdout_lines[1]["result"]["tools"],
        json!([{"name": "merge_pr"}])
    );
    assert_eq!(stdout_lines[2]["result"]["ok"], json!(true));
    assert_eq!(
        stdout_lines[3]["error"]["code"],
        json!(HANDFEST_DENIED_ERROR_CODE)
    );
    assert!(stdout_lines[3]["error"]["data"]["receipt_hash"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));

    let logged = fs::read_to_string(&calls_log).unwrap();
    assert_eq!(logged.lines().count(), 1);
    assert!(logged.contains("merge_pr"));

    let ledger = SqliteLedger::open_read_only(&ledger_path).unwrap();
    let (count, record) = ledger.audit_snapshot(Some(&agent_kp.key_id())).unwrap();
    assert_eq!(count, 2);
    let record = record.unwrap();
    assert_eq!(record.permits, 1);
    assert_eq!(record.denies, 1);
}

#[test]
fn subprocess_startup_fail_fast_rejects_widened_chain_before_spawning_upstream() {
    let dir = tempdir().unwrap();
    let (root_path, _child_path, policy_path, ledger_path, mid_kp, agent_kp, signed_chain) =
        write_pr_chain_fixtures(dir.path());
    let widened_path = dir.path().join("widened.signed.json");
    let sentinel_path = dir.path().join("must_not_exist");

    let valid_from = parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap();
    let valid_until = parse_rfc3339_utc("2027-01-01T00:00:00Z").unwrap();
    let root_ast = parse_mandate(&signed_chain[0].canonical_words).unwrap();
    let root_id = root_ast.try_mandate_id().unwrap();
    let widened_text = format!(
        "HANDFEST v1\n\
         PARENT {root_id}\n\
         FROM agent \"Orchestrator\" (key: {mid})\n\
         TO agent \"Worker\" (key: {agent})\n\
         DELEGATION max 0 hops\n\
         ALLOW git.repo.delete\n\
         ON repo \"org/app\"\n\
         LIMIT 2 calls\n",
        mid = mid_kp.key_id(),
        agent = agent_kp.key_id(),
    );
    let (widened_signed, _) = sign_text(&mid_kp, &widened_text, valid_from, valid_until);
    fs::write(
        &widened_path,
        serde_json::to_string_pretty(&widened_signed).unwrap(),
    )
    .unwrap();

    let fail_output = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"))
        .args([
            "--chain",
            root_path.to_str().unwrap(),
            widened_path.to_str().unwrap(),
            "--ledger",
            ledger_path.to_str().unwrap(),
            "--unpinned",
            "--actor-key",
            &agent_kp.key_id().to_string(),
            "--policy-map",
            policy_path.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!("touch '{}'", sentinel_path.display()),
        ])
        .output()
        .expect("run handfest-mcp fail-fast");

    assert!(!fail_output.status.success());
    assert!(
        !sentinel_path.exists(),
        "upstream must NEVER be spawned when startup chain verification fails"
    );
    assert!(String::from_utf8_lossy(&fail_output.stderr).contains("attenuation"));
}

#[test]
fn subprocess_kills_blocked_upstream_without_hanging_on_client_eof_and_error() {
    let dir = tempdir().unwrap();
    let (root_path, child_path, policy_path, ledger_path, _mid_kp, agent_kp, _chain) =
        write_pr_chain_fixtures(dir.path());

    for send_oversized_error in [false, true] {
        let started = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"))
            .args([
                "--chain",
                root_path.to_str().unwrap(),
                child_path.to_str().unwrap(),
                "--ledger",
                ledger_path.to_str().unwrap(),
                "--unpinned",
                "--actor-key",
                &agent_kp.key_id().to_string(),
                "--policy-map",
                policy_path.to_str().unwrap(),
                "--now",
                "2026-06-01T00:00:00Z",
                "--",
                "sh",
                "-c",
                "exec sleep 30",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn handfest-mcp with blocked upstream");

        {
            let mut stdin = child.stdin.take().unwrap();
            if send_oversized_error {
                let huge = "a".repeat(1024 * 1024 + 32);
                let _ = writeln!(stdin, "{huge}");
            }
        }
        let output = child.wait_with_output().expect("wait handfest-mcp");
        let elapsed = started.elapsed();

        if send_oversized_error {
            assert!(!output.status.success());
        } else {
            assert!(
                output.status.success(),
                "handfest-mcp should exit cleanly on EOF: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert!(
            elapsed < Duration::from_secs(5),
            "handfest-mcp hung waiting on blocked upstream (error={send_oversized_error}): {elapsed:?}"
        );
    }
}

fn write_smoke_session_frames(mut stdin: std::process::ChildStdin) {
    for line in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"merge_pr","arguments":{"repo":"org/app"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_repo","arguments":{"repo":"org/app"}}}"#,
    ] {
        writeln!(stdin, "{line}").unwrap();
    }
}

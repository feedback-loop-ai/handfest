//! The MCP enforcement point on chains that pin a profile it has no definition for (HF-201).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use handfest_anchors::{verify_chain, SignedMandate};
use handfest_core::ast::parse_rfc3339_utc;
use handfest_core::gate::DecisionReceipt;
use handfest_core::Verdict;
use handfest_ledger::SqliteLedger;
use handfest_mcp::{FixedClock, McpProxy, ProxyError, ToolPolicyMap, HANDFEST_DENIED_ERROR_CODE};
use serde_json::{json, Value};

#[expect(
    dead_code,
    reason = "shared test utilities used selectively across integration test binaries"
)]
mod common;
#[path = "../../handfest-pep/tests/common/profiled_chains.rs"]
mod profiled_chains;

fn policy() -> Value {
    let [action, resource_kind, resource_id] = profiled_chains::REQUEST;
    json!({ "tools": { "send": {
        "action": action,
        "resource_kind": resource_kind,
        "static_resource_id": resource_id,
    } } })
}

fn write_chain(dir: &Path, chain: &[SignedMandate]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for (hop, signed) in chain.iter().enumerate() {
        let path = dir.join(format!("hop{hop}.json"));
        let staged = path.with_extension("tmp");
        fs::write(&staged, serde_json::to_string(signed).unwrap()).unwrap();
        fs::rename(&staged, &path).unwrap();
        paths.push(path);
    }
    paths
}

/// Persisted receipts. The listing refuses a quota row whose mandate has no permit.
fn receipts(dir: &Path) -> Vec<DecisionReceipt> {
    let ledger = SqliteLedger::open(dir.join("ledger.sqlite")).unwrap();
    ledger.list_receipts().unwrap()
}

/// Builds a proxy that watches chain files in `dir` when `files`, or one on the verified chain.
fn build(
    dir: &Path,
    chain: &[SignedMandate],
    files: bool,
) -> Result<McpProxy<FixedClock>, ProxyError> {
    let actor = profiled_chains::key(3).key_id();
    let policy: ToolPolicyMap = serde_json::from_value(policy()).unwrap();
    let ledger = SqliteLedger::open(dir.join("ledger.sqlite")).unwrap();
    let clock = FixedClock::new(parse_rfc3339_utc(profiled_chains::NOW).unwrap());
    if files {
        McpProxy::from_chain_files(write_chain(dir, chain), actor, policy, ledger, clock)
    } else {
        McpProxy::new(verify_chain(chain).unwrap(), actor, policy, ledger, clock)
    }
}

/// One client session with an upstream that answers and records every request it receives.
struct Session {
    client: common::PipeWriter,
    replies: BufReader<common::PipeReader>,
    upstream: Arc<Mutex<Vec<String>>>,
    threads: [thread::JoinHandle<()>; 2],
}

impl Session {
    fn start(mut proxy: McpProxy<FixedClock>) -> Self {
        let (client, client_in) = common::mem_pipe();
        let (mut client_out, replies) = common::mem_pipe();
        let (to_upstream, upstream_in) = common::mem_pipe();
        let (mut upstream_out, from_upstream) = common::mem_pipe();
        let upstream = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&upstream);
        let serve = thread::spawn(move || {
            for line in upstream_in.lines() {
                let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
                let method = request["method"].as_str().unwrap().to_string();
                seen.lock().unwrap().push(method);
                let tools = json!({ "tools": [{ "name": "send" }] });
                let reply = json!({ "jsonrpc": "2.0", "id": request["id"], "result": tools });
                writeln!(upstream_out, "{reply}").unwrap();
            }
        });
        let run = thread::spawn(move || {
            proxy
                .run(client_in, &mut client_out, to_upstream, from_upstream)
                .unwrap();
        });
        Self {
            client,
            replies,
            upstream,
            threads: [run, serve],
        }
    }

    fn send(&mut self, method: &str) -> Value {
        let params = json!({ "name": "send", "arguments": {} });
        let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        writeln!(self.client, "{request}").unwrap();
        let mut line = String::new();
        self.replies.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// Methods of the requests that reached the upstream so far.
    fn forwarded(&self) -> Vec<String> {
        self.upstream.lock().unwrap().clone()
    }

    fn finish(self) {
        drop(self.client);
        for thread in self.threads {
            thread.join().unwrap();
        }
    }
}

#[test]
fn no_proxy_is_built_on_a_chain_with_a_profiled_hop() {
    for files in [false, true] {
        for refused in profiled_chains::refused() {
            let dir = tempfile::TempDir::new().unwrap();
            let built = build(dir.path(), &refused.signed, files);
            let error = built.map(drop).unwrap_err();
            let ProxyError::ChainStructure(error) = error else {
                panic!("{}: {error:?}", refused.shape);
            };
            assert_eq!(error, refused.error, "{}", refused.shape);
            assert_eq!(receipts(dir.path()), []);
        }
        let dir = tempfile::TempDir::new().unwrap();
        let proxy = build(dir.path(), &profiled_chains::control(5), files).unwrap();
        let mut session = Session::start(proxy);
        assert_eq!(session.send("tools/call")["error"], Value::Null);
        assert_eq!(session.forwarded(), ["tools/call"]);
        session.finish();
        assert_eq!(receipts(dir.path())[0].verdict, Verdict::Permit);
    }
}

#[test]
fn a_reload_to_a_chain_with_a_profiled_hop_forwards_nothing() {
    for order in [["tools/call", "tools/list"], ["tools/list", "tools/call"]] {
        for refused in profiled_chains::refused() {
            let dir = tempfile::TempDir::new().unwrap();
            let proxy = build(dir.path(), &profiled_chains::control(5), true).unwrap();
            let mut session = Session::start(proxy);
            write_chain(dir.path(), &refused.signed);
            let reason = format!(
                "mandate chain reload failed: invalid mandate chain: {}",
                refused.error
            );
            for method in order {
                let reply = session.send(method);
                let error = &reply["error"];
                assert_eq!(error["code"], HANDFEST_DENIED_ERROR_CODE, "{reply}");
                let message = error["message"].as_str().unwrap();
                assert!(message.contains(&reason), "{message}");
            }
            assert!(session.forwarded().is_empty(), "{}", refused.shape);
            let [denial] = &receipts(dir.path())[..] else {
                panic!("tools/call alone records its reload denial");
            };
            assert_eq!(denial.verdict, Verdict::Deny { reason });
            assert!(denial.chain_ids.is_empty(), "{}", refused.shape);

            // Another unprofiled chain restores the session.
            write_chain(dir.path(), &profiled_chains::control(4));
            for method in order {
                assert_eq!(session.send(method)["error"], Value::Null);
            }
            assert_eq!(session.forwarded(), order);
            session.finish();
            assert_eq!(receipts(dir.path())[1].verdict, Verdict::Permit);
        }
    }
}

/// Runs the binary on `chain` with an upstream that leaves a marker and exits.
fn run_binary(dir: &Path, chain: &[SignedMandate]) -> Output {
    fs::write(dir.join("policy.json"), policy().to_string()).unwrap();
    let actor = profiled_chains::key(3).key_id().to_string();
    Command::new(env!("CARGO_BIN_EXE_handfest-mcp"))
        .current_dir(dir)
        .arg("--chain")
        .args(write_chain(dir, chain))
        .args(["--ledger", "ledger.sqlite", "--policy-map", "policy.json"])
        .args(["--actor-key", &actor, "--now", profiled_chains::NOW])
        .args(["--", "sh", "-c", "touch marker; cat"])
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn the_binary_never_spawns_the_upstream_on_a_chain_with_a_profiled_hop() {
    for refused in profiled_chains::refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let output = run_binary(dir.path(), &refused.signed);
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
        assert_eq!(receipts(dir.path()), []);
    }
    let dir = tempfile::TempDir::new().unwrap();
    let output = run_binary(dir.path(), &profiled_chains::control(5));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!((output.status.code(), stderr.as_str()), (Some(0), ""));
    assert!(dir.path().join("marker").exists());
}

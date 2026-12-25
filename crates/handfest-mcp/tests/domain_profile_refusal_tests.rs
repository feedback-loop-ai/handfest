//! The MCP enforcement point on chains that pin a profile it has no definition for (HF-201).

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use handfest_anchors::{verify_chain, AnchorRevocationAuthenticator, SignedMandate};
use handfest_core::ast::{parse_rfc3339_utc, MandateId};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::trust::TrustPolicy;
use handfest_ledger::{RecordedDecision, SqliteLedger};
use handfest_mcp::{FixedClock, McpProxy, ProxyError, ToolPolicyMap, HANDFEST_DENIED_ERROR_CODE};
use serde_json::{json, Value};

#[expect(
    dead_code,
    reason = "shared test utilities used selectively across integration test binaries"
)]
mod common;
#[path = "../../handfest-pep/tests/common/profiled_chains.rs"]
mod profiled_chains;
#[path = "../../handfest-pep/tests/common/profiled_rows.rs"]
mod profiled_rows;
#[path = "../../handfest-pep/tests/common/profiled_trust.rs"]
mod profiled_trust;
use profiled_rows::Row;

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
#[path = "support/held_client.rs"]
mod held_client;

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
fn receipts(dir: &Path) -> Vec<RecordedDecision> {
    let ledger = SqliteLedger::open(dir.join("ledger.sqlite")).unwrap();
    ledger.list_receipts().unwrap()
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

type Proxy = McpProxy<FixedClock, SqliteLedger<AnchorRevocationAuthenticator>>;

/// Builds a proxy that watches chain files in `dir` when `files`, or one on the verified chain,
/// under the trust policy of `owner`.
fn build(
    dir: &Path,
    chain: &[SignedMandate],
    files: bool,
    owner: Option<u8>,
) -> Result<Proxy, ProxyError> {
    let actor = profiled_chains::key(3).key_id();
    let policy: ToolPolicyMap = serde_json::from_value(policy()).unwrap();
    let ledger = SqliteLedger::open(dir.join("ledger.sqlite"))
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
    let clock = FixedClock::new(parse_rfc3339_utc(profiled_chains::NOW).unwrap());
    let proxy = if files {
        McpProxy::from_chain_files(write_chain(dir, chain), actor, policy, ledger, clock)
    } else {
        McpProxy::new(verify_chain(chain).unwrap(), actor, policy, ledger, clock)
    }?;
    let Some(owner) = owner else {
        return Ok(proxy);
    };
    let trust = TrustPolicy::from_json_bytes(profiled_trust::document(owner).as_bytes());
    Ok(proxy.with_trust_policy(trust.and_then(|trust| trust.bind(None)).unwrap()))
}

/// One client session with an upstream that answers and records every request it receives.
struct Session {
    client: common::PipeWriter,
    replies: BufReader<common::PipeReader>,
    upstream: Arc<Mutex<Vec<String>>>,
    threads: [thread::JoinHandle<()>; 2],
}

impl Session {
    fn start(mut proxy: Proxy) -> Self {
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
            let built = build(dir.path(), &refused.signed, files, None);
            let error = built.map(drop).unwrap_err();
            let ProxyError::ChainStructure(error) = error else {
                panic!("{}: {error:?}", refused.shape);
            };
            assert_eq!(error, refused.error, "{}", refused.shape);
            assert_eq!(receipts(dir.path()), []);
        }
        let dir = tempfile::TempDir::new().unwrap();
        let proxy = build(dir.path(), &profiled_chains::control(5), files, None).unwrap();
        let mut session = Session::start(proxy);
        assert_eq!(session.send("tools/call")["error"], Value::Null);
        assert_eq!(session.forwarded(), ["tools/call"]);
        session.finish();
        assert_ruled(&receipts(dir.path())[0], None);
    }
}

#[test]
fn a_reload_to_a_chain_with_a_profiled_hop_forwards_nothing() {
    for owner in [None, Some(0)] {
        reload_to_every_refused_shape(owner);
    }
}

fn reload_to_every_refused_shape(owner: Option<u8>) {
    for order in [["tools/call", "tools/list"], ["tools/list", "tools/call"]] {
        for refused in profiled_chains::refused() {
            let dir = tempfile::TempDir::new().unwrap();
            let proxy = build(dir.path(), &profiled_chains::control(5), true, owner).unwrap();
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
            assert_ruled(denial, Some((RefusalCode::PreGate, &reason)));
            assert!(denial.receipt().chain_ids().is_empty(), "{}", refused.shape);

            // Another unprofiled chain restores the session.
            write_chain(dir.path(), &profiled_chains::control(4));
            for method in order {
                let reply = session.send(method);
                assert_eq!(reply["error"], Value::Null);
                let offered = json!([{ "name": "send" }]);
                assert_eq!(reply["result"]["tools"], offered, "{reply}");
            }
            assert_eq!(session.forwarded(), order);
            session.finish();
            assert_ruled(&receipts(dir.path())[1], None);
        }
    }
}

/// The binary on `chain` with an upstream that leaves a marker.
fn binary(dir: &Path, chain: &[SignedMandate], owner: Option<u8>) -> Command {
    fs::write(dir.join("policy.json"), policy().to_string()).unwrap();
    let actor = profiled_chains::key(3).key_id().to_string();
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"));
    command
        .current_dir(dir)
        .arg("--chain")
        .args(write_chain(dir, chain))
        .args(["--ledger", "ledger.sqlite", "--policy-map", "policy.json"])
        .args(["--actor-key", &actor, "--now", profiled_chains::NOW])
        .args(profiled_trust::options(dir, owner))
        .args(["--", "sh", "-c", "touch marker; cat"]);
    command
}

/// A run that is refused, with an empty input.
fn run_binary(dir: &Path, chain: &[SignedMandate], owner: Option<u8>) -> Output {
    let mut command = binary(dir, chain, owner);
    command.stdin(Stdio::null()).output().unwrap()
}

#[test]
fn the_binary_never_spawns_the_upstream_on_a_chain_with_a_profiled_hop() {
    let trials = profiled_trust::OWNERS.into_iter();
    for (owner, refused) in
        trials.flat_map(|owner| profiled_chains::refused().map(|refused| (owner, refused)))
    {
        let dir = tempfile::TempDir::new().unwrap();
        let output = run_binary(dir.path(), &refused.signed, owner);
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
    for owner in profiled_trust::OWNERS {
        let dir = tempfile::TempDir::new().unwrap();
        let mut control = binary(dir.path(), &profiled_chains::control(5), owner);
        control.stdin(Stdio::piped()).stdout(Stdio::piped());
        let child = control.stderr(Stdio::piped()).spawn().unwrap();
        let marker = dir.path().join("marker");
        let output = held_client::run_beside_started_upstream(child, &marker);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!((output.status.code(), stderr.as_str()), (Some(0), ""));
        assert!(dir.path().join("marker").exists());
    }
}

/// Sends one request to `proxy` and returns the reply, whether the upstream saw anything, and the
/// error that ended the run.
fn ask(proxy: &mut Proxy, method: &str) -> (Value, bool, Option<String>) {
    let params = json!({ "name": "send", "arguments": {} });
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let (mut client, client_in) = common::mem_pipe();
    let (to_upstream, mut upstream_in) = common::mem_pipe();
    let (upstream_out, from_upstream) = common::mem_pipe();
    writeln!(client, "{request}").unwrap();
    drop(client);
    // An upstream that answers nothing and exits when its input closes.
    let upstream = thread::spawn(move || {
        let mut seen = String::new();
        upstream_in.read_to_string(&mut seen).unwrap();
        drop(upstream_out);
        seen
    });
    let mut replies = Vec::new();
    let ended = proxy.run(client_in, &mut replies, to_upstream, from_upstream);
    let seen = upstream.join().unwrap();
    let reply = serde_json::from_slice(&replies).unwrap();
    (
        reply,
        !seen.is_empty(),
        ended.err().map(|err| err.to_string()),
    )
}

#[test]
fn a_stored_row_neither_admits_a_profiled_reload_nor_is_forgotten_after_it() {
    for owner in [None, Some(0)] {
        for row in [Row::Unrelated, Row::Revoking, Row::Bad] {
            let dir = tempfile::TempDir::new().unwrap();
            let chain = profiled_chains::control(5);
            let id = profiled_rows::record(&dir.path().join("ledger.sqlite"), &chain, row);
            let mut proxy = build(dir.path(), &chain, true, owner).unwrap();
            let [pinned, ..] = profiled_chains::refused();
            write_chain(dir.path(), &pinned.signed);
            let reason = format!(
                "mandate chain reload failed: invalid mandate chain: {}",
                pinned.error
            );
            // No chain is available, so no stored row is read. The refusal permits nothing.
            for method in ["tools/list", "tools/call"] {
                let (reply, forwarded, ended) = ask(&mut proxy, method);
                let message = reply["error"]["message"].as_str().unwrap();
                assert!(message.contains(&reason), "{row:?}: {message}");
                assert_eq!((forwarded, ended), (false, None), "{row:?} {method}");
            }
            let [denial] = &receipts(dir.path())[..] else {
                panic!("tools/call alone records its reload denial");
            };
            assert_ruled(denial, Some((RefusalCode::PreGate, &reason)));

            // The unprofiled chain comes back, and the row decides again.
            write_chain(dir.path(), &chain);
            if row == Row::Unrelated {
                continue;
            }
            let (reply, forwarded, ended) = ask(&mut proxy, "tools/call");
            assert!(!forwarded, "{row:?}");
            let message = reply["error"]["message"].as_str().unwrap();
            let expected = if row == Row::Bad {
                let failed = profiled_rows::failed(&id);
                assert_eq!(ended, Some(format!("ledger error: {failed}")));
                assert_eq!(receipts(dir.path()).len(), 1);
                failed
            } else {
                assert_eq!(ended, None);
                let root = MandateId::sha256(chain[0].canonical_words.as_bytes());
                format!("hop 0: mandate {root} revoked by {id}")
            };
            assert!(message.contains(&expected), "{message}");
        }
    }
}

#[test]
fn the_binary_refuses_a_profiled_chain_before_it_reads_a_bad_row() {
    for owner in profiled_trust::OWNERS {
        for refused in profiled_chains::refused() {
            let dir = tempfile::TempDir::new().unwrap();
            let db = dir.path().join("ledger.sqlite");
            profiled_rows::record(&db, &refused.signed, Row::Bad);
            let before = fs::read(&db).unwrap();
            let output = run_binary(dir.path(), &refused.signed, owner);
            assert_eq!(output.status.code(), Some(1), "{}", refused.shape);
            let error: Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(error["code"], "chain_invalid", "{error}");
            assert!(!dir.path().join("marker").exists(), "{}", refused.shape);
            assert!(before == fs::read(&db).unwrap(), "{}", refused.shape);
        }
    }
}

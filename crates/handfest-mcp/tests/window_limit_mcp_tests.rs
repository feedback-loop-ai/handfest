//! A limit over a period of time at the MCP proxy, and tool discovery that does not consider it.

#[expect(
    dead_code,
    reason = "shared test utilities used selectively across integration test binaries"
)]
mod common;

use std::io::{BufRead, Cursor, Write};
use std::thread;
use std::time::Duration;

use common::mem_pipe;
use handfest_anchors::Ed25519Keypair;
use handfest_core::cnl::parse_mandate;
use handfest_ledger::SqliteLedger;
use handfest_mcp::{
    verify_mandate_chain, FixedClock, McpProxy, ToolPolicyMap, HANDFEST_DENIED_ERROR_CODE,
};
use serde_json::{json, Value};
use tempfile::TempDir;

const TEN: i64 = 1_760_000_400;
/// Far above what an answer takes once the client's input has ended.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// Sends one request through the proxy. Returns the response and the number of frames that
/// reached the upstream server.
fn exchange(proxy: &mut McpProxy<FixedClock, SqliteLedger>, request: &Value) -> (Value, usize) {
    let (upstream_in, received) = mem_pipe();
    let (mut answers, upstream_out) = mem_pipe();
    let upstream = thread::spawn(move || {
        let mut frames = 0;
        for line in received.lines() {
            let frame: Value = serde_json::from_str(&line.unwrap()).unwrap();
            let result = json!({ "tools": [{ "name": "merge" }, { "name": "delete" }] });
            let answer = json!({ "jsonrpc": "2.0", "id": frame["id"], "result": result });
            writeln!(answers, "{answer}").unwrap();
            frames += 1;
        }
        frames
    });
    let mut output = Vec::new();
    let input = Cursor::new(format!("{request}\n"));
    proxy
        .run(input, &mut output, upstream_in, upstream_out)
        .unwrap();
    let response = serde_json::from_slice(&output).unwrap();
    (response, upstream.join().unwrap())
}

#[test]
fn hf206_mcp_enforces_and_lists_as_before() {
    let dir = TempDir::new().unwrap();
    let [owner, agent] = [1, 2].map(|seed| Ed25519Keypair::from_secret_bytes([seed; 32]));
    let words = format!(
        "HANDFEST v1\nFROM org \"acme\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"app\"\nLIMIT 1 call in any 1 hour\n",
        owner.key_id(),
        agent.key_id()
    );
    let id = parse_mandate(&words).unwrap().mandate_id();
    let signed = owner
        .sign_mandate(&words, "local-ed25519", TEN - 10, TEN + 86_400)
        .unwrap();
    let chain = verify_mandate_chain(&[signed]).unwrap();
    let tool = |action: &str| json!({ "action": action, "resource_kind": "repo", "resource_id_arg": "id" });
    let map: ToolPolicyMap = serde_json::from_value(json!({
        "tools": { "merge": tool("git.pr.merge"), "delete": tool("git.repo.delete") }
    }))
    .unwrap();

    // Every request opens the ledger again, as a new process does.
    let send = |now: i64, request: &Value| {
        let ledger = SqliteLedger::open(dir.path().join("ledger.sqlite")).unwrap();
        let clock = FixedClock::new(now);
        let mut proxy = McpProxy::new(chain.clone(), agent.key_id(), map.clone(), ledger, clock)
            .unwrap()
            .with_shutdown_timeout(ANSWER_TIMEOUT);
        exchange(&mut proxy, request)
    };
    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let params = json!({ "name": "merge", "arguments": { "id": "app" } });
    let call = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params });

    let listed = send(TEN, &list);
    assert_eq!(
        listed.0["result"],
        json!({ "tools": [{ "name": "merge" }] })
    );
    let (permitted, forwarded) = send(TEN, &call);
    assert_eq!((permitted.get("error"), forwarded), (None, 1));

    let (denied, forwarded) = send(TEN + 3_600, &call);
    assert_eq!(forwarded, 0);
    assert_eq!(denied["error"]["code"], HANDFEST_DENIED_ERROR_CODE);
    let mut data = denied["error"]["data"].clone();
    let hash = data.as_object_mut().unwrap().remove("receipt_hash");
    assert!(hash.unwrap().as_str().unwrap().starts_with("sha256:"));
    let reason = format!("hop 0 ({id}): call quota exhausted (1/1 in any 1 hour)");
    assert_eq!(data, json!({ "reason": reason }));

    // Discovery shows the same tools while the window is full.
    assert_eq!(send(TEN + 3_600, &list), listed);
    let (again, forwarded) = send(TEN + 3_601, &call);
    assert_eq!((again.get("error"), forwarded), (None, 1));
}

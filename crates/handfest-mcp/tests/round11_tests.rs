use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use handfest_anchors::{
    AnchorError, AnchorVerifier, AssuranceLevel, Ed25519Keypair, SignedMandate,
};
use handfest_core::ast::{parse_rfc3339_utc, KeyId};
use handfest_core::cnl::{parse_canonical, parse_mandate, try_render_canonical};
use handfest_core::gate::{VerifiedAnchorProof, VerifiedMandate};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use handfest_mcp::{
    verify_mandate_chain, verify_mandate_chain_with, FixedClock, McpProxy, ProxyError,
    ToolPolicyMap,
};
use serde_json::{json, Value};

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
#[path = "support/held_client.rs"]
mod held_client;

#[derive(Default)]
struct PipeBuf {
    data: VecDeque<u8>,
    closed: bool,
}

#[derive(Clone, Default)]
struct SharedPipe {
    inner: Arc<(Mutex<PipeBuf>, Condvar)>,
}

struct PipeWriter(SharedPipe);
struct PipeReader(SharedPipe);

fn mem_pipe() -> (PipeWriter, BufReader<PipeReader>) {
    let pipe = SharedPipe::default();
    (PipeWriter(pipe.clone()), BufReader::new(PipeReader(pipe)))
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (lock, cv) = &*self.0.inner;
        let mut guard = lock.lock().unwrap();
        guard.data.extend(buf);
        cv.notify_all();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        let (lock, cv) = &*self.0.inner;
        let mut guard = lock.lock().unwrap();
        guard.closed = true;
        cv.notify_all();
    }
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (lock, cv) = &*self.0.inner;
        let mut guard = lock.lock().unwrap();
        while guard.data.is_empty() && !guard.closed {
            guard = cv.wait(guard).unwrap();
        }
        let mut n = 0;
        while n < buf.len() {
            if let Some(b) = guard.data.pop_front() {
                buf[n] = b;
                n += 1;
            } else {
                break;
            }
        }
        Ok(n)
    }
}

fn build_single_hop(
    allow: &str,
    on_clause: &str,
    where_block: &str,
) -> (Vec<VerifiedMandate>, Ed25519Keypair, i64) {
    let root_kp = Ed25519Keypair::generate();
    let agent_kp = Ed25519Keypair::generate();
    let valid_from = parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap();
    let valid_until = parse_rfc3339_utc("2027-01-01T00:00:00Z").unwrap();
    let now = parse_rfc3339_utc("2026-06-01T00:00:00Z").unwrap();
    let text = format!(
        "HANDFEST v1\n\
         FROM human \"Root\" (key: {})\n\
         TO agent \"Agent\" (key: {})\n\
         DELEGATION max 0 hops\n\
         ALLOW {allow}\n\
         ON {on_clause}\n\
         {where_block}",
        root_kp.key_id(),
        agent_kp.key_id(),
    );
    let signed = root_kp
        .sign_mandate(&text, "r11-test", valid_from, valid_until)
        .unwrap();
    let verified = verify_mandate_chain(&[signed]).unwrap();
    (verified, agent_kp, now)
}

const MALFORMED_CANCELS: &[&str] = &[
    r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":123}}"#,
    r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":null}}"#,
    r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"_meta":123}}"#,
    r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"_meta":{"a":1,"A":2}}}"#,
    r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"_meta":{"re\u017fpo":1}}}"#,
];

struct LineCountingWriter {
    buf: Vec<u8>,
    lines: usize,
    threshold: usize,
    reached_tx: Option<mpsc::SyncSender<()>>,
}

impl Write for LineCountingWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        self.lines += data.iter().filter(|&&b| b == b'\n').count();
        if self.lines >= self.threshold {
            if let Some(tx) = self.reached_tx.take() {
                let _ = tx.send(());
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Bounds a wait, so that a fault fails instead of hanging.
const HANG: Duration = Duration::from_secs(20);
const FENCE_NOTIF: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

#[test]
fn round11_malformed_cancel_reason_and_meta_preserve_active_request_and_do_not_forward() {
    for &bad_cancel in MALFORMED_CANCELS {
        let (verified, agent_kp, now) = build_single_hop("ops.run", "target \"staging\"", "");
        let mut proxy = McpProxy::new(
            verified,
            agent_kp.key_id(),
            ToolPolicyMap::from_json_str(r#"{"tools":{}}"#).unwrap(),
            SqliteLedger::open_in_memory().unwrap(),
            FixedClock::new(now),
        )
        .unwrap();

        let (mut client_w, client_r) = mem_pipe();
        let (up_in_w, mut up_in_r) = mem_pipe();
        let (mut up_out_w, up_out_r) = mem_pipe();
        let (ping_seen_tx, ping_seen_rx) = mpsc::sync_channel(1);
        let (answered_tx, answered_rx) = mpsc::sync_channel(1);
        let (fence_seen_tx, fence_seen_rx) = mpsc::sync_channel(1);

        let upstream = thread::spawn(move || {
            let mut forwarded = Vec::new();
            let mut line = String::new();
            assert!(up_in_r.read_line(&mut line).unwrap() > 0);
            forwarded.push(line.trim_end().to_string());
            ping_seen_tx.send(()).unwrap();

            // Wait until the FIFO fence arrives AFTER the proxy processed `bad_cancel` while id=1 is active.
            loop {
                line.clear();
                assert!(up_in_r.read_line(&mut line).unwrap() > 0);
                let trimmed = line.trim_end().to_string();
                let is_fence = trimmed == FENCE_NOTIF;
                forwarded.push(trimmed);
                if is_fence {
                    break;
                }
            }
            fence_seen_tx.send(()).unwrap();

            writeln!(
                up_out_w,
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"ok":true}}}}"#
            )
            .unwrap();
            loop {
                line.clear();
                if up_in_r.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                forwarded.push(line.trim_end().to_string());
            }
            forwarded
        });

        let bad_cancel_owned = bad_cancel.to_string();
        let client = thread::spawn(move || {
            writeln!(client_w, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
            ping_seen_rx.recv().unwrap();
            writeln!(client_w, "{bad_cancel_owned}").unwrap();
            writeln!(client_w, "{FENCE_NOTIF}").unwrap();
            fence_seen_rx.recv().unwrap();
            // The input ends only after the client has its answer.
            answered_rx.recv_timeout(HANG).unwrap();
        });

        let mut client_out = LineCountingWriter {
            buf: Vec::new(),
            lines: 0,
            threshold: 1,
            reached_tx: Some(answered_tx),
        };
        proxy
            .run(client_r, &mut client_out, up_in_w, up_out_r)
            .expect("session with malformed cancel must stay healthy");
        client.join().unwrap();
        let forwarded = upstream.join().unwrap();

        assert_eq!(
            forwarded,
            vec![r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, FENCE_NOTIF],
            "malformed cancel {bad_cancel} must NOT be forwarded upstream"
        );
        let resp: Value =
            serde_json::from_str(String::from_utf8(client_out.buf).unwrap().trim()).unwrap();
        assert_eq!(resp, json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}}));
    }
}

#[test]
fn round11_malformed_cancel_preserves_interleaved_budget() {
    for &bad_cancel in MALFORMED_CANCELS {
        let (verified, agent_kp, now) = build_single_hop("ops.run", "target \"staging\"", "");
        let mut proxy = McpProxy::new(
            verified,
            agent_kp.key_id(),
            ToolPolicyMap::from_json_str(r#"{"tools":{}}"#).unwrap(),
            SqliteLedger::open_in_memory().unwrap(),
            FixedClock::new(now),
        )
        .unwrap();

        let (mut client_w, client_r) = mem_pipe();
        let (up_in_w, mut up_in_r) = mem_pipe();
        let (mut up_out_w, up_out_r) = mem_pipe();
        let (six_hundred_tx, six_hundred_rx) = mpsc::sync_channel(1);
        let (ended_tx, ended_rx) = mpsc::sync_channel(1);

        let upstream = thread::spawn(move || {
            let mut line = String::new();
            assert!(up_in_r.read_line(&mut line).unwrap() > 0);
            for i in 0..600 {
                writeln!(
                    up_out_w,
                    r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"n":{i}}}}}"#
                )
                .unwrap();
            }
            // Wait until the FIFO fence arrives, proving `bad_cancel` was processed strictly
            // AFTER the proxy forwarded all 600 progress frames.
            loop {
                line.clear();
                if up_in_r.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if line.trim_end() == FENCE_NOTIF {
                    break;
                }
            }
            // Send ONLY 425 more frames (600 + 425 = 1025 > 1024, while 425 < 1024).
            for i in 600..1025 {
                if writeln!(
                    up_out_w,
                    r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"n":{i}}}}}"#
                )
                .is_err()
                {
                    break;
                }
            }
            let _ = writeln!(
                up_out_w,
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"ok":true}}}}"#
            );
        });

        let bad_cancel_owned = bad_cancel.to_string();
        let client = thread::spawn(move || {
            writeln!(client_w, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
            six_hundred_rx.recv().unwrap();
            writeln!(client_w, "{bad_cancel_owned}").unwrap();
            writeln!(client_w, "{FENCE_NOTIF}").unwrap();
            // The session has to end at its limit, not at the end of this input.
            ended_rx.recv_timeout(HANG).unwrap();
        });

        let mut client_out = LineCountingWriter {
            buf: Vec::new(),
            lines: 0,
            threshold: 600,
            reached_tx: Some(six_hundred_tx),
        };
        let res = proxy.run(client_r, &mut client_out, up_in_w, up_out_r);
        ended_tx.send(()).unwrap();
        client.join().unwrap();
        upstream.join().unwrap();
        assert!(
            matches!(
                res,
                Err(ProxyError::UpstreamProtocol(ref msg))
                    if msg.contains("exceeded maximum interleaved messages")
            ),
            "interleaved budget must remain enforced after {bad_cancel}, got {res:?}"
        );
    }
}

#[test]
fn round11_valid_cancel_reason_and_meta_cancels_and_forwards() {
    // Positive control: valid reason string + valid _meta object cancels and forwards.
    let (verified, agent_kp, now) = build_single_hop("ops.run", "target \"staging\"", "");
    let mut proxy = McpProxy::new(
        verified,
        agent_kp.key_id(),
        ToolPolicyMap::from_json_str(r#"{"tools":{}}"#).unwrap(),
        SqliteLedger::open_in_memory().unwrap(),
        FixedClock::new(now),
    )
    .unwrap();
    let (mut client_w, client_r) = mem_pipe();
    let (up_in_w, mut up_in_r) = mem_pipe();
    let (mut up_out_w, up_out_r) = mem_pipe();
    let (answered_tx, answered_rx) = mpsc::sync_channel(1);
    let (ping_tx, ping_rx) = mpsc::sync_channel(1);
    let valid_cancel = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"user abort","_meta":{"traceId":"abc"}}}"#;
    let upstream = thread::spawn(move || {
        let mut lines = Vec::new();
        for _ in 0..3 {
            let mut buf = String::new();
            up_in_r.read_line(&mut buf).unwrap();
            lines.push(buf.trim_end().to_string());
            if lines.len() == 1 {
                ping_tx.send(()).unwrap();
            }
        }
        writeln!(
            up_out_w,
            r#"{{"jsonrpc":"2.0","id":2,"result":{{"ok":true}}}}"#
        )
        .unwrap();
        lines
    });
    let client = thread::spawn(move || {
        writeln!(client_w, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
        ping_rx.recv().unwrap();
        writeln!(client_w, "{valid_cancel}").unwrap();
        writeln!(client_w, r#"{{"jsonrpc":"2.0","id":2,"method":"ping"}}"#).unwrap();
        // The input ends only after the client has its answer.
        answered_rx.recv_timeout(HANG).unwrap();
    });
    let mut client_out = LineCountingWriter {
        buf: Vec::new(),
        lines: 0,
        threshold: 1,
        reached_tx: Some(answered_tx),
    };
    proxy
        .run(client_r, &mut client_out, up_in_w, up_out_r)
        .expect("valid cancel must succeed");
    client.join().unwrap();
    let lines = upstream.join().unwrap();
    assert_eq!(lines[1], valid_cancel);
    let resp: Value =
        serde_json::from_str(String::from_utf8(client_out.buf).unwrap().trim()).unwrap();
    assert_eq!(resp["id"], json!(2));
}

struct CustomMutatingVerifier {
    override_assurance: Option<AssuranceLevel>,
    override_anchor_id: Option<String>,
    override_window: Option<(i64, i64)>,
    override_ast: Option<handfest_core::ast::HandfestAst>,
}

impl AnchorVerifier for CustomMutatingVerifier {
    fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        let ast = match &self.override_ast {
            Some(a) => a.clone(),
            None => parse_canonical(&signed.canonical_words)
                .map_err(AnchorError::NonCanonicalMandate)?,
        };
        let (valid_from, valid_until) = self
            .override_window
            .unwrap_or((signed.valid_from, signed.valid_until));
        Ok(VerifiedMandate::legacy(
            ast,
            VerifiedAnchorProof {
                anchor_id: self
                    .override_anchor_id
                    .clone()
                    .unwrap_or_else(|| signed.anchor_id.clone()),
                assurance: self.override_assurance.unwrap_or(AssuranceLevel::Passkey),
                signer_key: KeyId::parse(&signed.signer_key).unwrap(),
                actor_kind: ActorKind::Human,
                valid_from,
                valid_until,
            },
        ))
    }
}

#[test]
fn round11_verify_mandate_chain_with_enforces_postconditions_on_custom_verifier() {
    let from = parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap();
    let until = parse_rfc3339_utc("2027-01-01T00:00:00Z").unwrap();
    let ast = parse_mandate(
        "HANDFEST v1\n\
         FROM human \"Root\" (key: passkey:cred1)\n\
         TO agent \"Leaf\" (key: passkey:agent1)\n\
         DELEGATION max 0 hops\n\
         ALLOW git.pr.merge\n\
         ON repo \"org/*\"\n",
    )
    .unwrap();
    let signed = SignedMandate {
        canonical_words: try_render_canonical(&ast).unwrap(),
        anchor_id: "passkey-1".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: "passkey:cred1".to_string(),
        valid_from: from,
        valid_until: until,
        signature_hex: "00".repeat(64),
    };

    let v_assurance = CustomMutatingVerifier {
        override_assurance: Some(AssuranceLevel::QualifiedQes),
        override_anchor_id: None,
        override_window: None,
        override_ast: None,
    };
    assert!(matches!(
        verify_mandate_chain_with(&v_assurance, std::slice::from_ref(&signed)),
        Err(ProxyError::Anchor(AnchorError::ChainHop { hop: 0, ref source }))
            if matches!(source.as_ref(), AnchorError::UnsupportedAssurance { .. })
    ));

    let v_anchor = CustomMutatingVerifier {
        override_assurance: None,
        override_anchor_id: Some("bad\nid".to_string()),
        override_window: None,
        override_ast: None,
    };
    assert!(matches!(
        verify_mandate_chain_with(&v_anchor, std::slice::from_ref(&signed)),
        Err(ProxyError::Anchor(AnchorError::ChainHop { hop: 0, ref source }))
            if matches!(source.as_ref(), AnchorError::InvalidAnchorId(_))
    ));

    let v_window = CustomMutatingVerifier {
        override_assurance: None,
        override_anchor_id: None,
        override_window: Some((from, until + 1)),
        override_ast: None,
    };
    assert!(matches!(
        verify_mandate_chain_with(&v_window, std::slice::from_ref(&signed)),
        Err(ProxyError::Anchor(AnchorError::ChainHop { hop: 0, ref source }))
            if matches!(
                source.as_ref(),
                AnchorError::ValidityWindowMismatch {
                    expected_from,
                    expected_until,
                    actual_from,
                    actual_until,
                } if *expected_from == from
                    && *expected_until == until
                    && *actual_from == from
                    && *actual_until == until + 1
            )
    ));

    let widened_ast = parse_mandate(
        "HANDFEST v1\n\
         FROM human \"Root\" (key: passkey:cred1)\n\
         TO agent \"Leaf\" (key: passkey:agent1)\n\
         DELEGATION max 0 hops\n\
         ALLOW git.*\n\
         ON repo \"org/*\"\n",
    )
    .unwrap();
    let v_ast = CustomMutatingVerifier {
        override_assurance: None,
        override_anchor_id: None,
        override_window: None,
        override_ast: Some(widened_ast),
    };
    assert!(matches!(
        verify_mandate_chain_with(&v_ast, &[signed]),
        Err(ProxyError::Anchor(AnchorError::ChainHop { hop: 0, ref source }))
            if matches!(source.as_ref(), AnchorError::NonCanonicalMandate(_))
    ));
}

fn run_tools_list_once(
    verified: &[VerifiedMandate],
    agent_kp: &Ed25519Keypair,
    policy_map: &ToolPolicyMap,
    eval_time: i64,
    raw_resp: &str,
) -> (Result<(), ProxyError>, String) {
    let mut proxy = McpProxy::new(
        verified.to_vec(),
        agent_kp.key_id(),
        policy_map.clone(),
        SqliteLedger::open_in_memory().unwrap(),
        FixedClock::new(eval_time),
    )
    .unwrap();
    let client_in = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n";
    let (up_in_w, mut up_in_r) = mem_pipe();
    let (mut up_out_w, up_out_r) = mem_pipe();
    let resp_owned = raw_resp.to_string();
    let upstream = thread::spawn(move || {
        let mut req = String::new();
        up_in_r.read_line(&mut req).unwrap();
        writeln!(up_out_w, "{resp_owned}").unwrap();
    });
    let (client_held, mut client_out) = held_client::held(client_in, 1);
    let res = proxy.run(client_held, &mut client_out, up_in_w, up_out_r);
    upstream.join().unwrap();
    (res, String::from_utf8(client_out.into_bytes()).unwrap())
}

#[test]
fn round11_tools_list_filters_dynamic_resource_kind_and_decidable_where_clauses() {
    let (verified, agent_kp, now) = build_single_hop(
        "ops.exec",
        "sandbox \"*\"",
        "WHERE cmd.safe == true\n  AND context.time < 2026-07-01T00:00:00Z\n  AND env == \"staging\"\n",
    );
    let policy_map = ToolPolicyMap::from_json_str(
        r#"{
            "tools": {
                "run_sandbox": {
                    "action": "ops.exec",
                    "resource_kind": "sandbox",
                    "resource_id_arg": "id",
                    "arg_facts": { "safe": { "field": "cmd.safe", "type": "bool" } },
                    "static_facts": { "env": { "str": "staging" } }
                },
                "run_database": {
                    "action": "ops.exec",
                    "resource_kind": "database",
                    "resource_id_arg": "id",
                    "static_facts": { "env": { "str": "staging" } }
                },
                "run_sandbox_prod": {
                    "action": "ops.exec",
                    "resource_kind": "sandbox",
                    "resource_id_arg": "id",
                    "static_facts": { "env": { "str": "prod" } }
                }
            }
        }"#,
    )
    .unwrap();
    let valid_resp = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"run_sandbox"},{"name":"run_database"},{"name":"run_sandbox_prod"}],"nextCursor":"page-2","_meta":{"cursorVersion":1}}}"#;

    let (res_ok, out_ok) = run_tools_list_once(&verified, &agent_kp, &policy_map, now, valid_resp);
    res_ok.expect("valid tools/list with nextCursor and _meta must succeed");
    let parsed_ok: Value = serde_json::from_str(out_ok.trim()).unwrap();
    let tools = parsed_ok["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], json!("run_sandbox"));
    assert_eq!(parsed_ok["result"]["nextCursor"], json!("page-2"));
    assert_eq!(parsed_ok["result"]["_meta"]["cursorVersion"], json!(1));

    let past_where_deadline = parse_rfc3339_utc("2026-08-01T00:00:00Z").unwrap();
    let (res_past, out_past) = run_tools_list_once(
        &verified,
        &agent_kp,
        &policy_map,
        past_where_deadline,
        valid_resp,
    );
    res_past.expect("expired WHERE tools/list must succeed with empty list");
    let parsed_past: Value = serde_json::from_str(out_past.trim()).unwrap();
    assert!(parsed_past["result"]["tools"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn round11_tools_list_validates_next_cursor_and_meta() {
    let (verified, agent_kp, now) = build_single_hop("ops.exec", "sandbox \"*\"", "");
    let policy_map = ToolPolicyMap::from_json_str(r#"{"tools":{}}"#).unwrap();

    for (bad_resp, expected_substr) in [
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[],"nextCursor":123}}"#,
            "result.nextCursor must be a string",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[],"_meta":123}}"#,
            "result._meta must be a JSON object",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[],"_meta":{"a":1,"A":2}}}"#,
            "collides case-insensitively",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[],"_meta":{"re\u017fpo":1}}}"#,
            "non-ASCII key",
        ),
    ] {
        let (res, out) = run_tools_list_once(&verified, &agent_kp, &policy_map, now, bad_resp);
        assert!(
            matches!(res, Err(ProxyError::UpstreamProtocol(ref msg)) if msg.contains(expected_substr)),
            "expected UpstreamProtocol containing {expected_substr:?} for {bad_resp}, got {res:?}"
        );
        let parsed: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(parsed["id"], json!(1));
        assert_eq!(parsed["error"]["code"], json!(-32603));
    }
}

#[test]
fn round11_tools_call_rejects_malformed_meta_without_consuming_quota_or_forwarding() {
    let (verified, agent_kp, now) =
        build_single_hop("ops.exec", "sandbox \"main\"", "LIMIT 1 call\n");
    let policy_map = ToolPolicyMap::from_json_str(
        r#"{"tools":{"run_sandbox":{"action":"ops.exec","resource_kind":"sandbox","static_resource_id":"main"}}}"#,
    )
    .unwrap();
    let mut proxy = McpProxy::new(
        verified,
        agent_kp.key_id(),
        policy_map,
        SqliteLedger::open_in_memory().unwrap(),
        FixedClock::new(now),
    )
    .unwrap();

    let malformed_calls = [
        (
            1,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_sandbox","arguments":{},"_meta":123}}"#,
            "tools/call params._meta must be a JSON object",
        ),
        (
            2,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_sandbox","arguments":{},"_meta":null}}"#,
            "tools/call params._meta must be a JSON object",
        ),
        (
            3,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_sandbox","arguments":{},"_meta":{"a":1,"A":2}}}"#,
            "collides case-insensitively",
        ),
        (
            4,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_sandbox","arguments":{},"_meta":{"nested":[{"x":1,"X":2}]}}}"#,
            "collides case-insensitively",
        ),
        (
            5,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_sandbox","arguments":{},"_meta":{"re\u017fpo":1}}}"#,
            "non-ASCII key",
        ),
    ];

    let valid_call = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run_sandbox","arguments":{},"_meta":{"traceId":"ok"}}}"#;
    let over_quota = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"run_sandbox","arguments":{},"_meta":{"traceId":"second"}}}"#;
    let mut client_script: String = malformed_calls
        .iter()
        .map(|(_, f, _)| format!("{f}\n"))
        .collect();
    client_script.push_str(&format!("{valid_call}\n{over_quota}\n"));

    let (client_out, forwarded) = run_echo_ok_upstream(&mut proxy, client_script, 6);
    assert_eq!(forwarded, vec![valid_call]);

    let responses: Vec<Value> = String::from_utf8(client_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), 7);
    for (idx, (id, _, expected)) in malformed_calls.iter().enumerate() {
        assert_eq!(responses[idx]["id"], json!(id));
        assert_eq!(responses[idx]["error"]["code"], json!(-32001));
        assert!(responses[idx]["error"]["data"]["reason"]
            .as_str()
            .unwrap()
            .contains(expected));
    }
    assert_eq!(
        responses[5],
        json!({"jsonrpc":"2.0","id":6,"result":{"ok":true}})
    );
    assert_eq!(responses[6]["id"], json!(7));
    assert_eq!(responses[6]["error"]["code"], json!(-32001));
    assert!(responses[6]["error"]["data"]["reason"]
        .as_str()
        .unwrap()
        .contains("quota"));
}

#[test]
fn round11_wire_refusal_oversized_upstream_and_invalid_utf8_frames() {
    let (verified, agent_kp, now) = build_single_hop("ops.exec", "sandbox \"*\"", "");
    let policy_map = ToolPolicyMap::from_json_str(r#"{"tools":{}}"#).unwrap();

    // Oversized upstream frame emits -32603 and returns ProxyError::UpstreamFrameTooLarge.
    let mut proxy = McpProxy::new(
        verified.clone(),
        agent_kp.key_id(),
        policy_map.clone(),
        SqliteLedger::open_in_memory().unwrap(),
        FixedClock::new(now),
    )
    .unwrap()
    .with_max_line_bytes(64)
    .unwrap();
    let (up_in_w, mut up_in_r) = mem_pipe();
    let (mut up_out_w, up_out_r) = mem_pipe();
    let upstream = thread::spawn(move || {
        let mut req = String::new();
        up_in_r.read_line(&mut req).unwrap();
        let big = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"pad":"{}"}}}}"#,
            "x".repeat(80)
        );
        writeln!(up_out_w, "{big}").unwrap();
    });
    let ping = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    let (client_held, mut client_out) = held_client::held(ping, 1);
    let res = proxy.run(client_held, &mut client_out, up_in_w, up_out_r);
    upstream.join().unwrap();
    assert!(matches!(
        res,
        Err(ProxyError::UpstreamFrameTooLarge { max_bytes: 64 })
    ));
    let err_resp: Value =
        serde_json::from_str(String::from_utf8(client_out.into_bytes()).unwrap().trim()).unwrap();
    assert_eq!(err_resp["id"], json!(1));
    assert_eq!(err_resp["error"]["code"], json!(-32603));

    // Invalid UTF-8 from client yields -32700; invalid UTF-8 from upstream yields -32603 + error.
    let mut proxy2 = McpProxy::new(
        verified,
        agent_kp.key_id(),
        policy_map,
        SqliteLedger::open_in_memory().unwrap(),
        FixedClock::new(now),
    )
    .unwrap();
    let (up_in_w2, mut up_in_r2) = mem_pipe();
    let (mut up_out_w2, up_out_r2) = mem_pipe();
    let upstream2 = thread::spawn(move || {
        let mut req = String::new();
        up_in_r2.read_line(&mut req).unwrap();
        up_out_w2.write_all(b"\xff\xfe\n").unwrap();
    });
    let mut client_bytes = b"\xff\xfe\n".to_vec();
    client_bytes.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n");
    let (client_held2, mut client_out2) = held_client::held(client_bytes, 2);
    let res2 = proxy2.run(client_held2, &mut client_out2, up_in_w2, up_out_r2);
    upstream2.join().unwrap();
    assert!(matches!(
        res2,
        Err(ProxyError::UpstreamProtocol(ref msg)) if msg.contains("non-UTF-8")
    ));
    let lines: Vec<Value> = String::from_utf8(client_out2.into_bytes())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["id"], Value::Null);
    assert_eq!(lines[0]["error"]["code"], json!(-32700));
    assert!(lines[0]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("invalid UTF-8"));
    assert_eq!(lines[1]["id"], json!(2));
    assert_eq!(lines[1]["error"]["code"], json!(-32603));
}

#[test]
fn round11_wire_refusal_malformed_tools_list_payloads() {
    let (verified, agent_kp, now) = build_single_hop("ops.exec", "sandbox \"*\"", "");
    let policy_map = ToolPolicyMap::from_json_str(
        r#"{"tools":{"run_sandbox":{"action":"ops.exec","resource_kind":"sandbox","static_resource_id":"main"}}}"#,
    )
    .unwrap();

    for (bad_resp, expected_substr) in [
        (
            r#"{"jsonrpc":"2.0","id":1,"result":123}"#,
            "missing result object",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            "missing result.tools array",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":{}}}"#,
            "missing result.tools array",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[123]}}"#,
            "expected JSON object",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{}]}}"#,
            "missing or non-string 'name'",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":42}]}}"#,
            "missing or non-string 'name'",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":""}]}}"#,
            "'name' must not be empty",
        ),
    ] {
        let (res, out) = run_tools_list_once(&verified, &agent_kp, &policy_map, now, bad_resp);
        assert!(
            matches!(res, Err(ProxyError::UpstreamProtocol(ref msg)) if msg.contains(expected_substr)),
            "expected UpstreamProtocol containing {expected_substr:?} for {bad_resp}, got {res:?}"
        );
        let parsed: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(parsed["id"], json!(1));
        assert_eq!(parsed["error"]["code"], json!(-32603));
    }
}

#[test]
fn round11_wire_refusal_malformed_tools_call_params() {
    let (verified, agent_kp, now) = build_single_hop("ops.exec", "sandbox \"*\"", "");
    let policy_map = ToolPolicyMap::from_json_str(
        r#"{"tools":{"run_sandbox":{"action":"ops.exec","resource_kind":"sandbox","static_resource_id":"main"}}}"#,
    )
    .unwrap();
    let mut proxy = McpProxy::new(
        verified,
        agent_kp.key_id(),
        policy_map,
        SqliteLedger::open_in_memory().unwrap(),
        FixedClock::new(now),
    )
    .unwrap();
    let bad_tool_calls = [
        (
            10,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call"}"#,
            "tools/call params must be a JSON object",
        ),
        (
            11,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":[]}"#,
            "tools/call params must be a JSON object",
        ),
        (
            12,
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"run_sandbox","extra":1}}"#,
            "unexpected tools/call params key 'extra'",
        ),
        (
            13,
            r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{}}"#,
            "tools/call params.name must be a string",
        ),
        (
            14,
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":123}}"#,
            "tools/call params.name must be a string",
        ),
        (
            15,
            r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":""}}"#,
            "tools/call params.name must not be empty",
        ),
    ];
    let script: String = bad_tool_calls
        .iter()
        .map(|(_, line, _)| format!("{line}\n"))
        .collect();
    let (up_in_w, mut up_in_r) = mem_pipe();
    let (_up_out_w, up_out_r) = mem_pipe();
    let upstream = thread::spawn(move || {
        let mut buf = String::new();
        up_in_r.read_line(&mut buf).unwrap()
    });
    let mut client_out = Vec::new();
    proxy
        .run(
            BufReader::new(Cursor::new(script.into_bytes())),
            &mut client_out,
            up_in_w,
            up_out_r,
        )
        .expect("bad tools/call params must be denied cleanly");
    assert_eq!(upstream.join().unwrap(), 0);
    let responses: Vec<Value> = String::from_utf8(client_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), bad_tool_calls.len());
    for (idx, (id, _, expected)) in bad_tool_calls.iter().enumerate() {
        assert_eq!(responses[idx]["id"], json!(id));
        assert_eq!(responses[idx]["error"]["code"], json!(-32001));
        assert!(responses[idx]["error"]["data"]["reason"]
            .as_str()
            .unwrap()
            .contains(expected));
    }
}

#[test]
fn round11_tools_list_and_call_use_precompiled_static_decimal_and_timestamp_facts() {
    let (verified, agent_kp, now) = build_single_hop(
        "finance.quote",
        "ledger \"main\"",
        "WHERE policy.approved_at < 2026-06-02T00:00:00Z\n  AND pricing.fee <= 10.5\n",
    );
    let policy_map = ToolPolicyMap::from_json_str(
        r#"{
            "tools": {
                "cheap_quote": {
                    "action": "finance.quote",
                    "resource_kind": "ledger",
                    "static_resource_id": "main",
                    "static_facts": {
                        "pricing.fee": { "decimal": "9.99" },
                        "policy.approved_at": { "timestamp": "2026-06-01T00:00:00Z" }
                    }
                },
                "expensive_quote": {
                    "action": "finance.quote",
                    "resource_kind": "ledger",
                    "static_resource_id": "main",
                    "static_facts": {
                        "pricing.fee": { "decimal": "20.00" },
                        "policy.approved_at": { "timestamp": "2026-06-01T00:00:00Z" }
                    }
                }
            }
        }"#,
    )
    .unwrap();

    let raw_list = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"cheap_quote"},{"name":"expensive_quote"}]}}"#;
    let (res, out) = run_tools_list_once(&verified, &agent_kp, &policy_map, now, raw_list);
    res.expect("tools/list with static decimal & timestamp facts must succeed");
    let parsed: Value = serde_json::from_str(out.trim()).unwrap();
    let tools = parsed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], json!("cheap_quote"));

    let mut proxy = McpProxy::new(
        verified,
        agent_kp.key_id(),
        policy_map,
        SqliteLedger::open_in_memory().unwrap(),
        FixedClock::new(now),
    )
    .unwrap();
    let call = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"cheap_quote\",\"arguments\":{}}}\n";
    let (up_in_w, mut up_in_r) = mem_pipe();
    let (mut up_out_w, up_out_r) = mem_pipe();
    let upstream = thread::spawn(move || {
        let mut req = String::new();
        up_in_r.read_line(&mut req).unwrap();
        writeln!(
            up_out_w,
            r#"{{"jsonrpc":"2.0","id":2,"result":{{"quoted":true}}}}"#
        )
        .unwrap();
    });
    let (client_held, mut client_out) = held_client::held(call, 1);
    proxy
        .run(client_held, &mut client_out, up_in_w, up_out_r)
        .expect("cheap_quote call must succeed");
    upstream.join().unwrap();
    let resp: Value =
        serde_json::from_str(String::from_utf8(client_out.into_bytes()).unwrap().trim()).unwrap();
    assert_eq!(
        resp,
        json!({"jsonrpc":"2.0","id":2,"result":{"quoted":true}})
    );
}

fn run_echo_ok_upstream(
    proxy: &mut McpProxy<FixedClock, SqliteLedger>,
    client_script: String,
    ok_id: u64,
) -> (Vec<u8>, Vec<String>) {
    let (up_in_w, mut up_in_r) = mem_pipe();
    let (mut up_out_w, up_out_r) = mem_pipe();
    let upstream = thread::spawn(move || {
        let mut forwarded = Vec::new();
        let mut line = String::new();
        while up_in_r.read_line(&mut line).unwrap() > 0 {
            forwarded.push(line.trim_end().to_string());
            writeln!(
                up_out_w,
                r#"{{"jsonrpc":"2.0","id":{ok_id},"result":{{"ok":true}}}}"#
            )
            .unwrap();
            line.clear();
        }
        forwarded
    });
    let expected = client_script.lines().count();
    let (client_held, mut client_out) = held_client::held(client_script, expected);
    proxy
        .run(client_held, &mut client_out, up_in_w, up_out_r)
        .expect("session must stay healthy across malformed _meta denials");
    (client_out.into_bytes(), upstream.join().unwrap())
}

#[expect(
    dead_code,
    reason = "the cutoff cases run in the CLI targets; the Cargo artifact resolver runs in the anchors, approver and CLI unit targets"
)]
#[path = "../../handfest-anchors/tests/verified_evidence/shared_fixtures.rs"]
mod shared_fixtures;

mod hf107_mcp {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use handfest_anchors::{
        attach_mandate_evidence, attach_revocation_evidence, authenticate_mandate_evidence,
        authenticate_revocation_evidence, format_fido2_ed25519_key_id, revocation_signing_payload,
        signing_payload, verify_fido2_ed25519, verify_revocation_fido2_ed25519, SignedRevocation,
        DEFAULT_FIDO2_RP_ID,
    };
    use handfest_core::ast::{
        ActionPat, ActorDecl, HandfestAstBuilder, MandateId, ResourceSel, Scalar,
    };
    use handfest_core::cnl::render_canonical;
    use handfest_core::evidence::{
        check_mandate_binding, check_revocation_binding, AuthenticatedClaims,
        CheckedMandateEnvelopeView, CheckedRevocationEnvelopeView, ClaimSource, ClaimedProperty,
        EnvelopeProofView, EvidenceBindingError, EvidenceDecision, EvidenceRequirement,
        EvidenceStatus, VerifiedProperties,
    };
    use handfest_core::gate::{
        ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedRevocation,
    };
    use handfest_core::receipt::{ReceiptV2, VerdictV2};
    use handfest_core::revocation::{
        render_canonical_revocation, RevocationAst, RevocationId, RevocationTarget,
    };
    use handfest_core::Verdict;
    use handfest_ledger::{
        LedgerChainHashes, LedgerError, ReceiptLedger, StoredRevocation, TrackRecord,
    };
    use handfest_mcp::verify_revocations_with;

    use crate::shared_fixtures::{
        authenticate_issuer_statement, build_fido2_assertion_hex, sign_issuer_statement,
        IssuerStatementPurpose,
    };

    const FROM_TS: i64 = 1_795_540_000;
    const NOW_TS: i64 = 1_795_543_200;
    const UNTIL_TS: i64 = 1_795_550_000;

    fn kp(seed: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_secret_bytes([seed; 32])
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    struct Observation {
        chain: Vec<VerifiedMandate>,
        request: Option<ActionRequest>,
        receipt: Option<ReceiptV2>,
        traffic: Vec<Value>,
        order: Vec<&'static str>,
    }

    struct RecordingLedger {
        inner: SqliteLedger,
        recorded: Arc<Mutex<Observation>>,
    }

    impl ReceiptLedger for RecordingLedger {
        fn evaluate_and_record_with_revocations(
            &mut self,
            chain: &[VerifiedMandate],
            request: &ActionRequest,
            facts: &VerifiedFacts,
            extra_revocations: &RevocationSnapshot,
            now: i64,
        ) -> Result<(Verdict, ReceiptV2), LedgerError> {
            {
                let mut obs = self.recorded.lock().unwrap();
                obs.order.push("callback");
                obs.chain = chain.to_vec();
                obs.request = Some(request.clone());
            }
            let (verdict, receipt) = self.inner.evaluate_and_record_with_revocations(
                chain,
                request,
                facts,
                extra_revocations,
                now,
            )?;
            assert_eq!(verdict, Verdict::Permit);
            assert_eq!(receipt.verdict(), VerdictV2::Permit);
            assert_eq!(ReceiptV2::decode(&receipt.encode()).unwrap(), receipt);
            let mut obs = self.recorded.lock().unwrap();
            obs.order.push("recorded");
            obs.receipt = Some(receipt.clone());
            Ok((verdict, receipt))
        }
        fn record_revocation(
            &mut self,
            revocation: &VerifiedRevocation,
            signature_hex: &str,
        ) -> Result<RevocationId, LedgerError> {
            self.inner.record_revocation(revocation, signature_hex)
        }
        fn load_revocations(&self) -> Result<RevocationSnapshot, LedgerError> {
            self.inner.load_revocations()
        }
        fn list_stored_revocations(&self) -> Result<Vec<StoredRevocation>, LedgerError> {
            self.inner.list_stored_revocations()
        }
        fn record_denial(
            &mut self,
            chain_ids: Vec<MandateId>,
            request: &ActionRequest,
            now: i64,
            reason: String,
        ) -> Result<ReceiptV2, LedgerError> {
            self.recorded.lock().unwrap().order.push("denied");
            self.inner.record_denial(chain_ids, request, now, reason)
        }
        fn record_denial_with_revocations(
            &mut self,
            chain: &[VerifiedMandate],
            actor_key: &KeyId,
            request: &ActionRequest,
            extra_revocations: &RevocationSnapshot,
            now: i64,
            fallback_reason: String,
        ) -> Result<(String, ReceiptV2), LedgerError> {
            self.recorded.lock().unwrap().order.push("denied");
            self.inner.record_denial_with_revocations(
                chain,
                actor_key,
                request,
                extra_revocations,
                now,
                fallback_reason,
            )
        }
        fn track_record(&self, actor_key: &KeyId) -> Result<TrackRecord, LedgerError> {
            self.inner.track_record(actor_key)
        }
        fn audit_snapshot(
            &self,
            actor_key: Option<&KeyId>,
        ) -> Result<(usize, Option<TrackRecord>), LedgerError> {
            self.inner.audit_snapshot(actor_key)
        }
        fn verified_chain_hashes(&self) -> Result<LedgerChainHashes, LedgerError> {
            self.inner.verified_chain_hashes()
        }
    }

    #[derive(Clone)]
    struct McpIssuerVerifier {
        expected_issuer: KeyId,
        expected_subject: ActorDecl,
        purpose: IssuerStatementPurpose,
        statement: SignedMandate,
        stale_grant: Option<VerifiedMandate>,
        stale_rev: Option<VerifiedRevocation>,
        legacy_only_return: bool,
        seals: Arc<AtomicUsize>,
    }

    impl AnchorVerifier for McpIssuerVerifier {
        fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
            let vf = verify_fido2_ed25519(signed)?;
            let auth = authenticate_issuer_statement(
                &self.statement,
                &self.expected_issuer,
                &self.expected_subject,
                self.purpose,
                &signing_payload(signed),
                &signed.signature_hex,
            )?;
            if let Some(stale) = &self.stale_grant {
                return Ok(stale.clone());
            }
            self.seals.fetch_add(1, Ordering::SeqCst);
            let leg = VerifiedMandate::legacy(vf.ast, vf.proof);
            let tok = authenticate_mandate_evidence(signed, |_| {
                if self.purpose == IssuerStatementPurpose::IdentityVerified {
                    Ok((
                        leg,
                        VerifiedProperties {
                            identity: Some(auth.subject),
                            ..Default::default()
                        },
                        Default::default(),
                    ))
                } else {
                    let c = AuthenticatedClaims {
                        identity: Some(ClaimedProperty {
                            subject: auth.subject,
                            source: ClaimSource::AuthenticatedStatement {
                                issuer: auth.issuer,
                            },
                        }),
                        ..Default::default()
                    };
                    Ok((leg, Default::default(), c))
                }
            })?;
            let attached = attach_mandate_evidence(signed, tok)?;
            assert_eq!(check_g_bind(signed, &attached), Ok(()));
            if self.legacy_only_return {
                return Ok(VerifiedMandate::legacy(attached.ast, attached.proof));
            }
            Ok(attached)
        }

        fn verify_revocation(
            &self,
            signed: &SignedRevocation,
        ) -> Result<VerifiedRevocation, AnchorError> {
            let vf = verify_revocation_fido2_ed25519(signed)?;
            let auth = authenticate_issuer_statement(
                &self.statement,
                &self.expected_issuer,
                &self.expected_subject,
                self.purpose,
                &revocation_signing_payload(signed),
                &signed.signature_hex,
            )?;
            if let Some(stale) = &self.stale_rev {
                return Ok(stale.clone());
            }
            self.seals.fetch_add(1, Ordering::SeqCst);
            let leg = VerifiedRevocation::legacy(vf.ast, vf.proof);
            let tok = authenticate_revocation_evidence(signed, |_| {
                if self.purpose == IssuerStatementPurpose::IdentityVerified {
                    Ok((
                        leg,
                        VerifiedProperties {
                            identity: Some(auth.subject),
                            ..Default::default()
                        },
                        Default::default(),
                    ))
                } else {
                    let c = AuthenticatedClaims {
                        identity: Some(ClaimedProperty {
                            subject: auth.subject,
                            source: ClaimSource::AuthenticatedStatement {
                                issuer: auth.issuer,
                            },
                        }),
                        ..Default::default()
                    };
                    Ok((leg, Default::default(), c))
                }
            })?;
            attach_revocation_evidence(signed, tok)
        }
    }

    fn reviewed_attrs() -> BTreeMap<String, Scalar> {
        let mut m = BTreeMap::new();
        m.insert("reviewed".into(), Scalar::Bool(true));
        m
    }

    fn make_fido_pair(
        fido: &Ed25519Keypair,
        agent: &KeyId,
    ) -> (
        ActorDecl,
        SignedMandate,
        SignedMandate,
        SignedRevocation,
        SignedRevocation,
    ) {
        let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
        let subj =
            ActorDecl::new(ActorKind::Human, "Alice", key.clone(), reviewed_attrs()).unwrap();
        let g_ast = HandfestAstBuilder {
            profile: None,
            parent: None,
            from: subj.clone(),
            to: ActorDecl::new(ActorKind::Agent, "Bot", agent.clone(), BTreeMap::new()).unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.read").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let r_ast = RevocationAst::new(
            subj.clone(),
            RevocationTarget::Mandate(g_ast.mandate_id()),
            FROM_TS + 100,
            Some("rev".into()),
        )
        .unwrap();
        let mk_g = |ctr| {
            let mut g = SignedMandate {
                canonical_words: render_canonical(&g_ast),
                anchor_id: "fido-mcp".into(),
                assurance: "passkey".into(),
                actor_kind: "human".into(),
                signer_key: key.to_string(),
                valid_from: FROM_TS,
                valid_until: UNTIL_TS,
                signature_hex: String::new(),
            };
            g.signature_hex = build_fido2_assertion_hex(
                fido,
                DEFAULT_FIDO2_RP_ID,
                0x05,
                ctr,
                &signing_payload(&g),
            );
            g
        };
        let mk_r = |ctr| {
            let mut r = SignedRevocation {
                canonical_words: render_canonical_revocation(&r_ast),
                anchor_id: "fido-mcp".into(),
                assurance: "passkey".into(),
                actor_kind: "human".into(),
                signer_key: key.to_string(),
                valid_from: FROM_TS,
                valid_until: UNTIL_TS,
                signature_hex: String::new(),
            };
            r.signature_hex = build_fido2_assertion_hex(
                fido,
                DEFAULT_FIDO2_RP_ID,
                0x05,
                ctr,
                &revocation_signing_payload(&r),
            );
            r
        };
        (subj, mk_g(1), mk_g(2), mk_r(1), mk_r(2))
    }

    fn tool_map() -> ToolPolicyMap {
        ToolPolicyMap::from_json_str(
            r#"{"tools":{"read_repo":{"action":"git.read","resource_kind":"repo","static_resource_id":"org/app"}}}"#,
        )
        .unwrap()
    }

    fn flip_hex(hex: &str) -> String {
        let mut result = hex.to_string();
        let n = hex.len();
        let last = u8::from_str_radix(&hex[n - 2..], 16).unwrap();
        result.replace_range(n - 2.., &format!("{:02x}", last ^ 1));
        result
    }

    fn write_grant_file(
        dir: &tempfile::TempDir,
        name: &str,
        g: &SignedMandate,
    ) -> std::path::PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, serde_json::to_string(g).unwrap()).unwrap();
        path
    }

    fn check_g_bind(g: &SignedMandate, vm: &VerifiedMandate) -> Result<(), EvidenceBindingError> {
        let k = KeyId::parse(&g.signer_key).unwrap();
        let v = CheckedMandateEnvelopeView::new(
            &g.canonical_words,
            EnvelopeProofView {
                anchor_id: &g.anchor_id,
                assurance: AssuranceLevel::Passkey,
                actor_kind: ActorKind::Human,
                signer_key: &k,
                valid_from: g.valid_from,
                valid_until: g.valid_until,
            },
            &g.signature_hex,
        )?;
        check_mandate_binding(&v, vm)
    }

    fn check_r_bind(
        r: &SignedRevocation,
        vr: &VerifiedRevocation,
    ) -> Result<(), EvidenceBindingError> {
        let k = KeyId::parse(&r.signer_key).unwrap();
        let v = CheckedRevocationEnvelopeView::new(
            &r.canonical_words,
            EnvelopeProofView {
                anchor_id: &r.anchor_id,
                assurance: AssuranceLevel::Passkey,
                actor_kind: ActorKind::Human,
                signer_key: &k,
                valid_from: r.valid_from,
                valid_until: r.valid_until,
            },
            &r.signature_hex,
        )?;
        check_revocation_binding(&v, vr)
    }

    fn run_single_exchange(
        path: std::path::PathBuf,
        verifier: McpIssuerVerifier,
        agent: &KeyId,
    ) -> Result<Observation, ProxyError> {
        let recorded = Arc::new(Mutex::new(Observation::default()));
        let ledger = RecordingLedger {
            inner: SqliteLedger::open_in_memory().unwrap(),
            recorded: Arc::clone(&recorded),
        };
        let original = std::fs::read(&path).unwrap();
        let mut proxy = match McpProxy::from_chain_files_with_verifier(
            vec![path.clone()],
            verifier,
            agent.clone(),
            tool_map(),
            ledger,
            FixedClock::new(NOW_TS),
        ) {
            Ok(p) => p,
            Err(e) => {
                assert_eq!(*recorded.lock().unwrap(), Observation::default());
                return Err(e);
            }
        };
        let call = json!({"jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{"name":"read_repo","arguments":{"probe":"hf107"}}});
        let reply = json!({"jsonrpc":"2.0","id":7,"result":{"read":true}});
        let (up_in_w, mut up_in_r) = mem_pipe();
        let (mut up_out_w, up_out_r) = mem_pipe();
        let (mut writer, client_in) = mem_pipe();
        let (mut client_out, mut reader) = mem_pipe();
        writeln!(writer, "{call}").unwrap();
        let log = Arc::clone(&recorded);
        let upstream = thread::spawn(move || {
            let mut line = String::new();
            assert!(up_in_r.read_line(&mut line).unwrap() > 0);
            let request: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(request, call);
            {
                let mut obs = log.lock().unwrap();
                obs.order.push("upstream");
                obs.traffic.extend([request, reply.clone()]);
            }
            writeln!(up_out_w, "{reply}").unwrap();
            assert_eq!(up_in_r.read_line(&mut line).unwrap(), 0);
            reply
        });
        let log = Arc::clone(&recorded);
        let client = thread::spawn(move || {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            let response: Value = serde_json::from_str(&line).unwrap();
            let mut obs = log.lock().unwrap();
            obs.order.push("response");
            obs.traffic.push(response.clone());
            drop(writer);
            response
        });
        proxy
            .run(client_in, &mut client_out, up_in_w, up_out_r)
            .unwrap();
        drop(client_out);
        let (sent, received) = (upstream.join(), client.join());
        assert_eq!(sent.unwrap(), received.unwrap());
        assert_eq!(std::fs::read(path).unwrap(), original);
        let ledger = proxy.into_ledger();
        let hashes = ledger.verified_chain_hashes().unwrap();
        let obs = std::mem::take(&mut *recorded.lock().unwrap());
        assert_eq!(obs.order, ["callback", "recorded", "upstream", "response"]);
        assert_eq!(obs.chain.len(), 1);
        assert_eq!(
            obs.request,
            Some(ActionRequest {
                actor_key: agent.clone(),
                action: "git.read".into(),
                resource_kind: "repo".into(),
                resource_id: "org/app".into()
            })
        );
        let receipt = obs.receipt.as_ref().unwrap();
        assert_eq!(receipt.actor_key(), agent);
        assert_eq!(receipt.action(), "git.read");
        assert_eq!(receipt.resource_kind(), "repo");
        assert_eq!(receipt.resource_id(), "org/app");
        assert_eq!(receipt.timestamp(), NOW_TS);
        assert_eq!(receipt.chain_ids(), [obs.chain[0].ast.mandate_id()]);
        assert_eq!(receipt.prev_receipt_hash(), None);
        assert_eq!(hashes.receipt_hashes, [*receipt.receipt_hash().as_bytes()]);
        Ok(obs)
    }

    fn mk_verifier(
        issuer: &Ed25519Keypair,
        subj: &ActorDecl,
        purpose: IssuerStatementPurpose,
        statement: SignedMandate,
    ) -> McpIssuerVerifier {
        McpIssuerVerifier {
            expected_issuer: issuer.key_id(),
            expected_subject: subj.clone(),
            purpose,
            statement,
            stale_grant: None,
            stale_rev: None,
            legacy_only_return: false,
            seals: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn compare_grant_exchange(
        g: &SignedMandate,
        other: &SignedMandate,
        agent: &KeyId,
        verifier: McpIssuerVerifier,
        status: &EvidenceStatus,
        decision: EvidenceDecision,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = write_grant_file(&dir, "matched.json", g);
        let seals = Arc::clone(&verifier.seals);
        let mut legacy = verifier.clone();
        legacy.legacy_only_return = true;
        let expected = verify_fido2_ed25519(g).unwrap();
        let matched = run_single_exchange(path.clone(), verifier.clone(), agent).unwrap();
        let bare = run_single_exchange(path.clone(), legacy, agent).unwrap();
        let restored = run_single_exchange(path, verifier, agent).unwrap();
        assert_eq!(seals.load(Ordering::SeqCst), 3);
        // Visible AST/proof equality deliberately does not compare evidence.
        assert_eq!(matched, bare);
        assert_eq!(matched, restored);
        assert_eq!(matched.chain[0].ast, expected.ast);
        assert_eq!(matched.chain[0].proof, expected.proof);
        println!("HF107 forwarded {matched:?}");
        let id = EvidenceRequirement::Identity;
        let lost = &bare.chain[0];
        assert_eq!(check_g_bind(g, lost), Err(EvidenceBindingError::Unattached));
        assert_eq!(lost.inspect(id), Ok(EvidenceStatus::Absent));
        assert_eq!(lost.satisfies(id), Ok(EvidenceDecision::Unsatisfied));
        for result in [&matched.chain[0], &restored.chain[0]] {
            assert_eq!(check_g_bind(g, result), Ok(()));
            assert_eq!(
                check_g_bind(other, result),
                Err(EvidenceBindingError::WrongEnvelope)
            );
            assert_eq!(result.inspect(id), Ok(status.clone()));
            assert_eq!(result.satisfies(id), Ok(decision));
        }
    }

    #[test]
    fn hf107_forwarded_evidence_matched_and_legacy_only_grant_and_revocation() {
        crate::shared_fixtures::bounded_trial(
            "hf107_mcp::hf107_forwarded_evidence_matched_and_legacy_only_grant_and_revocation",
            false,
            run_matched_and_legacy_only_grant_and_revocation,
        );
    }

    fn run_matched_and_legacy_only_grant_and_revocation() {
        let (fido, issuer, agent) = (kp(0x41), kp(0x55), kp(0x99).key_id());
        let (subj, ga, gb, ra, rb) = make_fido_pair(&fido, &agent);
        for purpose in [
            IssuerStatementPurpose::IdentityVerified,
            IssuerStatementPurpose::IdentityClaimed,
        ] {
            let (status, decision) = if purpose == IssuerStatementPurpose::IdentityVerified {
                (EvidenceStatus::Verified, EvidenceDecision::Satisfied)
            } else {
                (
                    EvidenceStatus::ClaimedOnly {
                        source: ClaimSource::AuthenticatedStatement {
                            issuer: issuer.key_id(),
                        },
                    },
                    EvidenceDecision::Unsatisfied,
                )
            };
            for (g, other, r, peer) in [(&ga, &gb, &ra, &rb), (&gb, &ga, &rb, &ra)] {
                let sg = sign_stmt(
                    &issuer,
                    &subj,
                    purpose,
                    &signing_payload(g),
                    &g.signature_hex,
                );
                let vg = mk_verifier(&issuer, &subj, purpose, sg);
                compare_grant_exchange(g, other, &agent, vg, &status, decision);
                let sr = sign_stmt(
                    &issuer,
                    &subj,
                    purpose,
                    &revocation_signing_payload(r),
                    &r.signature_hex,
                );
                let vr = mk_verifier(&issuer, &subj, purpose, sr);
                let snap = verify_revocations_with(&vr, std::slice::from_ref(r)).unwrap();
                assert_eq!(snap.len(), 1);
                let (id, entry) = snap.iter().next().unwrap();
                let expected = verify_revocation_fido2_ed25519(r).unwrap();
                assert_eq!(id, &expected.ast.revocation_id());
                assert_eq!(entry.ast, expected.ast);
                assert_eq!(entry.proof, expected.proof);
                assert_eq!(check_r_bind(r, entry), Ok(()));
                assert_eq!(
                    check_r_bind(peer, entry),
                    Err(EvidenceBindingError::WrongEnvelope)
                );
                assert_eq!(
                    entry.inspect(EvidenceRequirement::Identity),
                    Ok(status.clone())
                );
                assert_eq!(entry.satisfies(EvidenceRequirement::Identity), Ok(decision));
            }
        }
    }

    fn assert_mcp_grant_hop0(err: ProxyError, expected: AnchorError) {
        assert!(
            matches!(err, ProxyError::Anchor(AnchorError::ChainHop { hop: 0, ref source }) if **source == expected),
            "expected hop 0 {expected:?}, got {err:?}"
        );
    }

    fn assert_mcp_rev_direct(err: ProxyError, expected: AnchorError) {
        assert!(
            matches!(err, ProxyError::Anchor(ref a) if *a == expected),
            "expected direct {expected:?}, got {err:?}"
        );
    }

    #[test]
    fn hf107_forwarded_evidence_refusals_and_issuer_variants() {
        crate::shared_fixtures::bounded_trial(
            "hf107_mcp::hf107_forwarded_evidence_refusals_and_issuer_variants",
            false,
            run_refusals_and_issuer_variants,
        );
    }

    fn run_refusals_and_issuer_variants() {
        let (fido, issuer, agent) = (kp(0x41), kp(0x55), kp(0x99).key_id());
        let (subj, ga, gb, ra, rb) = make_fido_pair(&fido, &agent);
        let dir = tempfile::tempdir().unwrap();
        let pa = write_grant_file(&dir, "ga.json", &ga);
        let mut ga_bad = ga.clone();
        ga_bad.signature_hex = flip_hex(&ga_bad.signature_hex);
        let pa_bad = write_grant_file(&dir, "ga_bad.json", &ga_bad);
        let mut ra_bad = ra.clone();
        ra_bad.signature_hex = flip_hex(&ra_bad.signature_hex);

        let p = IssuerStatementPurpose::IdentityVerified;
        let st_ga = sign_issuer_statement(
            &issuer,
            &subj,
            p,
            &signing_payload(&ga),
            &ga.signature_hex,
            FROM_TS,
            UNTIL_TS,
        );

        let st_ra = sign_issuer_statement(
            &issuer,
            &subj,
            p,
            &revocation_signing_payload(&ra),
            &ra.signature_hex,
            FROM_TS,
            UNTIL_TS,
        );

        let mut v_stale = mk_verifier(&issuer, &subj, p, st_ga.clone());
        v_stale.stale_grant = Some(verify_fido2_ed25519(&gb).unwrap());
        assert_mcp_grant_hop0(
            run_single_exchange(pa.clone(), v_stale, &agent).unwrap_err(),
            AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope),
        );
        let mut vr_stale = mk_verifier(&issuer, &subj, p, st_ra.clone());
        vr_stale.stale_rev = Some(verify_revocation_fido2_ed25519(&rb).unwrap());
        assert_mcp_rev_direct(
            verify_revocations_with(&vr_stale, std::slice::from_ref(&ra)).unwrap_err(),
            AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope),
        );

        let error = AnchorError::InvalidSignature("signature error".into());
        assert_eq!(verify_fido2_ed25519(&ga_bad).unwrap_err(), error);
        assert_eq!(verify_revocation_fido2_ed25519(&ra_bad).unwrap_err(), error);
        assert_mcp_grant_hop0(
            run_single_exchange(pa_bad, mk_verifier(&issuer, &subj, p, st_ga), &agent).unwrap_err(),
            error.clone(),
        );
        assert_mcp_rev_direct(
            verify_revocations_with(&mk_verifier(&issuer, &subj, p, st_ra), &[ra_bad]).unwrap_err(),
            error,
        );
    }

    fn sign_stmt(
        issuer: &Ed25519Keypair,
        subj: &ActorDecl,
        purpose: IssuerStatementPurpose,
        payload: &[u8],
        sig_hex: &str,
    ) -> SignedMandate {
        sign_issuer_statement(issuer, subj, purpose, payload, sig_hex, FROM_TS, UNTIL_TS)
    }

    #[test]
    fn hf107_forwarded_evidence_issuer_statement_variants() {
        crate::shared_fixtures::bounded_trial(
            "hf107_mcp::hf107_forwarded_evidence_issuer_statement_variants",
            false,
            run_issuer_statement_variants,
        );
    }

    fn run_issuer_statement_variants() {
        let (fido, issuer, wrong_iss, agent) = (kp(0x41), kp(0x55), kp(0x56), kp(0x99).key_id());
        let (subj, ga, gb, ra, rb) = make_fido_pair(&fido, &agent);
        let dir = tempfile::tempdir().unwrap();
        let pa = write_grant_file(&dir, "ga.json", &ga);
        let p = IssuerStatementPurpose::IdentityVerified;
        let st_ga = sign_stmt(&issuer, &subj, p, &signing_payload(&ga), &ga.signature_hex);
        let st_gb = sign_stmt(&issuer, &subj, p, &signing_payload(&gb), &gb.signature_hex);
        let st_ra = sign_stmt(
            &issuer,
            &subj,
            p,
            &revocation_signing_payload(&ra),
            &ra.signature_hex,
        );
        let st_rb = sign_stmt(
            &issuer,
            &subj,
            p,
            &revocation_signing_payload(&rb),
            &rb.signature_hex,
        );
        let mut bad_iss_g = st_ga;
        bad_iss_g.signature_hex = flip_hex(&bad_iss_g.signature_hex);
        let mut bad_iss_r = st_ra;
        bad_iss_r.signature_hex = flip_hex(&bad_iss_r.signature_hex);
        let unpin_g = sign_stmt(
            &wrong_iss,
            &subj,
            p,
            &signing_payload(&ga),
            &ga.signature_hex,
        );
        let unpin_r = sign_stmt(
            &wrong_iss,
            &subj,
            p,
            &revocation_signing_payload(&ra),
            &ra.signature_hex,
        );
        let bad_pl_g = sign_stmt(&issuer, &subj, p, b"wrong-payload", &ga.signature_hex);
        let bad_pl_r = sign_stmt(&issuer, &subj, p, b"wrong-payload", &ra.signature_hex);
        let bad_pur_g = sign_stmt(
            &issuer,
            &subj,
            IssuerStatementPurpose::OtherAttestation,
            &signing_payload(&ga),
            &ga.signature_hex,
        );
        let bad_pur_r = sign_stmt(
            &issuer,
            &subj,
            IssuerStatementPurpose::OtherAttestation,
            &revocation_signing_payload(&ra),
            &ra.signature_hex,
        );

        for (sg, sr, msg) in [
            (bad_iss_g, bad_iss_r, "fixture issuer signature"),
            (st_gb, st_rb, "fixture issuer assertion mismatch"),
            (unpin_g, unpin_r, "fixture issuer mismatch"),
            (bad_pl_g, bad_pl_r, "fixture issuer payload mismatch"),
            (bad_pur_g, bad_pur_r, "fixture issuer purpose mismatch"),
        ] {
            let exp = AnchorError::InvalidSignature(msg.into());
            assert_mcp_grant_hop0(
                run_single_exchange(pa.clone(), mk_verifier(&issuer, &subj, p, sg), &agent)
                    .unwrap_err(),
                exp.clone(),
            );
            assert_mcp_rev_direct(
                verify_revocations_with(
                    &mk_verifier(&issuer, &subj, p, sr),
                    std::slice::from_ref(&ra),
                )
                .unwrap_err(),
                exp,
            );
        }
    }

    #[test]
    fn hf107_forwarded_evidence_signed_subject_controls_both_directions() {
        crate::shared_fixtures::bounded_trial(
            "hf107_mcp::hf107_forwarded_evidence_signed_subject_controls_both_directions",
            false,
            run_signed_subject_controls_both_directions,
        );
    }

    fn run_signed_subject_controls_both_directions() {
        let (fido, issuer, alt, agent) = (kp(0x41), kp(0x55), kp(0x42), kp(0x99).key_id());
        let (subj, ga, gb, ra, rb) = make_fido_pair(&fido, &agent);
        let dir = tempfile::tempdir().unwrap();
        let (pa, pb) = (
            write_grant_file(&dir, "ga.json", &ga),
            write_grant_file(&dir, "gb.json", &gb),
        );
        let p = IssuerStatementPurpose::IdentityVerified;

        let mk_a = |k: &str, v: Scalar| BTreeMap::from([(k.to_string(), v)]);
        let (a_type, a_val, a_name) = (
            mk_a("reviewed", Scalar::Str("true".into())),
            mk_a("reviewed", Scalar::Bool(false)),
            mk_a("audited", Scalar::Bool(true)),
        );
        let variants = [
            ActorDecl::new(
                ActorKind::Human,
                "Alicia",
                subj.key().clone(),
                reviewed_attrs(),
            )
            .unwrap(),
            ActorDecl::new(
                ActorKind::Org,
                "Alice",
                subj.key().clone(),
                reviewed_attrs(),
            )
            .unwrap(),
            ActorDecl::new(
                ActorKind::Human,
                "Alice",
                format_fido2_ed25519_key_id(&alt.public_key_bytes()).unwrap(),
                reviewed_attrs(),
            )
            .unwrap(),
            ActorDecl::new(ActorKind::Human, "Alice", subj.key().clone(), a_type).unwrap(),
            ActorDecl::new(ActorKind::Human, "Alice", subj.key().clone(), a_val).unwrap(),
            ActorDecl::new(ActorKind::Human, "Alice", subj.key().clone(), a_name).unwrap(),
        ];
        let exp = AnchorError::InvalidSignature("fixture issuer subject mismatch".into());
        for (g, gp, r) in [(&ga, &pa, &ra), (&gb, &pb, &rb)] {
            for var in &variants {
                let sg = sign_stmt(&issuer, var, p, &signing_payload(g), &g.signature_hex);
                let sr = sign_stmt(
                    &issuer,
                    var,
                    p,
                    &revocation_signing_payload(r),
                    &r.signature_hex,
                );
                let vg = mk_verifier(&issuer, &subj, p, sg);
                let vr = mk_verifier(&issuer, &subj, p, sr);
                let (g_seals, r_seals) = (Arc::clone(&vg.seals), Arc::clone(&vr.seals));
                assert_mcp_grant_hop0(
                    run_single_exchange(gp.clone(), vg, &agent).unwrap_err(),
                    exp.clone(),
                );
                assert_mcp_rev_direct(
                    verify_revocations_with(&vr, std::slice::from_ref(r)).unwrap_err(),
                    exp.clone(),
                );
                assert_eq!(g_seals.load(Ordering::SeqCst), 0);
                assert_eq!(r_seals.load(Ordering::SeqCst), 0);
            }
            let ok_sg = sign_stmt(&issuer, &subj, p, &signing_payload(g), &g.signature_hex);
            let ok_sr = sign_stmt(
                &issuer,
                &subj,
                p,
                &revocation_signing_payload(r),
                &r.signature_hex,
            );
            assert!(
                run_single_exchange(gp.clone(), mk_verifier(&issuer, &subj, p, ok_sg), &agent)
                    .is_ok()
            );
            assert!(verify_revocations_with(
                &mk_verifier(&issuer, &subj, p, ok_sr),
                std::slice::from_ref(r)
            )
            .is_ok());
        }
    }
}

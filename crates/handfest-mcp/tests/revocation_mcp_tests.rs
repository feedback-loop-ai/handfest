//! End-to-end and library-level revocation enforcement tests for `handfest-mcp`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::thread;

use handfest_anchors::{verify_revocation, AnchorRevocationAuthenticator, Ed25519Keypair};
use handfest_core::ast::{parse_rfc3339_utc, KeyId};
use handfest_core::cnl::parse_mandate;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use handfest_mcp::{
    verify_mandate_chain, verify_revocations, FixedClock, McpProxy, ToolPolicy, ToolPolicyMap,
    HANDFEST_DENIED_ERROR_CODE,
};
use serde_json::{json, Value};

#[expect(
    dead_code,
    reason = "shared test utilities used selectively across integration test binaries"
)]
mod common;

fn ts(s: &str) -> i64 {
    parse_rfc3339_utc(s).expect("valid timestamp")
}

fn sample_policy_map() -> ToolPolicyMap {
    let mut tools = BTreeMap::new();
    tools.insert(
        "merge_pr".to_string(),
        ToolPolicy {
            action: "git.pr.merge".to_string(),
            resource_kind: "repo".to_string(),
            resource_id_arg: Some("repo".to_string()),
            static_resource_id: None,
            arg_facts: BTreeMap::new(),
            static_facts: BTreeMap::new(),
        },
    );
    ToolPolicyMap { tools }
}

fn signed_mandate_and_revocation(
    effective_at: i64,
) -> (
    Ed25519Keypair,
    Ed25519Keypair,
    handfest_anchors::SignedMandate,
    handfest_anchors::SignedRevocation,
) {
    let alice = Ed25519Keypair::from_secret_bytes([0x1a; 32]);
    let agent = Ed25519Keypair::from_secret_bytes([0x2b; 32]);
    let words = format!(
        "HANDFEST v1\n\
         FROM human \"Alice\" (key: {})\n\
         TO agent \"Bot\" (key: {})\n\
         DELEGATION max 0 hops\n\
         ALLOW git.pr.merge\n\
         ON repo \"feedback-loop-ai/*\"\n\
         LIMIT 5 calls\n",
        alice.key_id(),
        agent.key_id()
    );
    let ast = parse_mandate(&words).unwrap();
    let mandate_id = ast.mandate_id();
    let vf = ts("2026-11-26T10:00:00Z");
    let vu = ts("2026-11-26T20:00:00Z");
    let signed_mandate = alice.sign_mandate(&words, "local-ed25519", vf, vu).unwrap();

    let by = handfest_core::ast::ActorDecl::new(
        ActorKind::Human,
        "Alice",
        alice.key_id(),
        BTreeMap::new(),
    )
    .unwrap();
    let rev_ast = RevocationAst::new(
        by,
        RevocationTarget::Mandate(mandate_id),
        effective_at,
        Some("emergency stop".to_string()),
    )
    .unwrap();
    let rev_words = render_canonical_revocation(&rev_ast);
    let signed_rev = alice
        .sign_revocation(&rev_words, "local-ed25519", effective_at, vu)
        .unwrap();
    (alice, agent, signed_mandate, signed_rev)
}

#[test]
fn mcp_proxy_enforces_live_ledger_revocation_and_hides_tools() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("mcp.sqlite");
    let now = ts("2026-11-26T14:00:00Z");
    let (_alice, agent, signed_mandate, signed_rev) = signed_mandate_and_revocation(now);
    let verified_chain = verify_mandate_chain(&[signed_mandate]).unwrap();
    let verified_rev = verify_revocation(&signed_rev).unwrap();
    let rev_id_str = verified_rev.ast.revocation_id().to_string();

    let ledger = SqliteLedger::open(&db_path)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
    let mut proxy = McpProxy::new(
        verified_chain,
        agent.key_id(),
        sample_policy_map(),
        ledger,
        FixedClock::new(now),
    )
    .unwrap();

    let (mut client_to_proxy, proxy_client_in) = common::mem_pipe();
    let (proxy_client_out, client_from_proxy) = common::mem_pipe();
    let (proxy_to_up, up_in) = common::mem_pipe();
    let (up_to_proxy, proxy_up_out) = common::mem_pipe();

    let proxy_handle = thread::spawn(move || {
        let mut client_out = proxy_client_out;
        proxy
            .run(proxy_client_in, &mut client_out, proxy_to_up, proxy_up_out)
            .expect("proxy run cleanly");
    });

    let up_handle = spawn_echo_upstream(up_in, up_to_proxy);

    let mut reader = BufReader::new(client_from_proxy);
    let mut resp_line = String::new();

    // 1. Before revocation: tools/call #1 is permitted and forwarded to upstream.
    writeln!(
        client_to_proxy,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "merge_pr", "arguments": {"repo": "feedback-loop-ai/handfest"}}})
    )
    .unwrap();
    reader.read_line(&mut resp_line).unwrap();
    let r1: Value = serde_json::from_str(resp_line.trim()).unwrap();
    assert_eq!(r1["id"], 1);
    assert!(r1["result"].is_object(), "expected permit result, got {r1}");
    resp_line.clear();

    // 2. Record revocation into the SAME SQLite ledger while proxy is running!
    {
        let mut external_writer = SqliteLedger::open(&db_path).unwrap();
        external_writer
            .record_revocation(&verified_rev, &signed_rev.signature_hex)
            .unwrap();
    }

    // 3. Immediately next tools/call #2 is DENIED with -32001 and revocation reason!
    writeln!(
        client_to_proxy,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "merge_pr", "arguments": {"repo": "feedback-loop-ai/handfest"}}})
    )
    .unwrap();
    reader.read_line(&mut resp_line).unwrap();
    let r2: Value = serde_json::from_str(resp_line.trim()).unwrap();
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["error"]["code"], HANDFEST_DENIED_ERROR_CODE);
    assert!(
        r2["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&rev_id_str),
        "expected revocation id in error message, got {r2}"
    );
    resp_line.clear();

    // 4. tools/list now returns empty tools array because chain is revoked!
    writeln!(
        client_to_proxy,
        "{}",
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    )
    .unwrap();
    reader.read_line(&mut resp_line).unwrap();
    let r3: Value = serde_json::from_str(resp_line.trim()).unwrap();
    assert_eq!(r3["id"], 3);
    assert_eq!(r3["result"]["tools"], json!([]));

    drop(client_to_proxy);
    proxy_handle.join().unwrap();
    assert_eq!(up_handle.join().unwrap(), vec![json!(1)]);

    // Verify ledger audit integrity (1 permit + 1 deny).
    let ro = SqliteLedger::open_read_only(&db_path).unwrap();
    assert_eq!(ro.verify_integrity().unwrap(), 2);
}

#[test]
fn mcp_binary_enforces_static_revocation_flag_and_fails_closed_on_tampered_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let now_str = "2026-11-26T14:00:00Z";
    let now = ts(now_str);
    let (_alice, agent, signed_mandate, signed_rev) = signed_mandate_and_revocation(now);

    let chain_path = dir.path().join("root.signed.json");
    let rev_path = dir.path().join("rev.signed.json");
    let policy_path = dir.path().join("policy.json");
    let ledger_path = dir.path().join("bin.sqlite");

    fs::write(
        &chain_path,
        serde_json::to_string_pretty(&signed_mandate).unwrap(),
    )
    .unwrap();
    fs::write(
        &rev_path,
        serde_json::to_string_pretty(&signed_rev).unwrap(),
    )
    .unwrap();
    fs::write(
        &policy_path,
        serde_json::to_string_pretty(&sample_policy_map()).unwrap(),
    )
    .unwrap();

    // Also test library-level verify_revocations + with_revocations helper
    let snap = verify_revocations(std::slice::from_ref(&signed_rev)).unwrap();
    assert_eq!(snap.len(), 1);
    let _ = KeyId::parse(&agent.key_id().to_string()).unwrap();

    // Spawn real `handfest-mcp` binary with `--revocation rev.signed.json`
    let mut child = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"))
        .args([
            "--chain",
            chain_path.to_str().unwrap(),
            "--ledger",
            ledger_path.to_str().unwrap(),
            "--unpinned",
            "--actor-key",
            &agent.key_id().to_string(),
            "--policy-map",
            policy_path.to_str().unwrap(),
            "--now",
            now_str,
            "--revocation",
            rev_path.to_str().unwrap(),
            "--",
            "cat",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "merge_pr", "arguments": {"repo": "feedback-loop-ai/handfest"}}})
        )
        .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "handfest-mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let resp: Value = serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(resp["id"], 10);
    assert_eq!(resp["error"]["code"], HANDFEST_DENIED_ERROR_CODE);
    assert!(resp["error"]["message"]
        .as_str()
        .unwrap()
        .contains("revoked"));
}

fn spawn_echo_upstream(
    mut up_in: BufReader<common::PipeReader>,
    mut up_to_proxy: common::PipeWriter,
) -> thread::JoinHandle<Vec<Value>> {
    thread::spawn(move || {
        let mut line = String::new();
        let mut calls = Vec::new();
        while up_in.read_line(&mut line).unwrap() > 0 {
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            let id = req["id"].clone();
            if req["method"] == "tools/call" {
                calls.push(id.clone());
            }
            let resp = if req["method"] == "tools/list" {
                json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [{"name": "merge_pr"}]}})
            } else {
                json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": "merged"}]}})
            };
            writeln!(up_to_proxy, "{resp}").unwrap();
            line.clear();
        }
        calls
    })
}

#[test]
fn mcp_binary_fails_closed_at_startup_on_tampered_revocation_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let now_str = "2026-11-26T14:00:00Z";
    let now = ts(now_str);
    let (_alice, agent, signed_mandate, signed_rev) = signed_mandate_and_revocation(now);
    let chain_path = dir.path().join("root.signed.json");
    let policy_path = dir.path().join("policy.json");
    let ledger_path = dir.path().join("bin.sqlite");
    fs::write(
        &chain_path,
        serde_json::to_string_pretty(&signed_mandate).unwrap(),
    )
    .unwrap();
    fs::write(
        &policy_path,
        serde_json::to_string_pretty(&sample_policy_map()).unwrap(),
    )
    .unwrap();
    let mut bad_rev = signed_rev;
    bad_rev.signature_hex = "00".repeat(64);
    let bad_rev_path = dir.path().join("bad.rev.json");
    fs::write(
        &bad_rev_path,
        serde_json::to_string_pretty(&bad_rev).unwrap(),
    )
    .unwrap();

    let bad_out = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"))
        .args([
            "--chain",
            chain_path.to_str().unwrap(),
            "--ledger",
            ledger_path.to_str().unwrap(),
            "--unpinned",
            "--actor-key",
            &agent.key_id().to_string(),
            "--policy-map",
            policy_path.to_str().unwrap(),
            "--now",
            now_str,
            "--revocation",
            bad_rev_path.to_str().unwrap(),
            "--",
            "cat",
        ])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let err_json: Value =
        serde_json::from_str(String::from_utf8_lossy(&bad_out.stderr).trim()).unwrap();
    assert_eq!(err_json["code"], "chain_invalid");
}
mod duplicate_cutoffs {
    use super::*;
    use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
    use handfest_ledger::RecordedDecision;

    const BEFORE: i64 = 299;
    const GAP: i64 = 600;

    struct Exchange {
        responses: Vec<Value>,
        calls: Vec<Value>,
        receipts: Vec<RecordedDecision>,
        reason: String,
    }

    fn exchange(first: usize, seconds: i64, requests: &[Value]) -> Exchange {
        let start = ts("2026-11-26T10:00:00Z");
        let (alice, agent, mandate, rev) = signed_mandate_and_revocation(start);
        let proofs = [(300, 480), (900, 1500)].map(|(from, to)| {
            alice
                .sign_revocation(
                    &rev.canonical_words,
                    "local-ed25519",
                    start + from,
                    start + to,
                )
                .unwrap()
        });
        let signed = &proofs[first];
        let stored = verify_revocation(signed).unwrap();
        let chain = verify_mandate_chain(&[mandate]).unwrap();
        let reason = format!(
            "hop 0: mandate {} revoked by {}",
            chain[0].ast.mandate_id(),
            stored.ast.revocation_id()
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.sqlite");
        let mut ledger = SqliteLedger::open(&path)
            .unwrap()
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry());
        ledger
            .record_revocation(&stored, &signed.signature_hex)
            .unwrap();
        let files = verify_revocations(std::slice::from_ref(&proofs[1 - first])).unwrap();
        let mut proxy = McpProxy::new(
            chain,
            agent.key_id(),
            sample_policy_map(),
            ledger,
            FixedClock::new(start + seconds),
        )
        .unwrap()
        .with_revocations(files);
        let baseline = fs::read(&path).unwrap();
        let (mut client, input) = common::mem_pipe();
        let (mut output, mut reader) = common::mem_pipe();
        let (to_upstream, up_in) = common::mem_pipe();
        let (up_out, from_upstream) = common::mem_pipe();
        let upstream = spawn_echo_upstream(up_in, up_out);
        let worker = thread::spawn(move || {
            proxy
                .run(input, &mut output, to_upstream, from_upstream)
                .unwrap()
        });
        let mut responses = Vec::new();
        for req in requests {
            writeln!(client, "{req}").unwrap();
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            let response: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(response["id"], req["id"]);
            responses.push(response);
        }
        drop(client);
        worker.join().unwrap();
        let calls = upstream.join().unwrap();
        if requests.iter().all(|req| req["method"] == "tools/list") {
            assert!(
                baseline == fs::read(&path).unwrap(),
                "discovery changed the ledger"
            );
        }
        let ledger = SqliteLedger::open_read_only(&path).unwrap();
        let receipts = ledger.list_receipts().unwrap();
        assert_eq!(ledger.verify_integrity().unwrap(), receipts.len());
        Exchange {
            responses,
            calls,
            receipts,
            reason,
        }
    }

    #[test]
    fn discovery_honors_either_earlier_proof_without_writing_receipts_or_charges() {
        let list = json!({"jsonrpc":"2.0","id":9,"method":"tools/list"});
        for first in [0, 1] {
            for seconds in [BEFORE, GAP] {
                let wire = exchange(first, seconds, std::slice::from_ref(&list));
                assert!(wire.receipts.is_empty());
                assert!(wire.calls.is_empty());
                let expected = if seconds == BEFORE {
                    json!([{"name":"merge_pr"}])
                } else {
                    json!([])
                };
                assert_eq!(wire.responses[0]["result"]["tools"], expected);
            }
        }
    }

    /// Asserts one recorded denial: its exact class, its reason and its canonical v2 encoding.
    #[track_caller]
    fn assert_row_denied(row: &RecordedDecision, code: RefusalCode, reason: &str) {
        let receipt = row.receipt().as_v2().expect("a v2 record");
        assert_eq!(receipt.verdict(), VerdictV2::Deny(code));
        assert_eq!(row.reason(), Some(reason));
        assert_eq!(ReceiptV2::decode(&receipt.encode()).as_ref(), Ok(receipt));
    }

    fn assert_denial(wire: &Exchange, index: usize, code: RefusalCode, reason: &str) {
        let error = &wire.responses[index]["error"];
        let receipt = &wire.receipts[index];
        assert_eq!(error["code"], HANDFEST_DENIED_ERROR_CODE);
        assert_eq!(error["data"]["reason"], reason);
        assert_eq!(error["message"], format!("handfest denied: {reason}"));
        assert_row_denied(receipt, code, reason);
        assert_eq!(
            error["data"]["receipt_hash"],
            receipt.receipt().receipt_hash().to_string()
        );
    }

    #[test]
    fn mapped_and_unmapped_denials_reference_their_receipts_and_never_reach_upstream() {
        let calls = [(1, "merge_pr"), (2, "other")].map(|(id, name)| {
            json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":name,"arguments":{"repo":"feedback-loop-ai/handfest"}}
            })
        });
        for first in [0, 1] {
            let denied = exchange(first, GAP, &calls);
            assert!(denied.calls.is_empty());
            assert_eq!(denied.receipts.len(), 2);
            assert_denial(&denied, 0, RefusalCode::RevokedMandate, &denied.reason);
            assert_denial(&denied, 1, RefusalCode::PreGate, &denied.reason);
            let before = exchange(first, BEFORE, &calls);
            assert_eq!(before.calls, vec![json!(1)]);
            assert_eq!(before.receipts.len(), 2);
            assert_eq!(
                before.receipts[0].receipt().as_v2().unwrap().verdict(),
                VerdictV2::Permit
            );
            assert_eq!(
                before.responses[0]["result"]["content"][0]["text"],
                "merged"
            );
            assert_denial(
                &before,
                1,
                RefusalCode::PreGate,
                "unmapped MCP tool 'other'",
            );
        }
    }
}

/// HF-903: the verifier a caller supplies decides only for the sources it is bound to.
mod supplied_verifier {
    use super::*;
    use handfest_anchors::{
        verify_ed25519, AnchorError, AnchorVerifier, SignedMandate, SignedRevocation,
    };
    use handfest_core::gate::{VerifiedMandate, VerifiedRevocation};
    use handfest_ledger::{LedgerError, RevocationAuthError, RevocationAuthenticator};
    use handfest_mcp::ProxyError;
    use handfest_pep::{verify_revocations_with, PepError};

    const REFUSED: &str = "refused by the supplied verifier";

    /// Accepts mandates as the default registry does and refuses every revocation.
    struct RefusesRevocations;

    impl AnchorVerifier for RefusesRevocations {
        fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
            verify_ed25519(signed)
        }

        fn verify_revocation(
            &self,
            _: &SignedRevocation,
        ) -> Result<VerifiedRevocation, AnchorError> {
            Err(AnchorError::InvalidSignature(REFUSED.to_string()))
        }
    }

    /// Runs a proxy built with the refusing verifier over a ledger that `bind` prepares and that
    /// holds one genuine revocation. Returns the response and the error for each request.
    fn run_each<A: RevocationAuthenticator + Send + 'static>(
        bind: fn(SqliteLedger) -> SqliteLedger<A>,
    ) -> Vec<(Value, LedgerError)> {
        let now = ts("2026-11-26T14:00:00Z");
        let (_, agent, mandate, signed) = signed_mandate_and_revocation(now);
        let dir = tempfile::tempdir().unwrap();
        let (chain, db) = (dir.path().join("chain.json"), dir.path().join("db"));
        fs::write(&chain, serde_json::to_vec(&mandate).unwrap()).unwrap();
        SqliteLedger::open(&db)
            .unwrap()
            .record_revocation(&verify_revocation(&signed).unwrap(), &signed.signature_hex)
            .unwrap();
        // The default registry accepts the same row and the same file.
        let default = AnchorRevocationAuthenticator::default_registry();
        let accepted = SqliteLedger::open(&db)
            .unwrap()
            .with_revocation_authenticator(default)
            .load_revocations()
            .unwrap();
        let files = std::slice::from_ref(&signed);
        assert_eq!(accepted.len(), verify_revocations(files).unwrap().len());

        let call = |name| {
            let params = json!({"name": name, "arguments": {"repo": "feedback-loop-ai/handfest"}});
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        };
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        [call("merge_pr"), call("other"), list]
            .map(|request| {
                let mut proxy = McpProxy::from_chain_files_with_verifier(
                    vec![chain.clone()],
                    RefusesRevocations,
                    agent.key_id(),
                    sample_policy_map(),
                    bind(SqliteLedger::open(&db).unwrap()),
                    FixedClock::new(now),
                )
                .unwrap();
                let (mut client, input) = common::mem_pipe();
                let (mut output, mut reader) = common::mem_pipe();
                let (to_upstream, up_in) = common::mem_pipe();
                let (up_out, from_upstream) = common::mem_pipe();
                let upstream = spawn_echo_upstream(up_in, up_out);
                writeln!(client, "{request}").unwrap();
                let worker = thread::spawn(move || {
                    proxy.run(input, &mut output, to_upstream, from_upstream)
                });
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                // A proxy that wrongly carried on ends here too, and then fails the next check.
                drop(client);
                let Err(ProxyError::Ledger(err)) = worker.join().unwrap() else {
                    panic!("the proxy did not end on its ledger: {request}");
                };
                assert!(upstream.join().unwrap().is_empty(), "{request}");
                (serde_json::from_str(&line).unwrap(), err)
            })
            .into()
    }

    /// Every response carries its own ledger error, whose authentication source is returned.
    fn sources(refusals: Vec<(Value, LedgerError)>) -> Vec<RevocationAuthError> {
        let prefixes = [
            "evaluation failed",
            "denial recording failed",
            "revocation verification failed",
        ];
        assert_eq!(refusals.len(), prefixes.len());
        let pairs = refusals.into_iter().zip(prefixes);
        pairs
            .map(|((response, err), prefix)| {
                assert_eq!(response["error"]["code"], -32603);
                assert_eq!(
                    response["error"]["message"],
                    format!("handfest ledger {prefix}: {err}")
                );
                let LedgerError::RevocationAuthentication { seq: 1, source, .. } = err else {
                    panic!("not an authentication error: {err:?}");
                };
                source
            })
            .collect()
    }

    #[test]
    fn bound_verifier_refuses_the_stored_row_and_the_startup_file() {
        let expected = AnchorError::InvalidSignature(REFUSED.to_string());
        let refusals = run_each(|ledger| {
            ledger.with_revocation_authenticator(AnchorRevocationAuthenticator::new(
                RefusesRevocations,
            ))
        });
        for source in sources(refusals) {
            let RevocationAuthError::Refused(source) = source else {
                panic!("not a verifier refusal: {source:?}");
            };
            assert_eq!(source.downcast_ref::<AnchorError>(), Some(&expected));
        }
        let (_, _, _, signed) = signed_mandate_and_revocation(ts("2026-11-26T14:00:00Z"));
        let file = verify_revocations_with(&RefusesRevocations, &[signed]).unwrap_err();
        assert!(matches!(file, PepError::Anchor(ref err) if *err == expected));
    }

    #[test]
    fn unbound_ledger_reports_the_missing_verifier() {
        for source in sources(run_each(|ledger| ledger)) {
            assert!(matches!(source, RevocationAuthError::NoAuthenticator));
        }
    }
}

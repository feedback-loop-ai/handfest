//! Proofs of the HF-108 trust policy at the MCP proxy, in the library and in the binary.

#[path = "../../handfest-pep/tests/common/trust_cases.rs"]
mod trust_cases;

#[expect(
    dead_code,
    reason = "shared test utilities used selectively across integration test binaries"
)]
mod common;
#[cfg(unix)]
#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
#[path = "support/held_client.rs"]
mod held_client;

use std::fs;
use std::io::{BufRead, Cursor, Write};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use common::mem_pipe;
use handfest_anchors::AnchorRevocationAuthenticator;
use handfest_core::trust::TrustPolicy;
use handfest_ledger::SqliteLedger;
use handfest_mcp::mapping::load_policy_map_file;
use handfest_mcp::{FixedClock, McpProxy, ToolPolicyMap, HANDFEST_DENIED_ERROR_CODE};
use serde_json::{json, Map, Value};
use trust_cases::{case, refuse_bad_choices, run, Case, Files, ALTERED, NOW, TOOLS};

type Proxy = McpProxy<FixedClock, Ledger>;

/// Far above what an answer takes once the client's input has ended.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// Policy map with every tool name of the table.
fn policy_map(files: &Files) -> PathBuf {
    let tools: Map<String, Value> = TOOLS
        .into_iter()
        .map(|(name, action, kind)| {
            let tool = json!({
                "action": action, "resource_kind": kind, "resource_id_arg": "id"
            });
            (name.to_string(), tool)
        })
        .collect();
    let path = files.dir.path().join("policy-map.json");
    fs::write(&path, json!({ "tools": tools }).to_string()).unwrap();
    path
}

/// A ledger that authenticates stored revocations as the shipped programs do.
type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;

fn open(files: &Files) -> Ledger {
    SqliteLedger::open_existing(&files.ledger)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
}

fn proxy_without_policy(case: &Case, files: &Files, map: ToolPolicyMap) -> Proxy {
    let actor = case.request.actor_key.clone();
    let clock = FixedClock::new(NOW);
    McpProxy::new(case.chain(), actor, map, open(files), clock)
        .unwrap()
        .with_shutdown_timeout(ANSWER_TIMEOUT)
        .with_revocations(case.supplied_revocations())
}

fn call(case: &Case, extra: &[(&str, String)]) -> Value {
    let mut arguments = json!({ "id": case.request.resource_id });
    for (name, value) in extra {
        arguments[name] = json!(value);
    }
    let params = json!({ "name": case.tool, "arguments": arguments });
    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params })
}

/// Sends one request through the proxy. Returns the response and the number of frames that
/// reached the upstream server, which offers every tool in `offered`.
fn exchange(proxy: &mut Proxy, request: &Value, offered: &[&str]) -> (Value, usize) {
    let (upstream_in, received) = mem_pipe();
    let (mut answers, upstream_out) = mem_pipe();
    let tools: Vec<Value> = offered.iter().map(|name| json!({ "name": name })).collect();
    let upstream = thread::spawn(move || {
        let mut frames = 0;
        for line in received.lines() {
            let frame: Value = serde_json::from_str(&line.unwrap()).unwrap();
            let result = json!({ "tools": tools });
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

/// The denial reason, or `None` for an answer of the upstream server.
fn reason(response: &Value) -> Option<String> {
    let error = response.get("error")?;
    assert_eq!(error["code"], HANDFEST_DENIED_ERROR_CODE, "{response}");
    Some(error["data"]["reason"].as_str().unwrap().to_string())
}

fn call_through(proxy: &mut Proxy, case: &Case, extra: &[(&str, String)]) -> Option<String> {
    let (response, forwarded) = exchange(proxy, &call(case, extra), &[]);
    let reason = reason(&response);
    assert_eq!(forwarded, usize::from(reason.is_none()), "{}", case.name);
    reason
}

fn library(case: &Case, files: &Files, extra: &[(&str, String)]) -> Option<String> {
    let map = load_policy_map_file(policy_map(files)).unwrap();
    let mut proxy = proxy_without_policy(case, files, map).with_trust_policy(case.binding());
    call_through(&mut proxy, case, extra)
}

fn assert_no_stored_revocation(files: &Files) {
    assert_eq!(open(files).list_stored_revocations().unwrap(), []);
    assert!(files.revocation.is_some());
}

#[test]
fn hf108_mcp_shared_cases() {
    run(&[], |case, files| library(case, files, &[]));
}

#[test]
fn hf108_mcp_forwards_revocations() {
    case("revoked_static").judge(|case, files| {
        assert_no_stored_revocation(files);
        library(case, files, &[])
    });
}

fn listed(proxy: &mut Proxy, offered: &[&str]) -> Vec<String> {
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let (response, _) = exchange(proxy, &request, offered);
    let tools = response["result"]["tools"].as_array().unwrap();
    let name = |tool: &Value| tool["name"].as_str().unwrap().to_string();
    tools.iter().map(name).collect()
}

#[test]
fn hf108_discovery_omits_tool() {
    // The rule covers merging repository `acme-app`, the grant all three tools.
    let case = case("uncovered_resource");
    let files = case.files();
    let map = load_policy_map_file(policy_map(&files)).unwrap();
    let offered = TOOLS.map(|(name, _, _)| name);
    let proxy = || proxy_without_policy(&case, &files, map.clone());
    assert_eq!(listed(&mut proxy(), &offered), offered);

    let mut pinned = proxy().with_trust_policy(case.binding());
    assert_eq!(listed(&mut pinned, &offered), ["merge-repo"]);
    // The listed tool is still refused for a resource that no rule covers.
    assert_eq!(call_through(&mut pinned, &case, &[]), case.reason());
}

#[test]
fn hf108_discovery_omits_fixed_tool() {
    let case = case("uncovered_resource");
    let files = case.files();
    let fixed = |id: &str| json!({ "action": "git.pr.merge", "resource_kind": "repo", "static_resource_id": id });
    let tools =
        json!({ "tools": { "covered": fixed("acme-app"), "uncovered": fixed("acme-web") } });
    let map: ToolPolicyMap = serde_json::from_value(tools).unwrap();
    let offered = ["covered", "uncovered"];
    let proxy = || proxy_without_policy(&case, &files, map.clone());
    assert_eq!(listed(&mut proxy(), &offered), offered);
    let mut pinned = proxy().with_trust_policy(case.binding());
    assert_eq!(listed(&mut pinned, &offered), ["covered"]);
}

#[test]
fn hf108_reload_keeps_policy() {
    // The policy wants presence at the root, from a signer that the other chain does not have.
    let case = case("root_met");
    let files = case.files();
    let trusted: Vec<Vec<u8>> = files.chain.iter().map(|p| fs::read(p).unwrap()).collect();
    let other_files = trust_cases::case("later_hop_owner").files();
    let untrusted = other_files.chain.iter().map(|p| fs::read(p).unwrap());
    let untrusted: Vec<Vec<u8>> = untrusted.collect();
    let replace_chain = |grants: &[Vec<u8>]| {
        assert_eq!(grants.len(), files.chain.len());
        for (path, grant) in files.chain.iter().zip(grants) {
            // A rename, so that the file is a new one whatever the clock says.
            let new = path.with_extension("new");
            fs::write(&new, grant).unwrap();
            fs::rename(&new, path).unwrap();
        }
    };
    let map = load_policy_map_file(policy_map(&files)).unwrap();
    let actor = case.request.actor_key.clone();
    let clock = FixedClock::new(NOW);
    let mut proxy =
        McpProxy::from_chain_files(files.chain.clone(), actor, map, open(&files), clock)
            .unwrap()
            .with_shutdown_timeout(ANSWER_TIMEOUT)
            .with_trust_policy(case.binding());

    replace_chain(&untrusted);
    let refused = call_through(&mut proxy, &case, &[]).unwrap();
    let policy = TrustPolicy::from_json_bytes(&fs::read(&files.policy).unwrap()).unwrap();
    let policy = format!("trust-policy {} ", policy.id());
    assert!(refused.starts_with(&policy), "{refused}");
    assert!(refused.ends_with("cause=untrusted_owner_root"), "{refused}");
    replace_chain(&trusted);
    assert_eq!(call_through(&mut proxy, &case, &[]), None);
}

#[test]
fn hf108_untrusted_policy_inputs_ignored() {
    for name in ["other_owner", "other_tenant_owner"] {
        case(name).judge(|case, files| library(case, files, &files.untrusted_inputs(case)));
    }
}

#[cfg(unix)]
mod binary {
    use std::process::{Command, Output, Stdio};

    use super::*;
    use held_client::{wait_for_file, HeldChild};

    /// Upstream server that leaves a file when it starts and answers every request.
    const UPSTREAM: &str = r#"
        : > "$0"
        while IFS= read -r line; do
            printf '%s\n' "$line" >> "$0"
            printf '{"jsonrpc":"2.0","id":1,"result":{}}\n'
        done"#;

    struct Outcome {
        output: Output,
        /// What the upstream server received, or `None` when it never started.
        upstream: Option<String>,
    }

    fn start(options: &[String], case: &Case, files: &Files, extra: &[(&str, String)]) -> Outcome {
        let sentinel = files.dir.path().join("upstream");
        let child = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"))
            .args(options)
            .arg("--policy-map")
            .arg(policy_map(files))
            .args(["--", "sh", "-c", UPSTREAM])
            .arg(&sentinel)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A binary that refuses to start may exit before it reads the request.
        let mut client = HeldChild::new(child);
        client.send(format!("{}\n", call(case, extra)).as_bytes());
        // Input stays open until the answer is there, so that no shutdown limit applies to it. A
        // denial needs no upstream, so the upstream may start later than the answer.
        if client.frame(1).is_some() {
            wait_for_file(&sentinel);
        }
        client.finish_input(Vec::new());
        let output = client.ended_within(ANSWER_TIMEOUT);
        let upstream = fs::read_to_string(&sentinel).ok();
        let _ = fs::remove_file(&sentinel);
        Outcome { output, upstream }
    }

    fn ruling(case: &Case, files: &Files, extra: &[(&str, String)]) -> Option<String> {
        let Outcome { output, upstream } = start(&files.options(case), case, files, extra);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let reason = reason(&serde_json::from_slice(&output.stdout).unwrap());
        let forwarded = upstream.unwrap().lines().count();
        assert_eq!(forwarded, usize::from(reason.is_none()), "{}", case.name);
        reason
    }

    /// The code and message of a refused start, which must not have launched the upstream.
    fn refusal(options: &[String], case: &Case, files: &Files) -> (String, String) {
        let Outcome { output, upstream } = start(options, case, files, &[]);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
        assert_eq!(upstream, None, "upstream started");
        let line: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(line["error"], "startup_failed");
        let text = |field: &str| line[field].as_str().unwrap().to_string();
        (text("code"), text("message"))
    }

    #[test]
    fn hf108_mcp_binary_shared_cases() {
        let mut left_out = ALTERED.to_vec();
        left_out.push("wrong_actor");
        run(&left_out, |case, files| ruling(case, files, &[]));

        let case = case("wrong_actor");
        let files = case.files();
        let (code, _) = refusal(&files.options(&case), &case, &files);
        assert_eq!(code, "chain_invalid");
        assert_eq!(open(&files).verify_integrity().unwrap(), 0);
    }

    #[test]
    fn hf108_mcp_binary_forwards_revocations() {
        case("revoked_static").judge(|case, files| {
            assert_no_stored_revocation(files);
            ruling(case, files, &[])
        });
    }

    #[test]
    fn hf108_refusal_precedes_ledger() {
        refuse_bad_choices(|case, files, choice| {
            let mut options = files.options(case);
            options.retain(|option| !option.starts_with("--trust-policy="));
            options.extend_from_slice(choice);
            refusal(&options, case, files)
        });
    }

    #[test]
    fn hf108_untrusted_policy_inputs_ignored() {
        for name in ["other_owner", "other_tenant_owner"] {
            case(name).judge(|case, files| ruling(case, files, &files.untrusted_inputs(case)));
        }
    }
}

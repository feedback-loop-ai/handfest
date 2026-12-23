//! Proofs of the HF-108 trust policy at `handfest check` and at the shipped Claude Code hook.

#[path = "../../handfest-pep/tests/common/trust_cases.rs"]
mod trust_cases;

#[cfg(all(feature = "witness-ots", unix))]
#[path = "common/fake_ots.rs"]
mod fake_ots;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use handfest_ledger::SqliteLedger;
use serde_json::{json, Map, Value};
use trust_cases::{case, refuse_bad_choices, run, Case, Files, ALTERED, TOOLS};

#[derive(Clone, Copy)]
enum Request {
    Direct,
    PolicyMap,
}

const REQUESTS: [Request; 2] = [Request::Direct, Request::PolicyMap];

/// Policy map that every tool name of the table maps through.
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

fn tool_input(case: &Case, extra: &[(&str, String)]) -> String {
    let mut input = json!({ "id": case.request.resource_id });
    for (name, value) in extra {
        input[name] = json!(value);
    }
    input.to_string()
}

fn check(options: &[String], request: &[String]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.arg("check").args(options).args(request);
    command
}

fn request(kind: Request, case: &Case, files: &Files, extra: &[(&str, String)]) -> Vec<String> {
    match kind {
        Request::Direct => vec![
            format!("--action={}", case.request.action),
            format!("--resource-kind={}", case.request.resource_kind),
            format!("--resource-id={}", case.request.resource_id),
        ],
        Request::PolicyMap => vec![
            format!("--policy-map={}", policy_map(files).display()),
            format!("--tool-name={}", case.tool),
            format!("--tool-input={}", tool_input(case, extra)),
        ],
    }
}

/// The decision line with the exit code that goes with it.
fn decision(output: &Output) -> Value {
    let decision: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    let code = if decision["verdict"] == "permit" {
        0
    } else {
        1
    };
    assert_eq!(output.status.code(), Some(code), "{decision}");
    decision
}

fn reason(decision: &Value) -> Option<String> {
    decision["reason"].as_str().map(str::to_string)
}

fn checked(kind: Request, case: &Case, files: &Files, extra: &[(&str, String)]) -> Value {
    let request = request(kind, case, files, extra);
    let output = check(&files.options(case), &request).output();
    decision(&output.unwrap())
}

fn assert_no_stored_revocation(files: &Files) {
    let ledger = SqliteLedger::open_existing(&files.ledger).unwrap();
    assert_eq!(ledger.list_stored_revocations().unwrap(), []);
    assert!(files.revocation.is_some());
}

#[test]
fn hf108_check_shared_cases() {
    for kind in REQUESTS {
        run(&ALTERED, |case, files| {
            reason(&checked(kind, case, files, &[]))
        });
        #[cfg(all(feature = "witness-ots", unix))]
        run(&ALTERED, |case, files| witnessed::ruling(kind, case, files));
    }
}

#[test]
fn hf108_check_forwards_revocations() {
    for kind in REQUESTS {
        case("revoked_static").judge(|case, files| {
            assert_no_stored_revocation(files);
            reason(&checked(kind, case, files, &[]))
        });
    }
}

#[test]
fn hf108_refusal_precedes_ledger() {
    for kind in REQUESTS {
        refuse_bad_choices(|case, files, choice| {
            let mut options = files.options(case);
            options.retain(|option| !option.starts_with("--trust-policy="));
            options.extend_from_slice(choice);
            let request = request(kind, case, files, &[]);
            let output = check(&options, &request).output().unwrap();
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(output.stdout, b"");
            let line: Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(line["error"], "trust_config_failed");
            let text = |field: &str| line[field].as_str().unwrap().to_string();
            (text("code"), text("message"))
        });
    }
}

/// Runs the shipped hook as Claude Code would, with nothing else in its environment.
#[cfg(unix)]
fn hook(case: &Case, files: &Files, ledger: &Path, extra: &[(&str, String)]) -> Value {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/claude-code/hooks/pre-tool-use.sh"
    );
    let chain: Vec<&str> = files.chain.iter().map(|p| p.to_str().unwrap()).collect();
    let mut child = Command::new(script)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HANDFEST_BIN", env!("CARGO_BIN_EXE_handfest"))
        .env("HANDFEST_POLICY_MAP", policy_map(files))
        .env("HANDFEST_LEDGER", ledger)
        .env("HANDFEST_CHAIN", chain.join(":"))
        .env("HANDFEST_ACTOR_KEY", case.request.actor_key.to_string())
        .env("HANDFEST_NOW", trust_cases::NOW_RFC3339)
        .env("HANDFEST_TRUST_POLICY", &files.policy)
        .envs(case.tenant.map(|tenant| ("HANDFEST_TENANT", tenant)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = format!(
        r#"{{"tool_name":"{}","tool_input":{}}}"#,
        case.tool,
        tool_input(case, extra)
    );
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(payload.as_bytes()).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let (code, line) = if output.status.success() {
        (0, &output.stdout)
    } else {
        (2, &output.stderr)
    };
    assert_eq!(output.status.code(), Some(code));
    let decision: Value = serde_json::from_slice(line).unwrap();
    if code == 2 {
        assert_eq!(decision["code"], "mandate_denied", "{decision}");
    }
    decision
}

#[cfg(unix)]
#[test]
fn hf108_hook_shared_cases() {
    let mut left_out = ALTERED.to_vec();
    left_out.push("revoked_static");
    run(&left_out, |case, files| {
        let copy = files.dir.path().join("hook.sqlite");
        fs::copy(&files.ledger, &copy).unwrap();
        let hooked = hook(case, files, &copy, &[]);
        let checked = checked(Request::PolicyMap, case, files, &[]);
        for field in ["verdict", "reason", "receipt_hash"] {
            assert_eq!(hooked[field], checked[field], "{}: {field}", case.name);
        }
        // Equal content, so one receipt and the same counters as the judged ledger.
        let (hook_ledger, ledger) = (&copy, &files.ledger);
        let receipts = |path: &Path| {
            let ledger = SqliteLedger::open_existing(path).unwrap();
            assert!(ledger.verify_integrity().unwrap() > 0);
            ledger.list_receipts().unwrap()
        };
        assert_eq!(receipts(hook_ledger), receipts(ledger), "{}", case.name);
        reason(&hooked)
    });
}

#[test]
fn hf108_untrusted_policy_inputs_ignored() {
    for name in ["other_owner", "other_tenant_owner"] {
        case(name).judge(|case, files| {
            let extra = files.untrusted_inputs(case);
            reason(&checked(Request::PolicyMap, case, files, &extra))
        });
        #[cfg(unix)]
        case(name).judge(|case, files| {
            let extra = files.untrusted_inputs(case);
            reason(&hook(case, files, &files.ledger, &extra))
        });
    }
}

/// `--witness ots`, against a disposable stub.
#[cfg(all(feature = "witness-ots", unix))]
mod witnessed {
    use handfest_anchors::Ed25519Keypair;
    use handfest_ledger::default_checkpoint_sidecar_path;

    use super::*;

    fn output(command: &mut Command) -> Output {
        let (_bin_dir, path) = fake_ots::install_fake_ots_path();
        command.arg("--witness=ots");
        command.env("PATH", path).output().unwrap()
    }

    fn call(kind: Request, case: &Case, files: &Files) -> Output {
        let request = request(kind, case, files, &[]);
        output(&mut check(&files.options(case), &request))
    }

    fn checkpoints(files: &Files) -> usize {
        fs::read_to_string(default_checkpoint_sidecar_path(&files.ledger))
            .map_or(0, |sidecar| sidecar.lines().count())
    }

    /// Records the case's revocation again, on a new ledger and with its checkpoint. A witnessed
    /// ledger refuses any call while that checkpoint is missing.
    fn revoke(files: &Files) {
        fs::remove_file(&files.ledger).unwrap();
        // The first signer of the table.
        let key = Ed25519Keypair::from_secret_bytes([1; 32]).to_key_file();
        let key_path = files.dir.path().join("root.key.json");
        fs::write(&key_path, serde_json::to_string(&key).unwrap()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
        command.args(["revoke", "--effective=2025-10-09T09:00:00Z"]);
        command.arg("--mandate").arg(&files.chain[0]);
        command.arg("--key").arg(&key_path);
        command.arg("--ledger").arg(&files.ledger);
        let output = output(&mut command);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(checkpoints(files), 1);
    }

    /// One call, which must add a checkpoint exactly when it is permitted.
    pub(super) fn ruling(kind: Request, case: &Case, files: &Files) -> Option<String> {
        if case.name == "revoked_ledger" {
            revoke(files);
        }
        let before = checkpoints(files);
        let reason = reason(&decision(&call(kind, case, files)));
        let added = usize::from(reason.is_none());
        assert_eq!(checkpoints(files), before + added, "{}", case.name);
        reason
    }

    #[test]
    fn hf108_check_witnessed_permit() {
        case("permit_one").judge(|case, files| ruling(Request::Direct, case, files));
    }

    #[test]
    fn hf108_check_witnessed_refusal() {
        case("other_owner").judge(|case, files| ruling(Request::Direct, case, files));
    }

    #[test]
    fn hf108_check_witnessed_forwards_revocations() {
        case("revoked_static").judge(|case, files| {
            assert_no_stored_revocation(files);
            ruling(Request::Direct, case, files)
        });
    }

    #[test]
    fn hf108_check_witnessed_rollback_refused() {
        let case = case("limit_used");
        let files = case.files();
        let sidecar = default_checkpoint_sidecar_path(&files.ledger);
        let unspent = fs::read(&files.ledger).unwrap();
        assert_eq!(ruling(Request::Direct, &case, &files), None);
        let spent = fs::read(&files.ledger).unwrap();
        let checkpoint = fs::read(&sidecar).unwrap();

        let assert_refused = |message: &str, receipts: usize| {
            let output = call(Request::Direct, &case, &files);
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(output.stdout, b"");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(stderr.contains(message), "{stderr}");
            // The audit also requires each counter to equal the recorded permits.
            let ledger = SqliteLedger::open_existing(&files.ledger).unwrap();
            assert_eq!(ledger.verify_integrity().unwrap(), receipts);
        };
        fs::write(&files.ledger, unspent).unwrap();
        assert_refused("rollback or truncation detected", 0);
        assert_eq!(fs::read(&sidecar).unwrap(), checkpoint);

        fs::write(&files.ledger, spent).unwrap();
        fs::remove_file(&sidecar).unwrap();
        assert_refused("missing or empty", 1);
        assert!(!sidecar.exists());
    }
}

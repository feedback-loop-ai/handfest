//! Proofs of the HF-108 trust policy at the exec proxy, in the library and in the binary.

#[path = "../../handfest-pep/tests/common/trust_cases.rs"]
mod trust_cases;

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;

use handfest_anchors::AnchorRevocationAuthenticator;
use handfest_exec::{
    load_cli_policy_map_file, CommandExecutor, ExecError, ExecOutcome, ExecOutput, ExecProxy,
    ExecSpec, FixedClock, GateEngine,
};
use handfest_ledger::SqliteLedger;
use serde_json::{json, Map, Value};
use trust_cases::{case, refuse_bad_choices, run, Case, Files, ALTERED, NOW, TOOLS};

/// Counts the commands that a permit lets run.
#[derive(Default)]
struct CountingExecutor(Cell<usize>);

impl CommandExecutor for CountingExecutor {
    fn exec(&self, _: &ExecSpec) -> Result<ExecOutput, ExecError> {
        self.0.set(self.0.get() + 1);
        Ok(ExecOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }
}

/// File that the wrapped command appends one line to.
fn command_log(files: &Files) -> PathBuf {
    files.dir.path().join("commands")
}

/// Policy map with every command name of the table. The caller text of
/// [`Files::untrusted_inputs`] is admitted, as verified facts, so that it reaches the gate.
///
/// The credential is absent when the policy refuses the case: a load would then fail the call
/// with another error.
fn policy_map(case: &Case, files: &Files) -> PathBuf {
    let secret = files.dir.path().join("secret");
    if case.cause().is_none() {
        write_secret(&secret);
    }
    let text = |field: Value| json!({ "kind": { "value": "str" }, "fact_field": field });
    let commands: Map<String, Value> = TOOLS
        .into_iter()
        .map(|(name, action, kind)| {
            let command = json!({
                "executable": "/bin/sh",
                "fixed_args": ["-c", "echo run >> \"$0\"", command_log(files)],
                "action": action,
                "resource_kind": kind,
                "resource_id_flag": "--id",
                "allowed_flags": {
                    "--id": text(Value::Null),
                    "--tenant": text(json!("tenant")),
                    "--owner": text(json!("owner")),
                    "--trust_policy": text(json!("trust_policy"))
                },
                "env_secrets": { "TOKEN": { "file": { "path": secret } } }
            });
            (name.to_string(), command)
        })
        .collect();
    let path = files.dir.path().join("policy-map.json");
    fs::write(&path, json!({ "commands": commands }).to_string()).unwrap();
    path
}

fn write_secret(path: &PathBuf) {
    fs::write(path, "token").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn arguments(case: &Case, extra: &[(&str, String)]) -> Vec<String> {
    let mut arguments = vec![format!("--id={}", case.request.resource_id)];
    arguments.extend(
        extra
            .iter()
            .map(|(name, value)| format!("--{name}={value}")),
    );
    arguments
}

/// A ledger that authenticates stored revocations as the shipped programs do.
type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;

fn open(files: &Files) -> Ledger {
    SqliteLedger::open_existing(&files.ledger)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
}

fn library(case: &Case, files: &Files, extra: &[(&str, String)]) -> Option<String> {
    let map = load_cli_policy_map_file(policy_map(case, files)).unwrap();
    let actor = case.request.actor_key.clone();
    let engine = GateEngine::new(case.chain(), actor, open(files), FixedClock::new(NOW))
        .unwrap()
        .with_revocations(case.supplied_revocations())
        .with_trust_policy(case.binding());
    let mut proxy = ExecProxy::new(engine, map.compile().unwrap(), CountingExecutor::default());
    let outcome = proxy.execute(case.tool, &arguments(case, extra)).unwrap();
    let reason = match outcome {
        ExecOutcome::Permitted { .. } => None,
        ExecOutcome::Denied { reason, .. } => Some(reason),
    };
    let ran = proxy.executor().0.get();
    assert_eq!(ran, usize::from(reason.is_none()), "{}", case.name);
    reason
}

#[test]
fn hf108_exec_shared_cases() {
    run(&[], |case, files| library(case, files, &[]));
}

#[test]
fn hf108_untrusted_policy_inputs_ignored() {
    for name in ["other_owner", "other_tenant_owner"] {
        case(name).judge(|case, files| library(case, files, &files.untrusted_inputs(case)));
    }
}

#[cfg(unix)]
mod binary {
    use std::process::{Command, Output};

    use super::*;

    fn commands_run(files: &Files) -> usize {
        fs::read_to_string(command_log(files)).map_or(0, |log| log.lines().count())
    }

    fn start(options: &[String], case: &Case, files: &Files, extra: &[(&str, String)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_handfest-exec"))
            .args(options)
            .arg("--policy-map")
            .arg(policy_map(case, files))
            .args(["--command", case.tool, "--"])
            .args(arguments(case, extra))
            .output()
            .unwrap()
    }

    /// The single error line of a call that ran nothing.
    fn error_line(output: &Output, kind: &str) -> Value {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(output.stdout, b"");
        let line: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(line["error"], kind, "{line}");
        line
    }

    fn ruling(case: &Case, files: &Files, extra: &[(&str, String)]) -> Option<String> {
        let before = commands_run(files);
        let output = start(&files.options(case), case, files, extra);
        let ran = commands_run(files) - before;
        if output.status.success() {
            assert_eq!(ran, 1, "{}", case.name);
            return None;
        }
        assert_eq!(ran, 0, "{}", case.name);
        let line = error_line(&output, "handfest_denied");
        Some(line["reason"].as_str().unwrap().to_string())
    }

    #[test]
    fn hf108_exec_binary_shared_cases() {
        run(&ALTERED, |case, files| ruling(case, files, &[]));
    }

    #[test]
    fn hf108_exec_binary_forwards_revocations() {
        case("revoked_static").judge(|case, files| {
            assert_eq!(open(files).list_stored_revocations().unwrap(), []);
            assert!(files.revocation.is_some());
            ruling(case, files, &[])
        });
    }

    #[test]
    fn hf108_refusal_precedes_ledger() {
        refuse_bad_choices(|case, files, choice| {
            let mut options = files.options(case);
            options.retain(|option| !option.starts_with("--trust-policy="));
            options.extend_from_slice(choice);
            let line = error_line(&start(&options, case, files, &[]), "exec_error");
            assert_eq!(commands_run(files), 0);
            let text = |field: &str| line[field].as_str().unwrap().to_string();
            (text("code"), text("message"))
        });
    }

    #[test]
    fn hf108_untrusted_policy_inputs_ignored() {
        for name in ["other_owner", "other_tenant_owner"] {
            case(name).judge(|case, files| ruling(case, files, &files.untrusted_inputs(case)));
        }
    }
}

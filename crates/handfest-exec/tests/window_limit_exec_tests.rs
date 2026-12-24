//! A limit over a period of time at the exec proxy.

use std::cell::Cell;
use std::fs;

use handfest_anchors::Ed25519Keypair;
use handfest_core::cnl::parse_mandate;
use handfest_exec::{
    verify_mandate_chain, CliPolicyMap, CommandExecutor, ExecError, ExecOutcome, ExecOutput,
    ExecProxy, ExecSpec, FixedClock, GateEngine,
};
use handfest_ledger::SqliteLedger;
use serde_json::json;
use tempfile::TempDir;

const TEN: i64 = 1_760_000_400;

/// Counts the child processes that a permit starts.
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

#[test]
fn hf206_exec_enforces() {
    let dir = TempDir::new().unwrap();
    let [owner, agent] = [1, 2].map(|seed| Ed25519Keypair::from_secret_bytes([seed; 32]));
    let words = format!(
        "HANDFEST v1\nFROM org \"acme\" (key: {})\nTO agent \"bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\nLIMIT 1 call in any 1 hour\n",
        owner.key_id(),
        agent.key_id()
    );
    let id = parse_mandate(&words).unwrap().mandate_id();
    let signed = owner
        .sign_mandate(&words, "local-ed25519", TEN - 10, TEN + 86_400)
        .unwrap();
    let chain = verify_mandate_chain(&[signed]).unwrap();
    let secret = dir.path().join("secret");
    fs::write(&secret, "token").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let map: CliPolicyMap = serde_json::from_value(json!({ "commands": { "merge": {
        "executable": "/usr/bin/merge",
        "fixed_args": [],
        "action": "git.pr.merge",
        "resource_kind": "repo",
        "static_resource_id": "org/app",
        "allowed_flags": {},
        "env_secrets": { "TOKEN": { "file": { "path": secret } } }
    } } }))
    .unwrap();

    // Every call opens the ledger again, as a new process does.
    let call = |now: i64| {
        let ledger = SqliteLedger::open(dir.path().join("ledger.sqlite")).unwrap();
        let clock = FixedClock::new(now);
        let engine = GateEngine::new(chain.clone(), agent.key_id(), ledger, clock).unwrap();
        let compiled = map.clone().compile().unwrap();
        let mut proxy = ExecProxy::new(engine, compiled, CountingExecutor::default());
        let outcome = proxy.execute("merge", &[]).unwrap();
        let reason = match outcome {
            ExecOutcome::Permitted { .. } => None,
            ExecOutcome::Denied { reason, .. } => Some(reason),
        };
        (reason, proxy.executor().0.get())
    };
    assert_eq!(call(TEN), (None, 1));
    let full = format!("hop 0 ({id}): call quota exhausted (1/1 in any 1 hour)");
    assert_eq!(call(TEN + 3_600), (Some(full), 0));
    assert_eq!(call(TEN + 3_601), (None, 1));
}

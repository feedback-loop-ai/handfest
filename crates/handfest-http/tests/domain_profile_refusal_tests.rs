//! The HTTP enforcement point on chains that pin a profile it has no definition for (HF-201).

use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::rc::Rc;

use handfest_anchors::{verify_chain, SignedMandate};
use handfest_core::ast::parse_rfc3339_utc;
use handfest_http::{
    FixedClock, HttpMethod, HttpPolicyMap, HttpProxy, HttpProxyError, HttpRequest, PepError,
    TransportError, UpstreamRequest, UpstreamResponse, UpstreamTransport,
};
use handfest_ledger::SqliteLedger;
use serde_json::{json, Value};

#[path = "../../handfest-pep/tests/common/profiled_chains.rs"]
mod profiled_chains;
#[path = "../../handfest-pep/tests/common/profiled_trust.rs"]
mod profiled_trust;
#[path = "support/server.rs"]
mod server;

use server::{launch, Launch, HANG};

/// Answers every forwarded request and counts them.
struct Counting(Rc<Cell<usize>>);

impl UpstreamTransport for Counting {
    fn send(&self, _: &UpstreamRequest) -> Result<UpstreamResponse, TransportError> {
        self.0.set(self.0.get() + 1);
        Ok(UpstreamResponse {
            status: 200,
            reason: "OK".into(),
            headers: Vec::new(),
            body: b"sent".to_vec(),
        })
    }
}

fn policy() -> String {
    let [action, resource_kind, resource_id] = profiled_chains::REQUEST;
    json!({
        "upstream_base_url": "http://127.0.0.1:9",
        "routes": [{
            "method": "POST",
            "path_template": "/send",
            "action": action,
            "resource_kind": resource_kind,
            "resource_id": { "static": resource_id },
        }],
    })
    .to_string()
}

#[test]
fn no_proxy_is_built_on_a_chain_with_a_profiled_hop() {
    let sent = Rc::new(Cell::new(0));
    let policy: HttpPolicyMap = serde_json::from_str(&policy()).unwrap();
    let build = |signed: &[SignedMandate]| {
        HttpProxy::new(
            verify_chain(signed).unwrap(),
            profiled_chains::key(3).key_id(),
            policy.clone(),
            SqliteLedger::open_in_memory().unwrap(),
            FixedClock::new(parse_rfc3339_utc(profiled_chains::NOW).unwrap()),
            Counting(Rc::clone(&sent)),
        )
    };
    let request = HttpRequest {
        method: HttpMethod::Post,
        target: "/send".into(),
        headers: Vec::new(),
        body: Vec::new(),
    };
    for refused in profiled_chains::refused() {
        // A proxy that should not exist would forward this request.
        let served = build(&refused.signed).map(|mut proxy| proxy.handle_request(&request));
        assert_eq!(sent.get(), 0, "{}", refused.shape);
        let error = served.unwrap_err();
        let HttpProxyError::Pep(PepError::ChainStructure(error)) = error else {
            panic!("{}: {error:?}", refused.shape);
        };
        assert_eq!(error, refused.error, "{}", refused.shape);
    }
    let mut proxy = build(&profiled_chains::control(5)).unwrap();
    assert_eq!(proxy.handle_request(&request).unwrap().status, 200);
    assert_eq!(sent.get(), 1);
}

/// Starts the binary and waits until it exits, with its diagnostic, or listens, which is `None`.
fn start(dir: &Path, chain: &[SignedMandate], owner: Option<u8>) -> Option<String> {
    fs::write(dir.join("policy.json"), policy()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-http"));
    command.current_dir(dir).arg("--chain");
    for (hop, signed) in chain.iter().enumerate() {
        let name = format!("hop{hop}.json");
        fs::write(dir.join(&name), serde_json::to_string(signed).unwrap()).unwrap();
        command.arg(name);
    }
    let actor = profiled_chains::key(3).key_id().to_string();
    command
        .args(["--actor-key", &actor])
        .args(["--ledger", "ledger.sqlite", "--policy-map", "policy.json"])
        .args(["--now", profiled_chains::NOW])
        .args(profiled_trust::options(dir, owner))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    match launch(&mut command, HANG, |_| ()) {
        Launch::Listening { server, .. } => {
            server.stopped();
            None
        }
        Launch::Exited(output) => {
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            Some(stderr)
        }
        Launch::Expired { stderr } => panic!(
            "neither exited nor listening: {}",
            String::from_utf8_lossy(&stderr)
        ),
    }
}

#[test]
fn the_binary_never_listens_on_a_chain_with_a_profiled_hop() {
    let trials = profiled_trust::OWNERS.into_iter();
    for (owner, refused) in
        trials.flat_map(|owner| profiled_chains::refused().map(|refused| (owner, refused)))
    {
        let dir = tempfile::TempDir::new().unwrap();
        let stderr = start(dir.path(), &refused.signed, owner).expect(refused.shape);
        let error: Value = serde_json::from_str(&stderr).unwrap();
        assert_eq!(error["code"], "chain_invalid", "{error}");
        let message = format!(
            "startup mandate chain verification failed: invalid mandate chain: {}",
            refused.error
        );
        assert_eq!(error["message"], message);
        assert!(!dir.path().join("ledger.sqlite").exists());
    }
    for owner in profiled_trust::OWNERS {
        let dir = tempfile::TempDir::new().unwrap();
        assert_eq!(start(dir.path(), &profiled_chains::control(5), owner), None);
        assert!(dir.path().join("ledger.sqlite").exists());
    }
}

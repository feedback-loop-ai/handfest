//! The HTTP enforcement point on chains that pin a profile it has no definition for (HF-201).

use std::cell::Cell;
use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::thread;
use std::time::{Duration, Instant};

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
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = free.local_addr().unwrap();
    drop(free);
    fs::write(dir.join("policy.json"), policy()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-http"));
    command.current_dir(dir).arg("--chain");
    for (hop, signed) in chain.iter().enumerate() {
        let name = format!("hop{hop}.json");
        fs::write(dir.join(&name), serde_json::to_string(signed).unwrap()).unwrap();
        command.arg(name);
    }
    let actor = profiled_chains::key(3).key_id().to_string();
    let mut child = command
        .args(["--bind", &address.to_string(), "--actor-key", &actor])
        .args(["--ledger", "ledger.sqlite", "--policy-map", "policy.json"])
        .args(["--now", profiled_chains::NOW])
        .args(profiled_trust::options(dir, owner))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let exited = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if TcpStream::connect(address).is_ok() {
            break None;
        }
        assert!(Instant::now() < deadline, "neither exited nor listening");
        thread::sleep(Duration::from_millis(5));
    };
    if exited.is_none() {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let mut stderr = String::new();
    child.stderr.unwrap().read_to_string(&mut stderr).unwrap();
    exited.map(|status| {
        assert_eq!(status.code(), Some(1), "{stderr}");
        stderr
    })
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

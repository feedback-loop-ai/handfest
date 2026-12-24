//! A limit over a period of time at the HTTP proxy.

use std::cell::Cell;
use std::fs;

use handfest_anchors::Ed25519Keypair;
use handfest_core::cnl::parse_mandate;
use handfest_http::{
    load_http_policy_map_file, verify_mandate_chain, FixedClock, HttpMethod, HttpProxy,
    HttpRequest, TransportError, UpstreamRequest, UpstreamResponse, UpstreamTransport,
};
use handfest_ledger::SqliteLedger;
use serde_json::{json, Value};
use tempfile::TempDir;

const TEN: i64 = 1_760_000_400;

/// Counts the requests that a permit lets through.
struct CountingTransport<'a>(&'a Cell<usize>);

impl UpstreamTransport for CountingTransport<'_> {
    fn send(&self, _: &UpstreamRequest) -> Result<UpstreamResponse, TransportError> {
        self.0.set(self.0.get() + 1);
        Ok(UpstreamResponse {
            status: 200,
            reason: "OK".into(),
            headers: Vec::new(),
            body: Vec::new(),
        })
    }
}

#[test]
fn hf206_http_enforces() {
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
    let secret = dir.path().join("secret");
    fs::write(&secret, "token").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let map = json!({
        "upstream_base_url": "http://127.0.0.1:9",
        "upstream_auth": { "bearer": { "source": { "file": { "path": secret } } } },
        "routes": [{
            "method": "GET",
            "path_template": "/merge/{id}",
            "action": "git.pr.merge",
            "resource_kind": "repo",
            "resource_id": { "path_param": "id" }
        }]
    });
    let path = dir.path().join("policy-map.json");
    fs::write(&path, map.to_string()).unwrap();
    let request = HttpRequest {
        method: HttpMethod::Get,
        target: "/merge/app".into(),
        headers: vec![("Host".into(), "localhost".into())],
        body: Vec::new(),
    };

    // Every request opens the ledger again, as a new process does.
    let send = |now: i64| {
        let ledger = SqliteLedger::open(dir.path().join("ledger.sqlite")).unwrap();
        let map = load_http_policy_map_file(&path).unwrap();
        let sent = Cell::new(0);
        let (clock, transport) = (FixedClock::new(now), CountingTransport(&sent));
        let mut proxy =
            HttpProxy::new(chain.clone(), agent.key_id(), map, ledger, clock, transport).unwrap();
        let response = proxy.handle_request(&request).unwrap();
        (response.status, response.body, sent.get())
    };
    assert_eq!(send(TEN), (200, Vec::new(), 1));

    let (status, body, sent) = send(TEN + 3_600);
    assert_eq!((status, sent), (403, 0));
    let mut body: Value = serde_json::from_slice(&body).unwrap();
    let hash = body.as_object_mut().unwrap().remove("receipt_hash");
    assert!(hash.unwrap().as_str().unwrap().starts_with("sha256:"));
    let reason = format!("hop 0 ({id}): call quota exhausted (1/1 in any 1 hour)");
    assert_eq!(
        body,
        json!({ "error": "handfest_denied", "reason": reason })
    );

    assert_eq!(send(TEN + 3_601), (200, Vec::new(), 1));
}

//! Proofs of the HF-108 trust policy at the HTTP proxy, in the library and in the binary.

#[path = "../../handfest-pep/tests/common/trust_cases.rs"]
mod trust_cases;

use std::cell::Cell;
use std::fs;
use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use handfest_anchors::AnchorRevocationAuthenticator;
use handfest_http::{
    load_http_policy_map_file, read_http_request, read_http_response, write_http_response_wire,
    FixedClock, HttpMethod, HttpProxy, HttpRequest, HttpResponse, TransportError, UpstreamRequest,
    UpstreamResponse, UpstreamTransport, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_HEADER_BYTES,
};
use handfest_ledger::SqliteLedger;
use serde_json::{json, Value};
use trust_cases::{case, refuse_bad_choices, run, Case, Files, ALTERED, NOW, TOOLS};

/// Policy map with one route per tool name of the table.
///
/// The credential is absent when the policy refuses the case: a load would then fail the call
/// with another error.
fn policy_map(case: &Case, files: &Files, upstream: &str) -> PathBuf {
    let secret = files.dir.path().join("secret");
    if case.cause().is_none() {
        write_secret(&secret);
    }
    let routes = TOOLS.map(|(name, action, kind)| {
        json!({
            "method": "GET",
            "path_template": format!("/{name}/{{id}}"),
            "action": action,
            "resource_kind": kind,
            "resource_id": { "path_param": "id" }
        })
    });
    let map = json!({
        "upstream_base_url": upstream,
        "upstream_auth": { "bearer": { "source": { "file": { "path": secret } } } },
        "routes": routes
    });
    let path = files.dir.path().join("policy-map.json");
    fs::write(&path, map.to_string()).unwrap();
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

/// The request of `case`, with `extra` as headers and as query parameters.
fn request(case: &Case, extra: &[(&str, String)]) -> HttpRequest {
    let mut target = format!("/{}/{}", case.tool, case.request.resource_id);
    for (index, (name, value)) in extra.iter().enumerate() {
        let separator = if index == 0 { '?' } else { '&' };
        target.push_str(&format!("{separator}{name}={value}"));
    }
    let mut headers = vec![("Host".to_string(), "localhost".to_string())];
    let named = extra
        .iter()
        .map(|(name, value)| ((*name).to_string(), value.clone()));
    headers.extend(named);
    HttpRequest {
        method: HttpMethod::Get,
        target,
        headers,
        body: Vec::new(),
    }
}

/// The denial reason of a 403, or `None` for the upstream server's answer.
fn reason(response: &HttpResponse) -> Option<String> {
    if response.status == 200 {
        return None;
    }
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(response.status, 403, "{body}");
    assert_eq!(body["error"], "handfest_denied");
    Some(body["reason"].as_str().unwrap().to_string())
}

/// A ledger that authenticates stored revocations as the shipped programs do.
type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;

fn open(files: &Files) -> Ledger {
    SqliteLedger::open_existing(&files.ledger)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
}

fn assert_no_stored_revocation(files: &Files) {
    assert_eq!(open(files).list_stored_revocations().unwrap(), []);
    assert!(files.revocation.is_some());
}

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

fn library(case: &Case, files: &Files, extra: &[(&str, String)]) -> Option<String> {
    let path = policy_map(case, files, "http://127.0.0.1:9");
    let map = load_http_policy_map_file(&path).unwrap();
    let actor = case.request.actor_key.clone();
    let sent = Cell::new(0);
    let clock = FixedClock::new(NOW);
    let transport = CountingTransport(&sent);
    let mut proxy = HttpProxy::new(case.chain(), actor, map, open(files), clock, transport)
        .unwrap()
        .with_revocations(case.supplied_revocations())
        .with_trust_policy(case.binding());
    let reason = reason(&proxy.handle_request(&request(case, extra)).unwrap());
    assert_eq!(sent.get(), usize::from(reason.is_none()), "{}", case.name);
    reason
}

#[test]
fn hf108_http_shared_cases() {
    run(&[], |case, files| library(case, files, &[]));
}

#[test]
fn hf108_http_forwards_revocations() {
    case("revoked_static").judge(|case, files| {
        assert_no_stored_revocation(files);
        library(case, files, &[])
    });
}

/// Upstream server that answers 200 to everything until the test process ends.
struct Upstream {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
}

impl Upstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (headers, body) = (DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_BODY_BYTES);
                read_http_request(&mut BufReader::new(&stream), headers, body).unwrap();
                counted.fetch_add(1, Ordering::SeqCst);
                let answer = write_http_response_wire(&HttpResponse::json(200, "{}"));
                stream.write_all(&answer).unwrap();
            }
        });
        Self { address, requests }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

enum Started {
    Listening(Server, TcpStream),
    Refused(Output),
}

/// A running proxy, stopped when dropped.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A free address that no other call here returns. Its port lies below those that systems give
/// to outgoing connections, so that [`start`] cannot connect to itself while it waits.
fn free_address() -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + u16::try_from(std::process::id() % 10_000).unwrap();
    loop {
        let port = first + NEXT.fetch_add(1, Ordering::SeqCst);
        if let Ok(probe) = TcpListener::bind(("127.0.0.1", port)) {
            return probe.local_addr().unwrap();
        }
    }
}

/// Starts the binary and waits until it either accepts a connection or ends.
fn start(options: &[String], case: &Case, files: &Files, upstream: &Upstream) -> Started {
    let map = policy_map(case, files, &format!("http://{}", upstream.address));
    let address = free_address();
    let child = Command::new(env!("CARGO_BIN_EXE_handfest-http"))
        .args(options)
        .arg(format!("--bind={address}"))
        .arg("--policy-map")
        .arg(map)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut server = Server(child);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if server.0.try_wait().unwrap().is_some() {
            return Started::Refused(output(&mut server.0));
        }
        if let Ok(stream) = TcpStream::connect(address) {
            return Started::Listening(server, stream);
        }
        assert!(Instant::now() < deadline, "{}: no listener", case.name);
        thread::sleep(Duration::from_millis(5));
    }
}

fn output(child: &mut Child) -> Output {
    use std::io::Read;
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = child.wait().unwrap();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    Output {
        status,
        stdout,
        stderr,
    }
}

fn ruling(
    case: &Case,
    files: &Files,
    upstream: &Upstream,
    extra: &[(&str, String)],
) -> Option<String> {
    let before = upstream.requests();
    let (_server, mut stream) = match start(&files.options(case), case, files, upstream) {
        Started::Listening(server, stream) => (server, stream),
        Started::Refused(output) => panic!("{}: refused to start: {output:?}", case.name),
    };
    let HttpRequest {
        target, headers, ..
    } = request(case, extra);
    let mut wire = format!("GET {target} HTTP/1.1\r\n");
    for (name, value) in headers {
        wire.push_str(&format!("{name}: {value}\r\n"));
    }
    write!(stream, "{wire}\r\n").unwrap();
    let (headers, body) = (DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_BODY_BYTES);
    let response = read_http_response(&mut BufReader::new(&stream), headers, body).unwrap();
    let reason = reason(&response);
    let sent = upstream.requests() - before;
    assert_eq!(sent, usize::from(reason.is_none()), "{}", case.name);
    reason
}

#[test]
fn hf108_http_binary_shared_cases() {
    let upstream = Upstream::start();
    run(&ALTERED, |case, files| ruling(case, files, &upstream, &[]));
}

#[test]
fn hf108_http_binary_forwards_revocations() {
    let upstream = Upstream::start();
    case("revoked_static").judge(|case, files| {
        assert_no_stored_revocation(files);
        ruling(case, files, &upstream, &[])
    });
}

#[test]
fn hf108_refusal_precedes_ledger() {
    let upstream = Upstream::start();
    refuse_bad_choices(|case, files, choice| {
        let mut options = files.options(case);
        options.retain(|option| !option.starts_with("--trust-policy="));
        options.extend_from_slice(choice);
        let Started::Refused(output) = start(&options, case, files, &upstream) else {
            panic!("{choice:?}: started to listen");
        };
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
        let line: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(line["error"], "startup_failed");
        let text = |field: &str| line[field].as_str().unwrap().to_string();
        (text("code"), text("message"))
    });
    assert_eq!(upstream.requests(), 0);
}

#[test]
fn hf108_untrusted_policy_inputs_ignored() {
    let upstream = Upstream::start();
    for name in ["other_owner", "other_tenant_owner"] {
        case(name).judge(|case, files| library(case, files, &files.untrusted_inputs(case)));
        case(name)
            .judge(|case, files| ruling(case, files, &upstream, &files.untrusted_inputs(case)));
    }
}

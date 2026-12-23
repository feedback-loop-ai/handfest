//! Capture by `handfest-http` (HF-212), over the HF-108 case table. All keys are synthetic.
#![cfg(unix)]

#[expect(
    dead_code,
    reason = "the table also serves surfaces that take a verified chain"
)]
#[path = "../../handfest-pep/tests/common/trust_cases.rs"]
mod trust_cases;

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use handfest_http::{
    read_http_request, read_http_response, write_http_response_wire, HttpResponse,
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_HEADER_BYTES,
};
use handfest_ledger::{AuditSnapshot, SqliteLedger};
use handfest_pep::{
    replay_ledger, AcceptedTrust, DirectoryRecords, EntryCause, ReplayResult, MAX_RECORD_FACTS,
};
use serde_json::{json, Map, Value};
use trust_cases::{case, run, Case, Files, ALTERED, TOOLS};

const CREDENTIAL: &str = "CANARY-credential";

/// Directory with owner access only, as `--capture` requires.
fn records_dir(files: &Files) -> PathBuf {
    let path = files.dir.path().join("records");
    if !path.exists() {
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    path
}

/// Receipts, reasons, counters and entry hashes.
fn content(ledger: &Path) -> (Vec<String>, AuditSnapshot) {
    let ledger = SqliteLedger::open_read_only(ledger).unwrap();
    let receipts = ledger.list_receipts().unwrap();
    let receipts = receipts
        .iter()
        .map(|receipt| format!("{receipt:?} {:?}", receipt.reason()));
    (
        receipts.collect(),
        ledger.audit_full_snapshot(None, true).unwrap(),
    )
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

/// Policy map with a read route for each name of the table, and one whose body holds the `labels`.
fn policy_map(files: &Files, upstream: &Upstream, labels: usize) -> PathBuf {
    let secret = files.dir.path().join("secret");
    fs::write(&secret, CREDENTIAL).unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    let route = |method: &str, name: &str, action: &str, kind: &str| {
        json!({
            "method": method,
            "path_template": format!("/{name}/{{id}}"),
            "action": action,
            "resource_kind": kind,
            "resource_id": { "path_param": "id" },
        })
    };
    let mut routes: Vec<Value> = TOOLS
        .iter()
        .map(|(name, action, kind)| route("GET", name, action, kind))
        .collect();
    if labels > 0 {
        let (name, action, kind) = TOOLS[0];
        let mut posted = route("POST", name, action, kind);
        posted["body_facts"] = (0..labels)
            .map(|at| {
                let fact = json!({ "field": format!("label{at}"), "type": "str" });
                (format!("label{at}"), fact)
            })
            .collect::<Map<_, _>>()
            .into();
        routes.push(posted);
    }
    let map = json!({
        "upstream_base_url": format!("http://{}", upstream.address),
        "upstream_auth": { "bearer": { "source": { "file": { "path": secret } } } },
        "routes": routes,
    });
    let path = files.dir.path().join("policy-map.json");
    fs::write(&path, map.to_string()).unwrap();
    path
}

/// A running proxy, stopped when dropped.
struct Server {
    child: Child,
    address: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A free address that no other call here returns. Its port lies below those that systems give
/// to outgoing connections, so that no attempt to connect can meet itself.
fn free_address() -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 10_000 + u16::try_from(std::process::id() % 10_000).unwrap();
    loop {
        let port = first + NEXT.fetch_add(1, Ordering::SeqCst);
        if let Ok(probe) = TcpListener::bind(("127.0.0.1", port)) {
            return probe.local_addr().unwrap();
        }
    }
}

fn command(case: &Case, files: &Files, map: &Path, capture: Option<&Path>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest-http"));
    command.args(files.options(case));
    command.arg("--policy-map").arg(map);
    if let Some(records) = capture {
        command.arg("--capture").arg(records);
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

impl Server {
    /// Starts the binary and returns once it listens. If it ends instead, that is a failure.
    fn start(case: &Case, files: &Files, map: &Path, capture: Option<&Path>) -> Self {
        let address = free_address();
        let mut command = command(case, files, map, capture);
        let child = command.arg(format!("--bind={address}")).spawn().unwrap();
        let mut server = Self { child, address };
        while TcpStream::connect(address).is_err() {
            assert_eq!(server.child.try_wait().unwrap(), None, "{}", case.name);
            thread::yield_now();
        }
        server
    }

    fn request(&self, method: &str, case: &Case, body: &str) -> HttpResponse {
        let mut stream = TcpStream::connect(self.address).unwrap();
        let (tool, id) = (case.tool, &case.request.resource_id);
        let length = body.len();
        let typed = if body.is_empty() {
            String::new()
        } else {
            format!("Content-Type: application/json\r\nContent-Length: {length}\r\n")
        };
        let request =
            format!("{method} /{tool}/{id} HTTP/1.1\r\nHost: localhost\r\n{typed}\r\n{body}");
        stream.write_all(request.as_bytes()).unwrap();
        let (headers, body) = (DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_BODY_BYTES);
        read_http_response(&mut BufReader::new(&stream), headers, body).unwrap()
    }

    fn get(&self, case: &Case) -> HttpResponse {
        self.request("GET", case, "")
    }

    /// Waits until the program ends by itself, which one that still answers would not do.
    fn ended(mut self) -> Output {
        let answer = TcpStream::connect(self.address).and_then(|mut stream| {
            stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer)?;
            Ok(answer)
        });
        assert!(answer.is_err() || answer.is_ok_and(|bytes| bytes.is_empty()));
        let status = self.child.wait().unwrap();
        self.output(status)
    }

    fn stopped(mut self) -> Output {
        assert_eq!(self.child.try_wait().unwrap(), None, "it still serves");
        self.child.kill().unwrap();
        let status = self.child.wait().unwrap();
        self.output(status)
    }

    fn output(&mut self, status: std::process::ExitStatus) -> Output {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut out = self.child.stdout.take().unwrap();
        out.read_to_end(&mut stdout).unwrap();
        let mut err = self.child.stderr.take().unwrap();
        err.read_to_end(&mut stderr).unwrap();
        Output {
            status,
            stdout,
            stderr,
        }
    }
}

fn body(response: &HttpResponse) -> Value {
    serde_json::from_slice(&response.body).unwrap()
}

fn reason(response: &HttpResponse) -> Option<String> {
    if response.status == 200 {
        return None;
    }
    let body = body(response);
    assert_eq!(
        (response.status, &body["error"]),
        (403, &json!("handfest_denied"))
    );
    Some(body["reason"].as_str().unwrap().to_string())
}

fn causes(case: &Case, files: &Files, records: &Path) -> Vec<EntryCause> {
    let accepted = AcceptedTrust::new(false, vec![case.binding()]);
    let store = DirectoryRecords::for_replay(records);
    let report = replay_ledger(&files.ledger, &store, &accepted, None);
    let causes: Vec<_> = report.entries().iter().map(|entry| entry.cause).collect();
    let all = causes.iter().all(|cause| *cause == EntryCause::Reproduced);
    assert_eq!(report.result() == ReplayResult::Reproduced, all);
    causes
}

fn receipt_hashes(files: &Files) -> Vec<String> {
    let ledger = SqliteLedger::open_read_only(&files.ledger).unwrap();
    let receipts = ledger.list_receipts().unwrap();
    let hash = |receipt: &handfest_ledger::RecordedDecision| receipt.receipt().receipt_hash();
    receipts
        .iter()
        .map(|receipt| hash(receipt).to_string())
        .collect()
}

#[test]
fn hf212_http_decides_alike_with_capture_and_each_record_replays() {
    let upstream = Upstream::start();
    let mut plain: BTreeMap<&str, Files> = BTreeMap::new();
    run(&ALTERED, |case, files| {
        let off = plain.entry(case.name).or_insert_with(|| case.files());
        let records = records_dir(files);
        let before = upstream.requests();
        let mut answers = Vec::new();
        for (files, capture) in [(&*off, None), (files, Some(&*records))] {
            let map = policy_map(files, &upstream, 0);
            let server = Server::start(case, files, &map, capture);
            answers.push(server.get(case));
            assert_eq!(server.stopped().stderr, b"", "{}", case.name);
        }
        assert_eq!(answers[0], answers[1], "{}", case.name);
        let reason = reason(&answers[0]);
        let sent = upstream.requests() - before;
        assert_eq!(sent, 2 * usize::from(reason.is_none()), "{}", case.name);
        assert_eq!(content(&files.ledger), content(&off.ledger));
        assert!(!off.dir.path().join("records").exists());
        let decisions = receipt_hashes(files).len();
        let causes = causes(case, files, &records);
        assert_eq!(causes, vec![EntryCause::Reproduced; decisions]);
        assert_eq!(fs::read_dir(&records).unwrap().count(), decisions);
        for record in fs::read_dir(&records).unwrap() {
            let record = record.unwrap();
            let mode = record.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o600);
            assert!(!fs::read_to_string(record.path())
                .unwrap()
                .contains(CREDENTIAL));
        }
        reason
    });
}

#[test]
fn hf212_http_ends_when_the_record_of_a_permit_cannot_be_written() {
    let upstream = Upstream::start();
    let case = case("permit_one");
    let files = case.files();
    let records = records_dir(&files);
    let map = policy_map(&files, &upstream, 0);
    let server = Server::start(&case, &files, &map, Some(&records));
    assert_eq!(server.get(&case).status, 200);
    let moved = files.dir.path().join("moved");
    fs::rename(&records, &moved).unwrap();
    let withheld = server.get(&case);
    let hashes = receipt_hashes(&files);
    assert_eq!(hashes.len(), 2);
    let expected = json!({
        "error": "capture_write_failed",
        "message": "the decision is recorded and charged but not captured; nothing ran",
        "receipt_hash": hashes[1],
    });
    assert_eq!((withheld.status, body(&withheld)), (500, expected));
    let output = server.ended();
    assert_eq!(output.status.code(), Some(1));
    let line: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(line["error"], "startup_failed");
    assert_eq!(upstream.requests(), 1, "the permit was not forwarded");
    let replayed = causes(&case, &files, &moved);
    assert_eq!(replayed, [EntryCause::Reproduced, EntryCause::NoRecord]);
}

#[test]
fn hf212_http_serves_on_after_a_denial_without_a_record() {
    let upstream = Upstream::start();
    let case = case("other_owner");
    let files = case.files();
    let records = records_dir(&files);
    let map = policy_map(&files, &upstream, 0);
    let server = Server::start(&case, &files, &map, Some(&records));
    fs::remove_dir(&records).unwrap();
    for _ in 0..2 {
        assert_eq!(reason(&server.get(&case)), case.reason());
    }
    let stderr = String::from_utf8(server.stopped().stderr).unwrap();
    let lines: Vec<Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let expected = receipt_hashes(&files).into_iter().map(|receipt_hash| {
        json!({
            "error": "capture_failed",
            "code": "capture_write_failed",
            "receipt_hash": receipt_hash,
            "message": "the denial is recorded but not captured",
        })
    });
    assert_eq!(lines.len(), 2);
    assert_eq!(lines, expected.collect::<Vec<_>>());
    assert_eq!(upstream.requests(), 0);
}

#[test]
fn hf212_http_serves_on_after_a_permit_that_is_too_large_to_record() {
    let upstream = Upstream::start();
    let case = case("permit_one");
    let files = case.files();
    let records = records_dir(&files);
    let labels = MAX_RECORD_FACTS + 1;
    let map = policy_map(&files, &upstream, labels);
    let server = Server::start(&case, &files, &map, Some(&records));
    let posted: Map<String, Value> = (0..labels)
        .map(|at| (format!("label{at}"), json!("CANARY-fact")))
        .collect();
    let withheld = server.request("POST", &case, &Value::Object(posted).to_string());
    let answer = body(&withheld);
    assert_eq!(
        (withheld.status, &answer["error"], &answer["receipt_hash"]),
        (
            500,
            &json!("capture_record_too_large"),
            &json!(receipt_hashes(&files)[0])
        )
    );
    assert!(!answer.to_string().contains("CANARY"));
    assert_eq!(upstream.requests(), 0);

    assert_eq!(server.get(&case).status, 200, "the proxy still serves");
    let stderr = server.stopped().stderr;
    assert!(!String::from_utf8_lossy(&stderr).contains("CANARY"));
    assert_eq!(upstream.requests(), 1);
    let expected = [EntryCause::NoRecord, EntryCause::Reproduced];
    assert_eq!(causes(&case, &files, &records), expected);
}

#[test]
fn hf212_http_refuses_a_directory_before_the_ledger_exists() {
    let upstream = Upstream::start();
    let case = case("permit_one");
    let files = case.files();
    let map = policy_map(&files, &upstream, 0);
    fs::remove_file(&files.ledger).unwrap();
    let open = records_dir(&files);
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let absent = files.dir.path().join("absent");
    // The chain is unusable as well, which is found out later.
    fs::write(&files.chain[0], "not a grant").unwrap();
    for (directory, code) in [
        (&absent, "capture_dir_missing"),
        (&files.policy, "capture_dir_not_directory"),
        (&open, "capture_dir_open"),
    ] {
        let output = command(&case, &files, &map, Some(directory))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
        let line: Value = serde_json::from_slice(&output.stderr).unwrap();
        let shown = (&line["error"], &line["code"]);
        assert_eq!(shown, (&json!("startup_failed"), &json!(code)));
        assert!(!files.ledger.exists(), "{code}");
    }
}

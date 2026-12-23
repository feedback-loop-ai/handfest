//! HF-903: the HTTP program forwards a request only on a ledger whose every stored revocation
//! authenticates.
//!
//! Every case runs the built program with a local listener as upstream. Only library APIs that
//! predate HF-903 are used, so that this file also runs on the revision before it.

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use handfest_anchors::{
    revocation_signing_payload, verify_revocation, Ed25519Keypair, MandateSigner, SignedRevocation,
};
use handfest_core::ast::{encode_lower_hex, format_rfc3339_utc, ActorDecl, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use serde_json::{json, Value};

/// Bounds every wait for a socket or a process, so that a fault fails instead of hanging.
const LIMIT: Duration = Duration::from_secs(20);
const NOW: i64 = 1_795_600_000;
const BEFORE: i64 = NOW - 500;
const START: i64 = NOW - 1_000;
const END: i64 = NOW + 1_000;
const MAPPED: &str = "/v1/items/one";
const UNMAPPED: &str = "/v1/unmapped";
const SIGNATURE_ERROR: &str = "invalid anchor signature: signature error";

fn kp(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn revocation(signer: &Ed25519Keypair, target: RevocationTarget) -> SignedRevocation {
    let by = ActorDecl::new(ActorKind::Human, "Signer", signer.key_id(), BTreeMap::new()).unwrap();
    let ast = RevocationAst::new(by, target, NOW, None).unwrap();
    signer
        .sign_revocation(&render_canonical_revocation(&ast), "local", NOW, END)
        .unwrap()
}

fn altered(signature: &str) -> String {
    let first = if signature.starts_with('0') { "1" } else { "0" };
    format!("{first}{}", &signature[1..])
}

/// Records `signed` under `signature`, whatever that signature is, and returns the record's ID.
fn record(db: &Path, signed: &SignedRevocation, signature: &str) -> String {
    let verified = verify_revocation(signed).unwrap();
    let mut ledger = SqliteLedger::open(db).unwrap();
    let id = ledger.record_revocation(&verified, signature).unwrap();
    ledger.verify_integrity().unwrap();
    id.to_string()
}

/// A correctly signed statement whose target is not a mandate digest.
fn invalid_target() -> SignedRevocation {
    let signer = kp(0x44);
    let mut signed = revocation(&signer, RevocationTarget::Key(signer.key_id()));
    let words = signed
        .canonical_words
        .replace("TARGET key", "TARGET mandate");
    assert_ne!(words, signed.canonical_words);
    signed.canonical_words = words;
    let signature = signer.sign_payload(&revocation_signing_payload(&signed));
    signed.signature_hex = encode_lower_hex(&signature.unwrap());
    signed
}

/// Alters one stored signature digit in the file, so that the recorded hash no longer matches.
fn damage(db: &Path, signature: &str) {
    let mut bytes = fs::read(db).unwrap();
    let wanted = signature.as_bytes();
    let at = bytes.windows(wanted.len()).position(|part| part == wanted);
    let byte = &mut bytes[at.unwrap()];
    *byte = if *byte == b'0' { b'1' } else { b'0' };
    fs::write(db, bytes).unwrap();
}

struct BadRow {
    kind: &'static str,
    signed: SignedRevocation,
    signature: String,
}

struct Fixture {
    dir: tempfile::TempDir,
    id: MandateId,
    /// The explicit trust choice that every run passes.
    trust: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let alice = kp(0x11);
        let words = format!(
            "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW api.read\nON item \"*\"\nLIMIT 2 calls\n",
            alice.key_id(),
            kp(0x22).key_id()
        );
        let signed = alice.sign_mandate(&words, "local", START, END).unwrap();
        let grant = serde_json::to_vec(&signed).unwrap();
        fs::write(dir.path().join("grant.json"), grant).unwrap();
        let id = parse_mandate(&words).unwrap().mandate_id();
        Self {
            dir,
            id,
            trust: "--unpinned".to_string(),
        }
    }

    /// The same fixture, run under a trust policy that takes Alice's grants.
    fn pinned() -> Self {
        let mut fixture = Self::new();
        let policy = json!({
            "schema": "handfest.trust-policy/v1",
            "tenancy": "single",
            "rules": [{
                "resource_kind": "item",
                "resource_pattern": "*",
                "actions": ["api.read"],
                "owners": [kp(0x11).key_id().to_string()],
                "require": []
            }]
        });
        let path = fixture.path("trust.json");
        fs::write(&path, policy.to_string()).unwrap();
        fixture.trust = format!("--trust-policy={}", path.display());
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn genuine(&self) -> SignedRevocation {
        revocation(&kp(0x11), RevocationTarget::Mandate(self.id))
    }

    fn bad_rows(&self) -> [BadRow; 4] {
        let genuine = self.genuine();
        let payload = revocation_signing_payload(&genuine);
        let forged = encode_lower_hex(&kp(0x66).sign_payload(&payload).unwrap());
        let other = revocation(&kp(0x11), RevocationTarget::Key(kp(0x55).key_id()));
        let elsewhere = RevocationTarget::Mandate(MandateId::sha256(b"another mandate"));
        let unrelated = revocation(&kp(0x44), elsewhere);
        let row = |kind, signed: &SignedRevocation, signature| BadRow {
            kind,
            signed: signed.clone(),
            signature,
        };
        [
            row("forged", &genuine, forged),
            row(
                "altered signature",
                &genuine,
                altered(&genuine.signature_hex),
            ),
            row("altered target", &genuine, other.signature_hex),
            row("unrelated", &unrelated, altered(&unrelated.signature_hex)),
        ]
    }

    /// Routes one path to `upstream`, with a credential that comes from `secret`.
    fn policy(&self, upstream: &TcpListener, secret: &Path) -> PathBuf {
        let policy = json!({
            "upstream_base_url": format!("http://{}", upstream.local_addr().unwrap()),
            "upstream_auth": {"bearer": {"source": {"file": {"path": secret}}}},
            "routes": [{
                "method": "GET",
                "path_template": "/v1/items/{id}",
                "action": "api.read",
                "resource_kind": "item",
                "resource_id": {"path_param": "id"}
            }]
        });
        let path = self.path("policy.json");
        fs::write(&path, serde_json::to_vec(&policy).unwrap()).unwrap();
        path
    }

    fn start(&self, db: &Path, policy: &Path, now: i64, extra: &[&str]) -> Host {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = probe.local_addr().unwrap().to_string();
        drop(probe);
        let child = Command::new(env!("CARGO_BIN_EXE_handfest-http"))
            .args(["--bind", &address, "--timeout-secs", "5"])
            .arg("--ledger")
            .arg(db)
            .arg("--chain")
            .arg(self.path("grant.json"))
            .arg("--policy-map")
            .arg(policy)
            .args(["--actor-key", &kp(0x22).key_id().to_string()])
            .args(["--now", &format_rfc3339_utc(now)])
            .arg(&self.trust)
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Host { child, address }
    }
}

/// One running program. It is killed when a test ends without waiting for it.
struct Host {
    child: Child,
    address: String,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Host {
    fn connect(&mut self) -> TcpStream {
        let deadline = Instant::now() + LIMIT;
        loop {
            if let Ok(stream) = TcpStream::connect(&self.address) {
                return stream;
            }
            let ended = self.child.try_wait().unwrap();
            assert!(ended.is_none(), "the program ended early: {ended:?}");
            assert!(Instant::now() < deadline, "the program never listened");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Sends one request and returns the status and the JSON body of the answer.
    fn get(&mut self, target: &str) -> (u16, Value) {
        let mut stream = self.connect();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        write!(
            stream,
            "GET {target} HTTP/1.1\r\nHost: {}\r\n\r\n",
            self.address
        )
        .unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    /// The exit status and the line of a program that ends by itself.
    fn ended(mut self) -> Value {
        let deadline = Instant::now() + LIMIT;
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "the program did not end");
            thread::sleep(Duration::from_millis(5));
        }
        let mut out = Output {
            status: self.child.wait().unwrap(),
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let (stdout, stderr) = (self.child.stdout.take(), self.child.stderr.take());
        stdout.unwrap().read_to_end(&mut out.stdout).unwrap();
        stderr.unwrap().read_to_end(&mut out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        serde_json::from_slice(&out.stderr).unwrap_or_else(|_| panic!("{out:?}"))
    }
}

/// Answers `count` requests, each of which must carry the credential.
fn serve(upstream: &TcpListener, count: usize) -> thread::JoinHandle<()> {
    let upstream = upstream.try_clone().unwrap();
    thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = upstream.accept().unwrap();
            stream.set_read_timeout(Some(LIMIT)).unwrap();
            let mut received = Vec::new();
            while !received.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                received.push(byte[0]);
            }
            let received = String::from_utf8(received).unwrap();
            assert!(received.contains("Bearer token"), "{received}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
                .unwrap();
        }
    })
}

/// Nothing connected to the upstream since its last served request.
fn assert_untouched(upstream: &TcpListener, context: &str) {
    upstream.set_nonblocking(true).unwrap();
    let waiting = upstream.accept();
    upstream.set_nonblocking(false).unwrap();
    assert!(
        matches!(&waiting, Err(err) if err.kind() == ErrorKind::WouldBlock),
        "{context}: {waiting:?}"
    );
}

fn secret_file(path: &Path) {
    fs::write(path, "token\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn ledger_error(detail: &str) -> (u16, Value) {
    (500, json!({"error": "ledger_error", "message": detail}))
}

fn runtime_error(detail: &str) -> Value {
    json!({
        "error": "startup_failed",
        "code": "runtime_error",
        "message": format!("PEP engine error: ledger error: {detail}"),
    })
}

#[test]
fn genuine_stored_revocation_denies_mapped_and_unmapped_requests_after_a_restart() {
    assert_genuine_row_denies(&Fixture::new());
}

#[test]
fn a_trust_policy_keeps_the_denial_of_a_genuine_stored_revocation() {
    assert_genuine_row_denies(&Fixture::pinned());
}

fn assert_genuine_row_denies(f: &Fixture) {
    let (db, secret) = (f.path("db"), f.path("secret"));
    secret_file(&secret);
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let policy = f.policy(&upstream, &secret);
    let served = serve(&upstream, 2);
    let mut early = f.start(&db, &policy, BEFORE, &[]);
    assert_eq!(early.get(MAPPED), (200, json!({"ok": true})));
    let genuine = f.genuine();
    let id = record(&db, &genuine, &genuine.signature_hex);
    let reason = format!("hop 0: mandate {} revoked by {id}", f.id);
    for _ in 0..2 {
        let mut host = f.start(&db, &policy, NOW, &[]);
        for target in [MAPPED, UNMAPPED] {
            let (status, body) = host.get(target);
            assert_eq!((status, &body["error"]), (403, &json!("handfest_denied")));
            assert_eq!(body["reason"], reason, "{target}");
        }
    }
    // Two calls are allowed: the denials left exactly one, and it is spent before the cutoff.
    assert_eq!(early.get(MAPPED).0, 200);
    let (status, spent) = early.get(MAPPED);
    assert_eq!(status, 403);
    assert!(spent["reason"].as_str().unwrap().contains("quota"));
    served.join().unwrap();
    assert_untouched(&upstream, "denied");
}

#[test]
fn genuine_unrelated_rows_let_requests_through_and_charge_them() {
    assert_unrelated_rows_permit(&Fixture::new());
}

#[test]
fn a_trust_policy_permits_and_charges_beside_genuine_unrelated_rows() {
    assert_unrelated_rows_permit(&Fixture::pinned());
}

fn assert_unrelated_rows_permit(f: &Fixture) {
    let (db, secret) = (f.path("db"), f.path("secret"));
    secret_file(&secret);
    let elsewhere = MandateId::sha256(b"another mandate");
    for target in [
        RevocationTarget::Mandate(elsewhere),
        RevocationTarget::Key(kp(0x55).key_id()),
    ] {
        let signed = revocation(&kp(0x44), target);
        record(&db, &signed, &signed.signature_hex);
    }
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let policy = f.policy(&upstream, &secret);
    let served = serve(&upstream, 2);
    let mut host = f.start(&db, &policy, NOW, &[]);
    for _ in 0..2 {
        assert_eq!(host.get(MAPPED), (200, json!({"ok": true})));
    }
    let (status, spent) = host.get(MAPPED);
    assert_eq!(status, 403);
    assert!(spent["reason"].as_str().unwrap().contains("quota"));
    served.join().unwrap();
    assert_untouched(&upstream, "denied by quota");
}

#[test]
fn each_bad_row_answers_500_and_ends_the_program_before_any_effect() {
    assert_bad_rows_refused(&Fixture::new());
}

#[test]
fn each_bad_row_is_refused_alike_under_a_trust_policy() {
    assert_bad_rows_refused(&Fixture::pinned());
}

fn assert_bad_rows_refused(f: &Fixture) {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    // The credential source is absent, so reading it would report `credential_error` instead.
    let policy = f.policy(&upstream, &f.path("absent-secret"));
    let mut clean = f.start(&f.path("clean"), &policy, NOW, &[]);
    let (status, body) = clean.get(MAPPED);
    assert_eq!((status, &body["error"]), (500, &json!("credential_error")));
    for row in f.bad_rows() {
        let db = f.path(row.kind);
        let id = record(&db, &row.signed, &row.signature);
        let before = fs::read(&db).unwrap();
        let detail = format!("ledger integrity error: stored revocation {id} at seq 1 failed authentication: {SIGNATURE_ERROR}");
        for target in [MAPPED, UNMAPPED] {
            let mut host = f.start(&db, &policy, NOW, &[]);
            let context = format!("{} {target}", row.kind);
            assert_eq!(host.get(target), ledger_error(&detail), "{context}");
            assert_eq!(host.ended(), runtime_error(&detail), "{context}");
        }
        assert_untouched(&upstream, row.kind);
        assert!(before == fs::read(&db).unwrap(), "{} changed", row.kind);
        let ledger = SqliteLedger::open_read_only(&db).unwrap();
        assert_eq!(ledger.list_receipts().unwrap().len(), 0, "{}", row.kind);
    }
}

#[test]
fn restart_over_a_bad_ledger_starts_and_ends_again_at_the_next_enforcing_request() {
    let f = Fixture::new();
    let db = f.path("db");
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let policy = f.policy(&upstream, &f.path("absent-secret"));
    let [row, ..] = f.bad_rows();
    let id = record(&db, &row.signed, &row.signature);
    let detail = format!("ledger integrity error: stored revocation {id} at seq 1 failed authentication: {SIGNATURE_ERROR}");
    for _ in 0..2 {
        let mut host = f.start(&db, &policy, NOW, &[]);
        // A malformed request is refused without the ledger, so the program has started and stays.
        let (status, body) = host.get("not-a-path");
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"], "http_framing_error");
        assert_eq!(host.get(MAPPED), ledger_error(&detail));
        assert_eq!(host.ended(), runtime_error(&detail));
    }
    assert_untouched(&upstream, "restarted");
}

#[test]
fn structural_failure_and_invalid_startup_target_keep_their_own_refusals() {
    let f = Fixture::new();
    let db = f.path("db");
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let policy = f.policy(&upstream, &f.path("absent-secret"));
    let genuine = f.genuine();
    record(&db, &genuine, &genuine.signature_hex);
    damage(&db, &genuine.signature_hex);
    for target in [MAPPED, UNMAPPED] {
        let mut host = f.start(&db, &policy, NOW, &[]);
        let (status, body) = host.get(target);
        let detail = body["message"].as_str().unwrap();
        let start = "ledger integrity error: revocation seq 1: entry_hash mismatch (";
        assert!(detail.starts_with(start), "{detail}");
        assert_eq!((status, body.clone()), ledger_error(detail));
        assert_eq!(host.ended(), runtime_error(detail));
    }

    let file = f.path("target.json");
    fs::write(&file, serde_json::to_vec(&invalid_target()).unwrap()).unwrap();
    let unused = f.path("unused");
    let extra = ["--revocation", file.to_str().unwrap()];
    let line = f.start(&unused, &policy, NOW, &extra).ended();
    assert_eq!(line["code"], "chain_invalid");
    let start = "startup revocation verification failed: mandate signature verification failed: invalid or non-canonical revocation: ";
    let message = line["message"].as_str().unwrap();
    assert!(message.starts_with(start), "{message}");
    assert!(!unused.exists(), "startup failed before opening the ledger");
    assert_untouched(&upstream, "structural failure");
}

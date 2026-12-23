//! HF-903: the MCP program calls and lists tools only on a ledger whose every stored revocation
//! authenticates.
//!
//! Every case is a new process of the built program and one request, with a small shell script as
//! upstream. Only library APIs that predate HF-903 are used, so that this file also runs on the
//! revision before it.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use handfest_anchors::{
    revocation_signing_payload, verify_revocation, Ed25519Keypair, MandateSigner, SignedRevocation,
};
use handfest_core::ast::{encode_lower_hex, format_rfc3339_utc, ActorDecl, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_ledger::SqliteLedger;
use serde_json::{json, Value};

const NOW: i64 = 1_795_600_000;
const BEFORE: i64 = NOW - 500;
const START: i64 = NOW - 1_000;
const END: i64 = NOW + 1_000;
const SIGNATURE_ERROR: &str = "invalid anchor signature: signature error";

/// An upstream that keeps every line it received and gives each request kind a fixed answer.
const UPSTREAM: &str = r#"while IFS= read -r line; do
printf '%s\n' "$line" >> "$0"
case "$line" in
*tools/list*) printf '%s\n' '{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"merge_pr"}]}}' ;;
*) printf '%s\n' '{"jsonrpc":"2.0","id":7,"result":{"content":[]}}' ;;
esac
done"#;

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

/// The three enforcing requests, and one that the program only relays.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Surface {
    Mapped,
    Unmapped,
    List,
    Ping,
}

const SURFACES: [Surface; 3] = [Surface::Mapped, Surface::Unmapped, Surface::List];

impl Surface {
    fn request(self) -> Value {
        let call = |name| {
            let params = json!({"name": name, "arguments": {"repo": "org/app"}});
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params})
        };
        match self {
            Self::Mapped => call("merge_pr"),
            Self::Unmapped => call("unknown_tool"),
            Self::List => json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
            Self::Ping => json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
        }
    }

    /// The text that this request's refusal puts before the ledger error.
    fn failure(self) -> &'static str {
        match self {
            Self::Mapped => "handfest ledger evaluation failed",
            Self::Unmapped => "handfest ledger denial recording failed",
            Self::List => "handfest ledger revocation verification failed",
            Self::Ping => panic!("a relayed request reads no ledger"),
        }
    }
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
            "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/*\"\nLIMIT 2 calls\n",
            alice.key_id(),
            kp(0x22).key_id()
        );
        let signed = alice.sign_mandate(&words, "local", START, END).unwrap();
        let grant = serde_json::to_vec(&signed).unwrap();
        fs::write(dir.path().join("grant.json"), grant).unwrap();
        let policy = json!({"tools": {"merge_pr": {
            "action": "git.pr.merge",
            "resource_kind": "repo",
            "resource_id_arg": "repo"
        }}});
        let policy = serde_json::to_vec(&policy).unwrap();
        fs::write(dir.path().join("policy.json"), policy).unwrap();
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
                "resource_kind": "repo",
                "resource_pattern": "*",
                "actions": ["git.pr.merge"],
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

    /// Runs one process over `db`, sends it one request and closes its input. `received` collects
    /// the lines that reached the upstream.
    fn run(
        &self,
        db: &Path,
        received: &Path,
        now: i64,
        extra: &[&str],
        request: Surface,
    ) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_handfest-mcp"))
            .arg("--ledger")
            .arg(db)
            .arg("--chain")
            .arg(self.path("grant.json"))
            .arg("--policy-map")
            .arg(self.path("policy.json"))
            .args(["--actor-key", &kp(0x22).key_id().to_string()])
            .args(["--now", &format_rfc3339_utc(now)])
            .arg(&self.trust)
            .args(extra)
            .args(["--", "/bin/sh", "-c", UPSTREAM])
            .arg(received)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        // A program that refused to start has closed the pipe; the caller asserts why.
        let _ = writeln!(input, "{}", request.request());
        drop(input);
        child.wait_with_output().unwrap()
    }
}

/// The one response the program wrote.
fn response(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
}

/// The structured line with which the program ended.
fn ended(out: &Output) -> Value {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    serde_json::from_slice(&out.stderr).unwrap_or_else(|_| panic!("{out:?}"))
}

fn calls(received: &Path) -> usize {
    let text = fs::read_to_string(received).unwrap_or_default();
    text.lines().filter(|l| l.contains("tools/call")).count()
}

/// The whole refusal of `request`: the response, then the failed exit and its line.
fn assert_ledger_refusal(out: &Output, request: Surface, detail: &str, context: &str) {
    let expected = json!({"jsonrpc": "2.0", "id": 7, "error": {
        "code": -32603,
        "message": format!("{}: {detail}", request.failure()),
    }});
    assert_eq!(response(out), expected, "{context} {request:?}");
    let expected = json!({
        "error": "startup_failed",
        "code": "runtime_error",
        "message": format!("ledger error: {detail}"),
    });
    assert_eq!(ended(out), expected, "{context} {request:?}");
}

#[test]
fn genuine_stored_revocation_denies_calls_and_lists_nothing_in_every_process() {
    assert_genuine_row_denies(&Fixture::new());
}

#[test]
fn a_trust_policy_keeps_the_denial_of_a_genuine_stored_revocation() {
    assert_genuine_row_denies(&Fixture::pinned());
}

fn assert_genuine_row_denies(f: &Fixture) {
    let (db, received) = (f.path("db"), f.path("received"));
    let run = |now, request| f.run(&db, &received, now, &[], request);
    let permitted = run(BEFORE, Surface::Mapped);
    assert!(permitted.status.success(), "{permitted:?}");
    assert_eq!(response(&permitted)["result"], json!({"content": []}));
    let genuine = f.genuine();
    let id = record(&db, &genuine, &genuine.signature_hex);
    let reason = format!("hop 0: mandate {} revoked by {id}", f.id);
    for request in SURFACES.into_iter().chain(SURFACES) {
        let out = run(NOW, request);
        assert!(out.status.success(), "{request:?}: {out:?}");
        let answer = response(&out);
        if request == Surface::List {
            assert_eq!(answer["result"], json!({"tools": []}));
        } else {
            assert_eq!(answer["error"]["code"], -32001);
            assert_eq!(answer["error"]["data"]["reason"], reason, "{request:?}");
        }
    }
    assert_eq!(calls(&received), 1);
    // Two calls are allowed: the denials left exactly one, and it is spent before the cutoff.
    assert!(response(&run(BEFORE, Surface::Mapped))["result"].is_object());
    let spent = response(&run(BEFORE, Surface::Mapped));
    assert!(spent["error"]["message"]
        .as_str()
        .unwrap()
        .contains("quota"));
    assert_eq!(calls(&received), 2);
}

#[test]
fn genuine_unrelated_rows_let_calls_through_and_charge_them() {
    assert_unrelated_rows_permit(&Fixture::new());
}

#[test]
fn a_trust_policy_permits_and_charges_beside_genuine_unrelated_rows() {
    assert_unrelated_rows_permit(&Fixture::pinned());
}

fn assert_unrelated_rows_permit(f: &Fixture) {
    let (db, received) = (f.path("db"), f.path("received"));
    let elsewhere = MandateId::sha256(b"another mandate");
    for target in [
        RevocationTarget::Mandate(elsewhere),
        RevocationTarget::Key(kp(0x55).key_id()),
    ] {
        let signed = revocation(&kp(0x44), target);
        record(&db, &signed, &signed.signature_hex);
    }
    let run = |request| response(&f.run(&db, &received, NOW, &[], request));
    let listed = run(Surface::List);
    assert_eq!(listed["result"], json!({"tools": [{"name": "merge_pr"}]}));
    for _ in 0..2 {
        assert_eq!(run(Surface::Mapped)["result"], json!({"content": []}));
    }
    let spent = run(Surface::Mapped);
    assert!(spent["error"]["message"]
        .as_str()
        .unwrap()
        .contains("quota"));
    assert_eq!(calls(&received), 2);
}

#[test]
fn each_bad_row_ends_the_program_at_every_enforcing_request() {
    assert_bad_rows_refused(&Fixture::new());
}

#[test]
fn each_bad_row_is_refused_alike_under_a_trust_policy() {
    assert_bad_rows_refused(&Fixture::pinned());
}

fn assert_bad_rows_refused(f: &Fixture) {
    for row in f.bad_rows() {
        let (db, received) = (f.path(row.kind), f.path(&format!("{} lines", row.kind)));
        let id = record(&db, &row.signed, &row.signature);
        let before = fs::read(&db).unwrap();
        let detail = format!("ledger integrity error: stored revocation {id} at seq 1 failed authentication: {SIGNATURE_ERROR}");
        for request in SURFACES {
            let out = f.run(&db, &received, NOW, &[], request);
            assert_ledger_refusal(&out, request, &detail, row.kind);
        }
        assert_eq!(calls(&received), 0, "{}", row.kind);
        assert!(before == fs::read(&db).unwrap(), "{} changed", row.kind);
        let ledger = SqliteLedger::open_read_only(&db).unwrap();
        assert_eq!(ledger.list_receipts().unwrap().len(), 0, "{}", row.kind);
    }
}

#[test]
fn restart_over_a_bad_ledger_starts_and_ends_again_at_the_next_enforcing_request() {
    let f = Fixture::new();
    let (db, received) = (f.path("db"), f.path("received"));
    let [row, ..] = f.bad_rows();
    let id = record(&db, &row.signed, &row.signature);
    let detail = format!("ledger integrity error: stored revocation {id} at seq 1 failed authentication: {SIGNATURE_ERROR}");
    for _ in 0..2 {
        // Another request is relayed by the running program; only the enforcing one ends it.
        let relayed = f.run(&db, &received, NOW, &[], Surface::Ping);
        assert!(relayed.status.success(), "{relayed:?}");
        assert_eq!(response(&relayed)["result"], json!({"content": []}));
        let out = f.run(&db, &received, NOW, &[], Surface::Mapped);
        assert_ledger_refusal(&out, Surface::Mapped, &detail, "restarted");
    }
    assert_eq!(calls(&received), 0);
}

#[test]
fn structural_failure_and_invalid_startup_target_keep_their_own_refusals() {
    let f = Fixture::new();
    let (db, received) = (f.path("db"), f.path("received"));
    let genuine = f.genuine();
    record(&db, &genuine, &genuine.signature_hex);
    damage(&db, &genuine.signature_hex);
    for request in SURFACES {
        let out = f.run(&db, &received, NOW, &[], request);
        let line = ended(&out);
        let message = line["message"].as_str().unwrap();
        let detail = message.strip_prefix("ledger error: ").unwrap();
        let start = "ledger integrity error: revocation seq 1: entry_hash mismatch (";
        assert!(detail.starts_with(start), "{detail}");
        assert_ledger_refusal(&out, request, detail, "damaged");
    }
    assert_eq!(calls(&received), 0);

    let file = f.path("target.json");
    fs::write(&file, serde_json::to_vec(&invalid_target()).unwrap()).unwrap();
    let (unused, untouched) = (f.path("unused"), f.path("untouched"));
    let extra = ["--revocation", file.to_str().unwrap()];
    let out = f.run(&unused, &untouched, NOW, &extra, Surface::Mapped);
    assert!(out.stdout.is_empty(), "{out:?}");
    let line = ended(&out);
    assert_eq!(line["code"], "chain_invalid");
    let start = "startup revocation verification failed: mandate signature verification failed: invalid or non-canonical revocation: ";
    let message = line["message"].as_str().unwrap();
    assert!(message.starts_with(start), "{message}");
    assert!(!unused.exists() && !untouched.exists());
}

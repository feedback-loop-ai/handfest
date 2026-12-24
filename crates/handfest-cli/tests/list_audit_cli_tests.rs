//! One ledger file, written by a server's list gate, its resource gate and the shipped command
//! (HF-204).

use std::fs;
use std::process::{Command, Output};

use handfest_core::gate::{ListCause, RefusalCause};
use handfest_ledger::{LedgerError, SqliteLedger};
use serde_json::{json, Value};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared server"
)]
#[path = "../../handfest-pep/tests/common/list_gate.rs"]
mod list_gate;

use list_gate::{key, list, refused, stranger, Mail, Server, ALL, CODE};

fn handfest(server: &Server, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.current_dir(server.dir.path()).args(args);
    command.output().unwrap()
}

/// Requires that the shipped audit passes over this many receipts.
#[track_caller]
fn audited(server: &Server, receipts: u64) {
    let audit = handfest(server, &["audit", "--ledger", "ledger.sqlite"]);
    assert_eq!(audit.status.code(), Some(0), "{audit:?}");
    let shown: Value = serde_json::from_slice(&audit.stdout).unwrap();
    assert_eq!(shown["verified_receipts"], receipts, "{shown}");
}

fn server() -> Server {
    let terms = format!(
        "{ALL}\nWHERE message.released == true\nLIMIT 9 calls\n  AND 9.0 rows sum(message.count)"
    );
    let hidden = Mail::new("hidden", "3").withheld(&[CODE]);
    let mails = vec![Mail::new("a", "1"), Mail::new("b", "2"), hidden];
    Server::new([&terms, &terms], mails)
}

#[test]
fn the_shipped_audit_and_revocation_hold_for_lists_beside_single_reads() {
    let server = server();
    let request = list(&["code"]);
    assert_eq!(server.names(&request), ["a", "b"]);
    let read = server.read_on(server.ledger(), &server.mails[0], CODE);
    assert!(read.is_some());
    let outcome = server.ask_as(&stranger(), &request, |_| panic!("opened"));
    assert_eq!(refused(outcome.unwrap()).0.reason, "tenant_mismatch");
    let (_, record) = server.page(&request);
    let root = server.chain()[0].ast.mandate_id();
    assert_eq!(record.usage.calls_for(&root), 2);
    let sum = record.usage.sum_for(&root, "rows", "message.count");
    assert_eq!(sum.to_string(), "3.0");
    audited(&server, 4);

    // A revocation that the command records refuses the very next list.
    let root = &server.sign()[0];
    let text = serde_json::to_string(root).unwrap();
    fs::write(server.dir.path().join("root.json"), text).unwrap();
    let secret =
        json!({ "key_id": key(1).key_id().to_string(), "secret_key_hex": "01".repeat(32) });
    fs::write(server.dir.path().join("owner.json"), secret.to_string()).unwrap();
    let args = "revoke --mandate root.json --effective 2026-11-25T09:46:40Z --by-kind org --by-name A1 --key owner.json --ledger ledger.sqlite";
    let args: Vec<&str> = args.split(' ').collect();
    let revoked = handfest(&server, &args);
    assert_eq!(revoked.status.code(), Some(0), "{revoked:?}");
    server.take_log();
    let (refusal, _) = server.refusal(&request);
    assert!(
        matches!(refusal.cause, ListCause::Gate(RefusalCause::Revoked(_))),
        "{refusal:?}"
    );
    assert_eq!(server.take_log(), [""; 0]);
    audited(&server, 5);
}

#[test]
fn a_version_1_ledger_does_not_open_for_a_list_gate_and_keeps_its_bytes() {
    let server = server();
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../handfest-ledger/tests/fixtures/hf110/v1_calls.sqlite"
    );
    fs::copy(fixture, server.path()).unwrap();
    let before = fs::read(server.path()).unwrap();
    let opened = SqliteLedger::open(server.path());
    assert!(matches!(opened, Err(LedgerError::TransitionRequired(_))));
    assert_eq!(fs::read(server.path()).unwrap(), before);
}

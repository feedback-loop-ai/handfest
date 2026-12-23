//! One ledger file, written by a server's resource gate and by the shipped command (HF-203).

use std::fs;
use std::process::{Command, Output};

use handfest_core::ast::MandateId;
use handfest_core::gate::{DenyReason, RefusalCause};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_ledger::{LedgerError, SqliteLedger};
use handfest_pep::{verify_mandate_envelopes, GateOutcome, RefusedCall, ResourceGate};
use serde_json::{json, Value};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "../../handfest-pep/tests/common/resource_gate.rs"]
mod support;

use support::{
    call, caller, count, grants, key, operation, policy, reference, Counts, Site, Ticks,
    DEFINITION, NOW, TERMS,
};

/// [`NOW`] as the command reads it.
const NOW_TEXT: &str = "2026-11-25T09:46:40Z";

fn handfest(site: &Site, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.current_dir(site.dir.path()).args(args);
    command.output().unwrap()
}

/// One call of a server's gate on the ledger file of `site`, with a handle of its own.
fn enforce(site: &Site) -> (GateOutcome<(), ()>, Counts) {
    let clock = Ticks::at(NOW);
    let definition = DEFINITION.as_bytes();
    let gate = ResourceGate::new(
        policy(1, "[]"),
        reference(),
        definition,
        site.open(),
        clock.clone(),
    );
    let chain = verify_mandate_envelopes(&grants(1, &TERMS)).unwrap();
    let (outcome, counts) = count(
        &mut gate.unwrap(),
        &clock,
        call(&chain, &caller(), &operation()),
    );
    (outcome.unwrap(), counts)
}

#[track_caller]
fn permitted(site: &Site) -> u64 {
    match enforce(site) {
        (GateOutcome::Permitted { record, .. }, _) => {
            record.usage.calls_for(&record.receipt.chain_ids()[1])
        }
        (GateOutcome::Refused(refused), _) => panic!("{refused:?}"),
    }
}

#[track_caller]
fn refused(site: &Site) -> RefusedCall {
    match enforce(site) {
        (GateOutcome::Refused(refused), counts) => {
            assert_eq!(counts, Counts::default());
            refused
        }
        (GateOutcome::Permitted { .. }, _) => panic!("permitted"),
    }
}

#[test]
fn the_gate_and_the_shipped_command_share_one_ledger() {
    let site = Site::new();
    let mut names = Vec::new();
    for (hop, signed) in grants(1, &TERMS).iter().enumerate() {
        let name = format!("hop{hop}.json");
        let text = serde_json::to_string(signed).unwrap();
        fs::write(site.dir.path().join(&name), text).unwrap();
        names.push(name);
    }
    assert_eq!(permitted(&site), 0);

    // The command has no definition to judge by. It records that and charges nothing.
    let actor = key(3).key_id().to_string();
    let args = [
        "check",
        "--ledger",
        "ledger.sqlite",
        "--actor-key",
        &actor,
        "--now",
        NOW_TEXT,
        "--action",
        "mail.send",
        "--resource-kind",
        "mailbox",
        "--resource-id",
        "org/a",
        "--unpinned",
        "--chain",
        &names[0],
        &names[1],
    ];
    let checked = handfest(&site, &args);
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let shown: Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(shown["reason"], "profile_context_required");
    let stored = site.open().list_receipts().unwrap();
    let denial = stored[1].receipt().as_v2().unwrap();
    let code = RefusalCode::ProfileContextRequired;
    assert_eq!((stored.len(), code.as_u8()), (2, 30));
    assert_eq!(denial.verdict(), VerdictV2::Deny(code));
    assert_eq!(denial.charges(), []);
    // The gate goes on from its own charge.
    assert_eq!(permitted(&site), 1);

    // A revocation that the command records refuses the very next call.
    let secret =
        json!({ "key_id": key(1).key_id().to_string(), "secret_key_hex": "01".repeat(32) });
    fs::write(site.dir.path().join("owner.json"), secret.to_string()).unwrap();
    let revoked = handfest(
        &site,
        &[
            "revoke",
            "--mandate",
            &names[1],
            "--effective",
            NOW_TEXT,
            "--by-kind",
            "org",
            "--by-name",
            "A1",
            "--key",
            "owner.json",
            "--ledger",
            "ledger.sqlite",
        ],
    );
    assert!(revoked.status.success(), "{revoked:?}");
    let found = refused(&site);
    let words = &grants(1, &TERMS)[1].canonical_words;
    let id = MandateId::sha256(words.as_bytes());
    assert!(
        matches!(&found.refusal.cause, RefusalCause::Revoked(DenyReason::MandateRevoked { hop: 1, mandate_id, .. }) if *mandate_id == id),
        "{found:?}"
    );

    // Permits and denials of both writers verify as one chain.
    let audited = handfest(&site, &["audit", "--ledger", "ledger.sqlite"]);
    assert!(audited.status.success(), "{audited:?}");
    let shown: Value = serde_json::from_slice(&audited.stdout).unwrap();
    assert_eq!(shown["verified_receipts"], 4, "{shown}");
}

#[test]
fn a_version_1_ledger_does_not_open_for_the_gate_and_keeps_its_bytes() {
    let site = Site::new();
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../handfest-ledger/tests/fixtures/hf110/v1_calls.sqlite"
    );
    fs::copy(fixture, &site.path).unwrap();
    let opened = SqliteLedger::open(&site.path);
    assert!(
        matches!(&opened, Err(LedgerError::TransitionRequired(path)) if *path == site.path),
        "{opened:?}"
    );
    assert_eq!(fs::read(&site.path).unwrap(), fs::read(fixture).unwrap());
}

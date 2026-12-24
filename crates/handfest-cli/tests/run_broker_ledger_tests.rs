//! One ledger file, written by the run broker example and by the shipped command (HF-211).

use std::fs;
use std::process::{Command, Output};

use serde_json::{json, Value};

#[path = "../../handfest-pep/examples/run_broker/broker.rs"]
mod broker;
#[expect(dead_code, reason = "this program narrows no grant for an append")]
#[path = "../../handfest-pep/examples/run_broker/fixture.rs"]
mod fixture;
#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "../../handfest-pep/tests/common/resource_gate.rs"]
mod gate_support;
#[expect(
    dead_code,
    reason = "the meanings are for the demo and the test of the table"
)]
#[path = "../../handfest-pep/examples/run_broker/mapping.rs"]
mod mapping;
#[path = "../../handfest-pep/examples/run_broker/store.rs"]
mod store;
#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "../../handfest-pep/tests/common/run_broker.rs"]
mod support;

use broker::Reply;
use fixture::{CLAIM_TERMS, OPERATOR};
use gate_support::Site;
use support::{denied, Ask, Stand};

/// The time of the broker's clock, as the command reads it.
const NOW_TEXT: &str = "2026-11-25T09:46:40Z";

/// Runs the built command in the directory of the ledger and gives its JSON output.
#[track_caller]
fn handfest(site: &Site, args: &[&str]) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_handfest"));
    command.current_dir(site.dir.path()).args(args);
    let output: Output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn the_shipped_command_revokes_and_audits_what_the_broker_records() {
    let mut stand = Stand::new();
    let claim = Ask::host(CLAIM_TERMS, "queue.claim", "builds");
    assert_eq!(stand.permitted(&claim), Reply::Claimed("job-1".into()));
    let cancel = Ask::host(CLAIM_TERMS, "run.cancel", "run-1");
    stand.refused(&cancel, 14, "profile_action_not_allowed");
    let enqueue = Ask::host(CLAIM_TERMS, "queue.enqueue", "builds");
    stand.refused(&enqueue, 1, "unmapped_operation");
    let audited = handfest(&stand.site, &["audit", "--ledger", "ledger.sqlite"]);
    assert_eq!(audited["verified_receipts"], 3, "{audited}");

    // The operator revokes the claim grant of the host with the command, and the grant still has a
    // call left.
    let file = |name: &str| stand.site.dir.path().join(name);
    let grant = serde_json::to_string(&claim.grants[1]).unwrap();
    fs::write(file("claims.json"), grant).unwrap();
    let key = json!({
        "key_id": OPERATOR.key().key_id().to_string(),
        "secret_key_hex": "72".repeat(32),
    });
    fs::write(file("operator.json"), key.to_string()).unwrap();
    handfest(
        &stand.site,
        &[
            "revoke",
            "--mandate",
            "claims.json",
            "--effective",
            NOW_TEXT,
            "--by-kind",
            "human",
            "--by-name",
            "operator",
            "--key",
            "operator.json",
            "--ledger",
            "ledger.sqlite",
        ],
    );
    let found = stand.call(&claim);
    assert_eq!(found.reply.unwrap(), Reply::Refused);
    assert_eq!(denied(&found.recorded[0]), Some(9));
    assert!(!found.store_changed);

    let audited = handfest(&stand.site, &["audit", "--ledger", "ledger.sqlite"]);
    assert_eq!(audited["verified_receipts"], 4, "{audited}");
}

/// The broker works on when its ledger is upgraded, and a repeated claim still has no identity.
#[test]
fn hf207_the_broker_goes_on_after_the_upgrade_of_its_ledger() {
    let mut stand = Stand::new();
    let claim = Ask::host(CLAIM_TERMS, "queue.claim", "builds");
    assert_eq!(stand.permitted(&claim), Reply::Claimed("job-1".into()));
    handfest(
        &stand.site,
        &["upgrade-ledger", "--ledger", "ledger.sqlite"],
    );

    assert_eq!(stand.permitted(&claim), Reply::Claimed("job-2".into()));
    let cancel = Ask::host(CLAIM_TERMS, "run.cancel", "run-1");
    stand.refused(&cancel, 14, "profile_action_not_allowed");
    let audited = handfest(&stand.site, &["audit", "--ledger", "ledger.sqlite"]);
    assert_eq!(audited["verified_receipts"], 3, "{audited}");
}

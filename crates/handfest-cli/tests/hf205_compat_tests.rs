//! HF-205 compatibility: single-chain decisions, their records and their counters as the planning
//! base made them.
//!
//! `fixtures/hf205-base.json` was written by `scripts/check-hf205-prior-program.py --capture` from
//! programs built at the base, before the first product edit. It must not be captured again from a
//! later program. This file uses only the public interface of the base, where the script runs it
//! against the base's own programs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use handfest_anchors::{Ed25519Keypair, SignedMandate};
use handfest_core::ast::{parse_rfc3339_utc, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{ActionRequest, VerifiedFacts};
use handfest_ledger::SqliteLedger;
use handfest_pep::{verify_mandate_chain, FixedClock, GateDecision, GateEngine};
use serde_json::{json, Value};
use tempfile::TempDir;

const NOW: &str = "2026-11-24T18:00:00Z";
/// Marks the line that the capture reads.
const MARKER: &str = "HF205-OBSERVED ";

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn sign(seed: u8, words: &str) -> SignedMandate {
    let from = parse_rfc3339_utc("2026-11-24T00:00:00Z").unwrap();
    let until = parse_rfc3339_utc("2026-11-26T00:00:00Z").unwrap();
    key(seed)
        .sign_mandate(words, "local-ed25519", from, until)
        .unwrap()
}

/// A root for `org` from key 1 to key 2, and a child of it from key 2 to key 3.
fn chain(org: &str) -> Vec<SignedMandate> {
    let [first, second, third] = [1, 2, 3].map(|seed| key(seed).key_id());
    let root = format!(
        "HANDFEST v1\nFROM org \"{org}\" (key: {first})\nTO human \"lead\" (key: {second})\nDELEGATION max 1 hop\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT 9 calls\n  AND 100.0 USD sum(resource.amount)\n"
    );
    let parent = parse_mandate(&root).unwrap().mandate_id();
    let child = format!(
        "HANDFEST v1\nPARENT {parent}\nFROM human \"lead\" (key: {second})\nTO agent \"bot\" (key: {third})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\nWHERE resource.owner == \"lead\"\nLIMIT 5 calls\n  AND 50.0 USD sum(resource.amount)\n"
    );
    vec![sign(1, &root), sign(2, &child)]
}

fn write(path: PathBuf, value: &impl serde::Serialize) -> PathBuf {
    fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
    path
}

/// The files of one ledger and of the chains that are offered to it.
struct Files {
    dir: TempDir,
    ledger: PathBuf,
}

impl Files {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let ledger = dir.path().join("ledger.sqlite");
        Self { dir, ledger }
    }

    fn chain(&self, org: &str) -> Vec<PathBuf> {
        let signed = chain(org);
        let hops = signed.iter().enumerate();
        hops.map(|(hop, mandate)| write(self.dir.path().join(format!("{org}-{hop}.json")), mandate))
            .collect()
    }

    /// A policy whose one rule gives every account to the holder of key `owner`.
    fn policy(&self, owner: u8) -> String {
        let policy = json!({
            "schema": "handfest.trust-policy/v1",
            "tenancy": "single",
            "rules": [{
                "resource_kind": "account",
                "resource_pattern": "*",
                "actions": ["pay.transfer"],
                "owners": [key(owner).key_id().to_string()],
                "require": []
            }]
        });
        let path = write(self.dir.path().join("policy.json"), &policy);
        format!("--trust-policy={}", path.display())
    }

    fn check(&self, chain: &[PathBuf], facts: &str, trust: &str) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_handfest"))
            .arg("check")
            .arg("--ledger")
            .arg(&self.ledger)
            .arg("--chain")
            .args(chain)
            .arg(format!("--actor-key={}", key(3).key_id()))
            .args(["--action=pay.transfer", "--resource-kind=account"])
            .args(["--resource-id=ops-main", trust])
            .arg(format!("--facts={facts}"))
            .arg(format!("--now={NOW}"))
            .output()
            .unwrap();
        json!({
            "exit": output.status.code(),
            "stdout": String::from_utf8(output.stdout).unwrap(),
            "stderr": String::from_utf8(output.stderr).unwrap(),
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Every record and every counter of the ledger, after a full audit of both.
fn recorded(ledger: &Path) -> Value {
    let ledger = SqliteLedger::open_existing(ledger).unwrap();
    let entries = ledger.verified_chain_hashes().unwrap().v2.unwrap();
    let decisions = ledger.list_receipts().unwrap();
    assert_eq!(entries.entry_hashes.len(), decisions.len());
    let records: Vec<Value> = decisions
        .iter()
        .zip(entries.entry_hashes)
        .map(|(decision, entry)| {
            json!({
                "frame": hex(&decision.receipt().as_v2().unwrap().encode()),
                "reason": decision.reason(),
                "entry_hash": MandateId(entry).to_string(),
            })
        })
        .collect();
    let coverage = ledger.audit_full_snapshot(None, true).unwrap().coverage;
    let calls = coverage.calls.iter();
    let calls = calls.map(|total| json!([total.mandate_id.to_string(), total.stored]));
    let sums = coverage.sums.iter().map(|total| {
        json!([
            total.mandate_id.to_string(),
            total.unit,
            total.field,
            total.stored.to_string()
        ])
    });
    json!({
        "records": records,
        "calls": calls.collect::<Vec<_>>(),
        "sums": sums.collect::<Vec<_>>(),
    })
}

/// A permit, a predicate denial and a trust denial on one ledger.
fn single_chain_decisions() -> Value {
    let files = Files::new();
    let chain = files.chain("acme");
    let facts = r#"{"resource.owner":"lead","resource.amount":20.5}"#;
    let other = r#"{"resource.owner":"mallory","resource.amount":20.5}"#;
    let permit = files.check(&chain, facts, "--unpinned");
    let predicate = files.check(&chain, other, "--unpinned");
    let trust = files.check(&chain, facts, &files.policy(2));
    let admitted = files.check(&chain, facts, &files.policy(1));
    json!({
        "permit": permit,
        "predicate_denial": predicate,
        "trust_denial": trust,
        "trust_permit": admitted,
        "ledger": recorded(&files.ledger),
    })
}

/// Two independent roots given as one chain.
fn two_roots() -> Value {
    let files = Files::new();
    let roots = [&files.chain("acme")[0], &files.chain("umbrella")[0]].map(Clone::clone);
    let decision = files.check(&roots, "{}", "--unpinned");
    json!({ "decision": decision, "ledger": recorded(&files.ledger) })
}

/// The library's denial of an actor that its engine was not built for.
fn actor_mismatch() -> Value {
    let files = Files::new();
    let now = parse_rfc3339_utc(NOW).unwrap();
    let mut engine = GateEngine::new(
        verify_mandate_chain(&chain("acme")).unwrap(),
        key(3).key_id(),
        SqliteLedger::open(&files.ledger).unwrap(),
        FixedClock::new(now),
    )
    .unwrap();
    let request = ActionRequest {
        actor_key: key(4).key_id(),
        action: "pay.transfer".into(),
        resource_kind: "account".into(),
        resource_id: "ops-main".into(),
    };
    let decision = engine.authorize(&request, &VerifiedFacts::new()).unwrap();
    let GateDecision::Deny { reason, .. } = decision else {
        panic!("another actor is permitted");
    };
    drop(engine);
    json!({ "reason": reason, "ledger": recorded(&files.ledger) })
}

#[test]
fn hf205_single_chain_values_are_those_of_the_base() {
    let observed = json!({
        "single_chain": single_chain_decisions(),
        "two_roots": two_roots(),
        "actor_mismatch": actor_mismatch(),
    });
    println!("{MARKER}{observed}");
    let base = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hf205-base.json"
    ));
    let base: Value = serde_json::from_slice(&base.unwrap()).unwrap();
    assert_eq!(observed, base);
}

//! HF-108 compatibility: the twelve recorded steps of the public v1 grant fixture.
//!
//! `CAPTURE` is the output of `scripts/hf108-compat-capture.py` with the parent's binary, taken
//! before the first product edit. It holds the parent's v1 hashes and must not be replaced: the
//! script refuses a program that records v2 receipts.
//!
//! The parent recorded v1 receipts and the ledger records v2 receipts since HF-110. So each hash of
//! the capture is compared with the v1 receipt of the recorded decision, see [`v1_receipt`].

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use handfest_core::ast::MandateId;
use handfest_core::evidence::EvidenceRequirement;
use handfest_core::gate::{build_denial_receipt, DecisionReceipt};
use handfest_core::Verdict;
use handfest_ledger::{RecordedDecision, SqliteLedger};
use serde_json::{json, Value};
use tempfile::TempDir;

const CAPTURE: &str = r#"
{"step": 1, "reason": "hop 0: timestamp 1795539599 outside anchor proof validity window [1795539600..1795568400)", "receipt_hash": "sha256:b315373cd42aff10a480e6d67f0fc67d915760b411c5a78d7b7631531bd5e779", "verdict": "deny", "calls": 0}
{"step": 2, "reason": "request actor key ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc does not match leaf mandate TO key ed25519:fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565", "receipt_hash": "sha256:e37de71e9c15af942edeaeb46607ad9d08e3cff9cae53d2fe341057d488a0930", "verdict": "deny", "calls": 0}
{"step": 3, "reason": "hop 0: action 'git.pr.close' not allowed", "receipt_hash": "sha256:e5ea9b4481084600c834afa58da7091a78d9443a177db2279bcac2d03007e3c0", "verdict": "deny", "calls": 0}
{"step": 4, "reason": "hop 0: resource 'directory \"feedback-loop-ai/test-fixture\"' not matched", "receipt_hash": "sha256:e26e5adc29f31d1a02609f968ae870494fd190f6fc8058c1903a82c28a6fe835", "verdict": "deny", "calls": 0}
{"step": 5, "reason": "hop 0: resource 'repo \"other/test-fixture\"' not matched", "receipt_hash": "sha256:2cb9b8209a0b60f4e912c60e464fa9a91d2ba49a065c69e6e5ac83e3184ad7f9", "verdict": "deny", "calls": 0}
{"step": 6, "reason": "hop 0: missing required verified fact 'resource.author'", "receipt_hash": "sha256:e46cec06e81233252936f466b25f0e94da9407d13715dc9aaec729da6981ad14", "verdict": "deny", "calls": 0}
{"step": 7, "reason": "hop 0: predicate on 'resource.author' failed for value \"other\"", "receipt_hash": "sha256:d7a5fad6f70b07535f11b51c71394e2056924bfe7d4859a933beb22f6029d8c4", "verdict": "deny", "calls": 0}
{"step": 8, "receipt_hash": "sha256:e83d269f647b164f00301d74f238b286ecea04cd3ccbdbe4332fc010532713e5", "verdict": "permit", "calls": 1}
{"step": 9, "reason": "hop 0: resource 'repo \"other/test-fixture\"' not matched", "receipt_hash": "sha256:b40e445867742002de89448ea39ddc03879c4dcce2af26fc2cd4a75378de3fa0", "verdict": "deny", "calls": 1}
{"step": 10, "receipt_hash": "sha256:31b27a1acbd4cd1504aa9d6489ddd40bcbb5810f779aff5bdf781a9981463dd0", "verdict": "permit", "calls": 2}
{"step": 11, "reason": "hop 0 (sha256:36114a7dcd1818dfe0afbcffdf888726019136b8fa878ccfbd8a418bb5928efa): call quota exhausted (2/2)", "receipt_hash": "sha256:3703c4db44d24935557f64b25424754c8ad9b7f9d227a8ecb29cafb94d471932", "verdict": "deny", "calls": 2}
{"step": 12, "reason": "hop 0: timestamp 1795568400 outside anchor proof validity window [1795539600..1795568400)", "receipt_hash": "sha256:59b0d93a1104b51e95f039c38296a7d23b0f3651131892c1897b0a1acacca425", "verdict": "deny", "calls": 2}
"#;

const GRANT_SHA256: &str = "d48b9c4f5dfdc39c842912084166e6d070241d9a4108498d248f5cb97768a7a4";
const AGENT: &str = "ed25519:fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565";
const ISSUER: &str = "ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc";
const LAST: &str = "2026-11-25T00:59:59Z";

fn fixture(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn grant() -> PathBuf {
    fixture("../handfest-anchors/tests/fixtures/hf107-v1-grant.json")
}

fn compatible_policy() -> PathBuf {
    fixture("tests/fixtures/hf108-compatible-policy.json")
}

/// The options of the twelve requests, each as its difference from a permitted one.
fn steps() -> [Vec<String>; 12] {
    let step = |changes: &[(&str, &str)]| {
        let defaults = [
            ("actor-key", AGENT),
            ("action", "git.pr.merge"),
            ("resource-kind", "repo"),
            ("resource-id", "feedback-loop-ai/test-fixture"),
            ("facts", r#"{"resource.author":"valentin"}"#),
            ("now", "2026-11-24T17:00:00Z"),
        ];
        let changed = |name| changes.iter().find(|(option, _)| *option == name);
        defaults
            .iter()
            .map(|(name, value)| {
                let value = changed(*name).map_or(*value, |(_, value)| *value);
                format!("--{name}={value}")
            })
            .collect()
    };
    let elsewhere = ("resource-id", "other/test-fixture");
    [
        step(&[("now", "2026-11-24T16:59:59Z")]),
        step(&[("actor-key", ISSUER)]),
        step(&[("action", "git.pr.close")]),
        step(&[("resource-kind", "directory")]),
        step(&[elsewhere]),
        step(&[("facts", "{}")]),
        step(&[("facts", r#"{"resource.author":"other"}"#)]),
        step(&[]),
        step(&[elsewhere]),
        step(&[("now", LAST)]),
        step(&[("now", LAST)]),
        step(&[("now", "2026-11-25T01:00:00Z")]),
    ]
}

fn check(ledger: &Path, step: &[String], trust: &[String]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_handfest"))
        .arg("check")
        .arg("--ledger")
        .arg(ledger)
        .arg("--chain")
        .arg(grant())
        .args(step)
        .args(trust)
        .output()
        .unwrap();
    let decision: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    let code = if decision["verdict"] == "permit" {
        0
    } else {
        1
    };
    assert_eq!(output.status.code(), Some(code), "{decision}");
    decision
}

/// Receipts and calls used, after a full audit of the ledger. The audit requires each stored
/// counter to equal the recorded permits, and every permit here is one call of the one grant.
fn ledger_state(path: &Path) -> (usize, usize) {
    let receipts = recorded(path);
    let permits = receipts.iter().filter(|r| r.reason().is_none());
    (receipts.len(), permits.count())
}

fn recorded(path: &Path) -> Vec<RecordedDecision> {
    let ledger = SqliteLedger::open_existing(path).unwrap();
    let receipts = ledger.list_receipts().unwrap();
    assert_eq!(ledger.verify_integrity().unwrap(), receipts.len());
    receipts
}

/// The v1 receipt that the parent would have recorded for this decision.
fn v1_receipt(decision: &RecordedDecision, previous: Option<MandateId>) -> DecisionReceipt {
    let receipt = decision.receipt().as_v2().unwrap();
    let mut v1 = build_denial_receipt(
        receipt.chain_ids().to_vec(),
        receipt.actor_key().clone(),
        receipt.action().to_string(),
        receipt.resource_kind().to_string(),
        receipt.resource_id().to_string(),
        receipt.timestamp(),
        decision.reason().unwrap_or_default().to_string(),
        previous,
    )
    .unwrap();
    if decision.reason().is_none() {
        v1.verdict = Verdict::Permit;
        v1.receipt_hash = v1.compute_hash();
    }
    v1
}

/// Requires the printed hash to be that of the last v2 record, and returns the hash of the v1
/// chain over the same decisions.
fn v1_tip(path: &Path, printed: &Value) -> String {
    let decisions = recorded(path);
    let last = decisions.last().unwrap().receipt().as_v2().unwrap();
    assert_eq!(*printed, json!(last.receipt_hash().to_string()));
    let tip = decisions.iter().fold(None, |previous, decision| {
        Some(v1_receipt(decision, previous).receipt_hash)
    });
    tip.unwrap().to_string()
}

/// Runs the steps on one ledger, in the form of the capture.
fn replay(trust: &[String]) -> Vec<Value> {
    let dir = TempDir::new().unwrap();
    let ledger = dir.path().join("compat.sqlite");
    (1..)
        .zip(steps())
        .map(|(number, step)| {
            let mut decision = check(&ledger, &step, trust);
            let (receipts, calls) = ledger_state(&ledger);
            assert_eq!(receipts, number);
            decision["receipt_hash"] = json!(v1_tip(&ledger, &decision["receipt_hash"]));
            decision["step"] = json!(number);
            decision["calls"] = json!(calls);
            decision
        })
        .collect()
}

fn capture() -> Vec<Value> {
    let lines = CAPTURE.trim().lines();
    lines
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn unpinned() -> Vec<String> {
    vec!["--unpinned".into()]
}

fn pinned(policy: &Path) -> Vec<String> {
    vec![format!("--trust-policy={}", policy.display())]
}

#[test]
fn hf108_grant_and_policy_fixtures_are_the_recorded_ones() {
    let digest = MandateId::sha256(&fs::read(grant()).unwrap()).to_string();
    assert_eq!(digest, format!("sha256:{GRANT_SHA256}"));
    let policy: Value = serde_json::from_slice(&fs::read(compatible_policy()).unwrap()).unwrap();
    let expected = json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": "repo",
            "resource_pattern": "feedback-loop-ai/*",
            "actions": ["git.pr.merge"],
            "owners": [ISSUER],
            "require": []
        }]
    });
    assert_eq!(policy, expected);
}

#[test]
fn hf108_both_modes_reproduce_the_parent_capture() {
    let capture = capture();
    let permits = capture.iter().filter(|step| step["verdict"] == "permit");
    let permits: Vec<&Value> = permits.map(|step| &step["step"]).collect();
    assert_eq!(permits, [&json!(8), &json!(10)]);
    assert_eq!(capture.len(), 12);
    assert_eq!(replay(&unpinned()), capture);
    assert_eq!(replay(&pinned(&compatible_policy())), capture);
}

#[test]
fn hf108_modes_agree_from_copies_of_one_ledger() {
    let dir = TempDir::new().unwrap();
    let ledger = dir.path().join("compat.sqlite");
    let copy = dir.path().join("copy.sqlite");
    drop(SqliteLedger::open(&ledger).unwrap());
    let policy = pinned(&compatible_policy());
    for step in steps() {
        fs::copy(&ledger, &copy).unwrap();
        let decision = check(&ledger, &step, &unpinned());
        assert_eq!(check(&copy, &step, &policy), decision);
        assert_eq!(ledger_state(&copy), ledger_state(&ledger));
    }
}

#[test]
fn hf108_each_requirement_refuses_both_permits_uncharged() {
    let text = fs::read(compatible_policy()).unwrap();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("policy.json");
    for requirement in [
        EvidenceRequirement::Identity,
        EvidenceRequirement::HumanSignature,
        EvidenceRequirement::QualifiedHumanSignature,
        EvidenceRequirement::OrganizationalSeal,
        EvidenceRequirement::UserPresence,
        EvidenceRequirement::UserVerification,
    ] {
        let mut policy: Value = serde_json::from_slice(&text).unwrap();
        policy["rules"][0]["require"] =
            json!([{ "evidence": requirement.to_string(), "hop": "root" }]);
        fs::write(&path, policy.to_string()).unwrap();
        let cause = format!(" cause=unmet_evidence hop=0 requirement={requirement}");
        for (step, parent) in replay(&pinned(&path)).iter().zip(capture()) {
            assert_eq!(step["verdict"], "deny", "{step}");
            assert_eq!(step["calls"], 0, "{step}");
            // The third request that the grant allows meets no used-up limit here.
            if [8, 10, 11].contains(&parent["step"].as_u64().unwrap()) {
                let reason = step["reason"].as_str().unwrap();
                assert!(reason.starts_with("trust-policy sha256:"), "{reason}");
                assert!(reason.ends_with(&cause), "{reason}");
            } else {
                assert_eq!(step["reason"], parent["reason"], "{step}");
            }
        }
    }
}

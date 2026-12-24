//! HF-207 compatibility: decisions without an operation identity, their records, their counters and
//! the audit of them, as the planning base made them.
//!
//! `fixtures/hf207-base.json` was written by `scripts/check-hf207-prior-program.py --capture` from
//! programs built at the base, before the first product edit. It must not be captured again from a
//! later program. The base compiles this file too, so it uses only the public interface of the base
//! and runs commands.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use handfest_anchors::{AnchorRevocationAuthenticator, Ed25519Keypair, SignedMandate};
use handfest_core::ast::{parse_rfc3339_utc, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::select::CandidateSet;
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    authorize_candidates, verify_mandate_chain, FixedClock, GateDecision, GateEngine,
};
use serde_json::{json, Value};
use tempfile::TempDir;

const NOW: &str = "2026-11-24T18:00:00Z";
/// Marks the line that the capture reads.
const MARKER: &str = "HF207-OBSERVED ";
const FACTS: &str = r#"{"resource.owner":"lead","resource.amount":20.5}"#;

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn at(instant: &str) -> i64 {
    parse_rfc3339_utc(instant).unwrap()
}

fn sign(seed: u8, words: &str) -> SignedMandate {
    let [from, until] = ["2026-11-24T00:00:00Z", "2026-11-26T00:00:00Z"].map(at);
    key(seed)
        .sign_mandate(words, "local-ed25519", from, until)
        .unwrap()
}

/// A root for `org` from key 1 to key 2, and a child of it from key 2 to key 3 with two calls.
fn chain(org: &str) -> Vec<SignedMandate> {
    let [first, second, third] = [1, 2, 3].map(|seed| key(seed).key_id());
    let root = format!(
        "HANDFEST v1\nFROM org \"{org}\" (key: {first})\nTO human \"lead\" (key: {second})\nDELEGATION max 1 hop\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT 9 calls\n  AND 100.0 USD sum(resource.amount)\n"
    );
    let parent = parse_mandate(&root).unwrap().mandate_id();
    let child = format!(
        "HANDFEST v1\nPARENT {parent}\nFROM human \"lead\" (key: {second})\nTO agent \"bot\" (key: {third})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\nWHERE resource.owner == \"lead\"\nLIMIT 2 calls\n  AND 50.0 USD sum(resource.amount)\n"
    );
    vec![sign(1, &root), sign(2, &child)]
}

fn request(actor: u8) -> ActionRequest {
    ActionRequest {
        actor_key: key(actor).key_id(),
        action: "pay.transfer".into(),
        resource_kind: "account".into(),
        resource_id: "ops-main".into(),
    }
}

fn write(path: PathBuf, value: &impl serde::Serialize) -> PathBuf {
    fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
    path
}

fn handfest(args: &[String]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_handfest"))
        .args(args)
        .output()
        .unwrap();
    json!({
        "exit": output.status.code(),
        "stdout": String::from_utf8(output.stdout).unwrap(),
        "stderr": String::from_utf8(output.stderr).unwrap(),
    })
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
        drop(SqliteLedger::open(&ledger).unwrap());
        Self { dir, ledger }
    }

    /// A new ledger that the command has upgraded.
    fn upgraded() -> Self {
        let files = Self::new();
        let upgraded = handfest(&["upgrade-ledger".to_string(), files.operand()]);
        assert_eq!(upgraded["exit"], 0, "{upgraded}");
        files
    }

    /// Writes the chain of `org` and returns its files after `option`.
    fn chain(&self, option: &str, org: &str) -> Vec<String> {
        let signed = chain(org);
        let hops = signed.iter().enumerate();
        let files = hops.map(|(hop, mandate)| {
            let path = self.dir.path().join(format!("{org}-{hop}.json"));
            write(path, mandate).display().to_string()
        });
        [option.to_string()].into_iter().chain(files).collect()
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

    fn check(&self, chains: &[String], facts: &str, trust: &str) -> Value {
        let mut args = vec!["check".to_string(), self.operand()];
        args.extend_from_slice(chains);
        args.push(format!("--actor-key={}", key(3).key_id()));
        args.extend(["--action=pay.transfer", "--resource-kind=account"].map(String::from));
        args.extend(["--resource-id=ops-main", trust].map(String::from));
        args.extend([format!("--facts={facts}"), format!("--now={NOW}")]);
        handfest(&args)
    }

    fn operand(&self) -> String {
        format!("--ledger={}", self.ledger.display())
    }

    /// The output of `audit`, with a track record, and every record and counter behind it.
    fn recorded(&self) -> Value {
        let actor = format!("--actor-key={}", key(3).key_id());
        json!({
            "audit": handfest(&["audit".to_string(), self.operand(), actor]),
            "ledger": recorded(&self.ledger),
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Every record and every counter of the ledger, after a full audit of both.
fn recorded(ledger: &Path) -> Value {
    let ledger = SqliteLedger::open_existing(ledger).unwrap();
    let hashes = ledger.verified_chain_hashes().unwrap();
    let entries = hashes.v2.unwrap().entry_hashes;
    let decisions = ledger.list_receipts().unwrap();
    assert_eq!(entries.len(), decisions.len());
    let records = decisions.iter().zip(entries).map(|(decision, entry)| {
        json!({
            "frame": hex(&decision.receipt().as_v2().unwrap().encode()),
            "reason": decision.reason(),
            "entry_hash": MandateId(entry).to_string(),
        })
    });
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
    let revocations = hashes.revocation_hashes.iter().map(|hash| hex(hash));
    json!({
        "records": records.collect::<Vec<_>>(),
        "calls": calls.collect::<Vec<_>>(),
        "sums": sums.collect::<Vec<_>>(),
        "revocations": revocations.collect::<Vec<_>>(),
    })
}

/// Permits up to the limit, the denial after it, a predicate denial and a trust denial.
fn one_chain(files: &Files) -> Value {
    let chain = files.chain("--chain", "acme");
    let other = r#"{"resource.owner":"mallory","resource.amount":20.5}"#;
    let decisions = json!({
        "permit": files.check(&chain, FACTS, "--unpinned"),
        "predicate_denial": files.check(&chain, other, "--unpinned"),
        "trust_denial": files.check(&chain, FACTS, &files.policy(2)),
        "trust_permit": files.check(&chain, FACTS, &files.policy(1)),
        "used_up": files.check(&chain, FACTS, "--unpinned"),
    });
    json!({ "decisions": decisions, "recorded": files.recorded() })
}

/// One permit of the first of two chains and a no match of both.
fn candidate_chains(files: &Files) -> Value {
    let mut chains = files.chain("--candidate", "acme");
    chains.extend(files.chain("--candidate", "umbrella"));
    let above = r#"{"resource.owner":"lead","resource.amount":70.5}"#;
    let decisions = json!({
        "permit": files.check(&chains, FACTS, "--unpinned"),
        "trust_permit": files.check(&chains, FACTS, &files.policy(1)),
        "no_match": files.check(&chains, above, "--unpinned"),
    });
    json!({ "decisions": decisions, "recorded": files.recorded() })
}

/// The library's decisions: another actor under one chain and under two, and a permit and a denial
/// before and after a stored revocation of the root.
fn library_calls(files: &Files) -> Value {
    let open = || {
        SqliteLedger::open_existing(&files.ledger)
            .unwrap()
            .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
    };
    let clock = FixedClock::new(at(NOW));
    let mandates = |org: &str| verify_mandate_chain(&chain(org)).unwrap();
    let facts = VerifiedFacts::new();
    let mut engine = GateEngine::new(mandates("acme"), key(3).key_id(), open(), clock).unwrap();
    let mut reasons = Vec::new();
    for actor in [4, 3] {
        let GateDecision::Deny { reason, .. } = engine.authorize(&request(actor), &facts).unwrap()
        else {
            panic!("another actor or a missing fact is permitted");
        };
        reasons.push(reason);
    }
    drop(engine);

    let set = CandidateSet::new(
        key(3).key_id(),
        vec![mandates("acme"), mandates("umbrella")],
    );
    let set = set.unwrap();
    let none = RevocationSnapshot::new();
    let decide = |actor| {
        let (mut ledger, request) = (open(), request(actor));
        authorize_candidates(&mut ledger, &set, &request, &facts, &none, None, &clock).unwrap()
    };
    reasons.push(format!("{:?}", decide(4).ruling().verdict));

    let root = parse_mandate(&chain("acme")[0].canonical_words).unwrap();
    let target = RevocationTarget::Mandate(root.mandate_id());
    let ast = RevocationAst::new(root.from().clone(), target, at(NOW), None).unwrap();
    let words = render_canonical_revocation(&ast);
    let until = at("2026-11-26T00:00:00Z");
    let signed = key(1).sign_revocation(&words, "local-ed25519", at(NOW), until);
    let signed = signed.unwrap();
    let verified = handfest_anchors::verify_revocation(&signed).unwrap();
    open()
        .record_revocation(&verified, &signed.signature_hex)
        .unwrap();
    reasons.push(format!("{:?}", decide(3).ruling().verdict));
    json!({ "reasons": reasons, "recorded": files.recorded() })
}

fn frozen() -> Value {
    let base = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hf207-base.json"
    ));
    serde_json::from_slice(&base.unwrap()).unwrap()
}

/// The three captured cases, each on a ledger of its own.
fn observed(files: fn() -> Files) -> Value {
    json!({
        "one_chain": one_chain(&files()),
        "candidate_chains": candidate_chains(&files()),
        "library_calls": library_calls(&files()),
    })
}

#[test]
fn hf207_values_without_an_identity_are_those_of_the_base() {
    let observed = observed(Files::new);
    println!("{MARKER}{observed}");
    assert_eq!(observed, frozen());
}

/// The base compiles this case and cannot pass it, because it has no such command.
#[test]
fn hf207_values_on_an_upgraded_ledger_are_those_of_the_base() {
    assert_eq!(observed(Files::upgraded), frozen());
}

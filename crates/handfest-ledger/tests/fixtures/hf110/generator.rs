//! Generator of the frozen v1 fixtures of HF-110. It is not compiled by the workspace.
//!
//! It was built once against main `a5c4eb9fea6bb54c58dc34999d622922454ceba4`, in a disposable
//! checkout with that revision's own lock and toolchain files, as
//! `crates/handfest-cli/examples/hf110_fixtures.rs`:
//!
//! ```sh
//! cargo run --locked --offline -p handfest-cli --example hf110_fixtures -- <empty directory>
//! ```
//!
//! The revocation signing keys are generated at run time, used once and never written, so a new
//! run produces other revocation rows. All requests, amounts and actors are fictional.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use handfest_anchors::{verify_revocation, Ed25519Keypair};
use handfest_core::ast::{ActorDecl, Decimal, KeyId, MandateId, Scalar, MAX_RFC3339_TIMESTAMP};
use handfest_core::base64::encode_standard;
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, Verdict};
use handfest_ledger::{
    canonical_checkpoint_sidecar_path, AnchoredLedger, CheckpointWitness, LedgerCheckpoint,
    ReceiptLedger, SqliteLedger, WitnessError, WitnessPolicy, WitnessProof,
};

const NOW: i64 = 1_764_000_000;
const ROOT: &str = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MIDDLE: &str = "ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LEAF: &str = "ed25519:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

struct MockWitness;

impl CheckpointWitness for MockWitness {
    fn witness_kind(&self) -> &str {
        "mock"
    }

    fn anchor(&self, cp: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        let mut proof = b"mock-proof:".to_vec();
        proof.extend_from_slice(&cp.checkpoint_digest());
        Ok(WitnessProof {
            witness_kind: "mock".to_string(),
            checkpoint_digest_hex: cp.checkpoint_digest_hex(),
            proof_bytes_b64: encode_standard(&proof),
            anchored_at: cp.timestamp,
        })
    }

    fn verify(&self, _cp: &LedgerCheckpoint, _proof: &WitnessProof) -> Result<(), WitnessError> {
        Ok(())
    }
}

fn verified(raw: &str) -> VerifiedMandate {
    let ast = parse_mandate(raw).expect("fixture mandate");
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".to_string(),
        assurance: handfest_core::AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: NOW - 1_000,
        valid_until: NOW + 100_000,
    };
    VerifiedMandate::legacy(ast, proof)
}

fn chain(root_limits: &str, child_limits: &str) -> Vec<VerifiedMandate> {
    let root = verified(&format!(
        "HANDFEST v1\nFROM org \"acme\" (key: {ROOT})\nTO agent \"treasury\" (key: {MIDDLE})\nDELEGATION max 1 hop\nALLOW pay.transfer\nON account \"ops-*\"\n{root_limits}"
    ));
    let child = verified(&format!(
        "HANDFEST v1\nPARENT {}\nFROM agent \"treasury\" (key: {MIDDLE})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\n{child_limits}",
        root.ast.mandate_id()
    ));
    vec![root, child]
}

fn request() -> ActionRequest {
    ActionRequest {
        actor_key: KeyId::parse(LEAF).expect("leaf key"),
        action: "pay.transfer".to_string(),
        resource_kind: "account".to_string(),
        resource_id: "ops-main".to_string(),
    }
}

fn amounts(usd: &str, eur: &str) -> VerifiedFacts {
    VerifiedFacts::new()
        .with(
            "resource.amount",
            Scalar::Decimal(Decimal::parse(usd).expect("usd")),
        )
        .with(
            "resource.fee",
            Scalar::Decimal(Decimal::parse(eur).expect("eur")),
        )
}

fn revoke<L: ReceiptLedger>(ledger: &mut L, target: &str, effective_at: i64) {
    let key = Ed25519Keypair::generate();
    let ast = RevocationAst::new(
        ActorDecl::new(ActorKind::Org, "acme", key.key_id(), BTreeMap::new()).expect("actor"),
        RevocationTarget::Mandate(MandateId::sha256(target.as_bytes())),
        effective_at,
        Some(format!("fixture {target}")),
    )
    .expect("revocation");
    let signed = key
        .sign_revocation(
            &render_canonical_revocation(&ast),
            "local-ed25519",
            effective_at,
            MAX_RFC3339_TIMESTAMP,
        )
        .expect("sign");
    let checked = verify_revocation(&signed).expect("verify");
    ledger
        .record_revocation(&checked, &signed.signature_hex)
        .expect("record");
}

fn witnessed(path: &Path) -> AnchoredLedger<SqliteLedger, MockWitness> {
    let ledger = SqliteLedger::open(path).expect("open");
    let log = canonical_checkpoint_sidecar_path(path).expect("log path");
    AnchoredLedger::with_checkpoint_file(ledger, MockWitness, WitnessPolicy::SyncStrict, log)
        .expect("anchored")
}

fn main() {
    let dir = PathBuf::from(std::env::args_os().nth(1).expect("output directory"));
    assert_eq!(fs::read_dir(&dir).expect("output directory").count(), 0);

    drop(SqliteLedger::open(dir.join("v1_empty.sqlite")).expect("empty"));

    let calls = chain("LIMIT 10 calls\n", "LIMIT 5 calls\n");
    let mut ledger = SqliteLedger::open(dir.join("v1_calls.sqlite")).expect("calls");
    let none = VerifiedFacts::new();
    let permit = ledger
        .evaluate_and_record(&calls, &request(), &none, NOW)
        .expect("permit");
    assert_eq!(permit.0, Verdict::Permit);
    let mut outside = request();
    outside.resource_id = "ops-other".to_string();
    let denial = ledger
        .evaluate_and_record(&calls, &outside, &none, NOW + 1)
        .expect("denial");
    assert!(matches!(denial.0, Verdict::Deny { .. }));
    drop(ledger);

    let sums = chain(
        "LIMIT 100.0 USD sum(resource.amount)\n",
        "LIMIT 50.0 USD sum(resource.amount)\n  AND 20.0 EUR sum(resource.fee)\n",
    );
    let path = dir.join("v1_sum.sqlite");
    let mut ledger = witnessed(&path);
    let first = ledger
        .evaluate_and_record(&sums, &request(), &amounts("2.0", "1.5"), NOW)
        .expect("first permit");
    assert_eq!(first.0, Verdict::Permit);
    fs::copy(&path, dir.join("v1_sum_before_revocation.sqlite")).expect("early copy");
    revoke(&mut ledger, "hf110-sum-1", NOW + 1);
    let second = ledger
        .evaluate_and_record(&sums, &request(), &amounts("3.5", "0.0"), NOW + 2)
        .expect("second permit");
    assert_eq!(second.0, Verdict::Permit);
    let third = ledger
        .evaluate_and_record(&sums, &request(), &amounts("49.0", "1.0"), NOW + 3)
        .expect("denial");
    assert!(matches!(third.0, Verdict::Deny { .. }));
    drop(ledger);

    let mut ledger = witnessed(&dir.join("v1_revoked.sqlite"));
    revoke(&mut ledger, "hf110-revoked-1", NOW + 1);
    revoke(&mut ledger, "hf110-revoked-2", NOW + 2);
}

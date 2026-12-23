//! Ledger decisions on chains that pin a profile this ledger has no definition for (HF-201).

use std::cell::Cell;
use std::fmt::Debug;
use std::path::Path;
use std::rc::Rc;

use handfest_core::ast::{Decimal, KeyId, MandateId, Scalar};
use handfest_core::base64::encode_standard;
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    ActionRequest, DecisionReceipt, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts,
    VerifiedMandate,
};
use handfest_core::profile::{ProfileDigest, ProfileRef};
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_core::{AssuranceLevel, Verdict};
use handfest_ledger::{
    AnchoredLedger, AtomicEvalRequest, CheckpointWitness, LedgerCheckpoint, SqliteLedger,
    TrustPolicyLedger, WitnessError, WitnessPolicy, WitnessProof,
};
use rusqlite::Connection;
use serde_json::json;

const NOW: i64 = 1_764_000_000;
const FALLBACK: &str = "tool is not mapped";

fn key(index: usize) -> KeyId {
    KeyId::new("ed25519", index.to_string().repeat(64)).unwrap()
}

fn pin() -> ProfileRef {
    ProfileRef::new("ops.v1", ProfileDigest::sha256(b"never loaded")).unwrap()
}

/// Three linked grants that differ only in which of them pin the profile.
fn chain(pinned: [bool; 3]) -> Vec<VerifiedMandate> {
    let mut parent = String::new();
    let mut out = Vec::new();
    for (i, pinned) in pinned.into_iter().enumerate() {
        let profile = if pinned {
            format!("PROFILE {}\n", pin())
        } else {
            String::new()
        };
        let text = format!(
            "HANDFEST v1\n{profile}{parent}FROM org \"A\" (key: {})\nTO org \"A\" (key: {})\nDELEGATION max {} hops\nALLOW mail.send\nON mailbox \"dispatch\"\nLIMIT 5 calls\n  AND 9.0 USD sum(resource.amount)\n",
            key(i + 1), key(i + 2), 4 - i
        );
        parent = format!("PARENT {}\n", MandateId::sha256(text.as_bytes()));
        let ast = parse_mandate(&text).unwrap();
        let proof = VerifiedAnchorProof {
            anchor_id: "local-ed25519".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: ast.from().key().clone(),
            actor_kind: ast.from().kind(),
            valid_from: NOW - 10,
            valid_until: NOW + 10,
        };
        out.push(VerifiedMandate::legacy(ast, proof));
    }
    out
}

/// The control and every profiled shape, each with the reason that refuses it.
fn shapes() -> [(Vec<VerifiedMandate>, Option<String>); 5] {
    let (none, some) = ("no profile", format!("'{}'", pin()));
    let broken = |hop: usize, parent: &str, child: &str| {
        Some(format!("hop {hop} -> {}: attenuation check failed: profile mismatch: parent pins {parent}, child pins {child}", hop + 1))
    };
    [
        ([false, false, false], None),
        ([true, true, true], Some("profile_context_required".into())),
        ([true, false, false], broken(0, &some, none)),
        ([false, true, false], broken(0, none, &some)),
        ([false, false, true], broken(1, none, &some)),
    ]
    .map(|(pinned, reason)| (chain(pinned), reason))
}

fn request() -> ActionRequest {
    ActionRequest {
        actor_key: key(4),
        action: "mail.send".into(),
        resource_kind: "mailbox".into(),
        resource_id: "dispatch".into(),
    }
}

/// Accepts every checkpoint and counts them.
struct Counting(Rc<Cell<usize>>);

impl CheckpointWitness for Counting {
    fn witness_kind(&self) -> &str {
        "counting"
    }

    fn anchor(&self, checkpoint: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        self.0.set(self.0.get() + 1);
        Ok(WitnessProof {
            witness_kind: "counting".into(),
            checkpoint_digest_hex: checkpoint.checkpoint_digest_hex(),
            proof_bytes_b64: encode_standard(b"seen"),
            anchored_at: checkpoint.timestamp,
        })
    }

    fn verify(&self, _: &LedgerCheckpoint, _: &WitnessProof) -> Result<(), WitnessError> {
        Ok(())
    }
}

/// What one decision left behind.
struct Observed<T> {
    outcome: T,
    receipts: Vec<DecisionReceipt>,
    /// Rows of the call table and of the sum table.
    quotas: [i64; 2],
    anchors: usize,
}

/// Runs `act` on a fresh plain ledger and on a fresh witnessed one and requires both to agree.
fn observe<T: PartialEq + Debug>(act: impl Fn(&mut dyn TrustPolicyLedger) -> T) -> Observed<T> {
    let dir = tempfile::TempDir::new().unwrap();
    let [plain, witnessed] = ["plain.sqlite", "witnessed.sqlite"].map(|name| dir.path().join(name));
    let outcome = act(&mut SqliteLedger::open(&plain).unwrap());
    let anchors = Rc::new(Cell::new(0));
    let witness = Counting(Rc::clone(&anchors));
    let inner = SqliteLedger::open(&witnessed).unwrap();
    let mut anchored = AnchoredLedger::new(inner, witness, WitnessPolicy::SyncStrict).unwrap();
    assert_eq!(act(&mut anchored), outcome);
    drop(anchored);
    let (receipts, quotas) = stored(&plain);
    assert_eq!(stored(&witnessed), (receipts.clone(), quotas));
    Observed {
        outcome,
        receipts,
        quotas,
        anchors: anchors.get(),
    }
}

fn stored(path: &Path) -> (Vec<DecisionReceipt>, [i64; 2]) {
    let receipts = SqliteLedger::open(path).unwrap().list_receipts().unwrap();
    let db = Connection::open(path).unwrap();
    let count = |table: &str| {
        let sql = format!("SELECT count(*) FROM {table}");
        db.query_row(&sql, [], |row| row.get(0)).unwrap()
    };
    (receipts, ["quota_calls", "quota_sums"].map(count))
}

#[test]
fn an_evaluated_chain_with_a_profiled_hop_is_denied_uncharged_and_unanchored() {
    let amount = Scalar::Decimal(Decimal::parse("7.5").unwrap());
    let facts = VerifiedFacts::new().with("resource.amount", amount);
    let request = request();
    for (chain, reason) in shapes() {
        let short = observe(|ledger| {
            let decided = ledger.evaluate_and_record(&chain, &request, &facts, NOW);
            decided.unwrap()
        });
        let full = observe(|ledger| {
            let none = RevocationSnapshot::new();
            let decided =
                ledger.evaluate_and_record_with_revocations(&chain, &request, &facts, &none, NOW);
            decided.unwrap()
        });
        for seen in [short, full] {
            let (verdict, receipt) = seen.outcome;
            assert_eq!(receipt.chain_ids.len(), 3);
            assert_eq!(receipt.verdict, verdict);
            assert_eq!(seen.receipts, [receipt]);
            let (expected, rows, anchors) = match reason.clone() {
                None => (Verdict::Permit, 3, 1),
                Some(reason) => (Verdict::Deny { reason }, 0, 0),
            };
            assert_eq!(verdict, expected);
            assert_eq!((seen.quotas, seen.anchors), ([rows, rows], anchors));
        }
    }
}

/// A policy whose one rule covers the request and names only `owner`.
fn trust(owner: &KeyId) -> TrustBinding {
    let document = json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": "mailbox",
            "resource_pattern": "dispatch",
            "actions": ["mail.send"],
            "owners": [owner.to_string()],
            "require": [],
        }],
    });
    let policy = TrustPolicy::from_json_bytes(document.to_string().as_bytes()).unwrap();
    policy.bind(None).unwrap()
}

#[test]
fn a_trust_policy_changes_nothing_about_the_refusal_of_a_profiled_hop() {
    let amount = Scalar::Decimal(Decimal::parse("7.5").unwrap());
    let facts = VerifiedFacts::new().with("resource.amount", amount);
    let (request, none) = (request(), RevocationSnapshot::new());
    // The signer of every root, and a key that signs nothing.
    for (owner, trusted) in [(key(1), true), (key(9), false)] {
        let binding = trust(&owner);
        for (chain, reason) in shapes() {
            let seen = observe(|ledger| {
                let eval = AtomicEvalRequest {
                    chain: &chain,
                    request: &request,
                    facts: &facts,
                    extra_revocations: &none,
                    now: NOW,
                };
                ledger
                    .evaluate_and_record_with_trust(eval, &binding)
                    .unwrap()
            });
            let ruling = seen.outcome;
            assert_eq!(ruling.receipt.chain_ids.len(), 3);
            assert_eq!(ruling.receipt.verdict, ruling.verdict);
            assert_eq!(seen.receipts, [ruling.receipt]);
            // Only the unprofiled chain reaches the policy.
            assert_eq!(ruling.denial.is_some(), reason.is_none() && !trusted);
            let (expected, rows, anchors) = match (reason, &ruling.denial) {
                (Some(reason), _) => (Verdict::Deny { reason }, 0, 0),
                (None, Some(denial)) => {
                    let reason = denial.to_string();
                    assert!(reason.ends_with(" cause=untrusted_owner_root"), "{reason}");
                    (Verdict::Deny { reason }, 0, 0)
                }
                (None, None) => (Verdict::Permit, 3, 1),
            };
            assert_eq!(ruling.verdict, expected);
            assert_eq!((seen.quotas, seen.anchors), ([rows, rows], anchors));
        }
    }
}

#[test]
fn an_early_denial_of_a_profiled_chain_keeps_the_existing_reason_precedence() {
    for (shape, (chain, reason)) in shapes().into_iter().enumerate() {
        let (none, request) = (RevocationSnapshot::new(), request());
        let seen = observe(|ledger| {
            let fallback = FALLBACK.to_string();
            let denied = ledger.record_denial_with_revocations(
                &chain,
                &key(4),
                &request,
                &none,
                NOW,
                fallback,
            );
            denied.unwrap()
        });
        // The chain that pins every hop is sound, so nothing outranks the caller's reason.
        let expected = reason
            .filter(|_| shape > 1)
            .unwrap_or_else(|| FALLBACK.to_string());
        let (reason, receipt) = seen.outcome;
        assert_eq!(reason, expected, "shape {shape}");
        assert_eq!(receipt.verdict, Verdict::Deny { reason });
        assert_eq!(receipt.chain_ids.len(), 3);
        assert_eq!(seen.receipts, [receipt]);
        assert_eq!((seen.quotas, seen.anchors), ([0, 0], 0));
    }
}

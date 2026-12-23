//! Ledger decisions on chains that pin a profile this ledger has no definition for (HF-201).

use std::cell::Cell;
use std::fmt::Debug;
use std::path::Path;
use std::rc::Rc;

use handfest_core::ast::{Decimal, KeyId, MandateId, Scalar};
use handfest_core::base64::encode_standard;
use handfest_core::cnl::parse_mandate;
use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::{
    ActionRequest, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
    VerifiedRevocation,
};
use handfest_core::profile::{ProfileDigest, ProfileRef};
use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_core::{AssuranceLevel, Verdict};
use handfest_ledger::{
    AnchoredLedger, AtomicEvalRequest, CheckpointWitness, LedgerCheckpoint, LedgerError,
    RecordedDecision, RevocationAuthError, RevocationAuthenticator, SqliteLedger,
    TrustPolicyLedger, WitnessError, WitnessPolicy, WitnessProof,
};
use rusqlite::Connection;
use serde_json::json;

#[path = "support/unverified_stand_in.rs"]
mod unverified_stand_in;
use unverified_stand_in::UnverifiedStandIn;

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
    receipts: Vec<RecordedDecision>,
    /// Rows of the call table and of the sum table.
    quotas: [i64; 2],
    anchors: usize,
}

/// Signature text of a genuine row. [`Marked`] refuses every other text.
const GENUINE: &str = "00";

/// Accepts exactly the rows whose signature text is [`GENUINE`]. It verifies no signature.
struct Marked;

impl RevocationAuthenticator for Marked {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        if signature_hex != GENUINE {
            return Err(RevocationAuthError::Refused("not genuine".into()));
        }
        UnverifiedStandIn.authenticate_revocation(fields, signature_hex)
    }
}

/// Runs `act` on a fresh plain ledger and on a fresh witnessed one and requires both to agree.
fn observe<T: PartialEq + Debug>(act: impl Fn(&mut dyn TrustPolicyLedger) -> T) -> Observed<T> {
    observe_beside(None, act)
}

/// [`observe`] on ledgers that already hold `row`, a revocation and its signature text.
fn observe_beside<T: PartialEq + Debug>(
    row: Option<(&VerifiedRevocation, &str)>,
    act: impl Fn(&mut dyn TrustPolicyLedger) -> T,
) -> Observed<T> {
    let dir = tempfile::TempDir::new().unwrap();
    let [plain, witnessed] = ["plain.sqlite", "witnessed.sqlite"].map(|name| dir.path().join(name));
    let open = |path: &Path| {
        let ledger = SqliteLedger::open(path).unwrap();
        ledger.with_revocation_authenticator(Marked)
    };
    let store = |ledger: &mut dyn TrustPolicyLedger| {
        if let Some((revocation, signature)) = row {
            ledger.record_revocation(revocation, signature).unwrap();
        }
    };
    let mut ledger = open(&plain);
    store(&mut ledger);
    let outcome = act(&mut ledger);
    drop(ledger);
    let anchors = Rc::new(Cell::new(0));
    let witness = Counting(Rc::clone(&anchors));
    let mut anchored =
        AnchoredLedger::new(open(&witnessed), witness, WitnessPolicy::SyncStrict).unwrap();
    store(&mut anchored);
    // Recording the row anchors it. Only the anchors of `act` count.
    anchors.set(0);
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

fn stored(path: &Path) -> (Vec<RecordedDecision>, [i64; 2]) {
    let receipts = SqliteLedger::open(path).unwrap().list_receipts().unwrap();
    let db = Connection::open(path).unwrap();
    let count = |table: &str| {
        let sql = format!("SELECT count(*) FROM {table}");
        db.query_row(&sql, [], |row| row.get(0)).unwrap()
    };
    (receipts, ["quota_calls", "quota_sums"].map(count))
}

/// The code that `reason` has in a version 2 receipt.
fn code(reason: &str) -> RefusalCode {
    if reason == "profile_context_required" {
        return RefusalCode::ProfileContextRequired;
    }
    assert!(reason.contains(": attenuation check failed: "), "{reason}");
    RefusalCode::Attenuation
}

/// Requires `receipt` to be the only record, with the ruling and the reason of `verdict` and
/// charges only on a permit.
fn assert_recorded(
    stored: &[RecordedDecision],
    receipt: &ReceiptV2,
    verdict: &Verdict,
    code: Option<RefusalCode>,
) {
    let [only] = stored else {
        panic!("one record, got {stored:?}");
    };
    assert_eq!(only.receipt().as_v2(), Some(receipt));
    assert_eq!(receipt.chain_ids().len(), 3);
    let (ruled, reason, charged) = match verdict {
        Verdict::Permit => (VerdictV2::Permit, None, 3),
        Verdict::Deny { reason } => (VerdictV2::Deny(code.unwrap()), Some(reason.as_str()), 0),
    };
    assert_eq!(receipt.verdict(), ruled);
    assert_eq!(only.reason(), reason);
    assert_eq!(receipt.charges().len(), charged);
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
            assert_recorded(
                &seen.receipts,
                &receipt,
                &verdict,
                reason.as_deref().map(code),
            );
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
            let refusal = match &reason {
                Some(reason) => Some(code(reason)),
                None => ruling.denial.as_ref().map(|_| RefusalCode::TrustPolicy),
            };
            assert_recorded(&seen.receipts, &ruling.receipt, &ruling.verdict, refusal);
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
        let denied = Verdict::Deny { reason };
        assert_recorded(
            &seen.receipts,
            &receipt,
            &denied,
            Some(RefusalCode::PreGate),
        );
        assert_eq!((seen.quotas, seen.anchors), ([0, 0], 0));
    }
}

/// A revocation of `target` by the issuer of every root, in force at [`NOW`].
fn revocation(chain: &[VerifiedMandate], target: MandateId) -> VerifiedRevocation {
    let root = &chain[0];
    let by = root.ast.from().clone();
    let ast = RevocationAst::new(by, RevocationTarget::Mandate(target), NOW - 5, None).unwrap();
    VerifiedRevocation::legacy(ast, root.proof.clone())
}

/// The reason of each decision path in turn, or the error that stopped it.
type Paths = [Result<String, String>; 3];

/// An ordinary decision, one under a policy that trusts the root, and an early denial.
fn decide(ledger: &mut dyn TrustPolicyLedger, chain: &[VerifiedMandate]) -> Paths {
    let (request, facts, none) = (request(), VerifiedFacts::new(), RevocationSnapshot::new());
    let amount = Scalar::Decimal(Decimal::parse("2.5").unwrap());
    let facts = facts.with("resource.amount", amount);
    let text = |verdict| match verdict {
        Verdict::Permit => "permit".to_string(),
        Verdict::Deny { reason } => reason,
    };
    let named = |err: LedgerError| {
        let named = matches!(err, LedgerError::RevocationAuthentication { seq: 1, .. });
        assert!(named, "{err:?}");
        err.to_string()
    };
    let ordinary = ledger
        .evaluate_and_record_with_revocations(chain, &request, &facts, &none, NOW)
        .map(|(verdict, _)| text(verdict));
    let eval = AtomicEvalRequest {
        chain,
        request: &request,
        facts: &facts,
        extra_revocations: &none,
        now: NOW,
    };
    let pinned = ledger
        .evaluate_and_record_with_trust(eval, &trust(&key(1)))
        .map(|ruling| text(ruling.verdict));
    let early = ledger
        .record_denial_with_revocations(chain, &key(4), &request, &none, NOW, FALLBACK.to_string())
        .map(|(reason, _)| reason);
    [ordinary, pinned, early].map(|path| path.map_err(named))
}

#[test]
fn stored_rows_are_authenticated_before_a_profiled_chain_is_judged() {
    for (shape, (chain, reason)) in shapes().into_iter().enumerate() {
        let root = chain[0].ast.mandate_id();
        let unrelated = revocation(&chain, MandateId::sha256(b"another mandate"));
        let revoking = revocation(&chain, root);

        // A row that fails stops every path before any receipt, charge or anchor, and is named.
        let seen = observe_beside(Some((&unrelated, "01")), |l| decide(l, &chain));
        let id = unrelated.ast.revocation_id();
        let failed = format!("ledger integrity error: stored revocation {id} at seq 1 failed authentication: not genuine");
        assert_eq!(
            seen.outcome,
            [(); 3].map(|()| Err(failed.clone())),
            "shape {shape}"
        );
        assert_eq!(
            (seen.receipts, seen.quotas, seen.anchors),
            (vec![], [0, 0], 0)
        );

        // A genuine row about another grant leaves the profile's refusal as it was.
        let seen = observe_beside(Some((&unrelated, GENUINE)), |l| decide(l, &chain));
        let gate = reason.clone().unwrap_or_else(|| "permit".to_string());
        let early = reason.clone().filter(|_| shape > 1);
        let early = early.unwrap_or_else(|| FALLBACK.to_string());
        assert_eq!(
            seen.outcome,
            [Ok(gate.clone()), Ok(gate), Ok(early)],
            "shape {shape}"
        );
        assert_eq!(seen.receipts.len(), 3);
        let (rows, anchors) = if shape == 0 { (3, 2) } else { (0, 0) };
        assert_eq!((seen.quotas, seen.anchors), ([rows, rows], anchors));

        // One in force denies a sound chain first. A broken link still precedes it.
        let seen = observe_beside(Some((&revoking, GENUINE)), |l| decide(l, &chain));
        let id = revoking.ast.revocation_id();
        let expected = reason
            .filter(|_| shape > 1)
            .unwrap_or_else(|| format!("hop 0: mandate {root} revoked by {id}"));
        assert_eq!(
            seen.outcome,
            [(); 3].map(|()| Ok(expected.clone())),
            "shape {shape}"
        );
        assert_eq!((seen.quotas, seen.anchors), ([0, 0], 0));
    }
}

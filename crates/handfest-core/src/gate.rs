//! Deterministic chain evaluator and hash-chained `DecisionReceipt` / `ReceiptV2`.

mod evaluation;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use sha2::{Digest, Sha256};

use crate::ast::{
    is_valid_timestamp, AstError, Decimal, HandfestAst, KeyId, MandateId, Predicate, Scalar,
};
pub use crate::gate_errors::{ChainStructureError, ProofShapeError, RuntimeChainError};
use crate::gate_format::{format_action, format_resource, hash_str};
use crate::profile::{ProfileFacts, ProfileRefusal, ResolvedProfiledChain};
use crate::receipt::codec::{seal_receipt_v2, ChargeAccumulator, SealInput, SealOutcome};
use crate::receipt::evidence::EvidenceRecorder;
use crate::receipt::{EvaluatedRefusalCode, ReceiptError, ReceiptField, ReceiptV2};
pub use crate::revocation::{
    check_chain_revocations, DenyReason, RevocationProofError, RevocationSnapshot,
    VerifiedRevocation,
};
use crate::trust::GateInputs;
use crate::{ActorKind, AssuranceLevel, Verdict};

pub(crate) use evaluation::first_profiled_hop;
use evaluation::{evaluate_decision, evaluate_profiled, EvalContext, LegacySink, V2Sink};

/// Intrinsic field whose only value is the explicit trusted evaluation time.
pub(crate) const CONTEXT_TIME: &str = "context.time";

/// Normalized cryptographic / regulatory verification proof supplied by an external trust anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAnchorProof {
    pub anchor_id: String,
    pub assurance: AssuranceLevel,
    pub signer_key: KeyId,
    pub actor_kind: ActorKind,
    pub valid_from: i64,
    pub valid_until: i64,
}

/// A mandate paired with its verified trust-anchor signature proof.
#[derive(Clone)]
pub struct VerifiedMandate {
    pub ast: HandfestAst,
    pub proof: VerifiedAnchorProof,
    pub(crate) evidence: Option<crate::evidence::MandateEvidenceAttachment>,
}

/// Concrete action request submitted to the deterministic gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRequest {
    pub actor_key: KeyId,
    pub action: String,
    pub resource_kind: String,
    pub resource_id: String,
}

/// Gate-verified runtime facts (never supplied by an untrusted agent/model).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedFacts(pub BTreeMap<String, Scalar>);

impl VerifiedFacts {
    /// Creates an empty fact map.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Inserts a verified fact.
    pub fn insert(&mut self, key: impl Into<String>, value: Scalar) -> Option<Scalar> {
        self.0.insert(key.into(), value)
    }

    /// Builder-style fact insertion.
    #[must_use]
    pub fn with(mut self, key: impl Into<String>, value: Scalar) -> Self {
        self.insert(key, value);
        self
    }

    /// Looks up a verified fact by field path.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Scalar> {
        self.0.get(key)
    }
}

impl From<BTreeMap<String, Scalar>> for VerifiedFacts {
    fn from(map: BTreeMap<String, Scalar>) -> Self {
        Self(map)
    }
}

/// Prior quota consumption recorded for a single mandate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MandateUsage {
    pub calls: u64,
    pub sums: BTreeMap<(String, String), Decimal>,
}

/// Chain-wide snapshot of prior quota consumption indexed by `MandateId`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuotaSnapshot {
    pub per_mandate: BTreeMap<MandateId, MandateUsage>,
}

impl QuotaSnapshot {
    /// Creates an empty usage snapshot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            per_mandate: BTreeMap::new(),
        }
    }

    /// Records prior call count for `mandate_id`.
    pub fn set_calls(&mut self, mandate_id: MandateId, calls: u64) {
        self.per_mandate.entry(mandate_id).or_default().calls = calls;
    }

    /// Records prior sum consumption for `(mandate_id, unit, field)`.
    pub fn set_sum(
        &mut self,
        mandate_id: MandateId,
        unit: impl Into<String>,
        field: impl Into<String>,
        amount: Decimal,
    ) {
        self.per_mandate
            .entry(mandate_id)
            .or_default()
            .sums
            .insert((unit.into(), field.into()), amount);
    }

    /// Returns prior calls consumed under `mandate_id`.
    #[must_use]
    pub fn calls_for(&self, mandate_id: &MandateId) -> u64 {
        self.per_mandate
            .get(mandate_id)
            .map_or(0, |usage| usage.calls)
    }

    /// Returns prior sum consumed under `(mandate_id, unit, field)`.
    #[must_use]
    pub fn sum_for(&self, mandate_id: &MandateId, unit: &str, field: &str) -> Decimal {
        self.per_mandate
            .get(mandate_id)
            .and_then(|usage| usage.sums.get(&(unit.to_string(), field.to_string())))
            .copied()
            .unwrap_or(Decimal::ZERO)
    }
}

/// Deterministic, hash-chained audit receipt emitted for every `Permit` or `Deny` ruling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionReceipt {
    pub chain_ids: Vec<MandateId>,
    pub actor_key: KeyId,
    pub action: String,
    pub resource: String,
    pub timestamp: i64,
    pub verdict: Verdict,
    pub receipt_hash: MandateId,
    pub prev_receipt_hash: Option<MandateId>,
}

impl DecisionReceipt {
    /// Recomputes the canonical SHA-256 hash over all receipt fields and `prev_receipt_hash`.
    #[must_use]
    pub fn compute_hash(&self) -> MandateId {
        let mut hasher = Sha256::new();
        hasher.update(b"HANDFEST-RECEIPT-v1\0");

        match self.prev_receipt_hash {
            None => hasher.update([0u8]),
            Some(prev) => {
                hasher.update([1u8]);
                hasher.update(prev.as_bytes());
            }
        }

        hasher.update((self.chain_ids.len() as u64).to_be_bytes());
        for id in &self.chain_ids {
            hasher.update(id.as_bytes());
        }

        hash_str(&mut hasher, self.actor_key.scheme());
        hash_str(&mut hasher, self.actor_key.value());
        hash_str(&mut hasher, &self.action);
        hash_str(&mut hasher, &self.resource);
        hasher.update(self.timestamp.to_be_bytes());

        match &self.verdict {
            Verdict::Permit => hasher.update([0u8]),
            Verdict::Deny { reason } => {
                hasher.update([1u8]);
                hash_str(&mut hasher, reason);
            }
        }

        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        MandateId(out)
    }

    /// Returns true if `self.receipt_hash` matches `self.compute_hash()`.
    #[must_use]
    pub fn verify_hash(&self) -> bool {
        self.receipt_hash == self.compute_hash()
    }
}

/// Deterministically evaluates a full delegation chain against a concrete request, verified facts,
/// prior chain-wide quota usage, and explicit UTC timestamp `now` (with an empty revocation snapshot).
///
/// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
/// [`TrustBinding::authorize`](crate::trust::TrustBinding::authorize) rules under an operator policy.
#[must_use]
pub fn authorize(
    chain: &[VerifiedMandate],
    request: &ActionRequest,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    now: i64,
    prev_receipt_hash: Option<MandateId>,
) -> (Verdict, DecisionReceipt) {
    authorize_with_revocations(
        chain,
        request,
        facts,
        usage,
        &RevocationSnapshot::new(),
        now,
        prev_receipt_hash,
    )
}

/// Deterministically evaluates a full delegation chain against a concrete request, verified facts,
/// prior chain-wide quota usage, verified revocations, and explicit UTC timestamp `now`.
///
/// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
/// [`TrustBinding::authorize`](crate::trust::TrustBinding::authorize) rules under an operator policy.
#[must_use]
pub fn authorize_with_revocations(
    chain: &[VerifiedMandate],
    request: &ActionRequest,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    revocations: &RevocationSnapshot,
    now: i64,
    prev_receipt_hash: Option<MandateId>,
) -> (Verdict, DecisionReceipt) {
    let ctx = EvalContext {
        request,
        facts,
        usage,
        revocations,
        now,
    };
    let mut collector = LegacySink;
    let (chain_ids, outcome) = evaluate_decision(chain, &ctx, &mut collector);

    let verdict = match outcome {
        Ok(()) => Verdict::Permit,
        Err(reason) => Verdict::Deny { reason },
    };

    let receipt = build_receipt(
        chain_ids,
        request.actor_key.clone(),
        &request.action,
        (&request.resource_kind, &request.resource_id),
        now,
        verdict.clone(),
        prev_receipt_hash,
    );

    (verdict, receipt)
}

/// Deterministically evaluates a full delegation chain and returns a sealed v2 decision receipt
/// with exact quota charge and evaluated-evidence commitments (using an empty revocation snapshot).
///
/// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
/// [`TrustBinding::authorize`](crate::trust::TrustBinding::authorize) rules under an operator policy.
#[must_use]
pub fn authorize_v2(
    chain: &[VerifiedMandate],
    request: &ActionRequest,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    now: i64,
    prev_receipt_hash: Option<MandateId>,
) -> ReceiptV2 {
    authorize_v2_with_revocations(
        chain,
        request,
        facts,
        usage,
        &RevocationSnapshot::new(),
        now,
        prev_receipt_hash,
    )
}

/// Deterministically evaluates a full delegation chain with verified revocations and returns a
/// sealed v2 decision receipt committing exact quota deltas and one aggregate evidence digest.
///
/// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
/// [`TrustBinding::authorize`](crate::trust::TrustBinding::authorize) rules under an operator policy.
#[must_use]
pub fn authorize_v2_with_revocations(
    chain: &[VerifiedMandate],
    request: &ActionRequest,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    revocations: &RevocationSnapshot,
    now: i64,
    prev_receipt_hash: Option<MandateId>,
) -> ReceiptV2 {
    authorize_v2_with_reason(
        chain,
        request,
        facts,
        usage,
        revocations,
        now,
        prev_receipt_hash,
    )
    .1
}

/// Runs the evaluation of [`authorize_v2_with_revocations`] once and returns its receipt together
/// with the verdict, whose denial reason the receipt itself does not carry.
///
/// The verdict and reason equal those of [`authorize_with_revocations`] for the same inputs.
///
/// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
/// [`TrustBinding::authorize`](crate::trust::TrustBinding::authorize) rules under an operator policy.
#[must_use]
pub fn authorize_v2_with_reason(
    chain: &[VerifiedMandate],
    request: &ActionRequest,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    revocations: &RevocationSnapshot,
    now: i64,
    prev_receipt_hash: Option<MandateId>,
) -> (Verdict, ReceiptV2) {
    let inputs = GateInputs {
        chain,
        request,
        facts,
        usage,
        revocations,
        now,
        prev_receipt_hash,
    };
    let (verdict, receipt, _) = authorize_v2_admitting(inputs, || Ok::<(), Infallible>(()));
    (verdict, receipt)
}

/// Runs the gate once, then `admit` on its permit, and seals what the two ruled together.
///
/// `admit` can only turn the permit into a denial: that one has the code
/// [`crate::receipt::RefusalCode::TrustPolicy`], no charges, the evidence digest of the gate's own
/// evaluation, and the refusal's text as its reason.
pub(crate) fn authorize_v2_admitting<R: fmt::Display>(
    inputs: GateInputs<'_>,
    admit: impl FnOnce() -> Result<(), R>,
) -> (Verdict, ReceiptV2, Option<R>) {
    let request = inputs.request;
    let ctx = EvalContext {
        request,
        facts: inputs.facts,
        usage: inputs.usage,
        revocations: inputs.revocations,
        now: inputs.now,
    };
    let mut evidence = EvidenceRecorder::new();
    let mut charges = ChargeAccumulator::new();
    let mut collector = V2Sink {
        evidence: &mut evidence,
        charges: &mut charges,
    };

    let (chain_ids, outcome) = evaluate_decision(inputs.chain, &ctx, &mut collector);
    let evidence = evidence.seal();

    let mut refusal = None;
    let outcome = outcome.and_then(|()| {
        admit().map_err(|refused| {
            let reason = refused.to_string();
            refusal = Some(refused);
            (EvaluatedRefusalCode::TrustPolicy, reason)
        })
    });
    let (verdict, outcome) = match outcome {
        Ok(()) => {
            let charges = charges.finalize_permit(&chain_ids);
            let outcome = SealOutcome::EvaluatedPermit { charges, evidence };
            (Verdict::Permit, outcome)
        }
        Err((code, reason)) => {
            let outcome = SealOutcome::EvaluatedDenial { code, evidence };
            (Verdict::Deny { reason }, outcome)
        }
    };

    let receipt = seal_receipt_v2(SealInput {
        prev_receipt_hash: inputs.prev_receipt_hash,
        chain_ids,
        actor_key: request.actor_key.clone(),
        action: request.action.clone(),
        resource_kind: request.resource_kind.clone(),
        resource_id: request.resource_id.clone(),
        timestamp: inputs.now,
        outcome,
    });
    (verdict, receipt, refusal)
}

/// Refuses a receipt timestamp outside the RFC 3339 range, before any pre-gate receipt is built.
pub fn check_receipt_timestamp(timestamp: i64) -> Result<(), AstError> {
    if !is_valid_timestamp(timestamp) {
        return Err(AstError::InvalidTimestamp(format!(
            "timestamp {timestamp} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
        )));
    }
    Ok(())
}

/// Profile-aware decision: the ordinary receipt plus typed detail for profile-level refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfiledDecision {
    /// Receipt in the existing format. A profile-level denial's reason is exactly its code.
    pub receipt: DecisionReceipt,
    /// Present only when the vocabulary, an observation or a signed grant term refused the
    /// request. Runtime, revocation and request syntax denials keep their ordinary reason.
    pub refusal: Option<ProfileRefusal>,
}

/// Deterministically evaluates a profile-bound chain against its pinned vocabulary.
///
/// Runtime proof, actor and revocation checks run first, then request syntax, the concrete
/// request's vocabulary, every required observation, and finally each signed grant in root-first
/// order. Without a resolved chain, [`authorize_with_revocations`] and
/// [`authorize_v2_with_revocations`] deny profiled mandates.
#[must_use]
pub fn authorize_profiled(
    resolved: &ResolvedProfiledChain<'_>,
    request: &ActionRequest,
    facts: &ProfileFacts,
    usage: &QuotaSnapshot,
    revocations: &RevocationSnapshot,
    now: i64,
    prev_receipt_hash: Option<MandateId>,
) -> ProfiledDecision {
    let ctx = EvalContext {
        request,
        facts: &VerifiedFacts::new(),
        usage,
        revocations,
        now,
    };
    let (verdict, refusal) = match evaluate_profiled(resolved, &ctx, facts) {
        Ok(()) => (Verdict::Permit, None),
        Err(denial) => (
            Verdict::Deny {
                reason: denial.reason,
            },
            denial.refusal,
        ),
    };
    let receipt = build_receipt(
        resolved.chain_ids().to_vec(),
        request.actor_key.clone(),
        &request.action,
        (&request.resource_kind, &request.resource_id),
        now,
        verdict,
        prev_receipt_hash,
    );
    ProfiledDecision { receipt, refusal }
}

/// Builds a hash-chained denial [`DecisionReceipt`] for pre-gate refusals using the exact same
/// canonical formatting and SHA-256 hash function as [`authorize`].
#[expect(
    clippy::too_many_arguments,
    reason = "public signature specified for pre-gate denial receipt construction"
)]
pub fn build_denial_receipt(
    chain_ids: Vec<MandateId>,
    actor_key: KeyId,
    action: String,
    resource_kind: String,
    resource_id: String,
    timestamp: i64,
    reason: String,
    prev_receipt_hash: Option<MandateId>,
) -> Result<DecisionReceipt, AstError> {
    check_receipt_timestamp(timestamp)?;
    Ok(build_receipt(
        chain_ids,
        actor_key,
        &action,
        (&resource_kind, &resource_id),
        timestamp,
        Verdict::Deny { reason },
        prev_receipt_hash,
    ))
}

/// Builds a sealed v2 pre-gate denial receipt with fixed
/// [`crate::receipt::RefusalCode::PreGate`], empty charge set, and
/// [`crate::receipt::EvidenceState::NotEvaluated`].
///
/// Rejects out-of-range timestamps with [`ReceiptError::InvalidReceiptField`] (`Timestamp`).
pub fn build_denial_receipt_v2(
    chain_ids: Vec<MandateId>,
    request: &ActionRequest,
    timestamp: i64,
    prev_receipt_hash: Option<MandateId>,
) -> Result<ReceiptV2, ReceiptError> {
    if !is_valid_timestamp(timestamp) {
        return Err(ReceiptError::InvalidReceiptField(ReceiptField::Timestamp));
    }
    Ok(seal_receipt_v2(SealInput {
        prev_receipt_hash,
        chain_ids,
        actor_key: request.actor_key.clone(),
        action: request.action.clone(),
        resource_kind: request.resource_kind.clone(),
        resource_id: request.resource_id.clone(),
        timestamp,
        outcome: SealOutcome::PreGateDenial,
    }))
}

fn build_receipt(
    chain_ids: Vec<MandateId>,
    actor_key: KeyId,
    action: &str,
    resource: (&str, &str),
    timestamp: i64,
    verdict: Verdict,
    prev_receipt_hash: Option<MandateId>,
) -> DecisionReceipt {
    let mut receipt = DecisionReceipt {
        chain_ids,
        actor_key,
        action: format_action(action),
        resource: format_resource(resource.0, resource.1),
        timestamp,
        verdict,
        receipt_hash: MandateId([0u8; 32]),
        prev_receipt_hash,
    };
    receipt.receipt_hash = receipt.compute_hash();
    receipt
}

/// Verifies static structural invariants of a mandate chain: non-empty chain, root absence of
/// `PARENT`, valid canonical ASTs (returning per-hop [`MandateId`]s), and monotonic lattice
/// attenuation (`subsumes`) across every adjacent hop.
pub fn verify_chain_structure(
    chain: &[VerifiedMandate],
) -> Result<Vec<MandateId>, ChainStructureError> {
    evaluation::verify_chain_structure(chain)
}

/// Verifies the same invariants as [`verify_chain_structure`] on unsigned drafts. Proves nothing
/// about signatures.
pub fn verify_draft_chain_structure(
    drafts: &[HandfestAst],
) -> Result<Vec<MandateId>, ChainStructureError> {
    evaluation::verify_structure(&drafts.iter().collect::<Vec<_>>())
}

/// Verifies chain structure for a consumer without trusted profile context.
///
/// After every structural check, refuses the first hop that pins a profile.
pub fn verify_legacy_chain_structure(
    chain: &[VerifiedMandate],
) -> Result<Vec<MandateId>, ChainStructureError> {
    let chain_ids = verify_chain_structure(chain)?;
    match first_profiled_hop(chain) {
        Some(hop) => Err(ChainStructureError::ProfileContextRequired { hop }),
        None => Ok(chain_ids),
    }
}

/// Verifies runtime chain validity at `now` for `actor_key` in canonical evaluation order:
/// AST validity, non-empty chain, valid RFC 3339 `now`, root `PARENT` absence, per-hop anchor
/// proof bindings/timestamp bounds/validity windows, monotonic attenuation, and leaf `TO` key.
pub fn verify_chain_runtime(
    chain: &[VerifiedMandate],
    actor_key: &KeyId,
    now: i64,
) -> Result<(), RuntimeChainError> {
    evaluation::verify_chain_runtime(chain, actor_key, now)
}

/// Validates shared anchor proof shape invariants: non-empty control-free `anchor_id`,
/// RFC 3339 4-digit-year bounds for `valid_from`/`valid_until`, and `valid_from <= valid_until`.
pub fn validate_proof_shape(
    anchor_id: &str,
    valid_from: i64,
    valid_until: i64,
) -> Result<(), ProofShapeError> {
    evaluation::validate_proof_shape(anchor_id, valid_from, valid_until)
}

/// Evaluates `pred` when its field is `context.time` or present in `facts`, returning `None` if
/// the referenced fact is not yet known (e.g. dynamic call-time arguments during tool discovery).
#[must_use]
pub fn evaluate_predicate_if_known(
    pred: &Predicate,
    facts: &VerifiedFacts,
    now: i64,
) -> Option<bool> {
    evaluation::evaluate_predicate_if_known(pred, facts, now)
}

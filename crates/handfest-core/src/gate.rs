//! Deterministic chain evaluator and hash-chained `DecisionReceipt`.

mod evaluation;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::ast::{
    is_valid_quoted_str, is_valid_timestamp, AstError, Decimal, HandfestAst, KeyId, MandateId,
    Predicate, Scalar,
};
use crate::gate_errors::ProofMetaError;
pub use crate::gate_errors::{ChainStructureError, ProofShapeError, RuntimeChainError};
use crate::gate_format::{format_action, format_resource, hash_str};
use crate::lattice::{subsumes_with_parent_id, NarrowError};
use crate::profile::{
    check_request, ProfileFacts, ProfileRefusal, ResolvedProfiledChain, PROFILE_CONTEXT_REQUIRED,
};
pub use crate::revocation::{
    check_chain_revocations, DenyReason, RevocationProofError, RevocationSnapshot,
    VerifiedRevocation,
};
use crate::{ActorKind, AssuranceLevel, Verdict};

use evaluation::{check_request_syntax, evaluate_policy, evaluate_predicate};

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMandate {
    pub ast: HandfestAst,
    pub proof: VerifiedAnchorProof,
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
    let mut chain_ids: Vec<MandateId> = Vec::with_capacity(chain.len());
    let mut ast_error: Option<String> = None;

    for (i, vm) in chain.iter().enumerate() {
        let mid = match vm.ast.try_mandate_id() {
            Ok(id) => id,
            Err(err) => {
                ast_error = Some(format!("hop {i}: invalid mandate AST: {err}"));
                break;
            }
        };
        chain_ids.push(mid);
    }

    let verdict = match ast_error {
        Some(reason) => Verdict::Deny { reason },
        None => match evaluate_chain(chain, &chain_ids, request, facts, usage, revocations, now) {
            Ok(()) => Verdict::Permit,
            Err(reason) => Verdict::Deny { reason },
        },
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
    if !is_valid_timestamp(timestamp) {
        return Err(AstError::InvalidTimestamp(format!(
            "timestamp {timestamp} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
        )));
    }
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
    verify_structure(&asts(chain))
}

/// Verifies the same invariants as [`verify_chain_structure`] on unsigned drafts. Proves nothing
/// about signatures.
pub fn verify_draft_chain_structure(
    drafts: &[HandfestAst],
) -> Result<Vec<MandateId>, ChainStructureError> {
    verify_structure(&drafts.iter().collect::<Vec<_>>())
}

/// Verifies chain structure for a consumer without trusted profile context.
///
/// After every structural check, refuses the first hop that pins a profile.
pub fn verify_legacy_chain_structure(
    chain: &[VerifiedMandate],
) -> Result<Vec<MandateId>, ChainStructureError> {
    let chain_ids = verify_chain_structure(chain)?;
    match chain.iter().position(|vm| vm.ast.profile().is_some()) {
        Some(hop) => Err(ChainStructureError::ProfileContextRequired { hop }),
        None => Ok(chain_ids),
    }
}

fn asts(chain: &[VerifiedMandate]) -> Vec<&HandfestAst> {
    chain.iter().map(|vm| &vm.ast).collect()
}

fn verify_structure(chain: &[&HandfestAst]) -> Result<Vec<MandateId>, ChainStructureError> {
    let Some(root) = chain.first() else {
        return Err(ChainStructureError::EmptyChain);
    };
    if root.parent().is_some() {
        return Err(ChainStructureError::RootHasParent);
    }
    let mut chain_ids = Vec::with_capacity(chain.len());
    for (hop, ast) in chain.iter().enumerate() {
        let mid = ast
            .try_mandate_id()
            .map_err(|source| ChainStructureError::InvalidMandateAst { hop, source })?;
        chain_ids.push(mid);
    }
    verify_attenuation_with_ids(chain, Some(&chain_ids))?;
    Ok(chain_ids)
}

/// Verifies runtime chain validity at `now` for `actor_key` in canonical evaluation order:
/// AST validity, non-empty chain, valid RFC 3339 `now`, root `PARENT` absence, per-hop anchor
/// proof bindings/timestamp bounds/validity windows, monotonic attenuation, and leaf `TO` key.
pub fn verify_chain_runtime(
    chain: &[VerifiedMandate],
    actor_key: &KeyId,
    now: i64,
) -> Result<(), RuntimeChainError> {
    for (hop, vm) in chain.iter().enumerate() {
        vm.ast
            .validate()
            .map_err(|source| ChainStructureError::InvalidMandateAst { hop, source })?;
    }
    verify_chain_runtime_prevalidated(chain, None, actor_key, now)
}

fn verify_chain_runtime_prevalidated(
    chain: &[VerifiedMandate],
    chain_ids: Option<&[MandateId]>,
    actor_key: &KeyId,
    now: i64,
) -> Result<(), RuntimeChainError> {
    if chain.is_empty() {
        return Err(ChainStructureError::EmptyChain.into());
    }
    if !is_valid_timestamp(now) {
        return Err(RuntimeChainError::InvalidTimestamp { timestamp: now });
    }
    if chain[0].ast.parent().is_some() {
        return Err(ChainStructureError::RootHasParent.into());
    }

    verify_proofs(chain, now)?;
    verify_attenuation_with_ids(&asts(chain), chain_ids)?;

    let leaf = &chain[chain.len() - 1];
    if leaf.ast.to().key() != actor_key {
        return Err(RuntimeChainError::ActorKeyMismatch {
            expected: leaf.ast.to().key().clone(),
            actual: actor_key.clone(),
        });
    }
    Ok(())
}

/// Checks every condition that precedes the request itself: proofs, attenuation, acting key and
/// active revocations.
fn check_runtime_and_revocations(
    chain: &[VerifiedMandate],
    chain_ids: &[MandateId],
    actor_key: &KeyId,
    revocations: &RevocationSnapshot,
    now: i64,
) -> Result<(), String> {
    verify_chain_runtime_prevalidated(chain, Some(chain_ids), actor_key, now)
        .map_err(|err| err.to_string())?;
    crate::revocation::check_chain_revocations_with_ids(chain, chain_ids, revocations, now)
        .map_err(|deny| deny.to_string())
}

fn evaluate_chain(
    chain: &[VerifiedMandate],
    chain_ids: &[MandateId],
    request: &ActionRequest,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    revocations: &RevocationSnapshot,
    now: i64,
) -> Result<(), String> {
    check_runtime_and_revocations(chain, chain_ids, &request.actor_key, revocations, now)?;
    if chain.iter().any(|vm| vm.ast.profile().is_some()) {
        return Err(PROFILE_CONTEXT_REQUIRED.to_string());
    }
    check_request_syntax(request)?;
    evaluate_policy(chain, chain_ids, request, facts, usage, now).map_err(|denial| denial.message)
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
/// order. Without a resolved chain, [`authorize_with_revocations`] denies profiled mandates.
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
    let (chain, chain_ids) = (resolved.chain(), resolved.chain_ids());
    let precondition =
        check_runtime_and_revocations(chain, chain_ids, &request.actor_key, revocations, now)
            .and_then(|()| check_request_syntax(request));
    let (verdict, refusal) = match precondition {
        Err(reason) => (Verdict::Deny { reason }, None),
        Ok(()) => match evaluate_profiled(resolved, request, facts, usage, now) {
            Ok(()) => (Verdict::Permit, None),
            Err(refusal) => (
                Verdict::Deny {
                    reason: refusal.to_string(),
                },
                Some(refusal),
            ),
        },
    };
    let receipt = build_receipt(
        chain_ids.to_vec(),
        request.actor_key.clone(),
        &request.action,
        (&request.resource_kind, &request.resource_id),
        now,
        verdict,
        prev_receipt_hash,
    );
    ProfiledDecision { receipt, refusal }
}

fn evaluate_profiled(
    resolved: &ResolvedProfiledChain<'_>,
    request: &ActionRequest,
    facts: &ProfileFacts,
    usage: &QuotaSnapshot,
    now: i64,
) -> Result<(), ProfileRefusal> {
    let facts = check_request(resolved, request, facts)?;
    evaluate_policy(
        resolved.chain(),
        resolved.chain_ids(),
        request,
        &facts,
        usage,
        now,
    )
    .map_err(|denial| denial.refusal)
}

fn validate_proof_meta(
    anchor_id: &str,
    valid_from: i64,
    valid_until: i64,
) -> Result<(), ProofMetaError> {
    if anchor_id.is_empty() {
        return Err(ProofMetaError::EmptyAnchorId);
    }
    if !is_valid_quoted_str(anchor_id) {
        return Err(ProofMetaError::InvalidAnchorIdChars);
    }
    if !is_valid_timestamp(valid_from) {
        return Err(ProofMetaError::TimestampOutOfRange(valid_from));
    }
    if !is_valid_timestamp(valid_until) {
        return Err(ProofMetaError::TimestampOutOfRange(valid_until));
    }
    Ok(())
}

/// Validates shared anchor proof shape invariants: non-empty control-free `anchor_id`,
/// RFC 3339 4-digit-year bounds for `valid_from`/`valid_until`, and `valid_from <= valid_until`.
pub fn validate_proof_shape(
    anchor_id: &str,
    valid_from: i64,
    valid_until: i64,
) -> Result<(), ProofShapeError> {
    validate_proof_meta(anchor_id, valid_from, valid_until)?;
    if valid_from > valid_until {
        return Err(ProofShapeError::InvertedValidityWindow {
            valid_from,
            valid_until,
        });
    }
    Ok(())
}

fn verify_proofs(chain: &[VerifiedMandate], now: i64) -> Result<(), RuntimeChainError> {
    for (i, vm) in chain.iter().enumerate() {
        if &vm.proof.signer_key != vm.ast.from().key() {
            return Err(RuntimeChainError::ProofSignerMismatch {
                hop: i,
                proof_key: vm.proof.signer_key.clone(),
                mandate_key: vm.ast.from().key().clone(),
            });
        }
        if vm.proof.actor_kind != vm.ast.from().kind() {
            return Err(RuntimeChainError::ProofActorKindMismatch {
                hop: i,
                proof_kind: vm.proof.actor_kind,
                mandate_kind: vm.ast.from().kind(),
            });
        }
        if vm.proof.valid_from >= vm.proof.valid_until {
            return Err(RuntimeChainError::InvalidProofValidityWindow {
                hop: i,
                valid_from: vm.proof.valid_from,
                valid_until: vm.proof.valid_until,
            });
        }
        validate_proof_meta(
            &vm.proof.anchor_id,
            vm.proof.valid_from,
            vm.proof.valid_until,
        )
        .map_err(|err| match err {
            ProofMetaError::EmptyAnchorId | ProofMetaError::InvalidAnchorIdChars => {
                RuntimeChainError::InvalidAnchorId { hop: i }
            }
            ProofMetaError::TimestampOutOfRange(_) => RuntimeChainError::ProofTimestampOutOfRange {
                hop: i,
                valid_from: vm.proof.valid_from,
                valid_until: vm.proof.valid_until,
            },
        })?;
        if now < vm.proof.valid_from || now >= vm.proof.valid_until {
            return Err(RuntimeChainError::OutsideProofValidityWindow {
                hop: i,
                now,
                valid_from: vm.proof.valid_from,
                valid_until: vm.proof.valid_until,
            });
        }
    }
    Ok(())
}

fn verify_attenuation_with_ids(
    chain: &[&HandfestAst],
    chain_ids: Option<&[MandateId]>,
) -> Result<(), ChainStructureError> {
    for i in 0..chain.len().saturating_sub(1) {
        let parent_id = match chain_ids {
            Some(ids) => ids[i],
            None => chain[i]
                .try_mandate_id()
                .map_err(|source| ChainStructureError::InvalidMandateAst { hop: i, source })?,
        };
        if let Err(err) = subsumes_with_parent_id(chain[i], parent_id, chain[i + 1]) {
            return Err(match err {
                NarrowError::HopOverflow {
                    parent_max_hops,
                    child_max_hops,
                } => ChainStructureError::MaxHopsExceeded {
                    hop: i,
                    parent_max_hops,
                    child_max_hops,
                },
                source => ChainStructureError::AttenuationFailed {
                    hop: i,
                    source: Box::new(source),
                },
            });
        }
    }
    Ok(())
}

/// Evaluates `pred` when its field is `context.time` or present in `facts`, returning `None` if
/// the referenced fact is not yet known (e.g. dynamic call-time arguments during tool discovery).
#[must_use]
pub fn evaluate_predicate_if_known(
    pred: &Predicate,
    facts: &VerifiedFacts,
    now: i64,
) -> Option<bool> {
    if pred.field_path() == CONTEXT_TIME || facts.get(pred.field_path()).is_some() {
        Some(evaluate_predicate(0, pred, facts, now).is_ok())
    } else {
        None
    }
}

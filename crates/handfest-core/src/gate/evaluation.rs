//! Shared deterministic chain/proof/mandate evaluation for the legacy v1, versioned v2 and
//! profile-aware gates.

mod predicate;
mod quota;
mod scope;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::ast::{
    is_valid_field_path, is_valid_ident, is_valid_quoted_str, is_valid_timestamp, HandfestAst,
    KeyId, MandateId,
};
use crate::gate::{ActionRequest, QuotaSnapshot, RefusalCause, VerifiedFacts, VerifiedMandate};
use crate::gate_errors::{ChainStructureError, ProofMetaError, ProofShapeError, RuntimeChainError};
use crate::gate_format::{
    format_action, write_escaped_receipt_quoted, write_escaped_receipt_token,
};
use crate::lattice::{subsumes_with_parent_id, NarrowError};
use crate::profile::{
    check_request_vocabulary, check_required_facts, ProfileFacts, ProfileRefusal,
    ProfileRefusalCode, ResolvedProfiledChain, PROFILE_CONTEXT_REQUIRED,
};
use crate::receipt::codec::ChargeAccumulator;
use crate::receipt::evidence::{EvidenceBlinding, EvidenceRecorder};
use crate::receipt::EvaluatedRefusalCode;
use crate::revocation::{
    check_chain_revocations_observed, ActiveRevocationDeny, RevocationSnapshot,
};
use crate::trust::TrustDenial;

pub(crate) use predicate::{evaluate_predicate, evaluate_predicate_if_known};
pub(crate) use quota::evaluate_quota;
pub(crate) use scope::check_profiled_scope;

pub(crate) struct EvalContext<'a> {
    pub(crate) request: &'a ActionRequest,
    pub(crate) facts: &'a VerifiedFacts,
    pub(crate) usage: &'a QuotaSnapshot,
    pub(crate) revocations: &'a RevocationSnapshot,
    pub(crate) now: i64,
}

pub(crate) trait EvalSink {
    type Failure;

    fn evidence(&mut self) -> Option<&mut EvidenceRecorder>;
    fn charges(&mut self) -> Option<&mut ChargeAccumulator>;
    fn fail(&self, code: EvaluatedRefusalCode, reason: impl FnOnce() -> String) -> Self::Failure;

    /// Reports a failed proof or an active revocation. Only profile-aware decisions keep `cause`.
    fn fail_precondition(
        &self,
        _cause: RefusalCause,
        code: EvaluatedRefusalCode,
        reason: impl FnOnce() -> String,
    ) -> Self::Failure {
        self.fail(code, reason)
    }

    /// Reports a failed signed grant term. Only profile-aware decisions publish `term`.
    fn fail_term(
        &self,
        _term: Term<'_>,
        code: EvaluatedRefusalCode,
        reason: impl FnOnce() -> String,
    ) -> Self::Failure {
        self.fail(code, reason)
    }
}

/// Position and profile-level code of one failed signed grant term.
#[derive(Clone, Copy)]
pub(crate) struct Term<'a> {
    hop: usize,
    field: Option<&'a str>,
    code: ProfileRefusalCode,
}

pub(crate) struct LegacySink;

impl EvalSink for LegacySink {
    type Failure = String;

    fn evidence(&mut self) -> Option<&mut EvidenceRecorder> {
        None
    }

    fn charges(&mut self) -> Option<&mut ChargeAccumulator> {
        None
    }

    fn fail(&self, _code: EvaluatedRefusalCode, reason: impl FnOnce() -> String) -> Self::Failure {
        reason()
    }
}

pub(crate) struct V2Sink<'a> {
    pub(crate) evidence: &'a mut EvidenceRecorder,
    pub(crate) charges: &'a mut ChargeAccumulator,
}

impl EvalSink for V2Sink<'_> {
    type Failure = (EvaluatedRefusalCode, String);

    fn evidence(&mut self) -> Option<&mut EvidenceRecorder> {
        Some(self.evidence)
    }

    fn charges(&mut self) -> Option<&mut ChargeAccumulator> {
        Some(self.charges)
    }

    fn fail(&self, code: EvaluatedRefusalCode, reason: impl FnOnce() -> String) -> Self::Failure {
        (code, reason())
    }
}

/// Denial of a profile-aware decision.
pub(crate) struct ProfiledDenial {
    pub(crate) code: EvaluatedRefusalCode,
    /// Complete version 1 reason: the ordinary text of a precondition, or exactly the refusal code.
    pub(crate) reason: String,
    pub(crate) cause: Box<RefusalCause>,
}

impl From<ProfileRefusal> for ProfiledDenial {
    fn from(refusal: ProfileRefusal) -> Self {
        Self {
            code: refusal.code.to_v2_refusal_code(),
            reason: refusal.to_string(),
            cause: Box::new(RefusalCause::Profile(refusal)),
        }
    }
}

impl From<TrustDenial> for ProfiledDenial {
    fn from(denial: TrustDenial) -> Self {
        Self {
            code: EvaluatedRefusalCode::TrustPolicy,
            reason: denial.to_string(),
            cause: Box::new(RefusalCause::Trust(denial)),
        }
    }
}

/// What a version 2 profile-aware decision records beside its outcome.
pub(crate) struct ProfiledRecording<'a> {
    pub(crate) evidence: &'a mut EvidenceRecorder,
    pub(crate) charges: &'a mut ChargeAccumulator,
    pub(crate) blinding: EvidenceBlinding,
}

/// Collector of both profile-aware decisions. A version 1 decision has no recording.
pub(crate) struct ProfiledSink<'a>(pub(crate) Option<ProfiledRecording<'a>>);

impl EvalSink for ProfiledSink<'_> {
    type Failure = ProfiledDenial;

    fn evidence(&mut self) -> Option<&mut EvidenceRecorder> {
        self.0.as_mut().map(|recording| &mut *recording.evidence)
    }

    fn charges(&mut self) -> Option<&mut ChargeAccumulator> {
        self.0.as_mut().map(|recording| &mut *recording.charges)
    }

    fn fail(&self, code: EvaluatedRefusalCode, reason: impl FnOnce() -> String) -> Self::Failure {
        // Only the check of the request's syntax reports here: every other one names its cause.
        self.fail_precondition(RefusalCause::Operation, code, reason)
    }

    fn fail_precondition(
        &self,
        cause: RefusalCause,
        code: EvaluatedRefusalCode,
        reason: impl FnOnce() -> String,
    ) -> Self::Failure {
        ProfiledDenial {
            code,
            reason: reason(),
            cause: Box::new(cause),
        }
    }

    /// Drops the legacy text, which may quote observed values.
    fn fail_term(
        &self,
        term: Term<'_>,
        _code: EvaluatedRefusalCode,
        _reason: impl FnOnce() -> String,
    ) -> Self::Failure {
        ProfileRefusal {
            code: term.code,
            hop: Some(term.hop),
            field: term.field.map(ToString::to_string),
        }
        .into()
    }
}

pub(crate) fn evaluate_decision<S: EvalSink>(
    chain: &[VerifiedMandate],
    ctx: &EvalContext<'_>,
    collector: &mut S,
) -> (Vec<MandateId>, Result<(), S::Failure>) {
    let mut chain_ids: Vec<MandateId> = Vec::with_capacity(chain.len());

    for (hop, vm) in chain.iter().enumerate() {
        let mid = match vm.ast.try_mandate_id() {
            Ok(id) => id,
            Err(err) => {
                let failure = collector.fail(EvaluatedRefusalCode::InvalidMandate, || {
                    format!("hop {hop}: invalid mandate AST: {err}")
                });
                return (chain_ids, Err(failure));
            }
        };
        if let Some(ev) = collector.evidence() {
            ev.observe_mandate_id(hop, mid);
        }
        chain_ids.push(mid);
    }

    let outcome = evaluate_chain(chain, &chain_ids, ctx, collector);
    (chain_ids, outcome)
}

/// First stage of a profile-aware decision: every check that precedes the observations. Reads
/// neither facts nor usage.
///
/// The profile digest and the blinding value enter the evidence only once the request's syntax
/// has passed.
pub(crate) fn check_before_observations(
    resolved: &ResolvedProfiledChain<'_>,
    ctx: &EvalContext<'_>,
    sink: &mut ProfiledSink<'_>,
) -> Result<(), ProfiledDenial> {
    let (chain, chain_ids) = (resolved.chain(), resolved.chain_ids());
    if let Some(evidence) = sink.evidence() {
        for (hop, id) in chain_ids.iter().enumerate() {
            evidence.observe_mandate_id(hop, *id);
        }
    }
    check_runtime_and_revocations(chain, chain_ids, ctx, sink)?;
    validate_request_fields(ctx.request, sink)?;
    if let Some(recording) = &mut sink.0 {
        let evidence = &mut recording.evidence;
        evidence.observe_profile(resolved.reference().digest());
        evidence.observe_blinding(recording.blinding);
    }
    Ok(check_request_vocabulary(resolved, ctx.request)?)
}

/// Evaluates `resolved` against its pinned vocabulary. `ctx.facts` is ignored: the policy checks
/// see only the values projected from accepted `facts`.
pub(crate) fn evaluate_profiled(
    resolved: &ResolvedProfiledChain<'_>,
    ctx: &EvalContext<'_>,
    facts: &ProfileFacts,
    sink: &mut ProfiledSink<'_>,
) -> Result<(), ProfiledDenial> {
    check_before_observations(resolved, ctx, sink)?;
    let projected = check_required_facts(resolved, ctx.request, facts, ctx.now, sink.evidence())?;
    let ctx = EvalContext {
        facts: &projected,
        ..*ctx
    };
    evaluate_policy(resolved.chain(), resolved.chain_ids(), &ctx, sink)
}

/// Evaluates a chain without trusted profile context, so any profiled hop is refused before the
/// requested action and resource, the facts or the quotas are read.
fn evaluate_chain<S: EvalSink>(
    chain: &[VerifiedMandate],
    chain_ids: &[MandateId],
    ctx: &EvalContext<'_>,
    collector: &mut S,
) -> Result<(), S::Failure> {
    check_runtime_and_revocations(chain, chain_ids, ctx, collector)?;
    if let Some(hop) = first_profiled_hop(chain) {
        let refusal = ChainStructureError::ProfileContextRequired { hop };
        return Err(collector.fail(refusal.to_v2_refusal_code(), || {
            PROFILE_CONTEXT_REQUIRED.to_string()
        }));
    }
    validate_request_fields(ctx.request, collector)?;
    evaluate_policy(chain, chain_ids, ctx, collector)
}

pub(crate) fn first_profiled_hop(chain: &[VerifiedMandate]) -> Option<usize> {
    chain.iter().position(|vm| vm.ast.profile().is_some())
}

/// Checks every condition that precedes the request itself: proofs, attenuation, acting key and
/// active revocations.
fn check_runtime_and_revocations<S: EvalSink>(
    chain: &[VerifiedMandate],
    chain_ids: &[MandateId],
    ctx: &EvalContext<'_>,
    collector: &mut S,
) -> Result<(), S::Failure> {
    if let Err(err) = verify_chain_runtime_prevalidated(
        chain,
        Some(chain_ids),
        &ctx.request.actor_key,
        ctx.now,
        collector.evidence(),
    ) {
        let (code, reason) = (err.to_v2_refusal_code(), err.to_string());
        return Err(collector.fail_precondition(RefusalCause::Proof(err), code, || reason));
    }

    if let Err(deny) = check_chain_revocations_observed(
        chain,
        chain_ids,
        ctx.revocations,
        ctx.now,
        collector.evidence(),
    ) {
        let code = match deny {
            ActiveRevocationDeny::MandateRevoked { .. } => EvaluatedRefusalCode::RevokedMandate,
            ActiveRevocationDeny::KeyRevoked { .. } => EvaluatedRefusalCode::RevokedKey,
        };
        let deny = deny.into_deny_reason();
        let reason = deny.to_string();
        return Err(collector.fail_precondition(RefusalCause::Revoked(deny), code, || reason));
    }
    Ok(())
}

/// Enforces every signed grant in root-first order and returns the first failing check.
fn evaluate_policy<S: EvalSink>(
    chain: &[VerifiedMandate],
    chain_ids: &[MandateId],
    ctx: &EvalContext<'_>,
    collector: &mut S,
) -> Result<(), S::Failure> {
    for (hop, (vm, mid)) in chain.iter().zip(chain_ids.iter()).enumerate() {
        evaluate_mandate(hop, vm, *mid, ctx, collector)?;
    }
    Ok(())
}

fn validate_request_fields<S: EvalSink>(
    request: &ActionRequest,
    collector: &mut S,
) -> Result<(), S::Failure> {
    if let Some(ev) = collector.evidence() {
        ev.observe_request_action(&request.action);
    }
    if !is_valid_field_path(&request.action) {
        return Err(collector.fail(EvaluatedRefusalCode::InvalidAction, || {
            format!(
                "invalid concrete action '{}'",
                format_action(&request.action)
            )
        }));
    }
    if let Some(ev) = collector.evidence() {
        ev.observe_request_resource_kind(&request.resource_kind);
    }
    if !is_valid_ident(&request.resource_kind) {
        return Err(
            collector.fail(EvaluatedRefusalCode::InvalidResourceKind, || {
                let mut escaped = String::with_capacity(request.resource_kind.len());
                write_escaped_receipt_token(&mut escaped, &request.resource_kind);
                format!("invalid resource kind '{escaped}'")
            }),
        );
    }
    if let Some(ev) = collector.evidence() {
        ev.observe_request_resource_id(&request.resource_id);
    }
    if !is_valid_quoted_str(&request.resource_id) {
        return Err(collector.fail(EvaluatedRefusalCode::InvalidResourceId, || {
            let mut escaped = String::with_capacity(request.resource_id.len() + 2);
            write_escaped_receipt_quoted(&mut escaped, &request.resource_id);
            format!("invalid resource id {escaped}")
        }));
    }
    Ok(())
}

fn evaluate_mandate<S: EvalSink>(
    hop: usize,
    vm: &VerifiedMandate,
    mid: MandateId,
    ctx: &EvalContext<'_>,
    collector: &mut S,
) -> Result<(), S::Failure> {
    scope::check_scope(hop, vm, ctx.request, collector)?;
    for (ordinal, pred) in vm.ast.where_clauses().iter().enumerate() {
        predicate::evaluate_predicate(hop, ordinal, pred, ctx.facts, ctx.now, collector)?;
    }
    for (ordinal, limit) in vm.ast.limits().iter().enumerate() {
        quota::evaluate_quota(hop, ordinal, mid, limit, ctx.facts, ctx.usage, collector)?;
    }
    Ok(())
}

fn asts(chain: &[VerifiedMandate]) -> Vec<&HandfestAst> {
    chain.iter().map(|vm| &vm.ast).collect()
}

pub(crate) fn verify_chain_structure(
    chain: &[VerifiedMandate],
) -> Result<Vec<MandateId>, ChainStructureError> {
    verify_structure(&asts(chain))
}

pub(crate) fn verify_structure(
    chain: &[&HandfestAst],
) -> Result<Vec<MandateId>, ChainStructureError> {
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

pub(crate) fn verify_chain_runtime(
    chain: &[VerifiedMandate],
    actor_key: &KeyId,
    now: i64,
) -> Result<(), RuntimeChainError> {
    for (hop, vm) in chain.iter().enumerate() {
        vm.ast
            .validate()
            .map_err(|source| ChainStructureError::InvalidMandateAst { hop, source })?;
    }
    verify_chain_runtime_prevalidated(chain, None, actor_key, now, None)
}

fn verify_chain_runtime_prevalidated(
    chain: &[VerifiedMandate],
    chain_ids: Option<&[MandateId]>,
    actor_key: &KeyId,
    now: i64,
    mut observer: Option<&mut EvidenceRecorder>,
) -> Result<(), RuntimeChainError> {
    let non_empty = !chain.is_empty();
    if let Some(ev) = observer.as_deref_mut() {
        ev.observe_chain_presence(non_empty);
    }
    if !non_empty {
        return Err(ChainStructureError::EmptyChain.into());
    }
    if let Some(ev) = observer.as_deref_mut() {
        ev.observe_clock(now);
    }
    if !is_valid_timestamp(now) {
        return Err(RuntimeChainError::InvalidTimestamp { timestamp: now });
    }
    if chain[0].ast.parent().is_some() {
        return Err(ChainStructureError::RootHasParent.into());
    }

    verify_proofs(chain, now, observer.as_deref_mut())?;
    verify_attenuation_with_ids(&asts(chain), chain_ids)?;

    if let Some(ev) = observer {
        ev.observe_request_actor(actor_key);
    }
    let leaf = &chain[chain.len() - 1];
    if leaf.ast.to().key() != actor_key {
        return Err(RuntimeChainError::ActorKeyMismatch {
            expected: leaf.ast.to().key().clone(),
            actual: actor_key.clone(),
        });
    }
    Ok(())
}

pub(crate) fn validate_proof_shape(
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

fn verify_proofs(
    chain: &[VerifiedMandate],
    now: i64,
    mut observer: Option<&mut EvidenceRecorder>,
) -> Result<(), RuntimeChainError> {
    for (hop, vm) in chain.iter().enumerate() {
        if let Some(ev) = observer.as_deref_mut() {
            ev.observe_proof_signer(hop, &vm.proof.signer_key);
        }
        if &vm.proof.signer_key != vm.ast.from().key() {
            return Err(RuntimeChainError::ProofSignerMismatch {
                hop,
                proof_key: vm.proof.signer_key.clone(),
                mandate_key: vm.ast.from().key().clone(),
            });
        }
        if let Some(ev) = observer.as_deref_mut() {
            ev.observe_proof_actor_kind(hop, vm.proof.actor_kind);
        }
        if vm.proof.actor_kind != vm.ast.from().kind() {
            return Err(RuntimeChainError::ProofActorKindMismatch {
                hop,
                proof_kind: vm.proof.actor_kind,
                mandate_kind: vm.ast.from().kind(),
            });
        }
        if let Some(ev) = observer.as_deref_mut() {
            ev.observe_proof_valid_from(hop, vm.proof.valid_from);
            ev.observe_proof_valid_until(hop, vm.proof.valid_until);
        }
        if vm.proof.valid_from >= vm.proof.valid_until {
            return Err(RuntimeChainError::InvalidProofValidityWindow {
                hop,
                valid_from: vm.proof.valid_from,
                valid_until: vm.proof.valid_until,
            });
        }
        if let Some(ev) = observer.as_deref_mut() {
            ev.observe_proof_anchor_id(hop, &vm.proof.anchor_id);
        }
        validate_proof_meta(
            &vm.proof.anchor_id,
            vm.proof.valid_from,
            vm.proof.valid_until,
        )
        .map_err(|err| match err {
            ProofMetaError::EmptyAnchorId | ProofMetaError::InvalidAnchorIdChars => {
                RuntimeChainError::InvalidAnchorId { hop }
            }
            ProofMetaError::TimestampOutOfRange(_) => RuntimeChainError::ProofTimestampOutOfRange {
                hop,
                valid_from: vm.proof.valid_from,
                valid_until: vm.proof.valid_until,
            },
        })?;
        if now < vm.proof.valid_from || now >= vm.proof.valid_until {
            return Err(RuntimeChainError::OutsideProofValidityWindow {
                hop,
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

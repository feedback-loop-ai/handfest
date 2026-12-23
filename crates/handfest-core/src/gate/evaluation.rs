//! Shared deterministic chain/proof/mandate evaluation for both legacy v1 and versioned v2 gates.

mod predicate;
mod quota;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::ast::{
    is_valid_field_path, is_valid_ident, is_valid_quoted_str, is_valid_timestamp, KeyId, MandateId,
};
use crate::gate::{ActionRequest, QuotaSnapshot, VerifiedFacts, VerifiedMandate};
use crate::gate_errors::{ChainStructureError, ProofMetaError, ProofShapeError, RuntimeChainError};
use crate::gate_format::{
    format_action, format_resource, write_escaped_receipt_quoted, write_escaped_receipt_token,
};
use crate::lattice::{subsumes_with_parent_id, NarrowError};
use crate::receipt::codec::ChargeAccumulator;
use crate::receipt::evidence::EvidenceRecorder;
use crate::receipt::EvaluatedRefusalCode;
use crate::revocation::{
    check_chain_revocations_observed, ActiveRevocationDeny, RevocationSnapshot,
};

pub(crate) use predicate::evaluate_predicate_if_known;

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

fn evaluate_chain<S: EvalSink>(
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
        return Err(collector.fail(err.to_v2_refusal_code(), || err.to_string()));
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
        return Err(collector.fail(code, || deny.into_deny_reason().to_string()));
    }

    validate_request_fields(ctx.request, collector)?;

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
    if !vm
        .ast
        .allow()
        .iter()
        .any(|pat| pat.matches(&ctx.request.action))
    {
        return Err(
            collector.fail(EvaluatedRefusalCode::ActionOutsideMandate, || {
                format!("hop {hop}: action '{}' not allowed", ctx.request.action)
            }),
        );
    }
    if !vm
        .ast
        .on()
        .iter()
        .any(|sel| sel.kind() == ctx.request.resource_kind && sel.matches(&ctx.request.resource_id))
    {
        return Err(
            collector.fail(EvaluatedRefusalCode::ResourceOutsideMandate, || {
                format!(
                    "hop {hop}: resource '{}' not matched",
                    format_resource(&ctx.request.resource_kind, &ctx.request.resource_id)
                )
            }),
        );
    }
    for (ordinal, pred) in vm.ast.where_clauses().iter().enumerate() {
        predicate::evaluate_predicate(hop, ordinal, pred, ctx.facts, ctx.now, collector)?;
    }
    for (ordinal, limit) in vm.ast.limits().iter().enumerate() {
        quota::evaluate_quota(hop, ordinal, mid, limit, ctx.facts, ctx.usage, collector)?;
    }
    Ok(())
}

pub(crate) fn verify_chain_structure(
    chain: &[VerifiedMandate],
) -> Result<Vec<MandateId>, ChainStructureError> {
    if chain.is_empty() {
        return Err(ChainStructureError::EmptyChain);
    }
    if chain[0].ast.parent().is_some() {
        return Err(ChainStructureError::RootHasParent);
    }
    let mut chain_ids = Vec::with_capacity(chain.len());
    for (hop, vm) in chain.iter().enumerate() {
        let mid = vm
            .ast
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
    verify_attenuation_with_ids(chain, chain_ids)?;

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
    chain: &[VerifiedMandate],
    chain_ids: Option<&[MandateId]>,
) -> Result<(), ChainStructureError> {
    for i in 0..chain.len().saturating_sub(1) {
        let parent_id = match chain_ids {
            Some(ids) => ids[i],
            None => chain[i]
                .ast
                .try_mandate_id()
                .map_err(|source| ChainStructureError::InvalidMandateAst { hop: i, source })?,
        };
        if let Err(err) = subsumes_with_parent_id(&chain[i].ast, parent_id, &chain[i + 1].ast) {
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

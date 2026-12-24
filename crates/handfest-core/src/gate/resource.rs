//! The judgment of one action on one resource, for a server that enforces a profiled grant on its
//! own data (HF-203). A list of rows has a judgment of its own,
//! [`authorize_list`](super::authorize_list).
//!
//! Every function is pure and stores nothing. An enforcing ledger calls them inside its exclusive
//! transaction, and a replay calls them again with the recorded inputs. A wait gate also calls
//! [`screen_resource`] and [`authorize_resource`] outside a transaction, to end a registration or to
//! withhold a use and never to permit. The first failing row gives the refusal:
//!
//! | Row | Refused when |
//! | --- | --- |
//! | 1 | the caller's tenant is not the policy's |
//! | 2 | the grants cannot be used, or pin another definition than the registry holds |
//! | 3, 4 | the clock, a proof or the actor's key fails, or a grant or key is revoked |
//! | 5, 6 | the request is not well formed, or is outside the definition's vocabulary |
//! | 7 | a grant does not allow the action or cover the resource, root first |
//! | 8 | the trust policy does not admit the chain |
//! | 9 | the server could not open the resource |
//! | 10, 11 | an observation, or a signed condition or limit, fails |

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::ast::MandateId;
use crate::gate_errors::RuntimeChainError;
use crate::profile::{
    resolve_profiled_chain, ProfileChainError, ProfileFacts, ProfileRefusal, ProfileRegistry,
    ResolvedProfiledChain,
};
use crate::receipt::{EvidenceBlinding, ReceiptError, ReceiptV2, RefusalCode};
use crate::revocation::{DenyReason, RevocationSnapshot};
use crate::trust::{TenantId, TrustBinding, TrustDenial};

use super::evaluation::{check_before_observations, check_profiled_scope};
use super::profiled::{evaluate_and_seal, refuse_by, ProfiledInputs};
use super::{build_denial_receipt_v2, ActionRequest, QuotaSnapshot, VerifiedMandate};

const TENANT_MISMATCH: &str = "tenant_mismatch";

/// Why a resource gate refused, from the judgment that sealed the receipt. A list call carries the
/// same causes inside its [`ListCause`](super::ListCause).
///
/// No member holds an observed value, a blinding value or a quota total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalCause {
    /// The caller's tenant is not the one the trust policy is bound to.
    TenantMismatch,
    /// A signed envelope did not verify, so there is no chain to judge.
    ChainUnverified,
    /// The grants cannot be used under the one definition of the gate.
    Grants(ProfileChainError),
    /// The clock, a proof or the acting key failed.
    Proof(RuntimeChainError),
    /// A grant or a key of the chain is revoked. Names the target and the revocation.
    Revoked(DenyReason),
    /// The action, resource kind or resource ID is not well formed. The code names which.
    Operation,
    /// The vocabulary, an observation or a signed grant term failed.
    Profile(ProfileRefusal),
    /// The operator's trust policy does not admit the chain.
    Trust(TrustDenial),
    /// The server could not open its resource. For a list call this also means that the rows of the
    /// collection could not be produced.
    ResourceUnavailable,
}

impl RefusalCause {
    pub(crate) fn into_profile_refusal(self) -> Option<ProfileRefusal> {
        match self {
            Self::Profile(refusal) => Some(refusal),
            Self::TenantMismatch
            | Self::ChainUnverified
            | Self::Grants(_)
            | Self::Proof(_)
            | Self::Revoked(_)
            | Self::Operation
            | Self::Trust(_)
            | Self::ResourceUnavailable => None,
        }
    }
}

/// One typed refusal. A caller matches on `cause` and never needs to parse `reason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRefusal {
    /// The code that the receipt carries.
    pub code: RefusalCode,
    /// The reason of this judgment. A ledger that records its receipt records this text beside it.
    /// It may quote the request's own identifiers.
    pub reason: String,
    pub cause: RefusalCause,
}

/// A sealed denial, which charges nothing, with its typed refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedResource {
    pub receipt: ReceiptV2,
    pub refusal: ResourceRefusal,
}

/// What stays the same for one call: the grants, whose definition and policy apply, and who asks
/// for what.
#[derive(Clone, Copy)]
pub struct ResourceQuestion<'a> {
    /// Grants whose envelopes an anchor verifier has verified, in the order they were presented.
    pub chain: &'a [VerifiedMandate],
    pub registry: &'a ProfileRegistry,
    pub policy: &'a TrustBinding,
    /// The tenant that the server's own authentication established for the caller.
    pub caller_tenant: Option<&'a TenantId>,
    /// The request. Its actor is the caller's authenticated key.
    pub request: &'a ActionRequest,
    /// A server draws its own for each call, unpredictable, and keeps it with the recorded inputs.
    /// The list judgment derives this one from the call secret and the query.
    pub blinding: EvidenceBlinding,
}

/// What one judgment reads. An enforcing ledger reads it in the transaction that records the
/// result. A wait gate judges once more on the usage and revocations that this transaction read, at
/// a later time, and records nothing.
#[derive(Clone, Copy)]
pub struct ResourceState<'a> {
    /// True prior consumption of every mandate of the chain.
    pub usage: &'a QuotaSnapshot,
    /// Current authenticated revocations.
    pub revocations: &'a RevocationSnapshot,
    pub prev_receipt_hash: Option<MandateId>,
    /// Decision time in UTC seconds.
    pub now: i64,
}

/// Outcome of [`screen_resource`].
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "one short-lived value per call; a box would only complicate matching a refusal"
)]
pub enum ResourceScreen<'a> {
    /// No row from 1 to 8 refuses. This is **not** a permit.
    Clear(ResolvedProfiledChain<'a>),
    Refused(RefusedResource),
}

/// Outcome of [`authorize_resource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceRuling {
    Permit(ReceiptV2),
    Refused(RefusedResource),
}

/// Refuses a caller whose envelopes did not verify: for the tenant first, else as unverified.
///
/// The receipt names no mandate. A clock reading outside the receipt range is an error.
pub fn refuse_unverified_resource(
    policy: &TrustBinding,
    caller_tenant: Option<&TenantId>,
    request: &ActionRequest,
    now: i64,
    prev_receipt_hash: Option<MandateId>,
) -> Result<RefusedResource, ReceiptError> {
    let (cause, reason) = if policy.tenant() == caller_tenant {
        (RefusalCause::ChainUnverified, "chain_unverified")
    } else {
        (RefusalCause::TenantMismatch, TENANT_MISMATCH)
    };
    let receipt = build_denial_receipt_v2(Vec::new(), request, now, prev_receipt_hash)?;
    Ok(pre_gate(receipt, cause, reason))
}

/// Judges rows 1 to 8, which need nothing from the resource. Reads no usage.
///
/// A clock reading outside the receipt range is an error on rows 1 and 2 and a refusal on row 3.
pub fn screen_resource<'a>(
    question: &ResourceQuestion<'a>,
    state: &ResourceState<'_>,
) -> Result<ResourceScreen<'a>, ReceiptError> {
    if question.policy.tenant() != question.caller_tenant {
        let cause = RefusalCause::TenantMismatch;
        return refuse_given(question, state, cause, TENANT_MISMATCH).map(ResourceScreen::Refused);
    }
    let resolved = match resolve_profiled_chain(question.chain, question.registry) {
        Ok(resolved) => resolved,
        Err(error) => {
            let reason = error.code();
            let refused = refuse_given(question, state, RefusalCause::Grants(error), reason);
            return refused.map(ResourceScreen::Refused);
        }
    };
    let no_facts = ProfileFacts::new();
    let inputs = profiled_inputs(question, state, &no_facts);
    let refused = refuse_by(&resolved, &inputs, |ctx, sink| {
        check_before_observations(&resolved, ctx, sink)?;
        check_profiled_scope(&resolved, ctx.request, sink)?;
        Ok(question.policy.admit(question.chain, ctx.request)?)
    });
    Ok(match refused {
        Some(refused) => ResourceScreen::Refused(refused),
        None => ResourceScreen::Clear(resolved),
    })
}

/// Judges rows 1 to 8 again and otherwise refuses because the resource could not be opened.
pub fn refuse_unavailable_resource(
    question: &ResourceQuestion<'_>,
    state: &ResourceState<'_>,
) -> Result<RefusedResource, ReceiptError> {
    match screen_resource(question, state)? {
        ResourceScreen::Refused(refused) => Ok(refused),
        ResourceScreen::Clear(_) => {
            let cause = RefusalCause::ResourceUnavailable;
            refuse_given(question, state, cause, "resource_unavailable")
        }
    }
}

/// Judges every row but 9 from the start. This is the only judgment here that permits.
///
/// A permit has exactly the bytes that [`authorize_profiled_v2`](super::authorize_profiled_v2)
/// gives for the same inputs.
pub fn authorize_resource(
    question: &ResourceQuestion<'_>,
    facts: &ProfileFacts,
    state: &ResourceState<'_>,
) -> Result<ResourceRuling, ReceiptError> {
    let resolved = match screen_resource(question, state)? {
        ResourceScreen::Clear(resolved) => resolved,
        ResourceScreen::Refused(refused) => return Ok(ResourceRuling::Refused(refused)),
    };
    let inputs = profiled_inputs(question, state, facts);
    Ok(evaluate_and_seal(&resolved, &inputs))
}

fn profiled_inputs<'a>(
    question: &ResourceQuestion<'a>,
    state: &ResourceState<'a>,
    facts: &'a ProfileFacts,
) -> ProfiledInputs<'a> {
    ProfiledInputs {
        request: question.request,
        facts,
        usage: state.usage,
        revocations: state.revocations,
        prev_receipt_hash: state.prev_receipt_hash,
        blinding: question.blinding,
        now: state.now,
    }
}

/// A refusal without evaluated evidence that names every grant given, in that order. The IDs show
/// which texts were presented and not that they were sound: the chain's structure may be the defect.
fn refuse_given(
    question: &ResourceQuestion<'_>,
    state: &ResourceState<'_>,
    cause: RefusalCause,
    reason: &str,
) -> Result<RefusedResource, ReceiptError> {
    let ids = question
        .chain
        .iter()
        .map(|vm| vm.ast.mandate_id())
        .collect();
    let prev = state.prev_receipt_hash;
    let receipt = build_denial_receipt_v2(ids, question.request, state.now, prev)?;
    Ok(pre_gate(receipt, cause, reason))
}

fn pre_gate(receipt: ReceiptV2, cause: RefusalCause, reason: &str) -> RefusedResource {
    let refusal = ResourceRefusal {
        code: RefusalCode::PreGate,
        reason: reason.to_string(),
        cause,
    };
    RefusedResource { receipt, refusal }
}

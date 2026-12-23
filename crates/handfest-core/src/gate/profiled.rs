//! Entry points of profile-aware decisions. Both receipt versions run one evaluation.

use crate::ast::MandateId;
use crate::profile::{ProfileFacts, ProfileRefusal, ResolvedProfiledChain};
use crate::receipt::codec::{seal_receipt_v2, ChargeAccumulator, SealInput, SealOutcome};
use crate::receipt::evidence::EvidenceRecorder;
use crate::receipt::{EvidenceBlinding, ReceiptV2};
use crate::revocation::RevocationSnapshot;
use crate::Verdict;

use super::evaluation::{
    check_before_observations, evaluate_profiled, EvalContext, ProfiledDenial, ProfiledRecording,
    ProfiledSink,
};
use super::resource::{RefusedResource, ResourceRefusal, ResourceRuling};
use super::{build_receipt, ActionRequest, DecisionReceipt, QuotaSnapshot, VerifiedFacts};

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
/// order. Without a resolved chain,
/// [`authorize_with_revocations`](super::authorize_with_revocations) and
/// [`authorize_v2_with_revocations`](super::authorize_v2_with_revocations) deny profiled mandates.
///
/// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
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
    let (verdict, refusal) = match evaluate_profiled(resolved, &ctx, facts, &mut ProfiledSink(None))
    {
        Ok(()) => (Verdict::Permit, None),
        Err(denial) => (
            Verdict::Deny {
                reason: denial.reason,
            },
            denial.cause.into_profile_refusal(),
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

/// Everything one version 2 profile-aware decision reads beside its resolved chain.
///
/// The host states every member: none has a default. An auditor who has them all reproduces the
/// receipt and its evidence digest without a clock, a source or a network.
pub struct ProfiledInputs<'a> {
    pub request: &'a ActionRequest,
    /// Everything the host supplied for this request, defective items included.
    pub facts: &'a ProfileFacts,
    /// True prior consumption of every mandate of the chain.
    pub usage: &'a QuotaSnapshot,
    /// Current authenticated revocations.
    pub revocations: &'a RevocationSnapshot,
    pub prev_receipt_hash: Option<MandateId>,
    /// Fresh for each decision, unpredictable, and kept with the recorded inputs.
    pub blinding: EvidenceBlinding,
    /// Decision time in UTC seconds.
    pub now: i64,
}

/// Version 2 profile-aware decision: the sealed receipt plus the version 1 reason and typed detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfiledDecisionV2 {
    /// Carries the reason [`authorize_profiled`] gives for the same inputs.
    pub verdict: Verdict,
    pub receipt: ReceiptV2,
    /// Present only when the vocabulary, an observation or a signed grant term refused the
    /// request. Runtime, revocation and request syntax denials keep their ordinary reason.
    pub refusal: Option<ProfileRefusal>,
}

impl From<RefusedResource> for ProfiledDecisionV2 {
    fn from(refused: RefusedResource) -> Self {
        let RefusedResource { receipt, refusal } = refused;
        Self {
            verdict: Verdict::Deny {
                reason: refusal.reason,
            },
            receipt,
            refusal: refusal.cause.into_profile_refusal(),
        }
    }
}

/// Deterministically evaluates a profile-bound chain and seals a version 2 receipt.
///
/// The checks, the first refusal and the charges are those of [`authorize_profiled`]. The one
/// evidence digest also binds the pinned definition, the blinding value and everything supplied
/// for each required field up to the first refused one.
///
/// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
/// It stores nothing and changes no counter.
#[must_use]
pub fn authorize_profiled_v2(
    resolved: &ResolvedProfiledChain<'_>,
    inputs: &ProfiledInputs<'_>,
) -> ProfiledDecisionV2 {
    match evaluate_and_seal(resolved, inputs) {
        ResourceRuling::Permit(receipt) => ProfiledDecisionV2 {
            verdict: Verdict::Permit,
            receipt,
            refusal: None,
        },
        ResourceRuling::Refused(refused) => refused.into(),
    }
}

/// The permit of one complete evaluation, or its first refusal. Every version 2 permit of a
/// profiled request comes from here.
pub(super) fn evaluate_and_seal(
    resolved: &ResolvedProfiledChain<'_>,
    inputs: &ProfiledInputs<'_>,
) -> ResourceRuling {
    let mut recorders = Recorders::new();
    let outcome = evaluate_profiled(
        resolved,
        &context(inputs, &VerifiedFacts::new()),
        inputs.facts,
        &mut recorders.sink(inputs.blinding),
    );
    if let Err(denial) = outcome {
        return ResourceRuling::Refused(recorders.seal_denial(resolved, inputs, denial));
    }
    let charges = recorders.charges.finalize_permit(resolved.chain_ids());
    let evidence = recorders.evidence.seal();
    let outcome = SealOutcome::EvaluatedPermit { charges, evidence };
    ResourceRuling::Permit(seal(resolved, inputs, outcome))
}

/// Runs `check`, which reads no observation, and seals its refusal if it has one.
pub(super) fn refuse_by(
    resolved: &ResolvedProfiledChain<'_>,
    inputs: &ProfiledInputs<'_>,
    check: impl FnOnce(&EvalContext<'_>, &mut ProfiledSink<'_>) -> Result<(), ProfiledDenial>,
) -> Option<RefusedResource> {
    let mut recorders = Recorders::new();
    let facts = VerifiedFacts::new();
    let mut sink = recorders.sink(inputs.blinding);
    let denial = check(&context(inputs, &facts), &mut sink).err()?;
    Some(recorders.seal_denial(resolved, inputs, denial))
}

/// Returns the denial of the first failing check that precedes the observations: runtime proof,
/// actor, revocation, request syntax and request vocabulary. Reads neither `facts` nor `usage`.
///
/// A returned denial equals what [`authorize_profiled_v2`] returns for the same inputs, receipt
/// bytes included, so a host can stop before it asks a source for anything.
///
/// `None` is **not** a permit: neither the observations nor the signed grants have been judged.
/// This function never permits: only [`authorize_profiled_v2`] or the resource gate's judgment,
/// [`authorize_resource`](super::authorize_resource), does.
#[must_use]
pub fn refuse_before_observations(
    resolved: &ResolvedProfiledChain<'_>,
    inputs: &ProfiledInputs<'_>,
) -> Option<ProfiledDecisionV2> {
    refuse_by(resolved, inputs, |ctx, sink| {
        check_before_observations(resolved, ctx, sink)
    })
    .map(Into::into)
}

fn context<'a>(inputs: &ProfiledInputs<'a>, facts: &'a VerifiedFacts) -> EvalContext<'a> {
    EvalContext {
        request: inputs.request,
        facts,
        usage: inputs.usage,
        revocations: inputs.revocations,
        now: inputs.now,
    }
}

/// Evidence and charges of one version 2 decision until its receipt is sealed.
struct Recorders {
    evidence: EvidenceRecorder,
    charges: ChargeAccumulator,
}

impl Recorders {
    const fn new() -> Self {
        Self {
            evidence: EvidenceRecorder::new(),
            charges: ChargeAccumulator::new(),
        }
    }

    fn sink(&mut self, blinding: EvidenceBlinding) -> ProfiledSink<'_> {
        ProfiledSink(Some(ProfiledRecording {
            evidence: &mut self.evidence,
            charges: &mut self.charges,
            blinding,
        }))
    }

    fn seal_denial(
        self,
        resolved: &ResolvedProfiledChain<'_>,
        inputs: &ProfiledInputs<'_>,
        denial: ProfiledDenial,
    ) -> RefusedResource {
        let ProfiledDenial {
            code,
            reason,
            cause,
        } = denial;
        let evidence = self.evidence.seal();
        let outcome = SealOutcome::EvaluatedDenial { code, evidence };
        RefusedResource {
            receipt: seal(resolved, inputs, outcome),
            refusal: ResourceRefusal {
                code: code.into_refusal_code(),
                reason,
                cause: *cause,
            },
        }
    }
}

fn seal(
    resolved: &ResolvedProfiledChain<'_>,
    inputs: &ProfiledInputs<'_>,
    outcome: SealOutcome,
) -> ReceiptV2 {
    let request = inputs.request;
    seal_receipt_v2(SealInput {
        prev_receipt_hash: inputs.prev_receipt_hash,
        chain_ids: resolved.chain_ids().to_vec(),
        actor_key: request.actor_key.clone(),
        action: request.action.clone(),
        resource_kind: request.resource_kind.clone(),
        resource_id: request.resource_id.clone(),
        timestamp: inputs.now,
        outcome,
    })
}

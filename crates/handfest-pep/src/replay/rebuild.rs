//! From the bytes of one record to the receipt that the existing evaluators give for it.

use handfest_anchors::{
    verify_revocation_with, verify_verifier_postconditions, AnchorVerifier, SignedMandate,
};
use handfest_core::ast::MandateId;
use handfest_core::gate::{
    authorize_profiled_v2, authorize_v2_with_reason, ProfiledInputs, QuotaSnapshot,
    RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileFacts, ProfileObservation, ProfileRegistry,
};
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2};
use handfest_core::trust::{GateInputs, TenantId, TrustBinding, TrustPolicy, TrustPolicyError};
use handfest_core::Verdict;

use super::{AcceptedTrust, EntryCause, ReplayFailure, ReproducedReceipt, StatedTrust};
use crate::record::{
    DecisionRecord, GrantInputs, ProfiledRecordInputs, RecordedInputs, RecordedItem, RecordedState,
    RecordedTrust, Redactable,
};

/// Replays one record against a receipt that the caller holds.
///
/// `verifier` checks every recorded signature and `accepted` states the trust choices that the
/// caller accepts. A record that states another choice reproduces nothing. See
/// [`ReproducedReceipt`] for what success does not say.
pub fn replay_receipt<V: AnchorVerifier + ?Sized>(
    record_bytes: &[u8],
    receipt: &ReceiptV2,
    verifier: &V,
    accepted: &AcceptedTrust,
) -> Result<ReproducedReceipt, ReplayFailure> {
    replay_against(record_bytes, receipt, verifier, accepted).map_err(ReplayFailure)
}

fn replay_against<V: AnchorVerifier + ?Sized>(
    record_bytes: &[u8],
    receipt: &ReceiptV2,
    verifier: &V,
    accepted: &AcceptedTrust,
) -> Result<ReproducedReceipt, EntryCause> {
    let record = open_record(record_bytes, receipt.receipt_hash())?;
    let verified = VerifiedRecord::verify(&record, verifier, accepted)?;
    verified.compare_predecessor(receipt)?;
    verified.compare_receipt(receipt)?;
    Ok(ReproducedReceipt {
        receipt_hash: receipt.receipt_hash(),
        trust: verified.stated_trust(),
    })
}

/// Reads a complete record that names `receipt_hash`.
pub(super) fn open_record(
    bytes: &[u8],
    receipt_hash: MandateId,
) -> Result<DecisionRecord, EntryCause> {
    let record = DecisionRecord::decode(bytes).map_err(EntryCause::Record)?;
    if record.is_redacted() {
        return Err(EntryCause::RedactedInput);
    }
    if record.receipt_hash != receipt_hash {
        return Err(EntryCause::NameDiffers);
    }
    Ok(record)
}

/// What an evaluator gave for a record.
pub(super) struct Rebuilt {
    pub(super) verdict: Verdict,
    pub(super) receipt: ReceiptV2,
}

/// A record whose signatures verify, whose trust choice is accepted and whose profile resolves.
pub(super) struct VerifiedRecord<'a> {
    record: &'a DecisionRecord,
    chain: Vec<VerifiedMandate>,
    revocations: RevocationSnapshot,
    ruling: Ruling,
}

/// Which of the three evaluators ruled, with what only it needs.
enum Ruling {
    Unpinned(VerifiedFacts),
    Policy {
        facts: VerifiedFacts,
        binding: TrustBinding,
        stated: StatedTrust,
    },
    Profiled {
        registry: ProfileRegistry,
        facts: ProfileFacts,
        blinding: [u8; 32],
    },
}

impl<'a> VerifiedRecord<'a> {
    /// Checks what a record states about itself, in the order of the causes. Chain rules are left
    /// to the evaluator, so that a recorded refusal of a chain can be rebuilt.
    pub(super) fn verify<V: AnchorVerifier + ?Sized>(
        record: &'a DecisionRecord,
        verifier: &V,
        accepted: &AcceptedTrust,
    ) -> Result<Self, EntryCause> {
        let mut chain = Vec::with_capacity(record.chain.len());
        for signed in &record.chain {
            chain.push(verify_mandate(verifier, given(signed)?)?);
        }
        let mut revocations = RevocationSnapshot::new();
        for signed in &record.revocations {
            let verified = verify_revocation_with(verifier, given(signed)?)
                .map_err(|_| EntryCause::SignatureInvalid)?;
            revocations
                .insert(verified)
                .map_err(|_| EntryCause::SignatureInvalid)?;
        }
        let ruling = match &record.inputs {
            RecordedInputs::Grant(grant) => grant_ruling(grant, accepted)?,
            RecordedInputs::Profiled(profiled) => profiled_ruling(profiled, &chain, accepted)?,
        };
        Ok(Self {
            record,
            chain,
            revocations,
            ruling,
        })
    }

    pub(super) fn chain(&self) -> &[VerifiedMandate] {
        &self.chain
    }

    pub(super) fn stated_trust(&self) -> StatedTrust {
        match &self.ruling {
            Ruling::Unpinned(_) | Ruling::Profiled { .. } => StatedTrust::Unpinned,
            Ruling::Policy { stated, .. } => stated.clone(),
        }
    }

    pub(super) fn compare_predecessor(&self, receipt: &ReceiptV2) -> Result<(), EntryCause> {
        if self.record.previous_receipt_hash != receipt.prev_receipt_hash() {
            return Err(EntryCause::PredecessorDiffers);
        }
        Ok(())
    }

    /// Rebuilds the receipt from the record and requires the same bytes.
    pub(super) fn compare_receipt(&self, receipt: &ReceiptV2) -> Result<Rebuilt, EntryCause> {
        let rebuilt = self.rebuild(&self.record.usage);
        if rebuilt.receipt.encode() != receipt.encode() {
            return Err(EntryCause::ReceiptDiffers);
        }
        Ok(rebuilt)
    }

    /// Runs the evaluator that made the decision, over `usage`.
    pub(super) fn rebuild(&self, usage: &QuotaSnapshot) -> Rebuilt {
        let record = self.record;
        let (verdict, receipt) = match &self.ruling {
            Ruling::Unpinned(facts) => authorize_v2_with_reason(
                &self.chain,
                &record.request,
                facts,
                usage,
                &self.revocations,
                record.decided_at,
                record.previous_receipt_hash,
            ),
            Ruling::Policy { facts, binding, .. } => {
                let ruling = binding.authorize(GateInputs {
                    chain: &self.chain,
                    request: &record.request,
                    facts,
                    usage,
                    revocations: &self.revocations,
                    now: record.decided_at,
                    prev_receipt_hash: record.previous_receipt_hash,
                });
                (ruling.verdict, ruling.receipt)
            }
            Ruling::Profiled {
                registry,
                facts,
                blinding,
            } => {
                let resolved = resolve_profiled_chain(&self.chain, registry)
                    .expect("the same chain resolved when the record was verified");
                let inputs = ProfiledInputs {
                    request: &record.request,
                    facts,
                    usage,
                    revocations: &self.revocations,
                    prev_receipt_hash: record.previous_receipt_hash,
                    blinding: EvidenceBlinding::new(*blinding),
                    now: record.decided_at,
                };
                let decision = authorize_profiled_v2(&resolved, &inputs);
                (decision.verdict, decision.receipt)
            }
        };
        Rebuilt { verdict, receipt }
    }
}

/// The recorded value. Replay refuses a redacted record before it asks for one.
fn given<T>(recorded: &Redactable<T>) -> Result<&T, EntryCause> {
    recorded.value().ok_or(EntryCause::RedactedInput)
}

fn verify_mandate<V: AnchorVerifier + ?Sized>(
    verifier: &V,
    signed: &SignedMandate,
) -> Result<VerifiedMandate, EntryCause> {
    let verified = verifier
        .verify(signed)
        .map_err(|_| EntryCause::SignatureInvalid)?;
    verify_verifier_postconditions(signed, &verified).map_err(|_| EntryCause::SignatureInvalid)?;
    Ok(verified)
}

fn grant_ruling(grant: &GrantInputs, accepted: &AcceptedTrust) -> Result<Ruling, EntryCause> {
    let mut facts = VerifiedFacts::new();
    for (field, value) in &grant.facts {
        facts.insert(field.clone(), given(value)?.clone());
    }
    match &grant.trust {
        RecordedTrust::Unpinned if accepted.accepts_unpinned() => Ok(Ruling::Unpinned(facts)),
        RecordedTrust::Unpinned => Err(EntryCause::TrustNotAccepted),
        RecordedTrust::Policy { policy, tenant } => {
            let (binding, stated) = bind(given(policy)?, tenant.as_deref())
                .map_err(|_| EntryCause::TrustNotAccepted)?;
            if !accepted.accepts(&binding) {
                return Err(EntryCause::TrustNotAccepted);
            }
            Ok(Ruling::Policy {
                facts,
                binding,
                stated,
            })
        }
    }
}

fn bind(
    policy: &str,
    tenant: Option<&str>,
) -> Result<(TrustBinding, StatedTrust), TrustPolicyError> {
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes())?;
    let tenant = tenant.map(TenantId::parse).transpose()?;
    let stated = StatedTrust::Policy {
        policy: policy.id(),
        tenant: tenant.clone(),
    };
    Ok((policy.bind(tenant)?, stated))
}

fn profiled_ruling(
    profiled: &ProfiledRecordInputs,
    chain: &[VerifiedMandate],
    accepted: &AcceptedTrust,
) -> Result<Ruling, EntryCause> {
    if !accepted.accepts_unpinned() {
        return Err(EntryCause::TrustNotAccepted);
    }
    let definition = given(&profiled.definition)?.as_bytes();
    let pinned = chain.first().and_then(|root| root.ast.profile());
    let pinned = pinned.ok_or(EntryCause::ProfileUnresolved)?;
    // Building compares the definition with the digest that the root pins.
    let registry = ProfileRegistry::build(&[(pinned.clone(), definition)])
        .map_err(|_| EntryCause::ProfileUnresolved)?;
    resolve_profiled_chain(chain, &registry).map_err(|_| EntryCause::ProfileUnresolved)?;
    let mut facts = ProfileFacts::new();
    for item in &profiled.items {
        supply(&mut facts, item)?;
    }
    Ok(Ruling::Profiled {
        registry,
        facts,
        blinding: *given(&profiled.blinding)?,
    })
}

fn supply(facts: &mut ProfileFacts, item: &RecordedItem) -> Result<(), EntryCause> {
    let field = item.field.as_str();
    let supplied = match &item.state {
        RecordedState::Unverified => facts.insert_unverified(field),
        RecordedState::Unknown => facts.insert_unknown(field),
        RecordedState::Observed(seen) => facts.insert_verified(
            field,
            ProfileObservation {
                value: given(&seen.value)?.clone(),
                unit: seen.unit.clone(),
                producer: seen.producer.clone(),
                resource_kind: seen.resource_kind.clone(),
                resource_id: seen.resource_id.clone(),
                observed_at: seen.observed_at,
                max_age_seconds: seen.max_age_seconds,
                profile: seen.profile,
            },
        ),
    };
    // A duplicate was supplied and is kept, and the evaluator judges it.
    let _ = supplied;
    Ok(())
}

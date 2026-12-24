//! The last judgment before a use, on what the committing transaction read.

use handfest_core::gate::{
    authorize_resource, RefusalCause, ResourceQuestion, ResourceRuling, ResourceState,
};
use handfest_core::profile::ProfileRefusalCode as Code;
use handfest_core::receipt::ReceiptV2;

use super::outcome::{EndCause, Withholding};
use crate::resource::Committed;

/// Whether a refusal ends its registration. It does unless it is about one event: the event's
/// resource, its facts, a condition, an amount or a resource that could not be opened.
pub(super) const fn is_standing(cause: &RefusalCause) -> bool {
    match cause {
        RefusalCause::TenantMismatch
        | RefusalCause::ChainUnverified
        | RefusalCause::Grants(_)
        | RefusalCause::Proof(_)
        | RefusalCause::Revoked(_)
        | RefusalCause::Trust(_) => true,
        RefusalCause::Operation | RefusalCause::ResourceUnavailable => false,
        RefusalCause::Profile(refusal) => match refusal.code {
            Code::CallsExhausted | Code::CallsOverflow => true,
            Code::UndeclaredAction
            | Code::UndeclaredResourceKind
            | Code::IncompatibleActionResource
            | Code::ResourceOutOfScope
            | Code::FactMissing
            | Code::DuplicateObservation
            | Code::FactUnverified
            | Code::FactUnknown
            | Code::FactProducer
            | Code::FactProfile
            | Code::FactResource
            | Code::FactValue
            | Code::FactType
            | Code::FactUnit
            | Code::FactFuture
            | Code::FactStale
            | Code::FactConflict
            | Code::ActionNotAllowed
            | Code::ResourceNotMatched
            | Code::PredicateFailed
            | Code::SumNegativeLimit
            | Code::SumNegativeDelta
            | Code::SumNegativeUsage
            | Code::SumOverflow
            | Code::SumExceeded => false,
        },
    }
}

/// Judges the committed inputs of `receipt` again at `now`. None means that they still permit.
///
/// The receipt of this judgment is dropped: it permits nothing and is recorded nowhere.
pub(super) fn judge_again(
    question: &ResourceQuestion<'_>,
    committed: &Committed<'_>,
    receipt: &ReceiptV2,
    now: i64,
) -> Option<Withholding> {
    let state = ResourceState {
        usage: committed.usage,
        revocations: committed.revocations,
        prev_receipt_hash: receipt.prev_receipt_hash(),
        now,
    };
    match authorize_resource(question, committed.facts, &state) {
        Ok(ResourceRuling::Permit(_)) => None,
        Ok(ResourceRuling::Refused(refused)) => Some(Withholding::Judgment(Some(refused.refusal))),
        Err(_) => Some(Withholding::Judgment(None)),
    }
}

/// Why the use must not run, and how the registration ends with it, if it does.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Finding {
    pub(super) cause: Withholding,
    pub(super) ending: Option<EndCause>,
}

/// The first of `causes`, which are in the order of [`Withholding`], and the first that ends the
/// registration, whichever is reported. The caller has evaluated every one.
pub(super) fn find(causes: impl IntoIterator<Item = Option<Withholding>>) -> Option<Finding> {
    let mut causes = causes.into_iter().flatten().peekable();
    let cause = causes.peek()?.clone();
    let ending = causes.find_map(ending);
    Some(Finding { cause, ending })
}

fn ending(cause: Withholding) -> Option<EndCause> {
    match cause {
        Withholding::ClockWentBack => Some(EndCause::ClockWentBack),
        Withholding::Lapsed => Some(EndCause::Lapsed),
        Withholding::Judgment(Some(refusal)) => {
            is_standing(&refusal.cause).then_some(EndCause::Unrecorded(refusal))
        }
        // A cancelled registration has already ended, and answers for itself.
        Withholding::Cancelled
        | Withholding::StaleSourceReading
        | Withholding::StaleStoredRevocations
        | Withholding::FactSourceFailed
        | Withholding::Judgment(None) => None,
    }
}

#[cfg(test)]
mod tests {
    use handfest_core::ast::KeyId;
    use handfest_core::gate::{
        build_denial_receipt_v2, ActionRequest, QuotaSnapshot, ResourceRefusal, RevocationSnapshot,
    };
    use handfest_core::profile::{ProfileFacts, ProfileRefusal, ProfileRegistry};
    use handfest_core::receipt::{EvidenceBlinding, RefusalCode};
    use handfest_core::trust::{TenantId, TrustPolicy};

    use super::*;

    fn judged(cause: RefusalCause) -> (Withholding, EndCause) {
        let refusal = ResourceRefusal {
            code: RefusalCode::PreGate,
            reason: "synthetic".into(),
            cause,
        };
        let withheld = Withholding::Judgment(Some(refusal.clone()));
        (withheld, EndCause::Unrecorded(refusal))
    }

    #[test]
    fn the_first_cause_is_reported_and_the_first_that_ends_is_the_ending() {
        use Withholding::{ClockWentBack, FactSourceFailed, Lapsed, StaleSourceReading};
        let (standing, ends) = judged(RefusalCause::TenantMismatch);
        let (event, _) = judged(RefusalCause::ResourceUnavailable);
        assert_eq!(find([None, None]), None);
        for (causes, ending) in [
            (vec![StaleSourceReading, FactSourceFailed, event], None),
            (vec![StaleSourceReading, standing.clone()], Some(ends)),
            (vec![Lapsed, standing.clone()], Some(EndCause::Lapsed)),
            (
                vec![ClockWentBack, Lapsed, standing],
                Some(EndCause::ClockWentBack),
            ),
        ] {
            let cause = causes[0].clone();
            let found = find(causes.into_iter().map(Some));
            assert_eq!(found, Some(Finding { cause, ending }));
        }
    }

    #[test]
    fn of_the_profile_codes_only_those_of_a_call_counter_are_standing() {
        let standing = |code| {
            let (hop, field) = (Some(0), None);
            is_standing(&RefusalCause::Profile(ProfileRefusal { code, hop, field }))
        };
        assert!(standing(Code::CallsExhausted) && standing(Code::CallsOverflow));
        for code in [Code::SumExceeded, Code::FactStale, Code::ResourceNotMatched] {
            assert!(!standing(code), "{code:?}");
        }
        assert!(!is_standing(&RefusalCause::Operation));
    }

    /// No receipt can carry such a time, and the tenant is refused before the clock is judged.
    #[test]
    fn a_judgment_that_cannot_be_computed_withholds_and_ends_nothing() {
        let actor_key = KeyId::parse(&format!("ed25519:{}", "a".repeat(64))).unwrap();
        let policy = format!(
            r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{{"tenant": "acme", "resource_kind": "mailbox", "resource_pattern": "*", "actions": ["mail.send"], "owners": ["{actor_key}"], "require": []}}]}}"#
        );
        let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
        let request = ActionRequest {
            actor_key,
            action: "mail.send".into(),
            resource_kind: "mailbox".into(),
            resource_id: "org/a".into(),
        };
        let question = ResourceQuestion {
            chain: &[],
            registry: &ProfileRegistry::build(&[]).unwrap(),
            policy: &policy.bind(Some(TenantId::parse("acme").unwrap())).unwrap(),
            caller_tenant: None,
            request: &request,
            blinding: EvidenceBlinding::new([7; 32]),
        };
        let committed = Committed {
            facts: &ProfileFacts::new(),
            usage: &QuotaSnapshot::new(),
            revocations: &RevocationSnapshot::new(),
        };
        let receipt = build_denial_receipt_v2(Vec::new(), &request, 0, None).unwrap();
        let judged = judge_again(&question, &committed, &receipt, i64::MAX);
        let (cause, ending) = (Withholding::Judgment(None), None);
        assert_eq!(judged, Some(cause.clone()));
        assert_eq!(find([judged]), Some(Finding { cause, ending }));
    }
}

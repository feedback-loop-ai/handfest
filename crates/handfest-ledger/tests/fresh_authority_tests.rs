//! Proofs of the HF-207 check for fresh authority: what a recorded permit still allows now, what
//! refuses it, and that the check itself writes and charges nothing.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::error::Error;

use common::{
    amounts, audited, chain, every_second, key, permit, request, revocation_of, revoke, Site,
    UnverifiedStandIn, LEAF, MIDDLE, NOW, ROOT,
};
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedMandate};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::receipt::RefusalCode;
use handfest_core::revocation::RevocationTarget;
use handfest_core::select::CandidateSet;
use handfest_core::trust::{TrustBinding, TrustDenial, TrustPolicy};
use handfest_ledger::{
    Authorization, DispatchAuthority, FreshAuthorityError, LedgerError, OperationCall,
    OperationError, OperationLedger, OperationRecord, ReceiptLedger, SqliteLedger, WitnessPolicy,
};

const PAYLOAD: Payload = Payload::Digest([0xe3; 32]);

/// What a host sends with a call and with every later check.
#[derive(Clone)]
struct Ask {
    identity: &'static str,
    chain: Vec<VerifiedMandate>,
    request: ActionRequest,
    extra: RevocationSnapshot,
    trust: Option<TrustBinding>,
}

impl Ask {
    /// A request for the last call and the last amount of its grant.
    fn new(identity: &'static str) -> Self {
        Self {
            identity,
            chain: chain(["LIMIT 1 calls\n  AND 20.0 USD sum(resource.amount)\n"; 2]),
            request: request(),
            extra: RevocationSnapshot::new(),
            trust: Some(policy(ROOT)),
        }
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut changed = self.clone();
        change(&mut changed);
        changed
    }

    fn lend<T>(&self, run: impl FnOnce(OperationCall<'_>) -> T) -> T {
        run(OperationCall {
            operation: &OperationId::parse(self.identity).unwrap(),
            key: &CommitmentKey::new([0xc7; 32]),
            payload: PAYLOAD,
            candidates: &CandidateSet::new(key(LEAF), vec![self.chain.clone()]).unwrap(),
            request: &self.request,
            facts: &amounts("20.0", "1.0"),
            extra_revocations: &self.extra,
            trust: self.trust.as_ref(),
        })
    }

    fn send(
        &self,
        ledger: &mut impl OperationLedger,
        now: i64,
    ) -> Result<Authorization, OperationError> {
        self.lend(|call| ledger.authorize_operation(call, &|| now))
    }

    fn check(
        &self,
        ledger: &mut impl OperationLedger,
        held: &OperationRecord,
        now: i64,
    ) -> Result<DispatchAuthority, FreshAuthorityError> {
        self.lend(|call| ledger.fresh_authority(call, held, &|| now))
    }

    #[track_caller]
    fn permitted(&self, ledger: &mut impl OperationLedger) -> OperationRecord {
        match self.send(ledger, NOW) {
            Ok(Authorization::Permitted(authority)) => authority.record().clone(),
            other => panic!("no permit was committed: {other:?}"),
        }
    }

    #[track_caller]
    fn replayed(&self, ledger: &mut impl OperationLedger) -> OperationRecord {
        match self.send(ledger, NOW) {
            Ok(Authorization::Replayed(record)) => record,
            other => panic!("nothing was replayed: {other:?}"),
        }
    }
}

/// A policy whose one rule gives the accounts to `owner`.
fn policy(owner: &str) -> TrustBinding {
    let policy = format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"account","resource_pattern":"ops-*","actions":["pay.transfer"],"owners":["{owner}"],"require":[]}}]}}"#
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    policy.bind(None).unwrap()
}

fn upgraded() -> Site {
    let site = Site::with_permit();
    SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn).unwrap();
    site
}

/// The check gives authority for the recorded permit and leaves every file and row as it was.
#[track_caller]
fn assert_fresh(site: &Site, ask: &Ask, held: &OperationRecord, now: i64) {
    let before = site.state();
    for authority in [
        ask.check(&mut site.strict(), held, now).unwrap(),
        ask.check(&mut site.plain(), held, now).unwrap(),
    ] {
        assert_eq!(authority.record(), held);
        assert_eq!(authority.payload(), PAYLOAD);
    }
    assert_eq!(site.state(), before);
}

/// The check is refused for `code` without a change, while a retry still gets the record.
#[track_caller]
fn assert_refused(
    site: &Site,
    (ask, held): (&Ask, &OperationRecord),
    now: i64,
    (code, denial): (RefusalCode, Option<TrustDenial>),
) {
    let before = site.state();
    let refused = ask.check(&mut site.strict(), held, now).unwrap_err();
    let FreshAuthorityError::Refused {
        code: found,
        reason,
        denial: cause,
    } = &refused
    else {
        panic!("{refused:?}");
    };
    assert_eq!((*found, cause), (code, &denial));
    assert!(!reason.is_empty());
    assert_eq!(
        refused.to_string(),
        format!("the recorded grant no longer permits the request: {reason}")
    );
    assert!(refused.source().is_none());
    assert_eq!(ask.replayed(&mut site.strict()), *held);
    assert_eq!(site.state(), before);
}

/// The operation holds its own charge: a quota that it or later work used up refuses nothing.
#[test]
fn hf207_used_up_quota_leaves_authority() {
    let site = upgraded();
    let ask = Ask::new("order-1");
    let held = ask.permitted(&mut site.strict());
    let next = ask.with(|ask| ask.identity = "order-2");
    let spent = next.send(&mut site.strict(), NOW).unwrap();
    assert!(
        matches!(&spent, Authorization::Denied(record) if record.reason().unwrap().contains("quota"))
    );
    assert_fresh(&site, &ask, &held, NOW + 50);

    // Later operations take the rest of a larger grant.
    let larger = Ask::new("order-3").with(|ask| {
        ask.chain = chain(["LIMIT 3 calls\n  AND 60.0 USD sum(resource.amount)\n"; 2]);
    });
    let held = larger.permitted(&mut site.strict());
    for identity in ["order-4", "order-5"] {
        larger
            .with(|ask| ask.identity = identity)
            .permitted(&mut site.strict());
    }
    assert_fresh(&site, &larger, &held, NOW + 60);
}

/// A permit that filled a period does not refuse itself, and it counts for every other call.
#[test]
fn hf207_period_counts_every_operation_but_its_own() {
    const PERIOD: &str =
        "LIMIT 1 calls in any 1 hour\n  AND 20.0 USD sum(resource.amount) in any 1 hour\n";
    let site = upgraded();
    let ask = Ask::new("order-1").with(|ask| ask.chain = chain([PERIOD; 2]));
    let held = ask.permitted(&mut site.strict());
    assert_fresh(&site, &ask, &held, NOW + 50);

    let next = ask.with(|ask| ask.identity = "order-2");
    let denied = next.send(&mut site.strict(), NOW + 3_600).unwrap();
    assert!(
        matches!(&denied, Authorization::Denied(record) if record.reason().unwrap().contains("in any 1 hour")),
        "{denied:?}"
    );
    assert_fresh(&site, &ask, &held, NOW + 3_600);

    // Once a later operation takes the period up, the earlier one would exceed it.
    let later = ask.with(|ask| ask.identity = "order-3");
    let taken = later.send(&mut site.strict(), NOW + 3_601).unwrap();
    assert!(matches!(taken, Authorization::Permitted(_)), "{taken:?}");
    assert_refused(
        &site,
        (&ask, &held),
        NOW + 3_602,
        (RefusalCode::CallQuotaExhausted, None),
    );
    assert_fresh(&site, &ask, &held, NOW + 7_202);
}

/// The recorded permit still carries its time to the permits after it, as the clock of a later one
/// had gone back.
#[test]
fn hf207_permit_judged_again_keeps_the_counted_time() {
    let site = upgraded();
    let ask =
        Ask::new("order-1").with(|ask| ask.chain = chain(["LIMIT 2 calls in any 1 hour\n"; 2]));
    let mut held = Vec::new();
    for (identity, after) in [("order-1", 10_000), ("order-2", 5_000), ("order-3", 14_000)] {
        let ask = ask.with(|ask| ask.identity = identity);
        match ask.send(&mut site.strict(), NOW + after).unwrap() {
            Authorization::Permitted(authority) => held.push(authority.record().clone()),
            other => panic!("no permit was committed: {other:?}"),
        }
    }
    // The second permit counts from the time of the first, and so do both later ones here.
    assert_refused(
        &site,
        (&ask, &held[0]),
        NOW + 8_700,
        (RefusalCode::CallQuotaExhausted, None),
    );
}

#[test]
fn hf207_changed_conditions_refuse_with_their_cause() {
    let site = upgraded();
    let ask = Ask::new("order-1");
    let held = ask.permitted(&mut site.strict());
    assert_fresh(&site, &ask, &held, NOW + 1);
    let case = (&ask, &held);

    // The proofs end 100,000 seconds after `NOW`.
    assert_refused(
        &site,
        case,
        NOW + 100_001,
        (RefusalCode::InvalidProof, None),
    );

    let other = ask.with(|ask| ask.trust = Some(policy(MIDDLE)));
    let refused = other.check(&mut site.strict(), &held, NOW).unwrap_err();
    let FreshAuthorityError::Refused {
        denial: Some(denial),
        ..
    } = &refused
    else {
        panic!("{refused:?}");
    };
    assert_eq!(denial.cause.to_string(), "untrusted_owner_root");
    let cause = (RefusalCode::TrustPolicy, Some(denial.clone()));
    assert_refused(&site, (&other, &held), NOW, cause);
    // A host that passes no policy gets no policy check.
    assert_fresh(&site, &ask.with(|ask| ask.trust = None), &held, NOW);

    let leaf = RevocationTarget::Mandate(ask.chain[1].ast.mandate_id());
    let extra = ask.with(|ask| {
        ask.extra.insert(revocation_of(leaf, NOW + 5)).unwrap();
    });
    assert_refused(
        &site,
        (&extra, &held),
        NOW + 5,
        (RefusalCode::RevokedMandate, None),
    );

    let agent = RevocationTarget::Key(key(MIDDLE));
    site.strict()
        .record_revocation(&revocation_of(agent, NOW + 10), &"ab".repeat(64))
        .unwrap();
    assert_fresh(&site, &ask, &held, NOW + 9);
    assert_refused(&site, case, NOW + 10, (RefusalCode::RevokedKey, None));
}

/// Every refusal that comes before a judgment, each without a change.
#[test]
fn hf207_only_the_recorded_permit_gives_authority() {
    let site = upgraded();
    let ask = Ask::new("order-1");
    let held = ask.permitted(&mut site.strict());
    let denied = ask.with(|ask| {
        ask.identity = "order-2";
        ask.request.resource_id = "ops-other".to_string();
    });
    let Ok(Authorization::Denied(denial)) = denied.send(&mut site.strict(), NOW) else {
        panic!("the request is outside the grant");
    };
    let before = site.state();
    let unknown = ask.with(|ask| ask.identity = "order-3");
    let changed = ask.with(|ask| ask.request.action.push('s'));
    let foreign = ask.with(|ask| ask.request.actor_key = key(MIDDLE));
    let refusals = [
        (
            unknown.check(&mut site.strict(), &held, NOW),
            "NoRecord",
            "no decision is recorded for the operation identity",
        ),
        (
            denied.check(&mut site.strict(), &denial, NOW),
            "RecordedDenial",
            "the operation was denied, which is final",
        ),
        (
            ask.check(&mut site.strict(), &denial, NOW),
            "OtherRecord",
            "the permit is not the one that is recorded for the operation",
        ),
        (
            foreign.check(&mut site.strict(), &held, NOW),
            "ActorMismatch",
            "the request names another actor than the candidates were built for",
        ),
        (
            changed.check(&mut site.strict(), &held, NOW),
            "Operation(Conflict)",
            "the operation identity is already recorded for a different request",
        ),
    ];
    for (result, debug, text) in refusals {
        let refused = result.unwrap_err();
        assert_eq!(format!("{refused:?}"), debug);
        assert_eq!(refused.to_string(), text);
        assert_eq!(refused.source().is_some(), debug.starts_with("Operation("));
    }
    assert_eq!(site.state(), before);
}

#[test]
fn hf207_unauthenticated_revocation_gives_no_authority() {
    let site = upgraded();
    let ask = Ask::new("order-1");
    let held = ask.permitted(&mut site.strict());
    let id = revoke(&mut site.strict(), "unrelated").unwrap();
    let before = site.state();
    let mut ledger = SqliteLedger::open(&site.ledger).unwrap();
    let refused = ask.check(&mut ledger, &held, NOW).unwrap_err();
    assert!(
        matches!(
            &refused,
            FreshAuthorityError::Operation(OperationError::Ledger(
                LedgerError::RevocationAuthentication { revocation_id, seq: 1, .. }
            )) if *revocation_id == id
        ),
        "{refused:?}"
    );
    assert_eq!(site.state(), before);
}

/// Where a witnessed write is refused, so are the check and the replay. A ledger opened without its
/// witness looks at no checkpoint.
#[test]
fn hf207_witness_duty_withholds_authority() {
    let site = upgraded();
    let ask = Ask::new("order-1");
    let held = ask.permitted(&mut site.strict());
    site.unpublish_last(true);
    let before = site.state();
    let refused = ask.check(&mut site.strict(), &held, NOW).unwrap_err();
    assert!(
        matches!(
            &refused,
            FreshAuthorityError::Operation(OperationError::Ledger(
                LedgerError::RepairRequired { .. }
            ))
        ),
        "{refused:?}"
    );
    assert!(ask.send(&mut site.strict(), NOW).is_err_and(|err| matches!(
        err,
        OperationError::Ledger(LedgerError::RepairRequired { .. })
    )));
    let _ = ask.check(&mut site.plain(), &held, NOW).unwrap();
    let disabled = WitnessPolicy::Disabled;
    let _ = ask.check(&mut site.writer(disabled), &held, NOW).unwrap();
    assert_eq!(ask.replayed(&mut site.writer(disabled)), held);
    assert_eq!(site.state(), before);
    site.repair(false).unwrap();
    assert_fresh(&site, &ask, &held, NOW);

    // A permit that no checkpoint covers. A policy that batches leaves it so by design.
    permit(&mut site.plain(), 5).unwrap();
    let before = site.state();
    let refused = ask.check(&mut site.strict(), &held, NOW).unwrap_err();
    assert!(
        matches!(
            &refused,
            FreshAuthorityError::Operation(OperationError::Ledger(LedgerError::Integrity(text)))
                if text.contains("tail-truncation")
        ),
        "{refused:?}"
    );
    let mut batching = site.writer(every_second(true));
    let _ = ask.check(&mut batching, &held, NOW).unwrap();
    assert_eq!(site.state(), before);
    assert_eq!(audited(&site.ledger).unwrap().identified_operations, 1);
}

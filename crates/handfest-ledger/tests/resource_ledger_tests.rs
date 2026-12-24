//! The write path of a resource gate beside a witness, and what each of its transactions reads
//! (HF-203).

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;

use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::{
    authorize_resource, ActionRequest, RefusalCause, RefusedResource, ResourceQuestion,
    ResourceRuling, ResourceState, RevocationSnapshot, RuntimeChainError, VerifiedMandate,
    VerifiedRevocation,
};
use handfest_core::profile::{ProfileFacts, ProfileRegistry};
use handfest_core::receipt::{EvidenceBlinding, EvidenceState, ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::{DenyReason, RevocationTarget};
use handfest_core::revocation_auth::{RevocationAuthError, RevocationAuthenticator};
use handfest_core::trust::{TenantId, TrustBinding};
use handfest_ledger::{
    AnchoredLedger, CheckpointWitness, LedgerCheckpoint, LedgerError, ReceiptLedger, Recorded,
    ResourceCall, ResourceLedger, Screening, SqliteLedger, UnverifiedCall, WitnessError,
    WitnessPolicy, WitnessProof,
};

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use common::resource::MailCall;
use common::{
    assert_denied, assert_intact, every_second, permit, raw, revocation_of, MockWitness, Site,
    UnverifiedStandIn, NOW,
};

/// A call that differs from the permitted one in at most one respect.
struct Call {
    chain: Vec<VerifiedMandate>,
    registry: ProfileRegistry,
    facts: ProfileFacts,
    policy: TrustBinding,
    tenant: Option<TenantId>,
    request: ActionRequest,
    extra: RevocationSnapshot,
    /// The first clock reading. Each further one is a second later.
    now: i64,
    readings: Cell<i64>,
}

impl Call {
    fn permitted() -> Self {
        Self::from(MailCall::permitted())
    }

    fn from(mail: MailCall) -> Self {
        Self {
            facts: mail.facts(NOW),
            chain: mail.chain,
            registry: mail.registry,
            policy: mail.policy,
            tenant: None,
            request: mail.request,
            extra: RevocationSnapshot::new(),
            now: NOW,
            readings: Cell::new(0),
        }
    }

    fn with(change: impl FnOnce(&mut Self)) -> Self {
        let mut call = Self::permitted();
        change(&mut call);
        call
    }

    /// Row 1: the caller belongs to a tenant that the policy does not serve.
    fn of_another_tenant() -> Self {
        Self::with(|call| call.tenant = Some(TenantId::parse("other").unwrap()))
    }

    /// Row 2: the grants are in the wrong order.
    fn reversed() -> Self {
        Self::with(|call| call.chain.reverse())
    }

    fn ask<T>(&self, judge: impl FnOnce(ResourceCall<'_>) -> T) -> T {
        self.readings.set(0);
        judge(ResourceCall {
            question: ResourceQuestion {
                chain: &self.chain,
                registry: &self.registry,
                policy: &self.policy,
                caller_tenant: self.tenant.as_ref(),
                request: &self.request,
                blinding: EvidenceBlinding::new([7; 32]),
            },
            extra_revocations: &self.extra,
            clock: &|| self.now + self.readings.replace(self.readings.get() + 1),
        })
    }

    /// The refusal of the screen, or none when it is clear.
    fn screen(
        &self,
        ledger: &mut impl ResourceLedger,
    ) -> Result<Option<Recorded<RefusedResource>>, LedgerError> {
        self.ask(|call| {
            Ok(match ledger.screen_resource(call)? {
                Screening::Clear(_) => None,
                Screening::Refused(recorded) => Some(recorded),
            })
        })
    }

    fn unavailable(
        &self,
        ledger: &mut impl ResourceLedger,
    ) -> Result<Recorded<RefusedResource>, LedgerError> {
        self.ask(|call| ledger.record_resource_unavailable(call))
    }

    fn decide(
        &self,
        ledger: &mut impl ResourceLedger,
    ) -> Result<Recorded<ResourceRuling>, LedgerError> {
        self.ask(|call| ledger.record_resource_decision(call, &self.facts))
    }

    fn unverified(&self, ledger: &mut impl ResourceLedger) -> Result<RefusedResource, LedgerError> {
        self.ask(|call| {
            ledger.record_resource_unverified(UnverifiedCall {
                policy: &self.policy,
                caller_tenant: self.tenant.as_ref(),
                request: &self.request,
                clock: call.clock,
            })
        })
    }

    #[track_caller]
    fn permit(&self, ledger: &mut impl ResourceLedger) -> ReceiptV2 {
        match self.decide(ledger).unwrap().outcome {
            ResourceRuling::Permit(receipt) => receipt,
            ResourceRuling::Refused(refused) => panic!("{refused:?}"),
        }
    }

    /// The outcome of the three methods that take a chain: the screen, the unavailable resource and
    /// the decision. None permits this call.
    fn refusals(
        &self,
        ledger: &mut impl ResourceLedger,
    ) -> [Result<RefusedResource, LedgerError>; 3] {
        [
            self.screen(ledger)
                .map(|recorded| recorded.expect("a refusal").outcome),
            self.unavailable(ledger).map(|recorded| recorded.outcome),
            self.decide(ledger).map(|recorded| match recorded.outcome {
                ResourceRuling::Refused(refused) => refused,
                ResourceRuling::Permit(_) => panic!("permitted"),
            }),
        ]
    }
}

/// How many receipts the ledger holds, and the call counter of every charged grant.
fn recorded(site: &Site) -> (i64, Vec<i64>) {
    let conn = raw(&site.ledger);
    let receipts = conn
        .query_row("SELECT count(*) FROM receipts_v2", [], |row| row.get(0))
        .unwrap();
    let mut calls = conn
        .prepare("SELECT calls FROM quota_calls ORDER BY calls")
        .unwrap();
    let calls = calls
        .query_map([], |row| row.get(0))
        .and_then(Iterator::collect)
        .unwrap();
    (receipts, calls)
}

#[test]
fn a_permit_is_checkpointed_and_a_later_witnessed_write_is_accepted() {
    let site = Site::new();
    let call = Call::permitted();
    call.permit(&mut site.strict());
    assert_eq!((site.log_lines().len(), site.witness.calls()), (1, 1));
    let anchored = site.witness.anchored.borrow()[0].clone();
    assert_eq!((anchored.receipt_seq, anchored.timestamp), (1, NOW));

    // An ordinary caller of the same ledger, through its own writer, then the gate again.
    permit(&mut site.strict(), 1).unwrap();
    call.permit(&mut site.strict());
    assert_eq!((site.log_lines().len(), site.witness.calls()), (3, 3));
    let (_, coverage) = site.audit().unwrap();
    assert_eq!(coverage.checkpoints, 3);

    // A batch policy counts the permits of the gate as it counts every other.
    let site = Site::new();
    let mut writer = site.writer(every_second(false));
    let mut witnessed = Vec::new();
    for _ in 0..4 {
        call.permit(&mut writer);
        witnessed.push(site.witness.calls());
    }
    drop(writer);
    assert_eq!(witnessed, [0, 1, 1, 2]);
    assert_eq!(recorded(&site), (4, vec![4, 4]));
}

/// Without a checkpoint file the writer itself keeps each checkpoint, and nothing else holds it.
#[test]
fn a_permit_is_checkpointed_where_the_writer_keeps_its_checkpoints_in_memory() {
    let site = Site::new();
    let call = Call::permitted();
    let witness = site.witness.clone();
    let mut writer = AnchoredLedger::new(site.plain(), witness, WitnessPolicy::SyncStrict).unwrap();
    for permits in 1..=2 {
        call.permit(&mut writer);
        assert_eq!(writer.checkpoint_count().unwrap(), permits);
    }
    let denied = Call::of_another_tenant().decide(&mut writer).unwrap();
    assert!(matches!(denied.outcome, ResourceRuling::Refused(_)));
    assert_eq!(writer.verify_witness_checkpoints().unwrap(), 2);
    assert_eq!(site.witness.calls(), 2);
    assert_eq!(recorded(&site), (3, vec![2, 2]));
}

/// The gate counts in the transaction that charges, at the time that it decides on, and returns what
/// it counted, so that its receipt can be made again.
#[test]
fn hf206_the_gate_holds_a_limit_over_a_period() {
    fn decide(ledger: &mut impl ResourceLedger, mail: &MailCall, now: i64) -> Option<String> {
        let mut call = Call::from(MailCall::limited("2 calls in any 1 hour"));
        assert_eq!(call.chain, mail.chain);
        (call.now, call.facts) = (now, mail.facts(now));
        let recorded = call.decide(ledger).unwrap();
        let receipt = match &recorded.outcome {
            ResourceRuling::Permit(receipt) => receipt,
            ResourceRuling::Refused(refused) => &refused.receipt,
        };
        let state = ResourceState {
            usage: &recorded.usage,
            revocations: &recorded.revocations,
            prev_receipt_hash: receipt.prev_receipt_hash(),
            now,
        };
        let again = call.ask(|asked| authorize_resource(&asked.question, &call.facts, &state));
        assert_eq!(again.unwrap(), recorded.outcome);
        match recorded.outcome {
            ResourceRuling::Permit(_) => None,
            ResourceRuling::Refused(refused) => Some(refused.refusal.reason),
        }
    }
    let mail = MailCall::limited("2 calls in any 1 hour");
    let full = "profile_calls_exhausted".to_string();
    let expected = [(0, None), (10, None), (3_600, Some(full)), (3_601, None)];
    for (is_witnessed, is_upgraded) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let site = Site::new();
        if is_upgraded {
            drop(site.plain());
            SqliteLedger::upgrade(&site.ledger, &common::UnverifiedStandIn).unwrap();
        }
        for (after, reason) in &expected {
            let decided = if is_witnessed {
                decide(&mut site.strict(), &mail, NOW + after)
            } else {
                decide(&mut site.plain(), &mail, NOW + after)
            };
            assert_eq!(decided, *reason, "after {after} s");
        }
        assert_eq!(recorded(&site), (4, vec![3, 3]));
        common::audited(&site.ledger).unwrap();
    }
}

/// A counter that does not agree with the receipts is an error and not a refusal, so nothing is
/// recorded.
#[test]
fn hf206_the_gate_decides_nothing_on_a_contradicting_history() {
    let mail = MailCall::limited("2 calls in any 1 hour");
    let site = Site::new();
    let call = Call::from(mail);
    let first = call.decide(&mut site.plain()).unwrap();
    assert!(matches!(first.outcome, ResourceRuling::Permit(_)));
    let changed = raw(&site.ledger).execute("UPDATE quota_calls SET calls = 2", []);
    assert_eq!(changed.unwrap(), 2);
    let before = recorded(&site);
    match call.decide(&mut site.plain()) {
        Err(LedgerError::QuotaAccounting(text)) => {
            assert!(text.ends_with("do not number its call counter"), "{text}");
        }
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("a decision on a contradicting history"),
    }
    assert_eq!(recorded(&site), before);
}

#[test]
fn every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none() {
    let site = Site::with_permit();
    Call::permitted().permit(&mut site.strict());
    site.unpublish_last(true);
    let before = site.state();
    let calls = site.witness.calls();
    let denied = Call::of_another_tenant();
    let [screen, unavailable, decision] = denied.refusals(&mut site.strict());
    let unverified = denied.unverified(&mut site.strict());
    let permit = Call::permitted().decide(&mut site.strict());
    let results = [
        ("screen", screen.map(|_| ())),
        ("unavailable", unavailable.map(|_| ())),
        ("denied decision", decision.map(|_| ())),
        ("unverified", unverified.map(|_| ())),
        ("permit", permit.map(|_| ())),
    ];
    for (name, result) in results {
        assert!(
            matches!(&result, Err(LedgerError::RepairRequired { .. })),
            "{name}: {result:?}"
        );
    }
    let clear = Call::permitted().screen(&mut site.strict()).unwrap();
    assert!(clear.is_none());
    assert_eq!(site.state(), before);
    assert_eq!(site.witness.calls(), calls);

    // After the repair each denial is recorded, and none is anchored.
    site.repair(false).unwrap();
    for refusal in denied.refusals(&mut site.strict()) {
        assert_eq!(refusal.unwrap().refusal.cause, RefusalCause::TenantMismatch);
    }
    denied.unverified(&mut site.strict()).unwrap();
    assert_eq!(recorded(&site).0, 6);
    assert_eq!(site.witness.calls(), calls);
    site.audit().unwrap();
}

#[test]
fn a_disabled_policy_passes_every_method_through() {
    let site = Site::with_permit();
    Call::permitted().permit(&mut site.strict());
    site.unpublish_last(true);
    let calls = site.witness.calls();
    let files = common::listing(site.dir.path()).len();
    let mut writer = site.writer(WitnessPolicy::Disabled);
    let denied = Call::of_another_tenant();
    for refusal in denied.refusals(&mut writer) {
        assert_eq!(refusal.unwrap().refusal.cause, RefusalCause::TenantMismatch);
    }
    denied.unverified(&mut writer).unwrap();
    assert!(Call::permitted().screen(&mut writer).unwrap().is_none());
    Call::permitted().permit(&mut writer);
    drop(writer);
    assert_eq!(recorded(&site), (7, vec![1, 1, 2, 2]));
    assert_eq!(site.witness.calls(), calls);
    assert_eq!(common::listing(site.dir.path()).len(), files);
}

/// A witness that puts a directory where the writer stages its checkpoint, so that the proof is there
/// and the record of it cannot be written.
struct Obstructing(MockWitness, PathBuf);

impl CheckpointWitness for Obstructing {
    fn witness_kind(&self) -> &str {
        self.0.witness_kind()
    }

    fn anchor(&self, checkpoint: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        fs::create_dir(&self.1).expect("obstruct the staged file");
        self.0.anchor(checkpoint)
    }

    fn verify(&self, cp: &LedgerCheckpoint, proof: &WitnessProof) -> Result<(), WitnessError> {
        self.0.verify(cp, proof)
    }
}

/// The failures between the commit and the published checkpoint need injected faults and are in
/// `src/write_resource_tests.rs`.
#[test]
fn an_anchor_or_a_checkpoint_file_that_fails_is_an_error_and_no_permit() {
    let site = Site::with_permit();
    let before = site.state();
    site.witness.refuse.set(true);
    let refused = Call::permitted().decide(&mut site.strict()).map(|_| ());
    assert!(
        matches!(&refused, Err(LedgerError::Witness(WitnessError::Backend(text))) if text == "mock witness refuses"),
        "{refused:?}"
    );
    assert_eq!(site.state(), before);
    site.witness.refuse.set(false);

    let obstacle = site.staged().pending;
    let witness = Obstructing(site.witness.clone(), obstacle.clone());
    let policy = WitnessPolicy::SyncStrict;
    let mut writer =
        AnchoredLedger::with_checkpoint_file(site.plain(), witness, policy, &site.log).unwrap();
    let unstaged = Call::permitted().decide(&mut writer).map(|_| ());
    drop(writer);
    assert!(
        matches!(&unstaged, Err(LedgerError::Storage(_))),
        "{unstaged:?}"
    );
    fs::remove_dir(obstacle).unwrap();
    assert_eq!(site.state(), before);
    Call::permitted().permit(&mut site.strict());
    site.audit().unwrap();
}

#[test]
fn a_clear_screen_leaves_the_file_unchanged() {
    let site = Site::with_permit();
    let call = Call::permitted();
    let before = site.save_ledger();
    assert!(call.screen(&mut site.plain()).unwrap().is_none());
    assert!(call.screen(&mut site.strict()).unwrap().is_none());
    assert_eq!(site.save_ledger(), before);

    let denied = Call::of_another_tenant();
    assert!(denied.screen(&mut site.plain()).unwrap().is_some());
    assert_ne!(site.save_ledger(), before);
}

/// The clock moves on one second with each reading. The reason quotes the very second that the
/// receipt carries, because one transaction reads it once.
#[test]
fn a_refusal_carries_the_reason_and_the_time_of_its_own_transaction() {
    let site = Site::new();
    let mut ledger = site.plain();
    let end = NOW + 100_000;
    let expired = Call::with(|call| call.now = end);
    let reason = format!(
        "hop 0: timestamp {end} outside anchor proof validity window [{}..{end})",
        NOW - 1_000
    );
    let mut previous = None;
    for refused in expired.refusals(&mut ledger) {
        let refused = refused.unwrap();
        assert_eq!(refused.refusal.reason, reason);
        assert!(matches!(
            refused.refusal.cause,
            RefusalCause::Proof(RuntimeChainError::OutsideProofValidityWindow { .. })
        ));
        assert_eq!(refused.receipt.timestamp(), end);
        assert_eq!(refused.receipt.prev_receipt_hash(), previous);
        previous = Some(refused.receipt.receipt_hash());
    }
    assert_eq!(expired.readings.get(), 1);
    let unverified = expired.unverified(&mut ledger).unwrap();
    assert_eq!(expired.readings.get(), 1);
    assert_eq!(unverified.receipt.timestamp(), end);
    assert_eq!(unverified.receipt.prev_receipt_hash(), previous);
    let stored = ledger.list_receipts().unwrap();
    assert_eq!(stored.len(), 4);
    for decision in &stored[..3] {
        assert_denied(decision, &reason);
    }
    assert_denied(&stored[3], "chain_unverified");
    assert_eq!(ledger.verify_integrity().unwrap(), 4);
}

/// Accepts the one signature that [`common::revoke`] writes and refuses every other.
struct OneSignature;

impl RevocationAuthenticator for OneSignature {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        if signature_hex == "ab".repeat(64) {
            UnverifiedStandIn.authenticate_revocation(fields, signature_hex)
        } else {
            Err(RevocationAuthError::Refused(
                "the signature is not genuine".into(),
            ))
        }
    }
}

#[test]
fn a_forged_stored_revocation_stops_every_judgment_of_a_chain_and_no_unverified_call() {
    let site = Site::with_permit();
    common::revoke(&mut site.strict(), "an unrelated grant").unwrap();
    let open = || {
        SqliteLedger::open(&site.ledger)
            .unwrap()
            .with_revocation_authenticator(OneSignature)
    };
    let early = [Call::of_another_tenant(), Call::reversed()];
    for call in &early {
        for refusal in call.refusals(&mut open()) {
            assert_eq!(refusal.unwrap().refusal.code.as_u8(), 1);
        }
    }
    // The row is well formed and hash-chained, and only its signature is not genuine.
    let forged = common::revocation("another unrelated grant", NOW);
    let mut writer = site.plain();
    writer.record_revocation(&forged, &"cd".repeat(64)).unwrap();
    drop(writer);
    let before = site.save_ledger();
    let stopped = |result: Result<(), LedgerError>| {
        assert!(
            matches!(
                &result,
                Err(LedgerError::RevocationAuthentication { seq: 2, .. })
            ),
            "{result:?}"
        );
    };
    for call in early.iter().chain([&Call::permitted()]) {
        stopped(call.screen(&mut open()).map(|_| ()));
        stopped(call.unavailable(&mut open()).map(|_| ()));
        stopped(call.decide(&mut open()).map(|_| ()));
    }
    assert_eq!(site.save_ledger(), before);

    let unverified = Call::permitted().unverified(&mut open()).unwrap();
    assert_eq!(unverified.refusal.cause, RefusalCause::ChainUnverified);
    assert_eq!(unverified.receipt.chain_ids(), []);
    let verdict = VerdictV2::Deny(RefusalCode::from_u8(1).unwrap());
    assert_eq!(unverified.receipt.verdict(), verdict);
    assert_intact(&unverified.receipt);
    assert_eq!(recorded(&site).0, 8);
}

#[test]
fn a_clock_outside_the_receipt_range_is_an_error_where_no_evidence_is_judged() {
    let site = Site::with_permit();
    let before = site.save_ledger();
    let late = |mut call: Call| {
        call.now = i64::MAX;
        call
    };
    let integrity = |result: Result<(), LedgerError>| {
        assert!(
            matches!(&result, Err(LedgerError::Integrity(_))),
            "{result:?}"
        );
    };
    for call in [late(Call::of_another_tenant()), late(Call::reversed())] {
        for refusal in call.refusals(&mut site.strict()) {
            integrity(refusal.map(|_| ()));
        }
    }
    for call in [Call::permitted(), Call::of_another_tenant()] {
        integrity(late(call).unverified(&mut site.strict()).map(|_| ()));
    }
    assert_eq!(site.save_ledger(), before);
}

#[test]
fn stored_and_extra_revocations_both_apply_and_are_returned() {
    let call = Call::permitted();
    let id = call.chain[1].ast.mandate_id();
    let gone = revocation_of(RevocationTarget::Mandate(id), NOW);
    let mut known = RevocationSnapshot::new();
    known.insert(gone.clone()).unwrap();
    let extra = Call::with(|call| call.extra = known.clone());

    let empty = Site::with_permit();
    let stored = Site::with_permit();
    let recorded = stored
        .strict()
        .record_revocation(&gone, &"ab".repeat(64))
        .unwrap();
    assert_eq!(recorded, gone.ast.revocation_id());
    for (site, call) in [(&empty, &extra), (&stored, &call)] {
        let mut ledger = site.strict();
        let screened = call.screen(&mut ledger).unwrap().unwrap();
        let unavailable = call.unavailable(&mut ledger).unwrap();
        let decided = call.decide(&mut ledger).unwrap();
        assert_eq!(decided.revocations, known);
        let ResourceRuling::Refused(decided) = decided.outcome else {
            panic!("permitted");
        };
        for found in [&screened, &unavailable] {
            assert_eq!(found.revocations, known);
        }
        for refused in [screened.outcome, unavailable.outcome, decided] {
            assert!(
                matches!(&refused.refusal.cause, RefusalCause::Revoked(DenyReason::MandateRevoked { mandate_id, .. }) if *mandate_id == id),
                "{refused:?}"
            );
            assert!(matches!(
                refused.receipt.evidence(),
                EvidenceState::Evaluated(_)
            ));
            assert!(refused.receipt.charges().is_empty());
        }
    }
}

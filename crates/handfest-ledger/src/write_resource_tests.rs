//! Failures injected at each step of a resource gate's write, and the version 1 layout.

use handfest_core::ast::Scalar;
use handfest_core::gate::{ActionRequest, ResourceQuestion, RevocationSnapshot, VerifiedMandate};
use handfest_core::profile::{
    ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef, ProfileRegistry,
};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicy};

use super::*;
use crate::test_common::{
    copy_fixture, file_digest, key, passed_in_own_process, rows, verified, Site, LEAF, MIDDLE, NOW,
    ROOT,
};
use crate::{ReceiptLedger, UnpublishedState};

const MAIL: &str = include_str!("../../../docs/examples/domain-profiles/mail-v1.json");
const TERMS: &str =
    "ALLOW mail.send\nON mailbox \"mailbox/dispatch\"\nWHERE message.size <= 64\nLIMIT 10 calls";

/// The four methods. A denial of each is reached by a caller of another tenant.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Write {
    Permit,
    RefusedDecision,
    Screen,
    Unavailable,
    Unverified,
}

const WRITES: [Write; 5] = [
    Write::Permit,
    Write::RefusedDecision,
    Write::Screen,
    Write::Unavailable,
    Write::Unverified,
];

struct Server {
    chain: Vec<VerifiedMandate>,
    registry: ProfileRegistry,
    pin: ProfileRef,
    policy: TrustBinding,
    request: ActionRequest,
}

impl Server {
    fn new() -> Self {
        let pin =
            ProfileRef::new("mail.delivery.v1", ProfileDigest::sha256(MAIL.as_bytes())).unwrap();
        let root = verified(&format!(
            "HANDFEST v1\nPROFILE {pin}\nFROM org \"acme\" (key: {ROOT})\nTO agent \"mail\" (key: {MIDDLE})\nDELEGATION max 1 hop\n{TERMS}\n"
        ));
        let child = verified(&format!(
            "HANDFEST v1\nPROFILE {pin}\nPARENT {}\nFROM agent \"mail\" (key: {MIDDLE})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\n{TERMS}\n",
            root.ast.mandate_id()
        ));
        let policy = format!(
            r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"mailbox","resource_pattern":"mailbox/*","actions":["mail.send"],"owners":["{ROOT}"],"require":[]}}]}}"#
        );
        Self {
            chain: vec![root, child],
            registry: ProfileRegistry::build(&[(pin.clone(), MAIL.as_bytes())]).unwrap(),
            policy: TrustPolicy::from_json_bytes(policy.as_bytes())
                .unwrap()
                .bind(None)
                .unwrap(),
            request: ActionRequest {
                actor_key: key(LEAF),
                action: "mail.send".into(),
                resource_kind: "mailbox".into(),
                resource_id: "mailbox/dispatch".into(),
            },
            pin,
        }
    }

    fn facts(&self, now: i64) -> ProfileFacts {
        let mut facts = ProfileFacts::new();
        let seen = ProfileObservation {
            value: Scalar::Int(32),
            unit: Some("bytes".into()),
            producer: "mail.gateway".into(),
            resource_kind: "mailbox".into(),
            resource_id: "mailbox/dispatch".into(),
            observed_at: now,
            max_age_seconds: 60,
            profile: self.pin.digest(),
        };
        facts.insert_verified("message.size", seen).unwrap();
        facts
    }

    /// Runs one method of `ledger` and tells whether it permitted.
    fn run(
        &self,
        ledger: &mut impl ResourceLedger,
        write: Write,
        offset: i64,
    ) -> Result<bool, LedgerError> {
        let now = NOW + offset;
        let stranger = TenantId::parse("other").unwrap();
        let caller_tenant = (write != Write::Permit).then_some(&stranger);
        let call = ResourceCall {
            question: ResourceQuestion {
                chain: &self.chain,
                registry: &self.registry,
                policy: &self.policy,
                caller_tenant,
                request: &self.request,
                blinding: EvidenceBlinding::new([7; 32]),
            },
            extra_revocations: &RevocationSnapshot::new(),
            clock: &|| now,
        };
        Ok(match write {
            Write::Permit | Write::RefusedDecision => {
                let recorded = ledger.record_resource_decision(call, &self.facts(now))?;
                matches!(recorded.outcome, ResourceRuling::Permit(_))
            }
            Write::Screen => matches!(ledger.screen_resource(call)?, Screening::Clear(_)),
            Write::Unavailable => {
                ledger.record_resource_unavailable(call)?;
                false
            }
            Write::Unverified => {
                ledger.record_resource_unverified(UnverifiedCall {
                    policy: &self.policy,
                    caller_tenant,
                    request: &self.request,
                    clock: call.clock,
                })?;
                false
            }
        })
    }

    fn with_faults(
        &self,
        ledger: &mut impl ResourceLedger,
        write: Write,
        steps: &[Step],
    ) -> Result<bool, LedgerError> {
        faults::fail_at(steps);
        let result = self.run(ledger, write, 10);
        faults::clear();
        result
    }
}

/// How many receipts and how many call counters the ledger holds.
fn recorded(site: &Site) -> (usize, usize) {
    let rows = rows(&site.ledger);
    let count = |table: &str| rows.iter().filter(|row| row.starts_with(table)).count();
    (count("receipts_v2: "), count("quota_calls: "))
}

#[track_caller]
fn assert_injected(result: Result<bool, LedgerError>, step: Step) {
    match result {
        // The text names the failure only. It does not say what was recorded.
        Err(LedgerError::Storage(text)) => {
            assert!(text.ends_with(&format!("injected at {step:?}")), "{text}");
        }
        other => panic!("expected a storage error at {step:?}, got {other:?}"),
    }
}

#[test]
fn a_failure_before_the_commit_leaves_neither_receipt_nor_charge() {
    if passed_in_own_process(
        module_path!(),
        "a_failure_before_the_commit_leaves_neither_receipt_nor_charge",
    ) {
        return;
    }
    let server = Server::new();
    for witnessed in [false, true] {
        let site = Site::new();
        assert!(server.run(&mut site.strict(), Write::Permit, 0).unwrap());
        let mut steps = vec![
            Step::RevocationsRead,
            Step::EntryInserted,
            Step::CountersApplied,
            Step::Commit,
        ];
        if witnessed {
            steps.extend([
                Step::SetMode,
                Step::StageWrite,
                Step::StageSync,
                Step::StageDirectorySync,
            ]);
        }
        for step in steps {
            let anchors = matches!(
                step,
                Step::SetMode | Step::StageWrite | Step::StageSync | Step::StageDirectorySync
            );
            for write in WRITES {
                let unread = write == Write::Unverified && step == Step::RevocationsRead;
                if unread || (anchors && write != Write::Permit) {
                    continue;
                }
                let before = site.state();
                let result = if witnessed {
                    server.with_faults(&mut site.strict(), write, &[step])
                } else {
                    server.with_faults(&mut site.plain(), write, &[step])
                };
                assert_injected(result, step);
                assert_eq!(site.state(), before, "{step:?} {write:?} {witnessed}");
            }
        }
        // The next permit follows the first one, and both are charged.
        assert!(server.run(&mut site.strict(), Write::Permit, 20).unwrap());
        assert_eq!(recorded(&site), (2, 2));
        assert_eq!(site.strict().verify_integrity().unwrap(), 2);
    }
}

#[test]
fn a_commit_that_reports_an_error_after_it_persisted_gives_no_permit_and_keeps_both() {
    if passed_in_own_process(
        module_path!(),
        "a_commit_that_reports_an_error_after_it_persisted_gives_no_permit_and_keeps_both",
    ) {
        return;
    }
    let server = Server::new();
    let plain = Site::new();
    let result = server.with_faults(&mut plain.plain(), Write::Permit, &[Step::CommitReport]);
    assert_injected(result, Step::CommitReport);
    assert_eq!(recorded(&plain), (1, 2));
    assert_eq!(plain.plain().verify_integrity().unwrap(), 1);

    for (steps, expected) in [
        (
            &[Step::CommitReport][..],
            UnpublishedState::CommittedWithError,
        ),
        (
            &[Step::CommitReport, Step::ReadBack],
            UnpublishedState::Unknown,
        ),
        (&[Step::Append], UnpublishedState::Committed),
    ] {
        let site = Site::new();
        let result = server.with_faults(&mut site.strict(), Write::Permit, steps);
        assert!(
            matches!(&result, Err(LedgerError::CheckpointUnpublished { state, .. }) if *state == expected),
            "{steps:?}: {result:?}"
        );
        assert_eq!(recorded(&site), (1, 2), "{steps:?}");
        // The checkpoint of that permit can be published afterwards, and the ledger goes on.
        site.repair(false).unwrap();
        assert!(server.run(&mut site.strict(), Write::Permit, 20).unwrap());
        site.audit().unwrap();
    }
}

/// An ordinary open already refuses the file. A handle that has not looked at it meets the same
/// refusal inside each transaction.
#[test]
fn a_version_1_ledger_is_refused_by_every_method_and_keeps_its_bytes() {
    let server = Server::new();
    let dir = tempfile::tempdir().unwrap();
    let path = copy_fixture("v1_calls.sqlite", dir.path().join("ledger.sqlite"));
    let before = file_digest(&path);
    let opened = SqliteLedger::open(&path);
    assert!(matches!(opened, Err(LedgerError::TransitionRequired(_))));
    for write in WRITES {
        let mut ledger = SqliteLedger::open_existing_unclassified(&path).unwrap();
        let result = server.run(&mut ledger, write, 0);
        assert!(
            matches!(&result, Err(LedgerError::TransitionRequired(at)) if at.ends_with("ledger.sqlite")),
            "{write:?}: {result:?}"
        );
    }
    assert_eq!(file_digest(&path), before);
}

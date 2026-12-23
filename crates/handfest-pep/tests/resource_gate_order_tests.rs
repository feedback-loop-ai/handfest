//! What the resource gate refuses before it opens anything, in what order and naming which grants,
//! and how an auditor reproduces each decision (HF-203).

use std::cell::Cell;

use handfest_anchors::{verify_revocation, AnchorError, AnchorRegistry, SignedMandate};
use handfest_core::ast::{ActionPat, MandateId, Scalar};
use handfest_core::evidence::EvidenceRequirement;
use handfest_core::gate::{
    authorize_resource, build_denial_receipt_v2, refuse_unavailable_resource,
    refuse_unverified_resource, screen_resource, ActionRequest, ChainStructureError, DenyReason,
    QuotaSnapshot, RefusalCause, ResourceQuestion, ResourceRuling, ResourceScreen, ResourceState,
    RevocationSnapshot, RuntimeChainError, VerifiedMandate,
};
use handfest_core::lattice::NarrowError;
use handfest_core::profile::{
    ProfileChainError, ProfileFacts, ProfileRefusal, ProfileRefusalCode as Code, ProfileRegistry,
    ProfileRegistryError, Supplied,
};
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::{RevocationId, RevocationTarget};
use handfest_core::trust::{TrustBinding, TrustCause, TrustDenial, TrustPolicy};
use handfest_ledger::LedgerError;
use handfest_pep::{
    verify_mandate_envelopes, verify_mandate_envelopes_with, verify_profiled_mandate_chain, Caller,
    Clock, DecisionRecord, FactProvider, FactQuery, GateOutcome, Operation, PepError, RefusedCall,
    ResourceGate, ViewUnavailable,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/resource_gate.rs"]
mod support;

use support::{
    call, caller, count, delegated, grants, key, operation, policy, policy_text, reference,
    revocation, tenant, Counts, FileLedger, Site, Ticks, BLINDING, DEFINITION, END, NOW, START,
    TERMS,
};

/// One call with everything that a row of the order can depend on.
struct Call {
    chain: Vec<VerifiedMandate>,
    caller: Caller,
    operation: Operation,
    policy: TrustBinding,
    now: i64,
    /// Stored revocations, each with the key that issued it.
    revoked: Vec<(u8, RevocationTarget)>,
    /// What the server revoked itself.
    known: RevocationSnapshot,
}

impl Call {
    fn control() -> Self {
        Self {
            chain: delegated(),
            caller: caller(),
            operation: operation(),
            policy: policy(1, "[]"),
            now: NOW,
            revoked: Vec::new(),
            known: RevocationSnapshot::new(),
        }
    }

    fn changed(change: impl FnOnce(&mut Self)) -> Self {
        let mut call = Self::control();
        change(&mut call);
        call
    }

    /// Three grants, of which the middle one can be revoked. Key 4 acts.
    fn of_three(by: u8, target: impl FnOnce(&[VerifiedMandate]) -> RevocationTarget) -> Self {
        Self::changed(|call| {
            let signed = grants(1, &[TERMS[0], TERMS[1], TERMS[1]]);
            call.chain = verify_mandate_envelopes(&signed).unwrap();
            call.caller.actor_key = key(4).key_id();
            call.revoked = vec![(by, target(&call.chain))];
        })
    }

    fn asking(action: &str, resource_kind: &str, resource_id: &str) -> Self {
        Self::changed(|call| {
            call.operation = Operation {
                action: action.into(),
                resource_kind: resource_kind.into(),
                resource_id: resource_id.into(),
            }
        })
    }

    fn ids(&self) -> Vec<MandateId> {
        self.chain.iter().map(|vm| vm.ast.mandate_id()).collect()
    }

    fn request(&self) -> ActionRequest {
        ActionRequest {
            actor_key: self.caller.actor_key.clone(),
            action: self.operation.action.clone(),
            resource_kind: self.operation.resource_kind.clone(),
            resource_id: self.operation.resource_id.clone(),
        }
    }

    fn site(&self) -> Site {
        let site = Site::new();
        for (by, target) in &self.revoked {
            site.revoke(*by, target.clone());
        }
        site
    }

    fn gate<C: Clock>(&self, site: &Site, clock: C) -> ResourceGate<FileLedger, C> {
        let (policy, definition) = (self.policy.clone(), DEFINITION.as_bytes());
        ResourceGate::new(policy, reference(), definition, site.open(), clock)
            .unwrap()
            .with_revocations(self.known.clone())
    }

    fn run(&self, site: &Site) -> (Result<GateOutcome<(), ()>, LedgerError>, Counts) {
        let clock = Ticks::at(self.now);
        let mut gate = self.gate(site, clock.clone());
        let call = call(&self.chain, &self.caller, &self.operation);
        count(&mut gate, &clock, call)
    }

    /// The refusal of a call on a ledger of its own that opened and asked nothing.
    #[track_caller]
    fn refusal(&self, name: &str) -> RefusedCall {
        let (outcome, counts) = self.run(&self.site());
        assert_eq!(counts, Counts::default(), "{name}");
        match outcome.unwrap() {
            GateOutcome::Refused(refused) => refused,
            GateOutcome::Permitted { .. } => panic!("{name}: permitted"),
        }
    }
}

type Refusal = (u8, RefusalCause, String);
type Row = (&'static str, Call, Refusal);

fn profile(byte: u8, code: Code, hop: Option<usize>) -> Refusal {
    let field = None;
    let cause = RefusalCause::Profile(ProfileRefusal { code, hop, field });
    (byte, cause, code.as_str().to_string())
}

fn structure(error: ChainStructureError) -> Refusal {
    let cause = RefusalCause::Grants(ProfileChainError::Structure(error));
    (1, cause, "attenuation_failed".to_string())
}

/// The signed chain whose child asks for every mail action and its root for sending alone.
fn widened() -> Vec<SignedMandate> {
    let child = TERMS[1].replace("mail.send", "mail.*");
    grants(1, &[TERMS[1], &child])
}

/// Rows 1 and 2.
fn grant_rows() -> Vec<Row> {
    let foreign = |caller_tenant| Call::changed(|call| call.caller.tenant = caller_tenant);
    let mismatch = || {
        let cause = RefusalCause::TenantMismatch;
        (1, cause, "tenant_mismatch".to_string())
    };
    let wider = structure(ChainStructureError::AttenuationFailed {
        hop: 0,
        source: Box::new(NarrowError::ActionWidening {
            action: ActionPat::parse("mail.*").unwrap(),
        }),
    });
    vec![
        ("another tenant", foreign(Some(tenant("other"))), mismatch()),
        ("no tenant", foreign(None), mismatch()),
        (
            "widened child",
            Call::changed(|call| call.chain = verify_mandate_envelopes(&widened()).unwrap()),
            wider,
        ),
        (
            "reversed chain",
            Call::changed(|call| call.chain.reverse()),
            structure(ChainStructureError::RootHasParent),
        ),
        (
            "no grant",
            Call::changed(|call| call.chain.clear()),
            structure(ChainStructureError::EmptyChain),
        ),
    ]
}

/// Rows 3 and 4.
fn proof_rows() -> Vec<Row> {
    let proof = |byte, error: RuntimeChainError| {
        let reason = error.to_string();
        (byte, RefusalCause::Proof(error), reason)
    };
    let revoked = |byte, deny: DenyReason| {
        let reason = deny.to_string();
        (byte, RefusalCause::Revoked(deny), reason)
    };
    let id = |by, target| {
        let signed = revocation(by, target);
        RevocationId::sha256(signed.canonical_words.as_bytes())
    };
    let of_grant = Call::of_three(1, |chain| {
        RevocationTarget::Mandate(chain[1].ast.mandate_id())
    });
    let mandate_id = of_grant.ids()[1];
    // The middle grant is issued by key 2 to key 3.
    let of_key = Call::of_three(3, |_| RevocationTarget::Key(key(3).key_id()));
    let key_id = key(3).key_id();
    vec![
        (
            "expired proof",
            Call::changed(|call| call.now = END),
            proof(
                6,
                RuntimeChainError::OutsideProofValidityWindow {
                    hop: 0,
                    now: END,
                    valid_from: START,
                    valid_until: END,
                },
            ),
        ),
        (
            "another actor",
            Call::changed(|call| call.caller.actor_key = key(9).key_id()),
            proof(
                8,
                RuntimeChainError::ActorKeyMismatch {
                    expected: key(3).key_id(),
                    actual: key(9).key_id(),
                },
            ),
        ),
        (
            "middle grant revoked",
            of_grant,
            revoked(
                9,
                DenyReason::MandateRevoked {
                    hop: 1,
                    mandate_id,
                    revocation_id: id(1, RevocationTarget::Mandate(mandate_id)),
                },
            ),
        ),
        (
            "middle key revoked",
            of_key,
            revoked(
                10,
                DenyReason::KeyRevoked {
                    hop: 1,
                    key_id: key_id.clone(),
                    revocation_id: id(3, RevocationTarget::Key(key_id)),
                },
            ),
        ),
    ]
}

/// Rows 5 to 7.
fn operation_rows() -> Vec<Row> {
    let malformed = |byte, reason: &str| (byte, RefusalCause::Operation, reason.to_string());
    let ask = Call::asking;
    vec![
        (
            "action syntax",
            ask("mail.*", "mailbox", "org/a"),
            malformed(11, "invalid concrete action 'mail.*'"),
        ),
        (
            "kind syntax",
            ask("mail.send", "bad.kind", "org/a"),
            malformed(12, "invalid resource kind 'bad.kind'"),
        ),
        (
            "ID syntax",
            ask("mail.send", "mailbox", "org\n/a"),
            malformed(13, "invalid resource id \"org\\n/a\""),
        ),
        (
            "undeclared action",
            ask("mail.purge", "mailbox", "org/a"),
            profile(31, Code::UndeclaredAction, None),
        ),
        (
            "undeclared kind",
            ask("mail.send", "folder", "org/a"),
            profile(32, Code::UndeclaredResourceKind, None),
        ),
        (
            "action of another kind",
            ask("object.read", "mailbox", "org/a"),
            profile(33, Code::IncompatibleActionResource, None),
        ),
        (
            "outside the definition",
            ask("mail.send", "mailbox", "elsewhere/a"),
            profile(34, Code::ResourceOutOfScope, None),
        ),
        (
            "action of the root alone",
            ask("mail.archive", "mailbox", "org/a"),
            profile(14, Code::ActionNotAllowed, Some(1)),
        ),
        (
            "resource of the root alone",
            ask("mail.send", "mailbox", "org/b"),
            profile(15, Code::ResourceNotMatched, Some(1)),
        ),
    ]
}

const PRESENCE: &str = r#"[{"evidence": "user_presence", "hop": "leaf"}]"#;

/// Row 8.
fn policy_rows() -> Vec<Row> {
    let denied = |owner, require: &str, cause| {
        let text = policy_text(owner, require);
        let denial = TrustDenial {
            policy: TrustPolicy::from_json_bytes(text.as_bytes()).unwrap().id(),
            tenant: Some(tenant("acme")),
            cause,
        };
        let reason = denial.to_string();
        (29, RefusalCause::Trust(denial), reason)
    };
    let unmet = TrustCause::UnmetEvidence {
        hop: 1,
        requirement: EvidenceRequirement::UserPresence,
    };
    vec![
        (
            "another owner",
            Call::changed(|call| call.policy = policy(2, "[]")),
            denied(2, "[]", TrustCause::UntrustedOwnerRoot),
        ),
        (
            // Genuine grants of another tenant's owner, shown by a caller of this one.
            "another tenant's chain",
            Call::changed(|call| {
                call.chain = verify_mandate_envelopes(&grants(5, &TERMS)).unwrap();
                call.caller.actor_key = key(7).key_id();
            }),
            denied(1, "[]", TrustCause::UntrustedOwnerRoot),
        ),
        (
            "unmet evidence",
            Call::changed(|call| call.policy = policy(1, PRESENCE)),
            denied(1, PRESENCE, unmet),
        ),
    ]
}

fn rows() -> Vec<Row> {
    [grant_rows(), proof_rows(), operation_rows(), policy_rows()]
        .into_iter()
        .flatten()
        .collect()
}

/// Requires the recorded denial of `want` that names `ids` and charges nothing.
#[track_caller]
fn assert_refused(name: &str, found: &RefusedCall, want: &Refusal, ids: &[MandateId]) {
    let (byte, cause, reason) = want;
    let code = RefusalCode::from_u8(*byte).unwrap();
    assert_eq!(&found.refusal.cause, cause, "{name}");
    assert_eq!(&found.refusal.reason, reason, "{name}");
    assert_eq!(found.refusal.code, code, "{name}");
    let receipt = &found.record.receipt;
    assert_eq!(receipt.verdict(), VerdictV2::Deny(code), "{name}");
    assert_eq!(receipt.chain_ids(), ids, "{name}");
    assert!(receipt.charges().is_empty(), "{name}");
    assert_eq!(found.record.facts, ProfileFacts::new(), "{name}");
}

#[test]
fn every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant() {
    let control = Call::control();
    let (outcome, counts) = control.run(&control.site());
    assert!(matches!(outcome, Ok(GateOutcome::Permitted { .. })));
    let once = Counts {
        opened: 1,
        asked: 1,
        used: 1,
    };
    assert_eq!(counts, once);

    let mut codes = Vec::new();
    for (name, call, want) in rows() {
        let site = call.site();
        let (outcome, counts) = call.run(&site);
        assert_eq!(counts, Counts::default(), "{name}");
        let GateOutcome::Refused(found) = outcome.unwrap() else {
            panic!("{name}: permitted");
        };
        assert_refused(name, &found, &want, &call.ids());
        let stored = site.open().list_receipts().unwrap();
        let [stored] = &stored[..] else {
            panic!("{name}: one receipt");
        };
        assert_eq!(stored.receipt().as_v2(), Some(&found.record.receipt));
        assert_eq!(stored.reason(), Some(want.2.as_str()), "{name}");
        codes.push(want.0);
    }
    codes.dedup();
    let expected = [1, 6, 8, 9, 10, 11, 12, 13, 31, 32, 33, 34, 14, 15, 29];
    assert_eq!(codes, expected);
}

type Change = fn(&mut Call);

/// One defect for each row from 1 to 8, each in a part of the call that no other one touches.
const DEFECTS: [(u8, Change); 8] = [
    (1, |call| call.caller.tenant = None),
    (1, |call| {
        call.chain = verify_mandate_envelopes(&widened()).unwrap();
    }),
    (8, |call| call.caller.actor_key = key(9).key_id()),
    (10, |call| {
        call.revoked = vec![(1, RevocationTarget::Key(key(1).key_id()))];
    }),
    (12, |call| call.operation.resource_kind = "bad.kind".into()),
    (31, |call| call.operation.action = "mail.purge".into()),
    (15, |call| call.operation.resource_id = "org/b".into()),
    (29, |call| call.policy = policy(2, "[]")),
];

#[test]
fn of_two_adjacent_defects_the_earlier_row_gives_the_refusal() {
    for (at, pair) in DEFECTS.windows(2).enumerate() {
        let [(byte, first), (_, second)] = pair else {
            panic!("a pair");
        };
        let alone = Call::changed(first).refusal("alone").refusal;
        assert_eq!(alone.code.as_u8(), *byte, "row {}", at + 1);
        let both = Call::changed(|call| {
            second(call);
            first(call);
        });
        let found = both.refusal("both").refusal;
        assert_eq!(found, alone, "rows {} and {}", at + 1, at + 2);
    }
    let (byte, last) = DEFECTS[7];
    assert_eq!(
        Call::changed(last).refusal("row 8").refusal.code.as_u8(),
        byte
    );
}

/// A clock that moves on one second at each reading.
struct Advancing(Cell<i64>);

impl Clock for Advancing {
    fn now_unix(&self) -> i64 {
        self.0.replace(self.0.get() + 1)
    }
}

#[test]
fn an_early_refusal_quotes_the_time_that_its_receipt_carries() {
    let shut = |_: &Operation| -> Result<support::Shut, ViewUnavailable> { panic!("opened") };
    let call_with = |now, chain: &[VerifiedMandate], caller: &Caller| {
        let control = Call::control();
        let site = control.site();
        let mut gate = control.gate(&site, Advancing(Cell::new(now)));
        let outcome = gate.enforce(call(chain, caller, &control.operation), shut, |_, _| {
            Ok::<(), ()>(())
        });
        match outcome.unwrap() {
            GateOutcome::Refused(refused) => refused,
            GateOutcome::Permitted { .. } => panic!("permitted"),
        }
    };
    let found = call_with(END, &delegated(), &caller());
    let expected =
        format!("hop 0: timestamp {END} outside anchor proof validity window [{START}..{END})");
    assert_eq!(found.refusal.reason, expected);
    assert_eq!(found.record.receipt.timestamp(), END);
}

#[test]
fn an_envelope_that_does_not_verify_is_recorded_without_a_mandate() {
    let mut forged = grants(1, &TERMS);
    forged[1].signature_hex = forged[0].signature_hex.clone();
    let error = verify_mandate_envelopes(&forged).unwrap_err();
    assert!(
        matches!(
            &error,
            PepError::Anchor(AnchorError::ChainHop { hop: 1, .. })
        ),
        "{error:?}"
    );
    let unverified = (
        1,
        RefusalCause::ChainUnverified,
        "chain_unverified".to_string(),
    );
    let mismatch = (
        1,
        RefusalCause::TenantMismatch,
        "tenant_mismatch".to_string(),
    );
    let control = Call::control();
    let stranger = Call::changed(|call| call.caller.tenant = Some(tenant("other")));
    let site = control.site();
    for (call, want) in [(&control, unverified), (&stranger, mismatch)] {
        let mut gate = call.gate(&site, Ticks::at(NOW));
        let found = gate.refuse_unverified(&call.caller, &call.operation);
        let found = found.unwrap();
        assert_refused("unverified", &found, &want, &[]);
        assert_eq!(found.record.receipt.timestamp(), NOW);
        let last = site.open().list_receipts().unwrap().pop().unwrap();
        assert_eq!(last.receipt().as_v2(), Some(&found.record.receipt));
        assert_eq!(last.reason(), Some(want.2.as_str()));
    }
}

#[test]
fn both_envelope_loaders_leave_the_structure_to_the_gate() {
    let registry = AnchorRegistry::default_registry();
    let mut reversed = grants(1, &TERMS);
    reversed.reverse();
    let wider = structure(ChainStructureError::AttenuationFailed {
        hop: 0,
        source: Box::new(NarrowError::ActionWidening {
            action: ActionPat::parse("mail.*").unwrap(),
        }),
    });
    let headless = structure(ChainStructureError::RootHasParent);
    for (signed, want) in [(widened(), wider), (reversed, headless)] {
        // The loader that judges the structure returns nothing that a gate could record.
        let existing = verify_profiled_mandate_chain(&signed);
        assert!(matches!(existing, Err(PepError::ChainStructure(_))));
        let loaded = [
            verify_mandate_envelopes(&signed).unwrap(),
            verify_mandate_envelopes_with(&registry, &signed).unwrap(),
        ];
        for chain in loaded {
            let call = Call::changed(|call| call.chain = chain);
            assert_refused("loaded", &call.refusal("loaded"), &want, &call.ids());
        }
    }
    let nothing = [
        verify_mandate_envelopes(&[]),
        verify_mandate_envelopes_with(&registry, &[]),
    ];
    for loaded in nothing {
        assert!(matches!(
            loaded,
            Err(PepError::Anchor(AnchorError::EmptyChain))
        ));
    }
}

#[test]
fn a_forged_stored_revocation_is_an_error_where_a_chain_is_judged() {
    let signed = revocation(1, RevocationTarget::Mandate(MandateId::sha256(b"another")));
    let signature = &signed.signature_hex;
    let forged = [&signature[64..], &signature[..64]].concat();
    for row in [0, 1] {
        let call = Call::changed(DEFECTS[row].1);
        let site = call.site();
        site.store(&signed, &forged);
        let (outcome, counts) = call.run(&site);
        let error = outcome.unwrap_err();
        assert!(
            matches!(&error, LedgerError::RevocationAuthentication { seq: 1, .. }),
            "{error:?}"
        );
        assert_eq!(counts, Counts::default());
        assert!(site.open().list_receipts().unwrap().is_empty());

        let mut gate = call.gate(&site, Ticks::at(NOW));
        let found = gate.refuse_unverified(&caller(), &call.operation).unwrap();
        assert_eq!(found.refusal.cause, RefusalCause::ChainUnverified);
        assert_eq!(found.record.receipt.chain_ids(), []);
        assert_eq!(site.open().list_receipts().unwrap().len(), 1);
    }
}

#[test]
fn a_clock_outside_the_receipt_range_is_an_error_for_another_tenant() {
    let call = Call::changed(|call| {
        call.caller.tenant = None;
        call.now = i64::MAX;
    });
    let site = call.site();
    let (outcome, counts) = call.run(&site);
    assert!(matches!(outcome, Err(LedgerError::Integrity(_))));
    assert_eq!(counts, Counts::default());
    assert!(site.open().list_receipts().unwrap().is_empty());
}

#[test]
fn a_revocation_that_the_server_adds_refuses_beside_the_stored_ones() {
    let elsewhere = RevocationTarget::Mandate(MandateId::sha256(b"another"));
    let mut call = Call::changed(|call| call.revoked = vec![(1, elsewhere)]);
    let (outcome, _) = call.run(&call.site());
    assert!(matches!(outcome, Ok(GateOutcome::Permitted { .. })));

    let id = call.ids()[1];
    let own = verify_revocation(&revocation(1, RevocationTarget::Mandate(id))).unwrap();
    let revocation_id = own.ast.revocation_id();
    call.known.insert(own).unwrap();
    let deny = DenyReason::MandateRevoked {
        hop: 1,
        mandate_id: id,
        revocation_id,
    };
    let reason = deny.to_string();
    let want = (9, RefusalCause::Revoked(deny), reason);
    let found = call.refusal("added");
    assert_refused("added", &found, &want, &call.ids());
    assert_eq!(found.record.revocations.len(), 2);
}

#[test]
fn a_gate_is_not_made_from_another_definition_than_the_reference_names() {
    let revision = DEFINITION.replace("Encoded size", "Encoded length");
    let made = ResourceGate::new(
        policy(1, "[]"),
        reference(),
        revision.as_bytes(),
        Site::new().open(),
        Ticks::at(NOW),
    );
    let mismatch = ProfileRegistryError::DigestMismatch(reference());
    assert_eq!(made.err(), Some(mismatch));
}

/// Judges a recorded decision again with the pure functions of core, from the returned record and
/// the server's own inputs alone.
fn replay(call: &Call, record: &DecisionRecord) -> ResourceRuling {
    let registry = ProfileRegistry::build(&[(reference(), DEFINITION.as_bytes())]).unwrap();
    let request = call.request();
    let question = ResourceQuestion {
        chain: &call.chain,
        registry: &registry,
        policy: &call.policy,
        caller_tenant: call.caller.tenant.as_ref(),
        request: &request,
        blinding: EvidenceBlinding::new(BLINDING),
    };
    let state = ResourceState {
        usage: &record.usage,
        revocations: &record.revocations,
        prev_receipt_hash: record.receipt.prev_receipt_hash(),
        now: record.receipt.timestamp(),
    };
    let ruling = authorize_resource(&question, &record.facts, &state).unwrap();
    // An early refusal is also what the first transaction judged.
    if let ResourceScreen::Refused(early) = screen_resource(&question, &state).unwrap() {
        assert_eq!(ruling, ResourceRuling::Refused(early));
    }
    ruling
}

/// What the pre-gate builder gives for a refusal that carries no evidence.
fn built(call: &Call, ids: Vec<MandateId>, record: &DecisionRecord) -> ReceiptV2 {
    let receipt = &record.receipt;
    let previous = receipt.prev_receipt_hash();
    build_denial_receipt_v2(ids, &call.request(), receipt.timestamp(), previous).unwrap()
}

#[test]
fn every_early_refusal_is_reproduced_byte_for_byte_from_its_record() {
    for (name, call, _) in rows() {
        let RefusedCall { refusal, record } = call.refusal(name);
        let again = replay(&call, &record);
        let ResourceRuling::Refused(refused) = &again else {
            panic!("{name}: permitted");
        };
        assert_eq!(refused.refusal, refusal, "{name}");
        assert_eq!(refused.receipt.encode(), record.receipt.encode(), "{name}");
        if refusal.code.as_u8() == 1 {
            assert_eq!(built(&call, call.ids(), &record), record.receipt, "{name}");
        }
        // Without the revocations that the record returns, a revoked grant is another decision.
        if matches!(refusal.cause, RefusalCause::Revoked(_)) {
            let mut without = record.clone();
            without.revocations = RevocationSnapshot::new();
            assert_ne!(replay(&call, &without), again, "{name}");
        }
    }
}

/// Runs `call` on `site` with the facts that `size` bytes give, and returns its record.
fn decided(call: &Call, site: &Site, size: i64) -> DecisionRecord {
    decided_while(call, site, size, || ())
}

/// As [`decided`], with something that happens while the resource is opened.
fn decided_while(call: &Call, site: &Site, size: i64, meanwhile: impl Fn()) -> DecisionRecord {
    struct Sized(i64);
    impl FactProvider for Sized {
        fn observe(&mut self, query: &FactQuery<'_>) -> support::Answer {
            let mut facts = ProfileFacts::new();
            for (field, item) in support::sound(query, NOW).iter() {
                let Supplied::Observed(seen) = item else {
                    panic!("a sound observation");
                };
                let mut seen = seen.clone();
                if field == "m.size" {
                    seen.value = Scalar::Int(self.0);
                }
                facts.insert_verified(field, seen).unwrap();
            }
            Ok(facts)
        }
    }
    let outcome = call.gate(site, Ticks::at(NOW)).enforce(
        support::call(&call.chain, &call.caller, &call.operation),
        |_| {
            meanwhile();
            Ok(Sized(size))
        },
        |_, _| Ok::<(), ()>(()),
    );
    match outcome.unwrap() {
        GateOutcome::Permitted { record, .. } => record,
        GateOutcome::Refused(refused) => refused.record,
    }
}

#[test]
fn a_judged_decision_is_reproduced_from_its_record_and_from_nothing_less() {
    let call = Call::control();
    let site = call.site();
    let first = decided(&call, &site, 32);
    let permit = decided(&call, &site, 32);
    let condition = decided(&call, &site, 65);
    for _ in 0..3 {
        decided(&call, &site, 32);
    }
    let exhausted = decided(&call, &site, 32);
    for (name, record, byte) in [
        ("first permit", &first, None),
        ("permit", &permit, None),
        ("failed condition", &condition, Some(19)),
        ("exhausted limit", &exhausted, Some(21)),
    ] {
        let again = replay(&call, record);
        let (receipt, code) = match &again {
            ResourceRuling::Permit(receipt) => (receipt, None),
            ResourceRuling::Refused(refused) => {
                (&refused.receipt, Some(refused.refusal.code.as_u8()))
            }
        };
        assert_eq!(receipt.encode(), record.receipt.encode(), "{name}");
        assert_eq!(code, byte, "{name}");
        // One returned input less, and the result is another one.
        let mut without_facts = record.clone();
        without_facts.facts = ProfileFacts::new();
        assert_ne!(replay(&call, &without_facts), again, "{name}");
    }
    let mut unspent = permit.clone();
    unspent.usage = QuotaSnapshot::new();
    assert_ne!(
        replay(&call, &unspent),
        ResourceRuling::Permit(permit.receipt)
    );
    let mut unspent = exhausted.clone();
    unspent.usage = QuotaSnapshot::new();
    assert!(matches!(replay(&call, &unspent), ResourceRuling::Permit(_)));
}

/// The stored revocation reached only the second transaction, so the record has to return it.
#[test]
fn a_decision_on_a_revocation_during_the_call_is_reproduced_from_its_record() {
    let call = Call::control();
    let site = call.site();
    let root = RevocationTarget::Mandate(call.ids()[0]);
    let record = decided_while(&call, &site, 32, || site.revoke(1, root.clone()));
    let ResourceRuling::Refused(again) = replay(&call, &record) else {
        panic!("permitted");
    };
    assert!(matches!(again.refusal.cause, RefusalCause::Revoked(_)));
    assert_eq!(again.receipt.encode(), record.receipt.encode());
    let mut without = record;
    without.revocations = RevocationSnapshot::new();
    let without = replay(&call, &without);
    assert!(matches!(without, ResourceRuling::Permit(_)));
}

#[test]
fn a_refusal_without_a_view_or_without_a_chain_is_reproduced_from_its_record() {
    let call = Call::control();
    let site = call.site();
    decided(&call, &site, 32);
    let mut gate = call.gate(&site, Ticks::at(NOW));
    let outcome = gate.enforce(
        support::call(&call.chain, &call.caller, &call.operation),
        |_| Err::<support::Shut, _>(ViewUnavailable),
        |_, _| Ok::<(), ()>(()),
    );
    let GateOutcome::Refused(unopened) = outcome.unwrap() else {
        panic!("permitted");
    };
    let unverified = gate.refuse_unverified(&call.caller, &call.operation);
    let unverified = unverified.unwrap();

    let registry = ProfileRegistry::build(&[(reference(), DEFINITION.as_bytes())]).unwrap();
    let request = call.request();
    let question = ResourceQuestion {
        chain: &call.chain,
        registry: &registry,
        policy: &call.policy,
        caller_tenant: call.caller.tenant.as_ref(),
        request: &request,
        blinding: EvidenceBlinding::new(BLINDING),
    };
    let record = &unopened.record;
    let state = ResourceState {
        usage: &record.usage,
        revocations: &record.revocations,
        prev_receipt_hash: record.receipt.prev_receipt_hash(),
        now: NOW,
    };
    let again = refuse_unavailable_resource(&question, &state).unwrap();
    assert_eq!(again.receipt.encode(), record.receipt.encode());
    assert_eq!(again.refusal, unopened.refusal);
    assert_eq!(built(&call, call.ids(), record), record.receipt);

    let record = &unverified.record;
    let previous = record.receipt.prev_receipt_hash();
    let tenant = call.caller.tenant.as_ref();
    let again = refuse_unverified_resource(&call.policy, tenant, &request, NOW, previous);
    let again = again.unwrap();
    assert_eq!(again.receipt.encode(), record.receipt.encode());
    assert_eq!(again.refusal, unverified.refusal);
    assert_eq!(built(&call, vec![], record), record.receipt);
}

//! The pure judgment of the resource gate: typed causes, the order of its rows, the mandates each
//! receipt names and replay (HF-203).

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared profiled cases"
)]
#[path = "common/profiled_cases.rs"]
mod cases;

use std::collections::BTreeMap;

use cases::{
    chain, edit, fact_defects, key, pin, proof, refused, signed_defects, size, vocabulary_defects,
    Case, CHILD, END, NOW, OPS, PREV, ROOT, START,
};
use handfest_core::ast::{ActionPat, ActorDecl, KeyId, MandateId};
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::evidence::EvidenceRequirement;
use handfest_core::gate::{
    authorize_resource, refuse_unavailable_resource, refuse_unverified_resource, screen_resource,
    ChainStructureError, DenyReason, RefusalCause, RefusedResource, ResourceQuestion,
    ResourceRefusal, ResourceRuling, ResourceScreen, ResourceState, RuntimeChainError,
    VerifiedMandate, VerifiedRevocation,
};
use handfest_core::lattice::NarrowError;
use handfest_core::profile::{
    ProfileChainError, ProfileDigest, ProfileFacts, ProfileGrantError, ProfileRef, ProfileRefusal,
    ProfileRefusalCode as Code, ProfileRegistry,
};
use handfest_core::receipt::{
    EvidenceBlinding, EvidenceState, ReceiptError, ReceiptField, ReceiptV2, RefusalCode, VerdictV2,
};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::trust::{TenantId, TrustBinding, TrustCause, TrustDenial, TrustPolicy};
use handfest_core::{ActorKind, Verdict};

/// A revocation of `target` by the holder of `by`, in force well before every decision here.
fn revocation(by: &KeyId, target: RevocationTarget) -> VerifiedRevocation {
    let actor = ActorDecl::new(ActorKind::Org, "A", by.clone(), BTreeMap::new()).unwrap();
    let ast = RevocationAst::new(actor, target, 1_000, None).unwrap();
    VerifiedRevocation::legacy(ast, proof(by, 1_000, 2_000))
}

fn revoked(mut case: Case, by: &KeyId, target: RevocationTarget) -> Case {
    case.revocations.insert(revocation(by, target)).unwrap();
    case
}

/// Outcomes and frame digests were recorded at the planning base `30965c2`.
#[test]
fn typed_causes_change_no_output_of_the_two_profile_aware_evaluators() {
    let control = Case::control();
    let mut expired = control.clone();
    expired.now = END;
    let signed = control
        .clone()
        .alter("m.size", |seen| seen.value = size(65));
    let root = RevocationTarget::Mandate(control.id(0));
    let gone = revoked(control.clone(), &key(1), root);
    let deny = |reason: &str| {
        (
            Verdict::Deny {
                reason: reason.into(),
            },
            None,
        )
    };
    let rows = [
        (
            "permit",
            control,
            (Verdict::Permit, None),
            "sha256:06446faf8d51c685ab96a1f64915f59d6dda6cc065cc90d1694b9226d7a6dd9a",
        ),
        (
            "signed term",
            signed,
            refused(Code::PredicateFailed, Some(0), Some("m.size")),
            "sha256:c8696d44d092244e4a7f629a6b058a2b3e9995802877ce99a578f41f3fcb2856",
        ),
        (
            "expired",
            expired,
            deny("hop 0: timestamp 9000 outside anchor proof validity window [1000..9000)"),
            "sha256:98df3894253c296d10058592c6e911af4d2de7a712a5065f07a071bd7685c3eb",
        ),
        (
            "revoked",
            gone,
            deny("hop 0: mandate sha256:684cb8862c538b50026df3ef01b91e6913321e922594214e80762824fde96870 revoked by sha256:e70b5a8716ec8439c8295c21ffb277dfda977cc214db9c2fcc28fbdb24058915"),
            "sha256:16bcb7636196691b283bd080930d6a2a55bb672fb4c44a2a7c970313b26c442a",
        ),
    ];
    for (name, case, outcome, frame) in rows {
        let decision = case.decide_v2();
        let digest = MandateId::sha256(&decision.receipt.encode()).to_string();
        assert_eq!(digest, frame, "{name}");
        assert_eq!((decision.verdict, decision.refusal), outcome, "{name}");
        assert_eq!(case.decide_v1(), outcome, "{name}");
    }
}

/// The policy of tenant `acme`: `owner` owns every mailbox and object, and every grant needs
/// `evidence` if it is given.
fn policy(owner: usize, evidence: Option<&str>) -> TrustPolicy {
    let require = evidence.map_or(String::new(), |name| {
        format!(r#"{{"evidence": "{name}", "hop": "leaf"}}"#)
    });
    let rule = |kind: &str| {
        format!(
            r#"{{"tenant": "acme", "resource_kind": "{kind}", "resource_pattern": "org/*", "actions": ["mail.*", "object.*"], "owners": ["{}"], "require": [{require}]}}"#,
            key(owner)
        )
    };
    let text = format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{}, {}]}}"#,
        rule("mailbox"),
        rule("object")
    );
    TrustPolicy::from_json_bytes(text.as_bytes()).unwrap()
}

fn tenant(name: &str) -> Option<TenantId> {
    Some(TenantId::parse(name).unwrap())
}

/// One call of a server: the decision inputs, its policy, the caller's tenant and its definition.
#[derive(Clone)]
struct Call {
    case: Case,
    policy: TrustPolicy,
    tenant: Option<TenantId>,
    /// ID and bytes of the one definition the gate holds.
    held: (&'static str, String),
}

impl From<Case> for Call {
    fn from(case: Case) -> Self {
        let held = ("ops.v1", case.body.clone());
        Self {
            case,
            policy: policy(1, None),
            tenant: tenant("acme"),
            held,
        }
    }
}

impl Call {
    fn control() -> Self {
        Case::control().into()
    }

    fn changed(change: impl FnOnce(&mut Self)) -> Self {
        let mut call = Self::control();
        change(&mut call);
        call
    }

    fn binding(&self) -> TrustBinding {
        self.policy.clone().bind(tenant("acme")).unwrap()
    }

    fn ask<T>(&self, judge: impl FnOnce(&ResourceQuestion<'_>, &ResourceState<'_>) -> T) -> T {
        let (id, body) = &self.held;
        let reference = ProfileRef::new(*id, ProfileDigest::sha256(body.as_bytes())).unwrap();
        let registry = ProfileRegistry::build(&[(reference, body.as_bytes())]).unwrap();
        let question = ResourceQuestion {
            chain: &self.case.chain,
            registry: &registry,
            policy: &self.binding(),
            caller_tenant: self.tenant.as_ref(),
            request: &self.case.request,
            blinding: EvidenceBlinding::new(self.case.blinding),
        };
        let state = ResourceState {
            usage: &self.case.usage,
            revocations: &self.case.revocations,
            prev_receipt_hash: self.case.prev,
            now: self.case.now,
        };
        judge(&question, &state)
    }

    /// The refusal of the screen, or `None` when it is clear.
    fn screen(&self) -> Result<Option<RefusedResource>, ReceiptError> {
        self.ask(|question, state| {
            Ok(match screen_resource(question, state)? {
                ResourceScreen::Clear(resolved) => {
                    let ids: Vec<_> = self
                        .case
                        .chain
                        .iter()
                        .map(|vm| vm.ast.mandate_id())
                        .collect();
                    assert_eq!(resolved.chain_ids(), ids);
                    None
                }
                ResourceScreen::Refused(refused) => Some(refused),
            })
        })
    }

    fn unavailable(&self) -> Result<RefusedResource, ReceiptError> {
        self.ask(refuse_unavailable_resource)
    }

    fn authorize(&self) -> Result<ResourceRuling, ReceiptError> {
        let facts = self.case.facts();
        self.ask(|question, state| authorize_resource(question, &facts, state))
    }

    fn unverified(&self) -> Result<RefusedResource, ReceiptError> {
        let case = &self.case;
        let tenant = self.tenant.as_ref();
        refuse_unverified_resource(&self.binding(), tenant, &case.request, case.now, case.prev)
    }

    fn denial(&self) -> RefusedResource {
        match self.authorize().unwrap() {
            ResourceRuling::Refused(refused) => refused,
            ResourceRuling::Permit(_) => panic!("permitted"),
        }
    }

    fn permit(&self) -> ReceiptV2 {
        match self.authorize().unwrap() {
            ResourceRuling::Permit(receipt) => receipt,
            ResourceRuling::Refused(refused) => panic!("{refused:?}"),
        }
    }

    fn trust(&self, cause: TrustCause) -> RefusalCause {
        RefusalCause::Trust(TrustDenial {
            policy: self.policy.id(),
            tenant: tenant("acme"),
            cause,
        })
    }

    /// Requires a refusal with this byte, cause and reason that names every grant given, charges
    /// nothing, follows the previous receipt and decodes again.
    #[track_caller]
    fn check(&self, name: &str, found: &RefusedResource, want: &(u8, RefusalCause, String)) {
        let ids: Vec<_> = self
            .case
            .chain
            .iter()
            .map(|vm| vm.ast.mandate_id())
            .collect();
        self.check_naming(name, found, want, &ids);
    }

    #[track_caller]
    fn check_naming(
        &self,
        name: &str,
        found: &RefusedResource,
        (byte, cause, reason): &(u8, RefusalCause, String),
        ids: &[MandateId],
    ) {
        let code = RefusalCode::from_u8(*byte).unwrap();
        let refusal = ResourceRefusal {
            code,
            reason: reason.clone(),
            cause: cause.clone(),
        };
        assert_eq!(found.refusal, refusal, "{name}");
        let receipt = &found.receipt;
        assert_eq!(receipt.verdict(), VerdictV2::Deny(code), "{name}");
        assert_eq!(receipt.chain_ids(), ids, "{name}");
        assert!(receipt.charges().is_empty(), "{name}");
        assert_eq!(receipt.prev_receipt_hash(), Some(PREV), "{name}");
        assert_eq!(receipt.timestamp(), self.case.now, "{name}");
        assert_eq!(receipt.actor_key(), &self.case.request.actor_key, "{name}");
        let evaluated = matches!(receipt.evidence(), EvidenceState::Evaluated(_));
        assert_eq!(evaluated, *byte != 1, "{name}");
        assert_eq!(&ReceiptV2::decode(&receipt.encode()).unwrap(), receipt);
    }
}

fn profile(code: Code, hop: Option<usize>, field: Option<&str>) -> RefusalCause {
    let field = field.map(str::to_string);
    RefusalCause::Profile(ProfileRefusal { code, hop, field })
}

fn structure(error: ChainStructureError) -> RefusalCause {
    RefusalCause::Grants(ProfileChainError::Structure(error))
}

fn attenuation(source: NarrowError) -> RefusalCause {
    let source = Box::new(source);
    structure(ChainStructureError::AttenuationFailed { hop: 0, source })
}

fn widened() -> Vec<VerifiedMandate> {
    let child = edit(CHILD, "mail.send", "mail.*");
    chain(Some(&pin(OPS)), &[CHILD, &child])
}

type Row = (&'static str, Call, (u8, RefusalCause, String));

/// Every refusal of rows 1 to 8, in their order. Each case differs from the control in one respect.
fn early_refusals() -> Vec<Row> {
    let mut rows = grant_refusals();
    rows.extend(evaluated_refusals());
    rows
}

/// Rows 1 and 2, whose receipts carry the code 1.
fn grant_refusals() -> Vec<Row> {
    let foreign = |found: Option<TenantId>| Call::changed(|call| call.tenant = found);
    let given = |chain: Vec<VerifiedMandate>| Call::changed(|call| call.case.chain = chain);
    let reversed = {
        let mut chain = Case::control().chain;
        chain.reverse();
        chain
    };
    let undeclared = [&edit(ROOT, "mail.*", "mail.purge")[..]];
    let undeclared = chain(Some(&pin(OPS)), &undeclared);
    let revision = edit(OPS, "Encoded size", "Encoded length");
    let other = edit(OPS, r#""id": "ops.v1""#, r#""id": "ops.v2""#);
    let mut mixed = Case::control().chain;
    let words = render_canonical(&mixed[1].ast);
    let words = edit(&words, &pin(OPS).to_string(), &pin(&revision).to_string());
    mixed[1].ast = parse_mandate(&words).unwrap();
    let mismatch = NarrowError::ProfileMismatch {
        parent: Some(pin(OPS)),
        child: Some(pin(&revision)),
    };
    let attenuated = attenuation(NarrowError::ActionWidening {
        action: ActionPat::parse("mail.*").unwrap(),
    });
    let grant = RefusalCause::Grants(ProfileChainError::Grant {
        hop: 0,
        source: ProfileGrantError::UndeclaredAction(ActionPat::parse("mail.purge").unwrap()),
    });
    let unprofiled = chain(None, &[ROOT, CHILD]);
    let required = RefusalCause::Grants(ProfileChainError::BindingRequired);
    let revision_unknown = RefusalCause::Grants(ProfileChainError::UnknownRevision(pin(OPS)));
    let id_unknown = RefusalCause::Grants(ProfileChainError::UnknownId(pin(OPS)));
    let held = |id, body: &str| Call::changed(|call| call.held = (id, body.to_string()));
    let rows = [
        (
            "other tenant",
            foreign(tenant("other")),
            RefusalCause::TenantMismatch,
            "tenant_mismatch",
        ),
        (
            "no tenant",
            foreign(None),
            RefusalCause::TenantMismatch,
            "tenant_mismatch",
        ),
        (
            "widened child",
            given(widened()),
            attenuated,
            "attenuation_failed",
        ),
        (
            "reversed",
            given(reversed),
            structure(ChainStructureError::RootHasParent),
            "attenuation_failed",
        ),
        (
            "no grant",
            given(vec![]),
            structure(ChainStructureError::EmptyChain),
            "attenuation_failed",
        ),
        (
            "mixed pins",
            given(mixed),
            attenuation(mismatch),
            "profile_mismatch",
        ),
        (
            "no pin",
            given(unprofiled),
            required,
            "profile_binding_required",
        ),
        (
            "other revision",
            held("ops.v1", &revision),
            revision_unknown,
            "profile_unknown_revision",
        ),
        (
            "other definition",
            held("ops.v2", &other),
            id_unknown,
            "profile_unknown_id",
        ),
        (
            "undeclared term",
            given(undeclared),
            grant,
            "profile_undeclared_action",
        ),
    ];
    rows.into_iter()
        .map(|(name, call, cause, reason)| (name, call, (1, cause, reason.to_string())))
        .collect()
}

/// Rows 3 to 8, whose receipts carry the evidence of the checks so far.
fn evaluated_refusals() -> Vec<Row> {
    let case = |change: &dyn Fn(&mut Case)| Call::changed(|call| change(&mut call.case));
    let proved = |name, byte, call: Call, error: RuntimeChainError| {
        let reason = error.to_string();
        (name, call, (byte, RefusalCause::Proof(error), reason))
    };
    let mut rows = vec![
        proved(
            "clock out of range",
            4,
            case(&|case| case.now = i64::MAX),
            RuntimeChainError::InvalidTimestamp {
                timestamp: i64::MAX,
            },
        ),
        proved(
            "expired",
            6,
            case(&|case| case.now = END),
            RuntimeChainError::OutsideProofValidityWindow {
                hop: 0,
                now: END,
                valid_from: START,
                valid_until: END,
            },
        ),
        proved(
            "another actor",
            8,
            case(&|case| case.request.actor_key = key(9)),
            RuntimeChainError::ActorKeyMismatch {
                expected: key(3),
                actual: key(9),
            },
        ),
    ];
    rows.extend(revocations());
    for (name, byte, reason, change) in [
        (
            "action syntax",
            11,
            "invalid concrete action 'mail.*'",
            ("mail.*", "mailbox", "org/a"),
        ),
        (
            "kind syntax",
            12,
            "invalid resource kind 'bad.kind'",
            ("mail.send", "bad.kind", "org/a"),
        ),
        (
            "ID syntax",
            13,
            "invalid resource id \"org\\n/a\"",
            ("mail.send", "mailbox", "org\n/a"),
        ),
    ] {
        let call = Case::control().asking(change.0, change.1, change.2).into();
        rows.push((
            name,
            call,
            (byte, RefusalCause::Operation, reason.to_string()),
        ));
    }
    for defect in vocabulary_defects() {
        let cause = profile(defect.code, None, None);
        let reason = defect.code.as_str().to_string();
        rows.push((
            defect.name,
            defect.case.into(),
            (defect.byte, cause, reason),
        ));
    }
    rows.extend(scope_and_policy());
    rows
}

/// A revoked grant and a revoked key, each at the middle one of three grants.
fn revocations() -> [Row; 2] {
    let bare = || {
        let mut case = Case::control();
        case.chain = chain(Some(&pin(OPS)), &[ROOT, CHILD, CHILD]);
        case.request.actor_key = key(4);
        case
    };
    let row = |name, byte, by: &KeyId, target: RevocationTarget| {
        let revocation_id = revocation(by, target.clone()).ast.revocation_id();
        let deny = match target.clone() {
            RevocationTarget::Mandate(mandate_id) => DenyReason::MandateRevoked {
                hop: 1,
                mandate_id,
                revocation_id,
            },
            RevocationTarget::Key(key_id) => DenyReason::KeyRevoked {
                hop: 1,
                key_id,
                revocation_id,
            },
        };
        let reason = deny.to_string();
        let call = Call::from(revoked(bare(), by, target));
        (name, call, (byte, RefusalCause::Revoked(deny), reason))
    };
    let middle = RevocationTarget::Mandate(bare().id(1));
    [
        row("middle grant revoked", 9, &key(1), middle),
        row(
            "middle key revoked",
            10,
            &key(3),
            RevocationTarget::Key(key(3)),
        ),
    ]
}

/// Rows 7 and 8.
fn scope_and_policy() -> Vec<Row> {
    let scoped = |name, byte, code: Code, hop, call: Call| {
        let reason = code.as_str().to_string();
        (name, call, (byte, profile(code, Some(hop), None), reason))
    };
    let ask = |action, id| Call::from(Case::control().asking(action, "mailbox", id));
    let narrow_root = {
        let mut call = ask("mail.archive", "org/a");
        call.case.chain = chain(Some(&pin(OPS)), &[CHILD, CHILD]);
        call
    };
    let mut rows = vec![
        scoped("root action", 14, Code::ActionNotAllowed, 0, narrow_root),
        scoped(
            "child action",
            14,
            Code::ActionNotAllowed,
            1,
            ask("mail.archive", "org/a"),
        ),
        scoped(
            "child resource",
            15,
            Code::ResourceNotMatched,
            1,
            ask("mail.send", "org/b"),
        ),
    ];
    let unmet = TrustCause::UnmetEvidence {
        hop: 1,
        requirement: EvidenceRequirement::UserPresence,
    };
    let uncovered = {
        let text = r#"{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{"tenant": "other", "resource_kind": "mailbox", "resource_pattern": "org/*", "actions": ["mail.*"], "owners": ["OWNER"], "require": []}]}"#;
        let text = text.replace("OWNER", &key(1).to_string());
        TrustPolicy::from_json_bytes(text.as_bytes()).unwrap()
    };
    for (name, policy, cause) in [
        (
            "other owner",
            policy(2, None),
            TrustCause::UntrustedOwnerRoot,
        ),
        (
            "another tenant's rule",
            uncovered,
            TrustCause::NoApplicableRule,
        ),
        ("unmet evidence", policy(1, Some("user_presence")), unmet),
    ] {
        let call = Call::changed(|call| call.policy = policy);
        let cause = call.trust(cause);
        let RefusalCause::Trust(denial) = &cause else {
            unreachable!("a trust cause")
        };
        let reason = denial.to_string();
        rows.push((name, call, (29, cause, reason)));
    }
    rows
}

#[test]
fn every_early_row_refuses_with_its_own_cause_and_names_every_grant_given() {
    assert_eq!(Call::control().screen(), Ok(None));
    let mut bytes = Vec::new();
    for (name, call, want) in early_refusals() {
        let found = call.screen().unwrap().unwrap_or_else(|| panic!("{name}"));
        call.check(name, &found, &want);
        // The commit and a view that does not open judge the same rows again.
        assert_eq!(
            call.authorize(),
            Ok(ResourceRuling::Refused(found.clone())),
            "{name}"
        );
        assert_eq!(call.unavailable().as_ref(), Ok(&found), "{name}");
        // Neither defective facts nor exhausted usage is read, so neither changes the bytes.
        let mut spoiled = call.clone();
        spoiled.case.items.clear();
        for vm in &call.case.chain {
            spoiled.case.usage.set_calls(vm.ast.mandate_id(), u64::MAX);
        }
        assert_eq!(spoiled.screen(), Ok(Some(found.clone())), "{name}");
        if matches!(want.0, 3..=13 | 31..=34) {
            let early = call.case.refuse_early().unwrap();
            assert_eq!(early.receipt.encode(), found.receipt.encode(), "{name}");
        }
        bytes.push(want.0);
    }
    bytes.dedup();
    let expected = [1, 4, 6, 8, 9, 10, 11, 12, 13, 31, 32, 33, 34, 14, 15, 29];
    assert_eq!(bytes, expected);
}

type Change = fn(&mut Call);

/// One defect for each row, each in a part of the call that no other one touches, so that any two
/// can meet. Row 9 is the view that does not open and has no defect of its own.
fn defects() -> [(usize, Change); 10] {
    [
        (1, |call| call.tenant = tenant("other")),
        (2, |call| call.case.chain = widened()),
        (3, |call| call.case.request.actor_key = key(9)),
        (4, |call| {
            let by = key(1);
            let key = RevocationTarget::Key(by.clone());
            call.case.revocations.insert(revocation(&by, key)).unwrap();
        }),
        (5, |call| {
            call.case.request.resource_kind = "bad.kind".into()
        }),
        (6, |call| call.case.request.action = "mail.purge".into()),
        (7, |call| call.case.request.resource_id = "org/b".into()),
        (8, |call| call.policy = policy(2, None)),
        (10, |call| call.case.items.clear()),
        (11, |call| {
            for hop in [0, 1] {
                let id = call.case.id(hop);
                call.case.usage.set_calls(id, u64::MAX);
            }
        }),
    ]
}

#[test]
fn of_two_defects_the_earlier_row_gives_the_refusal() {
    let codes = [1, 1, 8, 10, 12, 31, 15, 29, 35, 20];
    let defects = defects();
    for (at, (row, first)) in defects.iter().enumerate() {
        let alone = Call::changed(first).denial().refusal;
        assert_eq!(alone.code.as_u8(), codes[at], "row {row} alone");
        for (later, second) in &defects[at + 1..] {
            // Made in the other order, so that the order of the changes shows nothing.
            let mut both = Call::changed(second);
            first(&mut both);
            let found = both.denial().refusal;
            assert_eq!(found, alone, "rows {row} and {later}");
        }
        // A view that does not open is reported only when rows 1 to 8 pass.
        let unavailable = Call::changed(first).unavailable().unwrap().refusal;
        if *row < 9 {
            assert_eq!(unavailable, alone, "row {row} and row 9");
        } else {
            assert_eq!(unavailable.cause, RefusalCause::ResourceUnavailable);
        }
    }
}

#[test]
fn an_unavailable_resource_names_every_grant_and_never_carries_a_time_out_of_range() {
    let call = Call::control();
    let want = (
        1,
        RefusalCause::ResourceUnavailable,
        "resource_unavailable".to_string(),
    );
    call.check("row 9", &call.unavailable().unwrap(), &want);
    for now in [i64::MIN, i64::MAX] {
        let late = Call::changed(|call| call.case.now = now);
        let found = late.unavailable().unwrap();
        let error = RuntimeChainError::InvalidTimestamp { timestamp: now };
        let reason = error.to_string();
        late.check("row 3", &found, &(4, RefusalCause::Proof(error), reason));
    }
}

#[test]
fn an_unverified_envelope_names_no_grant_and_is_refused_after_the_tenant() {
    let call = Call::control();
    let want = (
        1,
        RefusalCause::ChainUnverified,
        "chain_unverified".to_string(),
    );
    call.check_naming("unverified", &call.unverified().unwrap(), &want, &[]);
    for tenant in [tenant("other"), None] {
        let foreign = Call::changed(|call| call.tenant = tenant);
        let want = (
            1,
            RefusalCause::TenantMismatch,
            "tenant_mismatch".to_string(),
        );
        foreign.check_naming("tenant", &foreign.unverified().unwrap(), &want, &[]);
    }
}

#[test]
fn a_single_tenant_policy_takes_only_a_caller_without_a_tenant() {
    let text = r#"{"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [{"resource_kind": "mailbox", "resource_pattern": "org/*", "actions": ["mail.*"], "owners": ["OWNER"], "require": []}]}"#;
    let text = text.replace("OWNER", &key(1).to_string());
    let policy = TrustPolicy::from_json_bytes(text.as_bytes()).unwrap();
    let binding = policy.bind(None).unwrap();
    let case = Case::control();
    for (caller, reason) in [
        (None, "chain_unverified"),
        (tenant("acme"), "tenant_mismatch"),
    ] {
        let (request, prev) = (&case.request, case.prev);
        let refused =
            refuse_unverified_resource(&binding, caller.as_ref(), request, NOW, prev).unwrap();
        assert_eq!(refused.refusal.reason, reason);
    }
}

#[test]
fn a_time_that_no_pre_gate_receipt_can_carry_is_an_error_on_rows_1_and_2() {
    let error = ReceiptError::InvalidReceiptField(ReceiptField::Timestamp);
    for now in [i64::MIN, i64::MAX] {
        for (name, mut call, _) in grant_refusals() {
            call.case.now = now;
            assert_eq!(call.screen(), Err(error), "{name}");
            assert_eq!(call.authorize(), Err(error), "{name}");
            assert_eq!(call.unavailable(), Err(error), "{name}");
        }
        let call = Call::changed(|call| call.case.now = now);
        assert_eq!(call.unverified(), Err(error));
    }
}

#[test]
fn an_observation_or_signed_condition_refuses_as_the_profiled_evaluator_does() {
    let mut bytes = Vec::new();
    for defect in fact_defects().into_iter().chain(signed_defects()) {
        // The gate judges these two before any observation: see the early rows.
        if matches!(defect.byte, 14 | 15) {
            continue;
        }
        let cause = profile(defect.code, defect.hop, defect.field);
        let call = Call::from(defect.case);
        assert_eq!(call.screen(), Ok(None), "{}", defect.name);
        let found = call.denial();
        let want = (defect.byte, cause, defect.code.as_str().to_string());
        call.check(defect.name, &found, &want);
        assert_eq!(
            found.receipt,
            call.case.decide_v2().receipt,
            "{}",
            defect.name
        );
        bytes.push(defect.byte);
    }
    bytes.sort_unstable();
    bytes.dedup();
    let expected = [
        19, 20, 21, 25, 26, 27, 28, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
    ];
    assert_eq!(bytes, expected);
}

#[test]
fn a_permit_has_the_bytes_of_the_profiled_evaluator_and_every_input_can_change_the_result() {
    let control = Call::control();
    let receipt = control.permit();
    assert_eq!(receipt.verdict(), VerdictV2::Permit);
    assert_eq!(receipt.encode(), control.case.decide_v2().receipt.encode());
    assert_eq!(control.permit(), receipt, "the same inputs reproduce it");
    let ruling = control.authorize();
    let mut changes: Vec<(&str, Change)> = vec![
        ("definition", |call| {
            call.held.1 = edit(OPS, "Encoded size", "Encoded length")
        }),
        ("blinding", |call| call.case.blinding[31] ^= 1),
        ("previous receipt", |call| call.case.prev = None),
        ("time", |call| call.case.now += 1),
        ("usage", |call| {
            let id = call.case.id(1);
            call.case.usage.set_calls(id, 3);
        }),
        ("observation", |call| {
            let case = call.case.clone();
            call.case = case.alter("m.size", |seen| seen.value = size(33));
        }),
    ];
    changes.extend(defects().map(|(_, change)| ("a defect", change)));
    for (name, change) in changes {
        assert_ne!(Call::changed(change).authorize(), ruling, "{name}");
    }
}

#[test]
fn a_debug_form_of_a_ruling_or_a_screen_shows_no_observation_or_blinding() {
    let clear = Call::control().ask(|question, state| {
        let facts = ProfileFacts::new();
        let ruling = authorize_resource(question, &facts, state);
        format!("{:?} {ruling:?}", screen_resource(question, state))
    });
    assert!(
        clear.contains("Clear") && clear.contains("FactMissing"),
        "{clear}"
    );
    let permit = format!("{:?}", Call::control().authorize());
    assert_eq!(permit, "Ok(Permit(ReceiptV2 { .. }))");
}

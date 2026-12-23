//! Ruling and discovery proofs for the HF-108 operator trust policy.
//!
//! No shipped verifier establishes identity, a human signature or an organizational seal. Those
//! cases use the disposable test verifier [`attest`].

use std::collections::BTreeMap;

use handfest_core::ast::{
    ActionPat, ActorDecl, HandfestAstBuilder, KeyId, Predicate, PredicateOp, Quota, ResourceSel,
    Scalar,
};
use handfest_core::cnl::{parse_canonical, render_canonical};
use handfest_core::evidence::{
    attach_mandate, seal_mandate_evidence, AuthenticatedClaims, CheckedMandateEnvelopeView,
    ClaimSource, ClaimedProperty, ClaimedSignature, EnvelopeProofView, EvidenceBindingError,
    EvidenceRequirement, SignatureLevel, VerifiedProperties, VerifiedSignature,
};
use handfest_core::gate::{
    authorize_v2_with_reason, ActionRequest, DenyReason, QuotaSnapshot, RevocationSnapshot,
    VerifiedAnchorProof, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::{EvidenceState, ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::trust::{
    GateInputs, TenantId, TrustBinding, TrustCause, TrustPolicy, TrustRuling,
};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use serde_json::{json, Value};

use EvidenceRequirement::{
    HumanSignature, Identity, OrganizationalSeal, QualifiedHumanSignature, UserPresence,
    UserVerification,
};

const ALICE: u8 = 0xa1;
const BOB: u8 = 0xb2;
const CAROL: u8 = 0xc3;
const AGENT: u8 = 0xdd;
const NOW: i64 = 150;
const MERGE: &str = "git.pr.merge";
const ALL_REQUIREMENTS: [EvidenceRequirement; 6] = [
    Identity,
    HumanSignature,
    QualifiedHumanSignature,
    OrganizationalSeal,
    UserPresence,
    UserVerification,
];
const SELECTORS: [&str; 3] = ["root", "leaf", "every"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Verified,
    Claimed,
    Absent,
}

fn key(byte: u8) -> KeyId {
    KeyId::new("ed25519", format!("{byte:02x}").repeat(32)).unwrap()
}

fn actor(kind: ActorKind, byte: u8) -> ActorDecl {
    ActorDecl::new(
        kind,
        format!("actor-{byte:02x}"),
        key(byte),
        BTreeMap::new(),
    )
    .unwrap()
}

/// The actor kind that may carry `requirement`.
fn kind_for(requirement: EvidenceRequirement) -> ActorKind {
    match requirement {
        OrganizationalSeal => ActorKind::Org,
        Identity | HumanSignature | QualifiedHumanSignature | UserPresence | UserVerification => {
            ActorKind::Human
        }
    }
}

/// A chain in which each of `signers` delegates to the next and the last one to `AGENT`.
fn chain_of(kind: ActorKind, signers: &[u8], on: &[(&str, &str)]) -> Vec<VerifiedMandate> {
    let mut chain: Vec<VerifiedMandate> = Vec::new();
    for (hop, &signer) in signers.iter().enumerate() {
        let to = signers
            .get(hop + 1)
            .map_or_else(|| actor(ActorKind::Agent, AGENT), |&next| actor(kind, next));
        let ast = HandfestAstBuilder {
            profile: None,
            parent: chain.last().map(|parent| parent.ast.mandate_id()),
            from: actor(kind, signer),
            to,
            max_hops: u32::try_from(signers.len() - hop - 1).unwrap(),
            allow: vec![ActionPat::parse("git.pr.*").unwrap()],
            on: on
                .iter()
                .map(|&(kind, pattern)| ResourceSel::new(kind, pattern).unwrap())
                .collect(),
            where_clauses: vec![],
            limits: vec![Quota::Calls(5)],
        }
        .build()
        .unwrap();
        let proof = VerifiedAnchorProof {
            anchor_id: "test-anchor".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: key(signer),
            actor_kind: kind,
            valid_from: 100,
            valid_until: 200,
        };
        chain.push(VerifiedMandate::legacy(ast, proof));
    }
    chain
}

/// A chain of human signers over every `repo`.
fn chain(signers: &[u8]) -> Vec<VerifiedMandate> {
    chain_of(ActorKind::Human, signers, &[("repo", "*")])
}

/// Disposable test verifier: seals `entries` for the subject that `grant` declares.
fn attest(grant: &VerifiedMandate, entries: &[(EvidenceRequirement, State)]) -> VerifiedMandate {
    let subject = grant.ast.from().clone();
    let source = ClaimSource::AuthenticatedStatement { issuer: key(0xee) };
    let mut verified = VerifiedProperties::default();
    let mut claims = AuthenticatedClaims::default();
    let level = |requirement| {
        if requirement == QualifiedHumanSignature {
            SignatureLevel::Qualified
        } else {
            SignatureLevel::Ordinary
        }
    };
    for &(requirement, state) in entries {
        match state {
            State::Verified => {
                let held = Some(subject.clone());
                match requirement {
                    Identity => verified.identity = held,
                    HumanSignature | QualifiedHumanSignature => {
                        verified.human_signature = Some(VerifiedSignature {
                            subject: subject.clone(),
                            level: level(requirement),
                        });
                    }
                    OrganizationalSeal => verified.organizational_seal = held,
                    UserPresence => verified.user_presence = held,
                    UserVerification => verified.user_verification = held,
                }
            }
            State::Claimed => {
                let held = Some(ClaimedProperty {
                    subject: subject.clone(),
                    source: source.clone(),
                });
                match requirement {
                    Identity => claims.identity = held,
                    HumanSignature | QualifiedHumanSignature => {
                        claims.human_signature = Some(ClaimedSignature {
                            subject: subject.clone(),
                            level: level(requirement),
                            source: source.clone(),
                        });
                    }
                    OrganizationalSeal => claims.organizational_seal = held,
                    UserPresence => claims.user_presence = held,
                    UserVerification => claims.user_verification = held,
                }
            }
            State::Absent => {}
        }
    }
    let words = render_canonical(&grant.ast);
    let view =
        CheckedMandateEnvelopeView::new(&words, EnvelopeProofView::from_proof(&grant.proof), "aa")
            .unwrap();
    let token = seal_mandate_evidence(&view, grant.clone(), verified, claims).unwrap();
    attach_mandate(&view, token).unwrap()
}

/// The same grant with a pinned profile that no gate here has a definition for (HF-201).
fn pin(grant: &VerifiedMandate) -> VerifiedMandate {
    let clause = format!("HANDFEST v1\nPROFILE ops.v1 sha256:{}\n", "0".repeat(64));
    let words = render_canonical(&grant.ast).replacen("HANDFEST v1\n", &clause, 1);
    VerifiedMandate::legacy(parse_canonical(&words).unwrap(), grant.proof.clone())
}

/// Changes a result after its verification, in a field that the existing gate does not compare.
fn alter(grant: &mut VerifiedMandate) {
    grant.proof.anchor_id = "another-anchor".into();
}

fn altered(hop: usize) -> Result<(), TrustCause> {
    Err(TrustCause::EvidenceBinding {
        hop,
        source: EvidenceBindingError::InconsistentProof,
    })
}

fn unmet(hop: usize, requirement: EvidenceRequirement) -> Result<(), TrustCause> {
    Err(TrustCause::UnmetEvidence { hop, requirement })
}

/// One rule for `git.pr.merge`. The `require` entries keep their written order.
fn rule(
    (kind, pattern): (&str, &str),
    owners: &[u8],
    require: &[(EvidenceRequirement, &str)],
) -> Value {
    let owners: Vec<String> = owners.iter().map(|&o| key(o).to_string()).collect();
    let require: Vec<Value> = require
        .iter()
        .map(|(requirement, hop)| json!({ "evidence": requirement.to_string(), "hop": hop }))
        .collect();
    json!({
        "resource_kind": kind,
        "resource_pattern": pattern,
        "actions": [MERGE],
        "owners": owners,
        "require": require
    })
}

fn owned(pattern: &str, owner: u8) -> Value {
    rule(("repo", pattern), &[owner], &[])
}

fn with(mut rule: Value, field: &str, value: Value) -> Value {
    rule[field] = value;
    rule
}

fn bind(rules: &[Value]) -> TrustBinding {
    bind_as(None, rules)
}

fn bind_as(tenant: Option<&str>, rules: &[Value]) -> TrustBinding {
    let tenancy = if tenant.is_some() { "multi" } else { "single" };
    let doc = json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": tenancy,
        "rules": rules
    });
    TrustPolicy::from_json_bytes(doc.to_string().as_bytes())
        .unwrap()
        .bind(tenant.map(|raw| TenantId::parse(raw).unwrap()))
        .unwrap()
}

fn request(actor: u8, action: &str, kind: &str, id: &str) -> ActionRequest {
    ActionRequest {
        actor_key: key(actor),
        action: action.into(),
        resource_kind: kind.into(),
        resource_id: id.into(),
    }
}

fn merge(id: &str) -> ActionRequest {
    request(AGENT, MERGE, "repo", id)
}

fn ruling(
    binding: &TrustBinding,
    chain: &[VerifiedMandate],
    request: &ActionRequest,
) -> TrustRuling {
    binding.authorize(GateInputs {
        chain,
        request,
        facts: &VerifiedFacts::new(),
        usage: &QuotaSnapshot::new(),
        revocations: &RevocationSnapshot::new(),
        now: NOW,
        prev_receipt_hash: None,
    })
}

/// Requires `denied` to be `permitted` with the policy's code, no charges and the same evidence.
fn assert_policy_denial_of(permitted: &ReceiptV2, denied: &ReceiptV2) {
    assert_eq!(denied.verdict(), VerdictV2::Deny(RefusalCode::TrustPolicy));
    assert!(!permitted.charges().is_empty());
    assert_eq!(denied.charges(), []);
    assert!(matches!(denied.evidence(), EvidenceState::Evaluated(_)));
    assert_eq!(denied.evidence(), permitted.evidence());
    assert_eq!(denied.prev_receipt_hash(), permitted.prev_receipt_hash());
    assert_eq!(denied.chain_ids(), permitted.chain_ids());
    assert_eq!(denied.actor_key(), permitted.actor_key());
    assert_eq!(denied.action(), permitted.action());
    assert_eq!(denied.resource_kind(), permitted.resource_kind());
    assert_eq!(denied.resource_id(), permitted.resource_id());
    assert_eq!(denied.timestamp(), permitted.timestamp());
    assert_ne!(denied.receipt_hash(), permitted.receipt_hash());
    assert_eq!(ReceiptV2::decode(&denied.encode()).as_ref(), Ok(denied));
}

/// The policy's answer on a request that the existing gate permits, with its receipt checked.
fn answer(
    binding: &TrustBinding,
    chain: &[VerifiedMandate],
    request: &ActionRequest,
) -> Result<(), TrustCause> {
    let (gate_verdict, gate_receipt) = authorize_v2_with_reason(
        chain,
        request,
        &VerifiedFacts::new(),
        &QuotaSnapshot::new(),
        &RevocationSnapshot::new(),
        NOW,
        None,
    );
    assert_eq!(gate_verdict, Verdict::Permit, "the grant chain must permit");
    let TrustRuling {
        verdict,
        receipt,
        denial,
    } = ruling(binding, chain, request);
    let Some(denial) = denial else {
        assert_eq!((verdict, receipt), (gate_verdict, gate_receipt));
        return Ok(());
    };
    let reason = denial.to_string();
    assert_eq!(verdict, Verdict::Deny { reason });
    assert_policy_denial_of(&gate_receipt, &receipt);
    Err(denial.cause)
}

#[test]
fn hf108_sc001_matched_pairs_on_every_depth() {
    for signers in [&[ALICE][..], &[ALICE, BOB], &[ALICE, BOB, CAROL]] {
        let chain = chain(signers);
        let trusted = bind(&[owned("acme/*", ALICE)]);
        assert_eq!(answer(&trusted, &chain, &merge("acme/app")), Ok(()));
        assert_eq!(
            answer(&bind(&[owned("acme/*", 0x77)]), &chain, &merge("acme/app")),
            Err(TrustCause::UntrustedOwnerRoot)
        );
        assert_eq!(
            answer(&trusted, &chain, &merge("other/app")),
            Err(TrustCause::NoApplicableRule)
        );
        let close = request(AGENT, "git.pr.close", "repo", "acme/app");
        assert_eq!(
            answer(&trusted, &chain, &close),
            Err(TrustCause::NoApplicableRule)
        );
        for tenant in ["acme", "globex"] {
            let rules = [
                with(owned("acme/*", ALICE), "tenant", json!("acme")),
                with(owned("acme/*", 0x77), "tenant", json!("globex")),
            ];
            let expected = if tenant == "acme" {
                Ok(())
            } else {
                Err(TrustCause::UntrustedOwnerRoot)
            };
            let binding = bind_as(Some(tenant), &rules);
            assert_eq!(answer(&binding, &chain, &merge("acme/app")), expected);
        }
        // The root, an intermediate delegate and a stranger are not the leaf's TO key.
        for wrong in signers.iter().copied().chain([0x77]) {
            let ruled = ruling(&trusted, &chain, &request(wrong, MERGE, "repo", "acme/app"));
            assert_eq!(ruled.denial, None);
            let Verdict::Deny { reason } = ruled.verdict else {
                panic!("actor {wrong:02x} must be denied");
            };
            assert!(reason.contains("does not match leaf mandate TO key"));
        }
    }
}

#[test]
fn hf108_uncovered_refused() {
    let chain = chain(&[ALICE]);
    let binding = bind(&[owned("acme/app", ALICE)]);
    assert_eq!(answer(&binding, &chain, &merge("acme/app")), Ok(()));
    assert_eq!(
        answer(&binding, &chain, &merge("acme/web")),
        Err(TrustCause::NoApplicableRule)
    );
}

#[test]
fn hf108_other_tenant_rules_ignored() {
    let chain = chain(&[ALICE]);
    let own = with(owned("acme/app", ALICE), "tenant", json!("acme"));
    // The other tenant neither supplies a rule nor adds an owner requirement.
    let supplies = with(owned("*", ALICE), "tenant", json!("globex"));
    let refuses = with(owned("*", BOB), "tenant", json!("globex"));
    let binding = bind_as(Some("acme"), &[own.clone(), supplies]);
    assert_eq!(
        answer(&binding, &chain, &merge("acme/web")),
        Err(TrustCause::NoApplicableRule)
    );
    let binding = bind_as(Some("acme"), &[own, refuses]);
    assert_eq!(answer(&binding, &chain, &merge("acme/app")), Ok(()));
}

#[test]
fn hf108_later_hop_owner_refused() {
    let binding = bind(&[owned("*", ALICE)]);
    for signers in [
        &[BOB, ALICE][..],
        &[BOB, ALICE, CAROL],
        &[BOB, CAROL, ALICE],
    ] {
        assert_eq!(
            answer(&binding, &chain(signers), &merge("acme/app")),
            Err(TrustCause::UntrustedOwnerRoot)
        );
    }
    assert_eq!(
        answer(&binding, &chain(&[ALICE, BOB]), &merge("acme/app")),
        Ok(())
    );
}

#[test]
fn hf108_self_issued_root_refused() {
    // The agent signs its own root grant. The parent rule permits it; the policy does not.
    let own = chain(&[AGENT]);
    assert_eq!(
        answer(&bind(&[owned("*", ALICE)]), &own, &merge("acme/app")),
        Err(TrustCause::UntrustedOwnerRoot)
    );
}

#[test]
fn hf108_overlap_order_independent() {
    let assert_both_orders = |a: &Value, b: &Value, chain: &[VerifiedMandate], expected| {
        for rules in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
            assert_eq!(answer(&bind(&rules), chain, &merge("acme/app")), expected);
        }
    };
    let both = rule(("repo", "acme/*"), &[ALICE, BOB], &[]);
    let one = rule(("repo", "acme/*"), &[ALICE], &[]);
    assert_both_orders(&both, &one, &chain(&[ALICE]), Ok(()));
    let refused = Err(TrustCause::UntrustedOwnerRoot);
    assert_both_orders(&both, &one, &chain(&[BOB]), refused);

    let lax = rule(("repo", "acme/*"), &[ALICE], &[]);
    let strict = rule(("repo", "acme/*"), &[ALICE], &[(UserPresence, "root")]);
    let plain = chain(&[ALICE]);
    let present = [attest(&plain[0], &[(UserPresence, State::Verified)])];
    assert_both_orders(&lax, &strict, &present, Ok(()));
    assert_both_orders(&lax, &strict, &plain, unmet(0, UserPresence));
}

#[test]
fn hf108_rule_kind_filter() {
    let chain = chain_of(ActorKind::Human, &[ALICE], &[("repo", "*"), ("board", "*")]);
    let binding = bind(&[owned("*", ALICE)]);
    assert_eq!(answer(&binding, &chain, &merge("acme/app")), Ok(()));
    assert_eq!(
        answer(
            &binding,
            &chain,
            &request(AGENT, MERGE, "board", "acme/app")
        ),
        Err(TrustCause::NoApplicableRule)
    );
}

#[test]
fn hf108_rule_pattern_filter() {
    let chain = chain(&[ALICE]);
    let binding = bind(&[owned("acme/*", ALICE), owned("other/*", BOB)]);
    assert_eq!(answer(&binding, &chain, &merge("acme/app")), Ok(()));
    assert_eq!(
        answer(&binding, &chain, &merge("third/app")),
        Err(TrustCause::NoApplicableRule)
    );
}

#[test]
fn hf108_rule_action_filter() {
    let chain = chain(&[ALICE]);
    let binding = bind(&[owned("*", ALICE)]);
    assert_eq!(
        answer(
            &binding,
            &chain,
            &request(AGENT, "git.pr.close", "repo", "acme/app")
        ),
        Err(TrustCause::NoApplicableRule)
    );
    let wide = bind(&[with(owned("*", ALICE), "actions", json!(["git.pr.*"]))]);
    let close = request(AGENT, "git.pr.close", "repo", "acme/app");
    assert_eq!(answer(&wide, &chain, &close), Ok(()));
}

/// Hops selected by a selector name, written independently of the implementation.
fn selected(selector: &str, len: usize) -> Vec<usize> {
    match selector {
        "root" => vec![0],
        "leaf" => vec![len - 1],
        "every" => (0..len).collect(),
        other => panic!("unknown selector {other}"),
    }
}

#[test]
fn hf108_selector_matrix() {
    let signers = [ALICE, BOB, CAROL];
    for requirement in ALL_REQUIREMENTS {
        let base = chain_of(kind_for(requirement), &signers, &[("repo", "*")]);
        for selector in SELECTORS {
            let binding = bind(&[rule(("repo", "*"), &[ALICE], &[(requirement, selector)])]);
            // Every choice of the hops that carry the evidence; the others carry none.
            for carriers in 0..8_usize {
                let holds = |hop: usize| carriers & (1 << hop) != 0;
                let chain: Vec<_> = base
                    .iter()
                    .enumerate()
                    .map(|(hop, grant)| match holds(hop) {
                        true => attest(grant, &[(requirement, State::Verified)]),
                        false => grant.clone(),
                    })
                    .collect();
                let missing = selected(selector, 3).into_iter().find(|&hop| !holds(hop));
                let expected = missing.map_or(Ok(()), |hop| unmet(hop, requirement));
                assert_eq!(
                    answer(&binding, &chain, &merge("acme/app")),
                    expected,
                    "{requirement} at {selector}, carriers {carriers:03b}"
                );
            }
        }
    }
}

#[test]
fn hf108_claimed_and_absent_refused() {
    // Every grant carries verified evidence except hop `weak`, which holds it in `state`.
    let weakened = |base: &[VerifiedMandate], requirement, weak, state| -> Vec<VerifiedMandate> {
        let states = (0..base.len()).map(|hop| if hop == weak { state } else { State::Verified });
        base.iter()
            .zip(states)
            .map(|(grant, held)| attest(grant, &[(requirement, held)]))
            .collect()
    };
    for requirement in ALL_REQUIREMENTS {
        let base = chain_of(
            kind_for(requirement),
            &[ALICE, BOB, CAROL],
            &[("repo", "*")],
        );
        for selector in SELECTORS {
            let binding = bind(&[rule(("repo", "*"), &[ALICE], &[(requirement, selector)])]);
            for weak in selected(selector, 3) {
                for (state, expected) in [
                    (State::Verified, Ok(())),
                    (State::Claimed, unmet(weak, requirement)),
                    (State::Absent, unmet(weak, requirement)),
                ] {
                    let chain = weakened(&base, requirement, weak, state);
                    assert_eq!(
                        answer(&binding, &chain, &merge("acme/app")),
                        expected,
                        "{requirement} at {selector}, hop {weak} {state:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn hf108_ordinary_signature_is_not_qualified() {
    let grant = &chain(&[ALICE])[0];
    let binding = bind(&[rule(
        ("repo", "*"),
        &[ALICE],
        &[(QualifiedHumanSignature, "root")],
    )]);
    let signed = |requirement| [attest(grant, &[(requirement, State::Verified)])];
    assert_eq!(
        answer(&binding, &signed(HumanSignature), &merge("acme/app")),
        unmet(0, QualifiedHumanSignature)
    );
    assert_eq!(
        answer(
            &binding,
            &signed(QualifiedHumanSignature),
            &merge("acme/app")
        ),
        Ok(())
    );
}

#[test]
fn hf108_decoded_result_has_no_evidence() {
    let grant = attest(&chain(&[ALICE])[0], &[(UserPresence, State::Verified)]);
    let binding = bind(&[rule(("repo", "*"), &[ALICE], &[(UserPresence, "root")])]);
    // The same signed words, read back without a fresh verification.
    let ast = parse_canonical(&render_canonical(&grant.ast)).unwrap();
    let decoded = VerifiedMandate::legacy(ast, grant.proof.clone());
    assert_eq!(answer(&binding, &[grant], &merge("acme/app")), Ok(()));
    assert_eq!(
        answer(&binding, &[decoded], &merge("acme/app")),
        unmet(0, UserPresence)
    );
}

/// Three grants that each carry verified presence.
fn present_chain() -> Vec<VerifiedMandate> {
    chain(&[ALICE, BOB, CAROL])
        .iter()
        .map(|grant| attest(grant, &[(UserPresence, State::Verified)]))
        .collect()
}

#[test]
fn hf108_misbound_evidence_refused() {
    for selector in SELECTORS {
        let binding = bind(&[rule(("repo", "*"), &[ALICE], &[(UserPresence, selector)])]);
        assert_eq!(
            answer(&binding, &present_chain(), &merge("acme/app")),
            Ok(())
        );
        for hop in selected(selector, 3) {
            let mut chain = present_chain();
            alter(&mut chain[hop]);
            assert_eq!(
                answer(&binding, &chain, &merge("acme/app")),
                altered(hop),
                "{selector}, hop {hop}"
            );
        }
    }
    // The evidence of one grant under the words and proof of another.
    let binding = bind(&[rule(("repo", "*"), &[ALICE], &[(UserPresence, "root")])]);
    let target = chain(&[ALICE]).remove(0);
    let other = chain_of(ActorKind::Human, &[ALICE], &[("repo", "acme/*")]).remove(0);
    let mut moved = attest(&other, &[(UserPresence, State::Verified)]);
    moved.ast = target.ast;
    moved.proof = target.proof;
    assert_eq!(
        answer(&binding, &[moved], &merge("acme/app")),
        Err(TrustCause::EvidenceBinding {
            hop: 0,
            source: EvidenceBindingError::InconsistentAct,
        })
    );
}

#[test]
fn hf108_unselected_hop_binding_refused() {
    let requires: [&[(EvidenceRequirement, &str)]; 4] = [
        &[],
        &[(UserPresence, "root")],
        &[(UserPresence, "leaf")],
        &[(UserPresence, "every")],
    ];
    for require in requires {
        let binding = bind(&[rule(("repo", "*"), &[ALICE], require)]);
        for hop in 0..3 {
            let mut chain = present_chain();
            alter(&mut chain[hop]);
            assert_eq!(
                answer(&binding, &chain, &merge("acme/app")),
                altered(hop),
                "{require:?}, hop {hop}"
            );
        }
    }
}

#[test]
fn hf108_binding_precedes_unmet() {
    let binding = bind(&[rule(
        ("repo", "*"),
        &[ALICE],
        &[(UserVerification, "root"), (UserPresence, "every")],
    )]);
    let mut chain = present_chain();
    assert_eq!(
        answer(&binding, &chain, &merge("acme/app")),
        unmet(0, UserVerification)
    );
    alter(&mut chain[2]);
    assert_eq!(answer(&binding, &chain, &merge("acme/app")), altered(2));
}

#[test]
fn hf108_lowest_binding_hop_reported() {
    let binding = bind(&[owned("*", ALICE)]);
    let mut chain = present_chain();
    alter(&mut chain[2]);
    alter(&mut chain[1]);
    assert_eq!(answer(&binding, &chain, &merge("acme/app")), altered(1));
}

#[test]
fn hf108_lowest_unmet_reported() {
    let on = ("repo", "*");
    let (presence, verification) = ((UserPresence, "root"), (UserVerification, "root"));
    let presence_at_leaf = (UserPresence, "leaf");
    let one = chain(&[ALICE]);
    let two = chain(&[ALICE, BOB]);
    let single = |require: &[_]| bind(&[rule(on, &[ALICE], require)]);

    let listed_late = single(&[verification, presence]);
    assert_eq!(
        answer(&listed_late, &one, &merge("acme/app")),
        unmet(0, UserPresence)
    );
    let leaf_first = single(&[presence_at_leaf, presence]);
    assert_eq!(
        answer(&leaf_first, &two, &merge("acme/app")),
        unmet(0, UserPresence)
    );
    let hop_before_name = single(&[verification, presence_at_leaf]);
    assert_eq!(
        answer(&hop_before_name, &two, &merge("acme/app")),
        unmet(0, UserVerification)
    );
    let rules = [presence, verification].map(|need| rule(on, &[ALICE], &[need]));
    for order in [[0, 1], [1, 0]] {
        let binding = bind(&order.map(|i| rules[i].clone()));
        assert_eq!(
            answer(&binding, &one, &merge("acme/app")),
            unmet(0, UserPresence)
        );
    }
}

/// `chain` with a `WHERE` line on its only grant.
fn guarded(chain: &[VerifiedMandate]) -> VerifiedMandate {
    let mut grant = chain[0].clone();
    let mut builder = grant.ast.into_builder();
    let green = PredicateOp::Eq(Scalar::Str("green".into()));
    builder.where_clauses = vec![Predicate::new("ci.status", green).unwrap()];
    grant.ast = builder.build().unwrap();
    grant
}

#[test]
fn hf108_existing_denial_unchanged() {
    // The policy refuses each request too, so only the order of the two rulings is on trial.
    let refusing = bind(&[owned("*", BOB)]);
    let admitting = bind(&[owned("*", ALICE)]);
    let open = chain(&[ALICE]);
    let fact_bound = vec![guarded(&open)];
    let mut spent = QuotaSnapshot::new();
    spent.set_calls(open[0].ast.mandate_id(), 5);
    let fresh = QuotaSnapshot::new();
    let ask = merge("acme/app");
    let previous = Some(open[0].ast.mandate_id());
    let cases = [
        (&open, request(BOB, MERGE, "repo", "acme/app"), &fresh, NOW),
        (
            &open,
            request(AGENT, "git.push", "repo", "acme/app"),
            &fresh,
            NOW,
        ),
        (
            &open,
            request(AGENT, MERGE, "board", "acme/app"),
            &fresh,
            NOW,
        ),
        (&open, ask.clone(), &fresh, 99),
        (&open, ask.clone(), &spent, NOW),
        (&fact_bound, ask.clone(), &fresh, NOW),
        (&Vec::new(), ask, &fresh, NOW),
    ];
    let mut reasons = Vec::new();
    for (chain, request, usage, now) in cases {
        let facts = VerifiedFacts::new();
        let revocations = RevocationSnapshot::new();
        let (verdict, receipt) =
            authorize_v2_with_reason(chain, &request, &facts, usage, &revocations, now, previous);
        let Verdict::Deny { reason } = &verdict else {
            panic!("the existing gate must deny");
        };
        reasons.push(reason.clone());
        for binding in [&refusing, &admitting] {
            let ruled = binding.authorize(GateInputs {
                chain,
                request: &request,
                facts: &facts,
                usage,
                revocations: &revocations,
                now,
                prev_receipt_hash: previous,
            });
            assert_eq!(
                ruled,
                TrustRuling {
                    verdict: verdict.clone(),
                    receipt: receipt.clone(),
                    denial: None,
                }
            );
        }
    }
    reasons.sort();
    reasons.dedup();
    assert_eq!(
        reasons.len(),
        7,
        "each case has its own reason: {reasons:?}"
    );
    assert!(
        reasons.contains(&"hop 0: missing required verified fact 'ci.status'".to_string()),
        "{reasons:#?}"
    );
}

#[test]
fn hf108_policy_denial_keeps_previous_hash() {
    let chain = chain(&[ALICE]);
    let previous = Some(chain[0].ast.mandate_id());
    let ruled = bind(&[owned("*", BOB)]).authorize(GateInputs {
        chain: &chain,
        request: &merge("acme/app"),
        facts: &VerifiedFacts::new(),
        usage: &QuotaSnapshot::new(),
        revocations: &RevocationSnapshot::new(),
        now: NOW,
        prev_receipt_hash: previous,
    });
    assert_eq!(ruled.receipt.prev_receipt_hash(), previous);
    let decoded = ReceiptV2::decode(&ruled.receipt.encode()).unwrap();
    assert_eq!(decoded.receipt_hash(), ruled.receipt.receipt_hash());
}

#[test]
fn hf108_rule_forwards_revocations() {
    let chain = chain(&[ALICE, BOB]);
    let binding = bind(&[owned("*", ALICE)]);
    assert_eq!(answer(&binding, &chain, &merge("acme/app")), Ok(()));

    let mandate_id = chain[0].ast.mandate_id();
    let ast = RevocationAst::new(
        chain[0].ast.from().clone(),
        RevocationTarget::Mandate(mandate_id),
        120,
        None,
    )
    .unwrap();
    let mut revocations = RevocationSnapshot::new();
    let revocation_id = revocations
        .insert(VerifiedRevocation::legacy(ast, chain[0].proof.clone()))
        .unwrap();
    let ruled = binding.authorize(GateInputs {
        chain: &chain,
        request: &merge("acme/app"),
        facts: &VerifiedFacts::new(),
        usage: &QuotaSnapshot::new(),
        revocations: &revocations,
        now: NOW,
        prev_receipt_hash: None,
    });
    let reason = DenyReason::MandateRevoked {
        hop: 0,
        mandate_id,
        revocation_id,
    }
    .to_string();
    assert_eq!(ruled.verdict, Verdict::Deny { reason });
    assert_eq!(ruled.denial, None);
}

/// Whether discovery omits the `git.pr.merge` tool of kind `repo` for a chain rooted in Bob.
fn omits(rules: &[Value], on: &[(&str, &str)], fixed: Option<&str>) -> bool {
    let chain = chain_of(ActorKind::Human, &[BOB], on);
    bind(rules).forecloses(&chain, MERGE, "repo", fixed)
}

#[test]
fn hf108_discovery_examples() {
    let any = [("repo", "*")];
    assert!(omits(
        &[owned("*", ALICE), owned("acme/app", BOB)],
        &any,
        None
    ));
    assert!(!omits(
        &[owned("acme/*", ALICE), owned("*", BOB)],
        &any,
        None
    ));
    let suffix = [("repo", "*/app")];
    assert!(!omits(&[owned("acme/*", BOB)], &suffix, None));
}

#[test]
fn hf108_discovery_covering_rule() {
    let on = [("repo", "*/app")];
    let rules = [owned("acme/*", ALICE), owned("acme/app", BOB)];
    assert!(omits(&rules, &on, None));
    assert!(!omits(&rules[1..], &on, None));
}

#[test]
fn hf108_discovery_covered_grant() {
    let on = [("repo", "acme/app")];
    let rules = [owned("acme/*", ALICE), owned("*", BOB)];
    assert!(omits(&rules, &on, None));
    assert!(!omits(&rules[1..], &on, None));
}

#[test]
fn hf108_discovery_disjoint_grant() {
    let on = [("repo", "acme/*")];
    assert!(omits(&[owned("other/*", BOB)], &on, None));
    assert!(!omits(&[owned("*/x", BOB)], &on, None));
}

#[test]
fn hf108_discovery_kind_filter() {
    let chain = chain_of(ActorKind::Human, &[BOB], &[("board", "*")]);
    let board = |rules: &[Value]| bind(rules).forecloses(&chain, MERGE, "board", None);
    assert!(board(&[owned("*", BOB)]));
    assert!(!board(&[
        owned("*", ALICE),
        rule(("board", "*"), &[BOB], &[])
    ]));
}

#[test]
fn hf108_discovery_tenant_filter() {
    let chain = chain(&[BOB]);
    let acme =
        |rules: &[Value]| bind_as(Some("acme"), rules).forecloses(&chain, MERGE, "repo", None);
    let of = |tenant: &str, owner| with(owned("*", owner), "tenant", json!(tenant));
    assert!(acme(&[of("globex", BOB)]));
    assert!(!acme(&[of("globex", ALICE), of("acme", BOB)]));
}

#[test]
fn hf108_discovery_action_filter() {
    let any = [("repo", "*")];
    let close = |owner| with(owned("*", owner), "actions", json!(["git.pr.close"]));
    assert!(omits(&[close(BOB)], &any, None));
    assert!(!omits(&[close(ALICE), owned("*", BOB)], &any, None));
}

#[test]
fn hf108_discovery_static_resource() {
    let any = [("repo", "*")];
    let rules = [owned("acme/*", BOB)];
    assert!(omits(&rules, &any, Some("other/x")));
    assert!(!omits(&rules, &any, Some("acme/x")));
}

#[test]
fn hf108_discovery_unmet_evidence() {
    let plain = chain(&[BOB]);
    let present = [attest(&plain[0], &[(UserPresence, State::Verified)])];
    let binding = bind(&[rule(("repo", "*"), &[BOB], &[(UserPresence, "root")])]);
    for fixed in [None, Some("acme/x")] {
        assert!(binding.forecloses(&plain, MERGE, "repo", fixed));
        assert!(!binding.forecloses(&present, MERGE, "repo", fixed));
    }
}

#[test]
fn hf108_discovery_binding_failure() {
    let binding = bind(&[owned("*", BOB)]);
    let mut chain: Vec<_> = chain(&[BOB, CAROL])
        .iter()
        .map(|grant| attest(grant, &[(UserPresence, State::Verified)]))
        .collect();
    assert!(!binding.forecloses(&chain, MERGE, "repo", None));
    alter(&mut chain[1]);
    assert!(binding.forecloses(&chain, MERGE, "repo", None));
}

/// The missing profile context is refused before any policy is asked. No owner and no verified
/// evidence replaces it, and discovery offers no such tool.
#[test]
fn hf201_a_policy_never_replaces_profile_context() {
    let plain = chain(&[ALICE]);
    let present = |grant: &VerifiedMandate| attest(grant, &[(UserPresence, State::Verified)]);
    let pinned = pin(&plain[0]);
    let links = chain(&[ALICE, BOB]);
    let mismatch = "hop 0 -> 1: attenuation check failed: profile mismatch";
    let refused = [
        (
            vec![pinned.clone()],
            "profile_context_required",
            RefusalCode::ProfileContextRequired,
        ),
        (
            vec![present(&pinned)],
            "profile_context_required",
            RefusalCode::ProfileContextRequired,
        ),
        (
            vec![links[0].clone(), pin(&links[1])],
            mismatch,
            RefusalCode::Attenuation,
        ),
    ];
    let admitting = bind(&[owned("*", ALICE)]);
    let policies = [
        admitting.clone(),
        bind(&[rule(("repo", "*"), &[ALICE], &[(UserPresence, "root")])]),
        bind(&[owned("*", BOB)]),
        bind(&[with(owned("*", ALICE), "actions", json!(["git.pr.close"]))]),
    ];
    for (chain, expected, code) in &refused {
        for binding in &policies {
            let ruled = ruling(binding, chain, &merge("acme/app"));
            let Verdict::Deny { reason } = &ruled.verdict else {
                panic!("{ruled:?}");
            };
            assert!(reason.starts_with(expected), "{reason}");
            assert_eq!(ruled.receipt.verdict(), VerdictV2::Deny(*code));
            assert_eq!(ruled.receipt.charges(), &[]);
            assert_eq!(ruled.denial, None);
            for fixed in [None, Some("acme/app")] {
                assert!(binding.forecloses(chain, MERGE, "repo", fixed));
            }
        }
    }
    // Without the profile the first two policies permit and offer the same request.
    for binding in &policies[..2] {
        let chain = [present(&plain[0])];
        assert_eq!(answer(binding, &chain, &merge("acme/app")), Ok(()));
        assert!(!binding.forecloses(&chain, MERGE, "repo", None));
    }
}

#[test]
fn hf108_discovery_grant_kind() {
    let rules = [owned("acme/*", BOB)];
    assert!(omits(
        &rules,
        &[("repo", "other/*"), ("board", "acme/*")],
        None
    ));
    assert!(!omits(
        &rules,
        &[("repo", "acme/*"), ("board", "other/*")],
        None
    ));
}

/// Only the last grant's patterns decide which resources a call could still reach.
#[test]
fn hf108_discovery_reads_leaf_patterns() {
    let grants = |on| chain_of(ActorKind::Human, &[BOB, CAROL], &[("repo", on)]);
    let (wide, narrow) = (grants("*"), grants("acme/*"));
    let narrowed = [wide[0].clone(), narrow[1].clone()];
    let binding = bind(&[owned("other/*", BOB)]);
    assert!(binding.forecloses(&narrowed, MERGE, "repo", None));
    assert!(!binding.forecloses(&wide, MERGE, "repo", None));
    let binding = bind(&[owned("acme/*", BOB)]);
    assert!(!binding.forecloses(&narrowed, MERGE, "repo", None));
}

#[test]
fn hf108_discovery_empty_chain() {
    let binding = bind(&[owned("*", BOB)]);
    assert!(!binding.forecloses(&chain(&[BOB]), MERGE, "repo", None));
    assert!(binding.forecloses(&[], MERGE, "repo", None));
    assert!(binding.forecloses(&[], MERGE, "repo", Some("acme/x")));
}

/// Every string of one to `max` characters over `alphabet`.
fn strings(alphabet: &[char], max: usize) -> Vec<String> {
    let mut all = Vec::new();
    let mut layer = vec![String::new()];
    for _ in 0..max {
        layer = layer
            .iter()
            .flat_map(|prefix| alphabet.iter().map(move |c| format!("{prefix}{c}")))
            .collect();
        all.extend(layer.iter().cloned());
    }
    all
}

#[test]
fn hf108_discovery_foreclosure() {
    let patterns: Vec<String> = strings(&['a', 'b', '*'], 3)
        .into_iter()
        .filter(|pattern| !pattern.contains("**"))
        .collect();
    let resources = strings(&['a', 'b', 'c'], 5);
    // Which resources each pattern matches, from the shipped matcher alone.
    let table: Vec<(&str, Vec<bool>)> = patterns
        .iter()
        .map(|pattern| {
            let selector = ResourceSel::new("repo", pattern).unwrap();
            let hits = resources.iter().map(|id| selector.matches(id)).collect();
            (pattern.as_str(), hits)
        })
        .collect();
    let pairs = || {
        table
            .iter()
            .flat_map(|first| table.iter().map(move |second| (first, second)))
    };
    let (mut omitted, mut listed_despite_refusal) = (0, 0);

    for (on, granted) in table.iter().take_while(|(on, _)| on.len() < 3) {
        let chain = chain_of(ActorKind::Human, &[BOB], &[("repo", on)]);
        for ((first, admitted), (second, refused)) in pairs() {
            let binding = bind(&[owned(first, BOB), owned(second, ALICE)]);
            let forecloses = binding.forecloses(&chain, MERGE, "repo", None);
            let permitted =
                (0..resources.len()).any(|id| granted[id] && admitted[id] && !refused[id]);
            assert!(
                !(forecloses && permitted),
                "ON {on}, Bob {first}, Alice {second}: a live tool is omitted"
            );
            omitted += usize::from(forecloses);
            listed_despite_refusal += usize::from(!forecloses);
        }
        // Several refusing patterns may cover a pair together, and FR-011 then lets the tool
        // stay listed. Without a refusing rule the answer is exact.
        for ((first, admitted), (second, also)) in pairs().filter(|(a, b)| a.0 != b.0) {
            let binding = bind(&[owned(first, BOB), owned(second, BOB)]);
            let permitted =
                (0..resources.len()).any(|id| granted[id] && (admitted[id] || also[id]));
            assert_eq!(
                binding.forecloses(&chain, MERGE, "repo", None),
                !permitted,
                "ON {on}, Bob {first}, Bob {second}"
            );
        }
    }
    assert!(omitted > 1000 && listed_despite_refusal > 1000);
}

#[test]
fn hf108_discovery_fixed_id_equals_ruling() {
    let patterns = ["*", "a*", "*b", "ab", "a*b"];
    let resources = strings(&['a', 'b'], 3);
    let chain = chain(&[BOB]);
    let (mut refused, mut admitted) = (0, 0);
    for first in patterns {
        for second in patterns {
            let binding = bind(&[owned(first, BOB), owned(second, ALICE)]);
            for id in &resources {
                let ruled = answer(&binding, &chain, &merge(id));
                let forecloses = binding.forecloses(&chain, MERGE, "repo", Some(id));
                assert_eq!(forecloses, ruled.is_err(), "{first} {second} {id}");
                *(if forecloses {
                    &mut refused
                } else {
                    &mut admitted
                }) += 1;
            }
        }
    }
    assert!(refused > 0 && admitted > 0);
}

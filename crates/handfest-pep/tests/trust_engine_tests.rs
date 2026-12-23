//! Engine proofs for the HF-108 operator trust policy, over the shared case table.

#[path = "common/trust_cases.rs"]
mod trust_cases;

use std::fs;

use handfest_anchors::AnchorRevocationAuthenticator;
use handfest_core::ast::{ActorDecl, Scalar};
use handfest_core::gate::{ActionRequest, VerifiedFacts, VerifiedMandate};
use handfest_core::receipt::ReceiptV2;
use handfest_core::trust::{TrustBinding, TrustCause};
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    load_signed_mandates_files, resolve_trust_mode, verify_mandate_chain, FixedClock, GateDecision,
    GateEngine, PepError, TrustFlags, TrustMode,
};
use trust_cases::{case, refuse_bad_choices, run, Case, Files, ALTERED, NOW};

/// A ledger that authenticates stored revocations as the shipped programs do.
type Ledger = SqliteLedger<AnchorRevocationAuthenticator>;

type Engine = GateEngine<FixedClock, Ledger>;

/// An engine without a policy, given what the case supplies to a surface.
fn engine(case: &Case, chain: Vec<VerifiedMandate>, ledger: Ledger) -> Engine {
    let actor = case.request.actor_key.clone();
    GateEngine::new(chain, actor, ledger, FixedClock::new(NOW))
        .unwrap()
        .with_revocations(case.supplied_revocations())
}

fn open(files: &Files) -> Ledger {
    SqliteLedger::open_existing(&files.ledger)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
}

/// Opens a copy of the case's ledger as it is now.
fn open_copy(files: &Files, name: &str) -> Ledger {
    let path = files.dir.path().join(name);
    fs::copy(&files.ledger, &path).unwrap();
    SqliteLedger::open_existing(path)
        .unwrap()
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
}

/// The trust flags among the options that a binary would be given.
fn trust_flags(options: &[String]) -> TrustFlags {
    let value = |prefix| {
        options
            .iter()
            .find_map(|option| option.strip_prefix(prefix))
    };
    TrustFlags {
        trust_policy: value("--trust-policy=").map(Into::into),
        tenant: value("--tenant=").map(Into::into),
        unpinned: value("--unpinned").is_some(),
    }
}

/// The binding that the operator's flags give.
fn binding(case: &Case, files: &Files) -> TrustBinding {
    let flags = trust_flags(&files.options(case));
    let TrustMode::Pinned(binding) = resolve_trust_mode(&flags).unwrap() else {
        panic!("a policy path must pin");
    };
    assert_eq!(binding, case.binding(), "equal content, equal policy");
    binding
}

fn split(decision: GateDecision) -> (Option<String>, ReceiptV2) {
    match decision {
        GateDecision::Permit { receipt } => (None, receipt),
        GateDecision::Deny { reason, receipt } => (Some(reason), receipt),
    }
}

/// One ruling under the installed policy, with its typed cause checked.
fn pinned(case: &Case, files: &Files, chain: Vec<VerifiedMandate>) -> Option<String> {
    let mut engine = engine(case, chain, open(files)).with_trust_policy(binding(case, files));
    let (decision, denial) = engine
        .authorize_at_ruled(&case.request, &VerifiedFacts::new(), NOW)
        .unwrap();
    let (reason, _) = split(decision);
    // Only a denial can have a cause, and an earlier call of a case is a permit.
    let cause = reason.as_ref().and_then(|_| case.cause());
    let ruled = denial.as_ref().map(|denial| &denial.cause);
    assert_eq!(ruled, cause, "{}", case.name);
    if let Some(denial) = denial {
        assert_eq!(reason, Some(denial.to_string()));
    }
    reason
}

#[test]
fn hf108_engine_shared_cases() {
    run(&[], |case, files| {
        if !ALTERED.contains(&case.name) {
            let signed = load_signed_mandates_files(&files.chain).unwrap();
            assert_eq!(verify_mandate_chain(&signed).unwrap(), case.chain());
        }
        pinned(case, files, case.chain())
    });
}

#[test]
fn hf108_bad_choices_resolve_to_no_mode() {
    refuse_bad_choices(|_, _, options| {
        let err = resolve_trust_mode(&trust_flags(options)).unwrap_err();
        (err.code().to_string(), err.to_string())
    });
}

#[test]
fn hf108_engine_forwards_revocations() {
    case("revoked_static").judge(|case, files| {
        assert!(files.revocation.is_some());
        assert_eq!(open(files).list_stored_revocations().unwrap(), []);
        pinned(case, files, case.chain())
    });
}

#[test]
fn hf108_policy_never_widens_unpinned_operation() {
    let facts = VerifiedFacts::new();
    let mut refused_by_policy_alone = 0;
    run(&[], |case, files| {
        let parent = open_copy(files, "parent.sqlite")
            .evaluate_and_record_with_revocations(
                &case.chain(),
                &case.request,
                &facts,
                &case.supplied_revocations(),
                NOW,
            )
            .unwrap();
        let mut unpinned = engine(case, case.chain(), open_copy(files, "unpinned.sqlite"));
        let (decision, denial) = unpinned
            .authorize_at_ruled(&case.request, &facts, NOW)
            .unwrap();
        let (unpinned_reason, receipt) = split(decision);
        assert_eq!(denial, None);
        assert_eq!(receipt, parent.1, "{}: the parent rule", case.name);

        let pinned_reason = pinned(case, files, case.chain());
        if unpinned_reason.is_some() {
            assert_eq!(pinned_reason, unpinned_reason, "{}", case.name);
        } else {
            refused_by_policy_alone += usize::from(pinned_reason.is_some());
        }
        pinned_reason
    });
    assert_eq!(refused_by_policy_alone, 18, "one per case with a cause");
}

/// Puts `inputs` into the actor name and attributes of the root grant and relinks its child.
fn name_untrusted_inputs(chain: &mut [VerifiedMandate], inputs: &[(&str, String)]) {
    let from = chain[0].ast.from().clone();
    let pairs: Vec<String> = inputs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let attributes = inputs
        .iter()
        .map(|(name, value)| ((*name).to_string(), Scalar::Str(value.clone())))
        .collect();
    let mut root = chain[0].ast.clone().into_builder();
    root.from =
        ActorDecl::new(from.kind(), pairs.join(" "), from.key().clone(), attributes).unwrap();
    chain[0].ast = root.build().unwrap();
    let parent = chain[0].ast.mandate_id();
    if let Some(child) = chain.get_mut(1) {
        let mut builder = child.ast.clone().into_builder();
        builder.parent = Some(parent);
        child.ast = builder.build().unwrap();
    }
}

#[test]
fn hf108_untrusted_policy_inputs_ignored() {
    for name in ["other_owner", "other_tenant_owner"] {
        case(name).judge(|case, files| {
            let mut chain = case.chain();
            name_untrusted_inputs(&mut chain, &files.untrusted_inputs(case));
            pinned(case, files, chain)
        });
    }
}

#[test]
fn hf108_replacement_keeps_policy() {
    // The policy trusts only the root signer of `met` and needs presence there.
    let (met, unmet) = (case("root_met"), case("root_unmet"));
    let files = met.files();
    let mut engine =
        engine(&met, unmet.chain(), open(&files)).with_trust_policy(binding(&met, &files));
    let mut rule = |chain: Vec<VerifiedMandate>| {
        engine.replace_verified_chain(chain).unwrap();
        let (decision, denial) = engine
            .authorize_at_ruled(&met.request, &VerifiedFacts::new(), NOW)
            .unwrap();
        (split(decision).0, denial.map(|denial| denial.cause))
    };
    assert_eq!(rule(met.chain()), (None, None));
    let (reason, cause) = rule(unmet.chain());
    assert!(reason.is_some());
    assert_eq!(cause, Some(TrustCause::UntrustedOwnerRoot));
    assert_eq!(rule(met.chain()), (None, None));
}

#[test]
fn hf108_wrong_actor_pre_gate() {
    // The policy refuses this chain too, so only the order of the two checks is on trial.
    let case = case("other_owner");
    let files = case.files();
    let mut engine =
        engine(&case, case.chain(), open(&files)).with_trust_policy(binding(&case, &files));
    let stranger = case.chain()[0].ast.from().key().clone();
    let actor = &case.request.actor_key;
    let expected =
        format!("request actor_key '{stranger}' does not match engine actor_key '{actor}'");
    let request = ActionRequest {
        actor_key: stranger,
        ..case.request.clone()
    };
    let (decision, denial) = engine
        .authorize_at_ruled(&request, &VerifiedFacts::new(), NOW)
        .unwrap();
    assert_eq!((split(decision).0, denial), (Some(expected), None));
    assert_eq!(engine.ledger().list_receipts().unwrap().len(), 1);
}

#[test]
fn hf108_ledger_error_is_no_decision() {
    // The policy admits this chain, so a ruling made without the ledger would be a permit.
    let case = case("permit_one");
    let files = case.files();
    let mut engine =
        engine(&case, case.chain(), open(&files)).with_trust_policy(binding(&case, &files));
    fs::write(&files.ledger, [0; 4096]).unwrap();
    let result = engine.authorize_at_ruled(&case.request, &VerifiedFacts::new(), NOW);
    assert!(matches!(result, Err(PepError::Ledger(_))), "{result:?}");
}

#[test]
fn hf108_engine_foreclosure_follows_the_installed_policy() {
    let case = case("permit_one");
    let files = case.files();
    let unpinned = engine(&case, case.chain(), open_copy(&files, "unpinned.sqlite"));
    let pinned =
        engine(&case, case.chain(), open(&files)).with_trust_policy(binding(&case, &files));
    for (action, kind, id, foreclosed) in [
        ("git.pr.merge", "repo", None, false),
        ("git.pr.merge", "repo", Some("acme-app"), false),
        ("git.pr.merge", "repo", Some("other-app"), true),
        ("git.pr.merge", "board", None, true),
        ("git.pr.close", "repo", None, true),
    ] {
        assert_eq!(pinned.trust_forecloses(action, kind, id), foreclosed);
        assert!(!unpinned.trust_forecloses(action, kind, id));
    }
}

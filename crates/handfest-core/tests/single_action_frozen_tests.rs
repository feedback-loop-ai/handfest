//! What single decisions gave at the planning base `0c6879f` of the list gate: receipt bytes,
//! reasons and charges of the resource gate's judgment and of both profile-aware evaluators
//! (HF-204).

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared profiled cases"
)]
#[path = "common/profiled_cases.rs"]
mod cases;

use std::collections::BTreeMap;

use cases::{key, pin, proof, Case, OPS};
use handfest_core::ast::{ActorDecl, MandateId};
use handfest_core::gate::{
    authorize_profiled, authorize_resource, ResourceQuestion, ResourceRuling, ResourceState,
    VerifiedRevocation,
};
use handfest_core::profile::ProfileRegistry;
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::trust::TrustPolicy;
use handfest_core::{ActorKind, Verdict};

/// Outcome, SHA-256 of the frame and charges of one version 2 receipt.
type Frozen = (String, String, String);

fn frozen(reason: &str, receipt: &ReceiptV2) -> Frozen {
    let charges: Vec<_> = receipt
        .charges()
        .iter()
        .map(|group| {
            let sums: Vec<_> = group
                .sums()
                .iter()
                .map(|sum| format!("{} {} {}", sum.amount(), sum.unit(), sum.field()))
                .collect();
            format!("{} calls, {}", group.calls(), sums.join(" "))
        })
        .collect();
    let frame = MandateId::sha256(&receipt.encode()).to_string();
    (reason.to_string(), frame, charges.join("; "))
}

/// The resource gate's judgment under a policy whose owner is `owner`.
fn resource(case: &Case, owner: usize) -> Frozen {
    let policy = format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [{{"resource_kind": "mailbox", "resource_pattern": "org/*", "actions": ["mail.*"], "owners": ["{}"], "require": []}}]}}"#,
        key(owner)
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    let registry = ProfileRegistry::build(&[(pin(OPS), OPS.as_bytes())]).unwrap();
    let question = ResourceQuestion {
        chain: &case.chain,
        registry: &registry,
        policy: &policy.bind(None).unwrap(),
        caller_tenant: None,
        request: &case.request,
        blinding: EvidenceBlinding::new(case.blinding),
    };
    let state = ResourceState {
        usage: &case.usage,
        revocations: &case.revocations,
        prev_receipt_hash: case.prev,
        now: case.now,
    };
    match authorize_resource(&question, &case.facts(), &state).unwrap() {
        ResourceRuling::Permit(receipt) => frozen("permit", &receipt),
        ResourceRuling::Refused(refused) => frozen(&refused.refusal.reason, &refused.receipt),
    }
}

fn reason(verdict: &Verdict) -> &str {
    match verdict {
        Verdict::Permit => "permit",
        Verdict::Deny { reason } => reason,
    }
}

fn evaluated(case: &Case) -> Frozen {
    let decision = case.decide_v2();
    frozen(reason(&decision.verdict), &decision.receipt)
}

/// The version 1 decision has no charges of its own. Its receipt hash covers every member.
fn legacy(case: &Case) -> (String, String) {
    let decision = case.resolved(|resolved| {
        authorize_profiled(
            resolved,
            &case.request,
            &case.facts(),
            &case.usage,
            &case.revocations,
            case.now,
            case.prev,
        )
    });
    let hash = decision.receipt.receipt_hash.to_string();
    (reason(&decision.receipt.verdict).to_string(), hash)
}

/// One case with its expected reason, charges, version 2 frame and version 1 receipt hash.
struct Row {
    name: &'static str,
    case: Case,
    reason: &'static str,
    charges: &'static str,
    frame: &'static str,
    legacy: &'static str,
}

fn rows() -> Vec<Row> {
    let control = Case::control();
    let signed = control.clone().alter("m.size", |seen| {
        seen.value = cases::size(65);
    });
    let mut exhausted = control.clone();
    exhausted.usage.set_calls(control.id(1), 3);
    let mut revoked = control.clone();
    let actor = ActorDecl::new(ActorKind::Org, "A", key(1), BTreeMap::new()).unwrap();
    let target = RevocationTarget::Mandate(control.id(0));
    let ast = RevocationAst::new(actor, target, 1_000, None).unwrap();
    let revocation = VerifiedRevocation::legacy(ast, proof(&key(1), 1_000, 2_000));
    revoked.revocations.insert(revocation).unwrap();
    vec![
        Row {
            name: "permit",
            case: control,
            reason: "permit",
            charges: "1 calls, 1.5 USD a.amount; 1 calls, ",
            frame: "sha256:06446faf8d51c685ab96a1f64915f59d6dda6cc065cc90d1694b9226d7a6dd9a",
            legacy: "sha256:eef0e460a2758c8667ab071a3e207c03b49262db35529cc2f9cda41e9dee0218",
        },
        Row {
            name: "signed term",
            case: signed,
            reason: "profile_predicate_failed",
            charges: "",
            frame: "sha256:c8696d44d092244e4a7f629a6b058a2b3e9995802877ce99a578f41f3fcb2856",
            legacy: "sha256:9f0225ca875b68c9945896ff4b7832644ce549ff24d8b433699ed79411c7bad6",
        },
        Row {
            name: "exhausted limit",
            case: exhausted,
            reason: "profile_calls_exhausted",
            charges: "",
            frame: "sha256:fc216563b36bb5664db3e70166f616a125dbf78018a7759c1eec31a51fe4849d",
            legacy: "sha256:938e4c38980383c817eb69d6970b9a520ba014f283b97c76e53fcffce9c71785",
        },
        Row {
            name: "revoked chain",
            case: revoked,
            reason: "hop 0: mandate sha256:684cb8862c538b50026df3ef01b91e6913321e922594214e80762824fde96870 revoked by sha256:e70b5a8716ec8439c8295c21ffb277dfda977cc214db9c2fcc28fbdb24058915",
            charges: "",
            frame: "sha256:16bcb7636196691b283bd080930d6a2a55bb672fb4c44a2a7c970313b26c442a",
            legacy: "sha256:e0200e44ece4b8ae345d8c63a42c2beba3d02e65331556f8d781fbeeca1f23c9",
        },
    ]
}

#[test]
fn single_decisions_keep_their_bytes_reasons_and_charges() {
    for row in rows() {
        let text = str::to_string;
        let want = (text(row.reason), text(row.frame), text(row.charges));
        assert_eq!(evaluated(&row.case), want, "{}", row.name);
        assert_eq!(resource(&row.case, 1), want, "{}", row.name);
        let want = (text(row.reason), text(row.legacy));
        assert_eq!(legacy(&row.case), want, "{}", row.name);
    }
}

#[test]
fn a_trust_denial_keeps_its_bytes_and_reason() {
    let reason = "trust-policy sha256:e8358520285626dd978e7e8dbec21c1cb6ec1f2ee3d00ea96dff8299ec0ddf4c cause=untrusted_owner_root";
    let frame = "sha256:b53ae2ee57a4333b9487837cc1148337fa122fdc775c34b9e3bb7e57df3b1d66";
    let want = (reason.to_string(), frame.to_string(), String::new());
    assert_eq!(resource(&Case::control(), 9), want);
}

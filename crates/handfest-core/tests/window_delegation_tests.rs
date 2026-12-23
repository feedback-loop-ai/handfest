//! When a child's limit over a period of time is no wider than its parent's.

use handfest_core::ast::{HandfestAst, MandateId};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    authorize_v2, verify_draft_chain_structure, ActionRequest, ChainStructureError, QuotaSnapshot,
    VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
};
use handfest_core::lattice::{subsumes, NarrowError};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::AssuranceLevel;

const NOW: i64 = 1_764_000_000;
const USD: &str = "USD sum(payment.amount)";

fn limit_lines(limits: &[&str]) -> String {
    let mut out = String::new();
    for (at, limit) in limits.iter().enumerate() {
        out.push_str(if at == 0 { "LIMIT " } else { "  AND " });
        out.push_str(limit);
        out.push('\n');
    }
    out
}

fn root(limits: &[&str]) -> HandfestAst {
    let limits = limit_lines(limits);
    parse_mandate(&format!(
        "HANDFEST v1\nFROM org \"acme\" (key: ed25519:aaaa)\nTO agent \"lead\" (key: ed25519:bbbb)\nDELEGATION max 1 hop\nALLOW pay.send\nON account \"ops-*\"\n{limits}"
    ))
    .unwrap()
}

fn child(parent: MandateId, limits: &[&str]) -> HandfestAst {
    let limits = limit_lines(limits);
    parse_mandate(&format!(
        "HANDFEST v1\nPARENT {parent}\nFROM agent \"lead\" (key: ed25519:bbbb)\nTO agent \"bot\" (key: ed25519:cccc)\nDELEGATION max 0 hops\nALLOW pay.send\nON account \"ops-*\"\n{limits}"
    ))
    .unwrap()
}

/// `None` when the child is accepted, else the position of the parent's limit that it widens.
fn widened(parent: &[&str], child_limits: &[&str]) -> Option<usize> {
    let parent = root(parent);
    match subsumes(&parent, &child(parent.mandate_id(), child_limits)) {
        Ok(()) => None,
        Err(NarrowError::QuotaWidening { quota }) => {
            parent.limits().iter().position(|limit| *limit == quota)
        }
        Err(other) => panic!("only a limit differs: {other}"),
    }
}

#[test]
fn hf206_delegation_rows() {
    // The parent's limit, then the child's at its largest bound and one step above it.
    let calls = [
        (
            "60 calls in any 1 hour",
            ["1 call", "2 calls"],
            " in any 1 minute",
        ),
        ("5 calls", ["5 calls", "6 calls"], ""),
        ("5 calls in any 1 hour", ["5 calls", "6 calls"], ""),
        (
            "5 calls in any 1 hour",
            ["5 calls", "6 calls"],
            " in any 1 hour",
        ),
        (
            "5 calls in any 1 hour",
            ["5 calls", "6 calls"],
            " in any 1 day",
        ),
        (
            "5 calls in any 1 hour",
            ["2 calls", "3 calls"],
            " in any 30 minutes",
        ),
        (
            "6 calls in any 1 hour",
            ["3 calls", "4 calls"],
            " in any 1800 seconds",
        ),
        (
            "6 calls in any 1 hour",
            ["2 calls", "3 calls"],
            " in any 1799 seconds",
        ),
    ];
    let amounts = [
        ("0.3 USD sum(payment.amount)", ["0.3", "0.31"], ""),
        (
            "0.3 USD sum(payment.amount) in any 1 hour",
            ["0.3", "0.31"],
            "",
        ),
        (
            "0.3 USD sum(payment.amount) in any 1 hour",
            ["0.3", "0.31"],
            " in any 1 hour",
        ),
        (
            "0.3 USD sum(payment.amount) in any 1 hour",
            ["0.3", "0.31"],
            " in any 2 hours",
        ),
        (
            "0.3 USD sum(payment.amount) in any 1 hour",
            ["0.15", "0.151"],
            " in any 30 minutes",
        ),
        (
            "6.1 USD sum(payment.amount) in any 1 hour",
            ["0.1", "0.101"],
            " in any 59 seconds",
        ),
    ];
    let calls =
        calls.map(|(parent, bounds, over)| (parent, bounds.map(|bound| format!("{bound}{over}"))));
    let amounts = amounts
        .map(|(parent, bounds, over)| (parent, bounds.map(|bound| format!("{bound} {USD}{over}"))));
    for (parent, [widest, wider]) in calls.into_iter().chain(amounts) {
        assert_eq!(widened(&[parent], &[&widest]), None, "{parent} / {widest}");
        assert_eq!(widened(&[parent], &[&wider]), Some(0), "{parent} / {wider}");
    }
}

#[test]
fn hf206_other_pairs_never_narrow() {
    // A window never implies a lifetime limit, and another measure never implies anything.
    let window_sum = "5.0 USD sum(payment.amount) in any 1 hour";
    let never = [
        ("5 calls", "1 call in any 366 days"),
        ("5 calls", "0.1 USD sum(payment.amount)"),
        ("5.0 USD sum(payment.amount)", "1 call"),
        (
            "5.0 USD sum(payment.amount)",
            "0.1 USD sum(payment.amount) in any 366 days",
        ),
        (
            "5 calls in any 1 hour",
            "0.1 USD sum(payment.amount) in any 1 hour",
        ),
        (window_sum, "1 call in any 1 hour"),
        (window_sum, "0.1 EUR sum(payment.amount)"),
        (window_sum, "0.1 USD sum(payment.fee)"),
        (window_sum, "0.1 EUR sum(payment.amount) in any 1 hour"),
        (window_sum, "0.1 USD sum(payment.fee) in any 1 hour"),
    ];
    for (parent, limit) in never {
        assert_eq!(widened(&[parent], &[limit]), Some(0), "{parent} / {limit}");
        assert_eq!(widened(&[parent], &[]), Some(0), "{parent}");
    }

    // One limit of the child must imply it alone, although these two together allow at most 3.
    let pair = ["1 call in any 1 second", "2 calls in any 4 seconds"];
    assert_eq!(worst_burst(&mut Vec::new(), 6, &[(1, 1), (4, 2)]), 3);
    assert_eq!(widened(&["3 calls in any 6 seconds"], &pair), Some(0));
    assert_eq!(widened(&["4 calls in any 6 seconds"], &pair), None);

    // Every limit of the parent is asked for, and the child may add its own.
    let parent = ["100 calls", "5 calls in any 1 hour", window_sum];
    let kept = [parent[0], parent[1], parent[2], "1 call in any 1 second"];
    assert_eq!(widened(&parent, &kept), None);
    assert_eq!(widened(&parent, &kept[..2]), Some(2));
    assert_eq!(widened(&parent, &[window_sum, "100 calls"]), Some(1));
}

/// Products beyond the number type prove nothing, however large the parent's bound is.
#[test]
fn hf206_unrepresentable_products_are_refused() {
    let calls = |n: u64, over: &str| format!("{n} calls in any {over}");
    let sum = |n: i128, over: &str| format!("{n}.0 {USD} in any {over}");
    let half = "30 minutes";
    let (most, amount) = (u64::MAX, i128::MAX);
    for (parent, fits, over) in [
        (
            calls(most, "1 hour"),
            calls(most / 2, half),
            calls(most / 2 + 1, half),
        ),
        (
            sum(amount, "1 hour"),
            sum(amount / 2, half),
            sum(amount / 2 + 1, half),
        ),
    ] {
        assert_eq!(widened(&[&parent], &[&fits]), None, "{fits}");
        assert_eq!(widened(&[&parent], &[&over]), Some(0), "{over}");
    }
}

/// Most uses in one closed window of `outer` seconds under `limits`, each of which allows its bound
/// in every closed window of its seconds. Tries every distribution over whole seconds.
fn worst_burst(uses: &mut Vec<u64>, outer: usize, limits: &[(usize, u64)]) -> u64 {
    if uses.len() == outer + 1 {
        return uses.iter().sum();
    }
    let room = limits.iter().map(|(seconds, bound)| {
        let recent: u64 = uses.iter().rev().take(*seconds).sum();
        bound - recent
    });
    let mut most = 0;
    for next in 0..=room.min().unwrap() {
        uses.push(next);
        most = most.max(worst_burst(uses, outer, limits));
        uses.pop();
    }
    most
}

#[test]
fn hf206_delegation_equals_exhaustive_search() {
    for outer in 1..=7 {
        for inner in 1..=7 {
            for bound in 1..=2 {
                let burst = worst_burst(&mut Vec::new(), outer, &[(inner, bound)]);
                for parent in 1..=burst + 1 {
                    let fits = burst <= parent;
                    let calls = widened(
                        &[&format!("{parent} calls in any {outer} seconds")],
                        &[&format!("{bound} calls in any {inner} seconds")],
                    );
                    assert_eq!(calls.is_none(), fits, "{parent}/{outer} {bound}/{inner}");
                    let sums = widened(
                        &[&format!("0.{parent:02} {USD} in any {outer} seconds")],
                        &[&format!("0.{bound:02} {USD} in any {inner} seconds")],
                    );
                    assert_eq!(sums.is_none(), fits, "{parent}/{outer} {bound}/{inner}");
                }
            }
        }
    }
}

#[test]
fn hf206_widening_window_is_refused_with_its_chain() {
    let parent = root(&["5 calls in any 1 hour"]);
    let wide = child(parent.mandate_id(), &["5 calls in any 30 minutes"]);
    let quota = parent.limits()[0].clone();
    let drafts = [parent, wide];
    let refused = verify_draft_chain_structure(&drafts);
    let Err(ChainStructureError::AttenuationFailed { source, .. }) = refused else {
        panic!("a widening child is refused: {refused:?}");
    };
    assert_eq!(*source, NarrowError::QuotaWidening { quota });

    let request = ActionRequest {
        actor_key: drafts[1].to().key().clone(),
        action: "pay.send".into(),
        resource_kind: "account".into(),
        resource_id: "ops-1".into(),
    };
    let chain = drafts.map(|ast| {
        let proof = VerifiedAnchorProof {
            anchor_id: "test-anchor".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: ast.from().key().clone(),
            actor_kind: ast.from().kind(),
            valid_from: NOW - 1,
            valid_until: NOW + 1,
        };
        VerifiedMandate::legacy(ast, proof)
    });
    let (facts, usage) = (VerifiedFacts::new(), QuotaSnapshot::new());
    let receipt = authorize_v2(&chain, &request, &facts, &usage, NOW, None);
    assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::Attenuation));
}

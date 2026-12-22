//! Root-first ALLOW, ON, WHERE and LIMIT evaluation shared by legacy and profile-aware decisions.

use alloc::format;
use alloc::string::{String, ToString};

use super::{ActionRequest, QuotaSnapshot, VerifiedFacts, VerifiedMandate, CONTEXT_TIME};
use crate::ast::{
    is_valid_ident, is_valid_quoted_str, is_valid_timestamp, Decimal, MandateId, Predicate,
    PredicateOp, Quota, Scalar,
};
use crate::gate_format::{
    format_action, format_fact_scalar, format_resource, write_escaped_receipt_quoted,
    write_escaped_receipt_token,
};
use crate::lattice::scalar_satisfies;
use crate::profile::{ProfileRefusal, ProfileRefusalCode as Code};

/// Failed policy check, kept typed until the caller selects a rendering.
///
/// `message` is the unprofiled receipt reason and may quote observed values. Profile-aware
/// decisions publish only `refusal`.
pub(super) struct Denial {
    pub(super) message: String,
    pub(super) refusal: ProfileRefusal,
}

/// Position of the check being evaluated.
#[derive(Clone, Copy)]
struct Site<'a> {
    hop: usize,
    field: Option<&'a str>,
}

impl Site<'_> {
    fn deny(self, code: Code, message: String) -> Denial {
        Denial {
            message,
            refusal: ProfileRefusal {
                code,
                hop: Some(self.hop),
                field: self.field.map(ToString::to_string),
            },
        }
    }
}

/// Checks the concrete action, resource kind and resource ID syntax, in that order.
pub(super) fn check_request_syntax(request: &ActionRequest) -> Result<(), String> {
    if !is_valid_concrete_action(&request.action) {
        return Err(format!(
            "invalid concrete action '{}'",
            format_action(&request.action)
        ));
    }
    if !is_valid_ident(&request.resource_kind) {
        let mut escaped = String::with_capacity(request.resource_kind.len());
        write_escaped_receipt_token(&mut escaped, &request.resource_kind);
        return Err(format!("invalid resource kind '{escaped}'"));
    }
    if !is_valid_quoted_str(&request.resource_id) {
        let mut escaped = String::with_capacity(request.resource_id.len() + 2);
        write_escaped_receipt_quoted(&mut escaped, &request.resource_id);
        return Err(format!("invalid resource id {escaped}"));
    }
    Ok(())
}

fn is_valid_concrete_action(action: &str) -> bool {
    !action.is_empty() && action.split('.').all(is_valid_ident)
}

/// Enforces every signed grant in root-first order and returns the first failing check.
pub(super) fn evaluate_policy(
    chain: &[VerifiedMandate],
    chain_ids: &[MandateId],
    request: &ActionRequest,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    now: i64,
) -> Result<(), Denial> {
    for (hop, (vm, mid)) in chain.iter().zip(chain_ids).enumerate() {
        check_scope(hop, vm, request)?;
        for pred in vm.ast.where_clauses() {
            evaluate_predicate(hop, pred, facts, now)?;
        }
        for quota in vm.ast.limits() {
            match quota {
                Quota::Calls(max) => evaluate_calls(hop, *mid, *max, usage)?,
                Quota::Sum { max, unit, field } => {
                    evaluate_sum(hop, *mid, (max, unit, field), facts, usage)?;
                }
            }
        }
    }
    Ok(())
}

fn check_scope(hop: usize, vm: &VerifiedMandate, request: &ActionRequest) -> Result<(), Denial> {
    let site = Site { hop, field: None };
    if !vm
        .ast
        .allow()
        .iter()
        .any(|pat| pat.matches(&request.action))
    {
        return Err(site.deny(
            Code::ActionNotAllowed,
            format!("hop {hop}: action '{}' not allowed", request.action),
        ));
    }
    if !vm
        .ast
        .on()
        .iter()
        .any(|sel| sel.kind() == request.resource_kind && sel.matches(&request.resource_id))
    {
        return Err(site.deny(
            Code::ResourceNotMatched,
            format!(
                "hop {hop}: resource '{}' not matched",
                format_resource(&request.resource_kind, &request.resource_id)
            ),
        ));
    }
    Ok(())
}

pub(super) fn evaluate_predicate(
    hop: usize,
    pred: &Predicate,
    facts: &VerifiedFacts,
    now: i64,
) -> Result<(), Denial> {
    let field = pred.field_path();
    let site = Site {
        hop,
        field: Some(field),
    };
    let time_val = Scalar::Timestamp(now);
    let fact_val = if field == CONTEXT_TIME {
        &time_val
    } else {
        facts.get(field).ok_or_else(|| {
            site.deny(
                Code::FactMissing,
                format!("hop {hop}: missing required verified fact '{field}'"),
            )
        })?
    };

    check_predicate_type(hop, pred, fact_val)
        .map_err(|message| site.deny(Code::FactType, message))?;
    if let Scalar::Timestamp(ts) = fact_val {
        if !is_valid_timestamp(*ts) {
            return Err(site.deny(
                Code::FactValue,
                format!(
                    "hop {hop}: timestamp fact '{field}' value {ts} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
                ),
            ));
        }
    }

    if !scalar_satisfies(fact_val, pred.op()) {
        return Err(site.deny(
            Code::PredicateFailed,
            format!(
                "hop {hop}: predicate on '{field}' failed for value {}",
                format_fact_scalar(fact_val)
            ),
        ));
    }
    Ok(())
}

fn check_predicate_type(hop: usize, pred: &Predicate, fact_val: &Scalar) -> Result<(), String> {
    match pred.op() {
        PredicateOp::Eq(expected) => {
            if fact_val.kind() != expected.kind() {
                return Err(format!(
                    "hop {hop}: type mismatch on '{}': expected {:?}, got {:?}",
                    pred.field_path(),
                    expected.kind(),
                    fact_val.kind()
                ));
            }
        }
        PredicateOp::Gte(expected)
        | PredicateOp::Gt(expected)
        | PredicateOp::Lte(expected)
        | PredicateOp::Lt(expected) => {
            if matches!(expected, Scalar::Bool(_)) || fact_val.kind() != expected.kind() {
                return Err(format!(
                    "hop {hop}: invalid ordered comparison on '{}': expected {:?}, got {:?}",
                    pred.field_path(),
                    expected.kind(),
                    fact_val.kind()
                ));
            }
        }
        PredicateOp::Prefix(_) => {
            if !matches!(fact_val, Scalar::Str(_)) {
                return Err(format!(
                    "hop {hop}: type mismatch on '{}': PREFIX requires Str, got {:?}",
                    pred.field_path(),
                    fact_val.kind()
                ));
            }
        }
        PredicateOp::In(set) => {
            if set.is_empty() {
                return Err(format!(
                    "hop {hop}: empty IN set on '{}'",
                    pred.field_path()
                ));
            }
            if !set.iter().any(|v| v.kind() == fact_val.kind()) {
                return Err(format!(
                    "hop {hop}: type mismatch on '{}': IN set has no {:?} elements",
                    pred.field_path(),
                    fact_val.kind()
                ));
            }
        }
    }
    Ok(())
}

fn evaluate_calls(
    hop: usize,
    mid: MandateId,
    max: u64,
    usage: &QuotaSnapshot,
) -> Result<(), Denial> {
    let site = Site { hop, field: None };
    let used = usage.calls_for(&mid);
    let Some(next) = used.checked_add(1) else {
        return Err(site.deny(
            Code::CallsOverflow,
            format!("hop {hop} ({mid}): call counter overflow"),
        ));
    };
    if next > max {
        return Err(site.deny(
            Code::CallsExhausted,
            format!("hop {hop} ({mid}): call quota exhausted ({used}/{max})"),
        ));
    }
    Ok(())
}

fn evaluate_sum(
    hop: usize,
    mid: MandateId,
    (max, unit, field): (&Decimal, &str, &str),
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
) -> Result<(), Denial> {
    let deny = |code, detail: String| {
        Site {
            hop,
            field: Some(field),
        }
        .deny(code, format!("hop {hop} ({mid}): {detail}"))
    };
    if max.is_negative() {
        return Err(deny(
            Code::SumNegativeLimit,
            format!("negative sum quota limit on '{field}'"),
        ));
    }
    let fact_val = facts.get(field).ok_or_else(|| {
        deny(
            Code::FactMissing,
            format!("missing required fact '{field}' for sum quota"),
        )
    })?;
    let Scalar::Decimal(delta) = fact_val else {
        return Err(deny(
            Code::FactType,
            format!(
                "type mismatch for sum quota fact '{field}': expected Decimal, got {:?}",
                fact_val.kind()
            ),
        ));
    };
    if delta.is_negative() {
        return Err(deny(
            Code::SumNegativeDelta,
            format!("negative value for sum quota fact '{field}'"),
        ));
    }
    let used = usage.sum_for(&mid, unit, field);
    if used.is_negative() {
        return Err(deny(
            Code::SumNegativeUsage,
            format!("negative prior sum quota usage for '{field}'"),
        ));
    }
    let Some(next) = used.checked_add(delta) else {
        return Err(deny(
            Code::SumOverflow,
            "sum quota arithmetic overflow".to_string(),
        ));
    };
    if next > *max {
        return Err(deny(
            Code::SumExceeded,
            format!("sum quota exceeded for '{field}' ({next} {unit} > {max} {unit})"),
        ));
    }
    Ok(())
}

//! Shared quota evaluation with exact checked decimal arithmetic, observation hooks, and
//! permit-only charge staging.

use alloc::format;
use alloc::string::ToString;

use crate::ast::{Decimal, MandateId, Quota, Scalar};
use crate::gate::{QuotaSnapshot, VerifiedFacts};
use crate::profile::ProfileRefusalCode;
use crate::receipt::EvaluatedRefusalCode;

use super::{EvalSink, Term};

pub(crate) fn evaluate_quota<S: EvalSink>(
    hop: usize,
    ordinal: usize,
    mid: MandateId,
    quota: &Quota,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    collector: &mut S,
) -> Result<(), S::Failure> {
    match quota {
        Quota::Calls(max) => evaluate_call_quota(hop, ordinal, mid, *max, usage, collector),
        Quota::Sum { max, unit, field } => evaluate_sum_quota(
            hop,
            ordinal,
            mid,
            (*max, unit, field),
            facts,
            usage,
            collector,
        ),
    }
}

fn evaluate_call_quota<S: EvalSink>(
    hop: usize,
    ordinal: usize,
    mid: MandateId,
    max: u64,
    usage: &QuotaSnapshot,
    collector: &mut S,
) -> Result<(), S::Failure> {
    let term = |code| Term {
        hop,
        field: None,
        code,
    };
    let prior_opt = usage.per_mandate.get(&mid).map(|entry| entry.calls);
    if let Some(ev) = collector.evidence() {
        ev.observe_call_prior(hop, ordinal, prior_opt);
    }
    let used = prior_opt.unwrap_or(0);
    let Some(next) = used.checked_add(1) else {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::CallsOverflow),
            EvaluatedRefusalCode::CallCounterOverflow,
            || format!("hop {hop} ({mid}): call counter overflow"),
        ));
    };
    if next > max {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::CallsExhausted),
            EvaluatedRefusalCode::CallQuotaExhausted,
            || format!("hop {hop} ({mid}): call quota exhausted ({used}/{max})"),
        ));
    }
    Ok(())
}

fn evaluate_sum_quota<S: EvalSink>(
    hop: usize,
    ordinal: usize,
    mid: MandateId,
    spec: (Decimal, &str, &str),
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    collector: &mut S,
) -> Result<(), S::Failure> {
    let (max, unit, field) = spec;
    let term = |code| Term {
        hop,
        field: Some(field),
        code,
    };
    // Unreachable through a built mandate: `Quota::validate` rejects a negative bound.
    if max.is_negative() {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::SumNegativeLimit),
            EvaluatedRefusalCode::InvalidSumLimit,
            || format!("hop {hop} ({mid}): negative sum quota limit on '{field}'"),
        ));
    }

    let fact_opt = facts.get(field);
    if let Some(ev) = collector.evidence() {
        ev.observe_sum_fact(hop, ordinal, unit, field, fact_opt);
    }
    let Some(fact_val) = fact_opt else {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::FactMissing),
            EvaluatedRefusalCode::MissingSumFact,
            || format!("hop {hop} ({mid}): missing required fact '{field}' for sum quota"),
        ));
    };
    let Scalar::Decimal(delta) = fact_val else {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::FactType),
            EvaluatedRefusalCode::InvalidSumFactType,
            || {
                format!(
                    "hop {hop} ({mid}): type mismatch for sum quota fact '{field}': expected Decimal, got {:?}",
                    fact_val.kind()
                )
            },
        ));
    };
    if delta.is_negative() {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::SumNegativeDelta),
            EvaluatedRefusalCode::NegativeSumFact,
            || format!("hop {hop} ({mid}): negative value for sum quota fact '{field}'"),
        ));
    }

    let prior_opt = usage
        .per_mandate
        .get(&mid)
        .and_then(|entry| entry.sums.get(&(unit.to_string(), field.to_string())))
        .copied();
    if let Some(ev) = collector.evidence() {
        ev.observe_sum_prior(hop, ordinal, unit, field, prior_opt);
    }
    let used = prior_opt.unwrap_or(Decimal::ZERO);
    if used.is_negative() {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::SumNegativeUsage),
            EvaluatedRefusalCode::NegativePriorSum,
            || format!("hop {hop} ({mid}): negative prior sum quota usage for '{field}'"),
        ));
    }
    let Some(next) = used.checked_add(delta) else {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::SumOverflow),
            EvaluatedRefusalCode::SumOverflow,
            || format!("hop {hop} ({mid}): sum quota arithmetic overflow"),
        ));
    };
    if next > max {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::SumExceeded),
            EvaluatedRefusalCode::SumQuotaExceeded,
            || {
                format!(
                    "hop {hop} ({mid}): sum quota exceeded for '{field}' ({next} {unit} > {max} {unit})"
                )
            },
        ));
    }

    if let Some(charges) = collector.charges() {
        charges.stage_sum(mid, unit, field, *delta);
    }
    Ok(())
}

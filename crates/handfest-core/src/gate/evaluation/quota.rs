//! Shared quota evaluation with exact checked decimal arithmetic, observation hooks, and
//! permit-only charge staging.

use alloc::format;
use alloc::string::ToString;
use core::fmt;

use crate::ast::{Decimal, MandateId, Quota, Scalar, WindowLength};
use crate::gate::{QuotaSnapshot, VerifiedFacts};
use crate::profile::ProfileRefusalCode;
use crate::receipt::EvaluatedRefusalCode;

use super::{EvalSink, Term};

/// Position of the limit under judgment and the period it counts over, if it has one.
#[derive(Clone, Copy)]
struct Line {
    hop: usize,
    ordinal: usize,
    mid: MandateId,
    window: Option<WindowLength>,
}

impl Line {
    const fn term<'a>(&self, field: Option<&'a str>, code: ProfileRefusalCode) -> Term<'a> {
        Term {
            hop: self.hop,
            field,
            code,
        }
    }
}

/// The period as a reason names it. A lifetime limit adds nothing.
impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.window {
            None => Ok(()),
            Some(window) => write!(f, " in any {window}"),
        }
    }
}

pub(crate) fn evaluate_quota<S: EvalSink>(
    hop: usize,
    ordinal: usize,
    mid: MandateId,
    quota: &Quota,
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    collector: &mut S,
) -> Result<(), S::Failure> {
    let line = Line {
        hop,
        ordinal,
        mid,
        window: quota.window(),
    };
    match quota {
        Quota::Calls(max) => {
            let prior = usage.per_mandate.get(&mid).map(|entry| entry.calls);
            if let Some(ev) = collector.evidence() {
                ev.observe_call_prior(hop, ordinal, prior);
            }
            check_call_room(line, prior.unwrap_or(0), *max, collector)
        }
        Quota::Sum { max, unit, field } => {
            evaluate_sum_quota(line, (*max, unit, field), facts, usage, collector)
        }
        Quota::WindowCalls { window, max } => {
            let prior = usage.window_calls(&mid, *window);
            if let Some(ev) = collector.evidence() {
                ev.observe_call_prior(hop, ordinal, prior);
            }
            let Some(used) = prior else {
                return Err(collector.fail_term(
                    line.term(None, ProfileRefusalCode::CallsExhausted),
                    EvaluatedRefusalCode::CallQuotaExhausted,
                    || format!("hop {hop} ({mid}): call quota usage{line} unknown"),
                ));
            };
            check_call_room(line, used, max.get(), collector)
        }
        Quota::WindowSum {
            window,
            unit,
            field,
            max,
        } => {
            let delta = read_sum_fact(line, unit, field, facts, collector)?;
            let prior = usage.window_sum(&mid, unit, field, *window);
            // The permit also joins the total of the grant, which no period empties. A total that
            // cannot take it refuses, and is then the usage that the evidence states.
            let full = lifetime_sum(usage, &mid, unit, field)
                .filter(|total| prior.is_some() && total.checked_add(&delta).is_none());
            if let Some(ev) = collector.evidence() {
                ev.observe_sum_prior(hop, ordinal, unit, field, full.or(prior));
            }
            if full.is_some() {
                return Err(sum_overflow(line, field, collector));
            }
            let Some(used) = prior else {
                return Err(collector.fail_term(
                    line.term(Some(field), ProfileRefusalCode::SumExceeded),
                    EvaluatedRefusalCode::SumQuotaExceeded,
                    || format!("hop {hop} ({mid}): sum quota usage for '{field}'{line} unknown"),
                ));
            };
            charge_sum(line, (*max, unit, field), used, delta, collector)
        }
    }
}

fn check_call_room<S: EvalSink>(
    line: Line,
    used: u64,
    max: u64,
    collector: &mut S,
) -> Result<(), S::Failure> {
    let Line { hop, mid, .. } = line;
    let Some(next) = used.checked_add(1) else {
        return Err(collector.fail_term(
            line.term(None, ProfileRefusalCode::CallsOverflow),
            EvaluatedRefusalCode::CallCounterOverflow,
            || format!("hop {hop} ({mid}): call counter overflow"),
        ));
    };
    if next > max {
        return Err(collector.fail_term(
            line.term(None, ProfileRefusalCode::CallsExhausted),
            EvaluatedRefusalCode::CallQuotaExhausted,
            || format!("hop {hop} ({mid}): call quota exhausted ({used}/{max}{line})"),
        ));
    }
    Ok(())
}

fn evaluate_sum_quota<S: EvalSink>(
    line: Line,
    spec: (Decimal, &str, &str),
    facts: &VerifiedFacts,
    usage: &QuotaSnapshot,
    collector: &mut S,
) -> Result<(), S::Failure> {
    let (max, unit, field) = spec;
    let Line {
        hop, ordinal, mid, ..
    } = line;
    // Unreachable through a built mandate: `Quota::validate` rejects a negative bound.
    if max.is_negative() {
        return Err(collector.fail_term(
            line.term(Some(field), ProfileRefusalCode::SumNegativeLimit),
            EvaluatedRefusalCode::InvalidSumLimit,
            || format!("hop {hop} ({mid}): negative sum quota limit on '{field}'"),
        ));
    }

    let delta = read_sum_fact(line, unit, field, facts, collector)?;
    let prior_opt = lifetime_sum(usage, &mid, unit, field);
    if let Some(ev) = collector.evidence() {
        ev.observe_sum_prior(hop, ordinal, unit, field, prior_opt);
    }
    let used = prior_opt.unwrap_or(Decimal::ZERO);
    charge_sum(line, spec, used, delta, collector)
}

/// The recorded total of a sum, whatever its time.
fn lifetime_sum(
    usage: &QuotaSnapshot,
    mid: &MandateId,
    unit: &str,
    field: &str,
) -> Option<Decimal> {
    let sums = &usage.per_mandate.get(mid)?.sums;
    sums.get(&(unit.to_string(), field.to_string())).copied()
}

fn sum_overflow<S: EvalSink>(line: Line, field: &str, collector: &mut S) -> S::Failure {
    let Line { hop, mid, .. } = line;
    collector.fail_term(
        line.term(Some(field), ProfileRefusalCode::SumOverflow),
        EvaluatedRefusalCode::SumOverflow,
        || format!("hop {hop} ({mid}): sum quota arithmetic overflow"),
    )
}

/// Reads the amount that this request adds to a sum.
fn read_sum_fact<S: EvalSink>(
    line: Line,
    unit: &str,
    field: &str,
    facts: &VerifiedFacts,
    collector: &mut S,
) -> Result<Decimal, S::Failure> {
    let Line {
        hop, ordinal, mid, ..
    } = line;
    let fact_opt = facts.get(field);
    if let Some(ev) = collector.evidence() {
        ev.observe_sum_fact(hop, ordinal, unit, field, fact_opt);
    }
    let Some(fact_val) = fact_opt else {
        return Err(collector.fail_term(
            line.term(Some(field), ProfileRefusalCode::FactMissing),
            EvaluatedRefusalCode::MissingSumFact,
            || format!("hop {hop} ({mid}): missing required fact '{field}' for sum quota"),
        ));
    };
    let Scalar::Decimal(delta) = fact_val else {
        return Err(collector.fail_term(
            line.term(Some(field), ProfileRefusalCode::FactType),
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
            line.term(Some(field), ProfileRefusalCode::SumNegativeDelta),
            EvaluatedRefusalCode::NegativeSumFact,
            || format!("hop {hop} ({mid}): negative value for sum quota fact '{field}'"),
        ));
    }
    Ok(*delta)
}

/// Stages the charge of `delta` when it fits beside what is already `used`.
fn charge_sum<S: EvalSink>(
    line: Line,
    (max, unit, field): (Decimal, &str, &str),
    used: Decimal,
    delta: Decimal,
    collector: &mut S,
) -> Result<(), S::Failure> {
    let Line { hop, mid, .. } = line;
    if used.is_negative() {
        return Err(collector.fail_term(
            line.term(Some(field), ProfileRefusalCode::SumNegativeUsage),
            EvaluatedRefusalCode::NegativePriorSum,
            || format!("hop {hop} ({mid}): negative prior sum quota usage for '{field}'"),
        ));
    }
    let Some(next) = used.checked_add(&delta) else {
        return Err(sum_overflow(line, field, collector));
    };
    if next > max {
        return Err(collector.fail_term(
            line.term(Some(field), ProfileRefusalCode::SumExceeded),
            EvaluatedRefusalCode::SumQuotaExceeded,
            || {
                format!(
                    "hop {hop} ({mid}): sum quota exceeded for '{field}' ({next} {unit} > {max} {unit}{line})"
                )
            },
        ));
    }

    if let Some(charges) = collector.charges() {
        charges.stage_sum(mid, unit, field, delta);
    }
    Ok(())
}

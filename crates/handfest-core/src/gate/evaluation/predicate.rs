//! Shared predicate evaluation and tool-discovery predicate adapter with v2 observation hooks.

use alloc::format;

use crate::ast::{is_valid_timestamp, Predicate, PredicateOp, Scalar};
use crate::gate::{VerifiedFacts, CONTEXT_TIME};
use crate::gate_format::format_fact_scalar;
use crate::lattice::scalar_satisfies;
use crate::profile::ProfileRefusalCode;
use crate::receipt::EvaluatedRefusalCode;

use super::{EvalSink, LegacySink, Term};

/// Evaluates `pred` when its field is `context.time` or present in `facts`, returning `None` if
/// the referenced fact is not yet known (e.g. dynamic call-time arguments during tool discovery).
pub(crate) fn evaluate_predicate_if_known(
    pred: &Predicate,
    facts: &VerifiedFacts,
    now: i64,
) -> Option<bool> {
    if pred.field_path() == CONTEXT_TIME || facts.get(pred.field_path()).is_some() {
        Some(evaluate_predicate(0, 0, pred, facts, now, &mut LegacySink).is_ok())
    } else {
        None
    }
}

pub(crate) fn evaluate_predicate<S: EvalSink>(
    hop: usize,
    ordinal: usize,
    pred: &Predicate,
    facts: &VerifiedFacts,
    now: i64,
    collector: &mut S,
) -> Result<(), S::Failure> {
    let term = |code| Term {
        hop,
        field: Some(pred.field_path()),
        code,
    };
    let time_val = Scalar::Timestamp(now);
    let fact_val = if pred.field_path() == CONTEXT_TIME {
        if let Some(ev) = collector.evidence() {
            ev.observe_predicate_clock(hop, ordinal, pred.field_path(), now);
        }
        &time_val
    } else {
        let lookup = facts.get(pred.field_path());
        if let Some(ev) = collector.evidence() {
            ev.observe_predicate_fact(hop, ordinal, pred.field_path(), lookup);
        }
        match lookup {
            Some(val) => val,
            None => {
                return Err(collector.fail_term(
                    term(ProfileRefusalCode::FactMissing),
                    EvaluatedRefusalCode::MissingPredicateFact,
                    || {
                        format!(
                            "hop {hop}: missing required verified fact '{}'",
                            pred.field_path()
                        )
                    },
                ));
            }
        }
    };

    check_predicate_type(hop, pred, fact_val, collector)?;
    if let Scalar::Timestamp(ts) = fact_val {
        if !is_valid_timestamp(*ts) {
            return Err(collector.fail_term(
                term(ProfileRefusalCode::FactValue),
                EvaluatedRefusalCode::InvalidPredicateTimestamp,
                || {
                    format!(
                        "hop {hop}: timestamp fact '{}' value {ts} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z",
                        pred.field_path()
                    )
                },
            ));
        }
    }

    if !scalar_satisfies(fact_val, pred.op()) {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::PredicateFailed),
            EvaluatedRefusalCode::PredicateFailed,
            || {
                format!(
                    "hop {hop}: predicate on '{}' failed for value {}",
                    pred.field_path(),
                    format_fact_scalar(fact_val)
                )
            },
        ));
    }
    Ok(())
}

fn check_predicate_type<S: EvalSink>(
    hop: usize,
    pred: &Predicate,
    fact_val: &Scalar,
    collector: &S,
) -> Result<(), S::Failure> {
    let term = Term {
        hop,
        field: Some(pred.field_path()),
        code: ProfileRefusalCode::FactType,
    };
    match pred.op() {
        PredicateOp::Eq(expected) => {
            if fact_val.kind() != expected.kind() {
                return Err(collector.fail_term(
                    term,
                    EvaluatedRefusalCode::InvalidPredicateFactType,
                    || {
                        format!(
                            "hop {hop}: type mismatch on '{}': expected {:?}, got {:?}",
                            pred.field_path(),
                            expected.kind(),
                            fact_val.kind()
                        )
                    },
                ));
            }
        }
        PredicateOp::Gte(expected)
        | PredicateOp::Gt(expected)
        | PredicateOp::Lte(expected)
        | PredicateOp::Lt(expected) => {
            if matches!(expected, Scalar::Bool(_)) || fact_val.kind() != expected.kind() {
                return Err(collector.fail_term(
                    term,
                    EvaluatedRefusalCode::InvalidPredicateFactType,
                    || {
                        format!(
                        "hop {hop}: invalid ordered comparison on '{}': expected {:?}, got {:?}",
                        pred.field_path(),
                        expected.kind(),
                        fact_val.kind()
                    )
                    },
                ));
            }
        }
        PredicateOp::Prefix(_) => {
            if !matches!(fact_val, Scalar::Str(_)) {
                return Err(collector.fail_term(
                    term,
                    EvaluatedRefusalCode::InvalidPredicateFactType,
                    || {
                        format!(
                            "hop {hop}: type mismatch on '{}': PREFIX requires Str, got {:?}",
                            pred.field_path(),
                            fact_val.kind()
                        )
                    },
                ));
            }
        }
        PredicateOp::In(set) => {
            if set.is_empty() {
                return Err(collector.fail_term(
                    term,
                    EvaluatedRefusalCode::InvalidPredicateFactType,
                    || format!("hop {hop}: empty IN set on '{}'", pred.field_path()),
                ));
            }
            if !set.iter().any(|v| v.kind() == fact_val.kind()) {
                return Err(collector.fail_term(
                    term,
                    EvaluatedRefusalCode::InvalidPredicateFactType,
                    || {
                        format!(
                            "hop {hop}: type mismatch on '{}': IN set has no {:?} elements",
                            pred.field_path(),
                            fact_val.kind()
                        )
                    },
                ));
            }
        }
    }
    Ok(())
}

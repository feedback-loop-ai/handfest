//! One candidate row: what the server supplied for it, whether the caller may see it, and why not.
//!
//! A set of facts decides for the one action it was asked for and for no other. Every set is held
//! under its action, so none exists without one.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{is_valid_quoted_str, Decimal, Scalar};
use crate::gate::evaluation::{check_profiled_scope, evaluate_predicate, ProfiledSink};
use crate::gate::{ActionRequest, VerifiedFacts};
use crate::profile::{
    check_request_vocabulary, check_required_facts, ProfileFacts, ProfileObservation,
    ProfileRefusal,
};

use super::page::complete;
use super::{ListClear, ListQuestion, RowCount};

/// Longest row ID and longest order value in bytes.
pub const MAX_LIST_ORDER_BYTES: usize = 256;
/// Most bytes of all values that a call reads on one row together.
pub const MAX_LIST_ROW_BYTES: usize = 65_536;

const ONE: Decimal = Decimal::from_valid_parts(10, 1);

/// Why one candidate was left out. It is for the operator alone, and never reaches the caller.
///
/// The members are declared names, hop numbers and codes: never an ID, a value or a producer.
/// [`Self::OutsideGrant`], [`Self::Policy`] and [`Self::Condition`] are denials.
/// [`Self::VisibleOnlyLater`] is a matter of timing. Every other cause is a defect of what the
/// server supplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowCause {
    /// The ID is not well formed, too long or outside the declared scope of the row kind.
    InvalidId,
    /// A grant does not allow the action of a field that the call reads, or does not cover the row.
    OutsideGrant,
    /// The trust policy does not admit the action of a field that the call reads on the row.
    Policy,
    /// No set was supplied for this judged action.
    MissingSet { action: String },
    /// A required fact of this action's set is not usable. `refusal` says which and why, as a single
    /// decision of that action would.
    Fact {
        action: String,
        refusal: ProfileRefusal,
    },
    /// A signed condition reads the row count, and the answer for this action is not one.
    CountNotOne { action: String },
    /// A signed condition is false on this action's set.
    Condition { action: String },
    /// A value that a signed limit sums is negative in this action's set.
    NegativeSum { action: String },
    /// A value that a signed limit sums is not the same for these two actions.
    SumDisagrees {
        field: String,
        first: String,
        other: String,
    },
    /// A field that the call reads could not be read.
    Unreadable,
    /// The values read on the row are together over [`MAX_LIST_ROW_BYTES`].
    ValueTooLong,
    /// The order value is over [`MAX_LIST_ORDER_BYTES`].
    OrderTooLong,
    /// The row became visible only after its values would have been read.
    VisibleOnlyLater,
    /// Another candidate that the caller may see has the same ID, so both are left out.
    DuplicateId,
}

impl fmt::Display for RowCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId => f.write_str("row_invalid_id"),
            Self::OutsideGrant => f.write_str("row_outside_grant"),
            Self::Policy => f.write_str("row_policy"),
            Self::MissingSet { action } => write!(f, "row_missing_set action={action}"),
            Self::Fact { action, refusal } => {
                let field = refusal.field.as_deref().unwrap_or_default();
                write!(f, "row_fact action={action} field={field} cause={refusal}")
            }
            Self::CountNotOne { action } => write!(f, "row_count_not_one action={action}"),
            Self::Condition { action } => write!(f, "row_condition action={action}"),
            Self::NegativeSum { action } => write!(f, "row_negative_sum action={action}"),
            Self::SumDisagrees {
                field,
                first,
                other,
            } => write!(f, "row_sum_disagrees field={field} actions={first},{other}"),
            Self::Unreadable => f.write_str("row_unreadable"),
            Self::ValueTooLong => f.write_str("row_value_too_long"),
            Self::OrderTooLong => f.write_str("row_order_too_long"),
            Self::VisibleOnlyLater => f.write_str("row_visible_only_later"),
            Self::DuplicateId => f.write_str("row_duplicate_id"),
        }
    }
}

impl core::error::Error for RowCause {}

/// What the server read on a row that was visible when it was judged before the commit.
#[derive(Clone, PartialEq, Eq)]
pub struct RowValues {
    /// One value for each field that the call reads, under the field's name.
    pub fields: BTreeMap<String, String>,
    /// What the server's order function made of the order field's value.
    pub order: String,
    /// Whether the row matches the term, or true without one.
    pub matched: bool,
}

/// The state of a candidate's values.
#[derive(Clone, PartialEq, Eq)]
pub enum Preparation {
    /// The row was not visible yet, so nothing was read.
    NotRead,
    /// A field could not be read.
    Unreadable,
    /// The values passed [`MAX_LIST_ROW_BYTES`].
    ValueTooLong,
    /// The order value passed [`MAX_LIST_ORDER_BYTES`].
    OrderTooLong,
    Read(RowValues),
}

/// One row that the server handed over, with everything it supplied for it.
#[derive(Clone, PartialEq, Eq)]
pub struct Candidate {
    pub row_id: String,
    /// The server's answers, each under the action it was asked for.
    pub facts: BTreeMap<String, ProfileFacts>,
    pub prepared: Preparation,
}

/// One candidate that was left out, for the operator.
#[derive(Clone, PartialEq, Eq)]
pub struct LeftOut {
    pub row_id: String,
    pub cause: RowCause,
}

impl fmt::Debug for RowValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RowValues { .. }")
    }
}

impl fmt::Debug for Preparation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Preparation { .. }")
    }
}

impl fmt::Debug for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Candidate { .. }")
    }
}

impl fmt::Debug for LeftOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeftOut")
            .field("cause", &self.cause)
            .finish_non_exhaustive()
    }
}

/// The agreed value of each summed field of one row.
pub(super) type Sums = BTreeMap<String, Decimal>;

/// What the judgment at the decision time made of one candidate.
pub(super) enum Verdict<'a> {
    Visible { values: &'a RowValues, sums: Sums },
    LeftOut(RowCause),
}

/// Judges what needs no fact: the ID, and for each field action that the call reads the vocabulary,
/// every signed `ALLOW` and `ON` and the trust policy on this row.
///
/// `Ok` is **not** visibility: [`judge_row`] has still to judge the facts. Ask for no fact of a row
/// that fails here.
pub fn admit_row(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    row_id: &str,
) -> Result<(), RowCause> {
    if row_id.len() > MAX_LIST_ORDER_BYTES || !is_valid_quoted_str(row_id) {
        return Err(RowCause::InvalidId);
    }
    let resolved = clear.resolved();
    for action in clear.field_actions() {
        let request = row_request(question, action, row_id);
        // The description was checked against the definition, so only the scope of the ID can fail.
        check_request_vocabulary(resolved, &request).map_err(|_| RowCause::InvalidId)?;
        check_profiled_scope(resolved, &request, &ProfiledSink(None))
            .map_err(|_| RowCause::OutsideGrant)?;
        let admitted = question.policy.admit(question.chain, &request);
        admitted.map_err(|_| RowCause::Policy)?;
    }
    Ok(())
}

/// Judges the facts of a row that [`admit_row`] admitted, each set for its own action alone.
///
/// The row is visible at `now` only if every judged action of `clear` has a set, and in each of them
/// every required fact is usable and every signed condition true. A set for another action is not
/// read, and no limit is consulted.
pub fn judge_row(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    row_id: &str,
    facts: &BTreeMap<String, ProfileFacts>,
    now: i64,
) -> Result<(), RowCause> {
    weigh_row(clear, question, row_id, facts, now).map(|_| ())
}

/// The whole judgment of one candidate at the decision time, but for a repeated ID.
pub(super) fn judge_candidate<'a>(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    candidate: &'a Candidate,
    now: i64,
) -> Result<(&'a RowValues, Sums), RowCause> {
    admit_row(clear, question, &candidate.row_id)?;
    let sums = weigh_row(clear, question, &candidate.row_id, &candidate.facts, now)?;
    let values = match &candidate.prepared {
        Preparation::NotRead => return Err(RowCause::VisibleOnlyLater),
        Preparation::Unreadable => return Err(RowCause::Unreadable),
        Preparation::ValueTooLong => return Err(RowCause::ValueTooLong),
        Preparation::OrderTooLong => return Err(RowCause::OrderTooLong),
        Preparation::Read(values) => values,
    };
    if !complete(clear, &values.fields) {
        return Err(RowCause::Unreadable);
    }
    if values.fields.values().map(String::len).sum::<usize>() > MAX_LIST_ROW_BYTES {
        return Err(RowCause::ValueTooLong);
    }
    if values.order.len() > MAX_LIST_ORDER_BYTES {
        return Err(RowCause::OrderTooLong);
    }
    Ok((values, sums))
}

/// [`judge_row`], with what the row adds to each signed sum if it is returned.
fn weigh_row(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    row_id: &str,
    facts: &BTreeMap<String, ProfileFacts>,
    now: i64,
) -> Result<Sums, RowCause> {
    let mut sets = Vec::with_capacity(clear.judged_actions().len());
    for action in clear.judged_actions() {
        let set = facts.get(action).ok_or_else(|| RowCause::MissingSet {
            action: action.clone(),
        })?;
        sets.push(weigh_set(clear, question, (action, row_id), set, now)?);
    }
    agree(clear, sets)
}

/// Judges one set for the one action it was asked for.
fn weigh_set(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    (action, row_id): (&str, &str),
    set: &ProfileFacts,
    now: i64,
) -> Result<Sums, RowCause> {
    let action_name = || String::from(action);
    let request = row_request(question, action, row_id);
    let stated;
    let set = match clear.count {
        RowCount::Stated(field) => {
            stated = set.with_only(field, one_row(clear, field, &request, now));
            &stated
        }
        RowCount::Judged(_) | RowCount::Unread => set,
    };
    let values =
        check_required_facts(clear.resolved(), &request, set, now, None).map_err(|refusal| {
            RowCause::Fact {
                action: action_name(),
                refusal,
            }
        })?;
    if let RowCount::Judged(field) = clear.count {
        if values.get(field) != Some(&Scalar::Decimal(ONE)) {
            return Err(RowCause::CountNotOne {
                action: action_name(),
            });
        }
    }
    if !conditions_hold(clear, &values, now) {
        return Err(RowCause::Condition {
            action: action_name(),
        });
    }
    let sums = summed(clear, values);
    if sums.values().any(Decimal::is_negative) {
        return Err(RowCause::NegativeSum {
            action: action_name(),
        });
    }
    Ok(sums)
}

/// The row count that the gate states where only a signed sum reads it.
fn one_row(
    clear: &ListClear<'_>,
    field: &str,
    request: &ActionRequest,
    now: i64,
) -> ProfileObservation {
    // A grant that sums an undeclared field does not resolve.
    let declared = &clear.resolved().definition().facts()[field];
    ProfileObservation {
        value: Scalar::Decimal(ONE),
        unit: declared.unit.clone(),
        producer: declared.producers.first().cloned().unwrap_or_default(),
        resource_kind: request.resource_kind.clone(),
        resource_id: request.resource_id.clone(),
        observed_at: now,
        // The limit of the definition still applies.
        max_age_seconds: u64::MAX,
        profile: clear.resolved().reference().digest(),
    }
}

fn conditions_hold(clear: &ListClear<'_>, values: &VerifiedFacts, now: i64) -> bool {
    let mut conditions = clear
        .resolved()
        .chain()
        .iter()
        .flat_map(|vm| vm.ast.where_clauses());
    conditions.all(|condition| {
        evaluate_predicate(0, 0, condition, values, now, &mut ProfiledSink(None)).is_ok()
    })
}

fn summed(clear: &ListClear<'_>, values: VerifiedFacts) -> Sums {
    values
        .0
        .into_iter()
        .filter_map(|(field, value)| match value {
            Scalar::Decimal(amount) if clear.summed.contains(field.as_str()) => {
                Some((field, amount))
            }
            // A grant that sums another type does not resolve.
            Scalar::Decimal(_)
            | Scalar::Str(_)
            | Scalar::Int(_)
            | Scalar::Timestamp(_)
            | Scalar::Bool(_) => None,
        })
        .collect()
}

/// A summed value crosses from one action to another only here, and only when every set states it
/// alike.
fn agree(clear: &ListClear<'_>, sets: Vec<Sums>) -> Result<Sums, RowCause> {
    let actions = clear.judged_actions();
    for field in &clear.summed {
        for (action, sums) in actions.iter().zip(&sets) {
            if sums[*field] != sets[0][*field] {
                return Err(RowCause::SumDisagrees {
                    field: (*field).into(),
                    first: actions[0].clone(),
                    other: action.clone(),
                });
            }
        }
    }
    Ok(sets.into_iter().next().unwrap_or_default())
}

fn row_request(question: &ListQuestion<'_>, action: &str, row_id: &str) -> ActionRequest {
    ActionRequest {
        actor_key: question.actor_key.clone(),
        action: action.into(),
        resource_kind: question.description.terms().row_kind.clone(),
        resource_id: row_id.into(),
    }
}

//! From judged rows to one page: match, order, position, limit and the totals of what is returned.
//!
//! Nothing here reads a row that the caller may not see, and nothing returned states how many
//! candidates, visible rows or matches there were.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{Decimal, Quota, Scalar};
use crate::gate::evaluation::{evaluate_quota, EvalContext, ProfiledDenial, ProfiledSink};
use crate::gate::VerifiedFacts;
use crate::profile::{ProfileRefusal, ProfileRefusalCode, ResolvedProfiledChain};

use super::cursor::Position;
use super::row::{Candidate, LeftOut, RowCause, RowValues, Sums, Verdict};
use super::{ListClear, ListQuestion};

/// One returned row: its ID and exactly the fields asked for, in the order asked.
#[derive(Clone, PartialEq, Eq)]
pub struct ListRow {
    pub id: String,
    pub fields: Vec<(String, String)>,
}

/// What the caller receives, and all of it. There is no total and no hit count.
#[derive(Clone, PartialEq, Eq)]
pub struct ListPage {
    pub rows: Vec<ListRow>,
    /// Present exactly when a further row that the caller may see matches. It holds the order value
    /// and the ID of the last returned row, so protect it like the page.
    pub next: Option<String>,
}

impl fmt::Debug for ListRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListRow { .. }")
    }
}

impl fmt::Debug for ListPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListPage { .. }")
    }
}

/// One candidate with what the judgment at the decision time made of it.
pub(super) struct Judged<'a> {
    pub(super) candidate: &'a Candidate,
    pub(super) verdict: Verdict<'a>,
}

/// The page before its cursor is issued, with what each returned row adds to the signed sums.
pub(super) struct Selection<'a> {
    pub(super) rows: Vec<ListRow>,
    /// The last returned row when more remain.
    pub(super) next: Option<Position>,
    sums: Vec<&'a Sums>,
}

/// Leaves out every one of two or more otherwise visible candidates that share an ID.
pub(super) fn drop_duplicates(judged: &mut [Judged<'_>]) {
    let (mut seen, mut repeated) = (BTreeSet::new(), BTreeSet::new());
    for row in judged.iter() {
        if matches!(row.verdict, Verdict::Visible { .. }) && !seen.insert(&row.candidate.row_id) {
            repeated.insert(row.candidate.row_id.clone());
        }
    }
    for row in judged {
        if matches!(row.verdict, Verdict::Visible { .. })
            && repeated.contains(&row.candidate.row_id)
        {
            row.verdict = Verdict::LeftOut(RowCause::DuplicateId);
        }
    }
}

/// Matches, orders, drops what the starting position covers and takes the page, in this order and
/// from visible rows alone.
pub(super) fn select<'a>(
    clear: &ListClear<'_>,
    question: &ListQuestion<'_>,
    judged: &'a [Judged<'_>],
) -> Selection<'a> {
    let mut rows: Vec<(Position, &RowValues, &Sums)> = judged
        .iter()
        .filter_map(|row| match &row.verdict {
            Verdict::Visible { values, sums } if values.matched => {
                let position = Position {
                    order: values.order.clone(),
                    row_id: row.candidate.row_id.clone(),
                };
                Some((position, *values, sums))
            }
            Verdict::Visible { .. } | Verdict::LeftOut(_) => None,
        })
        .filter(|(position, ..)| clear.start.as_ref().is_none_or(|start| position > start))
        .collect();
    rows.sort_unstable_by(|(one, ..), (two, ..)| one.cmp(two));
    let limit = question.scope.limit as usize;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let returned = |(position, values, _): &(Position, &RowValues, &Sums)| ListRow {
        id: position.row_id.clone(),
        fields: clear
            .asked()
            .iter()
            .map(|field| (field.name.clone(), values.fields[&field.name].clone()))
            .collect(),
    };
    Selection {
        next: rows.last().filter(|_| more).map(|(at, ..)| at.clone()),
        sums: rows.iter().map(|(.., sums)| *sums).collect(),
        rows: rows.iter().map(returned).collect(),
    }
}

/// The candidates that were left out, in the order given.
pub(super) fn left_out(judged: &[Judged<'_>]) -> Vec<LeftOut> {
    judged
        .iter()
        .filter_map(|row| match &row.verdict {
            Verdict::LeftOut(cause) => Some(LeftOut {
                row_id: row.candidate.row_id.clone(),
                cause: cause.clone(),
            }),
            Verdict::Visible { .. } => None,
        })
        .collect()
}

/// Checks every signed limit, root first, against one call and the totals of the returned rows, and
/// stages the charges. A page over a limit refuses the call: it is never cut to fit.
pub(super) fn check_limits(
    resolved: &ResolvedProfiledChain<'_>,
    selection: &Selection<'_>,
    ctx: &EvalContext<'_>,
    sink: &mut ProfiledSink<'_>,
) -> Result<(), ProfiledDenial> {
    let mut totals = VerifiedFacts::new();
    for (hop, (vm, id)) in resolved
        .chain()
        .iter()
        .zip(resolved.chain_ids())
        .enumerate()
    {
        for (ordinal, limit) in vm.ast.limits().iter().enumerate() {
            match limit {
                Quota::Calls(_) | Quota::WindowCalls { .. } => {}
                Quota::Sum { field, .. } | Quota::WindowSum { field, .. } => {
                    let total = selection.total(field).ok_or_else(|| ProfileRefusal {
                        code: ProfileRefusalCode::SumOverflow,
                        hop: Some(hop),
                        field: Some(field.to_string()),
                    })?;
                    totals.insert(field, Scalar::Decimal(total));
                }
            }
            evaluate_quota(hop, ordinal, *id, limit, &totals, ctx.usage, sink)?;
        }
    }
    Ok(())
}

impl Selection<'_> {
    /// The exact total of `field` over the returned rows, or `None` if it cannot be represented.
    fn total(&self, field: &str) -> Option<Decimal> {
        self.sums
            .iter()
            .filter_map(|sums| sums.get(field))
            .try_fold(Decimal::ZERO, |total, amount| total.checked_add(amount))
    }
}

/// The one value for each field that the call reads, if `values` has exactly those.
pub(super) fn complete(clear: &ListClear<'_>, values: &BTreeMap<String, String>) -> bool {
    values.len() == clear.reads().len()
        && clear
            .reads()
            .iter()
            .all(|field| values.contains_key(&field.name))
}

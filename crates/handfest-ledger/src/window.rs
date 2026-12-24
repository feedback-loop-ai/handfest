//! Usage of limits over a period of time, derived from the recorded receipts inside the
//! transaction that decides and charges.

use std::collections::BTreeSet;

use handfest_core::ast::{HandfestAst, MandateId};
use handfest_core::gate::{QuotaSnapshot, VerifiedMandate};
use handfest_core::receipt::ReceiptV2;
use handfest_core::window::{WindowError, WindowTally};
use rusqlite::{params_from_iter, OptionalExtension, Transaction};

use crate::LedgerError;

/// Gives `usage` what still counts at `now` for every limit over a period of `chains`.
///
/// `usage` holds the counters of the same mandates, read in the same transaction. The receipts must
/// agree with them, or the request fails and nothing is decided. A mandate with permits from before
/// version 2 gets no entry, because their amounts are not known, and the gate refuses its limits.
/// Without a limit over a period nothing is read.
pub(crate) fn load_window_usage<'a>(
    tx: &Transaction<'_>,
    chains: impl IntoIterator<Item = &'a [VerifiedMandate]>,
    now: i64,
    usage: &mut QuotaSnapshot,
) -> Result<(), LedgerError> {
    load_window_usage_beside(tx, chains, now, usage, None)
}

/// [`load_window_usage`] for judging the permit with the receipt hash `judged` again. That permit
/// takes up no period.
pub(crate) fn load_window_usage_beside<'a>(
    tx: &Transaction<'_>,
    chains: impl IntoIterator<Item = &'a [VerifiedMandate]>,
    now: i64,
    usage: &mut QuotaSnapshot,
    judged: Option<MandateId>,
) -> Result<(), LedgerError> {
    let mut tracked = Vec::new();
    let mut heads = BTreeSet::new();
    for chain in chains {
        if chain.iter().any(|one| has_window(&one.ast)) {
            track(tx, chain, &mut tracked, &mut heads)?;
        }
    }
    if tracked.is_empty() {
        return Ok(());
    }
    let mut tally = WindowTally::new(now, tracked);
    observe_receipts(tx, &heads, &mut tally, judged)?;
    check_counters(&tally, usage)?;
    tally.supply(usage);
    Ok(())
}

fn has_window(ast: &HandfestAst) -> bool {
    ast.limits().iter().any(|limit| limit.window().is_some())
}

/// Adds the mandates of `chain` whose usage can be derived, and the IDs that find their receipts.
///
/// A permit charges linked chains only, and a `PARENT` digest fixes every ancestor. So each permit
/// that charges a mandate also names the first tracked mandate above it, its head. The ledger may be
/// given a chain that is not linked. A mandate behind a break starts a head of its own, so that its
/// history is read in full.
fn track<'a>(
    tx: &Transaction<'_>,
    chain: &'a [VerifiedMandate],
    tracked: &mut Vec<&'a HandfestAst>,
    heads: &mut BTreeSet<MandateId>,
) -> Result<(), LedgerError> {
    let mut covered_parent = None;
    for ast in chain.iter().map(|one| &one.ast) {
        let id = ast.mandate_id();
        let mut covered = covered_parent.is_some() && ast.parent() == covered_parent;
        if has_window(ast) && !has_carried_calls(tx, id)? {
            tracked.push(ast);
            if !covered {
                heads.insert(id);
                covered = true;
            }
        }
        covered_parent = covered.then_some(id);
    }
    Ok(())
}

fn has_carried_calls(tx: &Transaction<'_>, id: MandateId) -> Result<bool, LedgerError> {
    let carried = tx
        .query_row(
            "SELECT 1 FROM carried_calls WHERE mandate_id = ?1",
            [id.to_string()],
            |_| Ok(()),
        )
        .optional()?;
    Ok(carried.is_some())
}

/// Feeds every receipt that names a head to `tally`, in recorded order and in one pass.
///
/// A frame holds the IDs of its chain and of its charges as raw bytes, so the filter misses none. A
/// chance match elsewhere in a frame costs one decoding and counts nothing.
fn observe_receipts(
    tx: &Transaction<'_>,
    heads: &BTreeSet<MandateId>,
    tally: &mut WindowTally,
    judged: Option<MandateId>,
) -> Result<(), LedgerError> {
    let filter = vec!["instr(frame, ?)"; heads.len()].join(" OR ");
    let mut stmt = tx.prepare(&format!(
        "SELECT seq, frame FROM receipts_v2 WHERE {filter} ORDER BY seq"
    ))?;
    #[cfg(test)]
    reads::count(|reads| reads.passes += 1);
    let mut rows = stmt.query(params_from_iter(heads.iter().map(|id| &id.as_bytes()[..])))?;
    while let Some(row) = rows.next()? {
        #[cfg(test)]
        reads::count(|reads| reads.decoded += 1);
        let seq: i64 = row.get(0)?;
        let frame: Vec<u8> = row.get(1)?;
        let receipt = ReceiptV2::decode(&frame).map_err(|err| {
            LedgerError::Integrity(format!("receipts_v2 seq {seq} does not decode: {err}"))
        })?;
        let observed = if judged == Some(receipt.receipt_hash()) {
            tally.observe_judged_again(&receipt)
        } else {
            tally.observe(&receipt)
        };
        observed.map_err(contradiction)?;
    }
    Ok(())
}

fn contradiction(error: WindowError) -> LedgerError {
    LedgerError::QuotaAccounting(error.to_string())
}

/// Compares what the receipts hold with the counters. The messages state no count and no amount.
fn check_counters(tally: &WindowTally, usage: &QuotaSnapshot) -> Result<(), LedgerError> {
    for id in tally.mandates() {
        if tally.permits(&id) != usage.calls_for(&id) {
            return Err(LedgerError::QuotaAccounting(format!(
                "the recorded permits under {id} do not number its call counter"
            )));
        }
        for (unit, field, total) in tally.totals(&id) {
            if total != usage.sum_for(&id, unit, field) {
                return Err(LedgerError::QuotaAccounting(format!(
                    "the recorded charges under {id} do not add up to its {unit} sum({field}) counter"
                )));
            }
        }
    }
    Ok(())
}

/// Reads of the receipt history by this thread.
#[cfg(test)]
pub(crate) mod reads {
    use std::cell::Cell;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) struct Reads {
        pub(crate) passes: u32,
        pub(crate) decoded: u32,
    }

    thread_local! {
        static READS: Cell<Reads> = const { Cell::new(Reads { passes: 0, decoded: 0 }) };
    }

    pub(crate) fn count(change: impl FnOnce(&mut Reads)) {
        let mut reads = READS.get();
        change(&mut reads);
        READS.set(reads);
    }

    /// Returns the reads since the last call.
    pub(crate) fn take() -> Reads {
        READS.take()
    }
}

#[cfg(all(test, unix))]
#[path = "window_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "window_cost_tests.rs"]
mod cost_tests;

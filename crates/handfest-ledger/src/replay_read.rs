//! The read-only snapshot that a replay compares records with (HF-212).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use handfest_core::ast::MandateId;
use handfest_core::gate::QuotaSnapshot;
use handfest_core::receipt::ChargeKnowledge;
use handfest_core::revocation_auth::RevocationAuthenticator;

use super::SqliteLedger;
use crate::history::RecordedDecision;
use crate::preflight::ReadCaller;
use crate::quotas::compute_quota_updates;
use crate::reconcile::{reconcile, HistoryState, LedgerCoverage};
use crate::revocations::authenticate_records;
use crate::LedgerError;

/// One ledger entry with the counters that its write transaction read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEntry {
    /// 1-based position in the ledger.
    pub position: u64,
    pub decision: RecordedDecision,
    /// Prior lifetime usage of the receipt's mandates. It is empty for a version 1 receipt, whose
    /// charges are not recorded. It holds no usage of limits over a period: the receipts do not state
    /// those limits, so a reader that has the grants derives it with `handfest_core::window`.
    pub usage: QuotaSnapshot,
}

/// One verified reading of a whole ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaySnapshot {
    /// Every entry in ledger order.
    pub entries: Vec<ReplayEntry>,
    /// Mandates that a version 1 permit charged.
    pub v1_permitted: BTreeSet<MandateId>,
    /// For each mandate that has any, how many of its stored sums no receipt can reconstruct.
    pub unreconstructed_sums: BTreeMap<MandateId, u64>,
}

/// Why a snapshot was not taken.
#[derive(Debug)]
pub enum ReplayReadError {
    /// The read transaction could not start, so no content was checked.
    NotRead(LedgerError),
    /// The content was read and refused, or reading it failed.
    Failed(LedgerError),
}

impl fmt::Display for ReplayReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRead(err) => write!(f, "the ledger was not read: {err}"),
            Self::Failed(err) => write!(f, "the ledger failed its audit: {err}"),
        }
    }
}

impl std::error::Error for ReplayReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotRead(err) | Self::Failed(err) => Some(err),
        }
    }
}

impl<A: RevocationAuthenticator> SqliteLedger<A> {
    /// Verifies the whole ledger and authenticates every stored revocation in one read transaction,
    /// and returns each entry with the usage that preceded it.
    ///
    /// On a read-only handle, waits for writers as every other read does (see [`SqliteLedger`]).
    pub fn replay_snapshot(&self) -> Result<ReplaySnapshot, ReplayReadError> {
        let tx = self
            .begin_read(ReadCaller::Reader)
            .map_err(ReplayReadError::NotRead)?;
        let read = || {
            let mut decisions = Vec::new();
            let mut visit = |decision| decisions.push(decision);
            let audited = reconcile(&tx, self.path(), &mut visit, || {})?;
            authenticate_records(&audited.revocations, &self.authenticator)?;
            build_snapshot(decisions, &audited.coverage)
        };
        let snapshot = read().map_err(ReplayReadError::Failed)?;
        tx.commit()
            .map_err(|err| ReplayReadError::Failed(err.into()))?;
        Ok(snapshot)
    }
}

fn build_snapshot(
    decisions: Vec<RecordedDecision>,
    coverage: &LedgerCoverage,
) -> Result<ReplaySnapshot, LedgerError> {
    let mut totals = carried_totals(coverage);
    let mut v1_permitted = BTreeSet::new();
    let mut entries = Vec::with_capacity(decisions.len());
    for (position, decision) in (1u64..).zip(decisions) {
        let receipt = decision.receipt();
        let mut usage = QuotaSnapshot::new();
        match receipt.charges() {
            ChargeKnowledge::Unavailable if decision.is_permit() => {
                v1_permitted.extend(receipt.chain_ids());
            }
            ChargeKnowledge::Unavailable => {}
            ChargeKnowledge::Known(charges) => {
                usage = usage_of(&totals, receipt.chain_ids());
                let updates = compute_quota_updates(charges, &usage)?;
                for (mandate, calls) in updates.calls {
                    let calls = u64::try_from(calls).expect("the update rule adds to a count");
                    totals.set_calls(mandate, calls);
                }
                for (mandate, unit, field, total) in updates.sums {
                    totals.set_sum(mandate, unit, field, total);
                }
            }
        }
        entries.push(ReplayEntry {
            position,
            decision,
            usage,
        });
    }
    Ok(ReplaySnapshot {
        entries,
        v1_permitted,
        unreconstructed_sums: count_unreconstructed(coverage),
    })
}

/// The rows that a transition carried over. Coverage also reports a zero where there was no row.
fn carried_totals(coverage: &LedgerCoverage) -> QuotaSnapshot {
    let mut totals = QuotaSnapshot::new();
    for calls in coverage.calls.iter().filter(|calls| calls.carried > 0) {
        totals.set_calls(calls.mandate_id, calls.carried);
    }
    for sum in &coverage.sums {
        match (sum.history, sum.carried) {
            (HistoryState::Partial, Some(carried)) => {
                totals.set_sum(sum.mandate_id, &sum.unit, &sum.field, carried);
            }
            (HistoryState::Partial, None) | (HistoryState::Complete, _) => {}
        }
    }
    totals
}

fn usage_of(totals: &QuotaSnapshot, mandates: &[MandateId]) -> QuotaSnapshot {
    let rows = mandates.iter().filter_map(|mandate| {
        let row = totals.per_mandate.get(mandate)?;
        Some((*mandate, row.clone()))
    });
    QuotaSnapshot {
        per_mandate: rows.collect(),
        windows: BTreeMap::new(),
    }
}

fn count_unreconstructed(coverage: &LedgerCoverage) -> BTreeMap<MandateId, u64> {
    let mut counts = BTreeMap::new();
    for sum in &coverage.sums {
        match sum.history {
            HistoryState::Partial => *counts.entry(sum.mandate_id).or_insert(0) += 1,
            HistoryState::Complete => {}
        }
    }
    counts
}

//! The counting rule of limits over a period of time.
//!
//! [`WindowTally`] reads version 2 receipts in the order in which a ledger recorded them and says
//! what still counts at one decision time. It is the only implementation of the rule: a ledger, an
//! embedder and an auditor feed it their receipts and hand the result to the gate in a
//! [`QuotaSnapshot`].

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use core::fmt;

use crate::ast::{Decimal, HandfestAst, MandateId, WindowLength};
use crate::gate::QuotaSnapshot;
use crate::receipt::ReceiptV2;

/// What still counts at the decision time for the limits over a period of one mandate.
///
/// Zero is an entry. A limit without an entry has unknown usage, and the gate refuses it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowUsage {
    pub calls: BTreeMap<WindowLength, u64>,
    /// Keyed by unit, field and length.
    pub sums: BTreeMap<(String, String, WindowLength), Decimal>,
}

impl QuotaSnapshot {
    /// Records the calls under `mandate_id` that still count in `window`.
    pub fn set_window_calls(&mut self, mandate_id: MandateId, window: WindowLength, calls: u64) {
        let usage = self.windows.entry(mandate_id).or_default();
        usage.calls.insert(window, calls);
    }

    /// Records the sum under `(mandate_id, unit, field)` that still counts in `window`.
    pub fn set_window_sum(
        &mut self,
        mandate_id: MandateId,
        unit: impl Into<String>,
        field: impl Into<String>,
        window: WindowLength,
        amount: Decimal,
    ) {
        let usage = self.windows.entry(mandate_id).or_default();
        usage
            .sums
            .insert((unit.into(), field.into(), window), amount);
    }

    /// Returns the calls under `mandate_id` that still count in `window`, or `None` when unknown.
    #[must_use]
    pub fn window_calls(&self, mandate_id: &MandateId, window: WindowLength) -> Option<u64> {
        self.windows.get(mandate_id)?.calls.get(&window).copied()
    }

    /// Returns the sum under `(mandate_id, unit, field)` that still counts in `window`, or `None`
    /// when unknown.
    #[must_use]
    pub fn window_sum(
        &self,
        mandate_id: &MandateId,
        unit: &str,
        field: &str,
        window: WindowLength,
    ) -> Option<Decimal> {
        let key = (unit.to_string(), field.to_string(), window);
        self.windows.get(mandate_id)?.sums.get(&key).copied()
    }
}

/// Recorded history that contradicts the mandate it charges. The texts state no amount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowError {
    /// A permit charged the mandate and not the sum that the mandate limits.
    MissingCharge {
        mandate_id: MandateId,
        unit: String,
        field: String,
    },
    /// A recorded sum that no [`Decimal`] holds.
    Overflow { mandate_id: MandateId },
}

impl fmt::Display for WindowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCharge {
                mandate_id,
                unit,
                field,
            } => write!(
                f,
                "a recorded permit under {mandate_id} lacks its charge for {unit} sum({field})"
            ),
            Self::Overflow { mandate_id } => {
                write!(f, "the recorded sums under {mandate_id} overflow")
            }
        }
    }
}

impl core::error::Error for WindowError {}

/// Running usage of a fixed set of mandates at one decision time.
///
/// A permit counts in a period of W seconds while its *counted time* is no earlier than the
/// decision time less W, a later one included. The counted time is the latest decision time among
/// the permit and all permits of the same mandate recorded before it.
#[derive(Debug, Clone)]
pub struct WindowTally {
    now: i64,
    tracked: BTreeMap<MandateId, History>,
}

#[derive(Debug, Clone)]
struct History {
    permits: u64,
    counted_time: i64,
    /// Every recorded amount of each limited unit and field, whatever its time.
    totals: BTreeMap<(String, String), Decimal>,
    counting: WindowUsage,
}

impl WindowTally {
    /// Starts at zero for those `mandates` that have a limit over a period. The others are ignored.
    #[must_use]
    pub fn new<'a>(now: i64, mandates: impl IntoIterator<Item = &'a HandfestAst>) -> Self {
        let tracked = mandates.into_iter().filter_map(|ast| {
            let history = History::of(ast)?;
            Some((ast.mandate_id(), history))
        });
        Self {
            now,
            tracked: tracked.collect(),
        }
    }

    /// Counts the charges of one receipt. Receipts must come in the order they were recorded.
    ///
    /// After an error the tally tracks nothing and supplies nothing, so the gate refuses every limit
    /// that depends on it.
    pub fn observe(&mut self, receipt: &ReceiptV2) -> Result<(), WindowError> {
        self.observe_as(receipt, true)
    }

    /// Reads the receipt of a permit that is judged again, in its place among the others.
    ///
    /// It is one of the permits, adds to the totals and sets the counted time as in
    /// [`Self::observe`], but it takes up no period. Otherwise a permit that filled a limit would
    /// refuse itself.
    pub fn observe_judged_again(&mut self, receipt: &ReceiptV2) -> Result<(), WindowError> {
        self.observe_as(receipt, false)
    }

    fn observe_as(&mut self, receipt: &ReceiptV2, takes_up: bool) -> Result<(), WindowError> {
        let counted = self.count(receipt, takes_up);
        if counted.is_err() {
            self.tracked.clear();
        }
        counted
    }

    fn count(&mut self, receipt: &ReceiptV2, takes_up: bool) -> Result<(), WindowError> {
        for group in receipt.charges() {
            let mandate_id = group.mandate_id();
            let Some(history) = self.tracked.get_mut(&mandate_id) else {
                continue;
            };
            history.counted_time = history.counted_time.max(receipt.timestamp());
            history.permits += 1;
            let (now, counted_time) = (self.now, history.counted_time);
            let counts = |window: &WindowLength| {
                takes_up && counted_time >= now.saturating_sub(i64::from(window.seconds()))
            };
            for (window, calls) in &mut history.counting.calls {
                *calls += u64::from(counts(window));
            }
            for ((unit, field), total) in &mut history.totals {
                let charge = group
                    .sums()
                    .iter()
                    .find(|charge| charge.unit() == unit && charge.field() == field)
                    .ok_or_else(|| WindowError::MissingCharge {
                        mandate_id,
                        unit: unit.clone(),
                        field: field.clone(),
                    })?;
                let counting = history.counting.sums.iter_mut();
                let counting = counting
                    .filter(|((u, f, window), _)| u == unit && f == field && counts(window))
                    .map(|(_, sum)| sum);
                for sum in counting.chain([total]) {
                    *sum = sum
                        .checked_add(&charge.amount())
                        .ok_or(WindowError::Overflow { mandate_id })?;
                }
            }
        }
        Ok(())
    }

    /// Returns the tracked mandates.
    pub fn mandates(&self) -> impl Iterator<Item = MandateId> + '_ {
        self.tracked.keys().copied()
    }

    /// Returns the number of observed permits that charged `mandate_id`, whatever their time.
    #[must_use]
    pub fn permits(&self, mandate_id: &MandateId) -> u64 {
        self.tracked
            .get(mandate_id)
            .map_or(0, |history| history.permits)
    }

    /// Returns unit, field and total amount of each sum that `mandate_id` limits over a period,
    /// over all observed permits, whatever their time.
    pub fn totals(&self, mandate_id: &MandateId) -> impl Iterator<Item = (&str, &str, Decimal)> {
        let totals = self.tracked.get(mandate_id).map(|history| &history.totals);
        totals
            .into_iter()
            .flatten()
            .map(|((unit, field), total)| (unit.as_str(), field.as_str(), *total))
    }

    /// Gives `usage` one entry for every limit over a period of every tracked mandate.
    pub fn supply(&self, usage: &mut QuotaSnapshot) {
        let supplied = self.tracked.iter();
        usage
            .windows
            .extend(supplied.map(|(id, history)| (*id, history.counting.clone())));
    }
}

impl History {
    fn of(ast: &HandfestAst) -> Option<Self> {
        let mut history = Self {
            permits: 0,
            counted_time: i64::MIN,
            totals: BTreeMap::new(),
            counting: WindowUsage::default(),
        };
        for quota in ast.limits() {
            let Some(window) = quota.window() else {
                continue;
            };
            if let Some((unit, field)) = quota.sum_key() {
                let (unit, field) = (unit.to_string(), field.to_string());
                let key = (unit.clone(), field.clone());
                history.totals.insert(key, Decimal::ZERO);
                let key = (unit, field, window);
                history.counting.sums.insert(key, Decimal::ZERO);
            } else {
                history.counting.calls.insert(window, 0);
            }
        }
        (history.counting != WindowUsage::default()).then_some(history)
    }
}

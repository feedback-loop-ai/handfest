//! Reconciliation of a whole ledger inside one read snapshot: records, boundary, counters,
//! revocations and identity records, and the coverage that the result can claim.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use handfest_core::ast::{is_valid_field_path, is_valid_ident, Decimal, MandateId};
use handfest_core::receipt::ChargeKnowledge;
use rusqlite::{Connection, OptionalExtension};

use crate::codec::{col_i64, col_opt_i64, col_text};
use crate::history::{load_boundary_row, scan_history, Boundary, RecordedDecision, SumKey};
use crate::revocations::verify_and_load_revocations;
use crate::schema::{verify_schema_integrity, LedgerLayout};
use crate::{LedgerChainHashes, LedgerError, StoredRevocation, V2ChainHashes};

/// The record format of a ledger file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerFormat {
    V1,
    V2,
}

/// Whether counters were recomputed from receipts alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryState {
    Complete,
    /// Some v1 permit exists, whose sum charges no receipt records.
    Partial,
}

/// The last v1 record, at which a transitioned ledger carried its counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryPosition {
    pub last_v1_seq: u64,
    pub last_v1_receipt_hash: MandateId,
}

/// The reconstructed call total of one mandate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallCoverage {
    pub mandate_id: MandateId,
    pub carried: u64,
    pub committed: u64,
    pub stored: u64,
}

/// The part of a stored sum that v2 receipts account for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommittedSum {
    /// Exactly stored minus carried.
    Exact(Decimal),
    /// A v1 ledger records no sum charge.
    NotRecorded,
    /// No decimal holds the difference.
    NotRepresentable,
}

/// What is known about one stored sum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SumCoverage {
    pub mandate_id: MandateId,
    pub unit: String,
    pub field: String,
    /// [`HistoryState::Partial`] where the mandate has a v1 permit, so that the carried amount was
    /// taken over and not reconstructed.
    pub history: HistoryState,
    /// The amount at the boundary, or `None` where no row existed there, which is not zero.
    pub carried: Option<Decimal>,
    pub committed: CommittedSum,
    pub stored: Decimal,
}

/// What an audit report covers. Only [`HistoryState::Complete`] claims full reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCoverage {
    pub format: LedgerFormat,
    pub history: HistoryState,
    /// Absent on a v1 ledger and where no v1 record was carried.
    pub boundary: Option<BoundaryPosition>,
    pub calls: Vec<CallCoverage>,
    pub sums: Vec<SumCoverage>,
}

/// Everything that one reconciliation established.
pub(crate) struct Reconciled {
    pub(crate) receipts: usize,
    pub(crate) chain_hashes: LedgerChainHashes,
    pub(crate) coverage: LedgerCoverage,
    pub(crate) revocations: Vec<StoredRevocation>,
    /// The number of decisions with an operation identity.
    pub(crate) identified: usize,
}

type CallTotals = BTreeMap<MandateId, u64>;
type SumTotals = BTreeMap<SumKey, Decimal>;

/// Totals that the receipts read so far require.
#[derive(Default)]
struct Expected {
    v1_calls: CallTotals,
    calls: CallTotals,
    sums: SumTotals,
}

/// The boundary of a v2 ledger as its rows state it, and the hash that they must give.
struct StatedBoundary {
    boundary: Boundary,
    hash: MandateId,
}

/// Verifies the ledger at `conn` completely and hands each verified decision to `visit`.
///
/// `path` names the ledger in a layout refusal. `after_receipts` runs between the receipt scan and
/// the counter checks.
pub(crate) fn reconcile<F: FnOnce()>(
    conn: &Connection,
    path: &Path,
    visit: &mut dyn FnMut(RecordedDecision),
    after_receipts: F,
) -> Result<Reconciled, LedgerError> {
    #[cfg(test)]
    if let Some(watch) = crate::read_gate::watched::current() {
        watch.reading();
    }
    let layout = verify_schema_integrity(conn)?;
    layout.require_readable(path)?;
    let stated = load_stated_boundary(conn, layout)?;

    let mut expected = Expected::default();
    if let Some(stated) = &stated {
        expected.sums.clone_from(&stated.boundary.sums);
    }
    let (mut receipt_hashes, mut last_permit_seq) = (Vec::new(), None);
    let entry_root = stated.as_ref().map(|stated| stated.hash);
    let tips = scan_history(conn, layout, entry_root, &mut |seq, decision| {
        receipt_hashes.push(*decision.receipt().receipt_hash().as_bytes());
        if decision.is_permit() {
            last_permit_seq = Some(seq);
            expect_permit(&mut expected, &decision)?;
        }
        visit(decision);
        Ok(())
    })?;
    after_receipts();
    verify_identity_rows(conn, layout, tips.v1_count)?;

    let v2 = if let Some(StatedBoundary { boundary, hash }) = &stated {
        verify_sqlite_sequence_hwm(conn, "receipts_v1", tips.v1_count)?;
        verify_sqlite_sequence_hwm(conn, "receipts_v2", tips.v2_count)?;
        verify_boundary(boundary, *hash, (tips.v1_count, tips.v1_tip), &expected)?;
        Some(V2ChainHashes {
            v1_count: boundary.v1_count,
            boundary_hash: *hash.as_bytes(),
            entry_hashes: tips.entry_hashes,
        })
    } else {
        verify_sqlite_sequence_hwm(conn, "receipts", tips.v1_count)?;
        None
    };
    let stored_calls = load_call_totals(conn, "quota_calls")?;
    verify_call_totals("quota_calls", &expected.calls, &stored_calls)?;
    let stored_sums = load_sum_totals(conn, "quota_sums", &expected.calls)?;
    if v2.is_some() {
        verify_sum_totals(&expected.sums, &stored_sums)?;
    }

    let revocations = verify_and_load_revocations(conn, layout)?;
    let boundary = stated.as_ref().map(|stated| &stated.boundary);
    let coverage = describe_coverage(boundary, &expected.v1_calls, stored_calls, stored_sums);
    Ok(Reconciled {
        receipts: receipt_hashes.len(),
        chain_hashes: LedgerChainHashes {
            receipt_hashes,
            revocation_hashes: revocations.entry_hashes,
            last_permit_seq,
            v2,
        },
        coverage,
        revocations: revocations.stored,
        identified: tips.identified,
    })
}

/// Refuses an identity row that belongs to no decision. The scan has checked every other one beside
/// its decision, and the two constraints of the table keep each of them single.
fn verify_identity_rows(
    conn: &Connection,
    layout: LedgerLayout,
    v1_count: i64,
) -> Result<(), LedgerError> {
    match layout {
        LedgerLayout::Empty | LedgerLayout::PreRevocation | LedgerLayout::V1 | LedgerLayout::V2 => {
            Ok(())
        }
        LedgerLayout::V2Operations => {
            let without_entry: Option<i64> = conn.query_row(
                "SELECT min(entry_seq) FROM operations
                 WHERE entry_seq NOT IN (SELECT seq FROM receipts_v2)",
                [],
                |row| row.get(0),
            )?;
            match without_entry {
                None => Ok(()),
                Some(entry) => Err(LedgerError::Integrity(format!(
                    "seq {}: operation identity without a decision",
                    v1_count.saturating_add(entry)
                ))),
            }
        }
    }
}

fn load_stated_boundary(
    conn: &Connection,
    layout: LedgerLayout,
) -> Result<Option<StatedBoundary>, LedgerError> {
    match layout {
        LedgerLayout::Empty | LedgerLayout::PreRevocation | LedgerLayout::V1 => Ok(None),
        LedgerLayout::V2 | LedgerLayout::V2Operations => {
            let row = load_boundary_row(conn)?;
            let calls = load_call_totals(conn, "carried_calls")?;
            let sums = load_sum_totals(conn, "carried_sums", &calls)?;
            Ok(Some(StatedBoundary {
                boundary: Boundary {
                    v1_count: row.v1_count,
                    v1_tip: row.v1_tip,
                    calls,
                    sums,
                },
                hash: row.boundary_hash,
            }))
        }
    }
}

/// Counts one permit, and folds its recorded charges onto the totals in record order.
fn expect_permit(expected: &mut Expected, decision: &RecordedDecision) -> Result<(), LedgerError> {
    let receipt = decision.receipt();
    record_expected_permit_calls(&mut expected.calls, receipt.chain_ids())?;
    match receipt.charges() {
        ChargeKnowledge::Unavailable => {
            record_expected_permit_calls(&mut expected.v1_calls, receipt.chain_ids())
        }
        ChargeKnowledge::Known(groups) => {
            for group in groups {
                for charge in group.sums() {
                    let (unit, field) = (charge.unit().to_string(), charge.field().to_string());
                    let key = (group.mandate_id(), unit, field);
                    add_expected_sum(&mut expected.sums, key, &charge.amount())?;
                }
            }
            Ok(())
        }
    }
}

fn add_expected_sum(
    sums: &mut SumTotals,
    key: SumKey,
    amount: &Decimal,
) -> Result<(), LedgerError> {
    let prior = sums.get(&key).copied().unwrap_or(Decimal::ZERO);
    let Some(total) = prior.checked_add(amount) else {
        let (mid, unit, field) = key;
        return Err(LedgerError::Integrity(format!(
            "sum of charges overflows for ({mid}, {unit}, {field})"
        )));
    };
    sums.insert(key, total);
    Ok(())
}

fn record_expected_permit_calls(
    expected_calls: &mut CallTotals,
    chain_ids: &[MandateId],
) -> Result<(), LedgerError> {
    let unique: BTreeSet<MandateId> = chain_ids.iter().copied().collect();
    for mid in unique {
        let entry = expected_calls.entry(mid).or_insert(0);
        *entry = entry.checked_add(1).ok_or_else(|| {
            LedgerError::Integrity(format!("permit count overflow while auditing {mid}"))
        })?;
    }
    Ok(())
}

fn verify_boundary(
    boundary: &Boundary,
    stored_hash: MandateId,
    (v1_count, v1_tip): (i64, Option<MandateId>),
    expected: &Expected,
) -> Result<(), LedgerError> {
    if u64::try_from(v1_count).ok() != Some(boundary.v1_count) || v1_tip != boundary.v1_tip {
        return Err(LedgerError::Integrity(format!(
            "coverage boundary mismatch: {v1_count} v1 records ending in {v1_tip:?}, boundary at {} ending in {:?}",
            boundary.v1_count, boundary.v1_tip
        )));
    }
    verify_call_totals("carried_calls", &expected.v1_calls, &boundary.calls)?;
    let computed = boundary.hash();
    if computed != stored_hash {
        return Err(LedgerError::Integrity(format!(
            "boundary_hash mismatch (stored {stored_hash}, computed {computed})"
        )));
    }
    Ok(())
}

/// Requires the stored rows to be exactly the expected keys and amounts, a zero included.
fn verify_sum_totals(expected: &SumTotals, stored: &SumTotals) -> Result<(), LedgerError> {
    for (key, total) in expected {
        let (mid, unit, field) = key;
        match stored.get(key) {
            Some(actual) if actual == total => {}
            Some(actual) => {
                return Err(LedgerError::Integrity(format!(
                    "quota_sums mismatch for ({mid}, {unit}, {field}): expected {total}, got {actual}"
                )));
            }
            None => {
                return Err(LedgerError::Integrity(format!(
                    "missing quota_sums row for ({mid}, {unit}, {field}): expected {total}"
                )));
            }
        }
    }
    if let Some((mid, unit, field)) = stored.keys().find(|key| !expected.contains_key(*key)) {
        return Err(LedgerError::Integrity(format!(
            "unexpected quota_sums row for ({mid}, {unit}, {field}) that no record charged"
        )));
    }
    Ok(())
}

const fn history_state(has_v1_permit: bool) -> HistoryState {
    if has_v1_permit {
        HistoryState::Partial
    } else {
        HistoryState::Complete
    }
}

fn describe_coverage(
    boundary: Option<&Boundary>,
    v1_calls: &CallTotals,
    calls: CallTotals,
    sums: SumTotals,
) -> LedgerCoverage {
    let calls = calls.into_iter().map(|(mandate_id, stored)| {
        let carried = boundary.and_then(|b| b.calls.get(&mandate_id).copied());
        let carried = carried.unwrap_or_default();
        CallCoverage {
            mandate_id,
            carried,
            committed: stored.saturating_sub(carried),
            stored,
        }
    });
    let sums = sums.into_iter().map(|(key, stored)| {
        let has_v1_permit = v1_calls.contains_key(&key.0);
        let carried = boundary.and_then(|b| match b.sums.get(&key) {
            // Nothing was carried for a mandate without a v1 permit, which is a known zero.
            None if !has_v1_permit => Some(Decimal::ZERO),
            row => row.copied(),
        });
        let committed = boundary.map_or(CommittedSum::NotRecorded, |_| {
            exact_difference(&stored, &carried.unwrap_or(Decimal::ZERO))
        });
        let (mandate_id, unit, field) = key;
        SumCoverage {
            mandate_id,
            unit,
            field,
            history: history_state(has_v1_permit),
            carried,
            committed,
            stored,
        }
    });
    LedgerCoverage {
        format: boundary.map_or(LedgerFormat::V1, |_| LedgerFormat::V2),
        history: history_state(!v1_calls.is_empty()),
        boundary: boundary.and_then(|b| {
            b.v1_tip.map(|last_v1_receipt_hash| BoundaryPosition {
                last_v1_seq: b.v1_count,
                last_v1_receipt_hash,
            })
        }),
        calls: calls.collect(),
        sums: sums.collect(),
    }
}

/// `stored - carried`, both non-negative, or that no decimal holds it.
fn exact_difference(stored: &Decimal, carried: &Decimal) -> CommittedSum {
    Decimal::new(-carried.mantissa(), carried.scale())
        .ok()
        .and_then(|negated| stored.checked_add(&negated))
        .map_or(CommittedSum::NotRepresentable, CommittedSum::Exact)
}

fn load_call_totals(conn: &Connection, table: &str) -> Result<CallTotals, LedgerError> {
    let mut stmt = conn.prepare(&format!("SELECT mandate_id, calls FROM {table}"))?;
    let mut rows = stmt.query([])?;
    let mut totals = CallTotals::new();
    while let Some(row) = rows.next()? {
        let mid_raw = col_text(row, 0, &format!("{table}.mandate_id"))?;
        let calls_i64 = col_i64(row, 1, &format!("{table}.calls"))?;
        let mid = MandateId::parse(&mid_raw).map_err(|err| {
            LedgerError::Integrity(format!("invalid mandate_id '{mid_raw}' in {table}: {err}"))
        })?;
        let calls = u64::try_from(calls_i64).map_err(|_| {
            LedgerError::Integrity(format!(
                "negative calls count {calls_i64} in {table} for {mid}"
            ))
        })?;
        if totals.insert(mid, calls).is_some() {
            return Err(LedgerError::Integrity(format!(
                "duplicate {table} row for {mid}"
            )));
        }
    }
    Ok(totals)
}

fn verify_call_totals(
    table: &str,
    expected_calls: &CallTotals,
    actual_calls: &CallTotals,
) -> Result<(), LedgerError> {
    for (mid, expected) in expected_calls {
        match actual_calls.get(mid) {
            Some(actual) if actual == expected => {}
            Some(actual) => {
                return Err(LedgerError::Integrity(format!(
                    "{table} mismatch for {mid}: expected {expected}, got {actual}"
                )));
            }
            None => {
                return Err(LedgerError::Integrity(format!(
                    "missing {table} row for {mid}: expected {expected} permits"
                )));
            }
        }
    }
    for (mid, actual) in actual_calls {
        if !expected_calls.contains_key(mid) {
            return Err(LedgerError::Integrity(format!(
                "unexpected {table} row for {mid} (calls={actual}) with no persisted permits"
            )));
        }
    }
    Ok(())
}

/// Reads a sum table whose every row needs a mandate in `permitted`, a valid key and a canonical
/// non-negative amount.
fn load_sum_totals(
    conn: &Connection,
    table: &str,
    permitted: &CallTotals,
) -> Result<SumTotals, LedgerError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT mandate_id, unit, field, total FROM {table}"
    ))?;
    let mut rows = stmt.query([])?;
    let mut totals = SumTotals::new();
    while let Some(row) = rows.next()? {
        let mid_raw = col_text(row, 0, &format!("{table}.mandate_id"))?;
        let unit = col_text(row, 1, &format!("{table}.unit"))?;
        let field = col_text(row, 2, &format!("{table}.field"))?;
        let total_raw = col_text(row, 3, &format!("{table}.total"))?;
        let key = (mid_raw.as_str(), unit.as_str(), field.as_str());
        let (mid, total) = validate_sum_row(table, key, &total_raw, permitted)?;
        if totals.insert((mid, unit, field), total).is_some() {
            return Err(LedgerError::Integrity(format!(
                "duplicate {table} row for {mid}"
            )));
        }
    }
    Ok(totals)
}

pub(crate) fn verify_sqlite_sequence_hwm(
    conn: &Connection,
    table: &str,
    count_i64: i64,
) -> Result<(), LedgerError> {
    let has_seq_table: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);

    if !has_seq_table {
        if count_i64 > 0 {
            return Err(LedgerError::Integrity(format!(
                "missing sqlite_sequence table for non-empty {table} table ({count_i64} rows)"
            )));
        }
        return Ok(());
    }

    let mut stmt = conn.prepare("SELECT seq FROM sqlite_sequence WHERE name = ?1")?;
    let mut rows = stmt.query([table])?;
    let mut hwms = Vec::new();
    while let Some(row) = rows.next()? {
        let seq = col_opt_i64(row, 0, "sqlite_sequence.seq")?;
        hwms.push(seq);
    }

    match hwms.as_slice() {
        [] if count_i64 == 0 => Ok(()),
        [] => Err(LedgerError::Integrity(format!(
            "missing sqlite_sequence row for {table} ({count_i64} rows present)"
        ))),
        [Some(seq)] if *seq == count_i64 => Ok(()),
        [Some(seq)] => Err(LedgerError::Integrity(format!(
            "sqlite_sequence high-water mark mismatch for {table}: expected {count_i64}, got {seq}"
        ))),
        [None] => Err(LedgerError::Integrity(format!(
            "invalid NULL sqlite_sequence high-water mark for {table}"
        ))),
        _ => Err(LedgerError::Integrity(format!(
            "duplicate sqlite_sequence rows for {table}: expected at most 1, found {}",
            hwms.len()
        ))),
    }
}

fn validate_sum_row(
    table: &str,
    (mid_raw, unit, field): (&str, &str, &str),
    total_raw: &str,
    permitted: &CallTotals,
) -> Result<(MandateId, Decimal), LedgerError> {
    let mid = MandateId::parse(mid_raw).map_err(|err| {
        LedgerError::Integrity(format!("invalid mandate_id '{mid_raw}' in {table}: {err}"))
    })?;
    if !permitted.contains_key(&mid) {
        return Err(LedgerError::Integrity(format!(
            "unexpected {table} row for {mid} ({unit}, {field}) with no persisted permits"
        )));
    }
    if !is_valid_ident(unit) {
        return Err(LedgerError::Integrity(format!(
            "invalid unit '{unit}' in {table} for {mid}"
        )));
    }
    if !is_valid_field_path(field) {
        return Err(LedgerError::Integrity(format!(
            "invalid field '{field}' in {table} for {mid}"
        )));
    }
    let total = Decimal::parse(total_raw).map_err(|err| {
        LedgerError::Integrity(format!(
            "invalid total '{total_raw}' in {table} for ({mid}, {unit}, {field}): {err}"
        ))
    })?;
    if total.is_negative() {
        return Err(LedgerError::Integrity(format!(
            "negative total '{total_raw}' in {table} for ({mid}, {unit}, {field})"
        )));
    }
    let canonical = total.to_string();
    if total_raw != canonical {
        return Err(LedgerError::Integrity(format!(
            "non-canonical total '{total_raw}' in {table} for ({mid}, {unit}, {field}); expected '{canonical}'"
        )));
    }
    Ok((mid, total))
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::*;
    use crate::codec::col_opt_text;

    #[test]
    fn record_expected_permit_calls_detects_overflow() {
        let mid = MandateId::sha256(b"overflow");
        let mut expected = BTreeMap::new();
        expected.insert(mid, u64::MAX);
        assert!(matches!(
            record_expected_permit_calls(&mut expected, &[mid]),
            Err(LedgerError::Integrity(_))
        ));
    }

    #[test]
    fn a_sum_of_charges_that_no_decimal_holds_is_refused() {
        let mid = MandateId::sha256(b"overflow");
        let key = (mid, "USD".to_string(), "resource.amount".to_string());
        let largest = Decimal::parse(&format!("{}.0", i128::MAX)).unwrap();
        let mut sums = SumTotals::new();
        add_expected_sum(&mut sums, key.clone(), &largest).unwrap();
        let refused = add_expected_sum(&mut sums, key.clone(), &largest);
        assert!(
            matches!(refused, Err(LedgerError::Integrity(ref text)) if text.contains("overflows")),
            "{refused:?}"
        );
        assert_eq!(sums, SumTotals::from([(key, largest)]));
    }

    #[test]
    fn sqlite_sequence_hwm_covers_missing_table_missing_row_and_null_seq() {
        let no_seq = Connection::open_in_memory().unwrap();
        verify_sqlite_sequence_hwm(&no_seq, "receipts", 0).unwrap();
        assert!(matches!(
            verify_sqlite_sequence_hwm(&no_seq, "receipts", 1),
            Err(LedgerError::Integrity(_))
        ));

        let with_seq = Connection::open_in_memory().unwrap();
        with_seq
            .execute_batch("CREATE TABLE receipts (seq INTEGER PRIMARY KEY AUTOINCREMENT);")
            .unwrap();
        verify_sqlite_sequence_hwm(&with_seq, "receipts", 0).unwrap();
        assert!(matches!(
            verify_sqlite_sequence_hwm(&with_seq, "receipts", 1),
            Err(LedgerError::Integrity(_))
        ));

        with_seq
            .execute(
                "INSERT INTO sqlite_sequence (name, seq) VALUES ('receipts', NULL)",
                [],
            )
            .unwrap();
        assert!(matches!(
            verify_sqlite_sequence_hwm(&with_seq, "receipts", 1),
            Err(LedgerError::Integrity(_))
        ));

        with_seq
            .execute(
                "UPDATE sqlite_sequence SET seq = X'01' WHERE name = 'receipts'",
                [],
            )
            .unwrap();
        assert!(matches!(
            verify_sqlite_sequence_hwm(&with_seq, "receipts", 1),
            Err(LedgerError::Integrity(_))
        ));
    }

    fn check_calls(conn: &Connection, expected: &CallTotals) -> Result<(), LedgerError> {
        let stored = load_call_totals(conn, "quota_calls")?;
        verify_call_totals("quota_calls", expected, &stored)
    }

    #[test]
    fn quota_calls_and_column_type_helpers_fail_closed() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE quota_calls (mandate_id TEXT, calls INTEGER);")
            .unwrap();
        conn.execute("INSERT INTO quota_calls VALUES ('bad-mid', 1)", [])
            .unwrap();
        assert!(matches!(
            check_calls(&conn, &BTreeMap::new()),
            Err(LedgerError::Integrity(_))
        ));

        let mid = MandateId::sha256(b"neg");
        conn.execute("DELETE FROM quota_calls", []).unwrap();
        conn.execute(
            "INSERT INTO quota_calls VALUES (?1, -3)",
            params![mid.to_string()],
        )
        .unwrap();
        assert!(matches!(
            check_calls(&conn, &BTreeMap::new()),
            Err(LedgerError::Integrity(_))
        ));

        conn.execute("DELETE FROM quota_calls", []).unwrap();
        conn.execute(
            "INSERT INTO quota_calls VALUES (?1, X'01')",
            params![mid.to_string()],
        )
        .unwrap();
        assert!(matches!(
            check_calls(&conn, &BTreeMap::new()),
            Err(LedgerError::Integrity(_))
        ));

        // Direct defense-in-depth coverage for duplicate quota_calls / quota_sums rows.
        conn.execute("DELETE FROM quota_calls", []).unwrap();
        for _ in 0..2 {
            conn.execute(
                "INSERT INTO quota_calls VALUES (?1, 1)",
                params![mid.to_string()],
            )
            .unwrap();
        }
        let mut expected = BTreeMap::new();
        expected.insert(mid, 1);
        assert!(matches!(
            check_calls(&conn, &expected),
            Err(LedgerError::Integrity(_))
        ));

        conn.execute_batch(
            "CREATE TABLE quota_sums (mandate_id TEXT, unit TEXT, field TEXT, total TEXT);",
        )
        .unwrap();
        for _ in 0..2 {
            conn.execute(
                "INSERT INTO quota_sums VALUES (?1, 'USD', 'resource.amount', '10.0')",
                params![mid.to_string()],
            )
            .unwrap();
        }
        assert!(matches!(
            load_sum_totals(&conn, "quota_sums", &expected),
            Err(LedgerError::Integrity(_))
        ));

        let err = conn
            .query_row("SELECT X'01'", [], |row| Ok(col_opt_text(row, 0, "blob")))
            .unwrap();
        assert!(matches!(err, Err(LedgerError::Integrity(_))));
    }
}

//! Structural read transactions over a whole ledger and the [`TrackRecord`] projection.
//!
//! Nothing here checks the signature of a stored revocation.

use std::collections::BTreeSet;
use std::path::Path;

use handfest_core::ast::{KeyId, MandateId};
use rusqlite::{Connection, Transaction};

use crate::history::RecordedDecision;
use crate::reconcile::{reconcile, Reconciled};
use crate::{AuditSnapshot, LedgerChainHashes, LedgerError, TrackRecord};

/// The connection of an open ledger with the absolute path that names it in a refusal.
#[derive(Clone, Copy)]
pub(crate) struct LedgerSource<'a> {
    pub(crate) conn: &'a Connection,
    pub(crate) path: &'a Path,
}

#[cfg(test)]
pub(crate) fn run_audit_tx<F: FnOnce()>(
    source: LedgerSource<'_>,
    actor_key: Option<&KeyId>,
    after_receipts_scan: F,
) -> Result<(usize, Option<TrackRecord>), LedgerError> {
    run_audit(
        source.conn.unchecked_transaction()?,
        source.path,
        actor_key,
        after_receipts_scan,
    )
}

pub(crate) fn run_audit<F: FnOnce()>(
    tx: Transaction<'_>,
    path: &Path,
    actor_key: Option<&KeyId>,
    after_receipts_scan: F,
) -> Result<(usize, Option<TrackRecord>), LedgerError> {
    let mut builder = actor_key.cloned().map(TrackRecordBuilder::new);
    let audited = reconcile(
        &tx,
        path,
        &mut |decision| builder.iter_mut().for_each(|b| b.record(&decision)),
        after_receipts_scan,
    )?;
    tx.commit()?;
    Ok((audited.receipts, builder.map(TrackRecordBuilder::finish)))
}

/// Audits the ledger and runs `inside_tx` with its verified chain hashes before the read lock is
/// released, so that files beside the ledger are read at the same point.
pub(crate) fn run_full_audit_with<T, F>(
    tx: Transaction<'_>,
    path: &Path,
    actor_key: Option<&KeyId>,
    include_chain_hashes: bool,
    inside_tx: F,
) -> Result<(AuditSnapshot, T), LedgerError>
where
    F: FnOnce(&LedgerChainHashes) -> Result<T, LedgerError>,
{
    let mut builder = actor_key.cloned().map(TrackRecordBuilder::new);
    let audited = reconcile(
        &tx,
        path,
        &mut |decision| builder.iter_mut().for_each(|b| b.record(&decision)),
        || {},
    )?;
    let extra = inside_tx(&audited.chain_hashes)?;
    tx.commit()?;
    let snapshot = AuditSnapshot {
        verified_receipts: audited.receipts,
        track_record: builder.map(TrackRecordBuilder::finish),
        stored_revocations: audited.revocations,
        chain_hashes: include_chain_hashes.then_some(audited.chain_hashes),
        coverage: audited.coverage,
        identified_operations: audited.identified,
    };
    Ok((snapshot, extra))
}

pub(crate) fn run_verified_list_receipts(
    tx: Transaction<'_>,
    path: &Path,
) -> Result<Vec<RecordedDecision>, LedgerError> {
    let mut decisions = Vec::new();
    reconcile(&tx, path, &mut |decision| decisions.push(decision), || {})?;
    tx.commit()?;
    Ok(decisions)
}

/// Reconciles inside the transaction that the caller already holds.
pub(crate) fn reconcile_in_tx(source: LedgerSource<'_>) -> Result<Reconciled, LedgerError> {
    reconcile(source.conn, source.path, &mut |_| {}, || {})
}

pub(crate) fn run_verified_chain_hashes_with<T, F>(
    tx: Transaction<'_>,
    path: &Path,
    with_hashes: F,
) -> Result<T, LedgerError>
where
    F: FnOnce(&LedgerChainHashes) -> Result<T, LedgerError>,
{
    let audited = reconcile_in_tx(LedgerSource { conn: &tx, path })?;
    // `tx` holds SQLite's SHARED read lock across `with_hashes` before releasing on commit/drop.
    let out = with_hashes(&audited.chain_hashes)?;
    tx.commit()?;
    Ok(out)
}

struct TrackRecordBuilder {
    actor_key: KeyId,
    total_decisions: u64,
    permits: u64,
    denies: u64,
    distinct_leaves: BTreeSet<MandateId>,
    first_timestamp: Option<i64>,
    last_timestamp: Option<i64>,
}

impl TrackRecordBuilder {
    fn new(actor_key: KeyId) -> Self {
        Self {
            actor_key,
            total_decisions: 0,
            permits: 0,
            denies: 0,
            distinct_leaves: BTreeSet::new(),
            first_timestamp: None,
            last_timestamp: None,
        }
    }

    /// Counts the decision where it is the actor's own. Both record formats count alike.
    fn record(&mut self, decision: &RecordedDecision) {
        let receipt = decision.receipt();
        if *receipt.actor_key() != self.actor_key {
            return;
        }
        self.total_decisions += 1;
        if decision.is_permit() {
            self.permits += 1;
        } else {
            self.denies += 1;
        }
        if let Some(leaf_id) = receipt.chain_ids().last() {
            self.distinct_leaves.insert(*leaf_id);
        }
        let at = receipt.timestamp();
        self.first_timestamp = Some(self.first_timestamp.map_or(at, |first| first.min(at)));
        self.last_timestamp = Some(self.last_timestamp.map_or(at, |last| last.max(at)));
    }

    fn finish(self) -> TrackRecord {
        TrackRecord {
            actor_key: self.actor_key,
            total_decisions: self.total_decisions,
            permits: self.permits,
            denies: self.denies,
            distinct_mandates: u64::try_from(self.distinct_leaves.len()).unwrap_or(u64::MAX),
            first_timestamp: self.first_timestamp,
            last_timestamp: self.last_timestamp,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::verify_schema_integrity;

    fn source(conn: &Connection) -> LedgerSource<'_> {
        LedgerSource {
            conn,
            path: Path::new("memory"),
        }
    }

    #[test]
    fn audit_rejects_missing_tables_and_unexpected_schema_objects() {
        let empty_conn = Connection::open_in_memory().unwrap();
        let actor = KeyId::parse("ed25519:bbbb").unwrap();
        assert!(matches!(
            run_audit_tx(source(&empty_conn), None, || {}),
            Err(LedgerError::Integrity(_))
        ));
        assert!(matches!(
            run_audit_tx(source(&empty_conn), Some(&actor), || {}),
            Err(LedgerError::Integrity(_))
        ));

        empty_conn
            .execute_batch("CREATE TABLE rogue_table (x INT);")
            .unwrap();
        assert!(matches!(
            verify_schema_integrity(&empty_conn),
            Err(LedgerError::Integrity(_))
        ));

        let idx_conn = Connection::open_in_memory().unwrap();
        idx_conn
            .execute_batch(
                "CREATE TABLE quota_calls (mandate_id TEXT, calls INTEGER);
                 CREATE INDEX rogue_idx ON quota_calls(mandate_id);",
            )
            .unwrap();
        assert!(matches!(
            verify_schema_integrity(&idx_conn),
            Err(LedgerError::Integrity(_))
        ));

        let view_conn = Connection::open_in_memory().unwrap();
        view_conn
            .execute_batch("CREATE VIEW rogue_view AS SELECT 1;")
            .unwrap();
        assert!(matches!(
            verify_schema_integrity(&view_conn),
            Err(LedgerError::Integrity(_))
        ));
    }
}

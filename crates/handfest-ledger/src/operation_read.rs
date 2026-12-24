//! The read of one recorded decision by actor and operation identity.

use handfest_core::ast::KeyId;
use handfest_core::operation::OperationId;

use crate::audit::{reconcile_in_tx, LedgerSource};
use crate::operations::{find_recorded, require_operations};
use crate::preflight::ReadCaller;
use crate::schema::verify_schema_integrity;
use crate::{LedgerError, OperationError, OperationRecord, SqliteLedger};

impl<A> SqliteLedger<A> {
    /// Returns what is recorded for `operation` in the scope of `actor`, for a host that compares
    /// its outbox with the ledger.
    ///
    /// Integrity-verifies the entire ledger inside the same read transaction first, so a lost record
    /// is an error and not `None`. Structural: signatures of stored revocations are not checked. It
    /// needs no key and gives no authority. A v2 ledger that was not upgraded answers
    /// [`OperationError::NotUpgraded`], since it cannot tell.
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn find_operation(
        &self,
        actor: &KeyId,
        operation: &OperationId,
    ) -> Result<Option<OperationRecord>, OperationError> {
        let (tx, path) = (self.begin_read(ReadCaller::Reader)?, self.path());
        require_operations(verify_schema_integrity(&tx)?, path)?;
        let hashes = reconcile_in_tx(LedgerSource { conn: &tx, path })?.chain_hashes;
        let v1_count = hashes.v2.map_or(0, |v2| v2.v1_count);
        let found = find_recorded(&tx, v1_count, actor, operation)?;
        tx.commit().map_err(LedgerError::from)?;
        Ok(found.map(|(_, record)| record))
    }
}

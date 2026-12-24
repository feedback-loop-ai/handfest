//! The read of the stored revocations that a check of waiting callers makes (HF-208).

use handfest_core::gate::RevocationSnapshot;

use crate::{LedgerError, ReceiptLedger};

/// Reads the stored revocations outside any write.
///
/// Every implementation authenticates each stored row in the transaction that reads it, or fails as
/// a whole. It takes no lock that excludes readers, so that one reading can serve any number of
/// waiting callers. The result can only end or withhold something: a permit needs the exclusive
/// transaction of [`ResourceLedger`](crate::ResourceLedger).
pub trait StoredRevocationReader {
    /// Every stored revocation, authenticated, read without the exclusive lock.
    fn stored_revocations(&self) -> Result<RevocationSnapshot, LedgerError>;
}

impl<L: ReceiptLedger> StoredRevocationReader for L {
    fn stored_revocations(&self) -> Result<RevocationSnapshot, LedgerError> {
        self.load_revocations()
    }
}

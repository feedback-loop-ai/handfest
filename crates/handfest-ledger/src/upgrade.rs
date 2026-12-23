//! The opt-in upgrade that lets a v2 ledger record operation identities.

use std::fmt;
use std::path::Path;

use rusqlite::TransactionBehavior;

use crate::audit::{reconcile_in_tx, LedgerSource};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::preflight_open::validate_file_path;
use crate::revocations::authenticate_records;
use crate::schema::{verify_schema_integrity, LedgerLayout, OPERATIONS};
use crate::{LedgerCoverage, LedgerError, RevocationAuthenticator, SqliteLedger};

/// Why a ledger was not upgraded.
#[derive(Debug)]
pub enum UpgradeError {
    /// The ledger already takes identified calls.
    AlreadyUpgraded,
    Ledger(LedgerError),
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyUpgraded => {
                f.write_str("the ledger already takes identified calls; nothing was changed")
            }
            Self::Ledger(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for UpgradeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AlreadyUpgraded => None,
            Self::Ledger(err) => Some(err),
        }
    }
}

impl From<LedgerError> for UpgradeError {
    fn from(err: LedgerError) -> Self {
        Self::Ledger(err)
    }
}

impl From<rusqlite::Error> for UpgradeError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Ledger(err.into())
    }
}

impl SqliteLedger {
    /// Adds the table of operation identities to a v2 ledger in one transaction and returns what
    /// the ledger covers.
    ///
    /// No existing row changes, so every hash, counter and checkpoint stays valid. The whole ledger
    /// is audited before and after the change, and `authenticator` verifies every stored revocation
    /// inside that transaction: the first one that fails refuses with
    /// [`LedgerError::RevocationAuthentication`]. The same checks run once before anything is
    /// written, so a ledger that they refuse also keeps its journal mode. There is no way back, and a
    /// program from before this layout refuses the ledger afterwards.
    pub fn upgrade<A: RevocationAuthenticator>(
        path: &Path,
        authenticator: &A,
    ) -> Result<LedgerCoverage, UpgradeError> {
        validate_file_path(path, "SqliteLedger::upgrade")?;
        let mut ledger = Self::open_existing_unclassified(path)?;
        // Leaving write-ahead-log mode writes to the file, so a refusal has to come before it.
        let (conn, path) = ledger.connection_mut()?;
        let tx = conn.transaction()?;
        require_upgradable(LedgerSource { conn: &tx, path }, authenticator)?;
        tx.commit()?;
        ledger.set_rollback_mode("delete")?;
        #[cfg(test)]
        faults::check(Step::JournalModeSet)?;
        let (conn, path) = ledger.connection_mut()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let source = LedgerSource { conn: &tx, path };
        require_upgradable(source, authenticator)?;

        tx.execute_batch(OPERATIONS)?;
        #[cfg(test)]
        faults::check(Step::LayoutRebuilt)?;
        let coverage = reconcile_in_tx(source)?.coverage;
        #[cfg(test)]
        faults::check(Step::Commit)?;
        tx.execute_batch("COMMIT")?;
        Ok(coverage)
    }
}

/// Requires the v2 layout, a ledger that passes its audit and stored revocations that authenticate.
fn require_upgradable<A: RevocationAuthenticator>(
    source: LedgerSource<'_>,
    authenticator: &A,
) -> Result<(), UpgradeError> {
    let layout = verify_schema_integrity(source.conn)?;
    match layout {
        LedgerLayout::V2 => {}
        LedgerLayout::V2Operations => return Err(UpgradeError::AlreadyUpgraded),
        LedgerLayout::V1 | LedgerLayout::Empty | LedgerLayout::PreRevocation => {
            layout.require_writable(source.path)?;
        }
    }
    let stored = reconcile_in_tx(source)?.revocations;
    authenticate_records(&stored, authenticator)?;
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "upgrade_tests.rs"]
mod tests;

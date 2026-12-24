//! Replay of the records of a ledger against its verified history.

use std::collections::BTreeSet;
use std::path::Path;

use handfest_anchors::{AnchorRegistry, AnchorRevocationAuthenticator};
use handfest_core::ast::{Decimal, MandateId, Quota};
use handfest_core::gate::{QuotaSnapshot, VerifiedMandate};
use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::window::WindowTally;
use handfest_core::Verdict;
use handfest_ledger::{LedgerError, ReplayEntry, ReplayReadError, ReplaySnapshot, SqliteLedger};

use super::rebuild::{open_record, VerifiedRecord};
use super::{
    AcceptedTrust, EntryCause, ReplayReport, ReplayScope, ReplayedEntry, RunCause, StatedTrust,
};
use crate::record::{DecisionRecord, RecordError, RecordStore};

/// Replays the records in `records` against the ledger at `ledger`, or only the one of `only`.
///
/// It audits the whole ledger first, in one read transaction, and changes no file. Signatures are
/// checked with the default verifiers only. The records are listed before the ledger is read and
/// opened after it, so a decision that is captured during the run is not taken for a record without
/// an entry.
#[must_use]
pub fn replay_ledger(
    ledger: &Path,
    records: &dyn RecordStore,
    accepted: &AcceptedTrust,
    only: Option<&MandateId>,
) -> ReplayReport {
    let scope = only.map_or(ReplayScope::Ledger, |_| ReplayScope::Entry);
    let Ok(names) = records.names() else {
        return ReplayReport::stopped(scope, RunCause::RecordsUnreadable, 0);
    };
    let snapshot = match read_ledger(ledger) {
        Ok(snapshot) => snapshot,
        Err(cause) => return ReplayReport::stopped(scope, cause, names.other_files),
    };

    let is_asked = |hash: &MandateId| only.is_none_or(|only| only == hash);
    let replay = Replay {
        records,
        listed: &names.records,
        accepted,
        verifier: AnchorRegistry::default_registry(),
        v1_permitted: &snapshot.v1_permitted,
        history: &snapshot.entries,
    };
    let mut known = BTreeSet::new();
    let mut entries = Vec::new();
    for entry in &snapshot.entries {
        let receipt_hash = entry.decision.receipt().receipt_hash();
        known.insert(receipt_hash);
        if is_asked(&receipt_hash) {
            entries.push(replay.entry(receipt_hash, entry));
        }
    }
    let without_entry = names.records.difference(&known);
    for receipt_hash in without_entry.copied().filter(is_asked) {
        entries.push(ReplayedEntry {
            position: None,
            receipt_hash,
            cause: EntryCause::RecordWithoutEntry,
            trust: None,
        });
    }
    if entries.is_empty() {
        return ReplayReport::stopped(scope, RunCause::NothingReplayed, names.other_files);
    }
    ReplayReport {
        scope,
        cause: None,
        entries,
        carried_unreconstructed_sums: count_carried(&snapshot, only),
        other_files: names.other_files,
    }
}

fn read_ledger(path: &Path) -> Result<ReplaySnapshot, RunCause> {
    // No content was checked yet, whatever the variant of the error is.
    let ledger = SqliteLedger::open_read_only(path).map_err(|_| RunCause::LedgerUnreadable)?;
    take_snapshot(ledger)
}

fn take_snapshot(ledger: SqliteLedger) -> Result<ReplaySnapshot, RunCause> {
    ledger
        .with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry())
        .replay_snapshot()
        .map_err(|err| match err {
            ReplayReadError::NotRead(_) => RunCause::LedgerUnreadable,
            ReplayReadError::Failed(err) => cause_of(&err),
        })
}

/// Tells content that fails its audit from content that could not be read.
const fn cause_of(err: &LedgerError) -> RunCause {
    match err {
        LedgerError::Integrity(_)
        | LedgerError::RevocationAuthentication { .. }
        | LedgerError::RevocationEvidenceBindingMismatch
        | LedgerError::QuotaAccounting(_) => RunCause::LedgerAuditFailed,
        // Old data is not a contradiction, so a ledger from before revocations is only unreadable.
        LedgerError::PreRevocation(_)
        | LedgerError::NotFound(_)
        | LedgerError::Storage(_)
        | LedgerError::Json(_)
        | LedgerError::Witness(_)
        | LedgerError::TransitionRequired(_)
        | LedgerError::RepairRequired { .. }
        | LedgerError::CheckpointUnpublished { .. }
        | LedgerError::PublishedRecordLost { .. }
        | LedgerError::CheckpointNameUnavailable { .. }
        | LedgerError::RepairRefused(_)
        | LedgerError::TransitionRefused(_) => RunCause::LedgerUnreadable,
    }
}

/// Unreconstructed sums of every mandate, or of those in the chain of the one entry asked for.
fn count_carried(snapshot: &ReplaySnapshot, only: Option<&MandateId>) -> u64 {
    let counts = &snapshot.unreconstructed_sums;
    let Some(only) = only else {
        return counts.values().sum();
    };
    let receipts = snapshot
        .entries
        .iter()
        .map(|entry| entry.decision.receipt());
    let chain: BTreeSet<_> = receipts
        .filter(|receipt| receipt.receipt_hash() == *only)
        .flat_map(|receipt| receipt.chain_ids())
        .collect();
    chain.into_iter().filter_map(|id| counts.get(id)).sum()
}

/// What every entry of one run is judged with.
struct Replay<'a> {
    records: &'a dyn RecordStore,
    /// Receipt hashes that the listing found a file for.
    listed: &'a BTreeSet<MandateId>,
    accepted: &'a AcceptedTrust,
    verifier: AnchorRegistry,
    v1_permitted: &'a BTreeSet<MandateId>,
    history: &'a [ReplayEntry],
}

impl Replay<'_> {
    fn entry(&self, receipt_hash: MandateId, entry: &ReplayEntry) -> ReplayedEntry {
        let (cause, trust) = match self.judge(receipt_hash, entry) {
            Ok(trust) => (EntryCause::Reproduced, Some(trust)),
            Err(cause) => (cause, None),
        };
        ReplayedEntry {
            position: Some(entry.position),
            receipt_hash,
            cause,
            trust,
        }
    }

    /// The first condition of the precedence that holds decides.
    fn judge(&self, hash: MandateId, entry: &ReplayEntry) -> Result<StatedTrust, EntryCause> {
        let found = self.records.read(&hash);
        let unrecordable = |absent, named| match &found {
            Ok(None) => absent,
            // A failed look tells nothing about a name that the listing did not hold.
            Err(RecordError::Unreadable) if !self.listed.contains(&hash) => {
                EntryCause::Record(RecordError::Unreadable)
            }
            Ok(Some(_))
            | Err(
                RecordError::Unreadable
                | RecordError::NotCanonical
                | RecordError::TooLarge
                | RecordError::UnsupportedVersion
                | RecordError::NotARegularFile,
            ) => named,
        };
        let Some(receipt) = entry.decision.receipt().as_v2() else {
            return Err(unrecordable(
                EntryCause::Version1Receipt,
                EntryCause::RecordNamesV1Receipt,
            ));
        };
        if receipt.verdict() == VerdictV2::Deny(RefusalCode::PreGate) {
            return Err(unrecordable(
                EntryCause::PreGateDenial,
                EntryCause::RecordNamesPreGateDenial,
            ));
        }
        let Some(bytes) = found.map_err(EntryCause::Record)? else {
            return Err(missing_record(receipt.verdict()));
        };
        let record = open_record(&bytes, hash)?;
        let verified = VerifiedRecord::verify(&record, &self.verifier, self.accepted)?;
        verified.compare_predecessor(receipt)?;
        if record.usage != self.prior_usage(entry, receipt, verified.chain())? {
            return Err(EntryCause::PriorUsageDiffers);
        }
        let rebuilt = verified.compare_receipt(receipt)?;
        let reason = match &rebuilt.verdict {
            Verdict::Permit => None,
            Verdict::Deny { reason } => Some(reason.as_str()),
        };
        if reason != entry.decision.reason() {
            return Err(EntryCause::ReasonDiffers);
        }
        if self.reads_carried_sum(&record, &verified, receipt) {
            return Err(EntryCause::CarriedSumUnproven);
        }
        Ok(verified.stated_trust())
    }

    /// The counters before `entry`, with what the receipts before it leave counting for each limit
    /// over a period of `chain`. As in the ledger, a mandate with version 1 permits has no such entry.
    fn prior_usage(
        &self,
        entry: &ReplayEntry,
        receipt: &ReceiptV2,
        chain: &[VerifiedMandate],
    ) -> Result<QuotaSnapshot, EntryCause> {
        let mut usage = entry.usage.clone();
        let known = chain.iter().map(|one| &one.ast);
        let known = known.filter(|ast| !self.v1_permitted.contains(&ast.mandate_id()));
        let mut tally = WindowTally::new(receipt.timestamp(), known);
        if tally.mandates().next().is_none() {
            return Ok(usage);
        }
        let earlier = self
            .history
            .iter()
            .take_while(|one| one.position < entry.position);
        for receipt in earlier.filter_map(|one| one.decision.receipt().as_v2()) {
            tally
                .observe(receipt)
                .map_err(|_| EntryCause::PriorUsageDiffers)?;
        }
        tally.supply(&mut usage);
        Ok(usage)
    }

    /// Whether the decision read a total that continues from an amount no receipt records. A total
    /// was read if its presence changes the receipt, whose evidence tells the two apart.
    fn reads_carried_sum(
        &self,
        record: &DecisionRecord,
        verified: &VerifiedRecord<'_>,
        receipt: &ReceiptV2,
    ) -> bool {
        let was_read = |mandate: MandateId, unit: &String, field: &String| {
            let mut usage = record.usage.clone();
            let row = usage.per_mandate.entry(mandate).or_default();
            let key = (unit.clone(), field.clone());
            if row.sums.remove(&key).is_none() {
                row.sums.insert(key, Decimal::ZERO);
            }
            verified.rebuild(&usage).receipt.receipt_hash() != receipt.receipt_hash()
        };
        verified.chain().iter().any(|mandate| {
            let id = mandate.ast.mandate_id();
            self.v1_permitted.contains(&id)
                && mandate.ast.limits().iter().any(|limit| match limit {
                    Quota::Sum { unit, field, .. } => was_read(id, unit, field),
                    // The gate refuses a limit over a period whose history is carried over.
                    Quota::Calls(_) | Quota::WindowCalls { .. } | Quota::WindowSum { .. } => false,
                })
        })
    }
}

/// Codes past 30 come from a profile-aware decision, whose record a host must supply.
fn missing_record(verdict: VerdictV2) -> EntryCause {
    match verdict {
        VerdictV2::Deny(code) if code.as_u8() > RefusalCode::ProfileContextRequired.as_u8() => {
            EntryCause::NoProfiledRecord
        }
        VerdictV2::Deny(_) | VerdictV2::Permit => EntryCause::NoRecord,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn hf212_a_snapshot_that_cannot_be_started_is_an_unread_ledger() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ledger.sqlite");
        drop(SqliteLedger::open(&path).unwrap());
        let ledger = SqliteLedger::open_read_only(&path).unwrap();
        // A journal that a killed writer left after the ledger was opened.
        let header = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7synthetic-journal-of-a-killed-writer";
        fs::write(dir.path().join("ledger.sqlite-journal"), header).unwrap();
        assert_eq!(
            take_snapshot(ledger).map(|_| ()),
            Err(RunCause::LedgerUnreadable)
        );
    }
}

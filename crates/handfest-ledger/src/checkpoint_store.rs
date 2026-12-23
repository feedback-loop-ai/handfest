//! Append-only JSONL checkpoint sidecar persistence and validation.

use std::fs;
use std::io::{self, Read};
use std::path::Path;

use handfest_core::ast::{encode_lower_hex, MandateId};

#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::preflight_open::{
    open_no_follow_append_0600, open_no_follow_read_only, HAS_UNIX_O_NOFOLLOW,
};
use crate::witness::{
    validate_proof_shape, LedgerCheckpoint, StoredCheckpoint, EMPTY_RECEIPT_TIP_HASH,
};
use crate::{LedgerChainHashes, LedgerError};

/// Result of reading a checkpoint sidecar file before ledger verification.
#[derive(Debug)]
pub(crate) enum SidecarLoad {
    Missing,
    Empty,
    Records(Vec<StoredCheckpoint>),
}

pub(crate) fn validate_stored_checkpoint_chain(
    records: &[StoredCheckpoint],
) -> Result<(), LedgerError> {
    let mut expected_prev: Option<&str> = None;
    let mut prev_cp: Option<&LedgerCheckpoint> = None;

    for (idx, record) in records.iter().enumerate() {
        let expected_seq = u64::try_from(idx + 1)
            .map_err(|_| LedgerError::Integrity("checkpoint seq overflow".to_string()))?;
        if record.seq != expected_seq {
            return Err(LedgerError::Integrity(format!(
                "non-contiguous checkpoint seq: expected {expected_seq}, got {}",
                record.seq
            )));
        }
        if record.prev_record_hash.as_deref() != expected_prev {
            return Err(LedgerError::Integrity(format!(
                "checkpoint seq {}: broken prev_record_hash link",
                record.seq
            )));
        }
        MandateId::parse(&record.record_hash).map_err(|err| {
            LedgerError::Integrity(format!(
                "checkpoint seq {}: invalid record_hash '{}': {err}",
                record.seq, record.record_hash
            ))
        })?;
        validate_proof_shape(&record.checkpoint, &record.proof)?;

        let expected_hash = hash_of(record);
        if record.record_hash != expected_hash {
            return Err(LedgerError::Integrity(format!(
                "checkpoint seq {}: record_hash mismatch (stored {}, computed {expected_hash})",
                record.seq, record.record_hash
            )));
        }
        if record.checkpoint.receipt_seq == 0 && record.checkpoint.revocation_seq == 0 {
            return Err(LedgerError::Integrity(format!(
                "checkpoint seq {}: empty (0, 0) checkpoint is unanchorable",
                record.seq
            )));
        }
        if let Some(prev) = prev_cp {
            ensure_monotonic_checkpoint(record.seq, prev, &record.checkpoint)?;
        }
        expected_prev = Some(record.record_hash.as_str());
        prev_cp = Some(&record.checkpoint);
    }
    Ok(())
}

pub(crate) fn ensure_monotonic_checkpoint(
    seq: u64,
    prev: &LedgerCheckpoint,
    curr: &LedgerCheckpoint,
) -> Result<(), LedgerError> {
    if curr.receipt_seq < prev.receipt_seq {
        return Err(LedgerError::Integrity(format!(
            "checkpoint seq {seq}: non-monotonic receipt_seq {} < previous {}",
            curr.receipt_seq, prev.receipt_seq
        )));
    }
    if curr.revocation_seq < prev.revocation_seq {
        return Err(LedgerError::Integrity(format!(
            "checkpoint seq {seq}: non-monotonic revocation_seq {} < previous {}",
            curr.revocation_seq, prev.revocation_seq
        )));
    }
    if prev.ledger_tip_hash.is_some() && curr.ledger_tip_hash.is_none() {
        return Err(LedgerError::Integrity(format!(
            "checkpoint seq {seq}: missing ledger_tip_hash after a record that has one"
        )));
    }
    if curr.receipt_seq == prev.receipt_seq && curr.revocation_seq == prev.revocation_seq {
        return Err(LedgerError::Integrity(format!(
            "checkpoint seq {seq}: zero-progress duplicate checkpoint ({}, {})",
            curr.receipt_seq, curr.revocation_seq
        )));
    }
    Ok(())
}

fn reject_symlink_without_o_nofollow(path: &Path) -> Result<(), LedgerError> {
    if HAS_UNIX_O_NOFOLLOW {
        return Ok(());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(LedgerError::Integrity(format!(
                "checkpoint sidecar '{}' must not be a symlink",
                path.display()
            )));
        }
    }
    Ok(())
}

fn classify_sidecar_open_error(path: &Path, action: &str, err: &io::Error) -> LedgerError {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return LedgerError::Integrity(format!(
                "checkpoint sidecar '{}' must not be a symlink: {err}",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return LedgerError::Integrity(format!(
                "checkpoint sidecar '{}' must be a regular file (not FIFO/dir/socket): {err}",
                path.display()
            ));
        }
    }
    LedgerError::Storage(format!(
        "failed to {action} checkpoint sidecar '{}': {err}",
        path.display()
    ))
}

fn ensure_regular_sidecar_file(file: &fs::File, path: &Path) -> Result<u64, LedgerError> {
    let meta = file.metadata().map_err(|err| {
        LedgerError::Storage(format!(
            "failed to fstat checkpoint sidecar '{}': {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(LedgerError::Integrity(format!(
            "checkpoint sidecar '{}' must be a regular file (not FIFO/dir/socket)",
            path.display()
        )));
    }
    Ok(meta.len())
}

/// Opens the log for reading, or gives `None` where there is no log.
pub(crate) fn open_log(path: &Path) -> Result<Option<fs::File>, LedgerError> {
    reject_symlink_without_o_nofollow(path)?;
    let file = match open_no_follow_read_only(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(classify_sidecar_open_error(path, "open", &err)),
    };
    let _ = ensure_regular_sidecar_file(&file, path)?;
    Ok(Some(file))
}

/// The bytes of the log, or `None` where there is no log.
pub(crate) fn read_log_bytes(path: &Path) -> Result<Option<Vec<u8>>, LedgerError> {
    let Some(mut file) = open_log(path)? else {
        return Ok(None);
    };
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(|err| {
        LedgerError::Storage(format!(
            "failed to read checkpoint sidecar '{}': {err}",
            path.display()
        ))
    })?;
    Ok(Some(raw))
}

pub(crate) fn load_checkpoints_from_file_status(path: &Path) -> Result<SidecarLoad, LedgerError> {
    load_log(path, read_log_bytes(path)?.as_deref())
}

/// Validates the bytes that were read from the log at `path`.
pub(crate) fn load_log(path: &Path, raw: Option<&[u8]>) -> Result<SidecarLoad, LedgerError> {
    match raw {
        None => Ok(SidecarLoad::Missing),
        Some([]) => Ok(SidecarLoad::Empty),
        Some(raw) => Ok(SidecarLoad::Records(parse_log(path, raw)?)),
    }
}

/// Parses complete lines of the log at `path` and validates their record chain.
pub(crate) fn parse_log(path: &Path, raw: &[u8]) -> Result<Vec<StoredCheckpoint>, LedgerError> {
    let text = std::str::from_utf8(raw).map_err(|err| {
        LedgerError::Integrity(format!(
            "checkpoint sidecar '{}' contains invalid UTF-8: {err}",
            path.display()
        ))
    })?;
    parse_and_validate_sidecar_text(path, text)
}

/// The one record that `bytes` hold as a complete line whose hash is right.
pub(crate) fn parse_record_line(bytes: &[u8]) -> Option<StoredCheckpoint> {
    let line = bytes.strip_suffix(b"\n")?;
    if line.contains(&b'\n') {
        return None;
    }
    let record: StoredCheckpoint = serde_json::from_slice(line).ok()?;
    validate_proof_shape(&record.checkpoint, &record.proof).ok()?;
    (record.record_hash == hash_of(&record)).then_some(record)
}

fn hash_of(record: &StoredCheckpoint) -> String {
    StoredCheckpoint::compute_record_hash(
        record.seq,
        record.prev_record_hash.as_deref(),
        &record.checkpoint,
        &record.proof,
    )
}

/// The line that publishes `record`.
pub(crate) fn record_line(record: &StoredCheckpoint) -> Result<Vec<u8>, LedgerError> {
    let mut line = serde_json::to_vec(record)?;
    line.push(b'\n');
    Ok(line)
}

fn parse_and_validate_sidecar_text(
    path: &Path,
    raw: &str,
) -> Result<Vec<StoredCheckpoint>, LedgerError> {
    if !raw.ends_with('\n') {
        return Err(LedgerError::Integrity(format!(
            "checkpoint sidecar '{}' missing trailing newline (possible partial write or truncation)",
            path.display()
        )));
    }

    let mut records = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if line.is_empty() {
            return Err(LedgerError::Integrity(format!(
                "checkpoint sidecar '{}' contains empty line at line {}",
                path.display(),
                idx + 1
            )));
        }
        let record: StoredCheckpoint = serde_json::from_str(line).map_err(|err| {
            LedgerError::Integrity(format!(
                "checkpoint sidecar '{}' line {} invalid JSON: {err}",
                path.display(),
                idx + 1
            ))
        })?;
        records.push(record);
    }

    validate_stored_checkpoint_chain(&records)?;
    Ok(records)
}

/// Opens an existing log for append, so that one that cannot be written refuses before a commit.
/// Creates nothing.
pub(crate) fn open_log_for_append(path: &Path) -> Result<Option<fs::File>, LedgerError> {
    match fs::symlink_metadata(path) {
        Ok(_) => create_log(path).map(Some),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(classify_sidecar_open_error(path, "stat", &err)),
    }
}

/// Opens the log for append and creates it owner-only where there is none.
pub(crate) fn create_log(path: &Path) -> Result<fs::File, LedgerError> {
    reject_symlink_without_o_nofollow(path)?;
    let file = open_no_follow_append_0600(path)
        .map_err(|err| classify_sidecar_open_error(path, "open for append", &err))?;
    let _ = ensure_regular_sidecar_file(&file, path)?;
    Ok(file)
}

pub(crate) fn sync_log(file: &fs::File, path: &Path) -> Result<(), LedgerError> {
    #[cfg(test)]
    faults::check(Step::LogSync)?;
    file.sync_all().map_err(|err| {
        LedgerError::Storage(format!(
            "failed to sync checkpoint sidecar '{}': {err}",
            path.display()
        ))
    })
}

/// The one constructor of a checkpoint. It binds the ledger tip wherever the ledger has one.
pub(crate) fn build_checkpoint_from_hashes(
    chain_hashes: &LedgerChainHashes,
    timestamp: i64,
) -> Result<LedgerCheckpoint, LedgerError> {
    let receipt_seq = u64::try_from(chain_hashes.receipt_hashes.len())
        .map_err(|_| LedgerError::Integrity("receipt_seq overflow".to_string()))?;
    let receipt_hash = chain_hashes
        .receipt_hashes
        .last()
        .copied()
        .unwrap_or(EMPTY_RECEIPT_TIP_HASH);
    let revocation_seq = u64::try_from(chain_hashes.revocation_hashes.len())
        .map_err(|_| LedgerError::Integrity("revocation_seq overflow".to_string()))?;
    let revocation_tip_hash = chain_hashes.revocation_hashes.last().copied();
    let ledger_tip_hash = match &chain_hashes.v2 {
        None => None,
        Some(v2) => Some(v2.tip_at(receipt_seq).ok_or_else(|| {
            LedgerError::Integrity(format!("no ledger entry hash at receipt_seq {receipt_seq}"))
        })?),
    };
    Ok(LedgerCheckpoint {
        receipt_seq,
        receipt_hash,
        revocation_seq,
        revocation_tip_hash,
        timestamp,
        ledger_tip_hash,
    })
}

pub(crate) fn verify_checkpoint_matches_chain(
    seq: u64,
    cp: &LedgerCheckpoint,
    chain_hashes: &LedgerChainHashes,
) -> Result<(), LedgerError> {
    let local_receipts = u64::try_from(chain_hashes.receipt_hashes.len())
        .map_err(|_| LedgerError::Integrity("local receipt count overflow".to_string()))?;
    if local_receipts < cp.receipt_seq {
        return Err(LedgerError::Integrity(format!(
            "checkpoint seq {seq}: ledger rollback or truncation detected (anchored receipt_seq {}, local receipt count {local_receipts})",
            cp.receipt_seq
        )));
    }
    if cp.receipt_seq > 0 {
        let idx = usize::try_from(cp.receipt_seq - 1)
            .map_err(|_| LedgerError::Integrity("receipt_seq index overflow".to_string()))?;
        let actual = chain_hashes.receipt_hashes[idx];
        if actual != cp.receipt_hash {
            return Err(LedgerError::Integrity(format!(
                "checkpoint seq {seq}: receipt hash mismatch at receipt_seq {} (anchored {}, local {})",
                cp.receipt_seq,
                encode_lower_hex(&cp.receipt_hash),
                encode_lower_hex(&actual)
            )));
        }
    }

    let local_revocations = u64::try_from(chain_hashes.revocation_hashes.len())
        .map_err(|_| LedgerError::Integrity("local revocation count overflow".to_string()))?;
    if local_revocations < cp.revocation_seq {
        return Err(LedgerError::Integrity(format!(
            "checkpoint seq {seq}: revocation rollback or truncation detected (anchored revocation_seq {}, local revocation count {local_revocations})",
            cp.revocation_seq
        )));
    }
    if let Some(expected_rev) = cp.revocation_tip_hash {
        let idx = usize::try_from(cp.revocation_seq - 1)
            .map_err(|_| LedgerError::Integrity("revocation_seq index overflow".to_string()))?;
        let actual = chain_hashes.revocation_hashes[idx];
        if actual != expected_rev {
            return Err(LedgerError::Integrity(format!(
                "checkpoint seq {seq}: revocation tip hash mismatch at revocation_seq {} (anchored {}, local {})",
                cp.revocation_seq,
                encode_lower_hex(&expected_rev),
                encode_lower_hex(&actual)
            )));
        }
    }
    verify_ledger_tip(seq, cp, chain_hashes)
}

/// A checkpoint without a ledger tip covers v1 records only, and one with it needs a v2 ledger.
fn verify_ledger_tip(
    seq: u64,
    cp: &LedgerCheckpoint,
    chain_hashes: &LedgerChainHashes,
) -> Result<(), LedgerError> {
    let position = cp.receipt_seq;
    match (cp.ledger_tip_hash, &chain_hashes.v2) {
        (None, None) => Ok(()),
        (Some(_), None) => Err(LedgerError::Integrity(format!(
            "checkpoint seq {seq}: ledger_tip_hash on a v1 ledger"
        ))),
        (None, Some(v2)) if position <= v2.v1_count => Ok(()),
        (None, Some(v2)) => Err(LedgerError::Integrity(format!(
            "checkpoint seq {seq}: missing ledger_tip_hash at receipt_seq {position} after the last v1 record {}",
            v2.v1_count
        ))),
        (Some(anchored), Some(v2)) => match v2.tip_at(position) {
            Some(local) if local == anchored => Ok(()),
            Some(local) => Err(LedgerError::Integrity(format!(
                "checkpoint seq {seq}: ledger tip hash mismatch at receipt_seq {position} (anchored {}, local {})",
                encode_lower_hex(&anchored),
                encode_lower_hex(&local)
            ))),
            None => Err(LedgerError::Integrity(format!(
                "checkpoint seq {seq}: ledger_tip_hash at receipt_seq {position} before the last v1 record {}",
                v2.v1_count
            ))),
        },
    }
}

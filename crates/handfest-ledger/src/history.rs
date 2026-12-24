//! Reading of the recorded decisions in global order, the coverage boundary and the three
//! domain-separated ledger hashes.

use std::collections::BTreeMap;
use std::fmt;

use handfest_core::ast::{Decimal, KeyId, MandateId};
use handfest_core::gate::DecisionReceipt;
use handfest_core::receipt::{
    ReceiptCursor, ReceiptError, ReceiptInput, ReceiptV2, VerdictV2, VerifiedReceipt,
    VerifiedVerdict,
};
use handfest_core::Verdict;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};

use crate::codec::{
    col_i64, col_opt_i64, col_opt_text, col_text, format_resource, parse_chain_ids_json,
    parse_optional_mandate_id, parse_verdict,
};
use crate::schema::LedgerLayout;
use crate::LedgerError;

const ENTRY_HASH_PREFIX: &[u8] = b"HANDFEST-LEDGER-ENTRY-v1\0";
const OPERATION_ENTRY_HASH_PREFIX: &[u8] = b"HANDFEST-LEDGER-OPERATION-ENTRY-v1\0";
const BOUNDARY_HASH_PREFIX: &[u8] = b"HANDFEST-LEDGER-BOUNDARY-v1\0";

/// One verified decision of the ledger with the reason text that its caller received.
///
/// The ledger yields it only after the receipt cursor has verified the receipt's hash and link, so
/// it offers no hash check of its own.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordedDecision {
    receipt: VerifiedReceipt,
    reason: Option<String>,
}

impl RecordedDecision {
    /// The verified v1 or v2 receipt. A v1 receipt reports its evidence and charges as unavailable.
    #[must_use]
    pub const fn receipt(&self) -> &VerifiedReceipt {
        &self.receipt
    }

    /// The reason of a denial. Absent on a permit.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub(crate) fn is_permit(&self) -> bool {
        match self.receipt.verdict() {
            VerifiedVerdict::V1(verdict) => *verdict == Verdict::Permit,
            VerifiedVerdict::V2(verdict) => verdict == VerdictV2::Permit,
        }
    }
}

impl fmt::Debug for RecordedDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedDecision")
            .field("receipt", &self.receipt)
            .field("has_reason", &self.reason.is_some())
            .finish()
    }
}

pub(crate) type SumKey = (MandateId, String, String);

/// What a ledger carried from its v1 history when it became v2. The default is that of a ledger
/// without any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Boundary {
    pub(crate) v1_count: u64,
    pub(crate) v1_tip: Option<MandateId>,
    pub(crate) calls: BTreeMap<MandateId, u64>,
    pub(crate) sums: BTreeMap<SumKey, Decimal>,
}

impl Boundary {
    /// The hash that the first v2 entry links to. Both maps are ordered by the bytes of their keys.
    pub(crate) fn hash(&self) -> MandateId {
        let mut buf = BOUNDARY_HASH_PREFIX.to_vec();
        push_u64(&mut buf, self.v1_count);
        match self.v1_tip {
            None => buf.push(0),
            Some(tip) => {
                buf.push(1);
                buf.extend_from_slice(tip.as_bytes());
            }
        }
        push_len(&mut buf, self.calls.len());
        for (mandate_id, calls) in &self.calls {
            buf.extend_from_slice(mandate_id.as_bytes());
            push_u64(&mut buf, *calls);
        }
        push_len(&mut buf, self.sums.len());
        for ((mandate_id, unit, field), total) in &self.sums {
            buf.extend_from_slice(mandate_id.as_bytes());
            push_text(&mut buf, unit);
            push_text(&mut buf, field);
            push_text(&mut buf, &total.to_string());
        }
        MandateId::sha256(&buf)
    }
}

/// The hash that commits a v2 record without an identity, its reason text and everything before it.
pub(crate) fn entry_hash(
    previous: MandateId,
    receipt_hash: MandateId,
    detail: Option<&str>,
) -> MandateId {
    MandateId::sha256(&entry_parts(
        ENTRY_HASH_PREFIX,
        previous,
        receipt_hash,
        detail,
    ))
}

/// What the ledger keeps of the operation identity of one decision and of the request behind it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdentityRecord {
    pub(crate) identity_digest: [u8; 32],
    pub(crate) commitment: [u8; 32],
}

/// The hash of an entry whose decision has an operation identity. It commits the identity record
/// beside everything that [`entry_hash`] commits.
pub(crate) fn operation_entry_hash(
    previous: MandateId,
    receipt_hash: MandateId,
    detail: Option<&str>,
    identity: &IdentityRecord,
) -> MandateId {
    let mut buf = entry_parts(OPERATION_ENTRY_HASH_PREFIX, previous, receipt_hash, detail);
    buf.extend_from_slice(&identity.identity_digest);
    buf.extend_from_slice(&identity.commitment);
    MandateId::sha256(&buf)
}

fn entry_parts(
    prefix: &[u8],
    previous: MandateId,
    receipt_hash: MandateId,
    detail: Option<&str>,
) -> Vec<u8> {
    let mut buf = prefix.to_vec();
    buf.extend_from_slice(previous.as_bytes());
    buf.extend_from_slice(receipt_hash.as_bytes());
    match detail {
        None => buf.push(0),
        Some(text) => {
            buf.push(1);
            push_text(&mut buf, text);
        }
    }
    buf
}

fn push_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn push_len(buf: &mut Vec<u8>, len: usize) {
    push_u64(buf, u64::try_from(len).expect("length fits in u64"));
}

fn push_text(buf: &mut Vec<u8>, text: &str) {
    push_len(buf, text.len());
    buf.extend_from_slice(text.as_bytes());
}

/// Writes the boundary and its carried rows into the empty tables of a new v2 layout.
pub(crate) fn insert_boundary(
    tx: &Transaction<'_>,
    boundary: &Boundary,
) -> Result<(), LedgerError> {
    let count = i64::try_from(boundary.v1_count)
        .map_err(|_| LedgerError::Integrity("v1 record count overflow".to_string()))?;
    tx.execute(
        "INSERT INTO coverage_boundary (id, v1_count, v1_tip_hash, boundary_hash)
         VALUES (1, ?1, ?2, ?3)",
        params![
            count,
            boundary.v1_tip.map(|tip| tip.to_string()),
            boundary.hash().to_string()
        ],
    )?;
    let mut calls = tx.prepare("INSERT INTO carried_calls (mandate_id, calls) VALUES (?1, ?2)")?;
    for (mandate_id, count) in &boundary.calls {
        let count = i64::try_from(*count)
            .map_err(|_| LedgerError::Integrity(format!("call count overflow for {mandate_id}")))?;
        calls.execute(params![mandate_id.to_string(), count])?;
    }
    let mut sums = tx.prepare(
        "INSERT INTO carried_sums (mandate_id, unit, field, total) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for ((mandate_id, unit, field), total) in &boundary.sums {
        sums.execute(params![
            mandate_id.to_string(),
            unit,
            field,
            total.to_string()
        ])?;
    }
    Ok(())
}

/// The stored row of `coverage_boundary`, before anything is compared with it.
pub(crate) struct BoundaryRow {
    pub(crate) v1_count: u64,
    pub(crate) v1_tip: Option<MandateId>,
    pub(crate) boundary_hash: MandateId,
}

pub(crate) fn load_boundary_row(conn: &Connection) -> Result<BoundaryRow, LedgerError> {
    let mut stmt =
        conn.prepare("SELECT v1_count, v1_tip_hash, boundary_hash FROM coverage_boundary")?;
    let mut rows = stmt.query([])?;
    let Some(row) = rows.next()? else {
        return Err(LedgerError::Integrity(
            "missing coverage_boundary row".to_string(),
        ));
    };
    let count = col_i64(row, 0, "coverage_boundary.v1_count")?;
    let tip = col_opt_text(row, 1, "coverage_boundary.v1_tip_hash")?;
    let hash = col_text(row, 2, "coverage_boundary.boundary_hash")?;
    let parse = |raw: &str| {
        MandateId::parse(raw)
            .map_err(|err| LedgerError::Integrity(format!("invalid coverage_boundary hash: {err}")))
    };
    Ok(BoundaryRow {
        v1_count: position(count)?,
        v1_tip: tip.as_deref().map(parse).transpose()?,
        boundary_hash: parse(&hash)?,
    })
}

/// The hashes that the next record links to: the receipt chain tip and the ledger entry tip.
pub(crate) struct LedgerTip {
    pub(crate) receipt_hash: Option<MandateId>,
    pub(crate) entry_hash: MandateId,
}

/// Reads the tip of a v2 ledger from its last record or, before the first one, its boundary.
pub(crate) fn load_tip(conn: &Connection) -> Result<LedgerTip, LedgerError> {
    let last = conn
        .query_row(
            "SELECT frame, entry_hash FROM receipts_v2 ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    let Some((frame, entry)) = last else {
        let boundary = load_boundary_row(conn)?;
        return Ok(LedgerTip {
            receipt_hash: boundary.v1_tip,
            entry_hash: boundary.boundary_hash,
        });
    };
    let receipt = ReceiptV2::decode(&frame)
        .map_err(|err| LedgerError::Integrity(format!("corrupt latest receipt frame: {err}")))?;
    Ok(LedgerTip {
        receipt_hash: Some(receipt.receipt_hash()),
        entry_hash: MandateId::parse(&entry)
            .map_err(|err| LedgerError::Integrity(format!("corrupt latest entry_hash: {err}")))?,
    })
}

/// What a complete scan of the receipt tables established.
pub(crate) struct HistoryTips {
    pub(crate) v1_count: i64,
    pub(crate) v1_tip: Option<MandateId>,
    pub(crate) v2_count: i64,
    /// The entry hash of every v2 record, in order.
    pub(crate) entry_hashes: Vec<[u8; 32]>,
    /// The number of v2 records with an operation identity.
    pub(crate) identified: usize,
}

/// Receives each verified decision with its global position.
type Visit<'a> = dyn FnMut(u64, RecordedDecision) -> Result<(), LedgerError> + 'a;

/// Reads v1 rows and then v2 frames in global order through one receipt cursor.
///
/// `entry_root` is the boundary hash of a v2 layout, which the first v2 entry links to.
pub(crate) fn scan_history(
    conn: &Connection,
    layout: LedgerLayout,
    entry_root: Option<MandateId>,
    visit: &mut Visit<'_>,
) -> Result<HistoryTips, LedgerError> {
    let mut cursor = ReceiptCursor::new();
    let v1_table = match layout {
        LedgerLayout::V2 | LedgerLayout::V2Operations => "receipts_v1",
        LedgerLayout::Empty | LedgerLayout::PreRevocation | LedgerLayout::V1 => "receipts",
    };
    let v1_count = scan_v1_rows(conn, v1_table, &mut cursor, visit)?;
    let v1_tip = cursor.last_hash();
    let mut tips = HistoryTips {
        v1_count,
        v1_tip,
        v2_count: 0,
        entry_hashes: Vec::new(),
        identified: 0,
    };
    if let Some(root) = entry_root {
        scan_v2_frames(conn, layout, root, &mut cursor, &mut tips, visit)?;
    }
    Ok(tips)
}

fn position(seq: i64) -> Result<u64, LedgerError> {
    u64::try_from(seq)
        .map_err(|_| LedgerError::Integrity(format!("receipt position {seq} is negative")))
}

fn require_next_seq(expected: i64, seq: i64) -> Result<(), LedgerError> {
    if seq == expected {
        return Ok(());
    }
    Err(LedgerError::Integrity(format!(
        "non-contiguous receipt seq: expected {expected}, got {seq}"
    )))
}

fn scan_v1_rows(
    conn: &Connection,
    table: &str,
    cursor: &mut ReceiptCursor,
    visit: &mut Visit<'_>,
) -> Result<i64, LedgerError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT seq, prev_receipt_hash, receipt_hash, chain_ids_json, actor_key,
                action, resource_kind, resource_id, timestamp, verdict, deny_reason
         FROM {table}
         ORDER BY seq ASC"
    ))?;
    let mut rows = stmt.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        let seq = col_i64(row, 0, "receipts.seq")?;
        require_next_seq(count + 1, seq)?;
        let stored = reconstruct_receipt(row, seq, cursor.last_hash())?;
        let receipt = cursor
            .append(ReceiptInput::V1(&stored))
            .map_err(|err| v1_receipt_error(seq, &stored, err))?;
        let reason = match stored.verdict {
            Verdict::Permit => None,
            Verdict::Deny { reason } => Some(reason),
        };
        visit(position(seq)?, RecordedDecision { receipt, reason })?;
        count = seq;
    }
    Ok(count)
}

fn v1_receipt_error(seq: i64, receipt: &DecisionReceipt, err: ReceiptError) -> LedgerError {
    LedgerError::Integrity(if !receipt.verify_hash() {
        format!(
            "seq {seq}: receipt_hash mismatch (stored {}, computed {})",
            receipt.receipt_hash,
            receipt.compute_hash()
        )
    } else if err == ReceiptError::EmptyPermitChain {
        format!("seq {seq}: permit receipt must have non-empty chain_ids")
    } else {
        format!("seq {seq}: {err}")
    })
}

/// Reads the v2 records and, on the upgraded layout, the identity row that each one may have.
fn scan_v2_frames(
    conn: &Connection,
    layout: LedgerLayout,
    root: MandateId,
    cursor: &mut ReceiptCursor,
    tips: &mut HistoryTips,
    visit: &mut Visit<'_>,
) -> Result<(), LedgerError> {
    let identified = layout == LedgerLayout::V2Operations;
    let mut stmt = conn.prepare(if identified {
        "SELECT seq, frame, detail, entry_hash, entry_seq, actor_key, identity_digest, commitment
         FROM receipts_v2 LEFT JOIN operations ON entry_seq = seq ORDER BY seq ASC"
    } else {
        "SELECT seq, frame, detail, entry_hash FROM receipts_v2 ORDER BY seq ASC"
    })?;
    let mut rows = stmt.query([])?;
    let mut previous = root;
    while let Some(row) = rows.next()? {
        let table_seq = col_i64(row, 0, "receipts_v2.seq")?;
        require_next_seq(tips.v2_count + 1, table_seq)?;
        let seq = tips.v1_count + table_seq;
        let frame: Vec<u8> = row.get(1).map_err(|err| {
            LedgerError::Integrity(format!("invalid BLOB value in receipts_v2.frame: {err}"))
        })?;
        let reason = col_opt_text(row, 2, "receipts_v2.detail")?;
        let stored = col_text(row, 3, "receipts_v2.entry_hash")?;

        let receipt = cursor
            .append(ReceiptInput::V2(&frame))
            .map_err(|err| LedgerError::Integrity(format!("seq {seq}: {err}")))?;
        let identity = if identified {
            read_identity(row, seq, receipt.actor_key())?
        } else {
            None
        };
        let (receipt_hash, detail) = (receipt.receipt_hash(), reason.as_deref());
        let computed = match &identity {
            None => entry_hash(previous, receipt_hash, detail),
            Some(identity) => operation_entry_hash(previous, receipt_hash, detail, identity),
        };
        if stored != computed.to_string() {
            return Err(LedgerError::Integrity(format!(
                "seq {seq}: entry_hash mismatch (stored {stored}, computed {computed})"
            )));
        }
        let decision = RecordedDecision { receipt, reason };
        require_reason_on_denials_only(seq, &decision)?;
        visit(position(seq)?, decision)?;
        tips.entry_hashes.push(*computed.as_bytes());
        tips.identified += usize::from(identity.is_some());
        previous = computed;
        tips.v2_count = table_seq;
    }
    Ok(())
}

/// Reads the joined columns of `operations` beside record `seq`, whose receipt names `actor`.
fn read_identity(
    row: &Row<'_>,
    seq: i64,
    actor: &KeyId,
) -> Result<Option<IdentityRecord>, LedgerError> {
    if col_opt_i64(row, 4, "operations.entry_seq")?.is_none() {
        return Ok(None);
    }
    let stored = col_text(row, 5, "operations.actor_key")?;
    if stored != actor.to_string() {
        return Err(LedgerError::Integrity(format!(
            "seq {seq}: operation identity of another actor than the receipt's"
        )));
    }
    let digest = |at: usize, label: &str| {
        row.get::<_, [u8; 32]>(at).map_err(|err| {
            LedgerError::Integrity(format!("seq {seq}: invalid operations.{label}: {err}"))
        })
    };
    Ok(Some(IdentityRecord {
        identity_digest: digest(6, "identity_digest")?,
        commitment: digest(7, "commitment")?,
    }))
}

/// A check of its own, since every hash also fits a record whose reason was added or dropped before
/// the hashes were computed again.
fn require_reason_on_denials_only(
    seq: i64,
    decision: &RecordedDecision,
) -> Result<(), LedgerError> {
    match (decision.is_permit(), decision.reason.is_some()) {
        (true, false) | (false, true) => Ok(()),
        (true, true) => Err(LedgerError::Integrity(format!(
            "seq {seq}: permit record unexpectedly contains a reason"
        ))),
        (false, false) => Err(LedgerError::Integrity(format!(
            "seq {seq}: denial record is missing its reason"
        ))),
    }
}

fn reconstruct_receipt(
    row: &Row<'_>,
    seq: i64,
    expected_prev: Option<MandateId>,
) -> Result<DecisionReceipt, LedgerError> {
    let prev_raw = col_opt_text(row, 1, "receipts.prev_receipt_hash")?;
    let hash_raw = col_text(row, 2, "receipts.receipt_hash")?;
    let chain_ids_json = col_text(row, 3, "receipts.chain_ids_json")?;
    let actor_key_raw = col_text(row, 4, "receipts.actor_key")?;
    let action = col_text(row, 5, "receipts.action")?;
    let resource_kind = col_text(row, 6, "receipts.resource_kind")?;
    let resource_id = col_text(row, 7, "receipts.resource_id")?;
    let timestamp = col_i64(row, 8, "receipts.timestamp")?;
    let verdict_raw = col_text(row, 9, "receipts.verdict")?;
    let deny_reason = col_opt_text(row, 10, "receipts.deny_reason")?;

    let prev_receipt_hash = parse_optional_mandate_id(seq, "prev_receipt_hash", prev_raw)?;
    if prev_receipt_hash != expected_prev {
        return Err(LedgerError::Integrity(format!(
            "seq {seq}: broken prev_receipt_hash link (expected {expected_prev:?}, got {prev_receipt_hash:?})"
        )));
    }

    let receipt_hash = MandateId::parse(&hash_raw)
        .map_err(|err| LedgerError::Integrity(format!("seq {seq}: invalid receipt_hash: {err}")))?;
    let chain_ids = parse_chain_ids_json(seq, &chain_ids_json)?;
    let actor_key = KeyId::parse(&actor_key_raw)
        .map_err(|err| LedgerError::Integrity(format!("seq {seq}: invalid actor_key: {err}")))?;
    let verdict = parse_verdict(seq, &verdict_raw, deny_reason)?;

    Ok(DecisionReceipt {
        chain_ids,
        actor_key,
        action,
        resource: format_resource(&resource_kind, &resource_id),
        timestamp,
        verdict,
        receipt_hash,
        prev_receipt_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> MandateId {
        MandateId([byte; 32])
    }

    #[test]
    fn entry_hash_binds_the_link_the_receipt_and_the_exact_reason() {
        let mut expected = b"HANDFEST-LEDGER-ENTRY-v1\0".to_vec();
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[2; 32]);
        let mut without = expected.clone();
        without.push(0);
        let hash = |reason| entry_hash(id(1), id(2), reason);
        assert_eq!(hash(None), MandateId::sha256(&without));
        expected.push(1);
        expected.extend_from_slice(&3u64.to_be_bytes());
        expected.extend_from_slice("né".as_bytes());
        assert_eq!(hash(Some("né")), MandateId::sha256(&expected));
        assert_ne!(hash(None), hash(Some("")));
    }

    /// The identity record follows everything that the plain hash commits, under a prefix of its own.
    #[test]
    fn hf207_operation_entry_hash_binds_the_identity_record_too() {
        let mut plain = b"HANDFEST-LEDGER-OPERATION-ENTRY-v1\0".to_vec();
        plain.extend_from_slice(&[1; 32]);
        plain.extend_from_slice(&[2; 32]);
        let mut permit = plain.clone();
        permit.push(0);
        let mut denial = plain;
        denial.push(1);
        denial.extend_from_slice(&3u64.to_be_bytes());
        denial.extend_from_slice("né".as_bytes());
        let identity = IdentityRecord {
            identity_digest: [3; 32],
            commitment: [4; 32],
        };
        for (reason, mut expected) in [(None, permit), (Some("né"), denial)] {
            expected.extend_from_slice(&[3; 32]);
            expected.extend_from_slice(&[4; 32]);
            let hash = operation_entry_hash(id(1), id(2), reason, &identity);
            assert_eq!(hash, MandateId::sha256(&expected));
            assert_ne!(hash, entry_hash(id(1), id(2), reason));
        }
        assert_eq!(
            operation_entry_hash(id(1), id(2), None, &identity).to_string(),
            "sha256:9d3090ff90fea2704563486a661d5fb68efe6b31e160107877b1d20e466fe2f5"
        );
    }

    #[test]
    fn boundary_hash_is_canonical_over_every_carried_row() {
        let mut expected = b"HANDFEST-LEDGER-BOUNDARY-v1\0".to_vec();
        expected.extend_from_slice(&7u64.to_be_bytes());
        expected.push(1);
        expected.extend_from_slice(&[9; 32]);
        expected.extend_from_slice(&2u64.to_be_bytes());
        for (mandate, calls) in [(1u8, 4u64), (2, 5)] {
            expected.extend_from_slice(&[mandate; 32]);
            expected.extend_from_slice(&calls.to_be_bytes());
        }
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&[1; 32]);
        for text in ["USD", "resource.amount", "1.5"] {
            expected.extend_from_slice(&(text.len() as u64).to_be_bytes());
            expected.extend_from_slice(text.as_bytes());
        }
        let sum_key = (id(1), "USD".to_string(), "resource.amount".to_string());
        let boundary = Boundary {
            v1_count: 7,
            v1_tip: Some(id(9)),
            calls: BTreeMap::from([(id(2), 5), (id(1), 4)]),
            sums: BTreeMap::from([(sum_key, Decimal::parse("1.5").unwrap())]),
        };
        assert_eq!(boundary.hash(), MandateId::sha256(&expected));

        let mut empty = b"HANDFEST-LEDGER-BOUNDARY-v1\0".to_vec();
        empty.extend_from_slice(&[0; 25]);
        assert_eq!(Boundary::default().hash(), MandateId::sha256(&empty));
    }
}

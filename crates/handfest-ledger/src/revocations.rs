//! Tamper-evident hash-chained SQLite persistence and integrity verification for revocations.

use handfest_core::ast::{KeyId, MandateId};
use handfest_core::envelope::{self, RawEnvelopeFields};
use handfest_core::evidence::{
    check_revocation_binding, CheckedRevocationEnvelopeView, EnvelopeProofView,
    EvidenceBindingError,
};
use handfest_core::gate::{RevocationProofError, VerifiedAnchorProof, VerifiedRevocation};
use handfest_core::revocation::{
    parse_canonical_revocation, render_canonical_revocation, validate_verified_revocation,
    RevocationId, RevocationSnapshot,
};
use handfest_core::revocation_auth::{RevocationAuthError, RevocationAuthenticator};
use handfest_core::{ActorKind, AssuranceLevel};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};

use crate::codec::{col_i64, col_opt_text, col_text, parse_optional_mandate_id};
use crate::reconcile::verify_sqlite_sequence_hwm;
use crate::schema::LedgerLayout;
use crate::LedgerError;

const REVOCATION_ENTRY_HASH_PREFIX: &[u8] = b"HANDFEST-REVOCATION-ENTRY-v1\0";

/// Complete revocation envelope record persisted in a [`crate::ReceiptLedger`].
///
/// Structural: the row was well formed, canonical and correctly hash-chained when it was read.
/// Reading it did not verify `signature_hex`, so `verified` carries no evidence attachment and
/// must not enforce anything until a [`crate::RevocationAuthenticator`] accepts the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRevocation {
    pub revocation_id: RevocationId,
    pub verified: VerifiedRevocation,
    pub signature_hex: String,
}

impl StoredRevocation {
    /// Rebuilds the signed envelope fields of this record and passes them, with the signature
    /// text, to `f`. This is the one place that turns a stored record back into signed fields.
    pub fn with_envelope_fields<R>(&self, f: impl FnOnce(RawEnvelopeFields<'_>, &str) -> R) -> R {
        let canonical_words = render_canonical_revocation(&self.verified.ast);
        let proof = &self.verified.proof;
        let signer_key = proof.signer_key.to_string();
        f(
            RawEnvelopeFields {
                anchor_id: &proof.anchor_id,
                assurance: format_assurance(proof.assurance),
                actor_kind: format_actor_kind(proof.actor_kind),
                signer_key: &signer_key,
                valid_from: proof.valid_from,
                valid_until: proof.valid_until,
                canonical_words: &canonical_words,
            },
            &self.signature_hex,
        )
    }
}

struct EntryHashInput<'a> {
    prev_entry_hash: Option<MandateId>,
    revocation_id: RevocationId,
    canonical_words: &'a str,
    anchor_id: &'a str,
    assurance: &'a str,
    actor_kind: &'a str,
    signer_key: &'a str,
    valid_from: i64,
    valid_until: i64,
    signature_hex: &'a str,
}

fn compute_revocation_entry_hash(input: &EntryHashInput<'_>) -> MandateId {
    let mut buf = Vec::with_capacity(
        REVOCATION_ENTRY_HASH_PREFIX.len()
            + 64
            + input.canonical_words.len()
            + input.anchor_id.len()
            + input.assurance.len()
            + input.actor_kind.len()
            + input.signer_key.len()
            + input.signature_hex.len(),
    );
    buf.extend_from_slice(REVOCATION_ENTRY_HASH_PREFIX);
    match input.prev_entry_hash {
        None => buf.push(0u8),
        Some(prev) => {
            buf.push(1u8);
            buf.extend_from_slice(prev.as_bytes());
        }
    }
    buf.extend_from_slice(input.revocation_id.as_bytes());
    push_len_prefixed_str(&mut buf, input.canonical_words);
    push_len_prefixed_str(&mut buf, input.anchor_id);
    push_len_prefixed_str(&mut buf, input.assurance);
    push_len_prefixed_str(&mut buf, input.actor_kind);
    push_len_prefixed_str(&mut buf, input.signer_key);
    buf.extend_from_slice(&input.valid_from.to_be_bytes());
    buf.extend_from_slice(&input.valid_until.to_be_bytes());
    push_len_prefixed_str(&mut buf, input.signature_hex);
    MandateId::sha256(&buf)
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, value: &str) {
    let len = u64::try_from(value.len()).expect("string byte length fits in u64");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

fn format_actor_kind(kind: ActorKind) -> &'static str {
    envelope::format_actor_kind(kind)
}

fn parse_actor_kind(raw: &str) -> Result<ActorKind, LedgerError> {
    envelope::parse_actor_kind(raw)
        .ok_or_else(|| LedgerError::Integrity(format!("unknown revocation actor_kind '{raw}'")))
}

fn format_assurance(level: AssuranceLevel) -> &'static str {
    envelope::format_assurance(level)
}

fn parse_assurance(raw: &str) -> Result<AssuranceLevel, LedgerError> {
    envelope::parse_assurance(raw)
        .ok_or_else(|| LedgerError::Integrity(format!("unknown revocation assurance '{raw}'")))
}

fn validate_signature_hex(raw: &str) -> Result<(), LedgerError> {
    envelope::validate_signature_hex(raw).map_err(|_| {
        LedgerError::Integrity(
            "invalid revocation signature_hex: expected non-empty even lowercase hex".to_string(),
        )
    })
}

/// Checks that evidence attached to `verified` binds the envelope of `canonical_words`,
/// `verified.proof` and `signature_hex`.
fn check_attached_evidence(
    verified: &VerifiedRevocation,
    canonical_words: &str,
    signature_hex: &str,
) -> Result<(), EvidenceBindingError> {
    let view = CheckedRevocationEnvelopeView::new(
        canonical_words,
        EnvelopeProofView::from_proof(&verified.proof),
        signature_hex,
    )?;
    check_revocation_binding(&view, verified)
}

fn invalid_proof_binding(seq: impl std::fmt::Display, err: &RevocationProofError) -> LedgerError {
    LedgerError::Integrity(format!(
        "revocation seq {seq}: invalid proof binding: {err}"
    ))
}

/// Persists a validated revocation into the hash-chained revocation table of a v2 ledger.
///
/// Idempotent when the exact same revocation envelope is already persisted; fails closed on any
/// conflicting envelope for the same [`RevocationId`] or invalid proof/hex metadata.
pub(crate) fn record_revocation_tx(
    tx: &Transaction<'_>,
    verified: &VerifiedRevocation,
    signature_hex: &str,
) -> Result<(RevocationId, Option<[u8; 32]>), LedgerError> {
    let table = LedgerLayout::V2.revocation_table();
    let revocation_id = validate_verified_revocation(verified)
        .map_err(|err| LedgerError::Integrity(format!("invalid revocation: {err}")))?;
    validate_signature_hex(signature_hex)?;

    let canonical_words = render_canonical_revocation(&verified.ast);
    if verified.has_evidence_attachment() {
        check_attached_evidence(verified, &canonical_words, signature_hex)
            .map_err(|_| LedgerError::RevocationEvidenceBindingMismatch)?;
    }
    let revocation_id_str = revocation_id.to_string();
    let assurance_str = format_assurance(verified.proof.assurance);
    let actor_kind_str = format_actor_kind(verified.proof.actor_kind);
    let signer_key_str = verified.proof.signer_key.to_string();

    if let Some(existing) = load_existing_revocation_by_id(tx, &revocation_id_str)? {
        let same_metadata = (
            &existing.0,
            &existing.1,
            &existing.2,
            &existing.3,
            &existing.4,
            existing.5,
            existing.6,
        ) == (
            &canonical_words,
            &verified.proof.anchor_id,
            &assurance_str.to_string(),
            &actor_kind_str.to_string(),
            &signer_key_str,
            verified.proof.valid_from,
            verified.proof.valid_until,
        );
        let same_signature = existing.7 == signature_hex
            || (verified.proof.signer_key.scheme() == "ssh-sk-p256"
                && same_ssh_sk_p256_up_to_s_negation(&existing.7, signature_hex));
        if same_metadata && same_signature {
            return Ok((revocation_id, None));
        }
        return Err(LedgerError::Integrity(format!(
            "revocation {revocation_id} already recorded with conflicting envelope metadata"
        )));
    }

    let existing_count: i64 =
        tx.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })?;
    verify_sqlite_sequence_hwm(tx, table, existing_count)?;
    let prev_entry_hash = load_latest_revocation_hash(tx)?;
    let entry_hash = compute_revocation_entry_hash(&EntryHashInput {
        prev_entry_hash,
        revocation_id,
        canonical_words: &canonical_words,
        anchor_id: &verified.proof.anchor_id,
        assurance: assurance_str,
        actor_kind: actor_kind_str,
        signer_key: &signer_key_str,
        valid_from: verified.proof.valid_from,
        valid_until: verified.proof.valid_until,
        signature_hex,
    });

    tx.execute(
        &format!(
            "INSERT INTO {table} (
                prev_entry_hash, entry_hash, revocation_id, canonical_words,
                anchor_id, assurance, actor_kind, signer_key,
                valid_from, valid_until, signature_hex
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            prev_entry_hash.map(|id| id.to_string()),
            entry_hash.to_string(),
            revocation_id_str,
            canonical_words,
            verified.proof.anchor_id,
            assurance_str,
            actor_kind_str,
            signer_key_str,
            verified.proof.valid_from,
            verified.proof.valid_until,
            signature_hex,
        ],
    )?;
    Ok((revocation_id, Some(*entry_hash.as_bytes())))
}

type ExistingEnvelopeTuple = (String, String, String, String, String, i64, i64, String);

/// NIST P-256 group order `n` in big-endian bytes.
const P256_ORDER_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Returns true iff `a_hex` and `b_hex` are canonical lowercase hex encodings of two
/// `sk-ecdsa-sha2-nistp256@openssh.com` `SSHSIG` blobs that match in every field except ECDSA `s`,
/// where `s_a + s_b == n` (high-S / low-S re-encoding of the same signature).
fn decode_lower_hex(raw: &str) -> Option<Vec<u8>> {
    envelope::validate_signature_hex(raw).ok()?;
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn same_ssh_sk_p256_up_to_s_negation(a_hex: &str, b_hex: &str) -> bool {
    let (Some(a_bytes), Some(b_bytes)) = (decode_lower_hex(a_hex), decode_lower_hex(b_hex)) else {
        return false;
    };
    let (Some(a), Some(b)) = (
        parse_ssh_sk_p256_sshsig(&a_bytes),
        parse_ssh_sk_p256_sshsig(&b_bytes),
    ) else {
        return false;
    };
    a.pubkey == b.pubkey
        && a.namespace == b.namespace
        && a.reserved == b.reserved
        && a.hash_alg == b.hash_alg
        && a.r == b.r
        && a.flags == b.flags
        && a.counter == b.counter
        && scalars_sum_to_p256_n(&a.s, &b.s)
}

struct ParsedSshSkP256Sig<'a> {
    pubkey: &'a [u8],
    namespace: &'a [u8],
    reserved: &'a [u8],
    hash_alg: &'a [u8],
    r: [u8; 32],
    s: [u8; 32],
    flags: u8,
    counter: u32,
}

fn read_ssh_bytes<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len_bytes: [u8; 4] = buf.get(..4)?.try_into().ok()?;
    let len = usize::try_from(u32::from_be_bytes(len_bytes)).ok()?;
    *buf = &buf[4..];
    let out = buf.get(..len)?;
    *buf = &buf[len..];
    Some(out)
}

fn decode_minimal_positive_mpint(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.is_empty() {
        return None;
    }
    let magnitude = if raw[0] == 0x00 {
        if raw.len() < 2 || (raw[1] & 0x80) == 0 {
            return None;
        }
        &raw[1..]
    } else {
        if (raw[0] & 0x80) != 0 {
            return None;
        }
        raw
    };
    if magnitude.is_empty() || magnitude.len() > 32 || magnitude.iter().all(|&b| b == 0) {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - magnitude.len()..].copy_from_slice(magnitude);
    Some(out)
}

fn parse_ssh_sk_p256_sshsig(mut buf: &[u8]) -> Option<ParsedSshSkP256Sig<'_>> {
    if buf.get(..6)? != b"SSHSIG" {
        return None;
    }
    buf = &buf[6..];
    let version = u32::from_be_bytes(buf.get(..4)?.try_into().ok()?);
    if version != 1 {
        return None;
    }
    buf = &buf[4..];
    let pubkey = read_ssh_bytes(&mut buf)?;
    let namespace = read_ssh_bytes(&mut buf)?;
    let reserved = read_ssh_bytes(&mut buf)?;
    let hash_alg = read_ssh_bytes(&mut buf)?;
    let mut sig_blob = read_ssh_bytes(&mut buf)?;
    if !buf.is_empty() {
        return None;
    }

    let sig_type = read_ssh_bytes(&mut sig_blob)?;
    if sig_type != b"sk-ecdsa-sha2-nistp256@openssh.com" {
        return None;
    }
    let mut inner_sig = read_ssh_bytes(&mut sig_blob)?;
    let flags = *sig_blob.first()?;
    let counter = u32::from_be_bytes(sig_blob.get(1..5)?.try_into().ok()?);
    if sig_blob.len() != 5 {
        return None;
    }

    let r = decode_minimal_positive_mpint(read_ssh_bytes(&mut inner_sig)?)?;
    let s = decode_minimal_positive_mpint(read_ssh_bytes(&mut inner_sig)?)?;
    if !inner_sig.is_empty() {
        return None;
    }

    Some(ParsedSshSkP256Sig {
        pubkey,
        namespace,
        reserved,
        hash_alg,
        r,
        s,
        flags,
        counter,
    })
}

fn scalars_sum_to_p256_n(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut carry = 0u16;
    let mut sum = [0u8; 32];
    for i in (0..32).rev() {
        let total = u16::from(a[i]) + u16::from(b[i]) + carry;
        sum[i] = (total & 0xff) as u8;
        carry = total >> 8;
    }
    carry == 0 && sum == P256_ORDER_N
}

fn load_existing_revocation_by_id(
    tx: &Transaction<'_>,
    revocation_id_str: &str,
) -> Result<Option<ExistingEnvelopeTuple>, LedgerError> {
    let mut stmt = tx.prepare(&format!(
        "SELECT canonical_words, anchor_id, assurance, actor_kind,
                signer_key, valid_from, valid_until, signature_hex
         FROM {}
         WHERE revocation_id = ?1",
        LedgerLayout::V2.revocation_table()
    ))?;
    let mut rows = stmt.query(params![revocation_id_str])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    Ok(Some((
        col_text(row, 0, "revocations.canonical_words")?,
        col_text(row, 1, "revocations.anchor_id")?,
        col_text(row, 2, "revocations.assurance")?,
        col_text(row, 3, "revocations.actor_kind")?,
        col_text(row, 4, "revocations.signer_key")?,
        col_i64(row, 5, "revocations.valid_from")?,
        col_i64(row, 6, "revocations.valid_until")?,
        col_text(row, 7, "revocations.signature_hex")?,
    )))
}

fn load_latest_revocation_hash(tx: &Transaction<'_>) -> Result<Option<MandateId>, LedgerError> {
    let raw: Option<String> = tx
        .query_row(
            &format!(
                "SELECT entry_hash FROM {} ORDER BY seq DESC LIMIT 1",
                LedgerLayout::V2.revocation_table()
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    match raw {
        None => Ok(None),
        Some(s) => MandateId::parse(&s).map(Some).map_err(|err| {
            LedgerError::Integrity(format!("corrupt latest revocation entry_hash: {err}"))
        }),
    }
}

/// Loads every stored revocation of `layout` inside `tx`, authenticates each one with
/// `authenticator` and returns the snapshot that the same transaction decides on.
///
/// It reads through [`load_authenticated_records`].
pub(crate) fn load_authenticated_revocations<A: RevocationAuthenticator>(
    tx: &Transaction<'_>,
    layout: LedgerLayout,
    authenticator: &A,
) -> Result<RevocationSnapshot, LedgerError> {
    load_authenticated_records(tx, layout, authenticator).map(|(snapshot, _)| snapshot)
}

/// [`load_authenticated_revocations`] with the records that it authenticated, in ledger order.
///
/// This is the only ledger function that builds a [`RevocationSnapshot`] from stored rows. All
/// rows pass their structural checks before the first is authenticated.
pub(crate) fn load_authenticated_records<A: RevocationAuthenticator>(
    tx: &Transaction<'_>,
    layout: LedgerLayout,
    authenticator: &A,
) -> Result<(RevocationSnapshot, Vec<StoredRevocation>), LedgerError> {
    let stored = verify_and_load_revocations(tx, layout)?.stored;
    let mut snapshot = RevocationSnapshot::new();
    for (seq, authenticated) in (1u64..).zip(authenticate_records(&stored, authenticator)?) {
        snapshot
            .insert(authenticated)
            .map_err(|err| invalid_proof_binding(seq, &err))?;
    }
    Ok((snapshot, stored))
}

/// Authenticates `stored`, a complete structural read, in sequence. The first record that fails
/// ends the operation with [`LedgerError::RevocationAuthentication`]: none is skipped, whatever it
/// targets.
pub(crate) fn authenticate_records<A: RevocationAuthenticator>(
    stored: &[StoredRevocation],
    authenticator: &A,
) -> Result<Vec<VerifiedRevocation>, LedgerError> {
    (1u64..)
        .zip(stored)
        .map(|(seq, record)| {
            authenticate_record(record, authenticator).map_err(|source| {
                LedgerError::RevocationAuthentication {
                    revocation_id: record.revocation_id,
                    seq,
                    source,
                }
            })
        })
        .collect()
}

/// Authenticates one record and admits the authenticator's result only if it is the statement and
/// proof of that record and any evidence it carries binds that exact envelope.
fn authenticate_record<A: RevocationAuthenticator>(
    record: &StoredRevocation,
    authenticator: &A,
) -> Result<VerifiedRevocation, RevocationAuthError> {
    record.with_envelope_fields(|fields, signature_hex| {
        let result = authenticator.authenticate_revocation(fields, signature_hex)?;
        if result != record.verified {
            return Err(RevocationAuthError::ResultMismatch);
        }
        if result.has_evidence_attachment() {
            check_attached_evidence(&result, fields.canonical_words, signature_hex)
                .map_err(|_| RevocationAuthError::ResultMismatch)?;
        }
        Ok(result)
    })
}

/// Every structurally verified revocation of a ledger, in record order.
pub(crate) struct LoadedRevocations {
    pub(crate) stored: Vec<StoredRevocation>,
    pub(crate) entry_hashes: Vec<[u8; 32]>,
}

/// Structurally verifies the revocation table of `layout`: `seq` contiguity (`1..=count`),
/// hash-chain continuity from genesis (`None`) to tip, every `entry_hash`, canonical
/// `HANDFEST REVOKE v1` syntax and `RevocationId`, proof invariants, and the `sqlite_sequence`
/// high-water mark.
///
/// Signatures are not checked, so this returns records and never a [`RevocationSnapshot`].
pub(crate) fn verify_and_load_revocations(
    conn: &Connection,
    layout: LedgerLayout,
) -> Result<LoadedRevocations, LedgerError> {
    let table = layout.revocation_table();
    let mut stmt = conn.prepare(&format!(
        "SELECT seq, prev_entry_hash, entry_hash, revocation_id, canonical_words,
                anchor_id, assurance, actor_kind, signer_key,
                valid_from, valid_until, signature_hex
         FROM {table}
         ORDER BY seq ASC"
    ))?;
    let mut rows = stmt.query([])?;
    let mut expected_prev: Option<MandateId> = None;
    let mut expected_seq: i64 = 1;
    let mut loaded = LoadedRevocations {
        stored: Vec::new(),
        entry_hashes: Vec::new(),
    };

    while let Some(row) = rows.next()? {
        let seq = col_i64(row, 0, "revocations.seq")?;
        if seq != expected_seq {
            return Err(LedgerError::Integrity(format!(
                "non-contiguous revocation seq: expected {expected_seq}, got {seq}"
            )));
        }
        let (entry_hash, record) = reconstruct_and_verify_revocation_row(row, seq, expected_prev)?;
        validate_verified_revocation(&record.verified)
            .map_err(|err| invalid_proof_binding(seq, &err))?;
        loaded.stored.push(record);
        loaded.entry_hashes.push(*entry_hash.as_bytes());
        expected_prev = Some(entry_hash);
        expected_seq += 1;
    }

    verify_sqlite_sequence_hwm(conn, table, expected_seq - 1)?;
    Ok(loaded)
}

fn reconstruct_and_verify_revocation_row(
    row: &Row<'_>,
    seq: i64,
    expected_prev: Option<MandateId>,
) -> Result<(MandateId, StoredRevocation), LedgerError> {
    let prev_raw = col_opt_text(row, 1, "revocations.prev_entry_hash")?;
    let entry_hash_raw = col_text(row, 2, "revocations.entry_hash")?;
    let revocation_id_raw = col_text(row, 3, "revocations.revocation_id")?;
    let canonical_words = col_text(row, 4, "revocations.canonical_words")?;
    let anchor_id = col_text(row, 5, "revocations.anchor_id")?;
    let assurance_raw = col_text(row, 6, "revocations.assurance")?;
    let actor_kind_raw = col_text(row, 7, "revocations.actor_kind")?;
    let signer_key_raw = col_text(row, 8, "revocations.signer_key")?;
    let valid_from = col_i64(row, 9, "revocations.valid_from")?;
    let valid_until = col_i64(row, 10, "revocations.valid_until")?;
    let signature_hex = col_text(row, 11, "revocations.signature_hex")?;

    let prev_entry_hash = parse_optional_mandate_id(seq, "revocations.prev_entry_hash", prev_raw)?;
    if prev_entry_hash != expected_prev {
        return Err(LedgerError::Integrity(format!(
            "revocation seq {seq}: broken prev_entry_hash link (expected {expected_prev:?}, got {prev_entry_hash:?})"
        )));
    }
    let stored_entry_hash = MandateId::parse(&entry_hash_raw).map_err(|err| {
        LedgerError::Integrity(format!("revocation seq {seq}: invalid entry_hash: {err}"))
    })?;
    let revocation_id = RevocationId::parse(&revocation_id_raw).map_err(|err| {
        LedgerError::Integrity(format!(
            "revocation seq {seq}: invalid revocation_id: {err}"
        ))
    })?;
    let ast = parse_canonical_revocation(&canonical_words).map_err(|err| {
        LedgerError::Integrity(format!(
            "revocation seq {seq}: non-canonical or invalid revocation text: {err}"
        ))
    })?;
    let computed_rev_id = ast.revocation_id();
    if computed_rev_id != revocation_id {
        return Err(LedgerError::Integrity(format!(
            "revocation seq {seq}: revocation_id mismatch (stored {revocation_id}, computed {computed_rev_id})"
        )));
    }
    let assurance = parse_assurance(&assurance_raw)?;
    let actor_kind = parse_actor_kind(&actor_kind_raw)?;
    let signer_key = KeyId::parse(&signer_key_raw).map_err(|err| {
        LedgerError::Integrity(format!("revocation seq {seq}: invalid signer_key: {err}"))
    })?;
    validate_signature_hex(&signature_hex)?;

    let computed_entry_hash = compute_revocation_entry_hash(&EntryHashInput {
        prev_entry_hash,
        revocation_id,
        canonical_words: &canonical_words,
        anchor_id: &anchor_id,
        assurance: &assurance_raw,
        actor_kind: &actor_kind_raw,
        signer_key: &signer_key_raw,
        valid_from,
        valid_until,
        signature_hex: &signature_hex,
    });
    if computed_entry_hash != stored_entry_hash {
        return Err(LedgerError::Integrity(format!(
            "revocation seq {seq}: entry_hash mismatch (stored {stored_entry_hash}, computed {computed_entry_hash})"
        )));
    }

    let verified = VerifiedRevocation::legacy(
        ast,
        VerifiedAnchorProof {
            anchor_id,
            assurance,
            signer_key,
            actor_kind,
            valid_from,
            valid_until,
        },
    );
    Ok((
        stored_entry_hash,
        StoredRevocation {
            revocation_id,
            verified,
            signature_hex,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use handfest_core::ast::{parse_rfc3339_utc, ActorDecl};
    use handfest_core::revocation::{RevocationAst, RevocationTarget};

    use super::*;
    use crate::SqliteLedger;

    fn push_ssh_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        out.extend_from_slice(bytes);
    }

    fn encode_mpint(scalar: &[u8; 32]) -> Vec<u8> {
        let first_nz = scalar.iter().position(|&b| b != 0).unwrap();
        let mut out = Vec::new();
        if (scalar[first_nz] & 0x80) != 0 {
            out.push(0x00);
        }
        out.extend_from_slice(&scalar[first_nz..]);
        out
    }

    fn negate_mod_n(s: &[u8; 32]) -> [u8; 32] {
        let mut borrow = 0i16;
        let mut out = [0u8; 32];
        for i in (0..32).rev() {
            let diff = i16::from(P256_ORDER_N[i]) - i16::from(s[i]) - borrow;
            if diff < 0 {
                out[i] = u8::try_from(diff + 256).unwrap();
                borrow = 1;
            } else {
                out[i] = u8::try_from(diff).unwrap();
                borrow = 0;
            }
        }
        assert_eq!(borrow, 0);
        out
    }

    fn build_sshsig_hex(r: &[u8; 32], s: &[u8; 32], flags: u8, counter: u32) -> String {
        let mut inner = Vec::new();
        push_ssh_bytes(&mut inner, &encode_mpint(r));
        push_ssh_bytes(&mut inner, &encode_mpint(s));

        let mut sig_blob = Vec::new();
        push_ssh_bytes(&mut sig_blob, b"sk-ecdsa-sha2-nistp256@openssh.com");
        push_ssh_bytes(&mut sig_blob, &inner);
        sig_blob.push(flags);
        sig_blob.extend_from_slice(&counter.to_be_bytes());

        let mut outer = Vec::new();
        outer.extend_from_slice(b"SSHSIG");
        outer.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_bytes(&mut outer, b"dummy-pubkey");
        push_ssh_bytes(&mut outer, b"handfest-v1-revoke");
        push_ssh_bytes(&mut outer, b"");
        push_ssh_bytes(&mut outer, b"sha256");
        push_ssh_bytes(&mut outer, &sig_blob);
        handfest_core::ast::encode_lower_hex(&outer)
    }

    #[test]
    fn ssh_sk_p256_reencoded_s_twin_is_idempotent_and_other_changes_conflict() {
        let key = KeyId::new("ssh-sk-p256", format!("04{}", "11".repeat(64))).unwrap();
        let actor =
            ActorDecl::new(ActorKind::Human, "Alice", key.clone(), BTreeMap::new()).unwrap();
        let eff = parse_rfc3339_utc("2026-12-26T12:00:00Z").unwrap();
        let vu = parse_rfc3339_utc("2026-12-26T23:59:59Z").unwrap();
        let target = RevocationTarget::Mandate(MandateId::sha256(b"target-mandate"));
        let ast = RevocationAst::new(actor, target, eff, Some("revoke".to_string())).unwrap();
        let proof = VerifiedAnchorProof {
            anchor_id: "ssh-sk-p256".to_string(),
            assurance: AssuranceLevel::Passkey,
            signer_key: key,
            actor_kind: ActorKind::Human,
            valid_from: eff,
            valid_until: vu,
        };
        let rev = VerifiedRevocation::legacy(ast, proof);

        let r = [0x22u8; 32];
        let s_low = [0x33u8; 32];
        let s_high = negate_mod_n(&s_low);
        let low_hex = build_sshsig_hex(&r, &s_low, 0x01, 9);
        let high_hex = build_sshsig_hex(&r, &s_high, 0x01, 9);
        assert_ne!(low_hex, high_hex);

        // Recording high-S first, then low-S original is idempotent and keeps the stored row.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let id = ledger.record_revocation(&rev, &high_hex).unwrap();
        assert_eq!(ledger.record_revocation(&rev, &low_hex).unwrap(), id);
        let stored = ledger.list_stored_revocations().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].signature_hex, high_hex);

        // Recording low-S first, then high-S twin is also idempotent.
        let mut ledger2 = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(ledger2.record_revocation(&rev, &low_hex).unwrap(), id);
        assert_eq!(ledger2.record_revocation(&rev, &high_hex).unwrap(), id);

        // Different r, s, flags, or counter still fails closed as a conflict.
        let mut other_r = r;
        other_r[31] ^= 1;
        let mut other_s = s_high;
        other_s[31] ^= 1;
        for conflicting in [
            build_sshsig_hex(&other_r, &s_high, 0x01, 9),
            build_sshsig_hex(&r, &other_s, 0x01, 9),
            build_sshsig_hex(&r, &s_high, 0x05, 9),
            build_sshsig_hex(&r, &s_high, 0x01, 10),
        ] {
            let err = ledger.record_revocation(&rev, &conflicting).unwrap_err();
            assert!(
                matches!(err, LedgerError::Integrity(ref m) if m.contains("conflicting envelope metadata")),
                "expected conflict, got {err:?}"
            );
        }
    }
}

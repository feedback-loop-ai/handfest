//! Single source of truth for the SQLite ledger layouts: exact DDL, classification and B-tree
//! checks, and for the way a file is named in messages, printed commands and JSON.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::Path;

use rusqlite::{Connection, TransactionBehavior};

use crate::codec::{col_opt_text, col_text};
use crate::history::{insert_boundary, Boundary};
use crate::LedgerError;

/// DDL of a table of v1 receipts. The transition copies its rows verbatim, so both names carry the
/// same columns and constraints.
macro_rules! v1_receipts_ddl {
    ($name:literal) => {
        concat!(
            "CREATE TABLE ",
            $name,
            " (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_receipt_hash TEXT,
    receipt_hash TEXT NOT NULL UNIQUE, chain_ids_json TEXT NOT NULL, actor_key TEXT NOT NULL,
    action TEXT NOT NULL, resource_kind TEXT NOT NULL, resource_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL, verdict TEXT NOT NULL, deny_reason TEXT)"
        )
    };
}

/// DDL of a revocation table, equal in every layout but for the name.
macro_rules! revocations_ddl {
    ($name:literal) => {
        concat!(
            "CREATE TABLE ",
            $name,
            " (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_entry_hash TEXT,
    entry_hash TEXT NOT NULL UNIQUE, revocation_id TEXT NOT NULL UNIQUE,
    canonical_words TEXT NOT NULL, anchor_id TEXT NOT NULL, assurance TEXT NOT NULL,
    actor_kind TEXT NOT NULL, signer_key TEXT NOT NULL, valid_from INTEGER NOT NULL,
    valid_until INTEGER NOT NULL, signature_hex TEXT NOT NULL)"
        )
    };
}

/// DDL of a call counter table.
macro_rules! calls_ddl {
    ($name:literal) => {
        concat!(
            "CREATE TABLE ",
            $name,
            " (mandate_id TEXT PRIMARY KEY, calls INTEGER NOT NULL CHECK (calls >= 0))"
        )
    };
}

/// DDL of a sum counter table.
macro_rules! sums_ddl {
    ($name:literal) => {
        concat!(
            "CREATE TABLE ",
            $name,
            " (mandate_id TEXT NOT NULL, unit TEXT NOT NULL, field TEXT NOT NULL,
    total TEXT NOT NULL, PRIMARY KEY (mandate_id, unit, field))"
        )
    };
}

/// A view of an old table name, on which every statement of an earlier program fails.
macro_rules! tombstone_ddl {
    ($name:literal) => {
        concat!(
            "CREATE VIEW ",
            $name,
            " AS SELECT 'handfest-ledger-v2' AS ledger_format"
        )
    };
}

const V1_RECEIPTS: &str = v1_receipts_ddl!("receipts");
const V1_REVOCATIONS: &str = revocations_ddl!("revocations");
const V1_ACTOR_INDEX: &str = "CREATE INDEX idx_receipts_actor_key ON receipts(actor_key)";
const QUOTA_CALLS: &str = calls_ddl!("quota_calls");
const QUOTA_SUMS: &str = sums_ddl!("quota_sums");

const CARRIED_RECEIPTS: &str = v1_receipts_ddl!("receipts_v1");
const REVOCATION_LOG: &str = revocations_ddl!("revocation_log");
const CARRIED_CALLS: &str = calls_ddl!("carried_calls");
const CARRIED_SUMS: &str = sums_ddl!("carried_sums");
const RECEIPTS_V2: &str = "\
CREATE TABLE receipts_v2 (seq INTEGER PRIMARY KEY AUTOINCREMENT, frame BLOB NOT NULL, detail TEXT,
    entry_hash TEXT NOT NULL)";
const COVERAGE_BOUNDARY: &str = "\
CREATE TABLE coverage_boundary (id INTEGER PRIMARY KEY CHECK (id = 1),
    v1_count INTEGER NOT NULL CHECK (v1_count >= 0), v1_tip_hash TEXT, boundary_hash TEXT NOT NULL)";
/// The table that an upgrade adds: the operation identity of a decision, by the decision's `seq`.
pub(crate) const OPERATIONS: &str = "\
CREATE TABLE operations (entry_seq INTEGER PRIMARY KEY, actor_key TEXT NOT NULL,
    identity_digest BLOB NOT NULL, commitment BLOB NOT NULL, UNIQUE (actor_key, identity_digest))";
const RECEIPTS_TOMBSTONE: &str = tombstone_ddl!("receipts");
const REVOCATIONS_TOMBSTONE: &str = tombstone_ddl!("revocations");

/// The tables that both v2 layouts have and the v1 layout lacks. The transition creates them beside
/// the kept counters.
pub(crate) const V2_TABLES: [&str; 6] = [
    CARRIED_RECEIPTS,
    RECEIPTS_V2,
    REVOCATION_LOG,
    COVERAGE_BOUNDARY,
    CARRIED_CALLS,
    CARRIED_SUMS,
];
pub(crate) const V2_TOMBSTONES: [&str; 2] = [RECEIPTS_TOMBSTONE, REVOCATIONS_TOMBSTONE];

/// One schema object that a layout requires. An automatic index has no DDL.
#[derive(Clone, Copy)]
struct SchemaObject {
    obj_type: &'static str,
    name: &'static str,
    table: &'static str,
    ddl: Option<&'static str>,
}

const fn table(name: &'static str, ddl: &'static str) -> SchemaObject {
    object("table", name, name, Some(ddl))
}

const fn auto_index(name: &'static str, table: &'static str) -> SchemaObject {
    object("index", name, table, None)
}

const fn object(
    obj_type: &'static str,
    name: &'static str,
    table: &'static str,
    ddl: Option<&'static str>,
) -> SchemaObject {
    SchemaObject {
        obj_type,
        name,
        table,
        ddl,
    }
}

const QUOTA_OBJECTS: [SchemaObject; 4] = [
    table("quota_calls", QUOTA_CALLS),
    table("quota_sums", QUOTA_SUMS),
    auto_index("sqlite_autoindex_quota_calls_1", "quota_calls"),
    auto_index("sqlite_autoindex_quota_sums_1", "quota_sums"),
];
const V1_RECEIPT_OBJECTS: [SchemaObject; 3] = [
    table("receipts", V1_RECEIPTS),
    object(
        "index",
        "idx_receipts_actor_key",
        "receipts",
        Some(V1_ACTOR_INDEX),
    ),
    auto_index("sqlite_autoindex_receipts_1", "receipts"),
];
const V1_REVOCATION_OBJECTS: [SchemaObject; 3] = [
    table("revocations", V1_REVOCATIONS),
    auto_index("sqlite_autoindex_revocations_1", "revocations"),
    auto_index("sqlite_autoindex_revocations_2", "revocations"),
];
const V2_OBJECTS: [SchemaObject; 13] = [
    table("receipts_v1", CARRIED_RECEIPTS),
    table("receipts_v2", RECEIPTS_V2),
    table("revocation_log", REVOCATION_LOG),
    table("coverage_boundary", COVERAGE_BOUNDARY),
    table("carried_calls", CARRIED_CALLS),
    table("carried_sums", CARRIED_SUMS),
    object("view", "receipts", "receipts", Some(RECEIPTS_TOMBSTONE)),
    object(
        "view",
        "revocations",
        "revocations",
        Some(REVOCATIONS_TOMBSTONE),
    ),
    auto_index("sqlite_autoindex_receipts_v1_1", "receipts_v1"),
    auto_index("sqlite_autoindex_revocation_log_1", "revocation_log"),
    auto_index("sqlite_autoindex_revocation_log_2", "revocation_log"),
    auto_index("sqlite_autoindex_carried_calls_1", "carried_calls"),
    auto_index("sqlite_autoindex_carried_sums_1", "carried_sums"),
];
/// What the upgraded layout has beside [`V2_OBJECTS`].
const OPERATION_OBJECTS: [SchemaObject; 2] = [
    table("operations", OPERATIONS),
    auto_index("sqlite_autoindex_operations_1", "operations"),
];
/// Kept by SQLite itself, so present or absent in every layout.
const SEQUENCE_OBJECT: SchemaObject =
    table("sqlite_sequence", "CREATE TABLE sqlite_sequence(name,seq)");

/// Every layout that the ledger knows. Anything else is [`LedgerError::Integrity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LedgerLayout {
    /// No schema object at all.
    Empty,
    /// The v1 tables without `revocations`.
    PreRevocation,
    V1,
    V2,
    /// The v2 layout with the `operations` table.
    V2Operations,
}

impl LedgerLayout {
    /// The table that holds the hash-chained revocations of this layout.
    pub(crate) const fn revocation_table(self) -> &'static str {
        match self {
            Self::V2 | Self::V2Operations => "revocation_log",
            Self::Empty | Self::PreRevocation | Self::V1 => "revocations",
        }
    }

    /// Accepts only the two layouts that a current writer may write.
    pub(crate) fn require_writable(self, path: &Path) -> Result<(), LedgerError> {
        match self {
            Self::V2 | Self::V2Operations => Ok(()),
            Self::V1 => Err(LedgerError::TransitionRequired(path.to_path_buf())),
            Self::PreRevocation => Err(LedgerError::PreRevocation(path.to_path_buf())),
            Self::Empty => Err(missing_object("table", "receipts")),
        }
    }

    /// Accepts the three layouts that audit reads.
    pub(crate) fn require_readable(self, path: &Path) -> Result<(), LedgerError> {
        match self {
            Self::V1 => Ok(()),
            Self::V2 | Self::V2Operations | Self::PreRevocation | Self::Empty => {
                self.require_writable(path)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SchemaRow {
    obj_type: String,
    name: String,
    tbl_name: String,
    sql: Option<String>,
}

/// Verifies the layout and B-trees of a non-empty database, or gives an empty one the v2 layout
/// with an empty boundary where `create` allows it.
///
/// Runs inside a single `BEGIN IMMEDIATE ... COMMIT` transaction, so concurrent openers on a fresh
/// path serialize and never observe a partial layout, and any failure rolls back completely.
pub(crate) fn verify_or_create_layout(
    conn: &mut Connection,
    path: &Path,
    create: bool,
) -> Result<(), LedgerError> {
    verify_or_create_layout_with_hook(conn, path, create, || Ok(()))
}

fn verify_or_create_layout_with_hook<F>(
    conn: &mut Connection,
    path: &Path,
    create: bool,
    after_first_ddl: F,
) -> Result<(), LedgerError>
where
    F: FnOnce() -> Result<(), LedgerError>,
{
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if create && classify_layout(&tx)? == LedgerLayout::Empty {
        tx.execute_batch(QUOTA_CALLS)?;
        after_first_ddl()?;
        tx.execute_batch(QUOTA_SUMS)?;
        for ddl in V2_TABLES.into_iter().chain(V2_TOMBSTONES) {
            tx.execute_batch(ddl)?;
        }
        insert_boundary(&tx, &Boundary::default())?;
    }
    verify_schema_integrity(&tx)?.require_writable(path)?;
    tx.commit()?;
    Ok(())
}

/// Classifies the layout by its exact canonical DDL in `sqlite_master`, rejecting any altered,
/// missing or unexpected object. Runs no other statement.
pub(crate) fn classify_layout(conn: &Connection) -> Result<LedgerLayout, LedgerError> {
    classify_schema_rows(&load_sqlite_master_rows(conn)?)
}

/// [`classify_layout`] and, on a non-empty database, `PRAGMA integrity_check`, which performs all
/// `quick_check` B-tree checks plus index-to-table parity.
pub(crate) fn verify_schema_integrity(conn: &Connection) -> Result<LedgerLayout, LedgerError> {
    let layout = classify_layout(conn)?;
    if layout != LedgerLayout::Empty {
        verify_integrity_check(conn)?;
    }
    Ok(layout)
}

fn load_sqlite_master_rows(conn: &Connection) -> Result<Vec<SchemaRow>, LedgerError> {
    let mut stmt = conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(SchemaRow {
            obj_type: col_text(row, 0, "sqlite_master.type")?,
            name: col_text(row, 1, "sqlite_master.name")?,
            tbl_name: col_text(row, 2, "sqlite_master.tbl_name")?,
            sql: col_opt_text(row, 3, "sqlite_master.sql")?,
        });
    }
    Ok(out)
}

fn classify_schema_rows(rows: &[SchemaRow]) -> Result<LedgerLayout, LedgerError> {
    if rows.is_empty() {
        return Ok(LedgerLayout::Empty);
    }
    let has = |obj: &SchemaObject| {
        rows.iter()
            .any(|row| row.obj_type == obj.obj_type && row.name == obj.name)
    };
    if V2_OBJECTS.iter().any(has) {
        if OPERATION_OBJECTS.iter().any(has) {
            validate_schema_rows(rows, &[&V2_OBJECTS, &QUOTA_OBJECTS, &OPERATION_OBJECTS])?;
            return Ok(LedgerLayout::V2Operations);
        }
        validate_schema_rows(rows, &[&V2_OBJECTS, &QUOTA_OBJECTS])?;
        return Ok(LedgerLayout::V2);
    }
    let names_revocations = rows
        .iter()
        .any(|row| row.name == "revocations" || row.tbl_name == "revocations");
    if !names_revocations && V1_RECEIPT_OBJECTS.iter().chain(&QUOTA_OBJECTS).all(has) {
        validate_schema_rows(rows, &[&V1_RECEIPT_OBJECTS, &QUOTA_OBJECTS])?;
        return Ok(LedgerLayout::PreRevocation);
    }
    validate_schema_rows(
        rows,
        &[&V1_RECEIPT_OBJECTS, &QUOTA_OBJECTS, &V1_REVOCATION_OBJECTS],
    )?;
    Ok(LedgerLayout::V1)
}

fn missing_object(obj_type: &str, name: &str) -> LedgerError {
    LedgerError::Integrity(format!(
        "missing required {obj_type} '{name}' in ledger schema"
    ))
}

fn validate_schema_rows(
    rows: &[SchemaRow],
    expected: &[&[SchemaObject]],
) -> Result<(), LedgerError> {
    let expected: Vec<SchemaObject> = expected.concat();
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    for row in rows {
        if !seen.insert((row.obj_type.as_str(), row.name.as_str())) {
            return Err(LedgerError::Integrity(format!(
                "duplicate schema object {} '{}' in ledger schema",
                row.obj_type, row.name
            )));
        }
        validate_schema_object(row, &expected)?;
    }
    for required in &expected {
        if !seen.contains(&(required.obj_type, required.name)) {
            return Err(missing_object(required.obj_type, required.name));
        }
    }
    Ok(())
}

fn validate_schema_object(row: &SchemaRow, expected: &[SchemaObject]) -> Result<(), LedgerError> {
    let Some(object) = expected
        .iter()
        .chain(std::iter::once(&SEQUENCE_OBJECT))
        .find(|object| object.obj_type == row.obj_type && object.name == row.name)
    else {
        return Err(LedgerError::Integrity(format!(
            "unexpected {} '{}' in ledger schema",
            row.obj_type, row.name
        )));
    };
    if row.tbl_name != object.table {
        return Err(LedgerError::Integrity(format!(
            "schema object {} '{}' bound to unexpected table '{}' (expected '{}')",
            row.obj_type, row.name, row.tbl_name, object.table
        )));
    }
    let actual_sql = row.sql.as_deref().map(normalize_ddl);
    let expected_sql = object.ddl.map(normalize_ddl);
    if actual_sql != expected_sql {
        return Err(LedgerError::Integrity(format!(
            "tampered DDL for {} '{}': expected {:?}, got {:?}",
            row.obj_type, row.name, expected_sql, actual_sql
        )));
    }
    Ok(())
}

fn verify_integrity_check(conn: &Connection) -> Result<(), LedgerError> {
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    let mut rows = stmt.query([])?;
    let mut results = Vec::new();
    while let Some(row) = rows.next()? {
        results.push(col_text(row, 0, "PRAGMA integrity_check")?);
    }
    validate_integrity_check_results(&results)
}

fn validate_integrity_check_results(results: &[String]) -> Result<(), LedgerError> {
    match results {
        [single] if single == "ok" => Ok(()),
        [] => Err(LedgerError::Integrity(
            "PRAGMA integrity_check returned no rows".to_string(),
        )),
        other => Err(LedgerError::Integrity(format!(
            "PRAGMA integrity_check failed: {}",
            other.join("; ")
        ))),
    }
}

fn normalize_ddl(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut pending_space = false;
    for ch in sql.chars() {
        if ch.is_ascii_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space && !matches!(ch, ')' | ',') && !out.ends_with('(') {
            out.push(' ');
        }
        pending_space = false;
        out.push(ch);
    }
    out
}

/// Stands for one trailing newline of a path inside a printed word.
const NEWLINE_WORD: &str = "${nl%_}";

/// Writes `path` as one shell word for a message or a printed command, always on one line.
///
/// On Unix a POSIX shell reads the word as the exact bytes of the path. A path that ends in
/// newlines needs the `nl` variable, which [`printed_command`] sets in front of a command.
#[must_use]
pub fn quote_path(path: &Path) -> String {
    quote_os(path.as_os_str())
}

/// Writes `<before> <path><after>` as a command that runs as printed.
#[must_use]
pub fn printed_command(before: &str, path: &Path, after: &str) -> String {
    let word = quote_path(path);
    let needs_newline = cfg!(unix) && word.ends_with(&format!("{NEWLINE_WORD}\""));
    let prefix = if needs_newline {
        "nl=$(printf '\\012_'); "
    } else {
        ""
    };
    format!("{prefix}{before} {word}{after}")
}

/// A file name in a JSON field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonFileName {
    pub text: String,
    /// `shell` where `text` is a word that a POSIX shell reads as the name, `lossy` where it holds
    /// replacement characters, absent where it is the exact name.
    pub encoding: Option<&'static str>,
}

/// Writes a file name for a JSON field, completely whatever bytes the name holds.
#[must_use]
pub fn json_file_name(name: &OsStr) -> JsonFileName {
    match name.to_str() {
        Some(text) => JsonFileName {
            text: text.to_string(),
            encoding: None,
        },
        None => json_name_beyond_utf8(name),
    }
}

#[cfg(unix)]
fn json_name_beyond_utf8(name: &OsStr) -> JsonFileName {
    use std::os::unix::ffi::OsStrExt;
    let (body, newlines) = split_trailing_newlines(name.as_bytes());
    JsonFileName {
        text: format!("\"$({})\"{}", printf_call(body), "'\n'".repeat(newlines)),
        encoding: Some("shell"),
    }
}

#[cfg(not(unix))]
fn json_name_beyond_utf8(name: &OsStr) -> JsonFileName {
    JsonFileName {
        text: name.to_string_lossy().into_owned(),
        encoding: Some("lossy"),
    }
}

#[cfg(unix)]
fn quote_os(value: &OsStr) -> String {
    use std::os::unix::ffi::OsStrExt;
    let printable = |text: &&str| !text.chars().any(char::is_control);
    if let Some(text) = value.to_str().filter(printable) {
        return format!("'{}'", text.replace('\'', "'\\''"));
    }
    let (body, newlines) = split_trailing_newlines(value.as_bytes());
    let tail = NEWLINE_WORD.repeat(newlines);
    format!("\"$({}){tail}\"", printf_call(body))
}

#[cfg(not(unix))]
fn quote_os(value: &OsStr) -> String {
    format!("\"{}\"", value.to_string_lossy())
}

/// Command substitution drops trailing newlines, so they are written apart.
#[cfg(unix)]
fn split_trailing_newlines(bytes: &[u8]) -> (&[u8], usize) {
    let body = bytes.iter().rposition(|byte| *byte != b'\n');
    let body = body.map_or(0, |last| last + 1);
    (&bytes[..body], bytes.len() - body)
}

/// A `printf` call that prints `bytes`. A hyphen in first place would be read as an option.
#[cfg(unix)]
fn printf_call(bytes: &[u8]) -> String {
    let mut out = String::from("printf '");
    for (idx, byte) in bytes.iter().enumerate() {
        match byte {
            b'%' => out.push_str("%%"),
            b' '..=b'~' if !matches!(byte, b'\\' | b'\'') && (idx > 0 || *byte != b'-') => {
                out.push(char::from(*byte));
            }
            _ => out.push_str(&format!("\\{byte:03o}")),
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
#[path = "schema_tests.rs"]
mod tests;

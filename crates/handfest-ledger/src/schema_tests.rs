//! Creation, classification and refusal of every ledger layout.

use super::*;

fn create(conn: &mut Connection) -> Result<(), LedgerError> {
    verify_or_create_layout(conn, Path::new("memory"), true)
}

fn v1_connection() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    let v1 = V1_RECEIPT_OBJECTS.iter().chain(&V1_REVOCATION_OBJECTS);
    for ddl in v1.chain(&QUOTA_OBJECTS).filter_map(|object| object.ddl) {
        conn.execute_batch(ddl).unwrap();
    }
    conn
}

fn validate_v1(rows: &[SchemaRow]) -> Result<(), LedgerError> {
    validate_schema_rows(
        rows,
        &[&V1_RECEIPT_OBJECTS, &QUOTA_OBJECTS, &V1_REVOCATION_OBJECTS],
    )
}

#[test]
fn canonical_schema_initializes_and_validates_cleanly() {
    let mut conn = Connection::open_in_memory().unwrap();
    create(&mut conn).unwrap();
    // Second call on existing DB verifies without modifying schema.
    create(&mut conn).unwrap();
}

#[test]
fn schema_validation_rejects_missing_duplicate_rebound_and_tampered_objects() {
    let conn = v1_connection();
    let valid_rows = load_sqlite_master_rows(&conn).unwrap();
    validate_v1(&valid_rows).unwrap();

    // Missing required object.
    assert!(matches!(validate_v1(&[]), Err(LedgerError::Integrity(_))));

    // Duplicate object row.
    let mut dup_rows = valid_rows.clone();
    dup_rows.push(valid_rows[0].clone());
    assert!(matches!(
        validate_v1(&dup_rows),
        Err(LedgerError::Integrity(_))
    ));

    // Rebound index pointing at wrong table.
    let mut rebound = valid_rows.clone();
    let idx_row = rebound
        .iter_mut()
        .find(|r| r.name == "idx_receipts_actor_key")
        .unwrap();
    idx_row.tbl_name = "quota_calls".to_string();
    assert!(matches!(
        validate_v1(&rebound),
        Err(LedgerError::Integrity(_))
    ));

    // Tampered DDL (COLLATE NOCASE).
    let mut tampered = valid_rows.clone();
    let sums_row = tampered
        .iter_mut()
        .find(|r| r.name == "quota_sums")
        .unwrap();
    sums_row.sql = Some(
        "CREATE TABLE quota_sums (mandate_id TEXT NOT NULL COLLATE NOCASE, unit TEXT NOT NULL, field TEXT NOT NULL, total TEXT NOT NULL, PRIMARY KEY (mandate_id, unit, field))".to_string(),
    );
    assert!(matches!(
        validate_v1(&tampered),
        Err(LedgerError::Integrity(_))
    ));

    // Autoindex unexpectedly having SQL.
    let mut bad_auto = valid_rows;
    let auto_row = bad_auto
        .iter_mut()
        .find(|r| r.name == "sqlite_autoindex_receipts_1")
        .unwrap();
    auto_row.sql = Some("CREATE UNIQUE INDEX fake ON receipts(receipt_hash)".to_string());
    assert!(matches!(
        validate_v1(&bad_auto),
        Err(LedgerError::Integrity(_))
    ));
}

#[test]
fn integrity_check_result_and_error_mapping_fail_closed() {
    validate_integrity_check_results(&["ok".to_string()]).unwrap();
    assert!(matches!(
        validate_integrity_check_results(&[]),
        Err(LedgerError::Integrity(_))
    ));
    assert!(matches!(
        validate_integrity_check_results(&["row 1 missing from index".to_string()]),
        Err(LedgerError::Integrity(_))
    ));
    assert!(matches!(
        validate_integrity_check_results(&["ok".to_string(), "extra".to_string()]),
        Err(LedgerError::Integrity(_))
    ));
}

#[test]
fn schema_initialization_is_atomic_on_partial_failure_and_invisible_mid_transaction() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("atomic_schema_init.sqlite");
    let mut conn = Connection::open(&db_path).unwrap();

    // 1. Mid-init failure after CREATE TABLE receipts must roll back completely rather than
    //    leaving a half-initialized database that bricks subsequent opens.
    let err = verify_or_create_layout_with_hook(&mut conn, &db_path, true, || {
        let observer = Connection::open(&db_path).unwrap();
        let visible_rows: i64 = observer
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            visible_rows, 0,
            "other connections must not observe uncommitted half-initialized schema"
        );
        Err(LedgerError::Storage(
            "simulated mid-init failure".to_string(),
        ))
    })
    .unwrap_err();
    assert!(matches!(err, LedgerError::Storage(_)));

    let remaining: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        remaining, 0,
        "partial schema initialization failure must roll back all DDL"
    );

    // 2. Subsequent initialization succeeds cleanly on the rolled-back database.
    create(&mut conn).unwrap();
}

#[test]
fn verify_existing_schema_rejects_empty_db_without_initializing_and_accepts_initialized_db() {
    let mut conn = Connection::open_in_memory().unwrap();
    let err = verify_or_create_layout(&mut conn, Path::new("memory"), false).unwrap_err();
    assert!(matches!(err, LedgerError::Integrity(_)));
    let remaining: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        remaining, 0,
        "verify_existing_schema must never create tables in an empty database"
    );

    create(&mut conn).unwrap();
    verify_or_create_layout(&mut conn, Path::new("memory"), false).unwrap();
}

fn layout_after(conn: &Connection, sql: &str) -> Result<LedgerLayout, LedgerError> {
    conn.execute_batch(sql).unwrap();
    classify_layout(conn)
}

#[test]
fn layouts_are_told_apart_by_exact_ddl_and_everything_else_is_refused() {
    let empty = Connection::open_in_memory().unwrap();
    assert_eq!(classify_layout(&empty).unwrap(), LedgerLayout::Empty);
    let v1 = classify_layout(&v1_connection()).unwrap();
    assert_eq!(v1, LedgerLayout::V1);
    let pre = layout_after(&v1_connection(), "DROP TABLE revocations").unwrap();
    assert_eq!(pre, LedgerLayout::PreRevocation);

    for sql in [
        "CREATE TABLE extra (x)",
        "DROP TABLE quota_sums",
        "DROP INDEX idx_receipts_actor_key",
        "DROP TABLE revocations; CREATE VIEW revocations AS SELECT 1",
        "DROP TABLE revocations; DROP TABLE quota_sums",
        "DROP TABLE revocations; CREATE TABLE extra (x)",
    ] {
        let layout = layout_after(&v1_connection(), sql);
        assert!(matches!(layout, Err(LedgerError::Integrity(_))), "{sql}");
    }
    for sql in [
        "CREATE INDEX idx_receipts_actor_key ON receipts_v1(actor_key)",
        "DROP VIEW receipts",
        "DROP VIEW revocations",
        "DROP TABLE coverage_boundary",
        "DROP TABLE receipts_v2",
        "DROP VIEW receipts; CREATE VIEW receipts AS SELECT 'v3' AS ledger_format",
    ] {
        let mut conn = Connection::open_in_memory().unwrap();
        create(&mut conn).unwrap();
        let layout = layout_after(&conn, sql);
        assert!(matches!(layout, Err(LedgerError::Integrity(_))), "{sql}");
    }
}

/// A v2 connection with the table of the upgrade.
fn upgraded_connection() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    create(&mut conn).unwrap();
    conn.execute_batch(OPERATIONS).unwrap();
    conn
}

#[test]
fn hf207_upgraded_layout_is_v2_with_exactly_one_more_table() {
    let mut conn = upgraded_connection();
    assert_eq!(classify_layout(&conn).unwrap(), LedgerLayout::V2Operations);
    let layout = LedgerLayout::V2Operations;
    assert_eq!(layout.revocation_table(), "revocation_log");
    layout.require_writable(Path::new("/l")).unwrap();
    layout.require_readable(Path::new("/l")).unwrap();
    // A writer opens it as it stands.
    create(&mut conn).unwrap();
    assert_eq!(classify_layout(&conn).unwrap(), LedgerLayout::V2Operations);

    for sql in [
        "CREATE TABLE extra (x)",
        "CREATE INDEX extra ON operations(commitment)",
        "CREATE TRIGGER extra AFTER INSERT ON operations BEGIN SELECT 1; END",
        "DROP TABLE coverage_boundary",
        "DROP TABLE operations; CREATE TABLE operations (entry_seq INTEGER PRIMARY KEY)",
        "DROP TABLE operations; CREATE TABLE operations (entry_seq INTEGER PRIMARY KEY, actor_key TEXT NOT NULL, identity_digest BLOB NOT NULL, commitment BLOB NOT NULL)",
        "DROP TABLE operations; CREATE VIEW operations AS SELECT 1",
    ] {
        let layout = layout_after(&upgraded_connection(), sql);
        assert!(matches!(layout, Err(LedgerError::Integrity(_))), "{sql}");
    }
    // The table alone makes no older layout a new one.
    let layout = layout_after(&v1_connection(), OPERATIONS);
    assert!(matches!(layout, Err(LedgerError::Integrity(_))));
    let dropped = layout_after(&upgraded_connection(), "DROP TABLE operations");
    assert_eq!(dropped.unwrap(), LedgerLayout::V2);
}

#[test]
fn each_layout_has_its_exact_access_refusal() {
    let path = Path::new("/l");
    let access =
        |layout: LedgerLayout| [layout.require_writable(path), layout.require_readable(path)];
    assert!(access(LedgerLayout::V2).iter().all(Result::is_ok));
    let [write, read] = access(LedgerLayout::V1);
    assert!(matches!(write, Err(LedgerError::TransitionRequired(p)) if p == path));
    assert!(read.is_ok());
    for result in access(LedgerLayout::PreRevocation) {
        assert!(matches!(result, Err(LedgerError::PreRevocation(p)) if p == path));
    }
    for result in access(LedgerLayout::Empty) {
        assert!(matches!(result, Err(LedgerError::Integrity(_))));
    }
}

#[cfg(unix)]
#[test]
fn quoted_words_give_the_exact_bytes_under_each_posix_shell() {
    use std::os::unix::ffi::OsStrExt;
    let names: [&[u8]; 9] = [
        b"plain.sqlite",
        b"a 'quoted' name",
        b"$HOME `id` \"x\" \\ !",
        b"tab\tand%percent\\back'quote",
        b"-n\x01",
        b"-not utf-8 \xff",
        b"ends in newline\n",
        b"\xffends in two\n\n",
        b"inner\nnewline",
    ];
    for name in names {
        let path = Path::new(OsStr::from_bytes(name));
        let command = printed_command("printf %s", path, "");
        assert!(!command.chars().any(char::is_control), "{command:?}");
        let json = json_file_name(path.as_os_str());
        for shell in ["dash", "bash"] {
            let run = |script: &str| {
                let mut child = std::process::Command::new(shell);
                child.args(["-c", script]).output().unwrap().stdout
            };
            assert_eq!(run(&command), name, "{shell}: {command}");
            if json.encoding.is_some() {
                assert_eq!(run(&format!("printf %s {}", json.text)), name, "{shell}");
            }
        }
        let exact = std::str::from_utf8(name).ok();
        assert_eq!(json.encoding, exact.is_none().then_some("shell"));
        assert!(exact.is_none_or(|text| text == json.text));
    }
    assert_eq!(quote_path(Path::new("/a b/it's")), "'/a b/it'\\''s'");
    assert_eq!(
        printed_command("run --ledger", Path::new("/a\n"), " --now"),
        "nl=$(printf '\\012_'); run --ledger \"$(printf '/a')${nl%_}\" --now"
    );
}

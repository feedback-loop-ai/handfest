//! The opt-in upgrade to the layout that holds operation identities, and what it refuses.

use std::error::Error;
use std::fs;
use std::path::Path;

use handfest_core::ast::{encode_lower_hex, MandateId};
use handfest_core::gate::VerifiedFacts;
use handfest_ledger::{
    LedgerCoverage, LedgerError, LedgerFormat, NoRevocationAuthenticator, ReceiptLedger,
    SqliteLedger, TransitionRefusal, TransitionRequest, UpgradeError, WitnessPolicy,
};
use rusqlite::params;
use sha2::{Digest, Sha256};

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;
use common::{
    amounts, audited, chain, copy_fixture, open_unverified, outside_request, permit, raw, request,
    revoke, rows, upgrade as transition, Site, UnverifiedStandIn, LEAF, NOW, SUM_LIMITS,
};

const OPERATIONS: &str =
    "CREATE TABLE operations (entry_seq INTEGER PRIMARY KEY, actor_key TEXT NOT NULL,
    identity_digest BLOB NOT NULL, commitment BLOB NOT NULL, UNIQUE (actor_key, identity_digest))";

fn upgrade(path: &Path) -> Result<LedgerCoverage, UpgradeError> {
    SqliteLedger::upgrade(path, &UnverifiedStandIn)
}

fn schema(path: &Path) -> Vec<(String, Option<String>)> {
    let conn = raw(path);
    let mut stmt = conn
        .prepare("SELECT name, sql FROM sqlite_master ORDER BY name")
        .unwrap();
    let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)));
    rows.unwrap().collect::<Result<_, _>>().unwrap()
}

/// Upgrades and requires that nothing but the new table and its index appeared.
#[track_caller]
fn assert_only_the_table_is_new(path: &Path) {
    let (before, mut expected) = (audited(path).unwrap(), schema(path));
    let old_rows = rows(path);

    let coverage = upgrade(path).unwrap();
    assert_eq!(coverage, before.coverage);
    assert_eq!(coverage.format, LedgerFormat::V2);
    assert_eq!(rows(path), old_rows);
    assert_eq!(audited(path).unwrap(), before);
    assert_eq!(before.identified_operations, 0);
    expected.push(("operations".to_string(), Some(OPERATIONS.to_string())));
    expected.push(("sqlite_autoindex_operations_1".to_string(), None));
    expected.sort();
    assert_eq!(schema(path), expected);
}

#[test]
fn hf207_upgrade_keeps_every_row_and_checkpoint_of_a_new_ledger() {
    let site = Site::with_permit();
    revoke(&mut site.strict(), "earlier").unwrap();
    let mut writer = site.strict();
    let sums = chain(SUM_LIMITS);
    for facts in [amounts("20.0", "5.0"), amounts("90.0", "5.0")] {
        writer
            .evaluate_and_record(&sums, &request(), &facts, NOW + 10)
            .unwrap();
    }
    drop(writer);
    let log = site.log_lines();
    assert_only_the_table_is_new(&site.ledger);
    assert_eq!(site.log_lines(), log);
    site.audit().unwrap();
    site.assert_goes_on();
}

#[test]
fn hf207_upgrade_keeps_every_row_and_checkpoint_of_a_transitioned_ledger() {
    let site = Site::new();
    copy_fixture("v1_revoked.sqlite", site.ledger.clone());
    copy_fixture("v1_revoked.sqlite.checkpoints.jsonl", site.log.clone());
    let request = TransitionRequest {
        ledger: &site.ledger,
        log: &site.log,
        registry: &site.registry(),
        policy: WitnessPolicy::SyncStrict,
    };
    SqliteLedger::transition(&request, &UnverifiedStandIn).unwrap();
    permit(&mut site.strict(), 20).unwrap();
    assert_only_the_table_is_new(&site.ledger);
    let before = site.state();
    let again = SqliteLedger::transition(&request, &UnverifiedStandIn);
    assert!(
        matches!(
            again,
            Err(LedgerError::TransitionRefused(
                TransitionRefusal::AlreadyTransitioned
            ))
        ),
        "{again:?}"
    );
    assert_eq!(site.state(), before);
    site.assert_goes_on();
}

/// A plain write appends the row and the hash that it appends to a ledger without the table.
#[test]
fn hf207_plain_writes_are_the_same_on_both_layouts() {
    let site = Site::with_permit();
    let copy = site.dir.path().join("copy.sqlite");
    fs::copy(&site.ledger, &copy).unwrap();
    upgrade(&copy).unwrap();
    for path in [&site.ledger, &copy] {
        let mut ledger = open_unverified(path);
        permit(&mut ledger, 5).unwrap();
        let limits = chain(["LIMIT 1000 calls\n"; 2]);
        ledger
            .evaluate_and_record(&limits, &outside_request(), &VerifiedFacts::new(), NOW + 6)
            .unwrap();
        ledger
            .record_denial(vec![], &request(), NOW + 7, "early".to_string())
            .unwrap();
        revoke(&mut ledger, "later").unwrap();
    }
    assert_eq!(rows(&copy), rows(&site.ledger));
    assert_eq!(audited(&copy).unwrap(), audited(&site.ledger).unwrap());
}

#[track_caller]
fn assert_refused(site: &Site, check: impl Fn(&LedgerError) -> bool) {
    let before = site.state();
    let error = upgrade(&site.ledger).unwrap_err();
    match &error {
        UpgradeError::Ledger(err) => assert!(check(err), "{err:?}"),
        UpgradeError::AlreadyUpgraded => panic!("the ledger is not upgraded"),
    }
    let source = error.source().expect("the ledger's error");
    assert_eq!(source.to_string(), error.to_string());
    assert_eq!(site.state(), before);
}

#[test]
fn hf207_refused_upgrade_changes_nothing() {
    let site = Site::with_permit();
    upgrade(&site.ledger).unwrap();
    let before = site.state();
    let again = upgrade(&site.ledger).unwrap_err();
    assert!(matches!(again, UpgradeError::AlreadyUpgraded), "{again:?}");
    assert!(again.source().is_none());
    assert_eq!(
        again.to_string(),
        "the ledger already takes identified calls; nothing was changed"
    );
    assert_eq!(site.state(), before);

    let site = Site::new();
    copy_fixture("v1_calls.sqlite", site.ledger.clone());
    assert_refused(&site, |err| {
        matches!(err, LedgerError::TransitionRequired(_))
    });
    transition(&site.ledger);
    upgrade(&site.ledger).unwrap();

    let site = Site::with_permit();
    raw(&site.ledger)
        .execute_batch("CREATE TABLE operations (entry_seq INTEGER PRIMARY KEY)")
        .unwrap();
    assert_refused(&site, |err| matches!(err, LedgerError::Integrity(_)));

    // A layout that is right over a history that is not.
    let site = Site::with_permit();
    raw(&site.ledger)
        .execute_batch("UPDATE quota_calls SET calls = calls + 1")
        .unwrap();
    assert_refused(&site, |err| matches!(err, LedgerError::Integrity(_)));

    let missing = Site::new();
    let result = upgrade(&missing.ledger);
    assert!(
        matches!(result, Err(UpgradeError::Ledger(LedgerError::NotFound(_)))),
        "{result:?}"
    );
    assert!(!missing.ledger.exists());
}

fn journal_mode(path: &Path, statement: &str) -> String {
    raw(path)
        .query_row(statement, [], |row| row.get(0))
        .unwrap()
}

/// A ledger in write-ahead-log mode keeps every row and its log when an upgrade is refused. Only a
/// refusal after the first look at the layout has left that mode.
#[test]
fn hf207_refused_upgrade_of_a_write_ahead_log_keeps_every_row() {
    const TO_WAL: &str = "PRAGMA journal_mode = WAL";
    const MODE: &str = "PRAGMA journal_mode";
    let site = Site::with_permit();
    let id = revoke(&mut site.strict(), "earlier").unwrap();
    let kept = || (rows(&site.ledger), site.log_lines());
    let before = kept();
    assert_eq!(journal_mode(&site.ledger, TO_WAL), "wal");
    let refused = SqliteLedger::upgrade(&site.ledger, &NoRevocationAuthenticator);
    assert!(
        matches!(
            &refused,
            Err(UpgradeError::Ledger(LedgerError::RevocationAuthentication {
                revocation_id,
                ..
            })) if *revocation_id == id
        ),
        "{refused:?}"
    );
    assert_eq!(kept(), before);
    assert_eq!(journal_mode(&site.ledger, MODE), "delete");

    assert_eq!(journal_mode(&site.ledger, TO_WAL), "wal");
    upgrade(&site.ledger).unwrap();
    assert_eq!(journal_mode(&site.ledger, MODE), "delete");

    let upgraded = kept();
    assert_eq!(journal_mode(&site.ledger, TO_WAL), "wal");
    let again = upgrade(&site.ledger).unwrap_err();
    assert!(matches!(again, UpgradeError::AlreadyUpgraded), "{again:?}");
    assert_eq!(kept(), upgraded);
    assert_eq!(journal_mode(&site.ledger, MODE), "wal");
}

#[test]
fn hf207_upgrade_refuses_a_ledger_without_revocation_history() {
    let site = Site::new();
    copy_fixture("v1_calls.sqlite", site.ledger.clone());
    raw(&site.ledger)
        .execute_batch("DROP TABLE revocations")
        .unwrap();
    assert_refused(&site, |err| matches!(err, LedgerError::PreRevocation(_)));
}

#[test]
fn hf207_upgrade_refuses_a_revocation_that_does_not_authenticate() {
    let site = Site::with_permit();
    let id = revoke(&mut site.strict(), "earlier").unwrap();
    let before = site.state();
    let result = SqliteLedger::upgrade(&site.ledger, &NoRevocationAuthenticator);
    assert!(
        matches!(
            &result,
            Err(UpgradeError::Ledger(LedgerError::RevocationAuthentication {
                revocation_id,
                seq: 1,
                ..
            })) if *revocation_id == id
        ),
        "{result:?}"
    );
    assert_eq!(site.state(), before);
}

/// A reader that stays open past the wait of the upgrade makes it fail as busy, before any change.
#[test]
fn hf207_upgrade_beside_an_open_reader_is_busy() {
    let site = Site::with_permit();
    let reader = raw(&site.ledger);
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM receipts_v2")
        .unwrap();
    assert_refused(&site, |err| match err {
        LedgerError::Storage(message) => message.contains("database is locked"),
        _ => false,
    });
    drop(reader);
    upgrade(&site.ledger).unwrap();
}

/// Gives the last decision of an upgraded ledger an identity, with an encoding of its own.
fn identify_last_entry(path: &Path) {
    let conn = raw(path);
    let hash_of = |seq: i64| -> String {
        conn.query_row(
            "SELECT entry_hash FROM receipts_v2 WHERE seq = ?1",
            [seq],
            |row| row.get(0),
        )
        .unwrap()
    };
    let (seq, frame): (i64, Vec<u8>) = conn
        .query_row(
            "SELECT seq, frame FROM receipts_v2 ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let mut hasher = Sha256::new();
    hasher.update(b"HANDFEST-LEDGER-OPERATION-ENTRY-v1\0");
    hasher.update(MandateId::parse(&hash_of(seq - 1)).unwrap().as_bytes());
    hasher.update(&frame[frame.len() - 32..]);
    hasher.update([0]);
    hasher.update([7; 32]);
    hasher.update([8; 32]);
    let hash: [u8; 32] = hasher.finalize().into();
    let hash = format!("sha256:{}", encode_lower_hex(&hash));
    assert_ne!(hash, hash_of(seq));
    conn.execute(
        "UPDATE receipts_v2 SET entry_hash = ?1 WHERE seq = ?2",
        params![hash, seq],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO operations VALUES (?1, ?2, ?3, ?4)",
        params![seq, LEAF, [7u8; 32], [8u8; 32]],
    )
    .unwrap();
}

#[test]
fn hf207_upgrade_cannot_launder_a_lost_table() {
    let site = Site::with_permit();
    permit(&mut site.plain(), 5).unwrap();
    upgrade(&site.ledger).unwrap();
    identify_last_entry(&site.ledger);
    assert_eq!(audited(&site.ledger).unwrap().identified_operations, 1);

    raw(&site.ledger)
        .execute_batch("DROP TABLE operations")
        .unwrap();
    let audit = audited(&site.ledger);
    assert!(matches!(audit, Err(LedgerError::Integrity(_))), "{audit:?}");
    // Version 2 as far as the layout goes: a plain write still decides.
    let copy = site.dir.path().join("copy.sqlite");
    fs::copy(&site.ledger, &copy).unwrap();
    permit(&mut open_unverified(&copy), 6).unwrap();
    assert_refused(&site, |err| match err {
        LedgerError::Integrity(message) => message.starts_with("seq 2: entry_hash mismatch"),
        _ => false,
    });
}

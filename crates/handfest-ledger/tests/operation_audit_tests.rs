//! Proofs of the HF-207 identity records on an altered ledger: what an audit, a read, an identified
//! call and a check for fresh authority say of it.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::error::Error;
use std::fs;
use std::path::Path;

use common::{
    amounts, audited, chain, copy_fixture, every_second, key, open_unverified, permit, raw,
    rehash_entries, request, revoke, rows, upgrade as transition, Site, UnverifiedStandIn, Writer,
    LEAF, MIDDLE, NOW,
};
use handfest_core::gate::{ActionRequest, RevocationSnapshot};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::select::CandidateSet;
use handfest_ledger::{
    Authorization, FreshAuthorityError, LedgerError, OperationCall, OperationError,
    OperationLedger, OperationRecord, SqliteLedger,
};
use rusqlite::{params, ErrorCode};

fn operation(identity: &str) -> OperationId {
    OperationId::parse(identity).unwrap()
}

/// Lends the inputs of a request for `resource` by `actor` under `identity`.
fn lend<T>(
    identity: &str,
    (actor, resource): (&str, &str),
    run: impl FnOnce(OperationCall<'_>) -> T,
) -> T {
    let chains = vec![chain(["LIMIT 9 calls\n"; 2])];
    run(OperationCall {
        operation: &operation(identity),
        key: &CommitmentKey::new([0xc7; 32]),
        payload: Payload::Absent,
        candidates: &CandidateSet::new(key(LEAF), chains).unwrap(),
        request: &ActionRequest {
            actor_key: key(actor),
            resource_id: resource.to_string(),
            ..request()
        },
        facts: &amounts("20.0", "1.0"),
        extra_revocations: &RevocationSnapshot::new(),
        trust: None,
    })
}

const PERMIT: (&str, &str) = (LEAF, "ops-main");
const DENIAL: (&str, &str) = (LEAF, "ops-other");

fn send(
    ledger: &mut impl OperationLedger,
    identity: &str,
    asked: (&str, &str),
) -> Result<Authorization, OperationError> {
    lend(identity, asked, |call| {
        ledger.authorize_operation(call, &|| NOW)
    })
}

/// The recorded decision of a new operation.
#[track_caller]
fn decide(
    ledger: &mut impl OperationLedger,
    identity: &str,
    asked: (&str, &str),
) -> OperationRecord {
    match send(ledger, identity, asked).unwrap() {
        Authorization::Permitted(authority) => authority.record().clone(),
        Authorization::Denied(record) => record,
        other => panic!("nothing was decided: {other:?}"),
    }
}

/// An upgraded ledger with a permit without an identity (1), an identified permit (2) and denial
/// (3), another identified permit (4) and a permit without an identity (5).
struct Records {
    site: Site,
    first: OperationRecord,
    denial: OperationRecord,
    second: OperationRecord,
}

fn records() -> Records {
    let site = Site::with_permit();
    SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn).unwrap();
    let mut writer = site.strict();
    let first = decide(&mut writer, "order-1", PERMIT);
    let denial = decide(&mut writer, "order-2", DENIAL);
    let second = decide(&mut writer, "order-3", PERMIT);
    permit(&mut writer, 5).unwrap();
    Records {
        site,
        first,
        denial,
        second,
    }
}

/// Changes the file behind the ledger's back.
fn alter(path: &Path, sql: &str) {
    raw(path).execute_batch(sql).unwrap();
}

#[track_caller]
fn integrity<T: std::fmt::Debug>(result: Result<T, LedgerError>) -> String {
    match result {
        Err(LedgerError::Integrity(text)) => text,
        other => panic!("not an integrity error: {other:?}"),
    }
}

#[track_caller]
fn assert_integrity<T: std::fmt::Debug>(result: Result<T, OperationError>) {
    assert!(
        matches!(
            result,
            Err(OperationError::Ledger(LedgerError::Integrity(_)))
        ),
        "{result:?}"
    );
}

#[test]
fn hf207_audit_counts_identified_permits_and_denials() {
    let Records {
        site,
        first,
        denial,
        second,
    } = records();
    let audit = audited(&site.ledger).unwrap();
    assert_eq!(audit.verified_receipts, 5);
    assert_eq!(audit.identified_operations, 3);
    let (witnessed, _) = site.audit().unwrap();
    assert_eq!(witnessed.identified_operations, 3);
    let kinds = [&first, &denial, &second].map(|one| (one.position(), one.is_permit()));
    assert_eq!(kinds, [(2, true), (3, false), (4, true)]);
}

/// Each change of one identity record breaks the audit at the entry that it belongs to.
#[test]
fn hf207_audit_names_the_entry_of_each_altered_identity() {
    let site = records().site;
    let original = fs::read(&site.ledger).unwrap();
    let changes = [
        (
            "DELETE FROM operations WHERE entry_seq = 2",
            "seq 2: entry_hash mismatch",
        ),
        (
            "DELETE FROM operations WHERE entry_seq = 3",
            "seq 3: entry_hash mismatch",
        ),
        (
            "UPDATE operations SET commitment = zeroblob(32) WHERE entry_seq = 2",
            "seq 2: entry_hash mismatch",
        ),
        (
            "UPDATE operations SET identity_digest = zeroblob(32) WHERE entry_seq = 2",
            "seq 2: entry_hash mismatch",
        ),
        (
            "UPDATE operations SET actor_key = 'ed25519:bb' WHERE entry_seq = 2",
            "seq 2: operation identity of another actor than the receipt's",
        ),
        // Added to an entry without one, and moved to it.
        (
            "INSERT INTO operations SELECT 5, actor_key, zeroblob(32), commitment FROM operations WHERE entry_seq = 2",
            "seq 5: entry_hash mismatch",
        ),
        (
            "UPDATE operations SET entry_seq = 1 WHERE entry_seq = 2",
            "seq 1: entry_hash mismatch",
        ),
        // Copied beside an entry that does not exist, for another actor.
        (
            "INSERT INTO operations SELECT 9, 'ed25519:bb', identity_digest, commitment FROM operations WHERE entry_seq = 2",
            "seq 9: operation identity without a decision",
        ),
        (
            "UPDATE operations SET commitment = zeroblob(31) WHERE entry_seq = 2",
            "seq 2: invalid operations.commitment",
        ),
        (
            "UPDATE operations SET identity_digest = 'text' WHERE entry_seq = 2",
            "seq 2: invalid operations.identity_digest",
        ),
        (
            "UPDATE operations SET actor_key = X'00' WHERE entry_seq = 2",
            "operations.actor_key",
        ),
    ];
    for (sql, expected) in changes {
        fs::write(&site.ledger, &original).unwrap();
        audited(&site.ledger).unwrap();
        alter(&site.ledger, sql);
        let text = integrity(audited(&site.ledger));
        assert!(text.contains(expected), "{sql}: {text}");
    }
}

/// Whoever also recomputes the later hashes passes an audit of the file alone. A checkpoint from
/// after the record still shows the change: that of a later permit, or that of a revocation.
#[test]
fn hf207_retained_checkpoint_shows_a_recomputed_ledger() {
    type Later = fn(&mut Writer);
    let later: [Later; 2] = [
        |writer| {
            permit(writer, 5).unwrap();
        },
        |writer| {
            revoke(writer, "unrelated").unwrap();
        },
    ];
    for witness in later {
        let site = Site::with_permit();
        SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn).unwrap();
        // The identified permit itself has no checkpoint under this policy.
        let mut writer = site.writer(every_second(true));
        decide(&mut writer, "order-1", PERMIT);
        assert_eq!(site.log_lines().len(), 1);
        witness(&mut writer);
        drop(writer);
        assert_eq!(site.log_lines().len(), 2);
        site.audit().unwrap();

        alter(&site.ledger, "DELETE FROM operations");
        rehash_entries(&raw(&site.ledger));
        assert_eq!(audited(&site.ledger).unwrap().identified_operations, 0);
        let failure = site.audit().unwrap_err();
        assert!(
            matches!(&failure.error, LedgerError::Integrity(_)),
            "{:?}",
            failure.error
        );
    }
}

#[test]
fn hf207_second_record_of_one_identity_is_impossible() {
    const COPY: &str = "INSERT INTO operations SELECT 5, actor_key, identity_digest, commitment FROM operations WHERE entry_seq = 2";
    let site = records().site;
    let refused = raw(&site.ledger).execute_batch(COPY).unwrap_err();
    assert_eq!(
        refused.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation)
    );
    audited(&site.ledger).unwrap();

    // Behind the schema: without the constraint and its index for as long as the copy takes.
    let conn = raw(&site.ledger);
    let page: i64 = conn
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE name = 'sqlite_autoindex_operations_1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let ddl: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'operations'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let open = ddl.replace(", UNIQUE (actor_key, identity_digest)", "");
    assert_ne!(open, ddl);
    let set_ddl = |sql: &str| {
        let conn = raw(&site.ledger);
        conn.execute_batch("PRAGMA writable_schema = ON").unwrap();
        conn.execute(
            "UPDATE sqlite_master SET sql = ?1 WHERE name = 'operations'",
            [sql],
        )
        .unwrap();
        conn
    };
    drop(conn);
    let conn = set_ddl(&open);
    conn.execute_batch(
        "DELETE FROM sqlite_master WHERE name = 'sqlite_autoindex_operations_1';
         PRAGMA schema_version = 1000;",
    )
    .unwrap();
    drop(conn);
    alter(&site.ledger, COPY);
    let conn = set_ddl(&ddl);
    conn.execute(
        "INSERT INTO sqlite_master VALUES ('index', 'sqlite_autoindex_operations_1', 'operations', ?1, NULL)",
        params![page],
    )
    .unwrap();
    conn.execute_batch("PRAGMA schema_version = 1001;").unwrap();
    drop(conn);
    let text = integrity(audited(&site.ledger));
    assert!(
        text.contains("index sqlite_autoindex_operations_1"),
        "{text}"
    );
}

#[test]
fn hf207_read_finds_each_record_and_gives_no_authority() {
    let Records {
        site,
        first,
        denial,
        second,
    } = records();
    let before = site.state();
    let read = SqliteLedger::open_read_only(&site.ledger).unwrap();
    for (identity, record) in [("order-1", first), ("order-2", denial), ("order-3", second)] {
        let found: Option<OperationRecord> = read
            .find_operation(&key(LEAF), &operation(identity))
            .unwrap();
        assert_eq!(found, Some(record));
    }
    for (actor, identity) in [(LEAF, "order-4"), (MIDDLE, "order-1")] {
        let found = read.find_operation(&key(actor), &operation(identity));
        assert_eq!(found.unwrap(), None);
    }
    drop(read);
    assert_eq!(site.state(), before);
}

/// The positions of a transitioned ledger go on from its v1 history. A ledger that cannot tell says
/// so.
#[test]
fn hf207_read_needs_the_upgraded_layout() {
    let site = Site::new();
    copy_fixture("v1_calls.sqlite", site.ledger.clone());
    let find = |site: &Site| {
        let read = SqliteLedger::open_read_only(&site.ledger).unwrap();
        read.find_operation(&key(LEAF), &operation("order-1"))
    };
    let refused = find(&site).unwrap_err();
    assert!(
        matches!(
            refused,
            OperationError::Ledger(LedgerError::TransitionRequired(_))
        ),
        "{refused:?}"
    );
    let source = refused.source().expect("the ledger's error");
    assert_eq!(source.to_string(), refused.to_string());
    let earlier = transition(&site.ledger);
    let refused = find(&site).unwrap_err();
    assert!(
        matches!(refused, OperationError::NotUpgraded(_)),
        "{refused:?}"
    );

    SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn).unwrap();
    assert_eq!(find(&site).unwrap(), None);
    let record = decide(&mut site.plain(), "order-1", PERMIT);
    let v1_records = audited(&site.ledger).unwrap().verified_receipts as u64 - 1;
    assert!(v1_records > 0, "{earlier:?}");
    assert_eq!(record.position(), v1_records + 1);
    assert_eq!(find(&site).unwrap().as_ref(), Some(&record));

    // A replay and a check give the same position.
    let replayed = send(&mut site.plain(), "order-1", PERMIT).unwrap();
    assert!(
        matches!(&replayed, Authorization::Replayed(found) if *found == record),
        "{replayed:?}"
    );
    let mut ledger = site.plain();
    let fresh = lend("order-1", PERMIT, |call| {
        ledger.fresh_authority(call, &record, &|| NOW)
    });
    assert_eq!(fresh.unwrap().record(), &record);
}

/// One identity record is lost while its entry and its charge are kept. No operation is decided,
/// replayed, checked or reported as unknown on that ledger, whichever one is asked for.
#[test]
fn hf207_lost_identity_record_refuses_every_operation() {
    let Records {
        site,
        first,
        second,
        ..
    } = records();
    alter(&site.ledger, "DELETE FROM operations WHERE entry_seq = 2");
    let before = site.state();
    for (identity, asked) in [
        ("order-1", PERMIT),
        ("order-3", PERMIT),
        ("order-4", PERMIT),
        ("order-1", (MIDDLE, "ops-main")),
    ] {
        assert_integrity(send(&mut site.plain(), identity, asked));
        assert_integrity(send(&mut site.strict(), identity, asked));
    }
    for (identity, held) in [("order-1", &first), ("order-3", &second)] {
        let mut ledger = site.plain();
        let refused = lend(identity, PERMIT, |call| {
            ledger.fresh_authority(call, held, &|| NOW)
        });
        match refused {
            Err(FreshAuthorityError::Operation(err)) => assert_integrity::<()>(Err(err)),
            other => panic!("{other:?}"),
        }
        let read = SqliteLedger::open_read_only(&site.ledger).unwrap();
        assert_integrity(read.find_operation(&key(LEAF), &operation(identity)));
    }
    assert_eq!(site.state(), before);

    // A call without an identity gains no verification.
    let earlier = rows(&site.ledger).len();
    let (verdict, _) = permit(&mut open_unverified(&site.ledger), 9).unwrap();
    assert_eq!(verdict, handfest_core::Verdict::Permit);
    assert_eq!(rows(&site.ledger).len(), earlier + 1);
}

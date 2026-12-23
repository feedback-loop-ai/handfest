//! Quota counters against the charges that receipts commit: exact totals, races, alterations and
//! amounts that no decimal holds.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Barrier;

use handfest_core::ast::{MandateId, Scalar};
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate};
use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::revocation::RevocationTarget;
use handfest_core::Verdict;
use handfest_ledger::{
    CommittedSum, HistoryState, LedgerCoverage, LedgerError, LedgerFormat, SqliteLedger,
};
use rusqlite::Connection;

use common::{
    amounts, assert_denied, assert_recorded, audited, chain, copy_fixture, dec, edit_frame,
    file_digest, forge_record, frame, old_write, open_unverified, outside_request, raw,
    rehash_boundary, rehash_entries, request, revocation_of, run_child, upgrade, verified,
    UnverifiedStandIn, LEAF, MIDDLE, NOW, ROOT, SUM_LIMITS,
};

/// The counters of a ledger as one comparable text: calls, then sums with committed and stored.
fn totals(coverage: &LedgerCoverage) -> String {
    let calls = coverage
        .calls
        .iter()
        .map(|call| format!("{}={}/{}", call.mandate_id, call.committed, call.stored));
    let sums = coverage.sums.iter().map(|sum| {
        let committed = match sum.committed {
            CommittedSum::Exact(amount) => amount.to_string(),
            CommittedSum::NotRecorded => "not recorded".to_string(),
            CommittedSum::NotRepresentable => "not representable".to_string(),
        };
        format!(
            "{} {} {}={committed}/{}",
            sum.mandate_id, sum.unit, sum.field, sum.stored
        )
    });
    calls.chain(sums).collect::<Vec<_>>().join("; ")
}

/// Prints the totals that a separate process reads.
#[test]
fn totals_child() {
    if let Some(path) = std::env::var_os("HF110_CHILD_LEDGER") {
        println!(
            "TOTALS {}",
            totals(&audited(Path::new(&path)).unwrap().coverage)
        );
    }
}

fn totals_elsewhere(path: &Path) -> String {
    run_child("totals_child", path, "TOTALS ")
}

fn new_ledger() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    drop(SqliteLedger::open(&path).unwrap());
    (dir, path)
}

fn expected(root: MandateId, child: MandateId, by_mandate: [&[&str]; 2]) -> Vec<String> {
    let mut parts: Vec<_> = [root, child]
        .into_iter()
        .zip(by_mandate)
        .flat_map(|(id, parts)| parts.iter().map(move |part| format!("{id}{part}")))
        .collect();
    parts.sort();
    parts
}

fn sorted(text: &str) -> Vec<String> {
    let mut parts: Vec<_> = text.split("; ").map(str::to_string).collect();
    parts.sort();
    parts
}

#[test]
fn story_amounts_reconcile_in_another_process() {
    let limits = [
        "LIMIT 5.0 USD sum(resource.amount)\n",
        "LIMIT 5.0 USD sum(resource.amount)\n  AND 3.0 EUR sum(resource.fee)\n",
    ];
    let chain = chain(limits);
    let (_dir, path) = new_ledger();
    let mut ledger = open_unverified(&path);
    let mut charge = |usd, eur, at| {
        let (verdict, receipt) = ledger
            .evaluate_and_record(&chain, &request(), &amounts(usd, eur), at)
            .unwrap();
        assert_recorded(&receipt, &verdict);
        verdict
    };
    assert_eq!(charge("3.0", "1.0", NOW), Verdict::Permit);
    // Four retries of 2 USD and 2 EUR, of which one still fits.
    let permits = (1..=4)
        .filter(|at| charge("2.0", "2.0", NOW + at) == Verdict::Permit)
        .count();
    assert_eq!(permits, 1);
    let before = totals_elsewhere(&path);
    assert_eq!(
        sorted(&before),
        expected(
            chain[0].ast.mandate_id(),
            chain[1].ast.mandate_id(),
            [
                &["=2/2", " USD resource.amount=5.0/5.0"],
                &[
                    "=2/2",
                    " EUR resource.fee=3.0/3.0",
                    " USD resource.amount=5.0/5.0"
                ],
            ]
        )
    );
    assert!(matches!(
        charge("1.0", "0.0", NOW + 9),
        Verdict::Deny { .. }
    ));
    assert_eq!(totals_elsewhere(&path), before);
}

/// Three hops: call limits only, two keys that share a unit, and one that shares a field.
fn mixed_chain() -> Vec<VerifiedMandate> {
    let hop = |parent: Option<MandateId>, from: &str, to: &str, hops: &str, limits: &str| {
        let parent = parent.map_or(String::new(), |id| format!("PARENT {id}\n"));
        verified(&format!(
            "HANDFEST v1\n{parent}FROM {from}\nTO {to}\nDELEGATION max {hops}\nALLOW pay.transfer\nON account \"ops-main\"\n{limits}"
        ))
    };
    let spare = "ed25519:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let org = format!("org \"acme\" (key: {ROOT})");
    let treasury = format!("agent \"treasury\" (key: {MIDDLE})");
    let desk = format!("agent \"desk\" (key: {spare})");
    let worker = format!("agent \"worker\" (key: {LEAF})");
    let root = hop(None, &org, &treasury, "2 hops", "LIMIT 6 calls\n");
    let middle = hop(
        Some(root.ast.mandate_id()),
        &treasury,
        &desk,
        "1 hop",
        "LIMIT 6 calls\n  AND 10.0 USD sum(resource.amount)\n  AND 4.0 USD sum(resource.fee)\n",
    );
    let leaf = hop(
        Some(middle.ast.mandate_id()),
        &desk,
        &worker,
        "0 hops",
        "LIMIT 6 calls\n  AND 10.0 USD sum(resource.amount)\n  AND 9.0 EUR sum(resource.amount)\n  AND 4.0 USD sum(resource.fee)\n",
    );
    vec![root, middle, leaf]
}

const TINY: &str = "0.0000000000000000000000000001";

#[test]
fn mixed_history_reconciles_and_denials_charge_nothing() {
    let chain = mixed_chain();
    let (_dir, path) = new_ledger();
    let mut ledger = open_unverified(&path);
    for (usd, fee) in [("2.5", "0.0"), (TINY, "1.25"), ("1.0", TINY)] {
        let (verdict, receipt) = ledger
            .evaluate_and_record(&chain, &request(), &amounts(usd, fee), NOW)
            .unwrap();
        assert_eq!(verdict, Verdict::Permit);
        assert_recorded(&receipt, &verdict);
    }
    let amount = "3.5000000000000000000000000001";
    let fee = "1.2500000000000000000000000001";
    let sum =
        |unit: &str, field: &str, total: &str| format!(" {unit} resource.{field}={total}/{total}");
    let ids: Vec<_> = chain.iter().map(|hop| hop.ast.mandate_id()).collect();
    let mut wanted = vec![format!("{}=3/3", ids[0])];
    for id in &ids[1..] {
        wanted.push(format!("{id}=3/3"));
        wanted.push(format!("{id}{}", sum("USD", "amount", amount)));
        wanted.push(format!("{id}{}", sum("USD", "fee", fee)));
    }
    wanted.push(format!("{}{}", ids[2], sum("EUR", "amount", amount)));
    wanted.sort();
    let before = totals_elsewhere(&path);
    assert_eq!(sorted(&before), wanted);

    let mut records = 3;
    let mut check =
        |ledger: &mut SqliteLedger<UnverifiedStandIn>, code, verdict, receipt: ReceiptV2| {
            let Verdict::Deny { reason } = verdict else {
                panic!("{code:?} was permitted");
            };
            assert_eq!(receipt.verdict(), VerdictV2::Deny(code), "{reason}");
            assert!(receipt.charges().is_empty());
            let listed = ledger.list_receipts().unwrap();
            assert_eq!(listed.len(), records + 1);
            assert_denied(&listed[records], &reason);
            assert_eq!(listed[records].receipt().as_v2(), Some(&receipt));
            records += 1;
            assert_eq!(totals_elsewhere(&path), before, "{code:?}: {reason}");
        };
    let requests = denied_chains_and_requests(&chain);
    for case in requests.into_iter().chain(denied_facts(&chain)) {
        let mut revoked = RevocationSnapshot::new();
        if let Some(target) = case.revoked {
            revoked.insert(revocation_of(target, NOW)).unwrap();
        }
        let (verdict, receipt) = ledger
            .evaluate_and_record_with_revocations(
                &case.chain,
                &case.request,
                &case.facts,
                &revoked,
                case.at,
            )
            .unwrap_or_else(|err| panic!("{:?}: {err}", case.code));
        check(&mut ledger, case.code, verdict, receipt);
    }
    let reason = "refused before the gate".to_string();
    let receipt = ledger
        .record_denial(vec![], &request(), NOW, reason.clone())
        .unwrap();
    check(
        &mut ledger,
        RefusalCode::PreGate,
        Verdict::Deny { reason },
        receipt,
    );
    // Three more permits use the six calls up.
    for _ in 0..3 {
        let facts = amounts("0.0", "0.0");
        let recorded = ledger.evaluate_and_record(&chain, &request(), &facts, NOW);
        assert_eq!(recorded.unwrap().0, Verdict::Permit);
    }
    let before = totals_elsewhere(&path);
    let (verdict, receipt) = ledger
        .evaluate_and_record(&chain, &request(), &amounts("0.0", "0.0"), NOW)
        .unwrap();
    assert!(matches!(verdict, Verdict::Deny { .. }));
    assert_eq!(
        receipt.verdict(),
        VerdictV2::Deny(RefusalCode::CallQuotaExhausted)
    );
    assert_eq!(totals_elsewhere(&path), before);
}

/// One request that must be denied with an exact class.
struct Denied {
    code: RefusalCode,
    chain: Vec<VerifiedMandate>,
    request: ActionRequest,
    facts: VerifiedFacts,
    revoked: Option<RevocationTarget>,
    at: i64,
}

fn where_chain(predicate: &str) -> Vec<VerifiedMandate> {
    vec![verified(&format!(
        "HANDFEST v1\nFROM org \"acme\" (key: {ROOT})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\nWHERE {predicate}\nLIMIT 9 calls\n"
    ))]
}

/// A request that nothing but its one change refuses.
fn good_request(chain: &[VerifiedMandate], code: RefusalCode) -> Denied {
    Denied {
        code,
        chain: chain.to_vec(),
        request: request(),
        facts: amounts("0.5", "0.5"),
        revoked: None,
        at: NOW,
    }
}

/// A request for each class that a chain, a revocation or a field of the request can reach.
fn denied_chains_and_requests(chain: &[VerifiedMandate]) -> Vec<Denied> {
    use RefusalCode as Code;

    let good = |code| good_request(chain, code);
    let asking = |code, change: fn(&mut ActionRequest)| {
        let mut case = good(code);
        change(&mut case.request);
        case
    };
    let mut late_proof = good(Code::InvalidProof);
    late_proof.at = NOW + 1_000_000;
    let mut widened = chain.to_vec();
    widened[1] = verified(&format!(
        "HANDFEST v1\nPARENT {}\nFROM agent \"treasury\" (key: {MIDDLE})\nTO agent \"desk\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\nLIMIT 600 calls\n",
        chain[0].ast.mandate_id()
    ));
    widened.truncate(2);
    let revoked = |code, target| Denied {
        revoked: Some(target),
        ..good(code)
    };
    let root = &chain[0].ast;
    vec![
        Denied {
            chain: Vec::new(),
            ..good(Code::EmptyChain)
        },
        Denied {
            chain: chain[1..].to_vec(),
            ..good(Code::InvalidRoot)
        },
        late_proof,
        Denied {
            chain: widened,
            ..good(Code::Attenuation)
        },
        asking(Code::ActorMismatch, |request| {
            request.actor_key = common::key(ROOT)
        }),
        revoked(
            Code::RevokedMandate,
            RevocationTarget::Mandate(root.mandate_id()),
        ),
        revoked(
            Code::RevokedKey,
            RevocationTarget::Key(root.from().key().clone()),
        ),
        asking(Code::InvalidAction, |request| {
            request.action = "Pay Transfer".to_string()
        }),
        asking(Code::InvalidResourceKind, |request| {
            request.resource_kind = "Acc ount".to_string();
        }),
        asking(Code::InvalidResourceId, |request| {
            request.resource_id = "ops\nmain".to_string()
        }),
        asking(Code::ActionOutsideMandate, |request| {
            request.action = "pay.refund".to_string();
        }),
        asking(Code::ResourceOutsideMandate, |request| {
            *request = outside_request();
        }),
    ]
}

/// A request for each class that a fact or a counter can reach.
fn denied_facts(chain: &[VerifiedMandate]) -> Vec<Denied> {
    use RefusalCode as Code;

    let with_facts = |code, facts| Denied {
        facts,
        ..good_request(chain, code)
    };
    let with_predicate = |code, predicate: &str, facts| Denied {
        chain: where_chain(predicate),
        facts,
        ..good_request(chain, code)
    };
    let fact = |name: &str, value| VerifiedFacts::new().with(name, value);
    vec![
        with_predicate(
            Code::MissingPredicateFact,
            "resource.state == \"open\"",
            VerifiedFacts::new(),
        ),
        with_predicate(
            Code::InvalidPredicateFactType,
            "resource.state == \"open\"",
            fact("resource.state", Scalar::Bool(true)),
        ),
        with_predicate(
            Code::PredicateFailed,
            "resource.state == \"open\"",
            fact("resource.state", Scalar::Str("shut".to_string())),
        ),
        with_predicate(
            Code::InvalidPredicateTimestamp,
            "resource.due >= 2026-11-24T17:10:00Z",
            fact("resource.due", Scalar::Timestamp(i64::MAX)),
        ),
        with_facts(Code::MissingSumFact, VerifiedFacts::new()),
        with_facts(
            Code::InvalidSumFactType,
            amounts("1.0", "1.0").with("resource.amount", Scalar::Bool(true)),
        ),
        with_facts(Code::NegativeSumFact, amounts("-1.0", "1.0")),
        with_facts(
            Code::SumOverflow,
            amounts("99999999999999999999999999999.0", "0.0"),
        ),
        with_facts(Code::SumQuotaExceeded, amounts("100.0", "0.0")),
    ]
}

fn file_system(path: &Path) -> String {
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    mounts
        .lines()
        .filter_map(|line| {
            let mut words = line.split(' ');
            Some((words.nth(1)?, words.next()?))
        })
        .filter(|(mount, _)| path.starts_with(mount))
        .max_by_key(|(mount, _)| mount.len())
        .map_or("unknown".to_string(), |(_, kind)| kind.to_string())
}

/// What each of the four writers of one trial was told.
enum Told {
    Permit,
    Denial,
    Refused(String),
}

fn race(path: &Path, chain: &[VerifiedMandate]) -> Vec<Told> {
    let barrier = Barrier::new(4);
    let write = |writer: i64| {
        let ledger = SqliteLedger::open(path);
        barrier.wait();
        let decision = ledger.and_then(|mut ledger| {
            ledger.evaluate_and_record(chain, &request(), &amounts("2.0", "1.0"), NOW + writer)
        });
        match decision {
            Ok((Verdict::Permit, _)) => Told::Permit,
            Ok((Verdict::Deny { .. }, _)) => Told::Denial,
            Err(err) => Told::Refused(err.to_string()),
        }
    };
    std::thread::scope(|scope| {
        let writers = [0, 1, 2, 3].map(|writer| scope.spawn(move || write(writer)));
        writers.map(|writer| writer.join().unwrap()).into()
    })
}

#[test]
fn four_writer_races() {
    // Two of four charges of 2 USD fit into 5 USD.
    let chain = chain([
        "LIMIT 5.0 USD sum(resource.amount)\n",
        "LIMIT 5.0 USD sum(resource.amount)\n",
    ]);
    let (mut permits, mut denials, mut refusals) = (0, 0, 0);
    for trial in 0..48 {
        let (_dir, path) = new_ledger();
        if trial == 0 {
            println!("four_writer_races on {}", file_system(&path));
        }
        let told = race(&path, &chain);
        let permitted = told
            .iter()
            .filter(|told| matches!(told, Told::Permit))
            .count();
        let denied = told
            .iter()
            .filter(|told| matches!(told, Told::Denial))
            .count();
        for told in &told {
            if let Told::Refused(reason) = told {
                println!("trial {trial}: storage refusal: {reason}");
                refusals += 1;
            }
        }
        assert!(permitted <= 2, "trial {trial} admitted {permitted}");
        let snapshot = audited(&path).unwrap();
        assert_eq!(snapshot.verified_receipts, permitted + denied);
        assert_eq!(
            snapshot.coverage.sums.len(),
            if permitted == 0 { 0 } else { 2 }
        );
        for sum in &snapshot.coverage.sums {
            let charged = dec(&format!("{}.0", 2 * permitted));
            assert_eq!(sum.stored, charged);
            assert_eq!(sum.committed, CommittedSum::Exact(charged));
        }
        for call in &snapshot.coverage.calls {
            assert_eq!(call.stored, u64::try_from(permitted).unwrap());
        }
        permits += permitted;
        denials += denied;
    }
    println!("four_writer_races: 48 trials, {permits} permits, {denials} denials, {refusals} storage refusals");
}

/// Applies one alteration to a copy of `source` and requires an integrity refusal that names
/// `text` and leaves the file as it is.
#[track_caller]
fn assert_alteration_refused(source: &Path, text: &str, alter: impl FnOnce(&Connection)) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    fs::copy(source, &path).unwrap();
    let conn = raw(&path);
    alter(&conn);
    drop(conn);
    let digest = file_digest(&path);
    match audited(&path) {
        Err(LedgerError::Integrity(message)) => {
            assert!(message.contains(text), "{text:?} is not in {message:?}");
        }
        other => panic!("{text}: expected an integrity refusal, got {other:?}"),
    }
    assert_eq!(file_digest(&path), digest, "{text}");
}

fn sql(statement: &'static str) -> impl FnOnce(&Connection) {
    move |conn| assert!(conn.execute(statement, []).unwrap() > 0, "{statement}")
}

/// The transitioned `v1_sum` fixture with two v2 permits and a v2 denial after it.
fn transitioned_ledger() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = copy_fixture("v1_sum.sqlite", dir.path().join("ledger.sqlite"));
    upgrade(&path);
    let mut ledger = open_unverified(&path);
    let chain = chain(SUM_LIMITS);
    for (usd, eur) in [("1.5", "0.5"), ("2.5", "1.0"), ("90.0", "0.0")] {
        ledger
            .evaluate_and_record(&chain, &request(), &amounts(usd, eur), NOW + 10)
            .unwrap();
    }
    drop(ledger);
    (dir, path)
}

#[test]
fn every_alteration_is_refused() {
    let (_dir, path) = transitioned_ledger();
    let control = file_digest(&path);
    let snapshot = audited(&path).unwrap();
    assert_eq!(snapshot.verified_receipts, 6);
    assert_eq!(file_digest(&path), control);
    let refused = |text, alter: fn(&Connection)| assert_alteration_refused(&path, text, alter);

    // Counters.
    refused("quota_sums mismatch", |conn| {
        let total: String = conn
            .query_row("SELECT total FROM quota_sums WHERE unit = 'EUR'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(total, "3.0");
        conn.execute(
            "UPDATE quota_sums SET total = '3.0000000000000000000000000001' WHERE unit = 'EUR'",
            [],
        )
        .unwrap();
    });
    refused("missing quota_sums row", |conn| {
        sql("DELETE FROM quota_sums WHERE unit = 'EUR'")(conn);
    });
    refused("unexpected quota_sums row", |conn| {
        sql(
            "INSERT INTO quota_sums SELECT mandate_id, 'CHF', field, '0.0' FROM quota_sums LIMIT 1",
        )(conn);
    });
    refused("quota_calls mismatch", |conn| {
        sql("UPDATE quota_calls SET calls = calls + 1")(conn);
    });
    refused("missing quota_calls row", |conn| {
        sql("DELETE FROM quota_calls WHERE rowid = 1")(conn);
    });
    refused("unexpected quota_calls row", |conn| {
        conn.execute(
            "INSERT INTO quota_calls VALUES (?1, 1)",
            [MandateId::sha256(b"another").to_string()],
        )
        .unwrap();
    });
    // Reasons.
    refused("entry_hash mismatch", |conn| {
        sql("UPDATE receipts_v2 SET detail = 'another reason' WHERE detail IS NOT NULL")(conn);
    });
    refused("permit record unexpectedly contains a reason", |conn| {
        sql("UPDATE receipts_v2 SET detail = 'added' WHERE seq = 2")(conn);
        rehash_entries(conn);
    });
    refused("denial record is missing its reason", |conn| {
        sql("UPDATE receipts_v2 SET detail = NULL WHERE seq = 3")(conn);
        rehash_entries(conn);
    });
    // The boundary.
    refused("boundary_hash mismatch", |conn| {
        sql("UPDATE coverage_boundary SET boundary_hash = 'sha256:0000000000000000000000000000000000000000000000000000000000000000'")(conn);
        rehash_entries(conn);
    });
    refused("carried_calls mismatch", |conn| {
        sql("UPDATE carried_calls SET calls = calls + 1")(conn);
        sql("UPDATE quota_calls SET calls = calls + 1")(conn);
    });
    refused("coverage boundary mismatch", |conn| {
        sql("UPDATE coverage_boundary SET v1_count = v1_count - 1")(conn);
        rehash_boundary(conn);
    });
    // Only the comparison with the v1 permits can refuse these two.
    refused("carried_calls mismatch", |conn| {
        sql("UPDATE carried_calls SET calls = calls + 1")(conn);
        sql("UPDATE quota_calls SET calls = calls + 1")(conn);
        rehash_boundary(conn);
    });
    refused("unexpected carried_sums row", |conn| {
        let id = MandateId::sha256(b"another").to_string();
        for table in ["carried_sums", "quota_sums"] {
            let insert =
                format!("INSERT INTO {table} VALUES (?1, 'USD', 'resource.amount', '1.0')");
            conn.execute(&insert, [&id]).unwrap();
        }
        rehash_boundary(conn);
    });
}

#[test]
fn every_altered_record_is_refused() {
    let (_dir, path) = transitioned_ledger();
    let refused = |text, alter: fn(&Connection)| assert_alteration_refused(&path, text, alter);
    refused("non-contiguous receipt seq: expected 2, got 3", |conn| {
        sql("DELETE FROM receipts_v2 WHERE seq = 2")(conn)
    });
    refused("sqlite_sequence high-water mark", |conn| {
        sql("DELETE FROM receipts_v2 WHERE seq = (SELECT MAX(seq) FROM receipts_v2)")(conn);
    });
    refused("seq 3: receipt predecessor mismatch", |conn| {
        sql("DELETE FROM receipts_v1 WHERE seq = 3")(conn)
    });
    refused("seq 3: receipt_hash mismatch", |conn| {
        sql("UPDATE receipts_v1 SET verdict = 'permit', deny_reason = NULL WHERE seq = 3")(conn);
    });
    refused("seq 7: receipt predecessor mismatch", |conn| {
        let bytes = frame(conn, 2);
        conn.execute(
            "INSERT INTO receipts_v2 (frame, detail, entry_hash) VALUES (?1, NULL, 'sha256:00')",
            [bytes],
        )
        .unwrap();
    });
    // A charge changed inside a record that is hashed again.
    refused("seq 6: receipt predecessor mismatch", |conn| {
        let edited = edit_frame(&frame(conn, 2), b"1.0", b"0.9");
        forge_record(conn, 2, &edited);
    });
    refused("quota_sums mismatch", |conn| {
        let last_permit = edit_frame(&frame(conn, 2), b"1.0", b"0.9");
        sql("DELETE FROM receipts_v2 WHERE seq > 2")(conn);
        sql("UPDATE sqlite_sequence SET seq = 2 WHERE name = 'receipts_v2'")(conn);
        forge_record(conn, 2, &last_permit);
    });
}

#[test]
fn track_record_counts_equal_those_of_v1() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy_fixture("v1_sum.sqlite", dir.path().join("ledger.sqlite"));
    let actor = common::key(LEAF);
    let read = || {
        let ledger = SqliteLedger::open_read_only(&path).unwrap();
        ledger.track_record(&actor).unwrap()
    };
    let before = read();
    upgrade(&path);
    assert_eq!(read(), before);
    let mut ledger = open_unverified(&path);
    let chain = chain(SUM_LIMITS);
    for (request, permitted) in [(request(), true), (outside_request(), false)] {
        let (verdict, _) = ledger
            .evaluate_and_record(&chain, &request, &amounts("1.0", "1.0"), NOW + 10)
            .unwrap();
        assert_eq!(verdict == Verdict::Permit, permitted);
    }
    let after = read();
    assert_eq!(after.permits, before.permits + 1);
    assert_eq!(after.denies, before.denies + 1);
}

#[test]
fn large_sum_after_a_carried_fraction() {
    let limit = "LIMIT 20000000000000000000000000000000000000.0 USD sum(resource.amount)\n";
    let chain = chain([limit, limit]);
    let dir = tempfile::tempdir().unwrap();
    let path = copy_fixture("v1_empty.sqlite", dir.path().join("ledger.sqlite"));
    let carried = "0.9999999999999999999999999999";
    let verdict = old_write(&mut raw(&path), &chain, &amounts(carried, "0.0"), NOW).unwrap();
    assert_eq!(verdict, Verdict::Permit);
    upgrade(&path);
    let mut ledger = open_unverified(&path);
    for usd in [TINY, "10000000000000000000000000000000000000.0"] {
        let (verdict, receipt) = ledger
            .evaluate_and_record(&chain, &request(), &amounts(usd, "0.0"), NOW + 10)
            .unwrap();
        assert_recorded(&receipt, &verdict);
        assert_eq!(verdict, Verdict::Permit, "{usd}");
    }
    let coverage = audited(&path).unwrap().coverage;
    assert_eq!(
        (coverage.format, coverage.history),
        (LedgerFormat::V2, HistoryState::Partial)
    );
    assert_eq!(coverage.sums.len(), 2);
    for sum in coverage.sums {
        assert_eq!(sum.history, HistoryState::Partial);
        assert_eq!(sum.carried, Some(dec(carried)));
        assert_eq!(sum.stored, dec("10000000000000000000000000000000000001.0"));
        assert_eq!(sum.committed, CommittedSum::NotRepresentable);
    }
}

/// Takes the mandates out of the stored v1 record `seq`, under a hash that fits the change.
fn drop_v1_chain(conn: &Connection, seq: usize) {
    let path = conn.path().map(PathBuf::from).unwrap();
    let ledger = SqliteLedger::open_read_only(&path).unwrap();
    let decisions = ledger.list_receipts().unwrap();
    let mut receipt = decisions[seq - 1].receipt().as_v1().unwrap().clone();
    receipt.chain_ids.clear();
    let update = "UPDATE receipts_v1 SET chain_ids_json = '[]', receipt_hash = ?1 WHERE seq = ?2";
    let hash = receipt.compute_hash().to_string();
    let seq = i64::try_from(seq).unwrap();
    assert_eq!(conn.execute(update, (hash, seq)).unwrap(), 1);
}

#[test]
fn damaged_boundary_links_and_frames_are_refused() {
    let (_dir, path) = transitioned_ledger();
    let refused = |text, alter: fn(&Connection)| assert_alteration_refused(&path, text, alter);
    refused("missing coverage_boundary row", |conn| {
        sql("DELETE FROM coverage_boundary")(conn);
    });
    // The count still fits, so only the comparison of the last hash can refuse this.
    refused("coverage boundary mismatch", |conn| {
        sql("UPDATE coverage_boundary SET v1_tip_hash = (SELECT receipt_hash FROM receipts_v1 WHERE seq = 1)")(conn);
        rehash_boundary(conn);
    });
    refused("seq 3: broken prev_receipt_hash link", |conn| {
        sql("UPDATE receipts_v1 SET prev_receipt_hash = (SELECT receipt_hash FROM receipts_v1 WHERE seq = 1) WHERE seq = 3")(conn);
    });
    refused(
        "seq 1: permit receipt must have non-empty chain_ids",
        |conn| drop_v1_chain(conn, 1),
    );
    refused("invalid BLOB value in receipts_v2.frame", |conn| {
        sql("UPDATE receipts_v2 SET frame = 'text' WHERE seq = 1")(conn);
    });
}

#[test]
fn debug_text_of_a_decision_withholds_its_reason() {
    let (_dir, path) = transitioned_ledger();
    let ledger = SqliteLedger::open_read_only(&path).unwrap();
    let decisions = ledger.list_receipts().unwrap();
    // One denial of each format.
    for at in [2, 5] {
        let reason = decisions[at].reason().unwrap();
        let text = format!("{:?}", decisions[at]);
        assert!(text.contains("has_reason: true"), "{text}");
        assert!(!text.contains(reason), "{text}");
    }
    assert!(format!("{:?}", decisions[0]).contains("has_reason: false"));
}

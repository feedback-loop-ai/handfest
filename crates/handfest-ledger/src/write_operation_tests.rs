//! The clock, the lock and the injected failures of the identified call and of the check for fresh
//! authority. Every case is ordered by the write lock and by fault steps, never by time.

use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use handfest_core::ast::{Decimal, MandateId};
use handfest_core::gate::{QuotaSnapshot, RevocationSnapshot, VerifiedMandate};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::revocation::RevocationTarget;
use handfest_core::select::CandidateSet;
use rusqlite::ErrorCode;

use super::remove_charges;
use crate::log_files::faults::{self, Step};
use crate::operations::find_recorded;
use crate::test_common::{
    amounts, audited, chain, fault_child_environment, key, passed_in_own_process, raw,
    rehash_entries, request, revocation, revocation_of, rows, run_fault_child, verified, Site,
    UnverifiedStandIn, LEAF, MIDDLE, NOW, ROOT, SUM_LIMITS,
};
use crate::{
    Authorization, FreshAuthorityError, LedgerError, OperationCall, OperationError,
    OperationLedger, OperationRecord, SqliteLedger,
};

type Chain = Vec<VerifiedMandate>;

/// The first and the second time that a clock gives. The proofs of every grant end in between.
const EARLY: i64 = NOW;
const LATE: i64 = NOW + 200_000;
/// When a revocation takes effect, between the two.
const BETWEEN: i64 = NOW + 100;

/// What an identified call and a check for fresh authority are asked.
#[derive(Clone)]
struct Ask {
    identity: &'static str,
    chains: Vec<Chain>,
    actor: &'static str,
    resource: &'static str,
    usd: &'static str,
    extra: RevocationSnapshot,
}

impl Ask {
    fn new(identity: &'static str, chains: &[Chain]) -> Self {
        Self {
            identity,
            chains: chains.to_vec(),
            actor: LEAF,
            resource: "ops-main",
            usd: "20.0",
            extra: RevocationSnapshot::new(),
        }
    }

    fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    fn lend<T>(&self, run: impl FnOnce(OperationCall<'_>) -> T) -> T {
        let mut request = request();
        request.actor_key = key(self.actor);
        request.resource_id = self.resource.to_string();
        run(OperationCall {
            operation: &OperationId::parse(self.identity).unwrap(),
            key: &CommitmentKey::new([0xc7; 32]),
            payload: Payload::Absent,
            candidates: &CandidateSet::new(key(LEAF), self.chains.clone()).unwrap(),
            request: &request,
            facts: &amounts(self.usd, "1.0"),
            extra_revocations: &self.extra,
            trust: None,
        })
    }

    fn send(
        &self,
        ledger: &mut dyn OperationLedger,
        now: &dyn Fn() -> i64,
    ) -> Result<Authorization, OperationError> {
        self.lend(|call| ledger.authorize_operation(call, now))
    }

    fn check(
        &self,
        ledger: &mut dyn OperationLedger,
        held: &OperationRecord,
        now: &dyn Fn() -> i64,
    ) -> Result<(), FreshAuthorityError> {
        let checked = self.lend(|call| ledger.fresh_authority(call, held, now))?;
        assert_eq!(checked.record(), held);
        Ok(())
    }

    /// Commits a permit at `EARLY` and returns its record.
    fn permitted(&self, ledger: &mut dyn OperationLedger) -> OperationRecord {
        match self.send(ledger, &|| EARLY) {
            Ok(Authorization::Permitted(authority)) => authority.record().clone(),
            other => panic!("no permit was committed: {other:?}"),
        }
    }
}

fn one() -> Vec<Chain> {
    vec![chain(["LIMIT 5 calls\n"; 2])]
}

fn several() -> Vec<Chain> {
    several_under("5 calls")
}

fn several_under(limit: &str) -> Vec<Chain> {
    let root = |name: &str| {
        vec![verified(&format!(
            "HANDFEST v1\nFROM org \"{name}\" (key: {ROOT})\nTO agent \"worker\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-main\"\nLIMIT {limit}\n"
        ))]
    };
    vec![root("one"), root("two")]
}

/// An upgraded ledger with a permit whose checkpoint is published.
fn upgraded() -> Site {
    let site = Site::with_permit();
    SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn).unwrap();
    site
}

/// The plain ledger of a site, or the witnessed one.
fn writer(site: &Site, witnessed: bool) -> Box<dyn OperationLedger> {
    if witnessed {
        Box::new(site.strict())
    } else {
        Box::new(site.plain())
    }
}

/// Requires that a second connection, which waits for nothing, cannot take the write lock.
#[track_caller]
fn assert_write_locked(ledger: &Path) {
    let other = raw(ledger);
    other.busy_timeout(Duration::ZERO).unwrap();
    let refused = other.execute_batch("BEGIN IMMEDIATE").unwrap_err();
    assert_eq!(
        refused.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy),
        "{refused:?}"
    );
}

/// A clock that gives `EARLY` until a call has passed `step`, and `late` from then on. Each reading
/// requires the write lock and is counted.
struct Clock {
    ledger: std::path::PathBuf,
    late: i64,
    passed: Rc<Cell<bool>>,
    readings: Cell<usize>,
}

impl Clock {
    fn turning_at(site: &Site, step: Step, late: i64) -> Self {
        let passed = Rc::new(Cell::new(false));
        let turn = Rc::clone(&passed);
        faults::visit_at(step, move || turn.set(true));
        Self {
            ledger: site.ledger.clone(),
            late,
            passed,
            readings: Cell::new(0),
        }
    }

    fn read(&self) -> i64 {
        assert_write_locked(&self.ledger);
        self.readings.set(self.readings.get() + 1);
        if self.passed.get() {
            self.late
        } else {
            EARLY
        }
    }
}

/// What makes every chain of a request faulty between the two times.
#[derive(Debug, Clone, Copy)]
enum Change {
    Expiry,
    StoredRevocation,
    ExtraRevocation,
}

impl Change {
    const fn code(self) -> RefusalCode {
        match self {
            Self::Expiry => RefusalCode::InvalidProof,
            Self::StoredRevocation | Self::ExtraRevocation => RefusalCode::RevokedMandate,
        }
    }

    const fn late(self) -> i64 {
        match self {
            Self::Expiry => LATE,
            Self::StoredRevocation | Self::ExtraRevocation => BETWEEN,
        }
    }

    fn apply(self, site: &Site, witnessed: bool, ask: &mut Ask) {
        for chain in &ask.chains {
            let target = RevocationTarget::Mandate(chain[0].ast.mandate_id());
            let revocation = revocation_of(target, BETWEEN);
            match self {
                Self::Expiry => {}
                Self::StoredRevocation => {
                    writer(site, witnessed)
                        .record_revocation(&revocation, &"ab".repeat(64))
                        .unwrap();
                }
                Self::ExtraRevocation => {
                    ask.extra.insert(revocation).unwrap();
                }
            }
        }
    }
}

fn charges(site: &Site) -> Vec<String> {
    let rows = rows(&site.ledger).into_iter();
    rows.filter(|row| row.starts_with("quota_")).collect()
}

/// The denial of `ask` under a clock that turns once the identity has been looked up.
#[track_caller]
fn assert_denied_late(site: &Site, ask: &Ask, change: Change, witnessed: bool) {
    let case = format!("{change:?} {} {witnessed}", ask.chains.len());
    let before = charges(site);
    let clock = Clock::turning_at(site, Step::OperationLookedUp, change.late());
    let result = ask.send(&mut *writer(site, witnessed), &|| clock.read());
    let Ok(Authorization::Denied(record)) = result else {
        panic!("{case}: {result:?}");
    };
    assert_eq!(clock.readings.get(), 1, "{case}");
    assert_eq!(record.receipt().timestamp(), change.late(), "{case}");
    assert_eq!(charges(site), before, "{case}");
    let reason = record.reason().unwrap();
    if let [_] = &ask.chains[..] {
        let code = change.code();
        assert_eq!(record.receipt().verdict(), VerdictV2::Deny(code), "{case}");
    } else {
        assert!(reason.starts_with("no_eligible_grant "), "{case}: {reason}");
        let refused = reason.matches(change.code().name()).count();
        assert_eq!(refused, ask.chains.len(), "{case}: {reason}");
    }
}

/// The refusal of a permit made before, under a clock that turns at the same place.
#[track_caller]
fn assert_refused_late(
    site: &Site,
    (ask, held): (&Ask, &OperationRecord),
    change: Change,
    witnessed: bool,
) {
    let case = format!("{change:?} {} {witnessed}", ask.chains.len());
    let before = site.state();
    let mut ledger = writer(site, witnessed);
    // The permit holds under the same clock for as long as it does not turn.
    let still = Clock::turning_at(site, Step::OperationLookedUp, EARLY);
    ask.check(&mut *ledger, held, &|| still.read()).unwrap();
    assert_eq!(still.readings.get(), 1, "{case}");

    let clock = Clock::turning_at(site, Step::OperationLookedUp, change.late());
    let refused = ask.check(&mut *ledger, held, &|| clock.read());
    assert!(
        matches!(
            &refused,
            Err(FreshAuthorityError::Refused { code, denial: None, .. }) if *code == change.code()
        ),
        "{case}: {refused:?}"
    );
    assert_eq!(clock.readings.get(), 1, "{case}");
    drop(ledger);
    assert_eq!(site.state(), before, "{case}");
}

#[test]
fn identified_call_reads_its_clock_after_the_lookup() {
    const CASE: &str = "identified_call_reads_its_clock_after_the_lookup";
    if passed_in_own_process(module_path!(), CASE) {
        return;
    }
    for chains in [one(), several()] {
        for witnessed in [false, true] {
            for change in [
                Change::Expiry,
                Change::StoredRevocation,
                Change::ExtraRevocation,
            ] {
                let site = upgraded();
                let mut earlier = Ask::new("earlier", &chains);
                let held = earlier.permitted(&mut *writer(&site, witnessed));
                change.apply(&site, witnessed, &mut earlier);
                assert_refused_late(&site, (&earlier, &held), change, witnessed);
                let now = earlier.clone().with(|ask| ask.identity = "now");
                assert_denied_late(&site, &now, change, witnessed);
            }

            // Another actor's request has no lookup, so its clock turns at the verification.
            let site = upgraded();
            let foreign = Ask::new("foreign", &chains).with(|ask| ask.actor = MIDDLE);
            let clock = Clock::turning_at(&site, Step::OperationVerified, LATE);
            let result = foreign.send(&mut *writer(&site, witnessed), &|| clock.read());
            let Ok(Authorization::ActorMismatch { receipt, .. }) = result else {
                panic!("{result:?}");
            };
            assert_eq!((receipt.timestamp(), clock.readings.get()), (LATE, 1));
        }
    }
}

fn no_clock() -> i64 {
    panic!("the clock was read without a judgment")
}

/// The call and the check, each of which must be refused by `cause` without a reading.
#[track_caller]
fn assert_both_refuse(
    ledger: &mut dyn OperationLedger,
    (ask, held): (&Ask, &OperationRecord),
    cause: fn(&OperationError) -> bool,
) {
    let refused = ask.send(ledger, &no_clock).unwrap_err();
    assert!(cause(&refused), "{refused:?}");
    match ask.check(ledger, held, &no_clock) {
        Err(FreshAuthorityError::Operation(refused)) => assert!(cause(&refused), "{refused:?}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn no_judgment_reads_no_clock() {
    if passed_in_own_process(module_path!(), "no_judgment_reads_no_clock") {
        return;
    }
    for witnessed in [false, true] {
        let site = upgraded();
        let ask = Ask::new("known", &one());
        let fresh = ask.clone().with(|ask| ask.identity = "fresh");
        let held = ask.permitted(&mut *writer(&site, witnessed));
        let mut ledger = writer(&site, witnessed);

        let replay = ask.send(&mut *ledger, &no_clock);
        assert!(
            matches!(&replay, Ok(Authorization::Replayed(record)) if *record == held),
            "{replay:?}"
        );
        let other = ask.clone().with(|ask| ask.resource = "ops-other");
        assert_both_refuse(&mut *ledger, (&other, &held), |err| {
            matches!(err, OperationError::Conflict)
        });

        let denied = other.with(|ask| ask.identity = "denied");
        let result = denied.send(&mut *ledger, &|| NOW);
        let Ok(Authorization::Denied(denial)) = result else {
            panic!("{result:?}");
        };
        let foreign = ask.clone().with(|ask| ask.actor = MIDDLE);
        let checks = [
            fresh.check(&mut *ledger, &held, &no_clock),
            denied.check(&mut *ledger, &denial, &no_clock),
            ask.check(&mut *ledger, &denial, &no_clock),
            foreign.check(&mut *ledger, &held, &no_clock),
        ];
        assert!(
            matches!(
                checks,
                [
                    Err(FreshAuthorityError::NoRecord),
                    Err(FreshAuthorityError::RecordedDenial),
                    Err(FreshAuthorityError::OtherRecord),
                    Err(FreshAuthorityError::ActorMismatch),
                ]
            ),
            "{checks:?}"
        );
        drop(ledger);

        // A record beside the log that is not published. The plain ledger does not look at it.
        if witnessed {
            let last = site.unpublish_last(false);
            assert!(!last.is_empty());
            for ask in [&ask, &fresh] {
                assert_both_refuse(&mut site.strict(), (ask, &held), |err| {
                    matches!(
                        err,
                        OperationError::Ledger(LedgerError::RepairRequired { .. })
                    )
                });
            }
            site.repair(false).unwrap();
        }

        let mut ledger = writer(&site, witnessed);
        ledger
            .record_revocation(&revocation("unrelated", NOW), &"ab".repeat(64))
            .unwrap();
        drop(ledger);
        for ask in [&ask, &fresh] {
            let mut unauthenticated = SqliteLedger::open(&site.ledger).unwrap();
            assert_both_refuse(&mut unauthenticated, (ask, &held), |err| {
                matches!(
                    err,
                    OperationError::Ledger(LedgerError::RevocationAuthentication { seq: 1, .. })
                )
            });
        }

        let sql = "UPDATE quota_calls SET calls = calls + 1";
        raw(&site.ledger).execute_batch(sql).unwrap();
        for ask in [&ask, &fresh] {
            assert_both_refuse(&mut *writer(&site, witnessed), (ask, &held), |err| {
                matches!(err, OperationError::Ledger(LedgerError::Integrity(_)))
            });
        }

        let site = Site::with_permit();
        assert_both_refuse(&mut *writer(&site, witnessed), (&ask, &held), |err| {
            matches!(err, OperationError::NotUpgraded(_))
        });
    }
}

/// The lookup belongs to the transaction that decides: nobody else can write between them.
#[test]
fn hf207_lookup_holds_the_write_lock() {
    let site = upgraded();
    let ask = Ask::new("known", &one());
    let visited = Rc::new(Cell::new(0));
    let visit = || {
        let (path, visited) = (site.ledger.clone(), Rc::clone(&visited));
        faults::visit_at(Step::OperationLookedUp, move || {
            assert_write_locked(&path);
            visited.set(visited.get() + 1);
        });
    };
    let mut ledger = site.plain();
    visit();
    let held = ask.permitted(&mut ledger);
    visit();
    let replay = ask.send(&mut ledger, &no_clock);
    assert!(
        matches!(replay, Ok(Authorization::Replayed(_))),
        "{replay:?}"
    );
    visit();
    ask.check(&mut ledger, &held, &|| EARLY).unwrap();
    assert_eq!(visited.get(), 3);
}

/// Another connection decides the same operation after this one has begun and before it holds the
/// lock. The later one finds its record.
#[test]
fn hf207_waiting_call_finds_the_record_made_meanwhile() {
    let site = upgraded();
    let ask = Ask::new("known", &one());
    let (first, mut other) = (ask.clone(), site.plain());
    faults::visit_at(Step::Begin, move || {
        first.permitted(&mut other);
    });
    let replay = ask.send(&mut site.plain(), &no_clock);
    assert!(
        matches!(replay, Ok(Authorization::Replayed(_))),
        "{replay:?}"
    );
    assert_eq!(audited(&site.ledger).unwrap().verified_receipts, 2);
}

/// A counter below a recorded charge fails the verification first, so only the step itself shows
/// that it refuses one.
#[test]
fn hf207_charge_above_its_counter_is_an_accounting_error() {
    let site = upgraded();
    let ask = Ask::new("sums", &[chain(SUM_LIMITS)]);
    let held = ask.permitted(&mut site.plain());
    let charges = held.receipt().charges();
    let usage = |calls: u64, usd: &str| {
        let mut usage = QuotaSnapshot::new();
        for hop in &ask.chains[0] {
            let id = hop.ast.mandate_id();
            usage.set_calls(id, calls);
            for (unit, field, total) in [
                ("USD", "resource.amount", usd),
                ("EUR", "resource.fee", "1.0"),
            ] {
                usage.set_sum(id, unit, field, Decimal::parse(total).unwrap());
            }
        }
        usage
    };
    let mut left = usage(3, "50.5");
    remove_charges(&mut left, charges).unwrap();
    for hop in &ask.chains[0] {
        let id = hop.ast.mandate_id();
        assert_eq!(left.calls_for(&id), 2);
        let sum = left.sum_for(&id, "USD", "resource.amount");
        assert_eq!(sum, Decimal::parse("30.5").unwrap());
    }
    for mut below in [usage(0, "50.5"), usage(3, "19.9")] {
        let refused = remove_charges(&mut below, charges);
        assert!(
            matches!(&refused, Err(LedgerError::QuotaAccounting(text)) if text.contains("below a recorded charge")),
            "{refused:?}"
        );
    }

    // The counter is far above the charge, but the difference has no exact value.
    let half = ask
        .clone()
        .with(|ask| (ask.identity, ask.usd) = ("half", "0.5"));
    let held = half.permitted(&mut site.plain());
    let mut huge = usage(3, "50.5");
    let id = ask.chains[0][0].ast.mandate_id();
    let most = Decimal::new(i128::MAX, 0).unwrap();
    huge.set_sum(id, "USD", "resource.amount", most);
    let refused = remove_charges(&mut huge, held.receipt().charges());
    assert!(
        matches!(&refused, Err(LedgerError::QuotaAccounting(text)) if text.contains("has no exact value")),
        "{refused:?}"
    );
}

/// The check judges the chain that was charged, whichever place it has among those offered, though
/// another one would permit by now.
#[test]
fn hf207_check_judges_the_recorded_chain() {
    let site = upgraded();
    let chains = several();
    let without = |chain: &Chain| {
        let target = RevocationTarget::Mandate(chain[0].ast.mandate_id());
        let mut extra = RevocationSnapshot::new();
        extra.insert(revocation_of(target, NOW)).unwrap();
        extra
    };
    for (identity, recorded, other) in [("one", 0, 1), ("two", 1, 0)] {
        let ask = Ask::new(identity, &chains);
        let other_revoked = ask.clone().with(|ask| ask.extra = without(&chains[other]));
        let held = other_revoked.permitted(&mut site.plain());
        let charged = chains[recorded][0].ast.mandate_id();
        assert_eq!(held.receipt().chain_ids(), [charged].as_slice());

        for still_good in [&other_revoked, &ask] {
            let checked = still_good.check(&mut site.plain(), &held, &|| EARLY);
            checked.unwrap();
        }
        let recorded_revoked = ask.with(|ask| ask.extra = without(&chains[recorded]));
        let refused = recorded_revoked.check(&mut site.plain(), &held, &|| EARLY);
        assert!(
            matches!(
                &refused,
                Err(FreshAuthorityError::Refused {
                    code: RefusalCode::RevokedMandate,
                    ..
                })
            ),
            "{refused:?}"
        );
    }
}

/// Each offered chain has its own period, and the call counts all of them.
#[test]
fn hf207_choice_counts_the_period_of_every_chain() {
    let site = upgraded();
    let chains = several_under("1 calls in any 1 hour");
    let charged: Vec<_> = ["first", "second"]
        .into_iter()
        .map(|identity| {
            let held = Ask::new(identity, &chains).permitted(&mut site.plain());
            held.receipt().chain_ids().to_vec()
        })
        .collect();
    assert_ne!(charged[0], charged[1]);
    let third = Ask::new("third", &chains).send(&mut site.plain(), &|| EARLY);
    assert!(matches!(&third, Ok(Authorization::Denied(_))), "{third:?}");
    // The period alone refused it: the same request is permitted once the hour is over.
    let later = Ask::new("later", &chains).send(&mut site.plain(), &|| EARLY + 3_601);
    assert!(
        matches!(&later, Ok(Authorization::Permitted(_))),
        "{later:?}"
    );
}

/// A writer of the file can make a record of a chain that its commitment does not offer. The check
/// judges no other chain in its place.
#[test]
fn hf207_record_of_an_unoffered_chain_gives_no_authority() {
    let site = upgraded();
    let (ask, other) = (Ask::new("known", &one()), Ask::new("known", &several()));
    let held = ask.permitted(&mut site.plain());
    let commitment = other.lend(|call| *call.commitment().as_bytes());
    let stored = |sql: &str| -> Vec<u8> {
        let conn = raw(&site.ledger);
        conn.query_row(sql, [], |row| row.get(0)).unwrap()
    };
    let frame = stored("SELECT frame FROM receipts_v2 WHERE seq = 2");
    let digest = stored("SELECT identity_digest FROM operations");
    let conn = raw(&site.ledger);
    rehash_entries(&conn);
    let previous: String = conn
        .query_row(
            "SELECT entry_hash FROM receipts_v2 WHERE seq = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let previous = MandateId::parse(&previous).unwrap();
    let mut entry = b"HANDFEST-LEDGER-OPERATION-ENTRY-v1\0".to_vec();
    entry.extend(previous.as_bytes());
    entry.extend(&frame[frame.len() - 32..]);
    entry.push(0);
    entry.extend(digest);
    entry.extend(commitment);
    let entry = MandateId::sha256(&entry).to_string();
    conn.execute(
        "UPDATE receipts_v2 SET entry_hash = ?1 WHERE seq = 2",
        [entry],
    )
    .unwrap();
    conn.execute("UPDATE operations SET commitment = ?1", [commitment])
        .unwrap();
    let refused = other.check(&mut site.plain(), &held, &no_clock);
    assert!(
        matches!(
            &refused,
            Err(FreshAuthorityError::Operation(OperationError::Ledger(
                LedgerError::Integrity(text)
            ))) if text == "a recorded permit names no chain of its commitment"
        ),
        "{refused:?}"
    );
}

/// The verification decodes every frame first, so only the lookup itself shows this refusal.
#[test]
fn hf207_lookup_refuses_a_corrupt_frame() {
    let site = upgraded();
    let ask = Ask::new("known", &one());
    ask.permitted(&mut site.plain());
    let conn = raw(&site.ledger);
    let find = || {
        let operation = OperationId::parse(ask.identity).unwrap();
        find_recorded(&conn, 0, &key(LEAF), &operation)
    };
    assert_eq!(find().unwrap().unwrap().1.position(), 2);
    conn.execute_batch("UPDATE receipts_v2 SET frame = X'00'")
        .unwrap();
    let refused = find().unwrap_err();
    assert!(
        matches!(&refused, LedgerError::Integrity(text) if text.starts_with("corrupt receipt frame: ")),
        "{refused:?}"
    );
}

/// The steps of a deciding call, in order.
const STEPS_BEFORE_COMMIT: [Step; 8] = [
    Step::Begin,
    Step::RevocationsRead,
    Step::OperationVerified,
    Step::OperationLookedUp,
    Step::EntryInserted,
    Step::CountersApplied,
    Step::OperationInserted,
    Step::Commit,
];
/// The further steps of a witnessed one before its commit, and those after it.
const STAGING: [Step; 4] = [
    Step::SetMode,
    Step::StageWrite,
    Step::StageSync,
    Step::StageDirectorySync,
];
const PUBLISHING: [Step; 5] = [
    Step::MarkRename,
    Step::MarkDirectorySync,
    Step::Append,
    Step::LogSync,
    Step::Remove,
];

/// The same call again ends with one entry, one identity and one charge, after the repair that the
/// ledger asks for where it asks for one.
#[track_caller]
fn assert_ends_with_one(site: &Site, ask: &Ask, witnessed: bool, case: &str) {
    let mut result = ask.send(&mut *writer(site, witnessed), &|| EARLY);
    if let Err(OperationError::Ledger(LedgerError::RepairRequired { .. })) = &result {
        assert!(witnessed, "{case}");
        if site.repair(false).is_err() {
            site.repair(true).unwrap();
        }
        result = ask.send(&mut *writer(site, witnessed), &|| EARLY);
    }
    let record = match result {
        Ok(Authorization::Permitted(authority)) => authority.record().clone(),
        Ok(Authorization::Replayed(record)) => record,
        other => panic!("{case}: {other:?}"),
    };
    assert_eq!((record.position(), record.is_permit()), (2, true), "{case}");
    let audit = audited(&site.ledger).unwrap();
    let counts = (audit.verified_receipts, audit.identified_operations);
    assert_eq!(counts, (2, 1), "{case}");
    for hop in &ask.chains[0] {
        let id = hop.ast.mandate_id();
        let charged = audit.coverage.calls.iter().find(|one| one.mandate_id == id);
        assert_eq!(charged.unwrap().stored, 1, "{case}");
    }
    if witnessed {
        site.audit().unwrap();
        assert_eq!(site.log_lines().len(), 2, "{case}");
    }
}

/// Whether the step comes before the write can be in the ledger.
fn comes_before_commit(step: Step) -> bool {
    STEPS_BEFORE_COMMIT.contains(&step) || STAGING.contains(&step)
}

fn steps(witnessed: bool) -> Vec<Step> {
    let mut steps = STEPS_BEFORE_COMMIT.to_vec();
    if witnessed {
        steps.extend(STAGING.into_iter().chain(PUBLISHING));
    } else {
        steps.push(Step::CommitReport);
    }
    steps
}

#[test]
fn hf207_failed_step_ends_with_one_decision() {
    if passed_in_own_process(module_path!(), "hf207_failed_step_ends_with_one_decision") {
        return;
    }
    for witnessed in [false, true] {
        for step in steps(witnessed) {
            let case = format!("{step:?} {witnessed}");
            let site = upgraded();
            let ask = Ask::new("known", &one());
            let before = site.state();
            let mut ledger = writer(&site, witnessed);
            faults::fail_at(&[step]);
            let result = ask.send(&mut *ledger, &|| EARLY);
            faults::clear();
            drop(ledger);
            if comes_before_commit(step) {
                let injected = format!("injected at {step:?}");
                assert!(
                    matches!(&result, Err(OperationError::Ledger(LedgerError::Storage(text))) if text.contains(&injected)),
                    "{case}: {result:?}"
                );
                assert_eq!(site.state(), before, "{case}");
            } else {
                let entries = audited(&site.ledger).unwrap().identified_operations;
                assert_eq!(entries, 1, "{case}");
            }
            assert_ends_with_one(&site, &ask, witnessed, &case);
        }
    }
}

/// A commit whose report failed is no permit for a witnessed call either, and is found again.
#[test]
fn hf207_uncertain_commit_is_no_permit() {
    if passed_in_own_process(module_path!(), "hf207_uncertain_commit_is_no_permit") {
        return;
    }
    let site = upgraded();
    let ask = Ask::new("known", &one());
    let mut ledger = site.strict();
    faults::fail_at(&[Step::CommitReport]);
    let result = ask.send(&mut ledger, &|| EARLY);
    faults::clear();
    drop(ledger);
    assert!(
        matches!(
            result,
            Err(OperationError::Ledger(
                LedgerError::CheckpointUnpublished { .. }
            ))
        ),
        "{result:?}"
    );
    assert_ends_with_one(&site, &ask, true, "CommitReport");
}

/// Runs in a child process, which dies at the step that its environment names.
#[test]
fn fault_child() {
    let Some((directory, step, kind)) = fault_child_environment() else {
        return;
    };
    let site = Site {
        ledger: directory.join("ledger.sqlite"),
        log: directory.join("ledger.sqlite.checkpoints.jsonl"),
        ..Site::new()
    };
    let witnessed = kind == "witnessed";
    let mut ledger = writer(&site, witnessed);
    let step = steps(witnessed)
        .into_iter()
        .find(|at| format!("{at:?}") == step);
    faults::abort_at(step.expect("a known step"));
    let result = Ask::new("known", &one()).send(&mut *ledger, &|| EARLY);
    panic!("the child outlived its step: {result:?}");
}

#[test]
fn hf207_killed_call_ends_with_one_decision() {
    if passed_in_own_process(module_path!(), "hf207_killed_call_ends_with_one_decision") {
        return;
    }
    for witnessed in [false, true] {
        for step in steps(witnessed) {
            let case = format!("{step:?} {witnessed}");
            let site = upgraded();
            let before = rows(&site.ledger);
            run_fault_child(
                "write::operation::tests::fault_child",
                site.dir.path(),
                &format!("{step:?}"),
                if witnessed { "witnessed" } else { "plain" },
            );
            assert_eq!(
                rows(&site.ledger) == before,
                comes_before_commit(step),
                "{case}"
            );
            assert_ends_with_one(&site, &Ask::new("known", &one()), witnessed, &case);
        }
    }
}

/// The witness refuses, so the permit is not committed and its identity stays free.
#[test]
fn hf207_refusing_witness_leaves_the_identity_free() {
    let site = upgraded();
    let ask = Ask::new("known", &one());
    let before = site.state();
    site.witness.refuse.set(true);
    let refused = ask.send(&mut site.strict(), &|| EARLY).unwrap_err();
    assert!(
        matches!(&refused, OperationError::Ledger(LedgerError::Witness(_))),
        "{refused:?}"
    );
    assert_eq!(site.state(), before);
    site.witness.refuse.set(false);
    assert_ends_with_one(&site, &ask, true, "after the witness refused");
}

//! Cancellation, limits, lifetimes and clocks of a wait gate (HF-208).

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Barrier;
use std::thread;
use std::time::Duration;

use handfest_core::gate::RevocationSnapshot;
use handfest_core::receipt::{EvidenceBlinding, RefusalCode, VerdictV2};
use handfest_pep::{
    Caller, Cancelled, Clock, EndCause, Ended, FactProvider, FactQuery, GateOutcome,
    MonotonicClock, NotAttempted, NotRegistered, Outcome, Registering, RegistrationId,
    ResourceGate, ServerRevocations, SystemMonotonicClock, WaitLimits, Withholding,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/wait_gate.rs"]
mod support;

use support::base::{
    call, caller, key, open, policy, reference, sound, tenant, Answer, BLINDING, DEFINITION, END,
    NOW,
};
use support::{
    chain_until, check, limits, only, patient, reading, watching, At, Feed, Offer, Server, Time,
    Used, Waits, FIRST, FOLDER, WATCH,
};

const PERMIT: VerdictV2 = VerdictV2::Permit;
const IDLE: Cancelled = Cancelled {
    use_may_be_running: false,
};
const RUNNING: Cancelled = Cancelled {
    use_may_be_running: true,
};

fn stored_only(server: &Server, limits: WaitLimits) -> Waits {
    server.waits(limits, ServerRevocations::StoredOnly)
}

#[track_caller]
fn not_attempted(attempt: &Used) -> NotAttempted {
    match &attempt.outcome {
        Outcome::NotAttempted(cause) => *cause,
        other => panic!("attempted: {other:?}"),
    }
}

#[track_caller]
fn withheld(attempt: &Used) -> &Withholding {
    match &attempt.outcome {
        Outcome::Withheld { cause, record } => {
            assert_eq!(record.receipt.verdict(), PERMIT);
            cause
        }
        other => panic!("not withheld: {other:?}"),
    }
}

fn was_used(attempt: &Used) -> bool {
    matches!(attempt.outcome, Outcome::Used { used: Ok(_), .. })
}

#[test]
fn a_cancellation_from_another_thread_while_the_view_observes_withholds_the_event() {
    let server = Server::new();
    let mut waits = stored_only(&server, limits());
    let id = server.register(&mut waits);
    let canceller = waits.canceller();
    let turn = Barrier::new(2);
    let attempt = thread::scope(|scope| {
        let cancelling = scope.spawn(|| {
            turn.wait();
            let cancelled = canceller.cancel(&caller(), id);
            turn.wait();
            cancelled
        });
        let offer = Offer {
            during: &|| {
                turn.wait();
                turn.wait();
            },
            ..Offer::default()
        };
        let attempt = server.offer(&mut waits, id, offer);
        assert_eq!(cancelling.join().unwrap(), Some(IDLE));
        attempt
    });
    assert_eq!(*withheld(&attempt), Withholding::Cancelled);
    assert_eq!(attempt.ended, []);
    assert_eq!(server.uses.get(), 0);
    let next = server.deliver(&mut waits, id);
    assert_eq!(not_attempted(&next), NotAttempted::NotOpen);
    assert_eq!(next.ended, []);
}

#[test]
fn a_cancellation_tells_whether_a_use_may_be_running() {
    let server = Server::new();
    let mut waits = stored_only(&server, limits());
    let canceller = waits.canceller();
    let id = server.register(&mut waits);
    let answer = Cell::new(None);
    let offer = Offer {
        using: &|_| {
            answer.set(canceller.cancel(&caller(), id));
            Ok("shown")
        },
        ..Offer::default()
    };
    let attempt = server.offer(&mut waits, id, offer);
    assert!(was_used(&attempt), "{attempt:?}");
    assert_eq!((answer.get(), attempt.ended), (Some(RUNNING), vec![]));
    assert_eq!(canceller.cancel(&caller(), id), None);

    // Between two events nothing runs, also after a use that panicked.
    for panics in [false, true] {
        let id = server.register(&mut waits);
        let offer = Offer {
            using: &|_| {
                assert!(!panics, "the use fails");
                Ok("shown")
            },
            ..Offer::default()
        };
        let run = AssertUnwindSafe(|| server.offer(&mut waits, id, offer));
        assert_eq!(catch_unwind(run).is_err(), panics);
        assert_eq!(canceller.cancel(&caller(), id), Some(IDLE));
    }
}

#[test]
fn only_the_caller_who_registered_and_the_server_can_cancel() {
    let server = Server::new();
    let mut waits = stored_only(&server, limits());
    let id = server.register(&mut waits);
    let canceller = waits.canceller();
    let (own_key, own_tenant) = (caller().actor_key, caller().tenant);
    for (actor_key, tenant) in [
        (key(2).key_id(), own_tenant),
        (own_key.clone(), Some(tenant("other"))),
        (own_key, None),
    ] {
        let stranger = Caller { actor_key, tenant };
        assert_eq!(canceller.cancel(&stranger, id), None);
    }
    assert!(was_used(&server.deliver(&mut waits, id)));
    assert_eq!(canceller.clone().cancel_by_server(id), Some(IDLE));
    assert_eq!(canceller.cancel_by_server(id), None);
    let next = server.deliver(&mut waits, id);
    assert_eq!(not_attempted(&next), NotAttempted::NotOpen);

    let held = server.register(&mut waits);
    drop(waits);
    assert_eq!(canceller.cancel_by_server(held), None);
    assert_eq!(canceller.cancel(&caller(), held), None);
}

/// A clock whose first reading, inside the exclusive transaction of a screening, takes two turns.
struct Slow<'a> {
    turn: &'a Barrier,
    first: Cell<bool>,
}

impl Clock for Slow<'_> {
    fn now_unix(&self) -> i64 {
        if self.first.take() {
            self.turn.wait();
            self.turn.wait();
        }
        NOW
    }
}

struct Sound;

impl FactProvider for Sound {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        Ok(sound(query, NOW))
    }
}

#[test]
fn a_cancellation_does_not_wait_for_the_ledger() {
    let server = Server::new();
    let mut waits = stored_only(&server, limits());
    let id = server.register(&mut waits);
    let canceller = waits.canceller();
    let turn = Barrier::new(2);
    let (path, chain) = (&server.site.path, &server.chain);
    thread::scope(|scope| {
        let screening = scope.spawn(|| {
            let first = Cell::new(true);
            let clock = Slow { turn: &turn, first };
            let (policy, definition) = (policy(1, "[]"), DEFINITION.as_bytes());
            let gate = ResourceGate::new(policy, reference(), definition, open(path), clock);
            let outcome = gate.unwrap().enforce(
                call(chain, &caller(), &watching(FIRST)),
                |_| Ok(Sound),
                |_, _| Ok::<_, ()>(()),
            );
            matches!(outcome, Ok(GateOutcome::Permitted { .. }))
        });
        turn.wait();
        // The other handle now holds the ledger's exclusive lock.
        assert_eq!(canceller.cancel(&caller(), id), Some(IDLE));
        turn.wait();
        assert!(screening.join().unwrap());
    });
}

#[test]
fn a_cancellation_while_a_check_records_leaves_the_denial_and_no_listed_ending() {
    for at in [At::Before, At::After] {
        let server = Server::with(chain_until(&WATCH, NOW + 10));
        let mut waits = stored_only(&server, limits());
        let id = server.register(&mut waits);
        server.time.pass(10);
        let canceller = waits.canceller();
        server.script.on("screen", at, move || {
            assert_eq!(canceller.cancel(&caller(), id), Some(IDLE));
        });
        let report = check(&mut waits);
        assert_eq!(report.ended, []);
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.records[0].0, id);
        let expired = VerdictV2::Deny(RefusalCode::from_u8(6).unwrap());
        assert_eq!(server.verdicts(), [expired]);
    }
}

#[test]
fn a_registration_cancelled_before_a_check_records_it_leaves_no_denial() {
    let server = Server::with(chain_until(&WATCH, NOW + 10));
    let mut waits = stored_only(&server, limits());
    let id = server.register(&mut waits);
    server.time.pass(10);
    let canceller = waits.canceller();
    let report = waits.check(|asked| {
        assert_eq!(asked, id);
        assert_eq!(canceller.cancel(&caller(), id), Some(IDLE));
        EvidenceBlinding::new(BLINDING)
    });
    assert_eq!((report.ended.len(), report.records.len()), (0, 0));
    assert_eq!(server.verdicts(), []);
}

/// A caller with a grant of their own over the same folder.
fn other_caller(waits: &mut Waits) -> Registering {
    let other = Caller {
        actor_key: key(2).key_id(),
        tenant: Some(tenant("acme")),
    };
    let chain = chain_until(&WATCH[..1], END);
    waits.register(call(&chain, &other, &watching(FOLDER)))
}

#[test]
fn no_more_registrations_open_than_the_server_allows() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let three_and_two = WaitLimits::new(3, 2, 3_600).unwrap();
    let mut waits = server.waits(three_and_two, feed.source());
    let first = server.register(&mut waits);
    let _second = server.register(&mut waits);
    let too_many = |registering: Registering| {
        assert_eq!(registering.ended, []);
        assert_eq!(server.script.calls(), [""; 0]);
        registering.outcome.unwrap_err()
    };
    let asked = feed.asked();
    server.script.calls();
    let refused = too_many(server.watch(&mut waits, &caller(), FOLDER));
    assert!(matches!(refused, NotRegistered::TooManyForCaller));

    let third = other_caller(&mut waits).outcome.unwrap();
    server.script.calls();
    let refused = too_many(server.watch(&mut waits, &caller(), FOLDER));
    assert!(matches!(refused, NotRegistered::TooManyOpen));
    let refused = too_many(other_caller(&mut waits));
    assert!(matches!(refused, NotRegistered::TooManyOpen));
    assert_eq!(feed.asked(), asked + 1);

    // A place is free as soon as a registration ends, and it is a place of that caller.
    let canceller = waits.canceller();
    assert_eq!(canceller.cancel_by_server(third), Some(IDLE));
    let refused = too_many(server.watch(&mut waits, &caller(), FOLDER));
    assert!(matches!(refused, NotRegistered::TooManyForCaller));
    assert_eq!(canceller.cancel(&caller(), first), Some(IDLE));
    server.register(&mut waits);
}

/// The calls that can find a registration that has to end.
const FINDERS: [&str; 4] = ["register", "deliver", "handoff", "check"];

/// Makes one call, for `id` where it names a registration. Returns the endings that it reports and
/// whether it opened or used something.
fn find(
    server: &Server,
    waits: &mut Waits,
    finder: &str,
    id: RegistrationId,
) -> (Vec<Ended>, bool) {
    match finder {
        "register" => {
            let Registering { outcome, ended } = server.watch(waits, &caller(), FOLDER);
            (ended, outcome.is_ok())
        }
        "check" => {
            let report = check(waits);
            assert!(report.records.is_empty() && report.ledger_failure.is_none());
            (report.ended, false)
        }
        _ => {
            let offer = Offer {
                handoff: finder == "handoff",
                ..Offer::default()
            };
            let attempt = server.offer(waits, id, offer);
            let used = was_used(&attempt);
            (attempt.ended, used)
        }
    }
}

const fn ended(id: RegistrationId, cause: EndCause) -> Ended {
    Ended { id, cause }
}

#[test]
fn a_registration_ends_at_its_lifetime_and_whichever_call_finds_it_reports_it() {
    for finder in FINDERS {
        let server = Server::new();
        let mut waits = stored_only(&server, WaitLimits::new(1, 1, 100).unwrap());
        let id = server.register(&mut waits);
        server.time.pass(99);
        assert_eq!(check(&mut waits).ended, []);
        assert!(was_used(&server.deliver(&mut waits, id)));
        server.time.pass(1);
        let (reported, new) = find(&server, &mut waits, finder, id);
        assert_eq!(reported, [ended(id, EndCause::Lapsed)], "{finder}");
        // It no longer takes the only place there is.
        assert_eq!(new, finder == "register");
        if !new {
            server.register(&mut waits);
        }
        let again = server.deliver(&mut waits, id);
        assert_eq!(not_attempted(&again), NotAttempted::NotOpen);
        assert_eq!((again.ended, server.uses.get()), (vec![], 1));
    }
}

#[test]
fn a_lifetime_that_passes_while_the_source_answers_ends_the_registration() {
    for finder in ["deliver", "handoff", "check"] {
        let server = Server::new();
        let feed = Feed::current(&server.time, RevocationSnapshot::new());
        let mut waits = server.waits(limits(), feed.source());
        let id = server.register(&mut waits);
        let time = server.time.clone();
        feed.answers(move || {
            time.pass(3_600);
            Ok(reading(&RevocationSnapshot::new(), time.wall()))
        });
        let (reported, _) = find(&server, &mut waits, finder, id);
        assert_eq!(reported, [ended(id, EndCause::Lapsed)], "{finder}");
        assert_eq!(server.verdicts(), []);
    }
}

/// The host was suspended, and its monotonic clock with it.
#[test]
fn a_monotonic_clock_that_stands_still_lengthens_nothing() {
    let server = Server::new();
    let mut waits = stored_only(&server, patient());
    let id = server.register(&mut waits);
    let time = server.time.clone();
    let suspend = move || time.set_wall(NOW + 61);
    server.script.on("commit", At::After, suspend);
    let attempt = server.deliver(&mut waits, id);
    assert_eq!(*withheld(&attempt), Withholding::StaleStoredRevocations);
    assert_eq!(attempt.ended, []);
    server.time.set_wall(NOW + 3_600);
    assert_eq!(check(&mut waits).ended, [ended(id, EndCause::Lapsed)]);
}

/// Sets one of the clocks below its first value.
fn set_back(time: &Time, wall: bool) {
    if wall {
        time.set_wall(NOW - 1);
    } else {
        time.set_monotonic(Duration::from_secs(99));
    }
}

/// Gives both clocks their first value again.
fn restore(time: &Time) {
    time.set_wall(NOW);
    time.set_monotonic(Duration::from_secs(100));
}

#[test]
fn a_clock_that_goes_back_ends_every_registration_and_opens_none() {
    for (wall, finder) in [true, false]
        .into_iter()
        .flat_map(|wall| FINDERS.map(|finder| (wall, finder)))
    {
        let server = Server::new();
        let mut waits = stored_only(&server, limits());
        let ids = [server.register(&mut waits), server.register(&mut waits)];
        server.script.calls();
        set_back(&server.time, wall);
        let all = ids.map(|id| ended(id, EndCause::ClockWentBack));
        let (reported, new) = find(&server, &mut waits, finder, ids[0]);
        assert_eq!((reported, new), (all.to_vec(), false), "{finder}");
        assert_eq!(server.script.calls(), [""; 0], "{finder}");

        // Nothing opens below the mark. At the mark the caller can register again.
        let below = server.watch(&mut waits, &caller(), FOLDER);
        assert!(matches!(below.outcome, Err(NotRegistered::ClockWentBack)));
        assert_eq!(below.ended, []);
        restore(&server.time);
        let id = server.register(&mut waits);
        assert!(was_used(&server.deliver(&mut waits, id)));
    }
}

/// Only a reading inside a transaction of the ledger sees the clock below its mark.
#[test]
fn a_backward_reading_inside_the_ledger_ends_every_registration() {
    for (wall, finder, method) in [
        (true, "register", "screen"),
        (false, "register", "screen"),
        (true, "deliver", "screen"),
        (true, "deliver", "commit"),
        (false, "deliver", "commit"),
        (true, "handoff", "commit"),
    ] {
        let server = Server::new();
        let mut waits = stored_only(&server, limits());
        let ids = [server.register(&mut waits), server.register(&mut waits)];
        let (before, after) = (server.time.clone(), server.time.clone());
        let back = move || set_back(&before, wall);
        server.script.on(method, At::Before, back);
        server.script.on(method, At::After, move || restore(&after));
        let all = ids.map(|id| ended(id, EndCause::ClockWentBack));
        let (reported, new) = find(&server, &mut waits, finder, ids[0]);
        assert_eq!((reported, new), (all.to_vec(), false), "{finder} {method}");
        assert_eq!(server.uses.get(), 0);
        server.register(&mut waits);
    }
}

#[test]
fn a_clock_that_goes_back_while_the_source_answers_ends_every_registration() {
    for finder in FINDERS {
        let server = Server::new();
        let feed = Feed::current(&server.time, RevocationSnapshot::new());
        let mut waits = server.waits(limits(), feed.source());
        let id = server.register(&mut waits);
        server.script.calls();
        let time = server.time.clone();
        feed.answers(move || {
            set_back(&time, true);
            Ok(reading(&RevocationSnapshot::new(), NOW - 1))
        });
        let (reported, new) = find(&server, &mut waits, finder, id);
        let all = vec![ended(id, EndCause::ClockWentBack)];
        assert_eq!((reported, new), (all, false), "{finder}");
        let read: &[&str] = if finder == "check" { &["read"] } else { &[] };
        assert_eq!(server.script.calls(), read, "{finder}");
    }
}

#[test]
fn a_clock_that_goes_back_while_a_check_records_ends_every_registration() {
    let server = Server::with(chain_until(&WATCH, NOW + 10));
    let mut waits = stored_only(&server, limits());
    let ids = [server.register(&mut waits), server.register(&mut waits)];
    let permitted = other_caller(&mut waits).outcome.unwrap();
    server.time.pass(10);
    let time = server.time.clone();
    let back = move || set_back(&time, false);
    server.script.on("screen", At::Before, back);
    let report = check(&mut waits);
    let [first, second, third] = &report.ended[..] else {
        panic!("{report:?}");
    };
    assert_eq!(first.id, ids[0]);
    assert!(matches!(first.cause, EndCause::Refused(_)), "{first:?}");
    assert_eq!(*second, ended(ids[1], EndCause::ClockWentBack));
    assert_eq!(*third, ended(permitted, EndCause::ClockWentBack));
    assert_eq!((report.records.len(), server.verdicts().len()), (1, 1));
}

#[test]
fn a_panic_after_a_backward_reading_leaves_the_endings_to_the_next_call() {
    for finder in FINDERS {
        let server = Server::new();
        let mut waits = stored_only(&server, limits());
        let ids = [server.register(&mut waits), server.register(&mut waits)];
        let (before, after) = (server.time.clone(), server.time.clone());
        let back = move || set_back(&before, true);
        server.script.on("screen", At::Before, back);
        server.script.on("screen", At::After, move || {
            restore(&after);
            panic!("the ledger fails");
        });
        let handoff = Offer {
            handoff: true,
            ..Offer::default()
        };
        let run = AssertUnwindSafe(|| server.offer(&mut waits, ids[0], handoff));
        assert!(catch_unwind(run).is_err());
        let all = ids.map(|id| ended(id, EndCause::ClockWentBack));
        let (reported, new) = find(&server, &mut waits, finder, ids[1]);
        assert_eq!(reported, all, "{finder}");
        assert_eq!(new, finder == "register");
        assert_eq!(server.uses.get(), 0);
    }
}

#[test]
fn an_ending_is_reported_once() {
    let server = Server::new();
    let mut waits = stored_only(&server, limits());
    let id = server.register(&mut waits);
    server.time.pass(3_600);
    let attempt = server.deliver(&mut waits, id);
    assert_eq!(not_attempted(&attempt), NotAttempted::Lapsed);
    assert_eq!(only(&attempt.ended, id), &EndCause::Lapsed);
    assert_eq!(check(&mut waits).ended, []);
}

#[test]
fn the_system_monotonic_clock_never_decreases() {
    let clock = SystemMonotonicClock::new();
    let mut last = Duration::ZERO;
    for _ in 0..1_000 {
        let next = clock.monotonic_now();
        assert!(next >= last);
        last = next;
    }
    assert!(last > Duration::ZERO);
}

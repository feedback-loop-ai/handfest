//! What a revocation, an expiry and the age of a reading do to a delivery, and when (HF-208).
//!
//! No test sleeps. The clocks move from inside the ledger, the source or the view, and a second
//! thread is ordered by barriers.

use std::sync::Barrier;
use std::time::Duration;

use handfest_core::gate::{RefusalCause, ResourceRefusal, RevocationSnapshot};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_pep::{
    EndCause, FactProvider, FactQuery, GateOutcome, GateRecord, LimitsError, NotAttempted,
    NotRegistered, Outcome, RegistrationId, ServerRevocations, SourceFault, WaitLimits,
    Withholding,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/wait_gate.rs"]
mod support;

use support::base::{call, caller, sound, Answer, NOW};
use support::{
    chain_until, known, limits, only, patient, reading, revocation_from, watching, At, Feed, Offer,
    Server, Used, Waits, FIRST, FOLDER, WATCH,
};

const PERMIT: VerdictV2 = VerdictV2::Permit;
/// The codes of an expired proof and of a revoked grant.
const EXPIRED: u8 = 6;
const REVOKED: u8 = 9;

fn deny(byte: u8) -> VerdictV2 {
    VerdictV2::Deny(RefusalCode::from_u8(byte).unwrap())
}

fn stored_only(server: &Server, limits: WaitLimits) -> Waits {
    server.waits(limits, ServerRevocations::StoredOnly)
}

#[track_caller]
fn assert_used(attempt: Used) {
    assert_eq!(attempt.ended, []);
    assert!(
        matches!(attempt.outcome, Outcome::Used { used: Ok(_), .. }),
        "{:?}",
        attempt.outcome
    );
}

#[track_caller]
fn not_attempted(attempt: Used) -> NotAttempted {
    assert_eq!(attempt.ended, []);
    match attempt.outcome {
        Outcome::NotAttempted(cause) => cause,
        other => panic!("attempted: {other:?}"),
    }
}

/// The cause of a withheld permit, whose receipt and charge stand.
#[track_caller]
fn withheld(attempt: &Used) -> (&Withholding, &GateRecord) {
    match &attempt.outcome {
        Outcome::Withheld { cause, record } => {
            assert_eq!(record.receipt.verdict(), PERMIT);
            (cause, record)
        }
        other => panic!("not withheld: {other:?}"),
    }
}

/// The recorded refusal with `byte` that also ended the registration.
#[track_caller]
fn ended_by_refusal(attempt: &Used, id: RegistrationId, byte: u8) {
    let Outcome::Refused(refused) = &attempt.outcome else {
        panic!("not refused: {:?}", attempt.outcome);
    };
    assert_eq!(refused.refusal.code.as_u8(), byte);
    let ending = EndCause::Refused(refused.refusal.clone());
    assert_eq!(only(&attempt.ended, id), &ending);
}

/// The refusal of step 6, which ended the registration without a record.
#[track_caller]
fn unrecorded(attempt: &Used, id: RegistrationId, byte: u8) -> &ResourceRefusal {
    let EndCause::Unrecorded(refusal) = only(&attempt.ended, id) else {
        panic!("{:?}", attempt.ended);
    };
    assert_eq!(refusal.code.as_u8(), byte);
    refusal
}

#[test]
fn an_expiry_before_or_during_an_event_ends_the_registration() {
    let until = NOW + 600;
    for during in [false, true] {
        let server = Server::with(chain_until(&WATCH, until));
        let mut waits = stored_only(&server, limits());
        let id = server.register(&mut waits);
        let expire = || server.time.set_wall(until);
        let attempt = if during {
            let offer = Offer {
                during: &expire,
                ..Offer::default()
            };
            server.offer(&mut waits, id, offer)
        } else {
            expire();
            server.deliver(&mut waits, id)
        };
        ended_by_refusal(&attempt, id, EXPIRED);
        assert_eq!(server.verdicts(), [deny(EXPIRED)]);
        assert_eq!(
            not_attempted(server.deliver(&mut waits, id)),
            NotAttempted::NotOpen
        );
        assert_eq!(server.uses.get(), 0);
        assert_eq!(server.charged(), vec![(0, "0".into()); 2]);
    }
}

#[test]
fn a_revocation_before_or_during_an_event_ends_the_registration() {
    for during in [false, true] {
        let server = Server::new();
        let mut waits = stored_only(&server, limits());
        let id = server.register(&mut waits);
        assert_used(server.deliver(&mut waits, id));
        let revoke = || server.site.revoke(1, server.grant(0));
        let attempt = if during {
            let offer = Offer {
                during: &revoke,
                ..Offer::default()
            };
            server.offer(&mut waits, id, offer)
        } else {
            revoke();
            server.deliver(&mut waits, id)
        };
        ended_by_refusal(&attempt, id, REVOKED);
        assert_eq!(server.verdicts(), [PERMIT, deny(REVOKED)]);
        assert_eq!(
            not_attempted(server.deliver(&mut waits, id)),
            NotAttempted::NotOpen
        );
        assert_eq!(server.uses.get(), 1);
        assert_eq!(server.charged(), vec![(1, "1.5".into()); 2]);
    }
}

/// The remaining window: what commits after the permit is not seen by that delivery.
#[test]
fn a_revocation_that_commits_during_a_use_stops_only_the_next_event() {
    let server = Server::new();
    let mut waits = stored_only(&server, limits());
    let id = server.register(&mut waits);
    let (started, revoked) = (Barrier::new(2), Barrier::new(2));
    let (path, target) = (server.site.path.clone(), server.grant(1));
    std::thread::scope(|scope| {
        let (started, revoked) = (&started, &revoked);
        scope.spawn(move || {
            let signed = support::base::revocation(1, target);
            let verified = handfest_anchors::verify_revocation(&signed).unwrap();
            started.wait();
            let mut ledger = support::base::open(&path);
            let stored = ledger.record_revocation(&verified, &signed.signature_hex);
            stored.unwrap();
            revoked.wait();
        });
        let offer = Offer {
            using: &|_| {
                started.wait();
                revoked.wait();
                Ok("shown")
            },
            ..Offer::default()
        };
        assert_used(server.offer(&mut waits, id, offer));
    });
    ended_by_refusal(&server.deliver(&mut waits, id), id, REVOKED);
    assert_eq!(server.verdicts(), [PERMIT, deny(REVOKED)]);
    assert_eq!(server.uses.get(), 1);
}

/// How a test moves the clocks on.
type Move = fn(&support::Time, u64);

const MOVES: [Move; 3] = [
    |time, seconds| time.pass(seconds),
    |time, seconds| time.set_wall(time.wall() + i64::try_from(seconds).unwrap()),
    |time, seconds| time.set_monotonic(time.monotonic() + Duration::from_secs(seconds)),
];

#[test]
fn stored_revocations_of_exactly_the_maximum_age_deliver_and_older_ones_withhold() {
    for forward in MOVES {
        let server = Server::new();
        let mut waits = stored_only(&server, limits());
        let id = server.register(&mut waits);
        let slow = |seconds| {
            let time = server.time.clone();
            let act = move || forward(&time, seconds);
            server.script.on("commit", At::After, act);
        };
        slow(1);
        assert_used(server.deliver(&mut waits, id));
        slow(2);
        let attempt = server.deliver(&mut waits, id);
        assert_eq!(withheld(&attempt).0, &Withholding::StaleStoredRevocations);
        // An old reading alone leaves the wait open for a new decision.
        assert_eq!(attempt.ended, []);
        assert_used(server.deliver(&mut waits, id));
        assert_eq!(server.verdicts(), [PERMIT; 3]);
        assert_eq!(server.charged()[1], (3, "4.5".into()));
        assert_eq!(server.uses.get(), 2);
    }
    // A part of a second counts on the monotonic clock.
    let server = Server::new();
    let mut waits = stored_only(&server, limits());
    let id = server.register(&mut waits);
    let time = server.time.clone();
    let late = move || time.set_monotonic(time.monotonic() + Duration::from_millis(1_001));
    server.script.on("commit", At::After, late);
    let attempt = server.deliver(&mut waits, id);
    assert_eq!(withheld(&attempt).0, &Withholding::StaleStoredRevocations);
}

#[test]
fn a_source_reading_that_grows_too_old_before_the_commit_withholds_a_charged_permit() {
    for forward in MOVES {
        let server = Server::new();
        let feed = Feed::current(&server.time, RevocationSnapshot::new());
        let mut waits = server.waits(limits(), feed.source());
        let id = server.register(&mut waits);
        for (seconds, delivers) in [(1, true), (2, false), (1, true)] {
            // The commit reads its clock after this, so only the source reading ages.
            let offer = Offer {
                during: &|| forward(&server.time, seconds),
                ..Offer::default()
            };
            let attempt = server.offer(&mut waits, id, offer);
            if delivers {
                assert_used(attempt);
            } else {
                assert_eq!(withheld(&attempt).0, &Withholding::StaleSourceReading);
                assert_eq!(attempt.ended, []);
            }
        }
        assert_eq!(server.verdicts(), [PERMIT; 3]);
        assert_eq!(server.charged()[1], (3, "4.5".into()));
        // One for the registration and one for each delivery.
        assert_eq!(feed.asked(), 4);
    }
}

#[test]
fn zero_is_refused_for_every_bound_and_the_default_age_is_one_second() {
    let new = WaitLimits::new;
    let zero_age = new(1, 1, 1).unwrap().with_max_revocation_age(0);
    for (found, error, text) in [
        (
            new(0, 1, 1),
            LimitsError::NoRegistration,
            "the highest number of open registrations is zero",
        ),
        (
            new(1, 0, 1),
            LimitsError::NoRegistrationPerCaller,
            "the highest number of open registrations of one caller is zero",
        ),
        (
            new(1, 1, 0),
            LimitsError::NoLifetime,
            "the longest lifetime of a registration is zero",
        ),
        (
            zero_age,
            LimitsError::NoRevocationAge,
            "the maximum age of a reading of the revocations is zero",
        ),
    ] {
        assert_eq!(found, Err(error));
        assert_eq!(error.to_string(), text);
    }
    let one = new(1, 1, 1).unwrap();
    assert_eq!(one.with_max_revocation_age(1), Ok(one));
    assert_ne!(one.with_max_revocation_age(2), Ok(one));
}

/// Where a wait gate asks its source, beside a check.
#[derive(Debug, Clone, Copy)]
enum Asks {
    Registration,
    Delivery,
    Handoff,
}

/// Asks once at `place`. The source states the time that `answer` returns. Returns the fault that
/// was found, or none where the answer was accepted.
fn fault_at(
    place: Asks,
    answer: impl Fn(&support::Time) -> i64 + Send + 'static,
) -> Option<SourceFault> {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let id = server.register(&mut waits);
    let time = server.time.clone();
    feed.answers(move || Ok(reading(&RevocationSnapshot::new(), answer(&time))));
    server.script.calls();
    let offer = Offer {
        handoff: matches!(place, Asks::Handoff),
        ..Offer::default()
    };
    let fault = if matches!(place, Asks::Registration) {
        match server.watch(&mut waits, &caller(), FOLDER).outcome {
            Ok(_) => return None,
            Err(NotRegistered::Revocations(fault)) => fault,
            Err(other) => panic!("{other:?}"),
        }
    } else {
        match server.offer(&mut waits, id, offer).outcome {
            Outcome::Used { .. } => return None,
            Outcome::NotAttempted(NotAttempted::Revocations(fault)) => fault,
            other => panic!("{other:?}"),
        }
    };
    // The ledger was not asked, and the first registration is still open.
    assert_eq!(server.script.calls(), [""; 0]);
    assert_eq!(server.verdicts(), []);
    let time = server.time.clone();
    feed.answers(move || Ok(reading(&RevocationSnapshot::new(), time.wall())));
    assert_used(server.deliver(&mut waits, id));
    Some(fault)
}

#[test]
fn an_answer_of_the_source_is_judged_on_clocks_read_after_it() {
    let (old, future) = (SourceFault::TooOld, SourceFault::FromTheFuture);
    for place in [Asks::Registration, Asks::Delivery, Asks::Handoff] {
        // The wall clock passes into the next second while an honest source answers.
        let turning = |time: &support::Time| {
            time.set_wall(time.wall() + 1);
            time.wall()
        };
        assert_eq!(fault_at(place, turning), None, "{place:?}");
        let slow = |time: &support::Time| {
            time.set_monotonic(time.monotonic() + Duration::from_secs(2));
            time.wall()
        };
        assert_eq!(fault_at(place, slow), Some(old), "{place:?}");
        for (offset, fault) in [(1, Some(future)), (0, None), (-1, None), (-2, Some(old))] {
            let stated = move |time: &support::Time| time.wall() + offset;
            assert_eq!(fault_at(place, stated), fault, "{place:?} {offset}");
        }
        // The elapsed time overflows.
        assert_eq!(fault_at(place, |_| i64::MIN), Some(old), "{place:?}");
    }
}

#[test]
fn a_revocation_that_a_later_answer_drops_still_refuses() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let id = server.register(&mut waits);
    let other = server.register(&mut waits);
    // It is first given in an answer that is itself refused.
    let gone = known(&revocation_from(1, server.grant(0), NOW));
    feed.answers(move || Ok(reading(&gone, NOW - 100)));
    let refused = not_attempted(server.deliver(&mut waits, id));
    assert_eq!(refused, NotAttempted::Revocations(SourceFault::TooOld));
    assert_eq!(server.verdicts(), []);
    feed.answers(|| Ok(reading(&RevocationSnapshot::new(), NOW)));
    ended_by_refusal(&server.deliver(&mut waits, id), id, REVOKED);

    // It stays for every later delivery and registration.
    ended_by_refusal(&server.deliver(&mut waits, other), other, REVOKED);
    let outcome = server.watch(&mut waits, &caller(), FOLDER).outcome;
    let Err(NotRegistered::Refused(refused)) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(refused.refusal.code.as_u8(), REVOKED);
    assert_eq!(server.verdicts(), [deny(REVOKED); 3]);
    assert_eq!(server.charged(), vec![(0, "0".into()); 2]);
}

#[test]
fn a_revocation_that_an_accepted_answer_gave_and_the_gate_s_own_both_stay() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let id = server.register(&mut waits);
    let gone = known(&revocation_from(1, server.grant(0), NOW));
    let later = gone.clone();
    feed.answers(move || Ok(reading(&later, NOW)));
    ended_by_refusal(&server.deliver(&mut waits, id), id, REVOKED);
    feed.answers(|| Ok(reading(&RevocationSnapshot::new(), NOW)));
    let again = server.watch(&mut waits, &caller(), FOLDER).outcome;
    assert!(matches!(again, Err(NotRegistered::Refused(_))), "{again:?}");

    let gate = server.gate().with_revocations(gone);
    let (time, stored) = (server.time.clone(), ServerRevocations::StoredOnly);
    let mut waits = Waits::new(gate, time, limits(), stored);
    let own = server.watch(&mut waits, &caller(), FOLDER).outcome;
    assert!(matches!(own, Err(NotRegistered::Refused(_))), "{own:?}");
    assert_eq!(server.verdicts(), [deny(REVOKED); 3]);
}

#[test]
fn a_ledger_that_never_reads_the_clock_in_its_commit_withholds() {
    let server = Server::new();
    let mut waits = stored_only(&server, patient());
    let id = server.register(&mut waits);
    server.script.silent.set(Some(NOW));
    let attempt = server.deliver(&mut waits, id);
    assert_eq!(withheld(&attempt).0, &Withholding::StaleStoredRevocations);
    assert_eq!(attempt.ended, []);
    server.script.silent.set(None);
    assert_used(server.deliver(&mut waits, id));
}

/// A delivery on which time passes between the commit of its permit and its use.
struct Late {
    server: Server,
    /// Seconds that pass while the view observes, after it has read the facts.
    observing: u64,
    /// Seconds that pass after the commit.
    committing: u64,
}

impl Late {
    /// The proofs end ten seconds from now.
    fn expiry(committing: u64) -> Self {
        Self {
            server: Server::with(chain_until(&WATCH, NOW + 10)),
            observing: 0,
            committing,
        }
    }

    /// A recorded revocation of the root takes effect ten seconds from now.
    fn revocation(committing: u64) -> Self {
        let server = Server::new();
        let signed = revocation_from(1, server.grant(0), NOW + 10);
        server.site.store(&signed, &signed.signature_hex);
        Self {
            server,
            observing: 0,
            committing,
        }
    }

    /// The size may be up to 300 seconds old, and is 290 at the commit.
    fn observation() -> Self {
        Self {
            server: Server::new(),
            observing: 290,
            committing: 20,
        }
    }

    fn arm(&self) {
        let (time, seconds) = (self.server.time.clone(), self.committing);
        let act = move || time.pass(seconds);
        self.server.script.on("commit", At::After, act);
    }

    fn deliver(&self, waits: &mut Waits, id: RegistrationId) -> Used {
        self.arm();
        let offer = Offer {
            during: &|| self.server.time.pass(self.observing),
            ..Offer::default()
        };
        self.server.offer(waits, id, offer)
    }

    /// A single call of the resource gate runs its use in the same situation.
    fn assert_single_call_is_used(&self) {
        self.arm();
        let outcome = self.server.gate().enforce(
            call(&self.server.chain, &caller(), &watching(FIRST)),
            |_| Ok(LateView(self)),
            |_, _| Ok::<_, ()>("shown"),
        );
        let used = matches!(outcome, Ok(GateOutcome::Permitted { used: Ok(_), .. }));
        assert!(used);
    }
}

struct LateView<'a>(&'a Late);

impl FactProvider for LateView<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        let facts = sound(query, self.0.server.time.wall());
        self.0.server.time.pass(self.0.observing);
        Ok(facts)
    }
}

#[test]
fn a_window_that_passes_after_the_commit_withholds_and_ends_the_registration() {
    // After 61 seconds the reading has also grown too old in the same delivery.
    for (late, byte) in [
        (Late::expiry(20), EXPIRED),
        (Late::expiry(61), EXPIRED),
        (Late::revocation(20), REVOKED),
        (Late::revocation(61), REVOKED),
    ] {
        let server = &late.server;
        let mut waits = stored_only(server, patient());
        let id = server.register(&mut waits);
        let attempt = late.deliver(&mut waits, id);
        let refusal = unrecorded(&attempt, id, byte);
        let is_revocation = matches!(refusal.cause, RefusalCause::Revoked(_));
        assert_eq!(is_revocation, byte == REVOKED);
        let expected = if late.committing == 61 {
            Withholding::StaleStoredRevocations
        } else {
            Withholding::Judgment(Some(refusal.clone()))
        };
        assert_eq!(withheld(&attempt).0, &expected);
        // The permit and its charge stand, and no further record says why it was not used.
        assert_eq!(server.verdicts(), [PERMIT]);
        assert_eq!(server.charged(), vec![(1, "1.5".into()); 2]);
        assert_eq!(server.uses.get(), 0);
        let next = not_attempted(server.deliver(&mut waits, id));
        assert_eq!(next, NotAttempted::NotOpen);
    }
    Late::expiry(20).assert_single_call_is_used();
    Late::revocation(20).assert_single_call_is_used();
}

#[test]
fn an_observation_that_ages_after_the_commit_withholds_and_keeps_the_registration() {
    let late = Late::observation();
    let server = &late.server;
    let mut waits = stored_only(server, patient());
    let id = server.register(&mut waits);
    let attempt = late.deliver(&mut waits, id);
    let Withholding::Judgment(Some(refusal)) = withheld(&attempt).0 else {
        panic!("{attempt:?}");
    };
    assert_eq!(refusal.code.as_u8(), 46);
    assert_eq!(attempt.ended, []);
    // A newly offered event gets a decision and a charge of its own.
    assert_used(server.deliver(&mut waits, id));
    assert_eq!(server.verdicts(), [PERMIT; 2]);
    assert_eq!(server.charged()[1], (2, "3.0".into()));
    assert_eq!(server.uses.get(), 1);
    Late::observation().assert_single_call_is_used();
}

#[test]
fn the_age_of_an_answer_counts_from_the_question() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let id = server.register(&mut waits);
    let part = Duration::from_millis(900);
    let time = server.time.clone();
    feed.answers(move || {
        time.set_monotonic(time.monotonic() + part);
        Ok(reading(&RevocationSnapshot::new(), time.wall()))
    });
    // Neither part is too long. Together they are.
    let time = &server.time;
    let offer = Offer {
        during: &|| time.set_monotonic(time.monotonic() + part),
        ..Offer::default()
    };
    let attempt = server.offer(&mut waits, id, offer);
    assert_eq!(withheld(&attempt).0, &Withholding::StaleSourceReading);
}

//! Registration and delivery of a wait gate: what each permits, records and charges (HF-208).

use std::panic::{catch_unwind, AssertUnwindSafe};

use handfest_core::ast::{encode_lower_hex, Scalar};
use handfest_core::gate::{RevocationSnapshot, VerifiedMandate};
use handfest_core::profile::{ProfileFacts, Supplied};
use handfest_core::receipt::{EvidenceBlinding, RefusalCode, VerdictV2};
use handfest_ledger::SqliteLedger;
use handfest_pep::{
    verify_mandate_envelopes, Caller, EndCause, Event, FactProvider, FactQuery, GateRecord,
    NotAttempted, NotRegistered, Operation, Outcome, Registering, ServerRevocations,
    ViewUnavailable,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/wait_gate.rs"]
mod support;

use support::base::{call, caller, grants, key, seen, sound, tenant, Answer, END, NOW};
use support::{
    chain_until, limits, only, watching, At, Feed, Offer, Server, Used, Waits, FACTLESS, FIRST,
    FOLDER, WATCH,
};

const PERMIT: VerdictV2 = VerdictV2::Permit;

fn deny(byte: u8) -> VerdictV2 {
    VerdictV2::Deny(RefusalCode::from_u8(byte).unwrap())
}

fn stored_only(server: &Server) -> Waits {
    server.waits(limits(), ServerRevocations::StoredOnly)
}

#[track_caller]
fn used(attempt: Used) -> (Result<&'static str, &'static str>, GateRecord) {
    assert_eq!(attempt.ended, []);
    match attempt.outcome {
        Outcome::Used { used, record } => (used, record),
        other => panic!("not used: {other:?}"),
    }
}

/// Requires a recorded denial with `byte` that keeps the registration open.
#[track_caller]
fn kept_refusal(attempt: Used, byte: u8) {
    assert_eq!(attempt.ended, []);
    match attempt.outcome {
        Outcome::Refused(refused) => assert_eq!(refused.refusal.code.as_u8(), byte),
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn each_event_has_its_own_receipt_and_charge_before_its_use() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    assert_eq!(server.script.calls(), ["screen"]);
    assert_eq!(server.verdicts(), []);
    assert_eq!(server.charged(), vec![(0, "0".into()); 2]);

    let mut previous = None;
    for (count, resource, shown, sum) in
        [(1, FIRST, "first", "1.5"), (2, "org/in/2", "second", "3.0")]
    {
        let offer = Offer {
            resource,
            using: &|permit| {
                let reader = SqliteLedger::open_read_only(&server.site.path).unwrap();
                let stored = reader.list_receipts().unwrap();
                assert_eq!(stored.len(), count);
                let last = stored[count - 1].receipt().as_v2();
                assert_eq!(last, Some(permit.receipt()));
                assert_eq!(*permit.operation(), watching(resource));
                Ok(shown)
            },
            ..Offer::default()
        };
        let (value, record) = used(server.offer(&mut waits, id, offer));
        assert_eq!(value, Ok(shown));
        assert_eq!(record.receipt.prev_receipt_hash(), previous);
        previous = Some(record.receipt.receipt_hash());
        // The calls and the signed sum at both hops. The audit compares them with the receipts.
        let calls = u64::try_from(count).unwrap();
        assert_eq!(server.charged(), vec![(calls, sum.into()); 2]);
    }
    assert_eq!(server.verdicts(), [PERMIT; 2]);
    assert_eq!(server.uses.get(), 2);
}

#[test]
fn a_use_that_fails_or_panics_keeps_its_charge_and_the_registration() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    let failing = Offer {
        using: &|_| Err("disk full"),
        ..Offer::default()
    };
    let (result, record) = used(server.offer(&mut waits, id, failing));
    assert_eq!(result, Err("disk full"));
    assert_eq!(record.receipt.verdict(), PERMIT);

    let panicking = Offer {
        using: &|_| panic!("the use fails"),
        ..Offer::default()
    };
    let run = AssertUnwindSafe(|| server.offer(&mut waits, id, panicking));
    assert!(catch_unwind(run).is_err());
    assert_eq!(server.charged()[1], (2, "3.0".into()));
    assert_eq!(used(server.deliver(&mut waits, id)).0, Ok("shown"));

    // No use runs after a panic or a return, so a cancellation does not report one.
    let run = AssertUnwindSafe(|| server.offer(&mut waits, id, panicking));
    assert!(catch_unwind(run).is_err());
    let cancelled = waits.canceller().cancel(&caller(), id).unwrap();
    assert!(!cancelled.use_may_be_running);
}

#[test]
fn a_view_or_a_source_that_panics_before_the_commit_records_and_charges_nothing() {
    let server = Server::new();
    let feed = Feed::current(&server.time, RevocationSnapshot::new());
    let mut waits = server.waits(limits(), feed.source());
    let id = server.register(&mut waits);
    let panicking = Offer {
        during: &|| panic!("the view fails"),
        ..Offer::default()
    };
    let run = AssertUnwindSafe(|| server.offer(&mut waits, id, panicking));
    assert!(catch_unwind(run).is_err());

    let mut fails = true;
    let time = server.time.clone();
    feed.answers(move || {
        assert!(!std::mem::take(&mut fails), "the source fails");
        Ok(support::reading(&RevocationSnapshot::new(), time.wall()))
    });
    let run = AssertUnwindSafe(|| server.deliver(&mut waits, id));
    assert!(catch_unwind(run).is_err());
    assert_eq!(server.verdicts(), []);
    assert_eq!(server.charged(), vec![(0, "0".into()); 2]);
    assert_eq!(used(server.deliver(&mut waits, id)).0, Ok("shown"));
}

/// One registration that differs from the permitted one in one respect.
struct Request {
    server: Server,
    caller: Caller,
    operation: Operation,
}

impl Request {
    fn with(change: impl FnOnce(&mut Self)) -> Self {
        let mut request = Self {
            server: Server::new(),
            caller: caller(),
            operation: watching(FOLDER),
        };
        change(&mut request);
        request
    }

    fn asking(action: &str, resource_id: &str) -> Self {
        Self::with(|request| {
            request.operation.action = action.into();
            request.operation.resource_id = resource_id.into();
        })
    }

    fn holding(root: u8, terms: &[&str]) -> Self {
        Self::with(|request| {
            request.server.chain = verified(root, terms);
            request.caller.actor_key = key(root + 2).key_id();
        })
    }
}

fn verified(root: u8, terms: &[&str]) -> Vec<VerifiedMandate> {
    verify_mandate_envelopes(&grants(root, terms)).unwrap()
}

#[test]
fn a_refused_watched_resource_is_recorded_and_opens_no_registration() {
    let exact = WATCH[1].replace("org/in/*", FIRST);
    let rows = [
        (1, Request::with(|it| it.caller.tenant = None)),
        (1, Request::with(|it| it.server.chain.reverse())),
        (6, Request::with(|it| it.server.time.set_wall(END))),
        (8, Request::with(|it| it.caller.actor_key = key(9).key_id())),
        (
            9,
            Request::with(|it| it.server.site.revoke(1, it.server.grant(0))),
        ),
        (11, Request::asking("mail.*", FOLDER)),
        (31, Request::asking("mail.purge", FOLDER)),
        (14, Request::asking("mail.archive", FOLDER)),
        (15, Request::asking("mail.send", "org/out/")),
        // The narrowed grant covers one event and not the folder.
        (15, Request::holding(1, &[WATCH[0], &exact])),
        // Genuine grants of an owner that the trust policy does not name.
        (29, Request::holding(5, &WATCH)),
    ];
    for (byte, request) in rows {
        let (server, chain) = (&request.server, &request.server.chain);
        let mut waits = stored_only(server);
        let asked = call(chain, &request.caller, &request.operation);
        let Registering { outcome, ended } = waits.register(asked);
        assert_eq!(ended, []);
        let Err(NotRegistered::Refused(refused)) = outcome else {
            panic!("{byte}: {outcome:?}");
        };
        assert_eq!(refused.refusal.code.as_u8(), byte);
        assert_eq!(refused.record.receipt.verdict(), deny(byte));
        assert_eq!(server.verdicts(), [deny(byte)]);
        assert_eq!(server.charged(), vec![(0, "0".into()); chain.len()]);
        assert_eq!(server.script.calls(), ["screen"]);
        let report = waits.check(|_| panic!("a registration is open"));
        assert_eq!((report.ended.len(), report.records.len()), (0, 0));
    }
}

#[test]
fn an_event_outside_the_watched_resource_never_reaches_the_gate() {
    let server = Server::with(chain_until(&[WATCH[0]; 2], END));
    let mut waits = stored_only(&server);
    let folder = server.register(&mut waits);
    let exact = server.watch(&mut waits, &caller(), FIRST).outcome.unwrap();
    server.script.calls();
    // Every one of these is within the grants.
    for (id, resource) in [
        (folder, "org/in"),
        (folder, "org/inner/1"),
        (folder, "org/out/1"),
        (exact, "org/in/10"),
        (exact, FOLDER),
        (exact, "org/in/2"),
    ] {
        let offer = Offer {
            resource,
            ..Offer::default()
        };
        let attempt = server.offer(&mut waits, id, offer);
        assert_eq!(attempt.ended, []);
        let Outcome::NotAttempted(cause) = attempt.outcome else {
            panic!("{resource}: {:?}", attempt.outcome);
        };
        assert_eq!(cause, NotAttempted::Unwatched, "{resource}");
    }
    assert_eq!(server.script.calls(), [""; 0]);
    assert_eq!(server.verdicts(), []);
    for id in [folder, exact] {
        assert_eq!(used(server.deliver(&mut waits, id)).0, Ok("shown"));
    }
}

/// A view that answers as a test says.
struct Facts<F>(F);

impl<F: Fn(&FactQuery<'_>) -> ProfileFacts> FactProvider for Facts<F> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        Ok((self.0)(query))
    }
}

/// The sound facts with another size and name.
fn changed(query: &FactQuery<'_>, size: i64, name: &str) -> ProfileFacts {
    let mut facts = ProfileFacts::new();
    for (field, item) in sound(query, NOW).iter() {
        let Supplied::Observed(cost) = item else {
            panic!("a sound observation");
        };
        let seen = match field {
            "m.size" => seen(query, Scalar::Int(size), Some("bytes"), "gateway", NOW),
            "m.name" => seen(query, Scalar::Str(name.into()), None, "gateway", NOW),
            _ => cost.clone(),
        };
        facts.insert_verified(field, seen).unwrap();
    }
    facts
}

/// Delivers [`FIRST`] with these facts and this result of the use.
fn deliver_with(
    waits: &mut Waits,
    id: handfest_pep::RegistrationId,
    facts: impl Fn(&FactQuery<'_>) -> ProfileFacts,
    used: Result<&'static str, &'static str>,
) -> Used {
    let event = Event {
        resource_id: FIRST,
        blinding: EvidenceBlinding::new(SECRET_BLINDING),
    };
    let open = |_: &Operation| Ok::<_, ViewUnavailable>(Facts(facts));
    waits.deliver(id, event, open, |_, _| used)
}

#[test]
fn an_event_that_the_grants_do_not_allow_is_recorded_and_the_wait_goes_on() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    let malformed = Offer {
        resource: "org/in/\n",
        ..Offer::default()
    };
    kept_refusal(server.offer(&mut waits, id, malformed), 13);
    let shut = Offer {
        opens: false,
        ..Offer::default()
    };
    kept_refusal(server.offer(&mut waits, id, shut), 1);
    // The condition of the grants does not hold for this event.
    let large = |query: &FactQuery<'_>| changed(query, 65, "abel");
    kept_refusal(deliver_with(&mut waits, id, large, Ok("shown")), 19);
    assert_eq!(server.verdicts(), [deny(13), deny(1), deny(19)]);
    assert_eq!(server.charged(), vec![(0, "0".into()); 2]);
    assert_eq!(server.uses.get(), 0);
    assert_eq!(used(server.deliver(&mut waits, id)).0, Ok("shown"));

    // These grants cover folders, among them the watched one, and no message in it.
    let folders = WATCH[1].replace("org/in/*", "org/*/");
    let server = Server::with(verified(1, &[WATCH[0], &folders]));
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    kept_refusal(server.deliver(&mut waits, id), 15);
    let covered = Offer {
        resource: "org/in/sub/",
        ..Offer::default()
    };
    assert_eq!(used(server.offer(&mut waits, id, covered)).0, Ok("shown"));
}

#[test]
fn an_id_of_another_wait_gate_is_unknown() {
    let server = Server::with(chain_until(&[FACTLESS; 2], END));
    let mut first = stored_only(&server);
    let mut second = stored_only(&server);
    let id = server.register(&mut first);
    assert_ne!(id, server.register(&mut second));
    server.script.calls();
    let attempt = server.deliver(&mut second, id);
    let Outcome::NotAttempted(cause) = attempt.outcome else {
        panic!("{:?}", attempt.outcome);
    };
    assert_eq!(cause, NotAttempted::NotOpen);
    assert_eq!(second.canceller().cancel_by_server(id), None);
    assert_eq!(server.script.calls(), [""; 0]);
    assert_eq!(used(server.deliver(&mut first, id)).0, Ok("shown"));
}

const SECRET_SIZE: i64 = 7_316_255_049;
const SECRET_NAME: &str = "abel-canary-recipient";
/// A name that the signed prefix refuses.
const SECRET_STRANGER: &str = "canary-stranger-recipient";
const SECRET_VALUE: &str = "canary-value-of-the-use";
const SECRET_ERROR: &str = "canary-error-of-the-server";
const SECRET_BLINDING: [u8; 32] = *b"canary-blinding-value-32-bytes!!";

/// Requires that no canary is in `bytes`, raw or in hexadecimal digits.
#[track_caller]
fn assert_silent(name: &str, bytes: &[u8]) {
    let mut canaries = vec![
        SECRET_SIZE.to_string().into_bytes(),
        SECRET_SIZE.to_be_bytes().to_vec(),
        SECRET_SIZE.to_le_bytes().to_vec(),
        SECRET_BLINDING.to_vec(),
        format!("{SECRET_BLINDING:?}").into_bytes(),
    ];
    let texts = [SECRET_NAME, SECRET_STRANGER, SECRET_VALUE, SECRET_ERROR];
    canaries.extend(texts.map(|text| text.as_bytes().to_vec()));
    let hex: Vec<_> = canaries.iter().map(|raw| encode_lower_hex(raw)).collect();
    canaries.extend(hex.into_iter().map(String::into_bytes));
    for canary in canaries {
        let found = bytes.windows(canary.len()).any(|part| part == canary);
        assert!(!found, "{name} holds {}", String::from_utf8_lossy(&canary));
    }
}

#[test]
fn no_observed_value_blinding_value_or_result_of_a_use_is_shown_or_recorded() {
    let terms = WATCH.map(|terms| terms.replace("m.size <= 64", "m.size <= 9000000000"));
    let server = Server::with(verified(1, &terms.each_ref().map(String::as_str)));
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    let mut run = |used, name: &str| {
        let secret = |query: &FactQuery<'_>| changed(query, SECRET_SIZE, name);
        deliver_with(&mut waits, id, secret, used)
    };
    let mut attempts = vec![
        ("used", run(Ok(SECRET_VALUE), SECRET_NAME)),
        ("failed", run(Err(SECRET_ERROR), SECRET_NAME)),
        ("refused", run(Ok(SECRET_VALUE), SECRET_STRANGER)),
    ];
    let time = server.time.clone();
    server.script.on("commit", At::After, move || time.pass(2));
    attempts.push(("withheld", run(Ok(SECRET_VALUE), SECRET_NAME)));
    server.script.fail("commit", At::After);
    attempts.push(("unknown", run(Ok(SECRET_VALUE), SECRET_NAME)));

    for (name, attempt) in &attempts {
        let text = format!("{attempt:?}");
        assert_silent(name, text.as_bytes());
        let (kind, record) = match &attempt.outcome {
            Outcome::Used { used, record } => {
                let shown = format!("use_succeeded: {}", used.is_ok());
                assert!(text.contains(&shown), "{text}");
                (if used.is_ok() { "used" } else { "failed" }, record)
            }
            Outcome::Refused(refused) => {
                assert_silent(name, refused.refusal.reason.as_bytes());
                ("refused", &refused.record)
            }
            Outcome::Withheld { record, .. } => ("withheld", record),
            Outcome::LedgerUnknown(error) => {
                assert_silent(name, error.to_string().as_bytes());
                assert_eq!(*name, "unknown");
                continue;
            }
            Outcome::NotAttempted(cause) => panic!("{cause:?}"),
        };
        assert_eq!(kind, *name);
        assert_silent(name, &record.receipt.encode());
    }
    drop(waits);
    // Receipts, reasons and counters, as the file holds them.
    assert_silent("ledger", &std::fs::read(&server.site.path).unwrap());
    let verdicts = [PERMIT, PERMIT, deny(19), PERMIT, PERMIT];
    assert_eq!(server.verdicts(), verdicts);
}

#[test]
fn a_registration_is_bound_to_the_key_and_the_tenant_of_its_caller() {
    let server = Server::new();
    let mut waits = stored_only(&server);
    let id = server.register(&mut waits);
    let canceller = waits.canceller();
    for tenant in [None, Some(tenant("other"))] {
        let actor_key = caller().actor_key;
        let stranger = Caller { actor_key, tenant };
        assert_eq!(canceller.cancel(&stranger, id), None);
    }
    let (_, record) = used(server.deliver(&mut waits, id));
    assert_eq!(*record.receipt.actor_key(), caller().actor_key);
}

/// A value without a debug form, as a server's secret should be.
struct Unprintable;

#[test]
fn an_attempt_can_be_shown_whatever_its_use_returns() {
    let attempt: handfest_pep::Attempt<Unprintable, Unprintable> = handfest_pep::Attempt {
        outcome: Outcome::NotAttempted(NotAttempted::NotOpen),
        ended: Vec::new(),
    };
    let shown = "Attempt { outcome: NotAttempted(NotOpen), ended: [] }";
    assert_eq!(format!("{attempt:?}"), shown);
}

/// Each event counts in the period. A full period ends the registration, and a new one is served
/// once the period has passed.
#[test]
fn a_limit_over_a_period_holds_on_a_stream() {
    let child = format!("{}\n  AND 2 calls in any 1 minute", WATCH[1]);
    let server = Server::with(chain_until(&[WATCH[0], &child], END));
    let mut waits = server.waits(limits(), ServerRevocations::StoredOnly);
    let id = server.register(&mut waits);
    for _ in 0..2 {
        let attempt = server.deliver(&mut waits, id);
        assert!(matches!(attempt.outcome, Outcome::Used { .. }));
        assert_eq!(attempt.ended, []);
    }
    let attempt = server.deliver(&mut waits, id);
    let Outcome::Refused(refused) = attempt.outcome else {
        panic!("{:?}", attempt.outcome);
    };
    assert_eq!(attempt.ended.len(), 1);
    let ending = EndCause::Refused(refused.refusal);
    assert_eq!(only(&attempt.ended, id), &ending);
    assert_eq!(server.charged()[1].0, 2);

    server.time.pass(61);
    let again = server.register(&mut waits);
    let attempt = server.deliver(&mut waits, again);
    assert!(matches!(attempt.outcome, Outcome::Used { .. }));
    assert_eq!(server.charged()[1].0, 3);
}

/// A full sum refuses the event and leaves the wait open. It is served again once the period has
/// passed.
#[test]
fn a_sum_over_a_period_holds_on_a_stream() {
    let child = format!("{}\n  AND 1.5 USD sum(m.cost) in any 1 minute", WATCH[1]);
    let server = Server::with(chain_until(&[WATCH[0], &child], END));
    let mut waits = server.waits(limits(), ServerRevocations::StoredOnly);
    let id = server.register(&mut waits);
    assert_eq!(used(server.deliver(&mut waits, id)).0, Ok("shown"));
    kept_refusal(server.deliver(&mut waits, id), 28);
    assert_eq!(server.charged()[1], (1, "1.5".into()));

    server.time.pass(61);
    assert_eq!(used(server.deliver(&mut waits, id)).0, Ok("shown"));
    assert_eq!(server.charged()[1], (2, "3.0".into()));
}

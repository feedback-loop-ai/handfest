//! In which order the list gate runs server code, judges and pages, and what a change between two of
//! those steps does (HF-204).

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared server"
)]
#[path = "common/list_gate.rs"]
mod list_gate;

use std::cell::{Cell, RefCell};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use handfest_core::ast::Scalar;
use handfest_core::gate::{
    Candidate, ListCause, ListPage, ListRuling, ListSourceFault, RefusalCause, RefusedList,
    RefusedResource, RowCause,
};
use handfest_core::profile::{ProfileFacts, ProfileRefusalCode as Code};
use handfest_ledger::{
    AnchoredLedger, CheckpointWitness, LedgerCheckpoint, LedgerError, ListCall, ListLedger,
    ListScreening, Recorded, ResourceCall, ResourceLedger, Screening, UnverifiedCall, WitnessError,
    WitnessPolicy, WitnessProof,
};
use handfest_pep::{Clock, FactQuery, FactsUnavailable, ListRequest, ListView, ViewUnavailable};
use list_gate::{
    caller, dec, list, names, permitted, policy_text, refused, search, stranger, FileLedger, Mail,
    Mailbox, Said, Server, Ticks, ALL, CODE, DATE, NOW,
};

const RELEASED: &str = "WHERE message.released == true";

fn server(terms: &str, mails: Vec<Mail>) -> Server {
    let terms = format!("{ALL}\n{terms}");
    Server::new([&terms, &terms], mails)
}

/// Messages `00`, `01` and so on, in this order.
fn numbered(count: usize) -> Vec<Mail> {
    let names = (0..count).map(|at| format!("{at:02}"));
    names.map(|name| Mail::new(&name, &name)).collect()
}

fn hidden(name: &str, date: &str) -> Mail {
    Mail::new(name, date).withheld(&[CODE])
}

fn limited(request: ListRequest, limit: u32) -> ListRequest {
    ListRequest { limit, ..request }
}

#[test]
fn a_page_is_full_exactly_when_enough_rows_are_visible() {
    for request in [list(&["code"]), search("code", &["code"])] {
        for (visible, rows, more) in [(0, 0, false), (2, 2, false), (3, 3, false), (4, 3, true)] {
            let mut mails = numbered(visible);
            mails.extend((0..5).map(|at| hidden(&format!("hidden-{at}"), "0")));
            let server = server(RELEASED, mails);
            let (page, _) = server.page(&limited(request.clone(), 3));
            assert_eq!(
                (page.rows.len(), page.next.is_some()),
                (rows, more),
                "{visible}"
            );
        }
    }
}

#[test]
fn an_all_hidden_and_an_empty_collection_give_the_same_answer_for_one_call_each() {
    let answers = [vec![], vec![hidden("a", "1"), hidden("b", "2")]].map(|mails| {
        let server = server(&format!("{RELEASED}\nLIMIT 2 calls"), mails);
        let (page, record) = server.page(&list(&["code"]));
        assert_eq!(server.charges(&record.receipt), [(1, vec![]), (1, vec![])]);
        permitted(server.ask(&list(&["code"])).unwrap());
        (page, server.refusal(&list(&["code"])).0)
    });
    assert_eq!(answers[0], answers[1]);
    assert_eq!(
        answers[0].0,
        ListPage {
            rows: vec![],
            next: None
        }
    );
    assert_eq!(answers[0].1.reason, "profile_calls_exhausted");
}

#[test]
fn match_and_order_see_the_values_of_one_visible_row_and_nothing_of_a_hidden_one() {
    let label = |mail: Mail| mail.says(None, "message.label", Said::Value(Scalar::Str("x".into())));
    let mails = vec![
        Mail::new("a", "2"),
        hidden("condition", "1"),
        label(Mail::new("child", "1")),
        Mail::new("facts", "1").fails(Some(DATE)),
        Mail::new("grant", "1").at("box/out/grant"),
        Mail::new("policy", "1").at("box/in/z/policy"),
        Mail::new("id", "1").at("out/id"),
        Mail::new("b", "1"),
    ];
    let root = format!("{ALL}\n{RELEASED}");
    let child = "ALLOW mail.*\nON folder \"box/*\", message \"box/in/*\"\nWHERE message.label == \"signin\"\n  AND message.released == true";
    let mut server = Server::new([&root, child], mails);
    server.policy = policy_text(1, "box/in/*").replacen(
        "\"rules\": [",
        &format!("\"rules\": [{}, ", {
            let other = policy_text(9, "box/in/z/*");
            other[other.rfind("{\"resource_kind\"").unwrap()..other.len() - 2].to_string()
        }),
        1,
    );
    let request = search("of", &["date", "body", "code"]);
    assert_eq!(server.names(&request), ["b", "a"]);
    let log = server.take_log();
    let read = |event: &&String| !event.starts_with("facts ");
    let read: Vec<_> = log.iter().filter(read).map(String::as_str).collect();
    let expected = [
        "open",
        "candidates",
        "field a date",
        "field a body",
        "field a code",
        "order 2",
        "matches of body=body of a|code=code-a",
        "field b date",
        "field b body",
        "field b code",
        "order 1",
        "matches of body=body of b|code=code-b",
    ];
    assert_eq!(read, expected);
    let questions = log.iter().filter(|event| event.starts_with("facts "));
    let asked = |name: &str| {
        let start = format!("facts {name} ");
        questions
            .clone()
            .filter(|event| event.starts_with(&start))
            .count()
    };
    let counts = ["a", "condition", "child", "facts", "grant", "policy", "id"].map(asked);
    assert_eq!(counts, [4, 4, 4, 4, 0, 0, 0]);
    // The order field is read without being asked for, and without a term nothing is matched.
    assert_eq!(server.names(&list(&["code"])), ["b", "a"]);
    let log = server.take_log();
    assert!(log.contains(&"field a date".into()));
    assert!(!log.iter().any(|event| event.starts_with("matches")));
}

#[test]
fn a_value_over_its_bound_stops_every_further_call_for_its_row() {
    let long = Mail::new("long", "1").value("code", &"v".repeat(65_537));
    let order = Mail::new("order", &"9".repeat(257));
    let absent = Mail::new("absent", "1").without("code");
    let server = server(RELEASED, vec![long, order, absent]);
    let causes = server.causes(&search("v", &["code", "body"]));
    let causes: Vec<_> = causes.into_iter().map(|(_, cause)| cause).collect();
    let expected = [
        RowCause::ValueTooLong,
        RowCause::OrderTooLong,
        RowCause::Unreadable,
    ];
    assert_eq!(causes, expected);
    let log = server.take_log();
    let count = |start: &str| log.iter().filter(|event| event.starts_with(start)).count();
    assert_eq!(
        (
            count("field long"),
            count("field order"),
            count("field absent")
        ),
        (1, 3, 1)
    );
    assert_eq!((count("order "), count("matches ")), (1, 0));
}

/// Exactly the bound is read whole: 65,536 bytes of values, and an order value of 256 bytes.
#[test]
fn a_value_at_its_bound_is_read_and_returned() {
    // The date, which is the order value too, has one byte.
    let values = Mail::new("values", "1").value("code", &"v".repeat(65_535));
    let order = Mail::new("order", &"9".repeat(256));
    let server = server(RELEASED, vec![values, order]);
    let mut names = server.names(&list(&["code"]));
    names.sort();
    assert_eq!(names, ["order", "values"]);
}

#[test]
fn every_page_charges_the_exact_totals_of_its_rows_on_both_grants() {
    let sums =
        "LIMIT 9 calls\n  AND 90.0 USD sum(message.cost)\n  AND 90.0 rows sum(message.count)";
    let mut mails = numbered(5);
    mails[1] = mails[1]
        .clone()
        .says(None, "message.count", Said::Value(dec("7.0")));
    mails[2] = mails[2].clone().lacks(None, "message.count");
    for at in 0..50 {
        let large = hidden(&format!("hidden-{at}"), "00");
        mails.push(large.says(None, "message.cost", Said::Value(dec("900000.0"))));
    }
    let server = server(&format!("{RELEASED}\n{sums}"), mails);
    let mut request = limited(list(&["code"]), 3);
    let charged = |cost: &str, count: &str| {
        let sums = vec![
            format!("{cost} message.cost"),
            format!("{count} message.count"),
        ];
        [(1, sums.clone()), (1, sums)]
    };
    let (page, record) = server.page(&request);
    assert_eq!(server.charges(&record.receipt), charged("4.5", "3.0"));
    request.cursor = page.next;
    let (page, record) = server.page(&request);
    assert_eq!((page.rows.len(), page.next), (2, None));
    assert_eq!(server.charges(&record.receipt), charged("3.0", "2.0"));
    let nothing = server.page(&search("nothing", &["code"])).1;
    assert_eq!(server.charges(&nothing.receipt), charged("0.0", "0.0"));
}

#[test]
fn a_limit_of_ten_rows_counts_eight_visible_ones_beside_five_hundred_hidden() {
    let mut mails = numbered(8);
    mails.extend((0..500).map(|at| hidden(&format!("hidden-{at}"), "03")));
    let server = server(
        &format!("{RELEASED}\nLIMIT 10.0 rows sum(message.count)"),
        mails,
    );
    let request = list(&["code"]);
    assert_eq!(server.names(&request).len(), 8);
    // Two are left. A page of eight or of three is refused whole and charges nothing.
    for limit in [100, 3] {
        let (refusal, record) = server.refusal(&limited(request.clone(), limit));
        assert_eq!(refusal.reason, "profile_sum_exceeded");
        assert!(record.receipt.charges().is_empty());
        assert_eq!(record.left_out.len(), 500);
    }
    assert_eq!(server.names(&limited(request.clone(), 2)), ["00", "01"]);
    assert_eq!(
        server.refusal(&limited(request, 1)).0.reason,
        "profile_sum_exceeded"
    );
}

/// Runs `then` inside the first call, before the view answers `at`.
fn during<'a>(
    server: &'a Server,
    request: &ListRequest,
    at: &'static str,
    then: impl FnOnce() + 'a,
) -> Result<handfest_pep::ListOutcome, LedgerError> {
    server.ask_as(&caller(), request, |_| {
        let mut view = server.view();
        view.hook = Some((at, Box::new(then)));
        Ok(view)
    })
}

#[test]
fn of_two_calls_for_the_last_call_or_the_last_row_one_gets_a_page() {
    for limit in ["LIMIT 1 call", "LIMIT 1.0 rows sum(message.count)"] {
        let server = server(&format!("{RELEASED}\n{limit}"), numbered(1));
        let request = list(&["code"]);
        let at = match limit {
            "LIMIT 1 call" => "facts 00 mail.date.read message.released",
            _ => "facts 00 mail.date.read message.count+message.released",
        };
        // The second call runs to its end, through its own handle, while the first one observes.
        let second = || assert_eq!(server.names(&request), ["00"]);
        let first = during(&server, &request, at, second);
        let (refusal, record) = refused(first.unwrap());
        assert!(refusal.reason.ends_with("exhausted") || refusal.reason.ends_with("exceeded"));
        assert!(record.receipt.charges().is_empty());
        let permits = server
            .recorded()
            .iter()
            .filter(|(_, reason)| reason.is_none())
            .count();
        assert_eq!((permits, server.recorded().len()), (1, 2), "{limit}");
    }
}

#[test]
fn what_changes_between_observation_and_commit_is_judged_at_the_commit() {
    let request = list(&["code"]);
    let last = "order 01";
    // A revocation.
    let open = server(RELEASED, numbered(2));
    let (refusal, _) = refused(during(&open, &request, last, || open.revoke_root()).unwrap());
    assert!(matches!(
        refusal.cause,
        ListCause::Gate(RefusalCause::Revoked(_))
    ));

    // The end of a time condition.
    let timed = server("WHERE context.time < 2026-11-25T09:47:40Z", numbered(2));
    let clock = timed.clock.0.clone();
    let outcome = during(&timed, &request, last, move || clock.set(NOW + 60));
    assert_eq!(
        refused(outcome.unwrap()).0.reason,
        "profile_predicate_failed"
    );

    // The age of a fact.
    let aging = server(RELEASED, numbered(2));
    let clock = aging.clock.0.clone();
    let outcome = during(&aging, &request, last, move || clock.set(NOW + 300));
    let (page, record) = permitted(outcome.unwrap());
    assert_eq!(names(&page), [""; 0]);
    for row in &record.left_out {
        assert!(
            matches!(&row.cause, RowCause::Fact { refusal, .. } if refusal.code == Code::FactStale)
        );
    }

    // The age of the fact for one action alone: the others were answered later.
    let single = server(RELEASED, numbered(1));
    let clock = single.clock.0.clone();
    let second = "facts 00 mail.date.read message.released";
    let outcome = during(&single, &request, second, move || clock.set(NOW + 299));
    assert_eq!(names(&permitted(outcome.unwrap()).0), ["00"]);
    single.clock.0.set(NOW);
    let clock = single.clock.0.clone();
    let outcome = during(&single, &request, second, move || clock.set(NOW + 300));
    let (_, record) = permitted(outcome.unwrap());
    assert!(
        matches!(&record.left_out[0].cause, RowCause::Fact { action, refusal }
            if action == CODE && refusal.code == Code::FactStale)
    );
}

#[test]
fn a_row_that_becomes_visible_only_at_the_commit_is_left_out() {
    // The facts of `00` hold from a second after its questions on.
    let mut mails = numbered(2);
    mails[0].read_at = NOW + 1;
    let server = server(RELEASED, mails);
    let clock = server.clock.0.clone();
    let request = list(&["code"]);
    let outcome = during(&server, &request, "order 01", move || clock.set(NOW + 1));
    let (page, record) = permitted(outcome.unwrap());
    assert_eq!(names(&page), ["01"]);
    assert_eq!(record.left_out[0].cause, RowCause::VisibleOnlyLater);
    assert_eq!(server.names(&request), ["00", "01"]);
}

/// A ledger whose commit persists and is then reported as failed.
struct Unreported(FileLedger);

fn unreported<T>(_: T) -> LedgerError {
    LedgerError::Storage("the commit was not confirmed".into())
}

impl ListLedger for Unreported {
    fn screen_list<'a>(&mut self, call: ListCall<'a>) -> Result<ListScreening<'a>, LedgerError> {
        self.0.screen_list(call)
    }

    fn record_list_fault(
        &mut self,
        call: ListCall<'_>,
        fault: ListSourceFault,
    ) -> Result<Recorded<RefusedList>, LedgerError> {
        Err(unreported(self.0.record_list_fault(call, fault)?))
    }

    fn record_list_decision(
        &mut self,
        call: ListCall<'_>,
        candidates: &[Candidate],
    ) -> Result<Recorded<ListRuling>, LedgerError> {
        Err(unreported(self.0.record_list_decision(call, candidates)?))
    }
}

/// The list gate reaches one method of this seam: that for envelopes that did not verify.
impl ResourceLedger for Unreported {
    fn record_resource_unverified(
        &mut self,
        call: UnverifiedCall<'_>,
    ) -> Result<RefusedResource, LedgerError> {
        Err(unreported(self.0.record_resource_unverified(call)?))
    }

    fn screen_resource<'a>(&mut self, _: ResourceCall<'a>) -> Result<Screening<'a>, LedgerError> {
        panic!("a list is not a resource call")
    }

    fn record_resource_unavailable(
        &mut self,
        _: ResourceCall<'_>,
    ) -> Result<Recorded<RefusedResource>, LedgerError> {
        panic!("a list is not a resource call")
    }

    fn record_resource_decision(
        &mut self,
        _: ResourceCall<'_>,
        _: &handfest_core::profile::ProfileFacts,
    ) -> Result<Recorded<handfest_core::gate::ResourceRuling>, LedgerError> {
        panic!("a list is not a resource call")
    }
}

struct Refusing;

impl CheckpointWitness for Refusing {
    fn witness_kind(&self) -> &'static str {
        "refusing"
    }

    fn anchor(&self, _: &LedgerCheckpoint) -> Result<WitnessProof, WitnessError> {
        Err(WitnessError::Backend("the witness refuses".into()))
    }

    fn verify(&self, _: &LedgerCheckpoint, _: &WitnessProof) -> Result<(), WitnessError> {
        Err(WitnessError::Backend("the witness refuses".into()))
    }
}

#[test]
fn an_unconfirmed_commit_or_a_failing_witness_gives_an_error_and_no_page() {
    let server = server(RELEASED, numbered(2));
    let (chain, caller, request) = (server.chain(), caller(), list(&["code"]));
    let call = server.call(&chain, &caller, &request);
    let mut gate = server.gate_on(Unreported(server.ledger()));
    let error = gate.list(call, |_| Ok(server.view())).unwrap_err();
    assert!(matches!(error, LedgerError::Storage(_)), "{error:?}");
    assert_eq!(server.recorded().len(), 1);
    let error = gate.list(call, |_| {
        Err::<Mailbox<'_>, _>(handfest_pep::ViewUnavailable)
    });
    assert!(error.is_err());
    assert!(gate.refuse_unverified(&caller, "box/in").is_err());
    drop(gate);
    assert_eq!(server.recorded().len(), 3);

    let server = self::server(RELEASED, numbered(2));
    let anchored = AnchoredLedger::new(server.ledger(), Refusing, WitnessPolicy::SyncStrict);
    let mut gate = server.gate_on(anchored.unwrap());
    let error = gate.list(call, |_| Ok(server.view())).unwrap_err();
    assert!(matches!(error, LedgerError::Witness(_)), "{error:?}");
    drop(gate);
    assert_eq!(server.recorded().len(), 0);
}

#[test]
fn a_panic_in_any_server_function_records_and_charges_nothing() {
    let server = server(&format!("{RELEASED}\nLIMIT 1 call"), numbered(1));
    let request = search("code", &["code"]);
    let steps = [
        "candidates",
        "facts 00 mail.code.read message.released",
        "facts 00 mail.search message.released",
        "field 00 code",
        "order 00",
        "matches code code=code-00",
    ];
    for at in steps {
        let run = || during(&server, &request, at, || panic!("server code"));
        let caught = catch_unwind(AssertUnwindSafe(run));
        assert!(caught.is_err(), "{at}");
        assert_eq!(server.recorded().len(), 0, "{at}");
    }
    let open = || {
        server.ask_as(&caller(), &request, |_| -> Result<Mailbox<'_>, _> {
            panic!("server code")
        })
    };
    assert!(catch_unwind(AssertUnwindSafe(open)).is_err());
    // The one call is still there.
    assert_eq!(server.names(&request), ["00"]);
}

#[test]
fn cursors_visit_every_visible_row_once_and_serve_no_other_call() {
    let mut mails: Vec<_> = ["d", "b", "a", "c", "e"]
        .map(|name| Mail::new(name, "1"))
        .into();
    mails.push(Mail::new("first", "0"));
    mails.push(hidden("z", "1"));
    let mut server = server(RELEASED, mails);
    let request = limited(search("code", &["code"]), 2);
    let pages = [vec!["first", "a"], vec!["b", "c"], vec!["d", "e"]];
    assert_eq!(server.traverse(&request), pages);

    let cursor = server.page(&request).0.next.unwrap();
    let after = ListRequest {
        cursor: Some(cursor.clone()),
        ..request
    };
    assert_eq!(server.names(&after), ["b", "c"]);
    server.take_log();
    let mut altered = cursor.clone();
    altered.replace_range(10..11, if &cursor[10..11] == "0" { "1" } else { "0" });
    let changes: [(&str, ListRequest); 5] = [
        (
            "collection",
            ListRequest {
                collection_id: "box/other".into(),
                ..after.clone()
            },
        ),
        (
            "term",
            ListRequest {
                term: Some("code-".into()),
                ..after.clone()
            },
        ),
        (
            "fields",
            ListRequest {
                fields: vec!["code".into(), "body".into()],
                ..after.clone()
            },
        ),
        (
            "byte",
            ListRequest {
                cursor: Some(altered),
                ..after.clone()
            },
        ),
        (
            "list",
            ListRequest {
                term: None,
                ..after.clone()
            },
        ),
    ];
    for (what, request) in &changes {
        assert_eq!(
            server.refusal(request).0.cause,
            ListCause::CursorMismatch,
            "{what}"
        );
    }
    server.cursor_key[0] ^= 1;
    assert_eq!(server.refusal(&after).0.cause, ListCause::CursorMismatch);
    server.cursor_key[0] ^= 1;
    let long = ListRequest {
        cursor: Some("0".repeat(2_049)),
        ..after.clone()
    };
    assert_eq!(server.refusal(&long).0.reason, "invalid_list_request");
    let outcome = server.ask_as(&stranger(), &after, |_| panic!("opened"));
    assert_eq!(refused(outcome.unwrap()).0.reason, "tenant_mismatch");
    let grants = server.grants.clone();
    server.grants[1] = grants[1].replace("message \"box/*\"", "message \"box/in/*\"");
    assert_eq!(server.refusal(&after).0.cause, ListCause::CursorMismatch);
    server.grants = grants;
    assert_eq!(server.take_log(), [""; 0]);

    // Hidden inserts and removals change nothing, and a visible row after the position appears.
    server.mails.retain(|mail| mail.name() != "z");
    server.mails.push(hidden("b2", "1"));
    assert_eq!(server.names(&after), ["b", "c"]);
    server.mails.push(Mail::new("b1", "1"));
    server.mails.push(Mail::new("0", "1"));
    assert_eq!(server.names(&after), ["b", "b1"]);
    server.take_log();
    server.revoke_root();
    let (refusal, _) = server.refusal(&after);
    assert!(matches!(
        refusal.cause,
        ListCause::Gate(RefusalCause::Revoked(_))
    ));
    assert_eq!(server.take_log(), [""; 0]);
}

/// A clock that runs `probe` at each reading. The last one is inside the transaction that commits.
struct Probing<'a> {
    clock: Ticks,
    probe: &'a dyn Fn(),
}

impl Clock for Probing<'_> {
    fn now_unix(&self) -> i64 {
        (self.probe)();
        self.clock.now_unix()
    }
}

/// A view whose rows count themselves for as long as they live.
struct Counted<'a, V> {
    view: V,
    alive: &'a Cell<usize>,
}

struct Alive<'a>(&'a Cell<usize>);

impl Drop for Alive<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

impl<'a, V: ListView> ListView for Counted<'a, V> {
    type Row = (V::Row, Alive<'a>);

    fn candidates(&mut self) -> Result<Vec<(String, Self::Row)>, ViewUnavailable> {
        let rows = self.view.candidates()?.into_iter().map(|(id, row)| {
            self.alive.set(self.alive.get() + 1);
            (id, (row, Alive(self.alive)))
        });
        Ok(rows.collect())
    }

    fn facts(
        &mut self,
        row: &Self::Row,
        query: &FactQuery<'_>,
    ) -> Result<ProfileFacts, FactsUnavailable> {
        self.view.facts(&row.0, query)
    }

    fn field(&mut self, row: &Self::Row, name: &str) -> Option<String> {
        self.view.field(&row.0, name)
    }

    fn order_value(&mut self, value: &str) -> String {
        self.view.order_value(value)
    }

    fn matches(&mut self, term: &str, values: &[(&str, &str)]) -> bool {
        self.view.matches(term, values)
    }
}

/// A server may keep a row still with the row itself, so none is dropped before the commit.
#[test]
fn every_row_is_held_through_the_commit_until_the_call_ends() {
    let mut server = server(&format!("{RELEASED}\nLIMIT 1 call"), numbered(2));
    server.mails.push(hidden("hidden", "0"));
    let (alive, seen) = (Cell::new(0), RefCell::new(Vec::new()));
    let probe = || seen.borrow_mut().push(alive.get());
    let clock = Probing {
        clock: server.clock.clone(),
        probe: &probe,
    };
    let mut gate = server.gate_with(server.ledger(), clock);
    let (chain, caller, request) = (server.chain(), caller(), list(&["code"]));
    let mut run = |server: &Server| {
        let outcome = gate.list(server.call(&chain, &caller, &request), |_| {
            Ok(Counted {
                view: server.view(),
                alive: &alive,
            })
        });
        probe();
        (outcome.unwrap(), seen.take())
    };
    // The screen, one reading for each row, the commit, and after the call.
    let held = [0, 3, 3, 3, 3, 0];
    let (outcome, seen) = run(&server);
    assert_eq!(names(&permitted(outcome).0), ["00", "01"]);
    assert_eq!(seen, held);
    let (outcome, seen) = run(&server);
    assert_eq!(refused(outcome).0.reason, "profile_calls_exhausted");
    assert_eq!(seen, held);
    server.mails = vec![Mail::new("a", "1"); 1_001];
    let (outcome, seen) = run(&server);
    assert_eq!(refused(outcome).0.reason, "too_many_candidates");
    assert_eq!(seen, [0, 1_001, 0]);
}

#[test]
fn the_view_holds_the_rows_from_the_opening_through_the_commit_until_the_call_ends() {
    let mut server = server(&format!("{RELEASED}\nLIMIT 1 call"), numbered(2));
    let (rows, free) = (Mutex::new(()), RefCell::new(Vec::new()));
    let probe = || free.borrow_mut().push(rows.try_lock().is_ok());
    let clock = Probing {
        clock: server.clock.clone(),
        probe: &probe,
    };
    let mut gate = server.gate_with(server.ledger(), clock);
    let (chain, caller, request) = (server.chain(), caller(), list(&["code"]));
    let mut run = |server: &Server| {
        let outcome = gate.list(server.call(&chain, &caller, &request), |_| {
            let mut view = server.view();
            // The view owns the lock, so the rows are free again only once it is dropped.
            let lock = rows.lock().unwrap();
            view.hook = Some(("no step", Box::new(move || drop(lock))));
            Ok(view)
        });
        probe();
        (outcome.unwrap(), free.take())
    };
    // The screen, one reading for each row, the commit, and after the call.
    let held = [true, false, false, false, true];
    let (outcome, seen) = run(&server);
    assert_eq!(names(&permitted(outcome).0), ["00", "01"]);
    assert_eq!(seen, held);
    let (outcome, seen) = run(&server);
    assert_eq!(refused(outcome).0.reason, "profile_calls_exhausted");
    assert_eq!(seen, held);
    // A fault of the source is committed without a reading for a row.
    server.mails = vec![Mail::new("a", "1"); 1_001];
    let (outcome, seen) = run(&server);
    assert_eq!(refused(outcome).0.reason, "too_many_candidates");
    assert_eq!(seen, [true, false, true]);
}

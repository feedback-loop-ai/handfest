//! The list gate as a server calls it: which rows it returns, which calls it refuses before it opens
//! the collection, what it keeps for the operator and what it tells the caller (HF-204).

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared server"
)]
#[path = "common/list_gate.rs"]
mod list_gate;

use handfest_core::ast::Scalar;
use handfest_core::gate::{
    authorize_list, refuse_list_source, refuse_unverified_resource, screen_list, ActionRequest,
    CursorKey, LeftOut, ListCause, ListDescription, ListDescriptionError, ListPage, ListQuestion,
    ListRuling, ListScope, ListScreen, ListSourceFault, ListTerms, RefusalCause, ResourceState,
    RowCause,
};
use handfest_core::profile::{
    ProfileDigest, ProfileRef, ProfileRefusalCode as Code, ProfileRegistry,
};
use handfest_core::receipt::{EvidenceBlinding, ReceiptV2};
use handfest_pep::{
    Caller, ListGate, ListGateError, ListOutcome, ListRecord, ListRequest, ViewUnavailable,
};
use list_gate::{
    caller, causes, dec, list, names, permitted, policy_text, refused, search, stranger, Mail,
    Said, Server, ALL, CODE, DATE, END, NOW, SEARCH,
};

const LABEL: &str = "message.label";
const SIGNIN: &str = "WHERE message.label == \"signin\"";
/// The second after [`NOW`] by a minute.
const LATER: i64 = NOW + 60;

fn grant(terms: &str) -> String {
    format!("{ALL}\n{terms}")
}

fn labelled(name: &str, date: &str, label: &str) -> Mail {
    Mail::new(name, date).says(None, LABEL, Said::Value(Scalar::Str(label.into())))
}

#[test]
fn a_page_holds_exactly_the_permitted_rows_and_the_asked_fields() {
    let mails = vec![
        labelled("a1", "1", "signin"),
        labelled("a2", "2", "news"),
        labelled("b1", "3", "signin"),
        labelled("b2", "4", "news"),
    ];
    let condition = grant(SIGNIN);
    let narrow = format!("ALLOW mail.*\nON folder \"box/*\", message \"box/in/a*\"\n{SIGNIN}");
    let selector = "ALLOW mail.*\nON folder \"box/*\", message \"box/in/a*\"";
    let cases: [([&str; 2], &str, &[&str]); 5] = [
        ([ALL, ALL], "box/*", &["a1", "a2", "b1", "b2"]),
        ([ALL, &condition], "box/*", &["a1", "b1"]),
        ([ALL, selector], "box/*", &["a1", "a2"]),
        ([ALL, ALL], "box/in/b*", &["b1", "b2"]),
        ([&condition, &narrow], "box/*", &["a1"]),
    ];
    for (grants, rows, expected) in cases {
        let mut server = Server::new(grants, mails.clone());
        server.policy = policy_text(1, rows);
        let (page, _) = server.page(&list(&["body", "code"]));
        assert_eq!(names(&page), expected);
        for row in &page.rows {
            let name = list_gate::name(&row.id);
            let fields = [
                ("body", format!("body of {name}")),
                ("code", format!("code-{name}")),
            ];
            assert_eq!(
                row.fields,
                fields.map(|(field, value)| (field.to_string(), value))
            );
        }
    }
}

#[test]
fn a_term_in_a_field_that_was_not_asked_for_gives_no_hit() {
    let codes =
        "ALLOW mail.search, mail.code.read, mail.date.read\nON folder \"box/*\", message \"box/*\"";
    let server = Server::new([codes, codes], vec![Mail::new("a", "2031")]);
    let (page, record) = server.page(&search("body of", &["code"]));
    assert_eq!(
        page,
        ListPage {
            rows: vec![],
            next: None
        }
    );
    assert_eq!(record.left_out, []);
    assert_eq!(server.names(&search("code-", &["code"])), ["a"]);
    // Neither the ID nor the order field is searched, asked for or not.
    for fields in [&["code"][..], &["code", "date"]] {
        assert_eq!(server.names(&search("box/in", fields)), [""; 0]);
        assert_eq!(server.names(&search("2031", fields)), [""; 0]);
    }
}

/// One call with everything that a refusal can depend on.
struct Case {
    server: Server,
    caller: Caller,
    request: ListRequest,
    reversed: bool,
    unopened: bool,
}

impl Case {
    /// Codes only, before [`LATER`], once.
    fn permitted() -> Self {
        let terms = "ALLOW mail.search, mail.code.read, mail.date.read\nON folder \"box/*\", message \"box/*\"\nWHERE context.time < 2026-11-25T09:47:40Z\nLIMIT 1 calls";
        Self {
            server: Server::new([terms, terms], vec![Mail::new("a", "1")]),
            caller: caller(),
            request: list(&["code"]),
            reversed: false,
            unopened: false,
        }
    }

    fn run(&self) -> ListOutcome {
        let mut chain = self.server.chain();
        if self.reversed {
            chain.reverse();
        }
        let call = self.server.call(&chain, &self.caller, &self.request);
        let open = |collection: &str| {
            assert_eq!(collection, self.request.collection_id);
            let view = self.server.view();
            (!self.unopened).then_some(view).ok_or(ViewUnavailable)
        };
        self.server.gate().list(call, open).unwrap()
    }
}

type Defect = (&'static str, fn(&mut Case), u8, &'static str);

fn defects() -> Vec<Defect> {
    let expired =
        "hop 0: timestamp 4000000000 outside anchor proof validity window [1700000000..4000000000)";
    vec![
        ("1", |case| case.caller = stranger(), 1, "tenant_mismatch"),
        ("2", |case| case.reversed = true, 1, "attenuation_failed"),
        ("3", |case| case.server.clock.0.set(END), 6, expired),
        ("4", |case| case.server.revoke_root(), 9, "revoked"),
        (
            "5 collection",
            |case| case.request.collection_id = "box/\n".into(),
            13,
            "invalid resource id \"box/\\n\"",
        ),
        (
            "5 field",
            |case| case.request.fields.push("other".into()),
            1,
            "invalid_list_request",
        ),
        (
            "5 cursor",
            |case| case.request.cursor = Some("0".repeat(2_049)),
            1,
            "invalid_list_request",
        ),
        (
            "6",
            |case| case.request.collection_id = "out/in".into(),
            34,
            "profile_resource_out_of_scope",
        ),
        (
            "7",
            |case| case.request.fields.push("body".into()),
            14,
            "profile_action_not_allowed",
        ),
        (
            "8",
            |case| case.server.policy = policy_text(9, "box/*"),
            29,
            "trust-policy",
        ),
        (
            "9",
            |case| {
                case.server
                    .clock
                    .0
                    .set(case.server.clock.0.get().max(LATER))
            },
            19,
            "profile_predicate_failed",
        ),
        (
            "10",
            |case| case.request.cursor = Some("00".into()),
            1,
            "cursor_mismatch",
        ),
        ("11", |case| case.unopened = true, 1, "resource_unavailable"),
        (
            "12",
            |case| case.server.mails = vec![Mail::new("a", "1"); 1_001],
            1,
            "too_many_candidates",
        ),
        (
            "13",
            |case| {
                // One permitted call uses the one that is left.
                let server = Case::permitted().server;
                permitted(server.ask(&list(&["code"])).unwrap());
                std::fs::copy(server.path(), case.server.path()).unwrap();
            },
            21,
            "profile_calls_exhausted",
        ),
    ]
}

#[test]
fn each_check_refuses_one_call_before_the_next_one_and_charges_nothing() {
    permitted(Case::permitted().run());
    let defects = defects();
    for (at, (name, change, byte, reason)) in defects.iter().enumerate() {
        let mut case = Case::permitted();
        change(&mut case);
        let before = case.server.recorded().len();
        let (refusal, record) = refused(case.run());
        assert_eq!(refusal.code.as_u8(), *byte, "{name}");
        // The texts of two rows quote digests.
        if !matches!(*byte, 9 | 29) {
            assert_eq!(refusal.reason, *reason, "{name}");
        }
        let recorded = case.server.recorded();
        assert_eq!(recorded.len(), before + 1, "{name}");
        let last = recorded.last().unwrap();
        assert_eq!(
            *last,
            (record.receipt.receipt_hash(), Some(refusal.reason.clone())),
            "{name}"
        );
        assert!(record.receipt.charges().is_empty(), "{name}");
        let log = case.server.take_log();
        let opened = log.first().is_some_and(|event| event == "open");
        assert_eq!(opened, at >= 12, "{name}: {log:?}");
        assert_eq!(record.candidates.is_empty(), *name != "13", "{name}");

        // Beside the next check that can fail together with this one, this one decides.
        let Some((later, change, ..)) = defects.get(at + 1) else {
            continue;
        };
        if *byte == 13 || (*name, *later) == ("11", "12") {
            continue; // a malformed ID has no other ID, and rows that were not read are not counted
        }
        change(&mut case);
        let (both, _) = refused(case.run());
        assert_eq!(both.code, refusal.code, "{name} before {later}");
        assert_eq!(both.cause, refusal.cause, "{name} before {later}");
    }
}

#[test]
fn a_view_that_cannot_produce_its_rows_is_an_unavailable_collection() {
    let server = Server::new([ALL, ALL], vec![Mail::new("a", "1")]);
    let outcome = server.ask_as(&caller(), &list(&["code"]), |_| {
        let mut view = server.view();
        view.mails = Err(ViewUnavailable);
        Ok(view)
    });
    let (refusal, record) = refused(outcome.unwrap());
    assert_eq!(refusal.reason, "resource_unavailable");
    let gone = ListCause::Gate(RefusalCause::ResourceUnavailable);
    assert_eq!(refusal.cause, gone);
    assert_eq!(record.source_fault, Some(ListSourceFault::Unavailable));
}

#[test]
fn a_gate_needs_the_pinned_definition_and_a_description_that_it_supports() {
    let server = Server::new([ALL, ALL], vec![]);
    let build = |reference: &ProfileRef, terms: ListTerms| {
        let gate = ListGate::new(
            server.binding(),
            reference,
            server.definition.as_bytes(),
            terms,
            server.ledger(),
            server.clock.clone(),
            CursorKey::new([1; 32]),
        );
        gate.err()
    };
    let described = |change: fn(&mut ListTerms)| {
        let mut terms = server.description.clone();
        change(&mut terms);
        build(&server.reference(), terms)
    };
    assert_eq!(described(|_| ()), None);
    let other = ProfileRef::new("box.v1", ProfileDigest::sha256(b"other")).unwrap();
    let error = build(&other, server.description.clone()).unwrap();
    assert!(matches!(error, ListGateError::Definition(_)), "{error:?}");
    assert!(error.to_string().starts_with("domain definition: "));
    assert!(std::error::Error::source(&error).is_some());
    type Change = fn(&mut ListTerms);
    let unsupported: [(Change, ListDescriptionError); 3] = [
        (
            |terms| terms.list_action = CODE.into(),
            ListDescriptionError::ListAction,
        ),
        (
            |terms| terms.order_field = "other".into(),
            ListDescriptionError::OrderField,
        ),
        (
            |terms| terms.count_field = Some(LABEL.into()),
            ListDescriptionError::CountField,
        ),
    ];
    for (change, expected) in unsupported {
        let error = described(change).unwrap();
        assert_eq!(error, ListGateError::Description(expected));
        assert!(error.to_string().starts_with("list description: "));
        assert!(std::error::Error::source(&error).is_some());
    }
}

fn fact(action: &str, code: Code, field: &str) -> impl Fn(&RowCause) -> bool {
    let (action, field) = (action.to_string(), field.to_string());
    move |cause| {
        matches!(cause, RowCause::Fact { action: named, refusal }
            if *named == action && refusal.code == code
                && refusal.field.as_deref() == Some(&*field) && refusal.hop == Some(0))
    }
}

fn exactly(cause: RowCause) -> impl Fn(&RowCause) -> bool {
    move |found| *found == cause
}

type Expected = Box<dyn Fn(&RowCause) -> bool>;

/// A server on which `seen` is the one visible row, and a row for every other cause that one clock
/// reading allows.
fn hidden() -> (Server, Vec<(&'static str, Expected)>) {
    const RELEASED: &str = "message.released";
    let terms = format!(
        "WHERE message.released == true\n  AND {}\nLIMIT 900.0 USD sum(message.cost)",
        &SIGNIN[6..]
    );
    let narrow = format!("ALLOW mail.*\nON folder \"box/*\", message \"box/in/*\"\n{terms}");
    let action = |action: &str| action.to_string();
    let old = |mail: Mail| Mail {
        read_at: NOW - 300,
        ..mail
    };
    let condition = RowCause::Condition {
        action: action(CODE),
    };
    let negative = RowCause::NegativeSum {
        action: action(CODE),
    };
    let differs = RowCause::SumDisagrees {
        field: "message.cost".into(),
        first: action(CODE),
        other: action(SEARCH),
    };
    let long = "x".repeat(251);
    let rows: Vec<(Mail, &'static str, Expected)> = vec![
        (
            labelled("news", "0", "news"),
            "news",
            Box::new(exactly(condition)),
        ),
        (
            Mail::new("missing", "0").lacks(None, LABEL),
            "missing",
            Box::new(fact(CODE, Code::FactMissing, LABEL)),
        ),
        (
            Mail::new("unknown", "2").says(None, LABEL, Said::Unknown),
            "unknown",
            Box::new(fact(CODE, Code::FactUnknown, LABEL)),
        ),
        (
            old(Mail::new("stale", "3")),
            "stale",
            Box::new(fact(CODE, Code::FactStale, RELEASED)),
        ),
        (
            Mail::new("conflict", "3").conflicts(LABEL),
            "conflict",
            Box::new(fact(CODE, Code::FactConflict, LABEL)),
        ),
        (
            Mail::new("failed", "9").fails(None),
            "failed",
            Box::new(fact(CODE, Code::FactUnknown, "message.cost")),
        ),
        (
            Mail::new("date-failed", "9").fails(Some(DATE)),
            "date-failed",
            Box::new(fact(DATE, Code::FactUnknown, "message.cost")),
        ),
        (
            Mail::new("negative", "9").says(None, "message.cost", Said::Value(dec("-1.0"))),
            "negative",
            Box::new(exactly(negative)),
        ),
        (
            Mail::new("differs", "9").says(Some(SEARCH), "message.cost", Said::Value(dec("9.0"))),
            "differs",
            Box::new(exactly(differs)),
        ),
        (
            Mail::new("unreadable", "9").without("code"),
            "unreadable",
            Box::new(exactly(RowCause::Unreadable)),
        ),
        (
            Mail::new("long", "9").value("code", &"v".repeat(65_536)),
            "long",
            Box::new(exactly(RowCause::ValueTooLong)),
        ),
        (
            Mail::new("order", &"9".repeat(257)),
            "order",
            Box::new(exactly(RowCause::OrderTooLong)),
        ),
        (
            Mail::new("twice", "9"),
            "twice",
            Box::new(exactly(RowCause::DuplicateId)),
        ),
        (
            Mail::new("twice", "0"),
            "twice",
            Box::new(exactly(RowCause::DuplicateId)),
        ),
        (
            Mail::new("a", "0").at("box/out/a"),
            "a",
            Box::new(exactly(RowCause::OutsideGrant)),
        ),
        (
            Mail::new("b", "0").at("box/in/secret/b"),
            "b",
            Box::new(exactly(RowCause::Policy)),
        ),
        (
            Mail::new(&long, "0").at(&format!("box/in/{long}")),
            "",
            Box::new(exactly(RowCause::InvalidId)),
        ),
    ];
    let mut mails = vec![Mail::new("seen", "1")];
    let mut expected: Vec<(&'static str, Expected)> = Vec::new();
    for (mail, name, cause) in rows {
        mails.push(mail);
        expected.push((name, cause));
    }
    let mut server = Server::new([&grant(&terms), &narrow], mails);
    let owned = policy_text(1, "box/in/*");
    server.policy = owned.replacen(
        "\"rules\": [",
        &format!("\"rules\": [{}, ", secret_rule()),
        1,
    );
    (server, expected)
}

/// A more exact rule under which another key owns the secret messages.
fn secret_rule() -> String {
    let other = policy_text(9, "box/in/secret/*");
    let from = other.rfind("{\"resource_kind\"").unwrap();
    other[from..other.len() - 2].to_string()
}

#[test]
fn each_left_out_row_is_in_the_record_with_its_cause_and_changes_nothing_for_the_caller() {
    let (mut server, expected) = hidden();
    let request = search("code", &["code"]);
    let (page, record) = server.page(&request);
    assert_eq!(names(&page), ["seen"]);
    assert_eq!(page.next, None);
    let found = causes(&record.left_out);
    assert_eq!(found.len(), expected.len());
    for ((name, cause), (expected_name, matches)) in found.iter().zip(&expected) {
        assert!(expected_name.is_empty() || name == expected_name, "{name}");
        assert!(matches(cause), "{name}: {cause:?}");
    }
    // A failed source reads differently from a stale or a conflicting fact.
    let text = |name: &str| {
        found
            .iter()
            .find(|row| row.0 == name)
            .unwrap()
            .1
            .to_string()
    };
    assert_ne!(text("failed"), text("stale"));
    assert_ne!(text("failed"), text("conflict"));

    let charged = record.receipt.charges().to_vec();
    server.mails.truncate(1);
    let (alone, record) = server.page(&request);
    assert_eq!(alone, page);
    assert_eq!(record.receipt.charges(), charged);
}

#[test]
fn a_row_count_that_is_not_one_is_a_cause_that_names_its_action() {
    let counted = grant("WHERE message.count >= 1.0");
    let two = Mail::new("two", "1").says(Some(DATE), "message.count", Said::Value(dec("2.0")));
    let server = Server::new([ALL, &counted], vec![two, Mail::new("one", "2")]);
    let cause = RowCause::CountNotOne {
        action: DATE.into(),
    };
    assert_eq!(
        server.causes(&list(&["code"])),
        [("two".to_string(), cause)]
    );
}

#[test]
fn ids_values_facts_and_terms_are_in_no_receipt_reason_or_debug_text() {
    let canaries = ["canary-row", "canary-value", "canary-fact", "canary-term"];
    let hides = |what: &str, text: &str| {
        for canary in canaries {
            let hex: String = canary.bytes().map(|byte| format!("{byte:02x}")).collect();
            assert!(
                !text.contains(canary) && !text.contains(&hex),
                "{what}: {canary}"
            );
        }
    };
    let bytes = |frame: &[u8]| -> String {
        let hex: String = frame.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{} {hex}", String::from_utf8_lossy(frame))
    };
    let mail = |name: &str, date: &str| {
        Mail::new(&format!("canary-row-{name}"), date).value("code", "canary-value canary-term")
    };
    let told = |label: &str| Said::Value(Scalar::Str(label.into()));
    let terms = grant(&format!("{SIGNIN}\nLIMIT 1 calls"));
    let mails = vec![
        mail("a", "1"),
        mail("b", "2"),
        mail("c", "3").says(None, LABEL, told("canary-fact")),
    ];
    let server = Server::new([&terms, &terms], mails);
    let mut request = search("canary-term", &["code"]);
    request.limit = 1;
    let outcome = server.ask(&request).unwrap();
    hides("permit", &format!("{outcome:?} {request:?}"));
    let (page, record) = permitted(outcome);
    assert!(page.next.is_some() && page.rows[0].id.contains("canary-row"));
    hides(
        "page",
        &format!(
            "{page:?} {record:?} {:?} {:?}",
            record.left_out, record.candidates
        ),
    );
    for LeftOut { cause, .. } in &record.left_out {
        hides("cause", &format!("{cause} {cause:?}"));
    }
    // The one call is used: the refusals by a limit, for the request, the cursor and the source.
    let refused_by = |request: &ListRequest| server.ask(request).unwrap();
    let mut bad = request.clone();
    bad.cursor = Some("canary-value".into());
    let mut date = request.clone();
    date.fields = vec!["date".into()];
    let gone = server
        .ask_as(&caller(), &request, |_| Err(ViewUnavailable))
        .unwrap();
    for outcome in [
        refused_by(&request),
        refused_by(&bad),
        refused_by(&date),
        gone,
    ] {
        hides("refusal", &format!("{outcome:?}"));
        let (refusal, record) = refused(outcome);
        hides("frame", &bytes(&record.receipt.encode()));
        hides(
            "record",
            &format!("{refusal:?} {} {record:?}", refusal.reason),
        );
    }
    assert_eq!(server.recorded().len(), 5);
    hides("ledger", &bytes(&std::fs::read(server.path()).unwrap()));
}

/// Judges a recorded call again from its record and the server's own inputs.
fn replay(
    case: &Case,
    record: &ListRecord,
) -> (ReceiptV2, String, Option<(ListPage, Vec<LeftOut>)>) {
    let server = &case.server;
    let mut chain = server.chain();
    if case.reversed {
        chain.reverse();
    }
    let definition = [(server.reference(), server.definition.as_bytes())];
    let registry = ProfileRegistry::build(&definition).unwrap();
    let pinned = registry.resolve(&server.reference()).unwrap();
    let request = &case.request;
    let question = ListQuestion {
        chain: &chain,
        registry: &registry,
        policy: &server.binding(),
        caller_tenant: case.caller.tenant.as_ref(),
        actor_key: &case.caller.actor_key,
        description: &ListDescription::new(server.description.clone(), pinned).unwrap(),
        collection_id: &request.collection_id,
        scope: &ListScope {
            term: request.term.clone(),
            fields: request.fields.clone(),
            limit: request.limit,
            cursor: request.cursor.clone(),
        },
        secret: EvidenceBlinding::new(server.secret),
        cursor_key: &CursorKey::new(server.cursor_key),
    };
    let state = ResourceState {
        usage: &record.usage,
        revocations: &record.revocations,
        prev_receipt_hash: record.receipt.prev_receipt_hash(),
        now: record.receipt.timestamp(),
    };
    if let Some(fault) = record.source_fault {
        let refused = refuse_list_source(&question, fault, &state).unwrap();
        return (refused.receipt, refused.refusal.reason, None);
    }
    match screen_list(&question, &state).unwrap() {
        ListScreen::Refused(refused) => (refused.receipt, refused.refusal.reason, None),
        ListScreen::Clear(_) => {
            match authorize_list(&question, &record.candidates, &state).unwrap() {
                ListRuling::Permit {
                    receipt,
                    page,
                    left_out,
                } => (receipt, String::new(), Some((page, left_out))),
                ListRuling::Refused { refused, .. } => {
                    (refused.receipt, refused.refusal.reason, None)
                }
            }
        }
    }
}

#[test]
fn every_outcome_is_reproduced_from_the_returned_record() {
    for (name, change, ..) in defects() {
        let mut case = Case::permitted();
        change(&mut case);
        let (refusal, record) = refused(case.run());
        let (receipt, reason, page) = replay(&case, &record);
        assert_eq!(
            (receipt.encode(), reason),
            (record.receipt.encode(), refusal.reason),
            "{name}"
        );
        assert_eq!(page, None, "{name}");
        let faults = [
            ListSourceFault::Unavailable,
            ListSourceFault::TooManyCandidates,
        ];
        let fault = ["11", "12"]
            .iter()
            .position(|row| *row == name)
            .map(|at| faults[at]);
        assert_eq!(record.source_fault, fault, "{name}");
    }
}

#[test]
fn a_page_and_its_causes_are_reproduced_and_one_change_is_noticed() {
    let (server, _) = hidden();
    let mut hiding = Case {
        server,
        ..Case::permitted()
    };
    hiding.request = search("code", &["code", "date"]);
    let counted = |terms: &str| {
        let two = Mail::new("two", "1").says(Some(CODE), "message.count", Said::Value(dec("2.0")));
        let terms = grant(terms);
        let mails = vec![two, Mail::new("one", "2"), Mail::new("three", "3")];
        Case {
            server: Server::new([&terms, &terms], mails),
            ..Case::permitted()
        }
    };
    let stated = counted("LIMIT 9.0 rows sum(message.count)");
    let asked = counted("WHERE message.label == \"signin\"\nLIMIT 9.0 rows sum(message.count)");
    let judged = counted("WHERE message.count == 1.0\nLIMIT 9.0 rows sum(message.count)");
    for (case, rows) in [(hiding, 1), (stated, 3), (asked, 3), (judged, 2)] {
        let (page, mut record) = permitted(case.run());
        assert_eq!(page.rows.len(), rows);
        let (receipt, _, found) = replay(&case, &record);
        assert_eq!(receipt.encode(), record.receipt.encode());
        // The statement binds the kind of a cause alone. Its members are derived again.
        assert_eq!(found, Some((page, record.left_out.clone())));

        let mut other = Case {
            server: case.server,
            ..Case::permitted()
        };
        other.request = case.request.clone();
        other.server.secret[0] ^= 1;
        assert_ne!(replay(&other, &record).0, record.receipt);
        other.server.secret[0] ^= 1;
        assert_eq!(replay(&other, &record).0, record.receipt);
        let mut value = record.clone();
        for candidate in &mut value.candidates {
            if let handfest_core::gate::Preparation::Read(values) = &mut candidate.prepared {
                values.fields.insert("code".into(), "code changed".into());
            }
        }
        assert_ne!(replay(&other, &value).0, record.receipt);
        record.candidates.pop();
        assert_ne!(replay(&other, &record).0, record.receipt);
    }
}

#[test]
fn an_unverified_envelope_is_recorded_without_a_chain_and_reproduced() {
    let server = Server::new([ALL, ALL], vec![]);
    let outcome = server
        .gate()
        .refuse_unverified(&caller(), "box/in")
        .unwrap();
    let (refusal, record) = refused(outcome);
    assert_eq!(
        (refusal.code.as_u8(), &*refusal.reason),
        (1, "chain_unverified")
    );
    assert_eq!(record.receipt.chain_ids(), []);
    let request = ActionRequest {
        actor_key: caller().actor_key,
        action: SEARCH.into(),
        resource_kind: "folder".into(),
        resource_id: "box/in".into(),
    };
    let again = refuse_unverified_resource(&server.binding(), None, &request, NOW, None).unwrap();
    assert_eq!(again.receipt, record.receipt);
    assert_eq!(again.refusal.reason, refusal.reason);
    assert_eq!(server.recorded().len(), 1);
    let (refusal, _) = refused(
        server
            .gate()
            .refuse_unverified(&stranger(), "box/in")
            .unwrap(),
    );
    assert_eq!(refusal.reason, "tenant_mismatch");
}

#[test]
fn revocations_of_the_server_apply_beside_the_stored_ones() {
    let server = Server::new([ALL, ALL], vec![Mail::new("a", "1")]);
    let known = server.revocation_of_root();
    let mut gate = server.gate().with_revocations(known.clone());
    let chain = server.chain();
    let (caller, request) = (caller(), list(&["code"]));
    let open = |_: &str| -> Result<list_gate::Mailbox<'_>, _> { panic!("opened") };
    let (refusal, record) = refused(
        gate.list(server.call(&chain, &caller, &request), open)
            .unwrap(),
    );
    assert!(matches!(
        refusal.cause,
        ListCause::Gate(RefusalCause::Revoked(_))
    ));
    assert_eq!(record.revocations, known);
}

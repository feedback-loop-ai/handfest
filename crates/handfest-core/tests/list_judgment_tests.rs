//! Which calls a list judgment refuses and in what order, which rows it shows, and what it charges
//! (HF-204).

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared profiled cases"
)]
#[path = "common/profiled_cases.rs"]
mod cases;
#[path = "common/list_cases.rs"]
mod list_cases;

use std::collections::{BTreeMap, BTreeSet};

use cases::{key, proof, END, NOW};
use handfest_core::ast::{encode_lower_hex, ActorDecl, Decimal, Quota, Scalar};
use handfest_core::gate::{
    admit_row, judge_row, DenyReason, ListCause, ListDescription, ListDescriptionError as Shape,
    ListPage, ListRequestError as Request, ListRuling, ListSourceFault, ListTerms, Preparation,
    RefusalCause, RowCause, RowValues, RuntimeChainError, VerifiedRevocation, MAX_LIST_ORDER_BYTES,
    MAX_LIST_ROW_BYTES,
};
use handfest_core::profile::{
    ProfileChainError, ProfileDigest, ProfileRef, ProfileRefusal, ProfileRefusalCode as Code,
    ProfileRegistry, Supplied,
};
use handfest_core::receipt::EvidenceState;
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::trust::{TenantId, TrustCause};
use handfest_core::ActorKind;

use list_cases::{
    assert_refused, dec, pin, policy_text, registry, seen, terms, text, Listing, Mail, ALL, BODY,
    CODE, DATE, LIST, SEARCH, SIGNIN,
};

const COUNT: &str = "message.count";
const COST: &str = "message.cost";
const LABEL: &str = "message.label";
/// 1:30 on the first day of the epoch is second 5,400, after every decision here but one.
const BEFORE: &str = "context.time < 1970-01-01T01:30:00Z";

fn grant(terms: &str) -> String {
    format!("{ALL}\n{terms}")
}

fn conditioned(condition: &str) -> String {
    grant(&format!("WHERE {condition}"))
}

fn action(name: &str) -> String {
    name.to_string()
}

fn fact(for_action: &str, code: Code, field: &str) -> RowCause {
    RowCause::Fact {
        action: action(for_action),
        refusal: ProfileRefusal {
            code,
            hop: Some(0),
            field: Some(field.into()),
        },
    }
}

fn unverified() -> Vec<Supplied> {
    vec![Supplied::Unverified]
}

fn unknown() -> Vec<Supplied> {
    vec![Supplied::Unknown]
}

/// A label that is read twice, once by each of two sources.
fn labels(mail: &Mail, producers: [&str; 2], values: [&str; 2]) -> Vec<Supplied> {
    let both = producers.into_iter().zip(values);
    both.map(|(producer, value)| {
        let mut one = seen(&mail.id, LABEL, text(value));
        one.producer = producer.into();
        Supplied::Observed(one)
    })
    .collect()
}

/// A message for each way in which its label for `asked` is no usable `signin`, with the cause.
fn label_defects(asked: &'static str) -> Vec<(Mail, RowCause)> {
    type Change = fn(&mut handfest_core::profile::ProfileObservation);
    let mail = |name: &str| Mail::new(name, "5");
    let odd = |name: &str, change: Change| mail(name).odd(asked, LABEL, text("signin"), change);
    let twice = |name: &str, producers, values| {
        let items = labels(&mail(name), producers, values);
        mail(name).says(asked, LABEL, items)
    };
    let cause = |code| fact(asked, code, LABEL);
    let other = RowCause::Condition {
        action: action(asked),
    };
    vec![
        (mail("other").with(asked, LABEL, text("news")), other),
        (
            mail("absent").says(asked, LABEL, vec![]),
            cause(Code::FactMissing),
        ),
        (
            twice("duplicate", ["store", "store"], ["signin", "signin"]),
            cause(Code::DuplicateObservation),
        ),
        (
            mail("claimed").says(asked, LABEL, unverified()),
            cause(Code::FactUnverified),
        ),
        (
            mail("unknown").says(asked, LABEL, unknown()),
            cause(Code::FactUnknown),
        ),
        (
            odd("producer", |seen| seen.producer = "caller".into()),
            cause(Code::FactProducer),
        ),
        (
            odd("definition", |seen| {
                seen.profile = ProfileDigest::sha256(b"other");
            }),
            cause(Code::FactProfile),
        ),
        (
            odd("resource", |seen| seen.resource_id = "box/in/x".into()),
            cause(Code::FactResource),
        ),
        (
            odd("value", |seen| seen.value = text("signin\n")),
            cause(Code::FactValue),
        ),
        (
            odd("type", |seen| seen.value = Scalar::Int(1)),
            cause(Code::FactType),
        ),
        (
            odd("unit", |seen| seen.unit = Some("rows".into())),
            cause(Code::FactUnit),
        ),
        (
            odd("future", |seen| seen.observed_at = NOW + 1),
            cause(Code::FactFuture),
        ),
        (
            odd("stale", |seen| seen.observed_at = NOW - 600),
            cause(Code::FactStale),
        ),
        (
            twice("conflict", ["index", "store"], ["news", "signin"]),
            cause(Code::FactConflict),
        ),
    ]
}

/// Requires that a row is returned exactly when the resource gate permits a single read of every
/// field that the call reads, unless its answer for the list action, which no read asks, is one of
/// `unlisted`.
#[track_caller]
fn agrees(what: &str, case: &Listing, unlisted: &[&str]) {
    let shown: BTreeSet<_> = case.names().into_iter().collect();
    let actions = case.clear(|clear, _| -> Vec<_> {
        let reads = clear.reads().iter();
        reads.map(|field| field.action.clone()).collect()
    });
    for mail in &case.mails {
        let name = list_cases::name(&mail.id);
        let read = actions.iter().all(|action| case.read(mail, action));
        let expected = read && !unlisted.contains(&name.as_str());
        assert_eq!(shown.contains(&name), expected, "{what}: {name}");
    }
}

#[test]
fn a_row_is_returned_exactly_when_single_reads_of_its_fields_are_permitted() {
    let condition = conditioned(SIGNIN);
    let mut mails: Vec<_> = [SEARCH, CODE, BODY, DATE]
        .iter()
        .fold(
            BTreeMap::new(),
            |mut mails: BTreeMap<String, Mail>, asked| {
                for (mail, _) in label_defects(asked) {
                    let answer = mail.answers[asked].clone();
                    let kept = mails.entry(mail.id.clone()).or_insert(mail);
                    kept.answers.insert(asked, answer);
                }
                mails
            },
        )
        .into_values()
        .collect();
    mails.extend([Mail::new("a1", "1"), Mail::new("b1", "2")]);
    let narrowed = "ALLOW mail.*\nON folder \"box/*\", message \"box/in/a*\"\nWHERE message.label == \"signin\"";
    let cases = [
        ("a condition", Listing::new(&[&condition], mails.clone()), 2),
        (
            "a narrowed child",
            Listing::new(&[&condition, narrowed], mails.clone()),
            1,
        ),
        (
            "a row rule of the policy",
            Listing::new(&[&condition], mails.clone())
                .changed(|case| case.policy = policy_text(1, "box/in/b*")),
            1,
        ),
        (
            "no condition",
            Listing::new(&[ALL], mails.clone()),
            mails.len(),
        ),
    ];
    for (what, case, count) in cases {
        assert_eq!(case.names().len(), count, "{what}");
        agrees(what, &case, &[]);
        agrees(what, &case.asking(&["body", "date", "code"]), &[]);
    }
}

/// The defects that refuse a call, in the order of the checks, each with its code and reason.
type Defect = (&'static str, fn(&mut Listing), u8, &'static str);

/// Codes only, under a chain of two and before 1:30, one call.
fn control() -> Listing {
    let terms = format!(
        "ALLOW mail.search, mail.code.read, mail.date.read\nON folder \"box/in\", message \"box/*\"\nWHERE {BEFORE}\nLIMIT 9 calls"
    );
    Listing::new(&[&terms, &terms], vec![Mail::new("a", "1")])
}

fn defects() -> Vec<Defect> {
    let expired = "hop 0: timestamp 9000 outside anchor proof validity window [1000..9000)";
    vec![
        (
            "1 tenant",
            |case| case.tenant = Some(TenantId::parse("acme").unwrap()),
            1,
            "tenant_mismatch",
        ),
        (
            "2 grants",
            |case| case.chain.clear(),
            1,
            "attenuation_failed",
        ),
        ("3 proof", |case| case.now = END, 6, expired),
        ("4 revoked", revoke, 9, "revoked"),
        (
            "5 collection",
            |case| case.folder = "box/\n".into(),
            13,
            "invalid resource id \"box/\\n\"",
        ),
        (
            "5 request",
            |case| case.scope.limit = 0,
            1,
            "invalid_list_request",
        ),
        (
            "6 vocabulary",
            |case| case.folder = "out/in".into(),
            34,
            "profile_resource_out_of_scope",
        ),
        (
            "7 field action",
            |case| case.scope.fields.push("body".into()),
            14,
            "profile_action_not_allowed",
        ),
        (
            "8 policy",
            |case| case.policy = policy_text(9, "box/*"),
            29,
            "trust-policy",
        ),
        (
            "9 time",
            |case| case.now = case.now.max(5_400),
            19,
            "profile_predicate_failed",
        ),
        (
            "10 cursor",
            |case| case.scope.cursor = Some("00".into()),
            1,
            "cursor_mismatch",
        ),
        (
            "12 candidates",
            |case| case.mails = vec![Mail::new("a", "1"); 1_001],
            1,
            "too_many_candidates",
        ),
        (
            "13 limit",
            |case| {
                let id = control().id(0);
                case.usage.set_calls(id, 9);
            },
            21,
            "profile_calls_exhausted",
        ),
    ]
}

fn revoke(case: &mut Listing) {
    let actor = ActorDecl::new(ActorKind::Org, "A", key(1), BTreeMap::new()).unwrap();
    let target = RevocationTarget::Mandate(control().id(0));
    let ast = RevocationAst::new(actor, target, 1_000, None).unwrap();
    let revocation = VerifiedRevocation::legacy(ast, proof(&key(1), 1_000, 2_000));
    case.revocations.insert(revocation).unwrap();
}

#[test]
fn each_check_refuses_with_its_code_and_the_first_failing_one_wins() {
    assert_eq!(control().names(), ["a"]);
    assert_eq!(control().screen(), None);
    let defects = defects();
    for (at, (name, change, byte, reason)) in defects.iter().enumerate() {
        let case = control().changed(change);
        let found = case.denial();
        // The texts of rows 4 and 8 quote digests. Their causes are asserted below.
        let quoted = matches!(*byte, 9 | 29);
        let reason = if quoted {
            found.refusal.reason.as_str()
        } else {
            reason
        };
        assert_refused(name, &found, *byte, reason);
        let evaluated = matches!(found.receipt.evidence(), EvidenceState::Evaluated(_));
        assert_eq!(evaluated, *byte != 1, "{name}");
        let screened = case.screen();
        assert_eq!(screened.is_some(), at < 11, "{name}");
        assert_eq!(screened.unwrap_or_else(|| found.clone()), found, "{name}");
        // Any later defect beside this one changes nothing but what the receipt binds.
        for (later, change, ..) in &defects[at + 1..] {
            if (*name, *later) == ("5 collection", "6 vocabulary") {
                continue; // one identifier cannot have both defects
            }
            let both = case.changed(change).denial();
            assert_eq!(both.refusal.code, found.refusal.code, "{name}, {later}");
            assert_eq!(both.refusal.cause, found.refusal.cause, "{name}, {later}");
        }
    }
}

/// A condition on the time that the child alone adds closes the whole collection.
#[test]
fn a_time_condition_of_the_child_alone_refuses_the_collection() {
    let case = Listing::new(&[ALL, &conditioned(BEFORE)], vec![Mail::new("a", "1")]);
    assert_eq!(case.names(), ["a"]);
    let closed = case.changed(|case| case.now = 5_400);
    for found in [closed.screen().unwrap(), closed.denial()] {
        assert_refused("closed", &found, 19, "profile_predicate_failed");
        let ListCause::Gate(RefusalCause::Profile(cause)) = found.refusal.cause else {
            panic!("{:?}", found.refusal.cause);
        };
        assert_eq!(cause.hop, Some(1));
    }
}

#[test]
fn each_refusal_has_its_typed_cause() {
    let with = |change: fn(&mut Listing)| control().changed(change).denial().refusal.cause;
    let gate = ListCause::Gate;
    assert_eq!(
        with(|case| case.tenant = Some(TenantId::parse("acme").unwrap())),
        gate(RefusalCause::TenantMismatch)
    );
    assert!(matches!(
        with(|case| case.chain.clear()),
        ListCause::Gate(RefusalCause::Grants(ProfileChainError::Structure(_)))
    ));
    assert_eq!(
        with(|case| case.actor = key(7)),
        gate(RefusalCause::Proof(RuntimeChainError::ActorKeyMismatch {
            expected: key(3),
            actual: key(7),
        }))
    );
    assert!(matches!(
        with(revoke),
        ListCause::Gate(RefusalCause::Revoked(DenyReason::MandateRevoked { .. }))
    ));
    assert_eq!(
        with(|case| case.folder = "\n".into()),
        gate(RefusalCause::Operation)
    );
    let profile = |code, hop| {
        gate(RefusalCause::Profile(ProfileRefusal {
            code,
            hop,
            field: None,
        }))
    };
    assert_eq!(
        with(|case| case.folder = "out/in".into()),
        profile(Code::ResourceOutOfScope, None)
    );
    assert_eq!(
        with(|case| case.folder = "box/out".into()),
        profile(Code::ResourceNotMatched, Some(0))
    );
    assert_eq!(
        with(|case| case.scope.fields = vec!["body".into()]),
        profile(Code::ActionNotAllowed, Some(0))
    );
    // Without a list action a grant that reads every field lists nothing.
    let reads = "ALLOW mail.code.read, mail.date.read\nON message \"box/*\"";
    let unlisted = Listing::new(&[reads], vec![Mail::new("a", "1")]);
    let denial = unlisted.denial();
    assert_eq!(
        denial.refusal.cause,
        profile(Code::ActionNotAllowed, Some(0))
    );
    let ListCause::Gate(RefusalCause::Trust(denial)) =
        with(|case| case.policy = policy_text(9, "box/*"))
    else {
        panic!("no trust denial");
    };
    assert_eq!(denial.cause, TrustCause::UntrustedOwnerRoot);
    // The order field is read, so its action must be allowed even when it is not asked for.
    let codes = "ALLOW mail.search, mail.code.read\nON folder \"box/*\", message \"box/*\"";
    let undated = Listing::new(&[codes], vec![]).denial();
    assert_refused("order field", &undated, 14, "profile_action_not_allowed");
}

#[test]
fn a_request_outside_its_bounds_is_refused_before_its_vocabulary_is_judged() {
    let control = Listing::new(&[ALL], vec![Mail::new("a", "1")]);
    let long = |bytes| Some("x".repeat(bytes));
    type Change<'a> = &'a dyn Fn(&mut Listing);
    let bad: [(Request, Change<'_>); 9] = [
        (Request::FieldCount, &|case| case.scope.fields.clear()),
        (Request::FieldCount, &|case| {
            case.scope.fields = vec!["code".into(); 17];
        }),
        (Request::UnknownField, &|case| {
            case.scope.fields.push("canary".into());
        }),
        (Request::RepeatedField, &|case| {
            case.scope.fields.push("code".into());
        }),
        (Request::Limit, &|case| case.scope.limit = 0),
        (Request::Limit, &|case| case.scope.limit = 101),
        (Request::TermTooLong, &|case| case.scope.term = long(257)),
        (Request::NothingToSearch, &|case| {
            case.scope.fields = vec!["date".into()];
            case.scope.term = Some("1".into());
        }),
        (Request::CursorTooLong, &|case| {
            case.scope.cursor = long(2_049)
        }),
    ];
    for (error, change) in bad {
        for folder in ["box/in", "out/in"] {
            let mut case = control.changed(change);
            case.folder = folder.into();
            let found = case.denial();
            assert_refused(folder, &found, 1, "invalid_list_request");
            assert_eq!(found.refusal.cause, ListCause::InvalidRequest(error));
            assert_eq!(found.receipt.chain_ids(), [case.id(0)]);
            assert_eq!(found.receipt.evidence(), EvidenceState::NotEvaluated);
        }
    }
    // Each bound itself is inside.
    for change in [
        (&|case: &mut Listing| case.scope.limit = 1) as Change<'_>,
        &|case| case.scope.limit = 100,
        &|case| case.scope.term = long(256),
    ] {
        assert_eq!(control.changed(change).screen(), None);
    }
}

#[test]
fn a_description_that_the_definition_does_not_support_is_refused() {
    let registry = registry();
    let definition = registry.resolve(&pin()).unwrap();
    let check = |change: fn(&mut ListTerms)| {
        let mut terms = terms();
        change(&mut terms);
        ListDescription::new(terms, definition).map(|_| ())
    };
    assert_eq!(check(|_| ()), Ok(()));
    assert_eq!(check(|terms| terms.count_field = None), Ok(()));
    let name = str::to_string;
    type Change = fn(&mut ListTerms);
    let rows: [(Change, Shape, &str); 12] = [
        (
            |terms| terms.list_action = "mail.list".into(),
            Shape::ListAction,
            "the list action is not declared for the collection kind",
        ),
        (
            |terms| terms.collection_kind = "message".into(),
            Shape::ListAction,
            "the list action is not declared for the collection kind",
        ),
        (
            |terms| terms.row_kind = "folder".into(),
            Shape::FieldAction(name("code")),
            "a field action is not declared for the row kind: \"code\"",
        ),
        (
            |terms| terms.fields[1].action = "mail.print".into(),
            Shape::FieldAction(name("body")),
            "a field action is not declared for the row kind: \"body\"",
        ),
        (
            |terms| terms.fields[0].action = SEARCH.into(),
            Shape::ListActionReadsField(name("code")),
            "the list action reads a field: \"code\"",
        ),
        (
            |terms| terms.fields[1].name = "code".into(),
            Shape::RepeatedField(name("code")),
            "a field is described twice: \"code\"",
        ),
        (
            |terms| terms.fields[0].name = "a code\n".into(),
            Shape::FieldName(name("a code\n")),
            "a field name is not well formed: \"a code\\n\"",
        ),
        (
            |terms| terms.order_field = "size".into(),
            Shape::OrderField,
            "the order field is not described",
        ),
        (
            |terms| terms.fields.clear(),
            Shape::OrderField,
            "the order field is not described",
        ),
        (
            |terms| terms.count_field = Some("message.size".into()),
            Shape::CountField,
            "the row count is not a decimal fact with a unit",
        ),
        (
            |terms| terms.count_field = Some(LABEL.into()),
            Shape::CountField,
            "the row count is not a decimal fact with a unit",
        ),
        (
            |terms| terms.count_field = Some("context.time".into()),
            Shape::CountField,
            "the row count is not a decimal fact with a unit",
        ),
    ];
    for (change, error, shown) in rows {
        assert_eq!(error.to_string(), shown);
        assert_eq!(check(change), Err(error));
    }
}

/// A sum names its unit, so a decimal fact without one can count no rows.
#[test]
fn a_row_count_without_a_unit_is_refused() {
    let counted = "\"type\": \"decimal\", \"unit\": \"rows\"";
    assert_eq!(LIST.matches(counted).count(), 1);
    let unitless = LIST.replace(counted, "\"type\": \"decimal\", \"unit\": null");
    for (text, expected) in [(LIST, None), (unitless.as_str(), Some(Shape::CountField))] {
        let pin = ProfileRef::new("box.v1", ProfileDigest::sha256(text.as_bytes())).unwrap();
        let registry = ProfileRegistry::build(&[(pin.clone(), text.as_bytes())]).unwrap();
        let described = ListDescription::new(terms(), registry.resolve(&pin).unwrap());
        assert_eq!(described.err(), expected);
    }
}

#[test]
fn a_thousand_candidates_are_judged_and_one_more_is_refused() {
    let mails = (0..1_000).map(|at| Mail::new(&format!("{at:04}"), "1"));
    let full = Listing::new(&[&conditioned(SIGNIN)], mails.collect());
    assert_eq!(full.names().len(), 100);
    let over = full.changed(|case| case.mails.push(Mail::new("last", "1")));
    let found = over.denial();
    assert_refused("1,001", &found, 1, "too_many_candidates");
    assert_eq!(found.refusal.cause, ListCause::TooManyCandidates);
    assert_eq!(over.source(ListSourceFault::TooManyCandidates), found);
    let shut = over.source(ListSourceFault::Unavailable);
    assert_refused("unavailable", &shut, 1, "resource_unavailable");
    let unavailable = ListCause::Gate(RefusalCause::ResourceUnavailable);
    assert_eq!(shut.refusal.cause, unavailable);
    // An earlier check still wins over the fault of the source.
    let expired = over.changed(|case| case.now = END);
    for fault in [
        ListSourceFault::Unavailable,
        ListSourceFault::TooManyCandidates,
    ] {
        assert_eq!(expired.source(fault).refusal.code.as_u8(), 6);
        assert_eq!(Some(expired.source(fault)), expired.screen());
    }
}

/// Released, by action: for everything, for the search and the code, for both reads, and for the
/// search and both reads but not the date that orders.
fn by_action() -> Vec<Mail> {
    let without = |name: &str, action| Mail::new(name, "1").with(action, LABEL, text("news"));
    vec![
        Mail::new("all", "1"),
        without("no-body", BODY),
        without("no-search", SEARCH),
        without("no-date", DATE),
    ]
}

#[test]
fn the_facts_of_one_action_decide_for_no_other() {
    let case = Listing::new(&[&conditioned(SIGNIN)], by_action());
    assert_eq!(case.names(), ["all", "no-body"]);
    agrees("codes", &case, &["no-search"]);
    for fields in [&["code", "body"][..], &["body", "code"], &["body", "date"]] {
        let case = case.clone().asking(fields);
        assert_eq!(case.names(), ["all"], "{fields:?}");
        agrees("reads", &case, &["no-search"]);
        let condition = |name| RowCause::Condition {
            action: action(name),
        };
        let mut hidden = case.hidden();
        hidden.sort_by(|one, two| one.0.cmp(&two.0));
        let expected = [
            ("no-body", condition(BODY)),
            ("no-date", condition(DATE)),
            ("no-search", condition(SEARCH)),
        ];
        assert_eq!(
            hidden,
            expected.map(|(name, cause)| (name.to_string(), cause))
        );
    }
}

#[test]
fn a_judged_action_without_a_set_leaves_the_row_out_and_another_set_is_not_read() {
    // No fact is needed here, and the set is still required.
    let case = Listing::new(&[ALL], vec![Mail::new("a", "1"), Mail::new("b", "2")]);
    let case = case.asking(&["code", "body"]);
    let actions = case.clear(|clear, _| {
        assert!(!clear.asks_facts());
        clear.judged_actions().to_vec()
    });
    assert_eq!(actions, [CODE, BODY, DATE]);
    for missing in [CODE, BODY, DATE] {
        let case = case.altered(|rows| {
            rows[0].facts.remove(missing);
        });
        assert_eq!(case.names(), ["b"]);
        let cause = RowCause::MissingSet {
            action: action(missing),
        };
        assert_eq!(case.hidden(), [("a".to_string(), cause)]);
    }
    let mut spoiled = case.clone();
    spoiled.mails[0] = Mail::new("a", "1").says(SEARCH, LABEL, unverified());
    assert_eq!(spoiled.names(), ["a", "b"]);
}

#[test]
fn fields_that_share_an_action_are_judged_once_for_it() {
    let mut mail = Mail::new("a", "1");
    mail.values.insert("title", "title of a".into());
    let case = Listing::new(&[&conditioned(SIGNIN)], vec![mail])
        .asking(&["code", "title"])
        .changed(|case| {
            let mut title = case.terms.fields[0].clone();
            title.name = "title".into();
            case.terms.fields.push(title);
        });
    let actions = case.clear(|clear, _| clear.judged_actions().to_vec());
    assert_eq!(actions, [CODE, DATE, SEARCH]);
    let (_, page, _) = case.permit();
    let fields = ["code", "title"].map(|name| (name.into(), case.mails[0].values[name].clone()));
    assert_eq!(page.rows[0].fields, fields);
}

#[test]
fn a_defect_in_one_set_names_its_action_and_fresh_sets_of_others_renew_nothing() {
    for asked in [SEARCH, CODE, BODY, DATE] {
        for (mail, cause) in label_defects(asked) {
            let name = list_cases::name(&mail.id);
            let case = Listing::new(&[&conditioned(SIGNIN)], vec![Mail::new("a", "1"), mail])
                .asking(&["code", "body"]);
            assert_eq!(case.names(), ["a"], "{asked} {name}");
            assert_eq!(case.hidden(), [(name, cause)], "{asked}");
        }
    }
}

#[test]
fn a_summed_value_must_be_the_same_for_every_judged_action() {
    let limits = "LIMIT 900.0 USD sum(message.cost)\n  AND 900.0 USD sum(message.tax)";
    let case = |mail| Listing::new(&[&grant(limits)], vec![mail]).asking(&["code", "body"]);
    let mail = || Mail::new("a", "1");
    assert_eq!(case(mail()).names(), ["a"]);
    let tax = "message.tax";
    let rows = [
        (mail().with(BODY, COST, dec("1.6")), COST, BODY),
        (mail().with(DATE, COST, dec("0.0")), COST, DATE),
        (mail().with(BODY, tax, dec("0.3")), tax, BODY),
        // The first field in ascending order is named, though an earlier action differs on another.
        (
            mail()
                .with(DATE, COST, dec("1.6"))
                .with(BODY, tax, dec("0.3")),
            COST,
            DATE,
        ),
    ];
    for (mail, field, other) in rows {
        let cause = RowCause::SumDisagrees {
            field: field.into(),
            first: action(CODE),
            other: action(other),
        };
        assert_eq!(case(mail).hidden(), [("a".to_string(), cause)]);
    }
    // Without a condition on rows the list action is not judged, so its value decides nothing.
    let timed = grant(&format!("WHERE {BEFORE}\n{limits}"));
    for terms in [grant(limits), timed] {
        let mail = mail().with(SEARCH, COST, dec("7.0"));
        let case = Listing::new(&[&terms], vec![mail]);
        let judged = case.clear(|clear, _| clear.judged_actions().to_vec());
        assert_eq!(judged, [CODE, DATE]);
        assert_eq!(case.names(), ["a"]);
    }
    let conditioned = grant(&format!("WHERE {SIGNIN}\n{limits}"));
    let case = Listing::new(&[&conditioned], vec![mail().with(SEARCH, COST, dec("7.0"))]);
    let cause = RowCause::SumDisagrees {
        field: COST.into(),
        first: action(CODE),
        other: action(SEARCH),
    };
    assert_eq!(case.hidden(), [("a".to_string(), cause)]);
}

#[test]
fn a_negative_summed_value_leaves_the_row_out() {
    let terms = grant("LIMIT 9.0 USD sum(message.cost)");
    let case = |value: &str| {
        let mail = Mail::new("a", "1").all(COST, &dec(value));
        Listing::new(&[&terms], vec![mail, Mail::new("b", "2")])
    };
    assert_eq!(case("0.0").names(), ["a", "b"]);
    let cause = RowCause::NegativeSum {
        action: action(CODE),
    };
    assert_eq!(case("-0.1").hidden(), [("a".to_string(), cause)]);
    let receipt = case("-0.1").permit().0;
    let charged = [(1, vec!["1.5 USD message.cost".to_string()])];
    assert_eq!(case("-0.1").charges(&receipt), charged);
}

const ROWS: &str = "LIMIT 900.0 rows sum(message.count)";

/// The answers for the row count of one judged action that leave a row out under a condition on it.
fn bad_counts() -> Vec<(&'static str, Vec<Supplied>, Option<Code>)> {
    let five = seen("box/in/a", COUNT, dec("5.0"));
    vec![
        ("five", vec![Supplied::Observed(five)], None),
        ("unknown", unknown(), Some(Code::FactUnknown)),
        ("nothing", vec![], Some(Code::FactMissing)),
    ]
}

#[test]
fn a_condition_of_a_child_alone_has_the_row_count_judged_on_the_source() {
    for condition in [
        "message.count == 1.0",
        "message.count >= 1.0",
        "message.count >= 0.5",
    ] {
        let child = grant(&format!("WHERE {condition}\n{ROWS}"));
        let case = |mail| {
            let mails = vec![mail, Mail::new("b", "2")];
            Listing::new(&[&grant(ROWS), &child], mails).asking(&["code", "body"])
        };
        assert_eq!(case(Mail::new("a", "1")).names(), ["a", "b"]);
        assert!(case(Mail::new("a", "1")).clear(|clear, _| clear.asks_facts()));
        for asked in [CODE, BODY, DATE, SEARCH] {
            for (what, items, code) in bad_counts() {
                let case = case(Mail::new("a", "1").says(asked, COUNT, items));
                let cause = match code {
                    None => RowCause::CountNotOne {
                        action: action(asked),
                    },
                    Some(code) => fact(asked, code, COUNT),
                };
                let hidden = case.hidden();
                assert_eq!(
                    hidden,
                    [("a".to_string(), cause)],
                    "{condition} {asked} {what}"
                );
                let (receipt, ..) = case.permit();
                let one = (1, vec!["1.0 rows message.count".to_string()]);
                assert_eq!(case.charges(&receipt), [one.clone(), one], "{what}");
            }
        }
    }
    // Under the sum limit alone the gate counts, and reads none of the same answers.
    let case = |mail| {
        let grants = [&grant(ROWS)[..], &grant(ROWS)];
        Listing::new(&grants, vec![mail]).asking(&["code", "body"])
    };
    for (what, items, _) in bad_counts() {
        let mut mail = Mail::new("a", "1");
        for asked in [CODE, BODY, DATE, SEARCH] {
            mail = mail.says(asked, COUNT, items.clone());
        }
        let case = case(mail);
        assert!(!case.clear(|clear, _| clear.asks_facts()));
        assert_eq!(case.names(), ["a"], "{what}");
        let one = (1, vec!["1.0 rows message.count".to_string()]);
        assert_eq!(case.charges(&case.permit().0), [one.clone(), one], "{what}");
    }
}

fn numbered(count: usize) -> Vec<Mail> {
    (0..count)
        .map(|at| Mail::new(&format!("{at:02}"), "1"))
        .collect()
}

fn sums(texts: &[&str]) -> Vec<String> {
    texts.iter().map(ToString::to_string).collect()
}

#[test]
fn a_page_charges_one_call_and_the_exact_totals_of_its_rows_at_every_hop() {
    let root = grant(
        "LIMIT 10 calls\n  AND 90.0 USD sum(message.cost)\n  AND 90.0 rows sum(message.count)",
    );
    let child = grant("LIMIT 5 calls\n  AND 9.0 USD sum(message.cost)\n  AND 9.0 USD sum(message.tax)\n  AND 9.0 rows sum(message.count)");
    let case = Listing::new(&[&root, &child], numbered(4)).asking(&["code", "body"]);
    let rows: [(usize, u32, [&[&str]; 2]); 3] = [
        (
            4,
            4,
            [
                &["6.0 USD message.cost", "4.0 rows message.count"],
                &[
                    "6.0 USD message.cost",
                    "1.0 USD message.tax",
                    "4.0 rows message.count",
                ],
            ],
        ),
        (
            4,
            3,
            [
                &["4.5 USD message.cost", "3.0 rows message.count"],
                &[
                    "4.5 USD message.cost",
                    "0.75 USD message.tax",
                    "3.0 rows message.count",
                ],
            ],
        ),
        (
            0,
            4,
            [
                &["0.0 USD message.cost", "0.0 rows message.count"],
                &[
                    "0.0 USD message.cost",
                    "0.0 USD message.tax",
                    "0.0 rows message.count",
                ],
            ],
        ),
    ];
    for (count, limit, [root, child]) in rows {
        let case = case.changed(|case| {
            case.mails.truncate(count);
            case.scope.limit = limit;
        });
        let (receipt, page, _) = case.permit();
        assert_eq!(page.rows.len(), count.min(limit as usize));
        assert_eq!(case.charges(&receipt), [(1, sums(root)), (1, sums(child))]);
    }
    // Hidden rows add nothing, however large their values are.
    let large = case.changed(|case| {
        for at in 0..200 {
            let mail = Mail::new(&format!("hidden-{at}"), "0").all(COST, &dec("1000000.0"));
            case.mails
                .push(mail.says(BODY, COUNT, vec![]).says(BODY, COST, unknown()));
        }
    });
    let ((one, first, _), (two, second, _)) = (case.permit(), large.permit());
    assert_eq!(first, second);
    assert_eq!(one.charges(), two.charges());
}

#[test]
fn a_page_over_a_limit_is_refused_whole_and_a_smaller_one_passes() {
    let case = Listing::new(
        &[
            ALL,
            &grant("LIMIT 10.0 rows sum(message.count)\n  AND 6.0 USD sum(message.cost)"),
        ],
        numbered(4),
    );
    let used = |unit: &str, field: &str, amount: &str| {
        case.changed(|case| {
            let id = case.id(1);
            let amount = Decimal::parse(amount).unwrap();
            case.usage.set_sum(id, unit, field, amount);
        })
    };
    for (unit, field, fits, over) in [
        ("rows", COUNT, "6.0", "6.000000000000000001"),
        ("USD", COST, "0.0", "0.000000000000000001"),
    ] {
        assert_eq!(used(unit, field, fits).names().len(), 4, "{field}");
        let refused = used(unit, field, over);
        let found = refused.denial();
        assert_refused(field, &found, 28, "profile_sum_exceeded");
        assert_eq!(
            found.refusal.cause,
            ListCause::Gate(RefusalCause::Profile(ProfileRefusal {
                code: Code::SumExceeded,
                hop: Some(1),
                field: Some(field.into()),
            }))
        );
        // Three rows of the four fit under both limits.
        assert_eq!(
            refused.changed(|case| case.scope.limit = 3).names().len(),
            3
        );
        // Hidden rows change neither the refusal nor what it says.
        let crowded = refused.changed(|case| {
            let hidden = Mail::new("hidden", "0").says(DATE, COST, unknown());
            case.mails.push(hidden);
        });
        assert_eq!(crowded.denial().refusal, found.refusal);
        assert!(
            matches!(crowded.rule(), ListRuling::Refused { left_out, .. } if left_out.len() == 1)
        );
    }
}

/// A limit over a period reads what still counts in it, and unknown usage refuses the page.
#[test]
fn hf206_a_page_is_held_to_limits_over_a_period() {
    let limits = "LIMIT 2 calls in any 1 hour\n  AND 5.0 rows sum(message.count) in any 1 hour\n  AND 7.0 USD sum(message.cost) in any 1 day";
    let case = Listing::new(&[ALL, &grant(limits)], numbered(4));
    let used = |calls: Option<u64>, rows: Option<&str>, cost: Option<&str>| {
        case.changed(|case| {
            let id = case.id(1);
            let limits = case.chain[1].ast.limits().to_vec();
            let window = |at: usize| limits[at].window().unwrap();
            if let Some(calls) = calls {
                case.usage.set_window_calls(id, window(0), calls);
            }
            for (at, unit, field, amount) in [(1, "rows", COUNT, rows), (2, "USD", COST, cost)] {
                if let Some(amount) = amount {
                    let amount = Decimal::parse(amount).unwrap();
                    case.usage
                        .set_window_sum(id, unit, field, window(at), amount);
                }
            }
        })
    };
    let zero = Some("0.0");
    let fits = used(Some(1), Some("1.0"), Some("1.0"));
    assert_eq!(fits.names().len(), 4);
    let (receipt, ..) = fits.permit();
    let totals = vec![
        "6.0 USD message.cost".into(),
        "4.0 rows message.count".into(),
    ];
    assert_eq!(fits.charges(&receipt)[1], (1, totals));
    for (what, case, code, reason) in [
        (
            "calls",
            used(Some(2), zero, zero),
            21,
            "profile_calls_exhausted",
        ),
        (
            "rows",
            used(Some(0), Some("1.000000000000000001"), zero),
            28,
            "profile_sum_exceeded",
        ),
        (
            "cost",
            used(Some(0), zero, Some("1.000000000000000001")),
            28,
            "profile_sum_exceeded",
        ),
        (
            "unknown calls",
            used(None, zero, zero),
            21,
            "profile_calls_exhausted",
        ),
        (
            "unknown rows",
            used(Some(0), None, zero),
            28,
            "profile_sum_exceeded",
        ),
        (
            "unknown cost",
            used(Some(0), zero, None),
            28,
            "profile_sum_exceeded",
        ),
    ] {
        assert_refused(what, &case.denial(), code, reason);
    }
}

/// A field under a lifetime limit and one over a period is held to both and charged once.
#[test]
fn hf206_a_field_under_both_kinds_of_sum_limit_is_charged_once() {
    let limits = "LIMIT 9.0 USD sum(message.cost)\n  AND 7.0 USD sum(message.cost) in any 1 day";
    let case = Listing::new(&[&grant(limits)], numbered(4));
    let used = |lifetime: &str, period: &str| {
        case.changed(|case| {
            let id = case.id(0);
            let mut windows = case.chain[0].ast.limits().iter().filter_map(Quota::window);
            let window = windows.next().unwrap();
            let [lifetime, period] = [lifetime, period].map(|text| Decimal::parse(text).unwrap());
            case.usage.set_sum(id, "USD", COST, lifetime);
            case.usage.set_window_sum(id, "USD", COST, window, period);
        })
    };
    let fits = used("3.0", "1.0");
    let (receipt, ..) = fits.permit();
    assert_eq!(
        fits.charges(&receipt),
        [(1, sums(&["6.0 USD message.cost"]))]
    );
    for (what, case) in [
        ("lifetime", used("3.000000000000000001", "1.0")),
        ("period", used("3.0", "1.000000000000000001")),
    ] {
        assert_refused(what, &case.denial(), 28, "profile_sum_exceeded");
    }
}

/// The field of a sum over a period must agree between the actions of a row, as for a lifetime sum.
#[test]
fn hf206_a_field_summed_over_a_period_must_agree_between_actions() {
    let odd = Mail::new("a", "1").with(DATE, COST, dec("0.0"));
    let limit = grant("LIMIT 9.0 USD sum(message.cost) in any 1 hour");
    let mut case = Listing::new(&[&limit], vec![odd]);
    let (id, window) = (case.id(0), case.chain[0].ast.limits()[0].window().unwrap());
    case.usage
        .set_window_sum(id, "USD", COST, window, Decimal::ZERO);
    let cause = RowCause::SumDisagrees {
        field: COST.into(),
        first: action(CODE),
        other: action(DATE),
    };
    assert_eq!(case.hidden(), [("a".to_string(), cause)]);
}

#[test]
fn exhausted_calls_and_a_total_that_overflows_refuse() {
    let calls = Listing::new(&[&grant("LIMIT 2 calls")], numbered(1));
    let used = |count| {
        calls.changed(|case| {
            let id = case.id(0);
            case.usage.set_calls(id, count);
        })
    };
    assert_eq!(used(1).names(), ["00"]);
    assert_refused("calls", &used(2).denial(), 21, "profile_calls_exhausted");
    let overflow = used(u64::MAX).denial();
    assert_refused("counter", &overflow, 20, "profile_calls_overflow");

    let largest = Decimal::new(i128::MAX, 3).unwrap();
    let limit = grant(&format!("LIMIT {largest} USD sum(message.cost)"));
    let mails = numbered(2).into_iter();
    let mails = mails.map(|mail| mail.all(COST, &Scalar::Decimal(largest)));
    let case = Listing::new(&[&limit], mails.collect());
    assert_eq!(case.changed(|case| case.scope.limit = 1).names(), ["00"]);
    let found = case.denial();
    assert_refused("total", &found, 27, "profile_sum_overflow");
    let cause = ProfileRefusal {
        code: Code::SumOverflow,
        hop: Some(0),
        field: Some(COST.into()),
    };
    let cause = ListCause::Gate(RefusalCause::Profile(cause));
    assert_eq!(found.refusal.cause, cause);
}

#[test]
fn the_remaining_budget_never_decides_which_rows_are_visible() {
    let case = Listing::new(&[&grant("LIMIT 1.0 USD sum(message.cost)")], numbered(2));
    case.clear(|clear, question| {
        for mail in case.candidates() {
            assert_eq!(admit_row(clear, question, &mail.row_id), Ok(()));
            let judged = judge_row(clear, question, &mail.row_id, &mail.facts, NOW);
            assert_eq!(judged, Ok(()));
        }
    });
    assert_refused("over", &case.denial(), 28, "profile_sum_exceeded");
}

/// A row ID of exactly the bound is admitted and returned, and one byte more is not.
#[test]
fn a_row_id_at_its_bound_is_visible() {
    let named = |length: usize| "x".repeat(length - "box/in/".len());
    let (longest, over) = (named(MAX_LIST_ORDER_BYTES), named(MAX_LIST_ORDER_BYTES + 1));
    let mails = [&longest, &over].map(|name| Mail::new(name, "1"));
    let case = Listing::new(&[ALL], mails.into());
    assert_eq!(case.names(), [longest]);
    assert_eq!(case.hidden(), [(over, RowCause::InvalidId)]);
}

/// One row for each cause that no fact of the row decides, with the grants and the policy that make
/// it one.
fn undecided_by_facts() -> (Listing, Vec<(String, RowCause)>) {
    let condition = grant(&format!("WHERE {SIGNIN}"));
    let narrowed = format!("ALLOW mail.*\nON folder \"box/*\", message \"box/i*\"\nWHERE {SIGNIN}");
    let mut case = Listing::new(&[&condition, &narrowed], vec![Mail::new("seen", "2")]);
    case.policy = policy_text(1, "box/in/*");
    let long_id = "x".repeat(MAX_LIST_ORDER_BYTES + 1 - "box/in/".len());
    let rows: Vec<(Mail, Option<Preparation>, RowCause)> = vec![
        (Mail::new(&long_id, "1"), None, RowCause::InvalidId),
        (Mail::new("line\nbreak", "1"), None, RowCause::InvalidId),
        (moved("out/a"), None, RowCause::InvalidId),
        (moved("box/out/a"), None, RowCause::OutsideGrant),
        (moved("box/isle/a"), None, RowCause::Policy),
        (
            Mail::new("r", "1"),
            Some(Preparation::Unreadable),
            RowCause::Unreadable,
        ),
        (
            Mail::new("v", "1"),
            Some(Preparation::ValueTooLong),
            RowCause::ValueTooLong,
        ),
        (
            Mail::new("o", "1"),
            Some(Preparation::OrderTooLong),
            RowCause::OrderTooLong,
        ),
        (
            Mail::new("n", "1"),
            Some(Preparation::NotRead),
            RowCause::VisibleOnlyLater,
        ),
        (Mail::new("twice", "1"), None, RowCause::DuplicateId),
        (Mail::new("twice", "3"), None, RowCause::DuplicateId),
    ];
    let mut candidates = case.candidates();
    let mut expected = Vec::new();
    for (mail, prepared, cause) in rows {
        let mut candidate = mail.candidate(&case.scope);
        if let Some(prepared) = prepared {
            candidate.prepared = prepared;
        }
        candidates.push(candidate);
        expected.push((list_cases::name(&mail.id), cause));
    }
    case.rows = Some(candidates);
    (case, expected)
}

/// A sound message at another place.
fn moved(id: &str) -> Mail {
    let mut mail = Mail::new("a", "1");
    mail.id = id.into();
    for asked in [SEARCH, CODE, BODY, DATE] {
        mail = mail.with(asked, LABEL, text("signin"));
    }
    mail
}

#[test]
fn each_left_out_row_has_its_cause_and_changes_nothing_that_the_caller_sees() {
    let (case, expected) = undecided_by_facts();
    assert_eq!(case.hidden(), expected);
    let alone = case.altered(|rows| rows.truncate(1));
    assert_eq!(alone.hidden(), []);
    let (_, page, _) = alone.permit();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(case.permit().1, page);
    for at in 1..case.candidates().len() - 1 {
        let one = case.altered(|rows| {
            let extra = rows[at].clone();
            rows.truncate(1);
            rows.push(extra);
        });
        // One of the two that share an ID is an ordinary row when it stands alone.
        let rows = if at == case.candidates().len() - 2 {
            2
        } else {
            1
        };
        assert_eq!(one.permit().1.rows.len(), rows, "{at}");
    }
    // For each defect of an observation too.
    for asked in [SEARCH, CODE, DATE] {
        for (mail, cause) in label_defects(asked) {
            let name = list_cases::name(&mail.id);
            let case = alone.altered(|rows| rows.push(mail.candidate(&alone.scope)));
            assert_eq!(case.permit().1, page, "{asked} {name}");
            assert_eq!(case.hidden(), [(name, cause)], "{asked}");
        }
    }
}

#[test]
fn a_repeated_id_hides_only_rows_that_are_otherwise_visible() {
    let hidden = Mail::new("a", "9").with(CODE, LABEL, text("news"));
    let visible = Mail::new("a", "1");
    let condition = conditioned(SIGNIN);
    let case = Listing::new(
        &[&condition],
        vec![hidden, visible.clone(), Mail::new("b", "2")],
    );
    assert_eq!(case.names(), ["a", "b"]);
    let cause = RowCause::Condition {
        action: action(CODE),
    };
    assert_eq!(case.hidden(), [("a".to_string(), cause)]);
    let both = case.changed(|case| case.mails.push(visible));
    assert_eq!(both.names(), ["b"]);
    let causes: Vec<_> = both.hidden().into_iter().map(|(_, cause)| cause).collect();
    let hidden = RowCause::Condition {
        action: action(CODE),
    };
    assert_eq!(
        causes,
        [hidden, RowCause::DuplicateId, RowCause::DuplicateId]
    );
}

#[test]
fn the_values_of_a_row_are_bounded_together_and_must_be_the_ones_that_the_call_reads() {
    let case = Listing::new(&[ALL], vec![Mail::new("a", "1")]).asking(&["code", "body"]);
    let read = |change: &dyn Fn(&mut RowValues)| {
        let case = case.altered(|rows| match &mut rows[0].prepared {
            Preparation::Read(values) => change(values),
            _ => panic!("not read"),
        });
        case.hidden().pop().map(|(_, cause)| cause)
    };
    let set = |values: &mut RowValues, name: &str, length: usize| {
        values.fields.insert(name.into(), "v".repeat(length));
    };
    let half = MAX_LIST_ROW_BYTES / 2;
    assert_eq!(read(&|_| {}), None);
    // The date has one byte.
    let bounds = [(half - 1, None), (half, Some(RowCause::ValueTooLong))];
    for (length, cause) in bounds {
        let found = read(&|values| {
            set(values, "code", half);
            set(values, "body", length);
        });
        assert_eq!(found, cause, "{length}");
    }
    for (length, cause) in [
        (MAX_LIST_ORDER_BYTES, None),
        (MAX_LIST_ORDER_BYTES + 1, Some(RowCause::OrderTooLong)),
    ] {
        assert_eq!(read(&|values| values.order = "9".repeat(length)), cause);
    }
    let unreadable = Some(RowCause::Unreadable);
    assert_eq!(
        read(&|values| drop(values.fields.remove("body"))),
        unreadable
    );
    assert_eq!(read(&|values| set(values, "other", 1)), unreadable);
    let swapped = read(&|values| {
        values.fields.remove("body");
        set(values, "other", 1);
    });
    assert_eq!(swapped, unreadable);
}

#[test]
fn a_cause_displays_declared_names_and_codes() {
    let stale = fact(CODE, Code::FactStale, LABEL);
    let RowCause::Fact { refusal, .. } = &stale else {
        panic!("not a fact cause");
    };
    let stale_text = format!("row_fact action={CODE} field={LABEL} cause={refusal}");
    let named = |make: fn(String) -> RowCause| make(action(CODE));
    let differs = RowCause::SumDisagrees {
        field: COST.into(),
        first: action(SEARCH),
        other: action(CODE),
    };
    let texts: [(RowCause, &str); 14] = [
        (RowCause::InvalidId, "row_invalid_id"),
        (RowCause::OutsideGrant, "row_outside_grant"),
        (RowCause::Policy, "row_policy"),
        (
            named(|action| RowCause::MissingSet { action }),
            "row_missing_set action=mail.code.read",
        ),
        (stale, &stale_text),
        (
            named(|action| RowCause::CountNotOne { action }),
            "row_count_not_one action=mail.code.read",
        ),
        (
            named(|action| RowCause::Condition { action }),
            "row_condition action=mail.code.read",
        ),
        (
            named(|action| RowCause::NegativeSum { action }),
            "row_negative_sum action=mail.code.read",
        ),
        (
            differs,
            "row_sum_disagrees field=message.cost actions=mail.search,mail.code.read",
        ),
        (RowCause::Unreadable, "row_unreadable"),
        (RowCause::ValueTooLong, "row_value_too_long"),
        (RowCause::OrderTooLong, "row_order_too_long"),
        (RowCause::VisibleOnlyLater, "row_visible_only_later"),
        (RowCause::DuplicateId, "row_duplicate_id"),
    ];
    for (cause, text) in texts {
        assert_eq!(cause.to_string(), text);
    }
}

#[test]
fn ids_values_facts_and_terms_reach_no_receipt_reason_or_debug_text() {
    const CANARIES: [&str; 4] = ["canary-row", "canary-value", "canary-fact", "canary-term"];
    let hides = |what: &str, text: &[u8]| {
        let hex = encode_lower_hex(text);
        let text = String::from_utf8_lossy(text);
        for canary in CANARIES {
            assert!(!text.contains(canary), "{what}: {canary}");
            let raw = encode_lower_hex(canary.as_bytes());
            assert!(!text.contains(&raw), "{what}: {canary} in hex");
            assert!(!hex.contains(&raw), "{what}: {canary} in bytes");
        }
    };
    let shown = |name: &str, date: &str| {
        let mut mail = Mail::new(&format!("canary-row-{name}"), date);
        mail.values
            .insert("code", "canary-value canary-term".into());
        mail
    };
    let hidden = shown("hidden", "3").with(CODE, LABEL, text("canary-fact"));
    let unread = shown("unread", "4").all(COST, &dec("-1.0"));
    let limits = grant(&format!("WHERE {SIGNIN}\nLIMIT 3.0 USD sum(message.cost)"));
    let mails = vec![shown("a", "1"), shown("b", "2"), hidden, unread];
    let case = Listing::new(&[&limits], mails).changed(|case| {
        case.scope.term = Some("canary-term".into());
        case.scope.limit = 1;
    });
    let ruling = case.rule();
    hides("permit", format!("{ruling:?}").as_bytes());
    let (receipt, page, left_out) = case.permit();
    assert_eq!((page.rows.len(), left_out.len()), (1, 2));
    assert!(page.rows[0].fields[0].1.contains("canary-value"));
    hides("receipt", &receipt.encode());
    hides(
        "page",
        format!("{page:?} {:?} {receipt:?}", page.rows[0]).as_bytes(),
    );
    for row in &left_out {
        hides(
            "left out",
            format!("{row:?} {} {:?}", row.cause, row.cause).as_bytes(),
        );
    }
    let candidates = case.candidates();
    let debug = format!("{candidates:?} {:?}", candidates[0].prepared);
    hides("candidates", debug.as_bytes());
    if let Preparation::Read(values) = &candidates[0].prepared {
        hides("values", format!("{values:?}").as_bytes());
    }
    case.ask(|question, state| {
        let screen = handfest_core::gate::screen_list(question, state).unwrap();
        hides(
            "screen",
            format!("{screen:?} {question:?} {:?}", question.scope).as_bytes(),
        );
    });
    // Every refusal: a limit, the term, the cursor and the source.
    let over = case.changed(|case| {
        let id = case.id(0);
        let amount = Decimal::parse("3.0").unwrap();
        case.usage.set_sum(id, "USD", COST, amount);
    });
    let refusals = [
        over.denial(),
        case.changed(|case| case.scope.fields = vec!["date".into()])
            .denial(),
        case.changed(|case| case.scope.cursor = Some("canary-value".into()))
            .denial(),
        case.source(ListSourceFault::Unavailable),
    ];
    for (refused, code) in refusals.iter().zip([28, 1, 1, 1]) {
        assert_eq!(refused.refusal.code as u8, code);
        hides(
            "refusal",
            format!("{refused:?} {}", refused.refusal.reason).as_bytes(),
        );
        hides("denial", &refused.receipt.encode());
    }
    hides("ruling", format!("{:?}", over.rule()).as_bytes());
}

#[test]
fn a_search_returns_only_visible_rows_that_match() {
    let hidden = Mail::new("aa", "0").with(CODE, LABEL, text("news"));
    let mails = vec![Mail::new("a", "2"), Mail::new("b", "1"), hidden];
    let case = Listing::new(&[&conditioned(SIGNIN)], mails);
    let search = |term: &str| {
        let case = case.changed(|case| {
            case.scope.term = Some(term.into());
            case.scope.limit = 1;
        });
        case.permit().1
    };
    let names = |page: &ListPage| -> Vec<_> {
        let rows = page.rows.iter();
        rows.map(|row| list_cases::name(&row.id)).collect()
    };
    // Neither the other visible row nor the hidden match makes a further page.
    assert_eq!(
        (names(&search("code-a")), search("code-a").next),
        (vec!["a".into()], None)
    );
    assert_eq!(
        (names(&search("code-aa")), search("code-aa").next),
        (vec![], None)
    );
    assert_eq!(names(&search("code-")), ["b"]);
    assert!(search("code-").next.is_some());
}

/// A policy with one rule for each action on a message, and none for the list action there.
fn policy_by_action(rules: &[(&str, &str)]) -> String {
    let every = policy_text(1, "box/*");
    let (head, message) = every.split_at(every.rfind(r#"{"resource_kind""#).unwrap());
    let message = message.strip_suffix("]}").unwrap();
    let rules = rules.iter().map(|(asked, rows)| {
        let rule = message.replace("mail.*", asked);
        rule.replace("box/*", rows)
    });
    format!("{head}{}]}}", rules.collect::<Vec<_>>().join(", "))
}

/// The policy is asked about a row for the action of each field that the call reads, the order
/// field's included, and for no other.
#[test]
fn the_policy_admits_a_row_for_every_field_action_and_not_for_one_of_them() {
    let names = ["abc", "ab", "bc", "ac", "c"];
    let mails = names.map(|name| Mail::new(name, "1"));
    // Each letter in the name of a row stands for an action that the policy admits on it.
    let rules = [
        (CODE, "box/in/*a*"),
        (BODY, "box/in/*b*"),
        (DATE, "box/in/*c*"),
    ];
    let case = Listing::new(&[&conditioned(SIGNIN)], mails.into())
        .changed(|case| case.policy = policy_by_action(&rules));
    let calls: [(&[&str], &[&str]); 5] = [
        (&["code"], &["abc", "ac"]),
        (&["code", "date"], &["abc", "ac"]),
        (&["code", "body"], &["abc"]),
        (&["body", "code"], &["abc"]),
        (&["body"], &["abc", "bc"]),
    ];
    for (fields, expected) in calls {
        let case = case.clone().asking(fields);
        assert_eq!(case.names(), expected, "{fields:?}");
        agrees("a policy by action", &case, &[]);
        let hidden = case.hidden();
        assert_eq!(hidden.len(), names.len() - expected.len());
        for (name, cause) in hidden {
            assert_eq!(cause, RowCause::Policy, "{fields:?} {name}");
        }
    }
}

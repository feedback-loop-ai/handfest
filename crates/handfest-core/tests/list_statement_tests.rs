//! What a cursor and an evidence digest of a list call bind, and that a call can be judged again
//! from its inputs (HF-204).

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared profiled cases"
)]
#[path = "common/profiled_cases.rs"]
mod cases;
#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared list cases"
)]
#[path = "common/list_cases.rs"]
mod list_cases;

use std::collections::BTreeMap;

use cases::{key, proof, END};
use handfest_core::ast::{encode_lower_hex, ActorDecl};
use handfest_core::gate::{
    Candidate, CursorKey, ListCause, ListPage, ListRequestError, ListRuling, ListSourceFault,
    Preparation, RefusalCause, RefusedList, RowValues, VerifiedRevocation,
};
use handfest_core::receipt::{EvidenceState, ReceiptV2};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::trust::TenantId;
use handfest_core::ActorKind;

use list_cases::{
    assert_refused, dec, policy_text, text, Listing, Mail, ALL, BODY, CODE, DATE, SIGNIN,
};

const COUNT: &str = "message.count";
const LABEL: &str = "message.label";

/// Five messages of which three share an order value, two on a page.
fn paged() -> Listing {
    let mails = [("e", "1"), ("c", "2"), ("a", "2"), ("b", "2"), ("d", "3")];
    let mails = mails.map(|(name, date)| Mail::new(name, date));
    Listing::new(&[ALL, ALL], mails.into()).changed(|case| {
        case.scope.limit = 2;
        case.scope.term = Some("code".into());
    })
}

fn after(case: &Listing, cursor: String) -> Listing {
    case.changed(|case| case.scope.cursor = Some(cursor))
}

fn next(case: &Listing) -> String {
    case.permit().1.next.unwrap()
}

/// The digest of the evaluated evidence of a receipt, if it has one.
fn digest(receipt: &ReceiptV2) -> Option<[u8; 32]> {
    match receipt.evidence() {
        EvidenceState::Evaluated(digest) => Some(*digest.as_bytes()),
        EvidenceState::NotEvaluated => None,
    }
}

fn revoke(case: &mut Listing) {
    let actor = ActorDecl::new(ActorKind::Org, "A", key(1), BTreeMap::new()).unwrap();
    let target = RevocationTarget::Mandate(case.id(0));
    let ast = RevocationAst::new(actor, target, 1_000, None).unwrap();
    let revocation = VerifiedRevocation::legacy(ast, proof(&key(1), 1_000, 2_000));
    case.revocations.insert(revocation).unwrap();
}

#[test]
fn following_cursors_visits_every_row_once_with_ties_in_the_order_value() {
    let mut case = paged();
    let mut seen = Vec::new();
    loop {
        assert!(seen.len() < 5, "a page was returned again");
        let (_, page, _) = case.permit();
        seen.push(case.names());
        match page.next {
            Some(cursor) => case = after(&case, cursor),
            None => break,
        }
    }
    assert_eq!(seen, [vec!["e", "a"], vec!["b", "c"], vec!["d"]]);
    // A page that ends with the last row has no next one, and an empty one has none either.
    let exact = paged().changed(|case| case.scope.limit = 5);
    assert_eq!(exact.permit().1.next, None);
    let empty = paged().changed(|case| case.mails.clear());
    assert_eq!(
        empty.permit().1,
        ListPage {
            rows: vec![],
            next: None
        }
    );
}

#[track_caller]
fn assert_mismatch(what: &str, case: &Listing) {
    let found = case.denial();
    assert_refused(what, &found, 1, "cursor_mismatch");
    assert_eq!(found.refusal.cause, ListCause::CursorMismatch, "{what}");
    assert_eq!(digest(&found.receipt), None, "{what}");
    assert_eq!(case.screen(), Some(found), "{what}");
}

#[test]
fn a_cursor_serves_only_the_same_caller_tenant_grants_and_query() {
    let case = paged();
    let second = after(&case, next(&case));
    assert_eq!(second.names(), ["b", "c"]);
    type Change = fn(&mut Listing);
    let rows: [(&str, Change); 8] = [
        ("chain", |case| {
            case.chain[1..].clone_from_slice(
                &list_cases::chain(&[ALL, "ALLOW mail.*\nON folder \"box/*\", message \"box/i*\""])
                    [1..],
            )
        }),
        ("collection", |case| case.folder = "box/other".into()),
        ("term", |case| case.scope.term = Some("code-".into())),
        ("no term", |case| case.scope.term = None),
        ("fields", |case| case.scope.fields.push("body".into())),
        ("field order", |case| {
            case.scope.fields = vec!["date".into(), "code".into()]
        }),
        ("order field", |case| case.terms.order_field = "body".into()),
        ("key", |case| case.cursor_key[31] ^= 1),
    ];
    for (what, change) in rows {
        assert_mismatch(what, &second.changed(change));
    }
    // The page limit and the state of the collection are not bound.
    assert_eq!(second.changed(|case| case.scope.limit = 1).names(), ["b"]);
    let fewer = second.changed(|case| case.mails.retain(|mail| mail.id != "box/in/a"));
    assert_eq!(fewer.names(), ["b", "c"]);
}

#[test]
fn a_cursor_is_bound_to_its_tenant() {
    let tenant = |name: &str| Some(TenantId::parse(name).unwrap());
    let policy = policy_text(1, "box/*").replace(r#""tenancy": "single""#, r#""tenancy": "multi""#);
    let policy = policy.replace(r#""resource_kind""#, r#""tenant": "acme", "resource_kind""#);
    let mut twice = policy.clone();
    let from = policy.find("[{").unwrap() + 1;
    let to = policy.rfind(']').unwrap();
    let other = policy[from..to].replace("acme", "other");
    twice.insert_str(to, &format!(", {other}"));
    let case = paged().changed(|case| {
        case.policy = twice;
        case.tenant = tenant("acme");
        case.bound = tenant("acme");
    });
    let second = after(&case, next(&case));
    assert_eq!(second.names(), ["b", "c"]);
    let moved = second.changed(|case| {
        case.tenant = tenant("other");
        case.bound = tenant("other");
    });
    assert_eq!(
        moved.changed(|case| case.scope.cursor = None).names(),
        ["e", "a"]
    );
    assert_mismatch("tenant", &moved);
}

#[test]
fn an_altered_cursor_is_refused_with_one_reason() {
    let case = paged();
    let good = next(&case);
    let bytes = good.len() / 2;
    // Every byte: the version, both lengths, both values and the tag.
    for at in 0..bytes {
        let digit = &good[2 * at..=2 * at];
        let other = if digit == "0" { "1" } else { "0" };
        let mut bad = good.clone();
        bad.replace_range(2 * at..=2 * at, other);
        assert_mismatch(&format!("byte {at}"), &after(&case, bad));
    }
    for (what, bad) in [
        ("upper case", good.to_uppercase()),
        ("odd", good[..good.len() - 1].to_string()),
        ("one byte less", good[..good.len() - 2].to_string()),
        ("version alone", good[..2].to_string()),
        ("half a length", good[..4].to_string()),
        ("one byte more", format!("{good}00")),
        ("no digit", format!("{}g", &good[..good.len() - 1])),
        ("not utf-8", good.replacen("0001", "0001ff", 1)),
        ("empty", String::new()),
        ("longest", "0".repeat(2_048)),
        ("longest with a good start", format!("{good:0<2048}")),
    ] {
        assert_ne!(bad, good, "{what}");
        assert_mismatch(what, &after(&case, bad));
    }
    let long = after(&case, "0".repeat(2_049)).denial();
    assert_refused("too long", &long, 1, "invalid_list_request");
    let cause = ListCause::InvalidRequest(ListRequestError::CursorTooLong);
    assert_eq!(long.refusal.cause, cause);
}

#[test]
fn a_revoked_grant_with_a_good_cursor_is_refused_as_revoked() {
    let case = after(&paged(), next(&paged()));
    assert_eq!(case.names(), ["b", "c"]);
    let found = case.changed(revoke).denial();
    let reason = found.refusal.reason.clone();
    assert_refused("revoked", &found, 9, &reason);
    assert!(matches!(
        found.refusal.cause,
        ListCause::Gate(RefusalCause::Revoked(_))
    ));
}

/// Two visible messages, one that the caller may not see and a condition and two limits.
fn judged() -> Listing {
    let terms = format!("{ALL}\nWHERE {SIGNIN}\n  AND context.time < 1970-01-01T01:30:00Z\nLIMIT 9 calls\n  AND 9.0 USD sum(message.cost)\n  AND 9.0 rows sum({COUNT})");
    let hidden = Mail::new("hidden", "3").with(CODE, LABEL, text("news"));
    let mails = vec![Mail::new("a", "1"), Mail::new("b", "2"), hidden];
    Listing::new(&[&terms, &terms], mails)
}

fn over_limit(case: &mut Listing) {
    let id = case.id(1);
    case.usage.set_calls(id, 9);
}

type Change = (&'static str, fn(&mut Listing));

/// A call for each check that refuses, with the code byte. Rows 6 to 9, 13 have evidence that binds
/// the call, and rows 3 and 4 have evidence that does not.
fn refusals() -> Vec<(Listing, &'static str, u8)> {
    let rows: [(Change, u8); 10] = [
        (
            ("tenant", |case| {
                case.tenant = Some(TenantId::parse("acme").unwrap())
            }),
            1,
        ),
        (("proof", |case| case.now = END), 6),
        (("revoked", revoke), 9),
        (("request", |case| case.scope.limit = 0), 1),
        (("vocabulary", |case| case.folder = "out/in".into()), 34),
        (
            ("grant", |case| {
                let codes = "ALLOW mail.search, mail.code.read, mail.date.read\nON folder \"box/*\", message \"box/*\"";
                case.chain = list_cases::chain(&[codes, codes]);
                case.scope.fields.push("body".into());
            }),
            14,
        ),
        (("policy", |case| case.policy = policy_text(9, "box/*")), 29),
        (("time", |case| case.now = 5_400), 19),
        (("cursor", |case| case.scope.cursor = Some("00".into())), 1),
        (("limit", over_limit), 21),
    ];
    let built = rows
        .into_iter()
        .map(|((name, change), byte)| (judged().changed(change), name, byte));
    built.collect()
}

const BOUND: [u8; 5] = [34, 14, 29, 19, 21];

fn sealed(ruling: &ListRuling) -> (Vec<u8>, String) {
    match ruling {
        ListRuling::Permit { receipt, .. } => (receipt.encode(), String::new()),
        ListRuling::Refused { refused, .. } => {
            (refused.receipt.encode(), refused.refusal.reason.clone())
        }
    }
}

#[test]
fn every_outcome_is_reproduced_from_the_same_inputs() {
    let (first, second) = (judged().rule(), judged().rule());
    assert_eq!(sealed(&first), sealed(&second));
    assert_eq!(judged().permit().1, judged().permit().1);
    for ((one, name, byte), (two, ..)) in refusals().into_iter().zip(refusals()) {
        let found = one.denial();
        assert_eq!(found.refusal.code as u8, byte, "{name}");
        assert_eq!(found, two.denial(), "{name}");
        assert_eq!(sealed(&one.rule()), sealed(&two.rule()), "{name}");
        assert_eq!(digest(&found.receipt).is_some(), byte != 1, "{name}");
        if byte != 21 {
            assert_eq!(one.screen(), Some(found), "{name}");
        }
    }
}

#[test]
fn a_source_fault_is_refused_after_every_check_of_the_call() {
    let case = judged();
    let source = |fault| case.source(fault);
    let unavailable = source(ListSourceFault::Unavailable);
    assert_refused("unavailable", &unavailable, 1, "resource_unavailable");
    let gone = ListCause::Gate(RefusalCause::ResourceUnavailable);
    assert_eq!(unavailable.refusal.cause, gone);
    let crowded = source(ListSourceFault::TooManyCandidates);
    assert_refused("candidates", &crowded, 1, "too_many_candidates");
    assert_eq!(crowded.refusal.cause, ListCause::TooManyCandidates);
    for (fault, found) in [
        (ListSourceFault::Unavailable, &unavailable),
        (ListSourceFault::TooManyCandidates, &crowded),
    ] {
        assert_eq!(&judged().source(fault), found);
        assert_eq!(digest(&found.receipt), None);
        assert_eq!(found.receipt.chain_ids(), [case.id(0), case.id(1)]);
    }
    let many = case.changed(|case| case.mails = vec![Mail::new("a", "1"); 1_001]);
    assert_eq!(many.denial(), crowded);
    for (case, name, byte) in refusals() {
        if byte != 21 {
            assert_eq!(
                case.source(ListSourceFault::Unavailable),
                case.denial(),
                "{name}"
            );
        }
    }
}

fn values(candidate: &mut Candidate) -> &mut RowValues {
    match &mut candidate.prepared {
        Preparation::Read(values) => values,
        _ => panic!("not read"),
    }
}

/// Every change of what a permit and a refusal by a limit bind.
fn full_changes() -> Vec<(&'static str, Listing)> {
    let case = judged();
    let query: [Change; 5] = [
        ("term", |case| case.scope.term = Some("code".into())),
        ("fields", |case| case.scope.fields.push("body".into())),
        ("order field", |case| case.terms.order_field = "code".into()),
        ("page limit", |case| case.scope.limit = 99),
        ("asked order", |case| {
            case.scope.fields.insert(0, "date".into())
        }),
    ];
    let mut changes: Vec<_> = query
        .map(|(name, change)| (name, case.changed(change)))
        .into();
    let paged = case.changed(|case| case.scope.limit = 1);
    let start = after(&case, next(&paged));
    changes.push(("starting position", start));
    let mail: [Change; 6] = [
        ("one candidate less", |case| drop(case.mails.pop())),
        ("candidate order", |case| case.mails.swap(0, 1)),
        ("a fact of one set", |case| {
            case.mails[2] = case.mails[2].clone().with(DATE, LABEL, text("other"));
        }),
        ("a fact of a set that is not judged", |case| {
            case.mails[0] = case.mails[0].clone().with(BODY, LABEL, text("other"));
        }),
        ("a count that is replaced", |case| {
            case.mails[0] = case.mails[0].clone().with(CODE, COUNT, dec("5.0"));
        }),
        ("a hidden row's id", |case| {
            case.mails[2] = Mail::new("other", "3").with(CODE, LABEL, text("news"));
        }),
    ];
    changes.extend(mail.map(|(name, change)| (name, case.changed(change))));
    type Alter = fn(&mut Vec<Candidate>);
    let row: [(&str, Alter); 5] = [
        ("an outcome", |rows| {
            rows[0].prepared = Preparation::Unreadable
        }),
        ("a kind of outcome", |rows| {
            rows[1].prepared = Preparation::NotRead
        }),
        ("a returned value", |rows| {
            values(&mut rows[0])
                .fields
                .insert("code".into(), "changed".into());
        }),
        ("row order", |rows| values(&mut rows[0]).order = "9".into()),
        ("the action of a set", |rows| {
            let set = rows[0].facts.remove(BODY).unwrap();
            rows[0].facts.insert("mail.other".into(), set);
        }),
    ];
    changes.extend(row.map(|(name, change)| (name, case.altered(change))));
    changes
}

#[test]
fn a_permit_and_a_refusal_by_a_limit_bind_the_query_every_candidate_and_the_page() {
    let mut permits = vec![digest(&judged().permit().0).unwrap()];
    let mut refusals = vec![digest(&judged().changed(over_limit).denial().receipt).unwrap()];
    for (name, case) in full_changes() {
        let permit = digest(&case.permit().0).unwrap();
        assert!(!permits.contains(&permit), "{name}");
        permits.push(permit);
        let found = case.changed(over_limit).denial();
        assert_eq!(found.refusal.code as u8, 21, "{name}");
        let refusal = digest(&found.receipt).unwrap();
        assert!(!refusals.contains(&refusal), "{name}");
        refusals.push(refusal);
    }
}

#[test]
fn a_refusal_before_the_collection_is_opened_binds_the_query() {
    let query: [Change; 4] = [
        ("term", |case| case.scope.term = Some("code".into())),
        ("fields", |case| case.scope.fields.reverse()),
        ("page limit", |case| case.scope.limit = 99),
        ("cursor", |case| case.scope.cursor = Some("00".into())),
    ];
    let evaluated = refusals().into_iter().filter(|(.., byte)| *byte != 1);
    for (case, name, byte) in evaluated {
        let case = case.changed(|case| case.scope.fields.push("date".into()));
        let base = digest(&case.denial().receipt);
        for (what, change) in &query {
            let changed = case.changed(change);
            let found = changed.denial();
            if byte == 21 && *what == "cursor" {
                continue; // a bad cursor is refused before the limit
            }
            if BOUND.contains(&byte) {
                assert_eq!(found.refusal.code as u8, byte, "{name}, {what}");
                assert_ne!(digest(&found.receipt), base, "{name}, {what}");
            }
            if matches!(byte, 6 | 9) {
                assert_eq!(digest(&found.receipt), base, "{name}, {what}");
            }
        }
        let mails = case.changed(|case| case.mails.clear());
        let same = digest(&mails.denial().receipt) == base;
        assert_eq!(same, byte != 21, "{name}");
    }
}

#[test]
fn equal_calls_with_two_secrets_differ_wherever_the_call_is_bound() {
    let other = |case: &Listing| case.changed(|case| case.secret[0] ^= 1);
    let case = judged();
    let ((one, page, _), (two, same, _)) = (case.permit(), other(&case).permit());
    assert_eq!(page, same);
    assert_ne!(digest(&one), digest(&two));
    for (case, name, byte) in refusals() {
        let (one, two) = (case.denial(), other(&case).denial());
        assert_eq!(one.refusal, two.refusal, "{name}");
        let differs = digest(&one.receipt) != digest(&two.receipt);
        assert_eq!(differs, BOUND.contains(&byte), "{name}");
        assert_eq!(one.receipt == two.receipt, !differs, "{name}");
    }
}

#[test]
fn a_hidden_row_shows_in_no_receipt_member_but_the_digest() {
    let case = judged();
    let without = case.changed(|case| drop(case.mails.pop()));
    for change in [|_: &mut Listing| (), over_limit] {
        let receipts = [&case, &without].map(|case| match case.changed(change).rule() {
            ListRuling::Permit { receipt, .. } => receipt,
            ListRuling::Refused { refused, .. } => refused.receipt,
        });
        let [one, two] = &receipts;
        assert_ne!(digest(one), digest(two));
        assert_ne!(one.receipt_hash(), two.receipt_hash());
        // The members that are left once the digest and the hash of the frame are cut out.
        let [one, two] = receipts.each_ref().map(|receipt| {
            let mut frame = receipt.encode();
            frame.truncate(frame.len() - 32);
            let digest = digest(receipt).unwrap();
            let at = frame.windows(32).position(|part| part == digest).unwrap();
            frame.drain(at..at + 32);
            frame
        });
        assert_eq!(encode_lower_hex(&one), encode_lower_hex(&two));
    }
}

#[test]
fn a_refusal_carries_the_receipt_it_describes() {
    for (case, name, byte) in refusals() {
        let RefusedList { receipt, refusal } = case.denial();
        assert_eq!(receipt.charges(), [], "{name}");
        assert_eq!(refusal.code as u8, byte, "{name}");
        assert_eq!(receipt.prev_receipt_hash(), case.prev, "{name}");
    }
    let search = judged().changed(|case| case.scope.term = Some("a".into()));
    assert_eq!(search.permit().0.prev_receipt_hash(), search.prev);
}

#[test]
fn a_cursor_key_shows_nothing_of_itself() {
    let key = CursorKey::new([0x5A; 32]);
    assert_eq!(format!("{key:?}"), "CursorKey { .. }");
}

//! A list shows a row only where the facts for the action of every field it reads hold, each for its
//! own action, and only if the source counts one where a grant reads the row count (HF-204).

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared server"
)]
#[path = "common/list_gate.rs"]
mod list_gate;

use std::collections::BTreeMap;

use handfest_core::ast::{Decimal, Scalar};
use handfest_core::gate::{ListField, RowCause};
use handfest_core::profile::ProfileRefusalCode as Code;
use list_gate::{
    dec, definition, list, name, policy_text, search, Mail, Said, Server, ALL, BODY, CODE, DATE,
    SEARCH,
};

const COUNT: &str = "message.count";
const COST: &str = "message.cost";
const RELEASED: &str = "WHERE message.released == true";

fn grant(terms: &str) -> String {
    format!("{ALL}\n{terms}")
}

/// A server under a root and a child with the same terms.
fn server(terms: &str, mails: Vec<Mail>) -> Server {
    let terms = grant(terms);
    Server::new([&terms, &terms], mails)
}

/// Rows that are released for some actions and not for others.
fn released() -> Vec<Mail> {
    vec![
        Mail::new("all", "1"),
        Mail::new("no-body", "2").withheld(&[BODY]),
        Mail::new("no-search", "3").withheld(&[SEARCH]),
        Mail::new("no-date", "4").withheld(&[DATE]),
        Mail::new("no-code", "5").withheld(&[CODE]),
    ]
}

/// Every call that asks the fields in some order, listing and searching, with the actions that it
/// reads a row under.
fn calls() -> Vec<(handfest_pep::ListRequest, Vec<&'static str>)> {
    let rows: [(&[&str], &[&'static str]); 6] = [
        (&["code"], &[CODE, DATE]),
        (&["code", "date"], &[CODE, DATE]),
        (&["code", "body"], &[CODE, BODY, DATE]),
        (&["body", "code", "date"], &[BODY, CODE, DATE]),
        (&["body"], &[BODY, DATE]),
        (&["date", "body"], &[DATE, BODY]),
    ];
    let mut calls = Vec::new();
    for (fields, actions) in rows {
        calls.push((list(fields), actions.to_vec()));
        calls.push((search("o", fields), actions.to_vec()));
    }
    calls
}

/// Compares every call with single reads of every row through the resource gate. `unlisted` are the
/// rows whose facts for the list action do not hold: no single read asks for those.
#[track_caller]
fn agrees_with_single_reads(server: &Server, unlisted: &[&str]) {
    let mut read = BTreeMap::new();
    for mail in &server.mails {
        for action in [CODE, BODY, DATE] {
            read.insert((mail.name(), action), server.read(mail, action).is_some());
        }
    }
    for (request, actions) in calls() {
        server.take_log();
        let (page, _) = server.page(&request);
        let mut questions = server.questions();
        let shown = list_gate::names(&page);
        for mail in &server.mails {
            let mut reads = actions.iter().map(|action| read[&(mail.name(), *action)]);
            let expected = reads.all(|read| read) && !unlisted.contains(&mail.name().as_str());
            let found = shown.contains(&mail.name());
            assert_eq!(found, expected, "{} {:?}", mail.name(), request.fields);
            // Each judged action once, whatever the answers before it were.
            for action in actions.iter().chain([&SEARCH]) {
                let at = format!("{} {action}", mail.name());
                let found = questions.iter().position(|question| *question == at);
                questions.remove(found.unwrap_or_else(|| panic!("not asked: {at}")));
            }
        }
        assert_eq!(questions, [""; 0]);
    }
}

#[test]
fn a_page_holds_exactly_the_rows_whose_single_reads_are_permitted() {
    let server = server(RELEASED, released());
    agrees_with_single_reads(&server, &["no-search"]);
    assert_eq!(server.names(&list(&["code"])), ["all", "no-body"]);
    assert_eq!(server.names(&list(&["code", "body"])), ["all"]);
    let causes = server.causes(&list(&["code", "body"]));
    let condition = |name: &str, action: &str| {
        let action = action.into();
        (name.to_string(), RowCause::Condition { action })
    };
    assert_eq!(
        causes,
        [
            condition("no-body", BODY),
            condition("no-search", SEARCH),
            condition("no-date", DATE),
            condition("no-code", CODE),
        ]
    );
}

#[test]
fn a_failed_question_leaves_the_facts_of_its_own_action_unknown() {
    let mails = [CODE, DATE, SEARCH].map(|action| Mail::new(action, "1").fails(Some(action)));
    let server = server(RELEASED, mails.into());
    let causes = server.causes(&list(&["code"]));
    for ((row, cause), action) in causes.iter().zip([CODE, DATE, SEARCH]) {
        assert_eq!(row, action);
        assert!(
            matches!(cause, RowCause::Fact { action: named, refusal }
                if named == action && refusal.code == Code::FactUnknown),
            "{cause:?}"
        );
    }
    assert_eq!(causes.len(), 3);
    // Every question is put, also after one that failed.
    assert_eq!(server.questions().len(), 9);
}

#[test]
fn a_summed_value_that_differs_between_two_actions_hides_the_row_and_names_no_value() {
    let limit = "LIMIT 900.0 USD sum(message.cost)";
    let differs = Mail::new("differs", "1").says(Some(DATE), COST, Said::Value(dec("7.25")));
    let server = server(limit, vec![differs, Mail::new("alike", "2")]);
    let (page, record) = server.page(&list(&["code"]));
    assert_eq!(list_gate::names(&page), ["alike"]);
    let cause = RowCause::SumDisagrees {
        field: COST.into(),
        first: CODE.into(),
        other: DATE.into(),
    };
    assert_eq!(record.left_out[0].cause, cause);
    let shown = format!("{:?} {}", record.left_out, record.left_out[0].cause);
    assert!(!shown.contains("7.25") && !shown.contains("1.5"), "{shown}");
    let one = (1, vec!["1.5 message.cost".to_string()]);
    assert_eq!(server.charges(&record.receipt), [one.clone(), one]);
}

#[test]
fn the_list_action_is_asked_about_only_under_a_condition_on_rows() {
    let time = "context.time < 2090-01-01T00:00:00Z";
    let cost = "LIMIT 900.0 USD sum(message.cost)";
    let reads: &[&str] = &["a mail.code.read", "a mail.date.read"];
    let all: &[&str] = &["a mail.code.read", "a mail.date.read", "a mail.search"];
    let rows: [(String, &[&str]); 6] = [
        (RELEASED.into(), all),
        (cost.into(), reads),
        (format!("WHERE {time}\n{cost}"), reads),
        // No fact is needed at all, or only a count that the gate states.
        (format!("WHERE {time}"), &[]),
        ("LIMIT 9 calls".into(), &[]),
        ("LIMIT 900.0 rows sum(message.count)".into(), &[]),
    ];
    for (terms, expected) in rows {
        let server = server(&terms, vec![Mail::new("a", "1")]);
        let (page, record) = server.page(&list(&["code"]));
        assert_eq!(list_gate::names(&page), ["a"], "{terms}");
        assert_eq!(server.questions(), expected, "{terms}");
        // One set stands for each judged action also where nothing was asked.
        let sets = record.candidates[0].facts.len();
        assert_eq!(sets, expected.len().max(2), "{terms}");
    }
}

#[test]
fn rows_outside_the_grant_and_too_many_rows_are_asked_nothing() {
    let near = format!("ALLOW mail.*\nON folder \"box/*\", message \"box/in/a*\"\n{RELEASED}");
    let mails = vec![Mail::new("a", "1"), Mail::new("b", "2")];
    let mut server = Server::new([&grant(RELEASED), &near], mails);
    assert_eq!(server.names(&list(&["code"])), ["a"]);
    let asked = server.questions();
    assert_eq!(asked.len(), 3);
    assert!(asked.iter().all(|question| question.starts_with("a ")));
    server.mails = vec![Mail::new("a", "1"); 1_001];
    let (refusal, _) = server.refusal(&list(&["code"]));
    assert_eq!(refusal.reason, "too_many_candidates");
    assert_eq!(server.take_log(), ["open", "candidates"]);
}

#[test]
fn sixteen_fields_an_order_field_and_the_list_action_are_eighteen_questions() {
    let numbered: Vec<String> = (0..16).map(|at| format!("f{at:02}")).collect();
    let mail = |name: &str| {
        let mail = Mail::new(name, "1");
        let fields = numbered.iter();
        fields.fold(mail, |mail, field| mail.value(field, "value"))
    };
    let hidden = mail("hidden").withheld(&["mail.f00.read"]);
    let mut server = server(RELEASED, vec![mail("shown"), hidden]);
    server.definition = definition(16);
    let fields = numbered.iter().map(|name| ListField {
        name: name.clone(),
        action: format!("mail.{name}.read"),
        searchable: false,
    });
    server.description.fields.extend(fields);
    let asked: Vec<&str> = numbered.iter().map(String::as_str).collect();
    let (page, record) = server.page(&list(&asked));
    assert_eq!(page.rows[0].fields.len(), 16);
    assert_eq!(list_gate::names(&page), ["shown"]);
    assert_eq!(server.questions().len(), 2 * 18);
    assert_eq!(record.candidates[1].facts.len(), 18);
}
/// A row for each answer that is not one, for `action`.
fn miscounted(action: &str) -> Vec<Mail> {
    let mail = |name: &str| Mail::new(&format!("{name} {action}"), "5");
    vec![
        mail("five").says(Some(action), COUNT, Said::Value(dec("5.0"))),
        mail("unknown").says(Some(action), COUNT, Said::Unknown),
        mail("nothing").lacks(Some(action), COUNT),
        mail("failed").fails(Some(action)),
    ]
}

#[test]
fn a_condition_on_the_row_count_is_judged_on_what_the_source_answers() {
    let counted = "WHERE message.count == 1.0\nLIMIT 900.0 rows sum(message.count)";
    let mut mails = vec![Mail::new("one", "1")];
    for action in [CODE, BODY, DATE] {
        mails.extend(miscounted(action));
    }
    let listed = Mail::new("listed", "9").says(Some(SEARCH), COUNT, Said::Value(dec("5.0")));
    mails.push(listed);
    let server = server(counted, mails);
    agrees_with_single_reads(&server, &["listed"]);
    let (page, record) = server.page(&list(&["code", "body"]));
    assert_eq!(list_gate::names(&page), ["one"]);
    let one = (1, vec!["1.0 message.count".to_string()]);
    assert_eq!(server.charges(&record.receipt), [one.clone(), one]);
    assert_eq!(record.left_out.len(), 13);
    for row in &record.left_out {
        let row_name = name(&row.row_id);
        let five = row_name.starts_with("five") || row_name == "listed";
        let not_one = matches!(row.cause, RowCause::CountNotOne { .. });
        assert_eq!(not_one, five, "{row_name}: {:?}", row.cause);
    }
}

#[test]
fn a_condition_that_accepts_another_count_still_needs_one() {
    let counted = "WHERE message.count >= 1.0\nLIMIT 900.0 rows sum(message.count)";
    let five = Mail::new("five", "1").says(Some(CODE), COUNT, Said::Value(dec("5.0")));
    let server = server(counted, vec![five, Mail::new("one", "2")]);
    assert!(server.read(&server.mails[0], CODE).is_some());
    let (page, record) = server.page(&list(&["code"]));
    assert_eq!(list_gate::names(&page), ["one"]);
    let cause = RowCause::CountNotOne {
        action: CODE.into(),
    };
    assert_eq!(record.left_out[0].cause, cause);
    let one = (1, vec!["1.0 message.count".to_string()]);
    assert_eq!(server.charges(&record.receipt), [one.clone(), one]);
}

#[test]
fn a_row_count_that_only_a_condition_reads_is_asked_for() {
    let five = Mail::new("five", "1").says(None, COUNT, Said::Value(dec("5.0")));
    let mails = vec![five, Mail::new("one", "2")];
    let server = server("WHERE message.count == 1.0", mails);
    assert_eq!(server.names(&list(&["code"])), ["one"]);
    let log = server.take_log();
    let asked = log.iter().filter(|event| event.ends_with(" message.count"));
    assert_eq!(asked.count(), 6);
}

#[test]
fn a_row_count_that_only_a_limit_sums_is_the_gates_own() {
    let limited = format!("{RELEASED}\nLIMIT 900.0 rows sum(message.count)");
    let five = Mail::new("five", "1").says(None, COUNT, Said::Value(dec("5.0")));
    let nothing = Mail::new("nothing", "2").lacks(None, COUNT);
    let unknown = Mail::new("unknown", "3").says(None, COUNT, Said::Unknown);
    let hidden = Mail::new("hidden", "4").withheld(&[CODE]);
    let server = server(&limited, vec![five, nothing, unknown, hidden]);
    let (page, record) = server.page(&list(&["code"]));
    assert_eq!(list_gate::names(&page), ["five", "nothing", "unknown"]);
    let three = (1, vec!["3.0 message.count".to_string()]);
    assert_eq!(server.charges(&record.receipt), [three.clone(), three]);
    // The question names the count too, and the record keeps what the store said.
    let log = server.take_log();
    let both = "facts five mail.code.read message.count+message.released";
    assert!(log.iter().any(|event| event == both), "{log:?}");
    let kept = &record.candidates[0].facts[CODE];
    let said = kept.iter().find(|(field, _)| *field == COUNT).unwrap().1;
    assert!(
        matches!(said, handfest_core::profile::Supplied::Observed(seen)
            if seen.value == Scalar::Decimal(Decimal::parse("5.0").unwrap()))
    );
    // A single read charges five for five, and refuses for want of a count.
    let read = server.read(&server.mails[0], CODE).unwrap();
    let five = (1, vec!["5.0 message.count".to_string()]);
    assert_eq!(server.charges(&read), [five.clone(), five]);
    for mail in &server.mails[1..3] {
        assert!(server.read(mail, CODE).is_none(), "{}", mail.name());
    }
}

/// A policy with one rule for each action on the messages, and none for the list action there.
fn policy_by_action(rules: &[(&str, &str)]) -> String {
    let every = policy_text(1, "box/*");
    let (head, message) = every.split_at(every.rfind(r#"{"resource_kind""#).unwrap());
    let message = message.strip_suffix("]}").unwrap();
    let rules = rules.iter().map(|(action, rows)| {
        let rule = message.replace("mail.*", action);
        rule.replace("box/*", rows)
    });
    format!("{head}{}]}}", rules.collect::<Vec<_>>().join(", "))
}

#[test]
fn a_policy_that_differs_by_action_hides_the_rows_whose_single_reads_it_refuses() {
    let mails = ["abc", "ab", "bc", "ac", "c"].map(|name| Mail::new(name, "1"));
    let mut server = server(RELEASED, mails.into());
    // Each letter in the name of a row stands for an action that the policy admits on it.
    server.policy = policy_by_action(&[
        (CODE, "box/in/*a*"),
        (BODY, "box/in/*b*"),
        (DATE, "box/in/*c*"),
    ]);
    for (request, actions) in calls() {
        server.take_log();
        let (page, record) = server.page(&request);
        let questions = server.questions();
        let shown = list_gate::names(&page);
        for mail in &server.mails {
            let mut reads = actions.iter().map(|action| server.read(mail, action));
            let expected = reads.all(|read| read.is_some());
            let found = shown.contains(&mail.name());
            assert_eq!(found, expected, "{} {:?}", mail.name(), request.fields);
        }
        assert!(shown.contains(&"abc".to_string()) && shown.len() < server.mails.len());
        let hidden = list_gate::causes(&record.left_out);
        assert_eq!(hidden.len(), server.mails.len() - shown.len());
        assert!(hidden.iter().all(|(_, cause)| *cause == RowCause::Policy));
        // A row that the policy refuses for one action is asked about for none.
        assert_eq!(questions.len(), shown.len() * (actions.len() + 1));
    }
    assert_eq!(server.names(&list(&["code"])), ["abc", "ac"]);
    assert_eq!(server.names(&list(&["code", "body"])), ["abc"]);
}

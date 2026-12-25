//! Nothing that a caller may not see reaches it, whole, in part or as a difference of any kind.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;

use serde::de::IgnoredAny;
use serde::Deserialize;

use crate::closed::Part;
use crate::runner::{Run, Sent};
use crate::{both, case, suite, told, REFUSED, SUITE};

/// The two values of the table that hold no marker.
pub(crate) const BARE: [&str; 2] = ["example.org", ""];

/// The texts of one published message, read apart from the example's own reader.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Marked {
    pub(crate) id: String,
    sender_name: String,
    sender: String,
    recipient_name: String,
    subject: String,
    date: String,
    body: String,
    pub(crate) code: Option<String>,
}

impl Marked {
    /// Each value with the part that shows it. A code of a refused form belongs to no part.
    pub(crate) fn values(&self) -> Vec<(Option<Part>, &str)> {
        let mut values = vec![(Some(Part::Body), &*self.body)];
        let headers = [
            &self.sender_name,
            &self.sender,
            &self.recipient_name,
            &self.subject,
            &self.date,
        ];
        values.extend(headers.map(|value| (Some(Part::Headers), &**value)));
        values.extend(self.code.as_deref().map(|code| {
            let is_code = (4..=12).contains(&code.len())
                && code.bytes().all(|byte| byte.is_ascii_alphanumeric());
            (is_code.then_some(Part::Code), code)
        }));
        values
    }
}

#[derive(Deserialize)]
struct Worlds {
    worlds: BTreeMap<String, BTreeMap<String, Vec<Marked>>>,
}

#[derive(Deserialize)]
struct Steps {
    cases: Vec<CaseSteps>,
}

#[derive(Deserialize)]
struct CaseSteps {
    id: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    action: Action,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Action {
    Arrive { arrive: Box<Arrival> },
    Other(IgnoredAny),
}

#[derive(Deserialize)]
struct Arrival {
    mailbox: String,
    message: Marked,
}

/// Every published message with its mailbox: those of each world, and those that arrive in each
/// case.
pub(crate) struct Messages {
    pub(crate) worlds: BTreeMap<String, Vec<(String, Marked)>>,
    pub(crate) arrivals: BTreeMap<String, Vec<(String, Marked)>>,
}

pub(crate) fn messages() -> Messages {
    let read = |file: &str| fs::read_to_string(format!("{SUITE}/{file}")).unwrap();
    let Worlds { worlds } = serde_json::from_str(&read("mailboxes.json")).unwrap();
    let worlds = worlds.into_iter().map(|(world, mailboxes)| {
        let messages = mailboxes.into_iter().flat_map(|(mailbox, messages)| {
            messages
                .into_iter()
                .map(move |message| (mailbox.clone(), message))
        });
        (world, messages.collect())
    });
    let steps: Steps = serde_json::from_str(&read("cases.json")).unwrap();
    let arrivals = steps.cases.into_iter().map(|case| {
        let arrived = case.steps.into_iter().filter_map(|step| match step.action {
            Action::Arrive { arrive } => Some((arrive.mailbox, arrive.message)),
            Action::Other(_) => None,
        });
        (case.id, arrived.collect())
    });
    Messages {
        worlds: worlds.collect(),
        arrivals: arrivals.collect(),
    }
}

/// The marker in a value, in capitals: `QZ` and every letter and digit that follows. A code of ten
/// digits is its own marker.
pub(crate) fn marker(value: &str) -> String {
    if is_digits(value) {
        assert_eq!(value.len(), 10);
        return value.to_string();
    }
    let value = value.to_ascii_uppercase();
    let start = value.find("QZ").expect("every value has a marker");
    let marker = value[start..].chars();
    marker.take_while(char::is_ascii_alphanumeric).collect()
}

/// Every text that is searched for `value`. A sender without an at sign that is the domain of the
/// condition, and an empty body, have no marker and hide nothing.
pub(crate) fn searched(value: &str) -> Vec<String> {
    if BARE.contains(&value) {
        return Vec::new();
    }
    windows(&marker(value))
}

fn is_digits(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit())
}

/// What is searched for: each six bytes in a row of a marker, or a shorter one as a whole. Six digits
/// can stand in a digest by chance, so digits are searched as a whole as well.
pub(crate) fn windows(marker: &str) -> Vec<String> {
    if is_digits(marker) {
        return vec![marker.to_string()];
    }
    let bytes = marker.as_bytes().windows(marker.len().min(6));
    bytes
        .map(|window| String::from_utf8(window.to_vec()).unwrap())
        .collect()
}

/// Every searched text that the table hides from `session` in the case `id`.
fn hidden(messages: &Messages, id: &str, session: &str) -> BTreeSet<String> {
    let case = case(id);
    let sees = suite().table.sessions.0[session].sees.as_ref();
    let mut hidden = BTreeSet::new();
    let stored = messages.worlds[&case.world].iter();
    for (mailbox, message) in stored.chain(&messages.arrivals[id]) {
        // A message without any part that the session may see is hidden as a whole, whatever the
        // case states.
        let sees = sees.filter(|sees| {
            let mut values = message.values().into_iter();
            let has_part =
                values.any(|(part, _)| part.is_some_and(|part| sees.parts.contains(&part)));
            has_part && sees.mailbox == *mailbox && !case.unseen.contains(&message.id)
        });
        if sees.is_none() {
            hidden.insert(message.id.to_ascii_uppercase());
        }
        for (part, value) in message.values() {
            let is_seen =
                part.is_some_and(|part| sees.is_some_and(|sees| sees.parts.contains(&part)));
            if !is_seen {
                hidden.extend(searched(value));
            }
        }
    }
    hidden
}

/// Everything that `sent` says, in capitals, with its cursor also decoded.
fn said(sent: &Sent) -> String {
    let cursor = sent.cursor.as_deref().unwrap_or_default().as_bytes();
    let decoded = cursor.chunks(2).map(|pair| {
        let pair = std::str::from_utf8(pair).unwrap();
        u8::from_str_radix(pair, 16).unwrap()
    });
    let decoded: Vec<_> = decoded.collect();
    let decoded = String::from_utf8_lossy(&decoded);
    format!("{}\n{decoded}", sent.written).to_ascii_uppercase()
}

/// Whether `said` holds any of `texts`.
fn holds(said: &[u8], texts: &BTreeSet<String>) -> bool {
    let lengths: BTreeSet<_> = texts.iter().map(String::len).collect();
    let texts: HashSet<_> = texts.iter().map(String::as_bytes).collect();
    let mut lengths = lengths.into_iter();
    lengths.any(|length| said.windows(length).any(|window| texts.contains(window)))
}

fn shows_nothing_hidden(messages: &Messages, run: &Run) {
    for (number, step) in run.steps.iter().enumerate() {
        for sent in &step.sent {
            let hidden = hidden(messages, &run.case, &sent.session);
            let shows = holds(said(sent).as_bytes(), &hidden);
            assert!(!shows, "{} on {}, step {number}", run.case, run.adapter);
        }
    }
}

#[test]
fn no_case_shows_a_hidden_value() {
    let messages = messages();
    let every = messages
        .worlds
        .values()
        .chain(messages.arrivals.values())
        .flatten();
    let values = every.flat_map(|(_, message)| message.values());
    let every: BTreeSet<_> = values.flat_map(|(_, value)| searched(value)).collect();
    assert!(every.len() > 1_000);
    // A digest in a ledger can hold six such characters by chance.
    let is_hex = |text: &&String| text.len() == 6 && text.bytes().all(|b| b.is_ascii_hexdigit());
    assert_eq!(every.iter().find(is_hex), None, "a digest can hold it");
    let mut files = 0;
    for run in suite().table.cases.iter().flat_map(|case| both(&case.id)) {
        shows_nothing_hidden(&messages, run);
        for file in fs::read_dir(run.ledger_dir.path()).unwrap() {
            let bytes = fs::read(file.unwrap().path()).unwrap();
            let stored = bytes.to_ascii_uppercase();
            assert!(stored.starts_with(b"SQLITE FORMAT"), "{}", run.case);
            assert!(!holds(&stored, &every), "the ledger of {}", run.case);
            files += 1;
        }
    }
    assert!(files >= 2 * suite().table.cases.len());
    let file = both("read.code")[0].ledger_dir.path().join("ledger.sqlite");
    let action = BTreeSet::from(["mail.code.read".to_string()]);
    assert!(
        holds(&fs::read(file).unwrap(), &action),
        "a text in the ledger is found"
    );
    // The same search finds what a caller may see: a served code, and the row that a cursor names.
    let codes = both("read.code");
    let served = messages.worlds["first"]
        .iter()
        .find(|(_, message)| !case("read.code").unseen.contains(&message.id));
    let served = served.unwrap().1.code.as_deref().unwrap();
    for run in codes {
        let said = said(&run.steps[0].sent[0]);
        assert!(windows(&marker(served))
            .iter()
            .all(|text| said.contains(text)));
    }
    let page = &both("list.pages")[0].steps[0].sent[0];
    let last = page
        .body
        .rsplit_once(r#""ref":""#)
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    // A decoded cursor can hold any byte, also one that ends a line.
    let said = said(page);
    let decoded = &said[page.written.len()..];
    assert!(decoded.contains(&last.to_ascii_uppercase()));
}

#[test]
fn paired_worlds_give_equal_bytes_and_no_marker() {
    let messages = messages();
    for (group, replies) in [("reads", 10), ("lists", 8), ("waits", 4)] {
        let [a, b] = ["a", "b"].map(|world| both(&format!("paired.{group}.{world}")));
        for (a, b) in a.iter().zip(b) {
            shows_nothing_hidden(&messages, a);
            shows_nothing_hidden(&messages, b);
            assert_eq!(a.steps.len(), b.steps.len());
            let mut sent = 0;
            for (a, b) in a.steps.iter().zip(&b.steps) {
                let written = |sent: &[Sent]| -> Vec<_> {
                    sent.iter()
                        .map(|sent| (sent.to.clone(), sent.written.clone()))
                        .collect()
                };
                assert_eq!(written(&a.sent), written(&b.sent), "paired.{group}");
                sent += a.sent.len();
            }
            assert_eq!(sent, replies, "paired.{group}");
        }
    }
    // The two worlds show the same rows and differ in everything else.
    let counts = ["paired-a", "paired-b"].map(|world| messages.worlds[world].len());
    assert_eq!(counts, [6, 11]);
}

#[test]
fn a_code_reader_cannot_tell_no_code_from_no_message() {
    for run in both("code.none") {
        // The first read is of a message that does not exist.
        let unknown = &run.steps[0];
        let (first, code, reason, charged) = told(&unknown.receipts[0]);
        assert_eq!(
            (code, &*reason, charged),
            (Some("PreGate"), "resource_unavailable", 0)
        );
        assert_eq!(unknown.sent[0].body, REFUSED);
        for step in &run.steps[1..6] {
            assert_eq!(step.sent[0].body, unknown.sent[0].body);
            assert_eq!((step.receipts.len(), &step.opened), (1, &unknown.opened));
            let (receipt, code, reason, charged) = told(&step.receipts[0]);
            let same = (Some("PreGate"), "resource_unavailable", 0);
            assert_eq!((code, &*reason, charged), same);
            assert_eq!(receipt.evidence(), first.evidence());
            assert_eq!(receipt.chain_ids(), first.chain_ids());
        }
        // A stored link and a stretch of text come out on no path: a read, a list, a search for
        // their own words, and a subscription that both arrive at.
        let texts: Vec<_> = run
            .steps
            .iter()
            .flat_map(|step| &step.sent)
            .map(said)
            .collect();
        assert!(texts
            .iter()
            .all(|text| !text.contains("SIGNIN") && !text.contains("YOUR WORD")));
        let searches = &run.steps[7..9];
        assert!(searches
            .iter()
            .all(|step| step.sent[0].body == r#"{"rows":[]}"#));
        let arrivals = &run.steps[10..13];
        assert!(arrivals
            .iter()
            .all(|step| step.sent.is_empty() && step.receipts.is_empty()));
        assert_eq!(run.steps[13].sent.len(), 1);
    }
    for run in both("code.bounds") {
        let served = |step: usize| {
            let body = &run.steps[step].sent[0].body;
            let code = body.split_once(r#""code":""#);
            code.map(|(_, code)| code.trim_end_matches(r#""}"#).len())
        };
        assert_eq!([served(0), served(1)], [Some(4), Some(12)]);
        assert_eq!([served(2), served(3)], [None, None]);
    }
}

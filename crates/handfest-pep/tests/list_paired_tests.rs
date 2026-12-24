//! Two collections that differ only in rows that the caller may not see give the same answers,
//! charges and counters, whatever those rows are and wherever they stand (HF-204).
//!
//! The clock does not move on its own, so paired calls read the same times at every step. How long a
//! call takes, and so what ages meanwhile, is outside what is compared here.

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared server"
)]
#[path = "common/list_gate.rs"]
mod list_gate;

use handfest_core::ast::Scalar;
use handfest_core::gate::{ListPage, ListRefusal};
use handfest_core::receipt::{EvidenceState, ReceiptV2};
use handfest_pep::{ListOutcome, ListRequest};
use list_gate::{dec, list, policy_text, search, Mail, Said, Server, ALL, CODE, DATE, NOW, SEARCH};

/// The rows that the caller may see. Two of them share an order value.
fn visible() -> Vec<Mail> {
    let mails = [("b", "2"), ("d", "4"), ("c", "4"), ("f", "6")];
    mails.map(|(name, date)| Mail::new(name, date)).into()
}

/// One row for every way to be hidden that equal clock readings allow, before, between and after the
/// visible ones. Each of them matches the term.
fn hidden() -> Vec<Mail> {
    let mut rows = Vec::new();
    for date in ["1", "4", "9"] {
        let mail = |name: &str| Mail::new(&format!("{name}-{date}"), date);
        let label = Said::Value(Scalar::Str("news".into()));
        rows.extend([SEARCH, CODE, DATE].map(|action| {
            let mail = mail(&format!("withheld-{action}"));
            mail.withheld(&[action])
        }));
        rows.extend([
            mail("label").says(None, "message.label", label),
            mail("missing").lacks(None, "message.released"),
            mail("unknown").says(Some(DATE), "message.released", Said::Unknown),
            mail("failed").fails(Some(SEARCH)),
            mail("conflict").conflicts("message.label"),
            Mail {
                read_at: NOW - 300,
                ..mail("stale")
            },
            mail("negative").says(None, "message.cost", Said::Value(dec("-5.0"))),
            mail("differs").says(Some(CODE), "message.cost", Said::Value(dec("9.0"))),
            mail("unreadable").without("code"),
            mail("long").value("code", &"code".repeat(16_385)),
            mail("grant").at(&format!("box/out/code-{date}")),
            mail("policy").at(&format!("box/in/secret/code-{date}")),
            mail("id").at(&format!("out/code-{date}")),
        ]);
        // Two rows of one new ID, and a hidden row with the ID of a visible one.
        rows.extend([mail("twice"), mail("twice")]);
        rows.push(Mail::new("c", date).withheld(&[CODE]));
    }
    rows.push(Mail::new("order", &"0".repeat(257)));
    rows
}

/// What a caller and the ledger's owner see of one call beside the digest.
#[derive(Debug, PartialEq)]
struct Seen {
    answer: Result<ListPage, ListRefusal>,
    charges: String,
    members: (String, i64, Vec<String>),
}

fn seen(outcome: ListOutcome) -> (Seen, ReceiptV2) {
    let (answer, receipt) = match outcome {
        ListOutcome::Permitted { page, record } => (Ok(page), record.receipt),
        ListOutcome::Refused { refusal, record } => (Err(refusal), record.receipt),
    };
    let ids = receipt.chain_ids().iter().map(ToString::to_string);
    let verdict = format!("{:?} {}", receipt.verdict(), receipt.action());
    let members = (verdict, receipt.timestamp(), ids.collect());
    let charges = format!("{:?}", receipt.charges());
    (
        Seen {
            answer,
            charges,
            members,
        },
        receipt,
    )
}

/// Follows every cursor to the end or to a refusal.
fn traverse(server: &Server, request: &ListRequest) -> Vec<(Seen, ReceiptV2)> {
    let mut request = request.clone();
    let mut calls = Vec::new();
    loop {
        assert!(calls.len() < 10, "a page was returned again");
        let call = seen(server.ask(&request).unwrap());
        request.cursor = call
            .0
            .answer
            .as_ref()
            .ok()
            .and_then(|page| page.next.clone());
        calls.push(call);
        if request.cursor.is_none() {
            return calls;
        }
    }
}

/// The frame of a receipt without the three members that a hidden row may change.
fn frame(receipt: &ReceiptV2) -> Vec<u8> {
    let mut frame = receipt.encode();
    frame.truncate(frame.len() - 32);
    let mut cut = |bytes: &[u8; 32]| {
        let at = frame.windows(32).position(|part| part == bytes).unwrap();
        frame.drain(at..at + 32);
    };
    if let EvidenceState::Evaluated(digest) = receipt.evidence() {
        cut(digest.as_bytes());
    }
    if let Some(previous) = receipt.prev_receipt_hash() {
        cut(previous.as_bytes());
    }
    frame
}

/// Every counter in the ledger file, by grant, as the next decision reads them.
fn counters(server: &Server) -> String {
    let (_, record) = match server.ask(&list(&["code"])).unwrap() {
        ListOutcome::Permitted { page, record } => (page.rows.len(), record),
        ListOutcome::Refused { record, .. } => (0, record),
    };
    format!("{:?}", record.usage)
}

fn server(terms: &str, mails: Vec<Mail>) -> Server {
    let root = format!("{ALL}\n{terms}");
    let child = format!("ALLOW mail.*\nON folder \"box/*\", message \"box/in/*\"\n{terms}");
    let mut server = Server::new([&root, &child], mails);
    let other = policy_text(9, "box/in/secret/*");
    let secret = &other[other.rfind("{\"resource_kind\"").unwrap()..other.len() - 2];
    let rules = format!("\"rules\": [{secret}, ");
    server.policy = server.policy.replacen("\"rules\": [", &rules, 1);
    server
}

const CONDITIONS: &str = "WHERE message.released == true\n  AND message.label == \"signin\"";

/// A term and a page size.
type Asked = (Option<&'static str>, u32);

/// Four rows are visible, so a page of four has a cursor only if a hidden row counts.
const EVERY_CALL: [Asked; 7] = [
    (None, 1),
    (None, 3),
    (None, 4),
    (None, 100),
    (Some("code"), 1),
    (Some("code"), 3),
    (Some("code-c"), 1),
];

#[track_caller]
fn same_answers(terms: &str, with: &[Mail], calls: &[Asked]) {
    for (term, limit) in calls.iter().copied() {
        let mut request = term.map_or_else(|| list(&["code"]), |term| search(term, &["code"]));
        request.limit = limit;
        let plain = server(terms, visible());
        let mut mails = visible();
        for (at, mail) in with.iter().enumerate() {
            // Among the visible rows and not only behind them.
            mails.insert(at % (mails.len() + 1), mail.clone());
        }
        let crowded = server(terms, mails);
        let (one, two) = (traverse(&plain, &request), traverse(&crowded, &request));
        assert_eq!(one.len(), two.len(), "{term:?} {limit}");
        for ((one, first), (two, second)) in one.iter().zip(&two) {
            assert_eq!(one, two, "{term:?} {limit}");
            assert_eq!(frame(first), frame(second), "{term:?} {limit}");
            let digests = matches!(first.evidence(), EvidenceState::Evaluated(_));
            assert!(digests && first.evidence() != second.evidence() || with.is_empty());
        }
        assert_eq!(counters(&plain), counters(&crowded), "{term:?} {limit}");
    }
}

#[test]
fn hidden_rows_of_every_kind_change_no_answer_charge_or_counter() {
    let sums =
        "LIMIT 900 calls\n  AND 900.0 USD sum(message.cost)\n  AND 900.0 rows sum(message.count)";
    let terms = format!("{CONDITIONS}\n{sums}");
    same_answers(&terms, &[], &EVERY_CALL);
    same_answers(&terms, &hidden(), &EVERY_CALL);
    // Each kind alone, so that none hides behind another.
    let alone = [(Some("code"), 3)];
    for mail in hidden() {
        if mail.name().starts_with("twice") {
            same_answers(&terms, &[mail.clone(), mail], &alone);
        } else {
            same_answers(&terms, &[mail], &alone);
        }
    }
}

#[test]
fn hidden_rows_do_not_change_what_a_limit_refuses() {
    // Each sums the cost, for which some of the rows are hidden.
    for limit in [
        "LIMIT 2 calls\n  AND 900.0 USD sum(message.cost)",
        "LIMIT 4.5 USD sum(message.cost)",
        "LIMIT 900.0 USD sum(message.cost)\n  AND 3.0 rows sum(message.count)",
    ] {
        same_answers(&format!("{CONDITIONS}\n{limit}"), &hidden(), &EVERY_CALL);
    }
}

#[test]
fn rows_that_a_condition_on_the_row_count_hides_change_nothing() {
    let terms = "WHERE message.count == 1.0\nLIMIT 900.0 rows sum(message.count)";
    let mail = |name: &str, date: &str| Mail::new(name, date);
    let five = || Said::Value(dec("5.0"));
    let rows = [
        mail("five", "1").says(None, "message.count", five()),
        mail("five-date", "4").says(Some(DATE), "message.count", five()),
        mail("five-list", "9").says(Some(SEARCH), "message.count", five()),
        mail("unknown", "4").says(Some(CODE), "message.count", Said::Unknown),
        mail("nothing", "9").lacks(None, "message.count"),
        mail("failed", "1").fails(Some(CODE)),
    ];
    same_answers(terms, &rows, &EVERY_CALL);
}

#[test]
fn hidden_rows_up_to_the_bound_change_nothing() {
    let rows: Vec<_> = (0..996)
        .map(|at| Mail::new(&format!("h{at}"), &format!("{}", at % 10)).withheld(&[DATE]))
        .collect();
    let request = ListRequest {
        limit: 3,
        ..search("code", &["code"])
    };
    let plain = server(CONDITIONS, visible());
    let crowded = server(CONDITIONS, [visible(), rows].concat());
    let answers = [&plain, &crowded].map(|server| {
        let calls = traverse(server, &request);
        calls.into_iter().map(|(seen, _)| seen).collect::<Vec<_>>()
    });
    assert_eq!(answers[0], answers[1]);
}

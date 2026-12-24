//! The example server that lists: what a narrowed grant shows of its mailbox (HF-204).

use handfest_core::ast::KeyId;
use handfest_core::gate::{CursorKey, ListPage, RowCause};
use handfest_core::receipt::EvidenceBlinding;
use handfest_ledger::SqliteLedger;
use handfest_pep::{FixedClock, ListRequest};

#[path = "../examples/list_server/server.rs"]
mod server;

use server::{mailbox, message, reader_session, request, Message, Reply, Server, Session};

const NOW: i64 = 1_795_600_000;

/// A server on a ledger of its own, with the caller's session.
struct Site {
    dir: tempfile::TempDir,
    server: Server<FixedClock>,
    session: Session,
}

impl Site {
    fn new(messages: Vec<Message>, rows: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sqlite");
        let cursor_key = CursorKey::new([2; 32]);
        Self {
            server: Server::new(&path, FixedClock::new(NOW), messages, cursor_key).unwrap(),
            session: reader_session(rows).unwrap(),
            dir,
        }
    }

    fn ask(&mut self, request: &ListRequest) -> Reply {
        let secret = EvidenceBlinding::new([1; 32]);
        self.server.handle(&self.session, request, secret).unwrap()
    }

    #[track_caller]
    fn page(&mut self, request: &ListRequest) -> ListPage {
        match self.ask(request) {
            Reply::Page(page) => page,
            Reply::Refused(reason) => panic!("{reason}"),
        }
    }

    /// How many decisions the ledger holds, after it verified all of them.
    fn recorded(&self) -> usize {
        let path = self.dir.path().join("ledger.sqlite");
        let ledger = SqliteLedger::open_read_only(&path).unwrap();
        ledger.verify_integrity().unwrap();
        ledger.list_receipts().unwrap().len()
    }
}

fn codes(page: &ListPage) -> Vec<&str> {
    let rows = page.rows.iter();
    rows.map(|row| {
        assert_eq!(row.fields.len(), 1);
        assert_eq!(row.fields[0].0, "code");
        row.fields[0].1.as_str()
    })
    .collect()
}

#[test]
fn the_child_lists_the_codes_of_signin_messages_newest_first_and_in_pages() {
    let mut site = Site::new(mailbox(), 10);
    let mut next = request(&["code"], 2);
    let first = site.page(&next);
    assert_eq!(codes(&first), ["118204", "760931"]);
    next.cursor = first.next;
    let last = site.page(&next);
    assert_eq!((codes(&last), &last.next), (vec!["493027"], &None));
    // The operator's record says why the other two are missing.
    let (_, record) = &site.server.records[0];
    let causes = record.left_out.iter().map(|row| &row.cause);
    let causes: Vec<_> = causes.collect();
    assert_eq!(causes.len(), 2);
    assert!(causes
        .iter()
        .all(|cause| matches!(cause, RowCause::Condition { .. })));

    let mut search = request(&["code"], 2);
    search.term = Some("4930".into());
    assert_eq!(codes(&site.page(&search)), ["493027"]);
    search.term = Some("555".into());
    assert_eq!(site.page(&search).rows, []);
    assert_eq!(site.recorded(), 4);
}

#[test]
fn a_request_for_bodies_is_refused_before_the_mailbox_is_opened() {
    let mut site = Site::new(mailbox(), 10);
    for fields in [&["body"][..], &["code", "headers"]] {
        let refused = Reply::Refused("profile_action_not_allowed".into());
        assert_eq!(site.ask(&request(fields, 2)), refused);
    }
    site.session.grants[1].signature_hex = site.session.grants[0].signature_hex.clone();
    let refused = Reply::Refused("chain_unverified".into());
    assert_eq!(site.ask(&request(&["code"], 2)), refused);
    assert_eq!(site.server.opened(), 0);
    assert_eq!(site.recorded(), 3);
}

#[test]
fn the_wider_grant_of_the_assistant_shows_headers_and_bodies_of_every_message() {
    let mut site = Site::new(mailbox(), 10);
    site.session.caller.actor_key = KeyId::parse(&site.session.grants[1].signer_key).unwrap();
    site.session.grants.truncate(1);
    let page = site.page(&request(&["headers", "body"], 100));
    let mut messages = mailbox();
    messages.sort_by(|one, two| two.date.cmp(&one.date));
    let shown = page.rows.iter().map(|row| (&row.id, &row.fields));
    let expected = messages.into_iter().map(|row| {
        let fields = vec![("headers".into(), row.headers), ("body".into(), row.body)];
        (row.id, fields)
    });
    let expected: Vec<(String, Vec<(String, String)>)> = expected.collect();
    assert!(shown.eq(expected.iter().map(|(id, fields)| (id, fields))));
    assert_eq!(expected.len(), 5);
}

#[test]
fn a_limit_on_rows_counts_the_messages_that_were_returned() {
    let mut site = Site::new(mailbox(), 4);
    assert_eq!(site.page(&request(&["code"], 100)).rows.len(), 3);
    assert!(matches!(
        site.ask(&request(&["code"], 2)),
        Reply::Refused(_)
    ));
    assert_eq!(site.page(&request(&["code"], 1)).rows.len(), 1);
}

#[test]
fn mailboxes_that_differ_in_hidden_messages_give_the_same_pages() {
    let hidden = [
        ("0001", "bank", "2026-11-25T23:59:59Z"),
        ("0002", "news", "2026-11-24T17:15:00Z"),
        ("0003", "bank", "2020-01-01T00:00:00Z"),
    ];
    let mut crowded = mailbox();
    crowded.extend(hidden.map(|(name, label, date)| message(name, label, date, "493027")));
    let plain = mailbox().into_iter().filter(|row| row.label == "signin");
    let [one, two] = [plain.collect(), crowded].map(|messages: Vec<Message>| {
        let mut site = Site::new(messages, 10);
        let mut next = request(&["code"], 1);
        next.term = Some("0".into());
        let mut pages = Vec::new();
        while pages.len() < 5 {
            let page = site.page(&next);
            next.cursor.clone_from(&page.next);
            pages.push(page);
            if next.cursor.is_none() {
                break;
            }
        }
        pages
    });
    assert_eq!(one, two);
    assert_eq!(one.len(), 3);
}

#[test]
fn the_example_names_no_socket() {
    let sources = [
        include_str!("../examples/list_server/main.rs"),
        include_str!("../examples/list_server/server.rs"),
    ];
    for source in sources {
        for name in ["::net", "Tcp", "Udp", "Unix", "Socket", "Listener"] {
            assert!(!source.contains(name), "{name}");
        }
    }
}

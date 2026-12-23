//! The example server: what a narrowed grant reads, and that its two adapters decide alike (HF-203).

use handfest_core::ast::MandateId;
use handfest_core::receipt::{EvidenceBlinding, VerdictV2};
use handfest_core::revocation::RevocationTarget;
use handfest_ledger::RecordedDecision;
use handfest_pep::{verify_profiled_mandate_chain, FixedClock, PepError};
use serde_json::{json, Value};

#[path = "../examples/resource_server/mcp.rs"]
mod mcp;
#[path = "../examples/resource_server/rest.rs"]
mod rest;
#[path = "../examples/resource_server/server.rs"]
mod server;
#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/resource_gate.rs"]
mod support;

use server::{mailbox, reader_session, Server, Session, READ_BODY, READ_CODE, READ_HEADERS};
use support::{key, tenant, Site, BLINDING, END, NOW, START};

/// What one request did: whether it failed, the text shown, how many messages were opened, and what
/// the ledger holds.
struct Outcome {
    failed: bool,
    text: String,
    opened: u32,
    recorded: Vec<RecordedDecision>,
}

/// One request that both adapters can express, in a session that the fixture states.
struct Case {
    session: Session,
    /// Folder and name of the message, and the action that reads one part of it.
    message: [&'static str; 2],
    action: &'static str,
    now: i64,
    revoked: Option<RevocationTarget>,
    /// The same request again before the one that counts.
    earlier: usize,
}

impl Case {
    fn read(message: [&'static str; 2], action: &'static str) -> Self {
        Self {
            session: reader_session(READ_CODE).unwrap(),
            message,
            action,
            now: NOW,
            revoked: None,
            earlier: 0,
        }
    }

    fn code(name: &'static str) -> Self {
        Self::read(["inbox", name], READ_CODE)
    }

    fn changed(change: impl FnOnce(&mut Self)) -> Self {
        let mut case = Self::code("1");
        change(&mut case);
        case
    }

    /// Sends the request through one adapter, on a ledger of its own.
    fn run(&self, send: impl Fn(&mut Server<FixedClock>) -> (bool, String)) -> Outcome {
        let site = Site::new();
        if let Some(target) = &self.revoked {
            site.revoke(0x51, target.clone());
        }
        let clock = FixedClock::new(self.now);
        let mut server = Server::new(&site.path, clock, mailbox()).unwrap();
        for _ in 0..self.earlier {
            send(&mut server);
        }
        let before = server.opened();
        let (failed, text) = send(&mut server);
        let ledger = site.open();
        let recorded = ledger.list_receipts().unwrap();
        // The audit requires that every counter is the sum of the recorded charges.
        assert_eq!(ledger.verify_integrity().unwrap(), recorded.len());
        Outcome {
            failed,
            text,
            opened: server.opened() - before,
            recorded,
        }
    }

    fn rest(&self) -> Outcome {
        let part = match self.action {
            READ_CODE => "code",
            READ_HEADERS => "headers",
            READ_BODY => "body",
            other => panic!("no path reads {other}"),
        };
        let [folder, name] = self.message;
        let line = format!("GET /mailboxes/pilot/folders/{folder}/messages/{name}/{part}");
        self.run(|server| {
            let blinding = EvidenceBlinding::new(BLINDING);
            let (status, body) = rest::serve(server, &self.session, &line, blinding);
            (status != 200, body)
        })
    }

    fn mcp(&self) -> Outcome {
        let [folder, message] = self.message;
        let arguments = json!({ "mailbox": "pilot", "folder": folder, "message": message });
        let request = tool_call(self.action, &arguments);
        self.run(|server| {
            let blinding = EvidenceBlinding::new(BLINDING);
            let result = mcp::serve(server, &self.session, &request, blinding);
            let text = result["content"][0]["text"].as_str().unwrap();
            (result["isError"] == true, text.to_string())
        })
    }
}

fn tool_call(name: &str, arguments: &Value) -> Value {
    json!({ "method": "tools/call", "params": { "name": name, "arguments": arguments } })
}

/// The last decision with its code, or none for a permit.
fn last(outcome: &Outcome) -> (&RecordedDecision, Option<u8>) {
    let last = outcome.recorded.last().unwrap();
    let code = match last.receipt().as_v2().unwrap().verdict() {
        VerdictV2::Permit => None,
        VerdictV2::Deny(code) => Some(code.as_u8()),
    };
    (last, code)
}

#[test]
fn a_child_that_may_read_a_code_reads_nothing_else() {
    let code = Case::code("1").rest();
    assert_eq!((code.failed, code.text.as_str()), (false, "493027"));
    assert_eq!(code.opened, 1);
    for (message, action, byte) in [
        (["inbox", "1"], READ_HEADERS, 14),
        (["inbox", "1"], READ_BODY, 14),
        (["archive", "1"], READ_CODE, 15),
    ] {
        let found = Case::read(message, action).rest();
        assert_eq!((found.failed, found.text.as_str()), (true, "refused"));
        assert_eq!(found.opened, 0, "{action}");
        assert_eq!(last(&found).1, Some(byte), "{action}");
        assert_eq!(found.recorded.len(), 1);
    }
}

#[test]
fn a_child_widened_from_code_to_body_is_refused_and_recorded() {
    let session = reader_session(READ_BODY).unwrap();
    // The loader that judges the structure would have left nothing to record.
    let loaded = verify_profiled_mandate_chain(&session.grants);
    assert!(matches!(loaded, Err(PepError::ChainStructure(_))));
    let ids = session
        .grants
        .iter()
        .map(|grant| MandateId::sha256(grant.canonical_words.as_bytes()));
    let ids: Vec<_> = ids.collect();
    let mut case = Case::read(["inbox", "1"], READ_BODY);
    case.session = session;
    let found = case.rest();
    assert_eq!((found.failed, found.text.as_str()), (true, "refused"));
    assert_eq!(found.opened, 0);
    let (decision, byte) = last(&found);
    assert_eq!(decision.reason(), Some("attenuation_failed"));
    assert_eq!(byte, Some(1));
    assert_eq!(decision.receipt().chain_ids(), ids);
}

/// A name, the request, the text shown, how many messages were opened, and the code of a refusal.
type Row = (&'static str, Case, &'static str, u32, Option<u8>);

/// What the session, the clock, the ledger or the request decides before a message is opened.
fn early_cases() -> Vec<Row> {
    let refused = |name, byte, case| (name, case, "refused", 0, Some(byte));
    let session = |change: fn(&mut Session)| Case::changed(|case| change(&mut case.session));
    let root = &reader_session(READ_CODE).unwrap().grants[0];
    let root = RevocationTarget::Mandate(MandateId::sha256(root.canonical_words.as_bytes()));
    vec![
        refused(
            "another tenant",
            1,
            session(|session| session.caller.tenant = Some(tenant("other"))),
        ),
        refused(
            "forged envelope",
            1,
            session(|session| {
                session.grants[1].signature_hex = session.grants[0].signature_hex.clone();
            }),
        ),
        refused(
            "reversed chain",
            1,
            session(|session| session.grants.reverse()),
        ),
        refused(
            "widened child",
            1,
            session(|session| *session = reader_session(READ_BODY).unwrap()),
        ),
        refused("expired grant", 6, Case::changed(|case| case.now = END)),
        refused(
            "another actor",
            8,
            session(|session| session.caller.actor_key = key(9).key_id()),
        ),
        refused(
            "revoked root",
            9,
            Case::changed(|case| case.revoked = Some(root)),
        ),
        refused("malformed name", 13, Case::code("a\nb")),
        refused(
            "part of the root alone",
            14,
            Case::read(["inbox", "1"], READ_HEADERS),
        ),
        refused(
            "folder of the root alone",
            15,
            Case::read(["archive", "1"], READ_CODE),
        ),
        refused("another owner", 29, session(foreign_root)),
    ]
}

/// The owner of another server grants the reader what ours granted its assistant.
fn foreign_root(session: &mut Session) {
    let id = |seed| key(seed).key_id().to_string();
    let words = session.grants[0]
        .canonical_words
        .replace(&id(0x52), &id(0x53))
        .replace(&id(0x51), &id(0x61));
    let grant = key(0x61).sign_mandate(&words, "local-ed25519", START, END);
    session.grants = vec![grant.unwrap()];
}

/// What the message itself, or the calls before, decide.
fn late_cases() -> Vec<Row> {
    let refused = |name, byte, opened, case| (name, case, "refused", opened, Some(byte));
    let unrelated = RevocationTarget::Mandate(MandateId::sha256(b"the grant of someone else"));
    vec![
        ("permitted", Case::code("1"), "493027", 1, None),
        (
            "unrelated grant revoked",
            Case::changed(|case| case.revoked = Some(unrelated)),
            "493027",
            1,
            None,
        ),
        ("no such part", Case::code("2"), "no such part", 1, None),
        refused("no such message", 1, 0, Case::code("9")),
        refused("another sender", 19, 1, Case::code("3")),
        refused("too large", 19, 1, Case::code("4")),
        refused("second call", 21, 1, Case::changed(|case| case.earlier = 1)),
    ]
}

#[test]
fn both_adapters_decide_record_charge_and_answer_alike() {
    let mut rows = early_cases();
    rows.extend(late_cases());
    for (name, case, text, opened, code) in rows {
        let (rest, mcp) = (case.rest(), case.mcp());
        assert_eq!((rest.text.as_str(), rest.opened), (text, opened), "{name}");
        assert_eq!(last(&rest).1, code, "{name}");
        let succeeded = code.is_none() && text != "no such part";
        assert_eq!(rest.failed, !succeeded, "{name}");

        assert_eq!((mcp.failed, &mcp.text), (rest.failed, &rest.text), "{name}");
        assert_eq!(mcp.opened, rest.opened, "{name}");
        // A receipt holds the verdict and the charges, and its bytes are equal.
        assert_eq!(rest.recorded.len(), case.earlier + 1, "{name}");
        assert_eq!(mcp.recorded.len(), rest.recorded.len(), "{name}");
        for (one, other) in rest.recorded.iter().zip(&mcp.recorded) {
            let bytes = |found: &RecordedDecision| found.receipt().as_v2().unwrap().encode();
            assert_eq!(bytes(one), bytes(other), "{name}");
            assert_eq!(one.reason(), other.reason(), "{name}");
        }
    }
}

/// An adapter that cannot frame a request asks the server nothing.
#[test]
fn a_request_that_states_a_caller_or_names_no_message_is_not_decided() {
    let session = reader_session(READ_CODE).unwrap();
    let site = Site::new();
    let mut server = Server::new(&site.path, FixedClock::new(NOW), mailbox()).unwrap();
    let blinding = EvidenceBlinding::new(BLINDING);
    for line in [
        "POST /mailboxes/pilot/folders/inbox/messages/1/code",
        "GET /mailboxes/pilot/folders/inbox/messages/1",
        "GET /mailboxes/pilot/folders/inbox/messages/1/raw",
    ] {
        let found = rest::serve(&mut server, &session, line, blinding);
        assert_eq!(found, (400, "bad request".to_string()), "{line}");
    }
    let names = json!({ "mailbox": "pilot", "folder": "inbox", "message": "1" });
    let stating = |key: &str| {
        let mut names = names.clone();
        names[key] = json!("claimed");
        tool_call(READ_CODE, &names)
    };
    let refused = json!({
        "content": [{ "type": "text", "text": "bad request" }],
        "isError": true,
    });
    for request in [
        json!({ "method": "tools/list" }),
        tool_call("mail.raw.read", &names),
        tool_call(READ_CODE, &json!({ "mailbox": "pilot" })),
        stating("actor_key"),
        stating("tenant"),
        stating("message.size"),
    ] {
        let found = mcp::serve(&mut server, &session, &request, blinding);
        assert_eq!(found, refused, "{request}");
    }
    assert_eq!(server.opened(), 0);
    assert!(site.open().list_receipts().unwrap().is_empty());
}

/// A ledger that fails gives no data, and the adapters do not say why.
#[test]
fn an_error_of_the_ledger_is_shown_without_its_cause() {
    let mut case = Case::changed(|case| case.now = i64::MAX);
    case.session.caller.tenant = None;
    let site = Site::new();
    let mut server = Server::new(&site.path, FixedClock::new(case.now), mailbox()).unwrap();
    let blinding = EvidenceBlinding::new(BLINDING);
    let line = "GET /mailboxes/pilot/folders/inbox/messages/1/code";
    let found = rest::serve(&mut server, &case.session, line, blinding);
    assert_eq!(found, (503, "unavailable".to_string()));
    let names = json!({ "mailbox": "pilot", "folder": "inbox", "message": "1" });
    let request = tool_call(READ_CODE, &names);
    let found = mcp::serve(&mut server, &case.session, &request, blinding);
    assert_eq!(found["content"][0]["text"], "unavailable");
    assert_eq!(found["isError"], true);
    assert_eq!(server.opened(), 0);
}

#[test]
fn the_example_names_no_socket() {
    let sources = [
        include_str!("../examples/resource_server/main.rs"),
        include_str!("../examples/resource_server/mcp.rs"),
        include_str!("../examples/resource_server/rest.rs"),
        include_str!("../examples/resource_server/server.rs"),
    ];
    for source in sources {
        for name in ["::net", "Tcp", "Udp", "Unix", "Socket", "Listener"] {
            assert!(!source.contains(name), "{name}");
        }
    }
}

//! An adapter turns text into a closed operation and back, and decides nothing.

use std::fs;

use crate::client::{Client, McpClient, RestClient};
use crate::closed::{Adapter, Channel, Operation, Part, Reply};
use crate::mcp::{Mcp, RequestId};
use crate::rest::{Request, Response, Rest};
use crate::runner::{agree, run, RunError, Trace};
use crate::server::Answer;
use crate::{case, code_reader, direct, receipts, replay, suite, told};

const EXAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/mail_conformance/");
const TESTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/mail_conformance/");

/// Every path in `source` that leads out of the closed types and the JSON reader, and every item
/// that could bring in more.
fn foreign(source: &str) -> Vec<&str> {
    let code = source.lines().map(str::trim_start);
    let code: Vec<_> = code.filter(|line| !line.starts_with("//")).collect();
    let words = code
        .iter()
        .flat_map(|line| line.split(|c: char| !(c.is_alphanumeric() || "_:".contains(c))));
    let paths = words.filter(|word| {
        let head = word.split_once("::").map(|(head, _)| head);
        match head {
            Some("crate") => !word.starts_with("crate::closed::"),
            Some("serde" | "serde_json") | None => false,
            // A type that the file imports or declares.
            Some(head) => !head.starts_with(char::is_uppercase),
        }
    });
    let items = code.iter().filter(|line| {
        let mut starts = ["mod ", "extern ", "include"].iter();
        starts.any(|word| line.starts_with(word))
    });
    paths.chain(items.copied()).collect()
}

#[test]
fn an_adapter_source_names_only_closed_types() {
    for name in ["rest.rs", "mcp.rs"] {
        let source = fs::read_to_string(format!("{EXAMPLE}{name}")).unwrap();
        assert_eq!(foreign(&source), Vec::<&str>::new(), "{name}");
        // The same search finds each way out.
        for way in [
            "use crate::store::Store;",
            "    let _ = crate::server::open_ledger;",
            "use handfest_pep::ResourceGate;",
            "use super::fixtures;",
            "    std::fs::read(name);",
            "mod store;",
        ] {
            let changed = format!("{source}\n{way}\n");
            assert_eq!(foreign(&changed).len(), 1, "{name}: {way}");
        }
    }
}

#[test]
fn no_file_names_a_socket() {
    let files = [EXAMPLE, TESTS].map(|dir| fs::read_dir(dir).unwrap());
    let files = files.into_iter().flatten().map(|file| file.unwrap().path());
    let files = files.filter(|path| path.extension().is_some_and(|kind| kind == "rs"));
    let files: Vec<_> = files.collect();
    assert_eq!(files.len(), 13 + 8);
    // Written in halves, so that this file holds none of them.
    let kinds = ["TcpS", "TcpL", "UdpS", "UnixS", "UnixL", "UnixD"];
    let names = kinds.map(|kind| match kind.split_at(kind.len() - 1) {
        (start, "S") if start == "Udp" => format!("{start}Socket"),
        (start, "S") => format!("{start}Stream"),
        (start, "L") => format!("{start}Listener"),
        (start, _) => format!("{start}Datagram"),
    });
    for path in files {
        let source = fs::read_to_string(&path).unwrap();
        let name = path.display();
        assert!(!source.contains(&["std::", "net"].concat()), "{name}");
        for socket in &names {
            assert!(!source.contains(socket), "{name}: {socket}");
        }
    }
}

const FOLDER: &str = "/v1/mailboxes/pilot@example.org/folders/inbox";

fn get(path: &str) -> Request {
    Request {
        method: "GET".into(),
        path: path.into(),
        body: None,
    }
}

fn post(path: &str, body: &str) -> Request {
    Request {
        method: "POST".into(),
        path: path.into(),
        body: Some(body.into()),
    }
}

fn read(folder: &str, message: &str) -> Operation {
    Operation::Read {
        address: "pilot@example.org".into(),
        folder: folder.into(),
        message: message.into(),
        part: Part::Code,
    }
}

fn call(name: &str, arguments: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{name}","arguments":{arguments}}}}}"#
    )
}

fn mcp_read(folder: &str, message: &str) -> String {
    let place = format!(r#""address":"pilot@example.org","folder":"{folder}""#);
    let arguments = format!(r#"{{{place},"message":"{message}","part":"code"}}"#);
    call("mail_read", &arguments)
}

#[test]
fn a_slash_is_refused_by_both_transports() {
    let session = code_reader();
    for (folder, message) in [("inbox", "a/b"), ("in/box", "some-message"), ("inbox", "/")] {
        let folders = "/v1/mailboxes/pilot@example.org/folders";
        let path = format!("{folders}/{folder}/messages/{message}/code");
        let ((), rest) = Rest.parse(&get(&path));
        assert_eq!(rest, None, "{path} is no route");
        let (_, mcp) = Mcp.parse(&mcp_read(folder, message));
        assert_eq!(mcp, Some(read(folder, message)));
        let [rest, mcp] = [rest, mcp].map(|operation| {
            let (mut server, dir) = direct();
            let answer = server.request(&session, operation.as_ref());
            assert_eq!(answer, Answer::Now(Reply::BadRequest));
            assert_eq!(server.take_notes().opened, Vec::<String>::new());
            receipts(&dir)
        });
        assert_eq!((rest.len(), &rest), (1, &mcp));
        let (receipt, code, reason, charged) = told(&rest[0]);
        assert_eq!(
            (code, &*reason, charged),
            (Some("PreGate"), "bad_request", 0)
        );
        assert_eq!(receipt.resource_id(), "unresolved");
    }
}

#[test]
fn an_unknown_member_or_operation_is_refused_at_every_level_of_rest() {
    let (list, wait) = (format!("{FOLDER}/list"), format!("{FOLDER}/wait"));
    let path = format!("{FOLDER}/messages/some-message/code");
    let accepted = r#"{"fields":["code"],"limit":2}"#;
    let some_message = Some(read("inbox", "some-message"));
    assert_eq!(Rest.parse(&get(&path)).1, some_message);
    assert!(Rest.parse(&post(&list, accepted)).1.is_some());
    assert!(Rest.parse(&post(&wait, r#"{"part":"code"}"#)).1.is_some());
    for refused in [
        post(&list, r#"{"fields":["code"],"limit":2,"total":true}"#),
        post(&list, r#"{"fields":["code"],"limit":2,"limit":2}"#),
        post(&list, r#"[["code"],2,null,null]"#),
        post(&list, r#"{"fields":["code"],"limit":"2"}"#),
        post(&list, r#"{"fields":["code"],"limit":-1}"#),
        post(&list, r#"{"fields":["subject"],"limit":2}"#),
        post(&list, r#"{"fields":["code"]}"#),
        post(&list, r#"{"fields":[{"code":null}],"limit":2}"#),
        post(&list, r#"{"fields":"code","limit":2}"#),
        post(&list, r#"{"fields":["code"],"limit":2} true"#),
        post(&list, ""),
        post(&wait, r#"["code"]"#),
        post(&wait, r#"{"part":"code","caller":"reader"}"#),
        post(&wait, r#"{"part":"ref"}"#),
        post(&wait, r#"{"part":{"code":null}}"#),
        // A query, a body where none belongs, another method, and other routes.
        get(&format!("{path}?part=body")),
        post(&format!("{list}?limit=2"), accepted),
        post(&path, "{}"),
        Request {
            method: "GET".into(),
            ..post(&path, "{}")
        },
        Request {
            method: "POST".into(),
            ..get(&list)
        },
        Request {
            method: "get".into(),
            ..get(&path)
        },
        get(&format!("{FOLDER}/messages/some-message/ref")),
        get(&format!("{FOLDER}/messages/some-message")),
        get(&format!("{path}/")),
        get(&format!("/{path}")),
        get(&path.replace("/v1/", "/v2/")),
        get(&path.replace("/mailboxes/", "/Mailboxes/")),
        post(&format!("{FOLDER}/purge"), accepted),
        get(""),
    ] {
        assert_eq!(Rest.parse(&refused), ((), None), "{refused:?}");
    }
}

#[test]
fn an_optional_member_written_as_null_counts_as_left_out() {
    let place = r#""address":"pilot@example.org","folder":"inbox","#;
    let both = |optional: &str| {
        let members = format!(r#""fields":["code"],"limit":2{optional}}}"#);
        let rest = post(&format!("{FOLDER}/list"), &format!("{{{members}"));
        let mcp = call("mail_list", &format!("{{{place}{members}"));
        (Rest.parse(&rest).1, Mcp.parse(&mcp).1)
    };
    let (rest, mcp) = both("");
    assert!(rest.is_some());
    assert_eq!(rest, mcp);
    for optional in [r#","term":null"#, r#","cursor":null"#] {
        assert_eq!(both(optional), (rest.clone(), mcp.clone()), "{optional}");
    }
}

#[test]
fn a_limit_that_does_not_fit_is_refused_and_not_cut_down() {
    let rest = |limit: &str| {
        let body = format!(r#"{{"fields":["code"],"limit":{limit}}}"#);
        Rest.parse(&post(&format!("{FOLDER}/list"), &body)).1
    };
    let mcp = |limit: &str| {
        let place = r#""address":"pilot@example.org","folder":"inbox""#;
        let members = format!(r#"{{{place},"fields":["code"],"limit":{limit}}}"#);
        Mcp.parse(&call("mail_list", &members)).1
    };
    for (text, value) in [("0", 0), ("4294967295", u32::MAX)] {
        for operation in [rest(text), mcp(text)] {
            let Some(Operation::List { limit, .. }) = operation else {
                panic!("{text} is a limit");
            };
            assert_eq!(limit, value);
        }
    }
    // The second and the third are 0 and 1 in the lowest 32 bits.
    for text in [
        "-1",
        "4294967296",
        "4294967297",
        "1.5",
        "2.0",
        "1e2",
        "null",
    ] {
        assert_eq!(rest(text), None, "{text}");
        assert_eq!(mcp(text), None, "{text}");
    }
}

#[test]
fn an_unknown_member_or_operation_is_refused_at_every_level_of_mcp() {
    let good = mcp_read("inbox", "some-message");
    let some_message = Some(read("inbox", "some-message"));
    let seven = Some(RequestId::Number(7));
    assert_eq!(Mcp.parse(&good), (seven.clone(), some_message.clone()));
    let text = good.replace(r#""id":7"#, r#""id":"seven""#);
    let id = Some(RequestId::Text("seven".into()));
    assert_eq!(Mcp.parse(&text), (id, some_message));
    let change = |from: &str, to: &str| {
        let changed = good.replace(from, to);
        assert_ne!(changed, good, "{from}");
        changed
    };
    for refused in [
        // The message itself.
        change(r#""id":7"#, r#""id":7,"meta":{}"#),
        change(r#""method""#, r#""method":"tools/call","method""#),
        change(r#""2.0""#, r#""1.0""#),
        change("tools/call", "tools/list"),
        // Its params.
        change(r#""params":{"#, r#""params":{"caller":"reader","#),
        change(r#""name""#, r#""name":"mail_read","name""#),
        change("mail_read", "mail_purge"),
        change("mail_read", "mail_list"),
        // The arguments of the tool.
        change(r#""part""#, r#""tenant":"acme","part""#),
        change(r#""part""#, r#""part":"code","part""#),
        change(r#""part":"code""#, r#""part":"subject""#),
        change(r#","part":"code""#, ""),
        change(r#""part":"code""#, r#""part":{"code":null}"#),
        change(r#""name":"mail_read""#, r#""name":{"mail_read":null}"#),
        call(
            "mail_list",
            r#"{"address":"pilot@example.org","folder":"inbox","fields":[{"code":null}],"limit":2}"#,
        ),
        call(
            "mail_read",
            r#"["pilot@example.org","inbox","some-message","code"]"#,
        ),
        call("mail_wait", r#"["pilot@example.org","inbox","code"]"#),
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":["mail_read",{}]}"#.into(),
    ] {
        assert_eq!(Mcp.parse(&refused), (seven.clone(), None), "{refused}");
    }
    // Where no ID can be read, the answer names none.
    for unreadable in [
        change(r#""id":7"#, r#""id":7.5"#),
        change(r#""id":7,"#, ""),
        change(r#""id":7"#, r#""id":7,"id":8"#),
        r#"["2.0",7,"tools/call",{}]"#.into(),
        format!("[{good}]"),
        "{".into(),
        String::new(),
    ] {
        assert_eq!(Mcp.parse(&unreadable), (None, None), "{unreadable}");
    }
    let refusal = Mcp.frame(&None, Channel::Answer, &Reply::BadRequest);
    let start = r#"{"jsonrpc":"2.0","id":null,"result":{"#;
    assert!(refusal.starts_with(start), "{refusal}");
}

type Parse = fn(Option<Operation>) -> Option<Operation>;

/// An adapter that does more than its own part.
struct Altered<'a, A: Adapter> {
    inner: &'a A,
    parse: Parse,
    frame: fn(A::Output) -> A::Output,
}

impl<A: Adapter> Adapter for Altered<'_, A> {
    type Input = A::Input;
    type Output = A::Output;
    type Id = A::Id;

    fn parse(&self, input: &A::Input) -> (A::Id, Option<Operation>) {
        let (id, operation) = self.inner.parse(input);
        (id, (self.parse)(operation))
    }

    fn frame(&self, id: &A::Id, channel: Channel, reply: &Reply) -> A::Output {
        (self.frame)(self.inner.frame(id, channel, reply))
    }
}

/// What the runner finds in `id` when the adapter is altered in one respect.
fn found<A, C>(
    id: &str,
    (inner, client): (&A, &C),
    parse: Parse,
    frame: fn(A::Output) -> A::Output,
) -> &'static str
where
    A: Adapter,
    C: Client<Input = A::Input, Output = A::Output>,
{
    let altered = Altered {
        inner,
        parse,
        frame,
    };
    match run(suite(), case(id), "altered", (&altered, client)) {
        Err(RunError::Mismatch(at, what)) => {
            assert_eq!((&*at.case, &*at.adapter), (id, "altered"));
            what
        }
        Err(other) => panic!("{id}: {other}"),
        Ok(_) => panic!("{id} passed"),
    }
}

fn changed(output: Response, change: impl Fn(&str) -> String) -> Response {
    match output {
        Response::Answer { status, body } => Response::Answer {
            status,
            body: change(&body),
        },
        Response::Frame(frame) => Response::Frame(change(&frame)),
    }
}

/// Cuts the cursor off a page, in the JSON of a body or in the text of a result.
fn without_next(text: &str) -> String {
    let quoted = r#",\"next\""#;
    let start = text.find(r#","next""#).or_else(|| text.find(quoted));
    start.map_or_else(
        || text.into(),
        |start| {
            let end = start + text[start..].find('}').unwrap();
            [&text[..start], &text[end..]].concat()
        },
    )
}

#[test]
fn an_adapter_that_drops_adds_alters_or_answers_fails() {
    type Rests = [(&'static str, fn(Response) -> Response); 7];
    type Mcps = [(&'static str, fn(String) -> String); 4];
    let (rest, mcp) = ((&Rest, &RestClient), (&Mcp, &McpClient));
    let rests: Rests = [
        // Drops the cursor, and a part of a frame.
        ("list.pages", |reply| changed(reply, without_next)),
        ("push.two", |reply| {
            changed(reply, |text| text.replace("data: ", ""))
        }),
        // Adds a member.
        ("list.code-only", |reply| {
            changed(reply, |text| text.replace("]}", r#"],"left_out":5}"#))
        }),
        ("deny.actor", |reply| {
            changed(reply, |text| {
                text.replace(r#"d"}"#, r#"d","reason":"actor"}"#)
            })
        }),
        // Alters a value, and the status alone.
        ("read.headers", |reply| changed(reply, str::to_uppercase)),
        ("read.code", |reply| match reply {
            Response::Answer { body, .. } => Response::Answer { status: 201, body },
            frame @ Response::Frame(_) => frame,
        }),
        // Answers what the core has refused.
        ("code.none", |reply| {
            changed(reply, |text| text.replace("error", "message"))
        }),
    ];
    let same: Parse = |operation| operation;
    for (id, frame) in rests {
        assert_eq!(found(id, rest, same, frame), "reply", "{id}");
    }
    let mcps: Mcps = [
        ("list.pages", |text| without_next(&text)),
        ("push.two", |text| text.replace("requestId", "id")),
        ("read.code", |text| {
            text.replace(r#""isError""#, r#""receipt":1,"isError""#)
        }),
        ("deny.actor", |text| {
            text.replace(r#""isError":true"#, r#""isError":false"#)
        }),
    ];
    for (id, frame) in mcps {
        assert_eq!(found(id, mcp, same, frame), "reply", "{id}");
    }
    // Refuses a sound request, asks for something else, and accepts what states no operation.
    let parses: [(&str, Parse); 3] = [
        ("read.code", |_| None),
        ("read.code", |_| Some(read("inbox", "some-message"))),
        ("wire.unknown-operation", |operation| {
            operation.or_else(|| Some(read("inbox", "some-message")))
        }),
    ];
    for (id, parse) in parses {
        let what = found(id, rest, parse, |reply| reply);
        assert_eq!(what, "operation", "{id}");
        let what = found(id, mcp, parse, |reply| reply);
        assert_eq!(what, "operation", "{id}");
    }
}

#[test]
fn a_difference_between_the_adapters_is_named() {
    type Change = fn(&mut Trace);
    let list = "list.code-only";
    let changes: [(&str, usize, Change, &str); 10] = [
        (list, 0, |step| step.operation = Some(None), "operations"),
        (list, 0, |step| step.sent[0].body.push(' '), "replies"),
        (list, 0, |step| step.sent[0].to.push('x'), "replies"),
        (
            "list.pages",
            0,
            |step| step.sent[0].cursor = None,
            "replies",
        ),
        (list, 0, |step| step.receipts.clear(), "receipts"),
        (
            "deny.actor",
            1,
            |step| step.receipts[0].reason = None,
            "receipts",
        ),
        (list, 0, |step| step.left_out.truncate(1), "left-out rows"),
        (list, 0, |step| step.opened.truncate(1), "opened messages"),
        ("idle.revoked", 3, |step| step.endings.clear(), "endings"),
        (
            "age.over",
            1,
            |step| step.withheld.clear(),
            "withheld events",
        ),
    ];
    for (id, number, change, what) in changes {
        let [rest, mut mcp] = replay(suite(), case(id)).unwrap();
        change(&mut mcp.steps[number]);
        let Err(RunError::Disagreement(at, found)) = agree(&rest, &mcp) else {
            panic!("{id}: {what} pass");
        };
        assert_eq!((&*at.case, &*at.adapter), (id, "rest and mcp"));
        assert_eq!((at.step, found), (Some(number), what));
    }
    let [rest, mut mcp] = replay(suite(), case(list)).unwrap();
    mcp.steps.pop();
    let last = case(list).steps.len() - 1;
    let Err(RunError::Disagreement(at, "steps")) = agree(&rest, &mcp) else {
        panic!("a missing step passes");
    };
    assert_eq!(at.step, Some(last));
}

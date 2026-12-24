//! The suite fails when anything of it is missing: a case, a step, a point inside a step, an
//! operation of a transport, a published name or a version.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::client::{Client, RestClient};
use crate::fixtures::FixtureError;
use crate::published::{copy, version_digest, FILES};
use crate::rest::{Request, Response, Rest};
use crate::runner::{complete, run, At, Run, RunError, Suite};
use crate::store::StoreError;
use crate::table::{Asked, Tamper, Told};
use crate::{case, replay, suite, SUITE};

pub(crate) const PAGE: &str = include_str!("../../../../docs/reference/mail-conformance.md");
const MAPPING: &str = include_str!("../../../../docs/reference/mail-conformance-mapping.md");

/// Stands for `handfest.mail-conformance/v1`. A change of any published file takes a new version
/// and a new digest.
const VERSION_DIGEST: &str =
    "sha256:d340cd26273ea7e3e3e2e6939ad20193595de052383a414c75b582b15b64a2d5";

/// The client of a transport that has no subscriptions.
struct WithoutSubscriptions;

impl Client for WithoutSubscriptions {
    type Input = Request;
    type Output = Response;

    fn request(
        &self,
        id: usize,
        asked: &Asked,
        cursor: Option<&str>,
        tamper: Option<&Tamper>,
    ) -> Option<Request> {
        let is_supported = !matches!(asked, Asked::Subscribe(_));
        is_supported.then(|| RestClient.request(id, asked, cursor, tamper))?
    }

    fn expected(&self, id: usize, asked: &Asked, told: &Told, cursor: Option<&str>) -> String {
        RestClient.expected(id, asked, told, cursor)
    }

    fn written(&self, output: &Response) -> String {
        RestClient.written(output)
    }

    fn body(&self, written: &str) -> String {
        RestClient.body(written)
    }
}

/// A suite whose table was changed after it was published.
fn changed(change: impl FnOnce(&mut Value)) -> Result<Suite, FixtureError> {
    let dir = copy();
    let path = dir.path().join("cases.json");
    let mut table: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    change(&mut table);
    fs::write(&path, table.to_string()).unwrap();
    Suite::load(dir.path())
}

fn steps<'a>(table: &'a mut Value, id: &str) -> &'a mut Vec<Value> {
    let cases = table["cases"].as_array_mut().unwrap().iter_mut();
    let case = cases.into_iter().find(|case| case["id"] == id);
    case.unwrap()["steps"].as_array_mut().unwrap()
}

/// The case IDs that a page writes out.
pub(crate) fn named_cases(page: &str) -> BTreeSet<&str> {
    const GROUPS: [&str; 15] = [
        "age", "code", "deny", "fact", "id", "idle", "list", "notice", "paired", "push", "read",
        "revoke", "search", "wait", "wire",
    ];
    let words = page.split('`').skip(1).step_by(2);
    let named = words.filter(|word| {
        let group = word.split_once('.').map(|(group, _)| group);
        group.is_some_and(|group| GROUPS.contains(&group))
    });
    named.collect()
}

/// Those of the cases that `page` names which `suite` does not have.
fn absent<'a>(page: &'a str, suite: &'a Suite) -> Vec<&'a str> {
    let cases: BTreeSet<_> = suite.table.cases.iter().map(|case| &*case.id).collect();
    named_cases(page).difference(&cases).copied().collect()
}

fn error_of(suite: &Suite, id: &str) -> RunError {
    let case = suite.table.cases.iter().find(|case| case.id == id).unwrap();
    match replay(suite, case) {
        Err(error) => error,
        Ok(_) => panic!("{id} passes"),
    }
}

#[test]
fn a_skipped_unsupported_missing_or_unversioned_case_fails() {
    let ids = ["paired.waits.a", "paired.waits.b"];
    let mut table = Suite::load(Path::new(SUITE)).unwrap().table;
    table.cases.retain(|case| ids.contains(&&*case.id));
    let mut runs: Vec<Run> = Vec::new();
    for case in &table.cases {
        runs.extend(replay(suite(), case).unwrap());
    }
    let adapters = ["rest", "mcp"];
    let check = |runs: &[Run]| complete(&table, &adapters, &runs.iter().collect::<Vec<_>>());
    check(&runs).unwrap();
    // A step that one adapter did not run.
    let step = runs[3].steps.pop().unwrap();
    let Err(RunError::NotRun(at)) = check(&runs) else {
        panic!("a missing step passes");
    };
    let place = (&*at.case, &*at.adapter, at.step);
    assert_eq!(place, (ids[1], "mcp", Some(runs[3].steps.len())));
    // A twin that was sent other bytes.
    runs[3].steps.push(step);
    runs[3].steps[4].sent.clear();
    let Err(RunError::Mismatch(at, _)) = check(&runs) else {
        panic!("other bytes than those of the twin pass");
    };
    assert_eq!((&*at.case, at.step), (ids[1], Some(4)));
    // A case that one adapter did not run.
    runs.pop();
    let Err(RunError::NotRun(at)) = check(&runs) else {
        panic!("a missing run passes");
    };
    assert_eq!((&*at.case, &*at.adapter, at.step), (ids[1], "mcp", None));

    // A point inside a step that is never reached: nothing arrives for anybody.
    let without = changed(|table| {
        steps(table, "revoke.use").drain(..2);
    });
    let error = error_of(&without.unwrap(), "revoke.use");
    assert!(
        matches!(&error, RunError::NotRun(at) if at.step == Some(0)),
        "{error}"
    );

    // An operation that a transport does not have.
    let adapter = (&Rest, &WithoutSubscriptions);
    let refused = run(suite(), case("push.two"), "rest", adapter);
    let Err(RunError::Unsupported(at)) = refused else {
        panic!("an unsupported operation passes");
    };
    assert_eq!((&*at.case, at.step), ("push.two", Some(0)));

    // A change of the wire form that a transport cannot write: a read has no body in REST.
    let tampered = changed(|table| read_of(table)["tamper"] = "array".into());
    let error = error_of(&tampered.unwrap(), "read.code");
    assert!(matches!(error, RunError::Unsupported(_)), "{error}");

    // A case that a page names and the table does not have.
    for (page, least) in [(PAGE, 151), (MAPPING, 60)] {
        assert!(named_cases(page).len() >= least);
        assert_eq!(absent(page, suite()), Vec::<&str>::new());
        let without = changed(|table| {
            let cases = table["cases"].as_array_mut().unwrap();
            cases.retain(|case| case["id"] != "deny.actor");
        });
        assert_eq!(absent(page, &without.unwrap()), ["deny.actor"]);
    }

    // A published file that changed without a new version.
    assert_eq!(version_digest(Path::new(SUITE)), VERSION_DIGEST);
    for name in FILES {
        let dir = copy();
        let path = dir.path().join(name);
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text + "\n").unwrap();
        assert_ne!(version_digest(dir.path()), VERSION_DIGEST, "{name}");
    }

    // An unknown member of the table.
    let unknown = changed(|table| table["note"] = "x".into());
    assert!(matches!(
        unknown.err(),
        Some(FixtureError::Malformed {
            file: "cases.json",
            ..
        })
    ));
}

/// The step of `push.two` in which a message arrives, and the first case.
fn arrival(table: &mut Value) -> &mut Value {
    &mut steps(table, "push.two")[1]
}

fn read_of(table: &mut Value) -> &mut Value {
    &mut steps(table, "read.code")[0]["action"]["request"]
}

#[test]
fn a_table_that_breaks_a_rule_is_not_read() {
    type Change = fn(&mut Value);
    let changes: [(&str, Change); 19] = [
        ("an unknown member of a step", |table| {
            arrival(table)["note"] = "x".into()
        }),
        ("an unknown member of a request", |table| {
            read_of(table)["note"] = "x".into()
        }),
        ("an unknown member of a record", |table| {
            arrival(table)["records"][0]["note"] = 1.into()
        }),
        ("an unknown member of a session", |table| {
            table["sessions"]["code"]["note"] = 1.into();
        }),
        ("a damaged grant that is not presented", |table| {
            table["sessions"]["code"]["damaged"] = vec!["bravo-root"].into();
        }),
        ("an unknown action", |table| {
            arrival(table)["action"] = "tock".into()
        }),
        ("a slash in a message", |table| {
            read_of(table)["operation"]["read"]["message"] = "a/b".into();
        }),
        ("a question mark in a folder", |table| {
            read_of(table)["operation"]["read"]["folder"] = "inbox?".into();
        }),
        ("a slash in an address", |table| {
            read_of(table)["operation"]["read"]["address"] = "a/b@example.org".into();
        }),
        ("a revocation during a commit", |table| {
            arrival(table)["during"] = during("commit", "revoke");
        }),
        ("two acts at one point", |table| {
            let mut two = during("use", "revoke");
            two["advance"] = during("use", "advance")["advance"].take();
            arrival(table)["during"] = two;
        }),
        ("no act at a point", |table| {
            arrival(table)["during"] = during("use", "note")
        }),
        ("a commit of a read", |table| {
            steps(table, "read.code")[0]["during"] = during("commit", "advance");
        }),
        ("a use of a read", |table| {
            steps(table, "read.code")[0]["during"] = during("use", "advance");
        }),
        ("an observation of a tick", |table| {
            steps(table, "idle.revoked")[1]["during"] = during("observation", "advance");
        }),
        ("a repeated case", |table| {
            let first = table["cases"][0].clone();
            table["cases"].as_array_mut().unwrap().push(first);
        }),
        ("a twin with other steps", |table| {
            steps(table, "paired.lists.b").pop();
        }),
        ("a twin that is no case", |table| {
            table["cases"][0]["same_replies_as"] = "no.such-case".into();
        }),
        ("a limit below zero", |table| {
            let list = &mut steps(table, "list.headers")[0]["action"]["request"]["operation"];
            list["list"]["limit"] = Value::from(-1);
        }),
    ];
    for (what, change) in changes {
        match changed(change).err() {
            Some(FixtureError::Malformed { file, .. }) => assert_eq!(file, "cases.json", "{what}"),
            other => panic!("{what}: {other:?}"),
        }
    }
    let version = changed(|table| table["version"] = "handfest.mail-conformance/v2".into());
    assert_eq!(version.err(), Some(FixtureError::Version));
    for digest in ["sha256:".to_string() + &"0".repeat(64), "none".into()] {
        let other = changed(|table| table["profile"]["sha256"] = digest.into());
        assert_eq!(other.err(), Some(FixtureError::ProfileDigest));
    }
}

fn during(point: &str, act: &str) -> Value {
    let what = match act {
        "revoke" => r#""alpha-root-now""#,
        "advance" => r#"{"wall_seconds":1,"monotonic_nanos":0}"#,
        _ => return serde_json::from_str(&format!(r#"{{"point":"{point}"}}"#)).unwrap(),
    };
    serde_json::from_str(&format!(r#"{{"point":"{point}","{act}":{what}}}"#)).unwrap()
}

#[test]
fn fixtures_that_do_not_hold_together_are_not_used() {
    use FixtureError::{Policy, ProfileDigest, Signature, UnknownKey, Unreadable};
    let load = |name: &str, from: &str, to: &str| {
        let dir = copy();
        let path = dir.path().join(name);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(from), "{name}: {from}");
        fs::write(&path, text.replacen(from, to, 1)).unwrap();
        Suite::load(dir.path()).err()
    };
    let keys = fs::read_to_string(format!("{SUITE}/keys.json")).unwrap();
    let key = |name: &str| {
        let (_, rest) = keys.split_once(&format!("\"{name}\": \"")).unwrap();
        rest.split('"').next().unwrap().to_string()
    };
    let twice = |name: &str| {
        let line = format!("  \"{name}\": \"{}\",\n", key(name));
        (line.clone(), line.repeat(2))
    };
    let (line, repeated) = twice("other");
    for (name, from, to, file) in [
        ("keys.json", &*line, &*repeated, "keys.json"),
        ("keys.json", ": \"ed25519:", ": \"", "keys.json"),
        (
            "mailboxes.json",
            "\"folders\"",
            "\"note\": 1, \"folders\"",
            "mailboxes.json",
        ),
        (
            "mailboxes.json",
            "\"dmarc\"",
            "\"spf\": \"pass\", \"dmarc\"",
            "mailboxes.json",
        ),
        (
            "mailboxes.json",
            "\"target\"",
            "\"note\": 1, \"target\"",
            "mailboxes.json",
        ),
        ("revocations.json", "{", "[", "revocations.json"),
    ] {
        match load(name, from, to) {
            Some(FixtureError::Malformed { file: found, .. }) => assert_eq!(found, file),
            other => panic!("{name}: {other:?}"),
        }
    }
    let definition = load(
        "mail-access-v1.json",
        "one stored message",
        "a stored message",
    );
    assert_eq!(definition, Some(ProfileDigest));
    assert_eq!(load("policy.json", "\"multi\"", "\"many\""), Some(Policy));
    let words = load("grants.json", "max 1 hop", "max 2 hops");
    assert_eq!(words, Some(Signature("address-root".into())));
    let words = load("revocations.json", "EFFECTIVE", "effective");
    assert_eq!(words, Some(Signature("alpha-code-list-now".into())));
    let unnamed = load("keys.json", &key("stranger"), &key("reader"));
    assert_eq!(unnamed, Some(UnknownKey("stranger-root".into())));
    // The keys are read first, so that a revocation by nobody needs grants that are all named.
    let dir = copy();
    fs::remove_file(dir.path().join("policy.json")).unwrap();
    let missing = Suite::load(dir.path()).err();
    assert_eq!(missing, Some(Unreadable("policy.json")));
}

#[test]
fn a_table_that_names_nothing_stops_the_run() {
    type Change = fn(&mut Value);
    let changes: [(&str, Change); 12] = [
        ("read.code", |table| {
            table["cases"][0]["world"] = "none".into()
        }),
        ("read.code", |table| {
            read_of(table)["session"] = "none".into()
        }),
        ("read.code", |table| {
            table["sessions"]["code"]["key"] = "none".into()
        }),
        ("read.code", |table| {
            table["sessions"]["code"]["grants"] = vec!["none"].into()
        }),
        ("read.code", |table| {
            table["sessions"]["code"]["tenant"] = "no tenant".into()
        }),
        ("push.two", |table| {
            arrival(table)["action"]["arrive"]["mailbox"] = "none".into()
        }),
        ("push.two", |table| {
            arrival(table)["action"]["arrive"]["folder"] = "none".into()
        }),
        ("push.two", |table| {
            arrival(table)["action"]["arrive"]["message"]["id"] = "up/per".into()
        }),
        ("push.two", |table| {
            let first = arrival(table)["action"].clone();
            steps(table, "push.two")[2]["action"] = first;
        }),
        ("revoke.use", |table| {
            steps(table, "revoke.use")[2]["during"]["revoke"] = "none".into();
        }),
        ("list.pages", |table| {
            let second = &mut steps(table, "list.pages")[1]["action"]["request"]["operation"];
            second["list"]["cursor"]["of"] = "none".into();
        }),
        ("id.directory", |table| {
            steps(table, "id.directory")[0]["action"]["load"]["directory"] = "none".into();
        }),
    ];
    for (id, change) in changes {
        let suite = changed(change).unwrap();
        let error = error_of(&suite, id);
        assert!(matches!(error, RunError::Setup(..)), "{id}: {error}");
        assert!(
            error.to_string().starts_with(&format!("{id} on rest")),
            "{error}"
        );
    }
}

/// Each expectation of the table, changed so that it states something else.
#[test]
fn every_expectation_is_compared() {
    type Change = fn(&mut Value);
    let changes: [(&str, &str, Change); 22] = [
        ("read.code", "number of replies", |step| {
            step["replies"] = Value::Array(vec![])
        }),
        ("read.code", "caller or cursor", |step| {
            step["replies"][0]["to"] = "none".into()
        }),
        ("list.pages", "caller or cursor", |step| {
            step["replies"][0]["reply"]["page"]["next"] = false.into();
        }),
        ("read.code", "reply", |step| {
            step["replies"][0]["reply"]["data"]["value"] = "QZ".into();
        }),
        ("read.code", "reply", |step| {
            step["replies"][0]["reply"] =
                serde_json::from_str(r#"{"page":{"rows":[],"next":false}}"#).unwrap();
        }),
        ("list.pages", "reply", |step| {
            step["replies"][0]["reply"]["page"]["rows"][0]["body"] = "x".into();
        }),
        ("read.code", "number of records", |step| {
            step["records"] = Value::Array(vec![])
        }),
        ("read.code", "verdict or code", |step| {
            step["records"][0]["verdict"] = "deny".into()
        }),
        ("read.code", "reason", |step| {
            step["records"][0]["reason"] = "none".into()
        }),
        ("read.code", "record", |step| {
            step["records"][0]["actor"] = "other".into()
        }),
        ("read.code", "record", |step| {
            step["records"][0]["action"] = "mail.body.read".into()
        }),
        ("read.code", "record", |step| {
            step["records"][0]["kind"] = "folder".into()
        }),
        ("read.code", "record", |step| {
            step["records"][0]["resource"] = "mailbox/x".into()
        }),
        ("read.code", "record", |step| {
            step["records"][0]["time"] = 1.into()
        }),
        ("read.code", "record", |step| {
            step["records"][0]["evaluated"] = false.into()
        }),
        ("read.code", "record", |step| {
            step["records"][0]["grants"][0] = "bravo-root".into()
        }),
        ("read.code", "charges", |step| {
            step["records"][0]["charged"][0] = "bravo-root".into()
        }),
        ("list.pages", "left-out rows", |step| {
            step["left_out"][0]["cause"] = "none".into()
        }),
        ("read.code", "opened messages", |step| {
            step["opened"] = Value::Array(vec![])
        }),
        ("read.code", "endings", |step| {
            let ending = r#"[{"of":"r1","cause":"Lapsed"}]"#;
            step["endings"] = serde_json::from_str(ending).unwrap();
        }),
        ("id.directory", "ledger failures", |step| {
            step["ledger_fault"] = true.into()
        }),
        ("id.directory", "refusal", |step| {
            step["action"]["load"]["refusal"] = "AddressForm".into();
        }),
    ];
    for (id, what, change) in changes {
        let suite = changed(|table| change(&mut steps(table, id)[0]));
        let error = error_of(&suite.unwrap(), id);
        let RunError::Mismatch(at, found) = &error else {
            panic!("{id}: {error}");
        };
        assert_eq!((&*at.case, at.step, *found), (id, Some(0), what));
        let text = format!("{id} on rest, step 0: other {what} than the table states");
        assert_eq!(error.to_string(), text);
    }
}

/// Every text that a failure gives, none of which holds a value of a message.
#[test]
fn each_failure_says_what_and_where() {
    let at = At {
        case: "read.code".into(),
        adapter: "rest".into(),
        step: None,
    };
    let texts = [
        RunError::Disagreement(at.clone(), "replies").to_string(),
        RunError::Unsupported(at.clone()).to_string(),
        RunError::NotRun(at).to_string(),
    ];
    let expected = [
        "read.code on rest: the adapters differ in replies",
        "read.code on rest: the client cannot write the operation",
        "read.code on rest: not run",
    ];
    assert_eq!(texts, expected);
    let malformed = FixtureError::Malformed {
        file: "keys.json",
        line: 2,
        column: 5,
    };
    for (error, text) in [
        (
            FixtureError::Unreadable("keys.json"),
            "keys.json cannot be read",
        ),
        (malformed, "keys.json is malformed at line 2, column 5"),
        (FixtureError::Version, "the table is of an unknown version"),
        (
            FixtureError::ProfileDigest,
            "the definition has another digest",
        ),
        (FixtureError::Policy, "the trust policy is not valid"),
        (FixtureError::Signature("a".into()), "a does not verify"),
        (
            FixtureError::UnknownKey("a".into()),
            "a is signed by an unnamed key",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
    let texts = [
        StoreError::NoMailbox,
        StoreError::NoFolder,
        StoreError::MessageForm,
        StoreError::RepeatedMessage,
    ]
    .map(|error| error.to_string());
    let expected = [
        "there is no such mailbox",
        "there is no such folder",
        "a message ID is not of the accepted form",
        "a message ID is used twice",
    ];
    assert_eq!(texts, expected);
}

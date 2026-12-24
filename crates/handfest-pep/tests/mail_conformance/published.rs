//! The published files stand on their own: they are read here as any other program would read them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use handfest_anchors::{verify_revocation, SignedMandate, SignedRevocation};
use handfest_core::profile::ProfileDigest;
use handfest_pep::verify_mandate_envelopes;
use serde_json::Value;
use tempfile::TempDir;

use crate::disclosure::{marker, messages, windows, Marked, BARE};
use crate::generate::generate;
use crate::runner::Suite;
use crate::runner_proof::{named_cases, PAGE};
use crate::{both, replay_all, SUITE};

/// The seven files of the table's version, in the order of their names.
pub(crate) const FILES: [&str; 7] = [
    "cases.json",
    "grants.json",
    "keys.json",
    "mail-access-v1.json",
    "mailboxes.json",
    "policy.json",
    "revocations.json",
];

const FORMAT: &str = include_str!("../../../../docs/reference/mail-conformance-format.md");
const REPOSITORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn file(name: &str) -> String {
    fs::read_to_string(format!("{SUITE}/{name}")).unwrap()
}

fn json(name: &str) -> Value {
    serde_json::from_str(&file(name)).unwrap()
}

/// A copy of the published files, which a test then changes.
pub(crate) fn copy() -> TempDir {
    let dir = TempDir::new().unwrap();
    for name in FILES {
        fs::copy(format!("{SUITE}/{name}"), dir.path().join(name)).unwrap();
    }
    dir
}

/// The digest that stands for one version: SHA-256 over the name and the SHA-256 of each file.
pub(crate) fn version_digest(dir: &Path) -> String {
    let lines = FILES.map(|name| {
        let digest = ProfileDigest::sha256(&fs::read(dir.join(name)).unwrap());
        format!("{name} {digest}\n")
    });
    ProfileDigest::sha256(lines.concat().as_bytes()).to_string()
}

fn texts(value: &Value) -> Vec<&str> {
    let items = value.as_array().into_iter().flatten();
    items.map(|item| item.as_str().unwrap()).collect()
}

fn names(value: &Value) -> BTreeSet<&str> {
    let members = value.as_object().unwrap().keys();
    members.map(String::as_str).collect()
}

#[test]
fn the_definition_is_the_specified_one_and_no_older_one_changed() {
    let definition = json("mail-access-v1.json");
    assert_eq!(definition["schema"], "handfest.domain-profile/v1");
    assert_eq!(definition["id"], "mail.access.v1");
    let actions = definition["actions"].as_object().unwrap();
    let actions = actions.iter();
    let actions: Vec<_> = actions
        .map(|(name, action)| (name.as_str(), texts(&action["resource_kinds"])))
        .collect();
    let expected = [
        ("mail.body.read", vec!["message"]),
        ("mail.code.read", vec!["message"]),
        ("mail.headers.read", vec!["message"]),
        ("mail.message.search", vec!["folder"]),
        ("mail.ref.read", vec!["message"]),
    ];
    assert_eq!(actions, expected);
    assert_eq!(
        names(&definition["resources"]),
        ["folder", "message"].into()
    );
    for kind in ["folder", "message"] {
        assert_eq!(definition["resources"][kind]["id_scope"], "mailbox/*");
    }
    let facts = &definition["facts"];
    let produced = [
        ("message.auth.dmarc", "mail.authenticator"),
        ("message.from.domain", "mail.store"),
    ];
    assert_eq!(names(facts), produced.map(|(name, _)| name).into());
    for (name, producer) in produced {
        let fact = &facts[name];
        assert_eq!(texts(&fact["producers"]), [producer]);
        assert_eq!(
            (&fact["type"], &fact["unit"]),
            (&"str".into(), &Value::Null)
        );
        assert_eq!(fact["max_age_seconds"], 30);
    }
    // The three existing mail definitions, byte for byte.
    let examples = "crates/handfest-pep/examples";
    for (path, digest) in [
        (
            "docs/examples/domain-profiles/mail-v1.json".to_string(),
            "sha256:31fb6da0c5ad54c5366e906412122a831d573ca782203cb0ff8b64875586ddd2",
        ),
        (
            format!("{examples}/list_server/mailbox-list-v1.json"),
            "sha256:cc6111efa055088c457cffb844daf44248fc7b1ff9c1f9726bf519b8c9ddaae4",
        ),
        (
            format!("{examples}/resource_server/mailbox-read-v1.json"),
            "sha256:32cb6a10882eb4aeaf6f7d43047c90d53e69670dd9bd5cfa2a31f9b4a70e30e5",
        ),
    ] {
        let bytes = fs::read(format!("{REPOSITORY}/{path}")).unwrap();
        assert_eq!(ProfileDigest::sha256(&bytes).to_string(), digest, "{path}");
    }
}

/// Every grant and revocation of `dir` verifies, and its signer has a name.
fn verify_all(dir: &Path) {
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
    let keys: BTreeMap<String, String> = serde_json::from_str(&read("keys.json")).unwrap();
    let named: BTreeSet<_> = keys.values().cloned().collect();
    let grants: BTreeMap<String, SignedMandate> =
        serde_json::from_str(&read("grants.json")).unwrap();
    for (name, grant) in &grants {
        let verified = verify_mandate_envelopes(std::slice::from_ref(grant));
        let signer = verified.unwrap()[0].proof.signer_key.to_string();
        assert_eq!(signer, grant.signer_key, "{name}");
        assert!(named.contains(&signer), "{name} is signed by a named key");
    }
    let revocations: BTreeMap<String, SignedRevocation> =
        serde_json::from_str(&read("revocations.json")).unwrap();
    for (name, revocation) in &revocations {
        let signer = verify_revocation(revocation).unwrap().proof.signer_key;
        assert_eq!(signer.to_string(), revocation.signer_key, "{name}");
        assert!(named.contains(&signer.to_string()), "{name}");
    }
    assert_eq!((keys.len(), grants.len(), revocations.len()), (7, 23, 2));
}

/// What the page must say beside the cases, in words that it holds.
const REQUIRED: [&str; 14] = [
    "**The profile is a proposal.**",
    "**A fact is refused from the age of 30 seconds.**",
    "## One mailbox has one name",
    "## A grant for the code alone",
    "**What a code can reveal.**",
    "nothing is redacted",
    "## Waits and notices",
    "a clock that goes back can delay a notice and never hastens one",
    "## The files",
    "**What each session sees is stated in the table",
    "A server under test must supply:",
    "## Duties of the server",
    "no binding for another language, service or command offers them",
    "**Notices that wait for their time take memory.**",
];

/// Every name that a step uses is defined, in `used` by the kind of name.
fn use_names<'a>(step: &'a Value, used: &mut BTreeSet<(&'static str, &'a str)>) {
    let action = &step["action"];
    for (kind, name) in [
        ("sessions", &action["request"]["session"]),
        ("revocations", &action["revoke"]),
        ("revocations", &step["during"]["revoke"]),
        ("directories", &action["load"]["directory"]),
        ("mailboxes", &action["arrive"]["mailbox"]),
    ] {
        used.extend(name.as_str().map(|name| (kind, name)));
    }
    for record in step["records"].as_array().into_iter().flatten() {
        used.insert(("keys", record["actor"].as_str().unwrap()));
        let grants = [&record["grants"], &record["charged"]].map(texts).concat();
        used.extend(grants.into_iter().map(|name| ("grants", name)));
        let reason = record["reason"].as_str().unwrap_or_default();
        for template in reason.split('{').skip(1) {
            let template = template.split('}').next().unwrap();
            let named = template.split_once(':').map(|(kind, name)| match kind {
                "mandate" => ("grants", name),
                "revocation" => ("revocations", name),
                "key" => ("keys", name),
                _ => panic!("an unknown template {template}"),
            });
            assert!(named.is_some() || template == "policy", "{template}");
            used.extend(named);
        }
    }
}

#[test]
fn published_files_stand_alone() {
    verify_all(Path::new(SUITE));
    let table = json("cases.json");
    assert_eq!(table["version"], "handfest.mail-conformance/v1");
    let definition = ProfileDigest::sha256(file("mail-access-v1.json").as_bytes());
    assert_eq!(table["profile"]["sha256"], definition.to_string());

    // Every name that the table uses is defined in these files.
    let mailboxes = json("mailboxes.json");
    let ids = mailboxes["mailboxes"].as_array().unwrap().iter();
    let ids: BTreeSet<_> = ids.map(|mailbox| mailbox["id"].as_str().unwrap()).collect();
    let (keys, grants, revocations) = (
        json("keys.json"),
        json("grants.json"),
        json("revocations.json"),
    );
    let defined: BTreeMap<_, _> = [
        ("sessions", names(&table["sessions"])),
        ("keys", names(&keys)),
        ("grants", names(&grants)),
        ("revocations", names(&revocations)),
        ("worlds", names(&mailboxes["worlds"])),
        ("directories", names(&mailboxes["refused_directories"])),
        ("mailboxes", ids),
    ]
    .into();
    let mut used = BTreeSet::new();
    for session in table["sessions"].as_object().unwrap().values() {
        used.insert(("keys", session["key"].as_str().unwrap()));
        used.extend(
            texts(&session["grants"])
                .into_iter()
                .map(|name| ("grants", name)),
        );
        used.extend(
            session["sees"]["mailbox"]
                .as_str()
                .map(|name| ("mailboxes", name)),
        );
    }
    for case in table["cases"].as_array().unwrap() {
        used.insert(("worlds", case["world"].as_str().unwrap()));
        for step in case["steps"].as_array().unwrap() {
            use_names(step, &mut used);
        }
    }
    for (kind, name) in &used {
        assert!(
            defined[kind].contains(name),
            "{name} of {kind} is not defined"
        );
    }
    let cases = table["cases"].as_array().unwrap().iter();
    let cases: BTreeSet<_> = cases.map(|case| case["id"].as_str().unwrap()).collect();
    assert_eq!(named_cases(PAGE), cases, "the page writes out every case");
    for text in REQUIRED {
        assert!(PAGE.contains(text), "the page does not say: {text}");
    }
    for (kind, defined) in &defined {
        let count = used.iter().filter(|(of, _)| of == kind).count();
        // Some keys sign and never call, and one mailbox is of another tenant.
        let is_whole = !["keys", "mailboxes"].contains(kind);
        assert!(
            !is_whole || count == defined.len(),
            "an unused name of {kind}"
        );
    }
}

/// Adds every member name of `value`, and every word of a closed set that stands as a text.
fn format_words(value: &Value, words: &mut BTreeSet<String>) {
    let mut first = |text: &Value| {
        let text = text.as_str().and_then(|text| text.split(' ').next());
        words.extend(text.map(str::to_string));
    };
    for closed in [
        "action", "tamper", "fault", "reply", "cause", "refusal", "point",
    ] {
        first(&value[closed]);
    }
    if value["action"] == "conformance.refused" {
        first(&value["reason"]);
    }
    match value {
        Value::Object(members) => {
            for (name, value) in members {
                words.insert(name.clone());
                format_words(value, words);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| format_words(item, words)),
        _ => {}
    }
}

#[test]
fn the_format_page_defines_every_word_of_the_table() {
    let mut words = BTreeSet::new();
    let table = json("cases.json");
    format_words(&table["start"], &mut words);
    for session in table["sessions"].as_object().unwrap().values() {
        format_words(session, &mut words);
    }
    format_words(&table["cases"], &mut words);
    format_words(&table["profile"], &mut words);
    let mailboxes = json("mailboxes.json");
    words.extend(names(&mailboxes).into_iter().map(str::to_string));
    format_words(&mailboxes["mailboxes"], &mut words);
    format_words(&mailboxes["aliases"], &mut words);
    for messages in mailboxes["worlds"]["first"].as_object().unwrap().values() {
        format_words(messages, &mut words);
    }
    let is_word = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
    let pages = [FORMAT, PAGE].map(|page| {
        let quoted = page.split('`').skip(1).step_by(2);
        quoted.flat_map(|text| text.split(|c| !is_word(c)))
    });
    let defined: BTreeSet<_> = pages.into_iter().flatten().collect();
    let undefined = words.iter().filter(|word| !defined.contains(word.as_str()));
    assert_eq!(undefined.collect::<Vec<_>>(), Vec::<&String>::new());
    for word in [
        "unknown_operation",
        "read_seconds_ago",
        "other-message",
        "row_fact",
    ] {
        assert!(words.contains(word), "{word} is looked for");
    }
}

#[test]
fn each_value_has_a_marker_that_no_other_value_holds() {
    let messages = messages();
    let every = messages
        .worlds
        .into_values()
        .chain(messages.arrivals.into_values());
    // One message can arrive in several cases.
    let every = every.flatten().map(|(_, message)| {
        let first = message.values()[0].1.to_string();
        (first, message)
    });
    let every: BTreeMap<_, Marked> = every.collect();
    // The four worlds, and the fifty-four messages that arrive.
    assert_eq!(every.len(), 12 + 6 + 11 + 4 + 54);
    let mut owners = BTreeMap::<String, String>::new();
    let mut values = BTreeMap::<String, String>::new();
    let mut shared = 0;
    let mut bare = Vec::new();
    for message in every.values() {
        assert!(message.id.len() >= 8, "{}", message.id);
        for (_, value) in message.values() {
            if BARE.contains(&value) {
                bare.push(value.to_string());
                continue;
            }
            let marker = marker(value);
            for window in windows(&marker) {
                let owner = owners.entry(window).or_insert_with(|| marker.clone());
                assert_eq!(*owner, marker);
            }
            let former = values.insert(marker, value.to_ascii_uppercase());
            shared += usize::from(former.is_some());
        }
    }
    // An empty body, and a sender without an at sign in a read and in a list.
    assert_eq!(bare, ["", "example.org", "example.org"]);
    // The two paired worlds serve the same three codes. No other value occurs twice.
    assert_eq!(shared, 3);
    for (marker, value) in &values {
        for (window, owner) in &owners {
            assert!(
                owner == marker || !value.contains(window),
                "{marker}: {owner}"
            );
        }
    }
}

#[test]
fn an_order_by_a_hidden_value_would_show_in_the_paired_worlds() {
    let worlds = messages().worlds;
    let page = &both("paired.lists.a")[0].steps[0].sent[0].body;
    for (world, is_reversed) in [("paired-a", false), ("paired-b", true)] {
        let shown = worlds[world].iter().map(|(_, message)| message);
        let mut shown: Vec<_> = shown.filter(|message| page.contains(&message.id)).collect();
        shown.sort_by_key(|message| &message.id);
        assert_eq!(shown.len(), 3);
        // Each of the six hidden values, by the order of the references.
        for hidden in 0..6 {
            let mut markers: Vec<_> = shown
                .iter()
                .map(|message| marker(message.values()[hidden].1))
                .collect();
            if is_reversed {
                markers.reverse();
            }
            assert!(markers.is_sorted(), "{world}, value {hidden}");
        }
    }
}

#[test]
fn a_new_set_of_keys_passes_the_same_table() {
    let dir = copy();
    let secrets: Vec<u8> = (0..=255).collect();
    generate(dir.path(), &mut &secrets[..]).unwrap();
    verify_all(dir.path());
    let published = json("keys.json");
    let new = fs::read_to_string(dir.path().join("keys.json")).unwrap();
    let new: BTreeMap<String, String> = serde_json::from_str(&new).unwrap();
    for (name, key) in &new {
        assert_ne!(published[name], key.as_str(), "{name}");
    }
    let suite = Suite::load(dir.path()).unwrap();
    let failed = replay_all(&suite).into_values().filter_map(Result::err);
    assert_eq!(failed.collect::<Vec<_>>(), []);

    // Without enough randomness nothing is written.
    let empty = TempDir::new().unwrap();
    let error = generate(empty.path(), &mut &secrets[..100]).unwrap_err();
    assert_eq!(error.to_string(), "failed to fill whole buffer");
    assert_eq!(fs::read_dir(empty.path()).unwrap().count(), 0);
}

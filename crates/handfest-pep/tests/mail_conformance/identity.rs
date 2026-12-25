//! One mailbox has one name: the accepted spellings, everything that is refused, and the directory.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::identity::{canonical_address, is_folder, is_id, Directory, DirectoryError, Mailbox};
use crate::runner::Trace;
use crate::{both, told, REFUSED};

/// The directory half of the published file, read without the loader of the example.
#[derive(Deserialize)]
struct Published {
    mailboxes: Vec<Mailbox>,
    aliases: Vec<BTreeMap<String, String>>,
    refused_directories: BTreeMap<String, Vec<Mailbox>>,
}

fn published() -> Published {
    let text = include_str!("../../examples/mail_conformance/suite/mailboxes.json");
    serde_json::from_str(text).unwrap()
}

fn directory() -> Directory {
    Directory::load(&published().mailboxes).unwrap()
}

/// The mailbox ID that a request of `tenant` for the address `written` gets.
fn named<'a>(directory: &'a Directory, tenant: &str, written: &str) -> Option<&'a str> {
    let address = canonical_address(written)?;
    let mailbox = directory.resolve(tenant, &address)?;
    Some(&mailbox.id)
}

#[test]
fn each_accepted_spelling_gives_the_one_id_of_its_mailbox() {
    let directory = directory();
    for (written, id) in [
        ("pilot@example.org", "m-alpha"),
        ("pilot@EXAMPLE.org", "m-alpha"),
        ("pilot@Example.Org", "m-alpha"),
        ("second@example.NET", "m-bravo"),
        ("post@xn--bcher-kva.example.org", "m-cedar"),
        ("post@XN--BCHER-KVA.example.org", "m-cedar"),
    ] {
        assert_eq!(named(&directory, "acme", written), Some(id), "{written}");
    }
    for mailbox in published().mailboxes {
        let found = named(&directory, &mailbox.tenant, &mailbox.address);
        assert_eq!(found, Some(mailbox.id.as_str()));
        assert_eq!(
            directory.by_id(&mailbox.id).unwrap().address,
            mailbox.address
        );
    }
    assert!(directory.by_id("m-none").is_none());
}

#[test]
fn an_alias_an_unknown_address_and_another_tenant_give_no_mailbox() {
    let directory = directory();
    let aliases = published().aliases;
    assert!(!aliases.is_empty());
    for alias in aliases {
        let address = alias["address"].as_str();
        assert_eq!(canonical_address(address).as_deref(), Some(address));
        assert_eq!(named(&directory, "acme", address), None, "{address}");
    }
    assert_eq!(named(&directory, "acme", "nobody@example.org"), None);
    // One address of tenant beta, asked for by each tenant.
    assert_eq!(
        named(&directory, "beta", "pilot@example.net"),
        Some("m-delta")
    );
    assert_eq!(named(&directory, "acme", "pilot@example.net"), None);
    assert_eq!(named(&directory, "beta", "pilot@example.org"), None);
}

#[test]
fn every_other_form_of_an_address_is_refused_and_not_repaired() {
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    for accepted in [
        format!("{}@example.org", "a".repeat(64)),
        "az.b_c-09@example.org".into(),
        format!("a@{label}.org"),
        format!("a@{long}"),
        "a@1.2".into(),
    ] {
        assert_eq!(canonical_address(&accepted), Some(accepted.clone()));
    }
    for refused in [
        // The local part.
        "Pilot@example.org",
        "@example.org",
        ".pilot@example.org",
        "pilot.@example.org",
        "pi..lot@example.org",
        "pilot+codes@example.org",
        "pilot%40example.org",
        "pil%6ft@example.org",
        "\"pilot\"@example.org",
        "pilot(inbox)@example.org",
        "Pilot <pilot@example.org>",
        "<pilot@example.org>",
        "pilot/x@example.org",
        "pilot*@example.org",
        "pil\u{f6}t@example.org",
        "\u{440}ilot@example.org",
        "pilo\u{74}\u{301}@example.org",
        // Blanks, anywhere.
        " pilot@example.org",
        "pilot@example.org ",
        "pilot @example.org",
        "pilot@ example.org",
        "\tpilot@example.org",
        "pilot@example.org\n",
        "pilot\u{a0}@example.org",
        // The domain.
        "pilot",
        "pilot@",
        "pilot@example",
        "pilot@example.org.",
        "pilot@.example.org",
        "pilot@example..org",
        "pilot@-example.org",
        "pilot@example-.org",
        "pilot@exam_ple.org",
        "pilot@example.org@example.org",
        "pilot@[192.0.2.1]",
        "pilot@ex\u{430}mple.org",
        "pilot@b\u{fc}cher.example.org",
        "pilot@example\u{3002}org",
        "pilot@\u{212a}example.org",
        "",
    ] {
        assert_eq!(canonical_address(refused), None, "{refused:?}");
    }
    for refused in [
        format!("{}@example.org", "a".repeat(65)),
        format!("a@{}.org", "a".repeat(64)),
        format!("a@{long}a"),
    ] {
        assert_eq!(canonical_address(&refused), None, "{refused:?}");
    }
}

#[test]
fn an_id_of_a_refused_form_is_refused() {
    assert!(is_id("m-alpha") && is_id("0") && is_id(&"a".repeat(64)));
    assert!(is_folder("inbox") && is_folder("in-1") && is_folder(&"a".repeat(32)));
    for refused in [
        "",
        "a/b",
        "/",
        "a*",
        "*",
        "Inbox",
        "in box",
        " inbox",
        "inbox ",
        "in%62ox",
        "a%2Fb",
        "in.box",
        "in_box",
        "inb\u{f6}x",
        "inbox\n",
        "..",
    ] {
        assert!(!is_id(refused), "{refused:?}");
        assert!(!is_folder(refused), "{refused:?}");
    }
    assert!(!is_id(&"a".repeat(65)) && !is_folder(&"a".repeat(33)));
}

#[test]
fn an_ambiguous_directory_is_refused() {
    let refused = published().refused_directories;
    let expected = [
        ("address-with-blank", DirectoryError::AddressForm),
        (
            "address-with-upper-case-domain",
            DirectoryError::AddressForm,
        ),
        (
            "address-with-upper-case-local-part",
            DirectoryError::AddressForm,
        ),
        ("mailbox-id-with-slash", DirectoryError::MailboxForm),
        ("mailbox-id-with-star", DirectoryError::MailboxForm),
        ("mailbox-id-with-upper-case", DirectoryError::MailboxForm),
        ("two-of-one-address", DirectoryError::DuplicateAddress),
        (
            "two-of-one-address-in-two-tenants",
            DirectoryError::DuplicateAddress,
        ),
        ("two-of-one-id", DirectoryError::DuplicateMailbox),
    ];
    assert_eq!(refused.len(), expected.len());
    for (name, error) in expected {
        let mailboxes = &refused[name];
        assert_eq!(Directory::load(mailboxes).unwrap_err(), error, "{name}");
        // The first entry alone is sound, so that the second one is what is refused.
        Directory::load(&mailboxes[..1]).unwrap();
        // The error names no entry.
        assert!(!error.to_string().contains("one@"), "{name}");
    }
}

/// Requires the one refusal that comes before every gate: no message, no charge, fixed words.
fn is_refused_early(step: &Trace, reason: &str, body: &str) {
    assert_eq!((step.receipts.len(), step.sent.len()), (1, 1));
    let (receipt, code, why, charged) = told(&step.receipts[0]);
    assert_eq!((code, &*why, charged), (Some("PreGate"), reason, 0));
    let words = (
        receipt.action(),
        receipt.resource_kind(),
        receipt.resource_id(),
    );
    assert_eq!(words, ("conformance.refused", "unresolved", "unresolved"));
    assert_eq!(step.sent[0].body, body);
    assert_eq!(step.opened, Vec::<String>::new());
}

#[test]
fn accepted_spellings_decide_once_and_others_never() {
    for run in both("id.domain-case") {
        // Three spellings, each in a read and in a list. Then a wait and a subscription, which
        // one message answers. The rest asks two of the spellings for headers.
        assert_eq!((run.steps.len(), run.steps[8].sent.len()), (14, 2));
        for (number, step) in run.steps[..6].iter().enumerate() {
            let first = &run.steps[number % 2];
            let (receipt, code, _, charged) = told(&step.receipts[0]);
            assert_eq!((code, charged), (None, 2));
            let one = told(&first.receipts[0]).0;
            assert_eq!(receipt.resource_id(), one.resource_id());
            assert_eq!(receipt.chain_ids(), one.chain_ids());
            assert_eq!(receipt.charges(), one.charges());
            assert_eq!(step.opened, first.opened);
            assert_eq!(step.sent[0].body, first.sent[0].body);
        }
    }
    let bad = r#"{"error":"bad_request"}"#;
    let unresolved = "resource_unavailable";
    for (id, steps, reason, body) in [
        ("id.local-case", 4, "bad_request", bad),
        ("id.subaddress", 4, "bad_request", bad),
        ("id.trailing-dot", 4, "bad_request", bad),
        ("id.blank", 10, "bad_request", bad),
        ("id.percent", 4, "bad_request", bad),
        ("id.literal", 4, "bad_request", bad),
        ("id.quoted", 4, "bad_request", bad),
        ("id.unicode", 4, "bad_request", bad),
        ("id.look-alikes", 8, "bad_request", bad),
        ("id.form", 19, "bad_request", bad),
        ("id.names", 30, "bad_request", bad),
        ("id.alias", 5, unresolved, REFUSED),
        ("id.unknown", 4, unresolved, REFUSED),
        ("id.unknown-names", 12, "bad_request", bad),
        ("id.form-first", 4, "bad_request", bad),
        ("id.near", 23, unresolved, REFUSED),
        ("id.other-tenant", 9, unresolved, REFUSED),
    ] {
        for run in both(id) {
            assert_eq!(run.steps.len(), steps, "{id}");
            for step in &run.steps {
                is_refused_early(step, reason, body);
            }
        }
    }
    // The ASCII form of an internationalized name is one name. Its mailbox is not in the grant.
    // A grant that writes the address, or another spelling of the ID, permits nothing.
    for (id, denied) in [
        ("id.idn-ascii", 0..4),
        ("id.grant-address", 2..7),
        ("id.grant-other-id", 2..7),
    ] {
        for run in both(id) {
            assert_eq!(run.steps.len(), denied.end);
            for step in &run.steps[denied.clone()] {
                let (_, code, _, charged) = told(&step.receipts[0]);
                assert_eq!((code, charged), (Some("ResourceOutsideMandate"), 0), "{id}");
                assert_eq!((step.opened.len(), &*step.sent[0].body), (0, REFUSED));
            }
        }
    }
}

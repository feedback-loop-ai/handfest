//! What must not be there: a second decision path, a socket, and any item of a draft outside the
//! review, the outbox and the handoff.

use std::fmt::{Debug, Display};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

use handfest_core::ast::encode_lower_hex;
use handfest_core::operation::OperationId;
use handfest_core::receipt::RefusalCode;
use handfest_pep::OperationError;
use serde_json::json;

use crate::codec::sha256;
use crate::draft::{AddressFault, Bound, DraftRefusal, Member};
use crate::draft_cases::Message;
use crate::fake_provider::FakeProvider;
use crate::host::{SourceUnavailable, Step};
use crate::outcome::{AdmitError, Cause, Changed, HostFailure, Outcome, PolicyCause, Refusal};
use crate::proposal::Proposal;
use crate::review::review;
use crate::world::{approve, parties, policy_bytes, text_for, World, END, SENDER, START, STRANGER};

/// Reads every file of the example's directory, also one that is added later.
#[test]
fn the_example_names_no_gate_and_no_socket() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/draft_send");
    let mut read = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let source = fs::read_to_string(&path).unwrap();
        for name in [
            "ResourceGate",
            "WaitGate",
            "GateEngine",
            "decide_profiled",
            "authorize_candidates",
            "std::net",
            "unix::net",
            "Socket",
            "TcpStream",
            "TcpListener",
            "UnixStream",
            "UnixListener",
        ] {
            assert!(!source.contains(name), "{} names {name}", path.display());
        }
        read += 1;
    }
    assert!(read >= 8, "the example was not read");
}

const BCC: &str = "marker-bcc-7f3a@example.net";
const SUBJECT: &str = "marker subject 91c4";
const BODY: &str = "marker body 5e02";
const CONTENT: &str = "marker content d8b6";
const BLINDING: &[u8; 32] = b"marker-blinding-000000000000a27e";

/// The items that only the review, the outbox and the handoff may hold.
const MARKERS: [&[u8]; 5] = [
    BCC.as_bytes(),
    SUBJECT.as_bytes(),
    BODY.as_bytes(),
    CONTENT.as_bytes(),
    BLINDING,
];

fn marked() -> Message {
    let mut message = Message::sample();
    message.fields.bcc = vec![BCC.to_string()];
    message.fields.subject = SUBJECT.to_string();
    message.fields.body = BODY.to_string();
    message.fields.blinding = *BLINDING;
    message.contents[0] = CONTENT.as_bytes().to_vec();
    message.fields.attachments[0].sha256 = sha256(CONTENT.as_bytes());
    message.fields.attachments[0].length = CONTENT.len() as u64;
    message
}

/// Whether the bytes hold a marker raw, as hex or as the list of numbers of a debug form.
fn holds(bytes: &[u8], marker: &[u8]) -> bool {
    let bytes = bytes.to_ascii_lowercase();
    let numbers = format!("{marker:?}");
    let forms = [
        marker,
        encode_lower_hex(marker).as_bytes(),
        numbers.trim_matches(['[', ']']).as_bytes(),
    ]
    .map(<[u8]>::to_vec);
    forms
        .iter()
        .any(|form| bytes.windows(form.len()).any(|part| part == &form[..]))
}

fn holds_none(bytes: &[u8], place: &str) {
    for marker in MARKERS {
        let named = String::from_utf8_lossy(marker);
        assert!(!holds(bytes, marker), "{place} holds {named}");
    }
}

fn error(shown: &mut Vec<String>, err: &(impl Debug + Display)) {
    shown.push(format!("{err} {err:?}"));
}

/// Everything that a refused proposal or draft says. The refused value is a marker or holds one.
fn refused_inputs(shown: &mut Vec<String>) {
    let proposal = json!({
        "version": 1, "from": "Desk@example.org", "to": [], "cc": [], "bcc": [BCC],
        "subject": SUBJECT, "body": BODY, "attachments": [{"name": "a", "type": "a/b"}],
    });
    let contents = || vec![CONTENT.as_bytes().to_vec()];
    let text = proposal.to_string();
    let read = Proposal::parse(text.as_bytes(), contents()).unwrap();
    shown.push(format!("{read:?}"));
    let mut named = proposal.clone();
    named[BODY] = json!(SUBJECT);
    let mut wrong = proposal;
    wrong["to"] = json!(BCC);
    let twice = text.replacen('{', &format!("{{\"{BODY}\": 1, \"{BODY}\": 2, "), 1);
    for input in [
        named.to_string(),
        wrong.to_string(),
        twice,
        format!("{text}{BODY}"),
    ] {
        error(
            shown,
            &Proposal::parse(input.as_bytes(), contents()).unwrap_err(),
        );
    }
    error(
        shown,
        &Proposal::parse(text.as_bytes(), Vec::new()).unwrap_err(),
    );
    let faults: [fn(&mut Message); 10] = [
        |m| m.fields.identity = format!("{BODY}\n"),
        |m| m.fields.from = BODY.to_string(),
        |m| m.fields.bcc[0] = format!("<{BCC}>"),
        |m| m.fields.bcc.push(BCC.to_string()),
        |m| m.fields.subject = format!("{SUBJECT}\n"),
        |m| m.fields.body = BODY.repeat(5_000),
        |m| m.fields.attachments[0].name = format!("{CONTENT}/"),
        |m| m.fields.attachments[0].media_type = CONTENT.to_string(),
        |m| m.contents[1] = CONTENT.as_bytes().to_vec(),
        |m| m.contents.push(CONTENT.as_bytes().to_vec()),
    ];
    for fault in faults {
        let mut message = marked();
        fault(&mut message);
        error(shown, &message.try_parcel().unwrap_err());
    }
}

/// Everything that admissions and dispatches of the marked draft say, refused and failed ones too.
fn runs(world: &World, provider: &mut FakeProvider, shown: &mut Vec<String>) {
    let message = marked();
    let approval = approve(&message.parcel());
    *world.trust.policy.borrow_mut() = Some(policy_bytes(STRANGER, "[]"));
    error(shown, &world.admit(&message, &approval).unwrap_err());
    *world.trust.policy.borrow_mut() = Some(policy_bytes(SENDER, "[]"));
    let none = message.parcel().draft().operation().clone();
    error(shown, &world.dispatch(&none, provider, |_| {}).unwrap_err());
    let operation = world.admitted(&message);
    let mut other = message.clone();
    other.fields.body.push('.');
    error(shown, &world.admit(&other, &approval).unwrap_err());
    let refused = world.admit(&other, &approve(&other.parcel()));
    error(shown, &refused.unwrap_err());
    let key = fs::read(world.key_file()).unwrap();
    world.stop_after(&operation, provider, Step::Authorized);
    for wrong in [&[0; 32][..], &[0; 9]] {
        fs::write(world.key_file(), wrong).unwrap();
        let failed = world.dispatch(&operation, provider, |_| {});
        error(shown, &failed.unwrap_err());
    }
    fs::write(world.key_file(), key).unwrap();
    let sent = world.dispatch(&operation, provider, |step| shown.push(format!("{step:?}")));
    error(shown, &sent.unwrap());
}

/// One marked send under another identity, whose kept draft is overwritten at `at`, or before its run.
fn changed_run(
    world: &World,
    identity: &str,
    at: Option<Step>,
    shown: &mut Vec<String>,
) -> OperationId {
    let mut message = marked();
    message.fields.identity = identity.to_string();
    let operation = world.admitted(&message);
    let draft = world.intent_dir(&operation).join("draft");
    let overwrite = || fs::write(&draft, BODY).unwrap();
    if at.is_none() {
        overwrite();
    }
    let mut provider = FakeProvider::accepting();
    let ended = world.dispatch(&operation, &mut provider, |step| {
        if Some(step) == at {
            overwrite();
        }
    });
    error(shown, &ended.unwrap());
    let again = world.dispatch(&operation, &mut provider, |_| {}).unwrap();
    error(shown, &again);
    assert_eq!(provider.calls, []);
    operation
}

#[test]
fn markers_appear_nowhere_forbidden() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let parcel = marked().parcel();
    let mut shown = vec![
        text_for(&parcel),
        format!("{parcel:?} {:?} {SourceUnavailable:?}", parcel.draft()),
        format!("{:?}", approve(&parcel)),
    ];
    refused_inputs(&mut shown);
    runs(&world, &mut provider, &mut shown);
    let changed = changed_run(&world, "send-changed", Some(Step::Claimed), &mut shown);
    changed_run(&world, "send-refused", None, &mut shown);
    assert_eq!(provider.effects.len(), 1);
    shown.push(format!("{provider:?}"));

    let contents = marked().contents;
    let screen = review(&parties(), parcel.canonical(), &contents, START, END).unwrap();
    shown.push(format!("{screen:?} {}", screen.text));
    for text in &shown {
        holds_none(text.as_bytes(), text);
    }
    for (path, bytes) in world.state() {
        if !path.starts_with(world.outbox_dir()) {
            holds_none(&bytes, &path.display().to_string());
        }
    }

    // The search finds each marker where it may stand: on the screen and in the outbox.
    let kept = world.intent_dir(parcel.draft().operation());
    let kept = [
        fs::read(kept.join("draft")),
        fs::read(kept.join("attachment-0")),
    ];
    let kept = kept.map(Result::unwrap).concat();
    for marker in MARKERS {
        assert!(holds(&kept, marker));
        let hidden = marker == CONTENT.as_bytes();
        assert!(holds(screen.screen.as_bytes(), marker) != hidden);
    }
    let line = fs::read(world.intent_dir(&changed).join("outcome")).unwrap();
    holds_none(&line, "a stored outcome");
}

const OPEN_HOST: &str = "HF210_OPEN_HOST";

/// Sends in a process of its own that takes no mode away, so that every mode is the outbox's.
#[test]
fn hf210_open_host_child() {
    let Some(root) = std::env::var_os(OPEN_HOST) else {
        return;
    };
    let world = World::at(Path::new(&root));
    world.outbox().create().unwrap();
    let operation = world.admitted(&Message::sample());
    let sent = world.dispatch(&operation, &mut FakeProvider::accepting(), |_| {});
    assert_eq!(sent.unwrap(), Outcome::Accepted);
}

#[test]
fn outbox_modes() {
    let world = World::new();
    fs::remove_dir(world.outbox_dir()).unwrap();
    let ran = Command::new("sh")
        .args(["-c", "umask 0 && exec \"$0\" --exact \"$1\" --nocapture"])
        .arg(std::env::current_exe().unwrap())
        .arg("leak_cases::hf210_open_host_child")
        .env(OPEN_HOST, &world.root)
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{printed}");
    let operation = Message::sample().parcel().draft().operation().clone();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    let intent = world.intent_dir(&operation);
    assert_eq!(mode(&world.outbox_dir()), 0o700);
    assert_eq!(mode(&intent), 0o700);
    let mut names = Vec::new();
    for entry in fs::read_dir(&intent).unwrap() {
        let path = entry.unwrap().path();
        assert_eq!(mode(&path), 0o600, "{}", path.display());
        names.push(path.file_name().unwrap().to_str().unwrap().to_string());
    }
    names.sort_unstable();
    let written = [
        "approval.json",
        "attachment-0",
        "attachment-1",
        "claim",
        "draft",
        "key-ref",
        "outcome",
    ];
    assert_eq!(names, written);
}

/// Each is a fixed text with a position or a fixed name. So nothing that an input chose can stand in
/// one.
#[test]
fn every_draft_refusal_is_a_fixed_text() {
    let member = Member::Bcc;
    let address = |fault| DraftRefusal::Address {
        member,
        position: 1,
        fault,
    };
    let drafts = [
        DraftRefusal::TooLarge(Bound::Input),
        DraftRefusal::TooLarge(Bound::Recipients),
        DraftRefusal::TooLarge(Bound::Subject),
        DraftRefusal::TooLarge(Bound::Body),
        DraftRefusal::TooLarge(Bound::Attachments),
        DraftRefusal::TooLarge(Bound::AttachmentName),
        DraftRefusal::TooLarge(Bound::MediaType),
        DraftRefusal::TooLarge(Bound::Content),
        DraftRefusal::Syntax,
        DraftRefusal::RepeatedMember,
        DraftRefusal::UnknownMember,
        DraftRefusal::MissingMember(Member::Subject),
        DraftRefusal::WrongKind(Member::Document),
        DraftRefusal::Version,
        address(AddressFault::Length),
        address(AddressFault::Form),
        DraftRefusal::DuplicateRecipient {
            member,
            position: 1,
        },
        DraftRefusal::NoRecipient,
        DraftRefusal::Subject,
        DraftRefusal::AttachmentName(1),
        DraftRefusal::MediaType(1),
        DraftRefusal::Content(1),
        DraftRefusal::ContentCount,
        DraftRefusal::Identity,
        DraftRefusal::Encoding,
    ];
    let drafts = drafts.map(|refusal| AdmitError::from(Refusal::Draft(refusal)).to_string());
    let expected = "\
the input is over its bound
the number of recipients is over its bound
the subject is over its bound
the body is over its bound
the number of attachments is over its bound
an attachment name is over its bound
a media type is over its bound
an attachment's content is over its bound
the input is not JSON in UTF-8
a member is repeated
a member is unknown
'subject' is missing
'document' has the wrong kind
the format version is not known
address 1 of 'bcc' has a wrong length
address 1 of 'bcc' has a wrong form
address 1 of 'bcc' is repeated
there is no recipient
the subject has a control character
the name of attachment 1 is refused
the media type of attachment 1 is refused
the content of attachment 1 is not the declared one
there is not one content for each attachment
the operation identity is refused
the bytes are not a canonical draft";
    assert_eq!(drafts, expected.lines().collect::<Vec<_>>()[..]);
}

/// None of these says that a message was sent or delivered, and unknown says neither.
#[test]
fn every_outcome_and_failure_is_a_fixed_text() {
    let outcomes = [
        Outcome::Refused(Refusal::NotThisApproval),
        Outcome::Refused(Refusal::Signature),
        Outcome::Refused(Refusal::Policy(PolicyCause::NoApplicableRule)),
        Outcome::Refused(Refusal::PolicyUnreadable),
        Outcome::Refused(Refusal::OtherDraft),
        Outcome::Refused(Refusal::IdentityMismatch),
        Outcome::Refused(Refusal::Window),
        Outcome::Denied(RefusalCode::RevokedKey),
        Outcome::NotHandedOff(Cause::Refused(RefusalCode::InvalidProof)),
        Outcome::NotHandedOff(Cause::Changed(Changed::Draft)),
        Outcome::Accepted,
        Outcome::ProviderRefused,
        Outcome::Unknown,
    ];
    let expected = "\
refused: the signed text does not approve this draft
refused: the approval does not verify
refused: the trust policy refuses: no-applicable-rule
refused: the trust policy cannot be read
refused: the operation identity has another draft
refused: the draft has another operation identity
refused: the validity window cannot be shown
denied: RevokedKey
not handed off: InvalidProof
not handed off: changed draft
accepted by the provider
refused by the provider
unknown";
    let outcomes = outcomes.map(|outcome| outcome.to_string());
    assert_eq!(outcomes, expected.lines().collect::<Vec<_>>()[..]);

    let failures = [
        HostFailure::NoIntent,
        HostFailure::Store,
        HostFailure::Policy,
        HostFailure::Revocations,
        HostFailure::Key,
        HostFailure::Undecided(OperationError::Conflict),
        HostFailure::NotRecorded,
    ];
    let expected = "\
the operation identity has no intent
the outbox cannot be read or written
the trust policy cannot be read
the revocations cannot be read
the commitment key cannot be read
no decision: the operation identity is already recorded for a different request
the outcome was not durably recorded";
    let failures = failures.map(|failure| AdmitError::from(failure).to_string());
    assert_eq!(failures, expected.lines().collect::<Vec<_>>()[..]);
}

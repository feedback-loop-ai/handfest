//! The canonical draft: its bytes, its equality and everything that is refused before a digest.

use handfest_core::ast::encode_lower_hex;
use handfest_core::operation::OperationId;
use serde_json::{json, Value};

use crate::codec::{encode, sha256, Parcel};
use crate::draft::{AddressFault, Attachment, Bound, Draft, DraftRefusal, Fields, Member};
use crate::proposal::Proposal;
use crate::world::World;

/// The items of a draft with the contents of its attachments, open to any change.
#[derive(Clone)]
pub(crate) struct Message {
    pub(crate) fields: Fields,
    pub(crate) contents: Vec<Vec<u8>>,
}

fn strings(texts: &[&str]) -> Vec<String> {
    texts.iter().map(ToString::to_string).collect()
}

fn entry(name: &str, media_type: &str, content: &[u8]) -> Attachment {
    Attachment {
        name: name.to_string(),
        media_type: media_type.to_string(),
        sha256: sha256(content),
        length: content.len() as u64,
    }
}

impl Message {
    /// A message that has every item. Its recipients are in the order of the encoding.
    pub(crate) fn sample() -> Self {
        let contents = vec![b"a,b\n1,2\n".to_vec(), b"synthetic".to_vec()];
        Self {
            fields: Fields {
                identity: "send-000102030405060708090a0b0c0d0e0f".to_string(),
                blinding: [0xb1; 32],
                from: "Desk@example.org".to_string(),
                to: strings(&["ada@example.net", "bob@example.net"]),
                cc: strings(&["cy@example.net"]),
                bcc: strings(&["dee@example.net"]),
                subject: "Your synthetic order".to_string(),
                body: "Dear example,\nit is ready.\n".to_string(),
                attachments: vec![
                    entry("order.csv", "text/csv", &contents[0]),
                    entry("note.txt", "text/plain", &contents[1]),
                ],
            },
            contents,
        }
    }

    /// Replaces the content at `at` with what the bytes then declare.
    fn set_content(&mut self, at: usize, content: &[u8]) {
        let old = &self.fields.attachments[at];
        self.fields.attachments[at] = entry(&old.name, &old.media_type, content);
        self.contents[at] = content.to_vec();
    }

    fn attach(&mut self, name: &str, content: &[u8]) {
        let added = entry(name, "text/plain", content);
        self.fields.attachments.push(added);
        self.contents.push(content.to_vec());
    }

    pub(crate) fn try_parcel(&self) -> Result<Parcel, DraftRefusal> {
        let draft = Draft::new(self.fields.clone())?;
        Parcel::new(encode(&draft), self.contents.clone())
    }

    pub(crate) fn parcel(&self) -> Parcel {
        self.try_parcel().unwrap()
    }
}

type Edit = (&'static str, fn(&mut Message));

/// Each bound item changed alone.
pub(crate) const EDITS: [Edit; 22] = [
    ("identity", |m| m.fields.identity.push('0')),
    ("blinding value", |m| m.fields.blinding[31] ^= 1),
    ("sender", |m| m.fields.from = "help@example.org".into()),
    ("sender's local case", |m| {
        m.fields.from = "desk@example.org".into();
    }),
    ("to added", |m| m.fields.to.push("eve@example.net".into())),
    ("to replaced", |m| m.fields.to[0] = "eve@example.net".into()),
    ("to removed", |m| drop(m.fields.to.pop())),
    ("cc removed", |m| m.fields.cc.clear()),
    ("cc replaced", |m| m.fields.cc[0] = "eve@example.net".into()),
    ("bcc removed", |m| m.fields.bcc.clear()),
    ("bcc replaced", |m| {
        m.fields.bcc[0] = "eve@example.net".into();
    }),
    ("cc moved to bcc", |m| m.fields.bcc.append(&mut m.fields.cc)),
    ("bcc moved to to", |m| m.fields.to.append(&mut m.fields.bcc)),
    ("subject", |m| m.fields.subject.push('s')),
    ("body", |m| m.fields.body.insert(0, ' ')),
    ("body's line endings", |m| {
        m.fields.body = m.fields.body.replace('\n', "\r\n");
    }),
    ("attachment name", |m| {
        m.fields.attachments[0].name = "orders.csv".into();
    }),
    ("attachment type", |m| {
        m.fields.attachments[0].media_type = "text/plain".into();
    }),
    ("attachment content", |m| m.set_content(0, b"a,b\n1,3\n")),
    ("attachment added", |m| m.attach("more.txt", b"")),
    ("attachment removed", |m| {
        m.fields.attachments.pop();
        m.contents.pop();
    }),
    ("attachments swapped", |m| {
        m.fields.attachments.swap(0, 1);
        m.contents.swap(0, 1);
    }),
];

/// The layout of the data model, written down here a second time without the encoder.
#[derive(Clone)]
struct Layout(Vec<u8>);

impl Layout {
    fn new() -> Self {
        Self(b"HANDFEST-EXAMPLE-DRAFT\0".to_vec()).number(1)
    }

    fn number(self, value: u64) -> Self {
        self.raw(&value.to_be_bytes())
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn text(self, text: &str) -> Self {
        self.number(text.len() as u64).raw(text.as_bytes())
    }

    fn list(self, texts: &[&str]) -> Self {
        let counted = self.number(texts.len() as u64);
        texts.iter().fold(counted, |layout, text| layout.text(text))
    }

    /// The smallest draft up to its sender.
    fn opened() -> Self {
        Self::new().text("s").raw(&[0; 32]).text("a@b.c")
    }
}

/// The digests were computed with Python's `hashlib` from the same layout.
#[test]
fn frozen_vectors() {
    let smallest = Message {
        fields: Fields {
            identity: "s".to_string(),
            blinding: [0; 32],
            from: "a@b.c".to_string(),
            to: Vec::new(),
            cc: Vec::new(),
            bcc: strings(&["d@e.f"]),
            subject: String::new(),
            body: String::new(),
            attachments: Vec::new(),
        },
        contents: Vec::new(),
    };
    let expected = Layout::opened()
        .list(&[])
        .list(&[])
        .list(&["d@e.f"])
        .text("")
        .text("")
        .number(0);
    let parcel = smallest.parcel();
    assert_eq!(parcel.canonical(), expected.0);
    assert_eq!(
        encode_lower_hex(&parcel.digest()),
        "468232a0f81c1e3d56141f28ba67ed857a2cacd38c95a51ffc10e201d00bdc5f"
    );

    let (table, note) = (b"a,b\n1,2\n", b"synthetic");
    let expected = Layout::new()
        .text("send-000102030405060708090a0b0c0d0e0f")
        .raw(&[0xb1; 32])
        .text("Desk@example.org")
        .list(&["ada@example.net", "bob@example.net"])
        .list(&["cy@example.net"])
        .list(&["dee@example.net"])
        .text("Your synthetic order")
        .text("Dear example,\nit is ready.\n")
        .number(2)
        .text("order.csv")
        .text("text/csv")
        .raw(&sha256(table))
        .number(8)
        .text("note.txt")
        .text("text/plain")
        .raw(&sha256(note))
        .number(9);
    let parcel = Message::sample().parcel();
    assert_eq!(parcel.canonical(), expected.0);
    assert_eq!(
        encode_lower_hex(&parcel.digest()),
        "5acbfac33c35e438ab60a4169de122b185c24a9db6c8e4560f3ed6c480964306"
    );
}

/// What a parcel says of its bytes is what they hold.
#[test]
fn a_parcel_is_read_from_its_bytes() {
    let message = Message::sample();
    let sent = message.parcel();
    let read = Parcel::new(sent.canonical().to_vec(), message.contents.clone()).unwrap();
    let operation = OperationId::parse(&message.fields.identity).unwrap();
    assert!(*read.draft().operation() == operation);
    assert_eq!(read.draft().fields().roles(), message.fields.roles());
    assert_eq!(read.contents(), message.contents);
}

/// A digest that a reader of the ledger sees confirms no guess at a hidden recipient.
#[test]
fn blinding_changes_the_digest() {
    let first = Message::sample();
    let mut second = first.clone();
    second.fields.blinding = [0xb2; 32];
    assert_ne!(first.parcel().digest(), second.parcel().digest());
}

#[test]
fn each_item_changes_the_digest() {
    let mut digests = vec![Message::sample().parcel().digest()];
    for (item, edit) in EDITS {
        let mut edited = Message::sample();
        edit(&mut edited);
        let digest = edited.parcel().digest();
        assert!(!digests.contains(&digest), "{item}");
        digests.push(digest);
    }
}

#[test]
fn order_and_domain_case_do_not() {
    let digest = Message::sample().parcel().digest();
    let mut reordered = Message::sample();
    reordered.fields.to.reverse();
    assert_eq!(reordered.parcel().digest(), digest);

    let mut spelled = Message::sample();
    spelled.fields.from = "Desk@EXAMPLE.org".to_string();
    spelled.fields.bcc[0] = "dee@Example.Net".to_string();
    assert_eq!(spelled.parcel().digest(), digest);
}

fn proposal() -> Value {
    json!({
        "version": 1,
        "from": "Desk@example.org",
        "to": ["ada@example.net"],
        "cc": [],
        "bcc": ["dee@example.net"],
        "subject": "Your synthetic order",
        "body": "Dear example",
        "attachments": [{"name": "note.txt", "type": "text/plain"}],
    })
}

fn read(input: &str) -> Result<Parcel, DraftRefusal> {
    let proposal = Proposal::parse(input.as_bytes(), vec![b"synthetic".to_vec()])?;
    proposal.into_parcel("send-1".to_string(), [0xb1; 32])
}

#[track_caller]
fn refuses(input: &str, cause: DraftRefusal) {
    assert_eq!(read(input).unwrap_err(), cause, "{input}");
}

const fn address(member: Member, position: usize, fault: AddressFault) -> DraftRefusal {
    DraftRefusal::Address {
        member,
        position,
        fault,
    }
}

const fn duplicate(member: Member, position: usize) -> DraftRefusal {
    DraftRefusal::DuplicateRecipient { member, position }
}

#[track_caller]
fn refuse_each<const N: usize>(changes: [(&str, Value, DraftRefusal); N]) {
    for (member, value, cause) in changes {
        let mut changed = proposal();
        changed[member] = value;
        refuses(&changed.to_string(), cause);
    }
}

/// With the attachments below, every input that a proposal can hold and no draft may, each with its
/// one cause.
#[test]
fn each_refused_input_has_its_cause() {
    read(&proposal().to_string()).unwrap();
    let kind = DraftRefusal::WrongKind;
    refuse_each([
        ("version", json!(2), DraftRefusal::Version),
        ("version", json!("1"), kind(Member::Version)),
        ("from", json!(["a@b.c"]), kind(Member::From)),
        ("to", json!("ada@example.net"), kind(Member::To)),
        ("to", json!([1]), kind(Member::To)),
        ("subject", json!("a\nBcc: b"), DraftRefusal::Subject),
        ("subject", json!("a\rb"), DraftRefusal::Subject),
        ("subject", json!("a\u{85}b"), DraftRefusal::Subject),
        (
            "from",
            json!("desk"),
            address(Member::From, 0, AddressFault::Length),
        ),
        (
            "cc",
            json!(["cy@example"]),
            address(Member::Cc, 0, AddressFault::Form),
        ),
        // In one role, and in two, whatever the letter case.
        (
            "to",
            json!(["ada@example.net", "Ada@example.net"]),
            duplicate(Member::To, 1),
        ),
        ("to", json!(["DEE@example.net"]), duplicate(Member::Bcc, 0)),
    ]);
    let mut nobody = proposal();
    (nobody["to"], nobody["bcc"]) = (json!([]), json!([]));
    refuses(&nobody.to_string(), DraftRefusal::NoRecipient);

    let text = proposal().to_string();
    refuses("[]", kind(Member::Document));
    refuses(&text[1..], DraftRefusal::Syntax);
    refuses(
        &text.replacen('{', "{\"body\": \"\", ", 1),
        DraftRefusal::RepeatedMember,
    );
    let not_utf8 = Proposal::parse(b"{\"version\": \xff}", Vec::new());
    assert_eq!(not_utf8.unwrap_err(), DraftRefusal::Syntax);
}

#[test]
fn each_refused_attachment_has_its_cause() {
    let kind = DraftRefusal::WrongKind(Member::Attachments);
    let (name, media_type) = (DraftRefusal::AttachmentName(0), DraftRefusal::MediaType(0));
    let missing = DraftRefusal::MissingMember;
    let entry = |name: &str, media_type: &str| json!([{"name": name, "type": media_type}]);
    let more = json!([{"name": "a", "type": "a/b", "path": "x"}]);
    let two = json!([{"name": "a", "type": "a/b"}, {"name": "b", "type": "a/b"}]);
    refuse_each([
        ("attachments", json!({}), kind),
        ("attachments", json!([1]), kind),
        ("attachments", json!([]), DraftRefusal::ContentCount),
        ("attachments", two, DraftRefusal::ContentCount),
        ("attachments", json!([{"name": "a"}]), missing(Member::Type)),
        (
            "attachments",
            json!([{"type": "a/b"}]),
            missing(Member::Name),
        ),
        ("attachments", more, DraftRefusal::UnknownMember),
        ("attachments", entry("a/b", "a/b"), name),
        ("attachments", entry("a\\b", "a/b"), name),
        ("attachments", entry("a\u{7f}", "a/b"), name),
        ("attachments", entry("a", "text"), media_type),
        ("attachments", entry("a", "Text/plain"), media_type),
        ("attachments", entry("a", "a/b/c"), media_type),
        ("attachments", entry("a", "a/"), media_type),
        ("attachments", entry("a", "/bc"), media_type),
        ("attachments", entry("a", "a/b; c=d"), media_type),
    ]);
    let mut named_twice = Message::sample();
    named_twice.fields.attachments[1].name = "order.csv".to_string();
    let refused = named_twice.try_parcel().unwrap_err();
    assert_eq!(refused, DraftRefusal::AttachmentName(1));
}

#[test]
fn each_member_is_required_and_no_other_is_known() {
    for member in [
        Member::Version,
        Member::From,
        Member::To,
        Member::Cc,
        Member::Bcc,
        Member::Subject,
        Member::Body,
        Member::Attachments,
    ] {
        let mut lacking = proposal();
        lacking.as_object_mut().unwrap().remove(member.name());
        refuses(&lacking.to_string(), DraftRefusal::MissingMember(member));
    }
}

/// The host draws both. An agent that chose one could reuse an identity or know the blinding value.
#[test]
fn a_proposal_cannot_name_identity_or_blinding() {
    for name in ["identity", "operation", "blinding", "digest"] {
        let mut named = proposal();
        named[name] = json!("send-1");
        refuses(&named.to_string(), DraftRefusal::UnknownMember);
    }
}

#[test]
fn malformed_addresses_are_refused() {
    let faulty = [
        "Ada <ada@example.net>",
        "\"ada\"@example.net",
        "ada@example.net ",
        "ada(x)@example.net",
        "*@example.net",
        "ada@*.net",
        "ada@example",
        "ada@.example.net",
        "ada@example..net",
        "ada@example.net.",
        "@example.net",
        "ada.example.net",
        "ada@b@example.net",
        "ada@ex_ample.net",
        "\u{e4}da@example.net",
        "ada@ex\u{e4}mple.net",
        "ada@example.net\n",
    ];
    for text in faulty {
        let mut message = Message::sample();
        message.fields.cc = strings(&["zoe@example.net", text]);
        let cause = address(Member::Cc, 1, AddressFault::Form);
        assert_eq!(message.try_parcel().unwrap_err(), cause, "{text}");
    }
}

/// Every character that an address or a media type may have is accepted, as it is given.
#[test]
fn every_allowed_character_is_accepted() {
    for text in ["ada.b_c+orders-Z9@example.net", "ada@ex-ample9.co-op.net"] {
        let mut message = Message::sample();
        message.fields.cc = strings(&[text]);
        assert_eq!(message.parcel().draft().fields().cc, [text]);
    }
    for text in ["audio/mp4", "application/vnd.ms-excel", "image/svg+xml"] {
        let mut message = Message::sample();
        message.fields.attachments[0].media_type = text.to_string();
        let parcel = message.parcel();
        assert_eq!(parcel.draft().fields().attachments[0].media_type, text);
    }
}

/// Sets one item of a message to a size.
type Resize = fn(&mut Message, usize);
/// Its smallest accepted size with the cause below it, and its largest with the cause above it.
type Limits = (usize, Option<DraftRefusal>, usize, DraftRefusal);

const SHORT: DraftRefusal = address(Member::Bcc, 0, AddressFault::Length);

const BOUNDS: [(&str, Resize, Limits); 10] = [
    (
        "identity",
        |m, size| m.fields.identity = "i".repeat(size),
        (1, Some(DraftRefusal::Identity), 128, DraftRefusal::Identity),
    ),
    (
        "address",
        |m, size| m.fields.bcc = vec![format!("{}@b.c", "a".repeat(size - 4))],
        (5, Some(SHORT), 256, SHORT),
    ),
    (
        "recipients",
        |m, size| {
            (m.fields.to, m.fields.cc) = (Vec::new(), Vec::new());
            m.fields.bcc = (0..size).map(|at| format!("r{at}@b.c")).collect();
        },
        (
            1,
            Some(DraftRefusal::NoRecipient),
            64,
            DraftRefusal::TooLarge(Bound::Recipients),
        ),
    ),
    // No role alone is over its bound here, and the decoder judges each role alone.
    (
        "recipients of all roles",
        |m, size| {
            let named =
                |role: &str, count| (0..count).map(|at| format!("{role}{at}@b.c")).collect();
            m.fields.to = named("t", size.div_ceil(3));
            m.fields.cc = named("c", (size + 1) / 3);
            m.fields.bcc = named("b", size / 3);
        },
        (
            1,
            Some(DraftRefusal::NoRecipient),
            64,
            DraftRefusal::TooLarge(Bound::Recipients),
        ),
    ),
    (
        "subject",
        |m, size| m.fields.subject = "s".repeat(size),
        (0, None, 1_024, DraftRefusal::TooLarge(Bound::Subject)),
    ),
    (
        "body",
        |m, size| m.fields.body = "b".repeat(size),
        (0, None, 65_536, DraftRefusal::TooLarge(Bound::Body)),
    ),
    (
        "attachments",
        |m, size| {
            (m.fields.attachments, m.contents) = (Vec::new(), Vec::new());
            (0..size).for_each(|at| m.attach(&format!("n{at}"), b""));
        },
        (0, None, 16, DraftRefusal::TooLarge(Bound::Attachments)),
    ),
    (
        "attachment name",
        |m, size| m.fields.attachments[0].name = "n".repeat(size),
        (
            1,
            Some(DraftRefusal::AttachmentName(0)),
            128,
            DraftRefusal::TooLarge(Bound::AttachmentName),
        ),
    ),
    (
        "media type",
        |m, size| m.fields.attachments[0].media_type = format!("t/{}", "s".repeat(size - 2)),
        (
            3,
            Some(DraftRefusal::MediaType(0)),
            128,
            DraftRefusal::TooLarge(Bound::MediaType),
        ),
    ),
    (
        "content",
        |m, size| m.set_content(0, &vec![b'c'; size]),
        (0, None, 1_048_576, DraftRefusal::TooLarge(Bound::Content)),
    ),
];

#[test]
fn bounds_and_one_beyond() {
    for (item, resize, (least, below, most, above)) in BOUNDS {
        let sized = |size| {
            let mut message = Message::sample();
            resize(&mut message, size);
            message
        };
        // The judge of a draft refuses alone what the decoder would refuse too.
        let judged = |size| Draft::new(sized(size).fields).map(drop);
        assert_eq!(judged(most), Ok(()), "{item}");
        assert_eq!(judged(most + 1), Err(above), "{item}");
        let sized = |size| sized(size).try_parcel();
        sized(least).unwrap_or_else(|cause| panic!("{item} of {least}: {cause}"));
        sized(most).unwrap_or_else(|cause| panic!("{item} of {most}: {cause}"));
        assert_eq!(sized(most + 1).unwrap_err(), above, "{item}");
        if let Some(below) = below {
            assert_eq!(sized(least - 1).unwrap_err(), below, "{item}");
        }
    }

    // Spaces after the document fill the input up to its bound.
    let text = proposal().to_string();
    let filled = |size: usize| format!("{text}{}", " ".repeat(size - text.len()));
    read(&filled(1_048_576)).unwrap();
    let over = read(&filled(1_048_577)).unwrap_err();
    assert_eq!(over, DraftRefusal::TooLarge(Bound::Input));
}

#[track_caller]
fn undecodable(layout: Layout, cause: DraftRefusal) {
    assert_eq!(Parcel::new(layout.0, Vec::new()).unwrap_err(), cause);
}

/// A count or length over its bound is refused as such, although nothing follows it.
#[test]
fn the_decoder_judges_a_length_before_it_reads() {
    let over = |bound| DraftRefusal::TooLarge(bound);
    let long = |member| address(member, 0, AddressFault::Length);
    let named = || Layout::new().text("s").raw(&[0; 32]);
    let nobody = || Layout::opened().list(&[]).list(&[]).list(&["d@e.f"]);
    let entry = || nobody().text("").text("").number(1);
    for beyond in [1, u64::MAX] {
        let above = |max: u64| max.saturating_add(beyond);
        undecodable(Layout::new().number(above(128)), DraftRefusal::Identity);
        undecodable(named().number(above(256)), long(Member::From));
        undecodable(Layout::opened().number(above(64)), over(Bound::Recipients));
        undecodable(
            Layout::opened().number(1).number(above(256)),
            long(Member::To),
        );
        undecodable(nobody().number(above(1_024)), over(Bound::Subject));
        undecodable(nobody().text("").number(above(65_536)), over(Bound::Body));
        undecodable(
            nobody().text("").text("").number(above(16)),
            over(Bound::Attachments),
        );
        undecodable(entry().number(above(128)), over(Bound::AttachmentName));
        undecodable(entry().text("n").number(above(128)), over(Bound::MediaType));
        let content = entry().text("n").text("a/b").raw(&[0; 32]);
        undecodable(content.number(above(1_048_576)), over(Bound::Content));
    }
}

#[test]
fn the_decoder_accepts_only_what_the_encoder_writes() {
    let finished = |layout: Layout| layout.text("").text("").number(0);
    let good = finished(
        Layout::opened()
            .list(&["a@b.c", "d@e.f"])
            .list(&[])
            .list(&[]),
    );
    Parcel::new(good.0.clone(), Vec::new()).unwrap();

    for end in 0..good.0.len() {
        undecodable(Layout(good.0[..end].to_vec()), DraftRefusal::Encoding);
    }
    undecodable(good.clone().raw(&[0]), DraftRefusal::Encoding);
    let mut magic = good.clone();
    magic.0[0] = b'h';
    undecodable(magic, DraftRefusal::Encoding);
    let mut version = good;
    version.0[30] = 2;
    undecodable(version.clone(), DraftRefusal::Version);
    // The name and the end are judged on their own, before what follows them.
    version.0[0] = b'h';
    undecodable(version, DraftRefusal::Encoding);
    let nobody = finished(Layout::opened().list(&[]).list(&[]).list(&[]));
    undecodable(nobody.clone(), DraftRefusal::NoRecipient);
    undecodable(nobody.raw(&[0]), DraftRefusal::Encoding);

    let unsorted = Layout::opened()
        .list(&["d@e.f", "a@b.c"])
        .list(&[])
        .list(&[]);
    undecodable(finished(unsorted), DraftRefusal::Encoding);
    let upper = Layout::opened().list(&["a@B.c"]).list(&[]).list(&[]);
    undecodable(finished(upper), DraftRefusal::Encoding);
    let not_utf8 = Layout::opened().list(&["a@b.c"]).list(&[]).list(&[]);
    undecodable(not_utf8.number(1).raw(&[0xff]), DraftRefusal::Encoding);
}

/// Equal messages are two drafts, each with an identity and a blinding value that the host drew.
#[test]
fn two_drafts_of_one_proposal_differ() {
    let world = World::new();
    let mut drawn = 0;
    let mut entropy = || {
        drawn += 1;
        [drawn; 32]
    };
    let mut draft = || {
        let input = proposal().to_string();
        let proposal = Proposal::parse(input.as_bytes(), vec![b"synthetic".to_vec()]).unwrap();
        world.host().draft(proposal, &mut entropy).unwrap()
    };
    let (first, second) = (draft(), draft());
    let items = |parcel: &Parcel| {
        let fields = parcel.draft().fields();
        (fields.identity.clone(), fields.blinding)
    };
    let identity = |byte: &str| format!("send-{}", byte.repeat(16));
    assert_eq!(items(&first), (identity("01"), [2; 32]));
    assert_eq!(items(&second), (identity("03"), [4; 32]));
    assert_ne!(first.digest(), second.digest());
}

//! What an agent proposes: the items of a message as JSON, with the contents of its attachments
//! beside it. It has no member for an operation identity or a blinding value, which the host draws.

use std::collections::BTreeMap;
use std::fmt;

use handfest_core::exact_json::{parse_exact_json, reject_unknown_keys, ExactJson, JsonError};

use crate::codec::{encode, sha256, Parcel};
use crate::draft::{Attachment, Bound, Draft, DraftRefusal, Fields, Member};

const MAX_PROPOSAL_BYTES: usize = 1_048_576;
/// The number that a proposal of the one known format carries.
const VERSION: &str = "1";
const MEMBERS: [Member; 8] = [
    Member::Version,
    Member::From,
    Member::To,
    Member::Cc,
    Member::Bcc,
    Member::Subject,
    Member::Body,
    Member::Attachments,
];

type Object = BTreeMap<String, ExactJson>;

/// The proposed items. [`Draft::new`] judges them once the host has drawn its two values.
pub(crate) struct Proposal {
    from: String,
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    subject: String,
    body: String,
    attachments: Vec<Attachment>,
    contents: Vec<Vec<u8>>,
}

impl Proposal {
    /// Reads the JSON `input`. `contents` holds one content for each entry of its attachments.
    pub(crate) fn parse(input: &[u8], contents: Vec<Vec<u8>>) -> Result<Self, DraftRefusal> {
        if input.len() > MAX_PROPOSAL_BYTES {
            return Err(DraftRefusal::TooLarge(Bound::Input));
        }
        let input = std::str::from_utf8(input).map_err(|_| DraftRefusal::Syntax)?;
        let root = parse_exact_json(input).map_err(|err| match err {
            JsonError::DuplicateKey(_) => DraftRefusal::RepeatedMember,
            _ => DraftRefusal::Syntax,
        })?;
        let document = object(&root, Member::Document)?;
        // The version decides what the other members mean, so it is judged first.
        let ExactJson::Number(version) = member(document, Member::Version)? else {
            return Err(DraftRefusal::WrongKind(Member::Version));
        };
        if version.as_str() != VERSION {
            return Err(DraftRefusal::Version);
        }
        only(document, &MEMBERS)?;
        let entries = array(document, Member::Attachments)?;
        if entries.len() != contents.len() {
            return Err(DraftRefusal::ContentCount);
        }
        let attachments = entries.iter().zip(&contents);
        let attachments = attachments.map(|(entry, content)| attachment(entry, content));
        Ok(Self {
            from: text_of(document, Member::From)?,
            to: texts(document, Member::To)?,
            cc: texts(document, Member::Cc)?,
            bcc: texts(document, Member::Bcc)?,
            subject: text_of(document, Member::Subject)?,
            body: text_of(document, Member::Body)?,
            attachments: attachments.collect::<Result<_, _>>()?,
            contents,
        })
    }

    /// Joins the two values that the host drew and gives the judged draft with its contents.
    pub(crate) fn into_parcel(
        self,
        identity: String,
        blinding: [u8; 32],
    ) -> Result<Parcel, DraftRefusal> {
        let draft = Draft::new(Fields {
            identity,
            blinding,
            from: self.from,
            to: self.to,
            cc: self.cc,
            bcc: self.bcc,
            subject: self.subject,
            body: self.body,
            attachments: self.attachments,
        })?;
        Parcel::new(encode(&draft), self.contents)
    }
}

/// Shows no item.
impl fmt::Debug for Proposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proposal").finish_non_exhaustive()
    }
}

fn attachment(entry: &ExactJson, content: &[u8]) -> Result<Attachment, DraftRefusal> {
    let entry = object(entry, Member::Attachments)?;
    only(entry, &[Member::Name, Member::Type])?;
    Ok(Attachment {
        name: text_of(entry, Member::Name)?,
        media_type: text_of(entry, Member::Type)?,
        sha256: sha256(content),
        length: content.len() as u64,
    })
}

fn only(object: &Object, known: &[Member]) -> Result<(), DraftRefusal> {
    let names: Vec<&str> = known.iter().map(|member| member.name()).collect();
    // The error of the reader quotes the name that the input chose, so it is dropped.
    reject_unknown_keys(object, &names, "proposal").map_err(|_| DraftRefusal::UnknownMember)
}

fn member(object: &Object, named: Member) -> Result<&ExactJson, DraftRefusal> {
    let value = object.get(named.name());
    value.ok_or(DraftRefusal::MissingMember(named))
}

fn object(value: &ExactJson, named: Member) -> Result<&Object, DraftRefusal> {
    value.as_object().ok_or(DraftRefusal::WrongKind(named))
}

fn array(object: &Object, named: Member) -> Result<&[ExactJson], DraftRefusal> {
    let ExactJson::Array(items) = member(object, named)? else {
        return Err(DraftRefusal::WrongKind(named));
    };
    Ok(items)
}

fn text(value: &ExactJson, named: Member) -> Result<String, DraftRefusal> {
    let text = value.as_str().ok_or(DraftRefusal::WrongKind(named))?;
    Ok(text.to_string())
}

fn text_of(object: &Object, named: Member) -> Result<String, DraftRefusal> {
    text(member(object, named)?, named)
}

fn texts(object: &Object, named: Member) -> Result<Vec<String>, DraftRefusal> {
    let items = array(object, named)?.iter();
    items.map(|item| text(item, named)).collect()
}

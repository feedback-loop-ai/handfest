//! One message that a sender may approve, and the one place that judges its fields.
//!
//! Every bound is a choice of this example. No provider or mail standard is the source of a number.

use std::collections::BTreeSet;
use std::fmt;

use handfest_core::operation::OperationId;

/// The shortest address is `a@b.c`.
const MIN_ADDRESS_BYTES: usize = 5;
pub(crate) const MAX_ADDRESS_BYTES: usize = 256;
/// Over the three roles together.
pub(crate) const MAX_RECIPIENTS: usize = 64;
pub(crate) const MAX_SUBJECT_BYTES: usize = 1_024;
pub(crate) const MAX_BODY_BYTES: usize = 65_536;
pub(crate) const MAX_ATTACHMENTS: usize = 16;
pub(crate) const MAX_NAME_BYTES: usize = 128;
pub(crate) const MAX_MEDIA_TYPE_BYTES: usize = 128;
const MAX_CONTENT_BYTES: u64 = 1_048_576;

/// A value that is over its upper bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    Input,
    Recipients,
    Subject,
    Body,
    Attachments,
    AttachmentName,
    MediaType,
    Content,
}

impl Bound {
    const fn name(self) -> &'static str {
        match self {
            Self::Input => "the input",
            Self::Recipients => "the number of recipients",
            Self::Subject => "the subject",
            Self::Body => "the body",
            Self::Attachments => "the number of attachments",
            Self::AttachmentName => "an attachment name",
            Self::MediaType => "a media type",
            Self::Content => "an attachment's content",
        }
    }
}

/// The fixed names of the members of a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Member {
    Document,
    Version,
    From,
    To,
    Cc,
    Bcc,
    Subject,
    Body,
    Attachments,
    Name,
    Type,
}

impl Member {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Version => "version",
            Self::From => "from",
            Self::To => "to",
            Self::Cc => "cc",
            Self::Bcc => "bcc",
            Self::Subject => "subject",
            Self::Body => "body",
            Self::Attachments => "attachments",
            Self::Name => "name",
            Self::Type => "type",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressFault {
    /// Judged before the form.
    Length,
    Form,
}

/// Why there is no draft, and so no digest and no intent. It names positions, counted from zero,
/// and fixed member names, and never a value or a name that the input chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DraftRefusal {
    TooLarge(Bound),
    Syntax,
    RepeatedMember,
    UnknownMember,
    MissingMember(Member),
    WrongKind(Member),
    Version,
    Address {
        member: Member,
        position: usize,
        fault: AddressFault,
    },
    DuplicateRecipient {
        member: Member,
        position: usize,
    },
    NoRecipient,
    Subject,
    AttachmentName(usize),
    MediaType(usize),
    /// The content at this position does not have the declared length or digest.
    Content(usize),
    /// Another number of contents than of attachment entries.
    ContentCount,
    Identity,
    /// Bytes that this example would not have written.
    Encoding,
}

impl fmt::Display for DraftRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(bound) => write!(f, "{} is over its bound", bound.name()),
            Self::Syntax => f.write_str("the input is not JSON in UTF-8"),
            Self::RepeatedMember => f.write_str("a member is repeated"),
            Self::UnknownMember => f.write_str("a member is unknown"),
            Self::MissingMember(member) => write!(f, "'{}' is missing", member.name()),
            Self::WrongKind(member) => write!(f, "'{}' has the wrong kind", member.name()),
            Self::Version => f.write_str("the format version is not known"),
            Self::Address {
                member,
                position,
                fault,
            } => {
                let member = member.name();
                let fault = match fault {
                    AddressFault::Length => "length",
                    AddressFault::Form => "form",
                };
                write!(f, "address {position} of '{member}' has a wrong {fault}")
            }
            Self::DuplicateRecipient { member, position } => {
                write!(f, "address {position} of '{}' is repeated", member.name())
            }
            Self::NoRecipient => f.write_str("there is no recipient"),
            Self::Subject => f.write_str("the subject has a control character"),
            Self::AttachmentName(at) => write!(f, "the name of attachment {at} is refused"),
            Self::MediaType(at) => write!(f, "the media type of attachment {at} is refused"),
            Self::Content(at) => {
                write!(f, "the content of attachment {at} is not the declared one")
            }
            Self::ContentCount => f.write_str("there is not one content for each attachment"),
            Self::Identity => f.write_str("the operation identity is refused"),
            Self::Encoding => f.write_str("the bytes are not a canonical draft"),
        }
    }
}

impl std::error::Error for DraftRefusal {}

/// One attachment entry. The content is not part of a draft, its digest and length are.
#[derive(Clone)]
pub(crate) struct Attachment {
    pub(crate) name: String,
    pub(crate) media_type: String,
    pub(crate) sha256: [u8; 32],
    pub(crate) length: u64,
}

/// The items of a draft before they are judged. It has no debug form, because it holds them all.
#[derive(Clone)]
pub(crate) struct Fields {
    pub(crate) identity: String,
    pub(crate) blinding: [u8; 32],
    pub(crate) from: String,
    pub(crate) to: Vec<String>,
    pub(crate) cc: Vec<String>,
    pub(crate) bcc: Vec<String>,
    pub(crate) subject: String,
    pub(crate) body: String,
    pub(crate) attachments: Vec<Attachment>,
}

impl Fields {
    /// The three roles in the order of the encoding.
    pub(crate) fn roles(&self) -> [(Member, &[String]); 3] {
        [
            (Member::To, &self.to),
            (Member::Cc, &self.cc),
            (Member::Bcc, &self.bcc),
        ]
    }
}

/// A message whose every item was judged and normalized. [`Self::new`] is its only constructor.
pub(crate) struct Draft {
    fields: Fields,
    operation: OperationId,
}

impl Draft {
    /// Refuses the first faulty item. It turns domains to lower case and sorts the recipients of
    /// each role, and changes nothing else.
    pub(crate) fn new(mut fields: Fields) -> Result<Self, DraftRefusal> {
        let operation = OperationId::parse(&fields.identity).map_err(|_| DraftRefusal::Identity)?;
        fields.from = address(&fields.from, Member::From, 0)?;
        judge_recipients(&fields)?;
        for (member, list) in [
            (Member::To, &mut fields.to),
            (Member::Cc, &mut fields.cc),
            (Member::Bcc, &mut fields.bcc),
        ] {
            for (position, recipient) in list.iter_mut().enumerate() {
                *recipient = address(recipient, member, position)?;
            }
            list.sort_unstable();
        }
        within(fields.subject.len(), MAX_SUBJECT_BYTES, Bound::Subject)?;
        if fields.subject.chars().any(char::is_control) {
            return Err(DraftRefusal::Subject);
        }
        within(fields.body.len(), MAX_BODY_BYTES, Bound::Body)?;
        judge_attachments(&fields.attachments)?;
        Ok(Self { fields, operation })
    }

    pub(crate) const fn fields(&self) -> &Fields {
        &self.fields
    }

    pub(crate) const fn operation(&self) -> &OperationId {
        &self.operation
    }
}

/// Shows no item.
impl fmt::Debug for Draft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Draft").finish_non_exhaustive()
    }
}

const fn within(len: usize, max: usize, bound: Bound) -> Result<(), DraftRefusal> {
    if len > max {
        return Err(DraftRefusal::TooLarge(bound));
    }
    Ok(())
}

/// Returns the address with its domain in lower case and its local part as given.
fn address(raw: &str, member: Member, position: usize) -> Result<String, DraftRefusal> {
    let refused = |fault| DraftRefusal::Address {
        member,
        position,
        fault,
    };
    if !(MIN_ADDRESS_BYTES..=MAX_ADDRESS_BYTES).contains(&raw.len()) {
        return Err(refused(AddressFault::Length));
    }
    let form = || refused(AddressFault::Form);
    let (local, domain) = raw.split_once('@').ok_or_else(form)?;
    let label = |text: &str, others: &[u8]| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || others.contains(&byte))
    };
    let well_formed = label(local, b"._+-")
        && domain.contains('.')
        && domain.split('.').all(|part| label(part, b"-"));
    if !well_formed {
        return Err(form());
    }
    Ok(format!("{local}@{}", domain.to_ascii_lowercase()))
}

/// Judges the number of recipients, and that no two are equal without regard to letter case.
fn judge_recipients(fields: &Fields) -> Result<(), DraftRefusal> {
    let count = fields.roles().iter().map(|(_, list)| list.len()).sum();
    within(count, MAX_RECIPIENTS, Bound::Recipients)?;
    if count == 0 {
        return Err(DraftRefusal::NoRecipient);
    }
    let mut seen = BTreeSet::new();
    for (member, list) in fields.roles() {
        for (position, recipient) in list.iter().enumerate() {
            if !seen.insert(recipient.to_ascii_lowercase()) {
                return Err(DraftRefusal::DuplicateRecipient { member, position });
            }
        }
    }
    Ok(())
}

fn judge_attachments(attachments: &[Attachment]) -> Result<(), DraftRefusal> {
    within(attachments.len(), MAX_ATTACHMENTS, Bound::Attachments)?;
    let mut names = BTreeSet::new();
    for (position, entry) in attachments.iter().enumerate() {
        within(entry.name.len(), MAX_NAME_BYTES, Bound::AttachmentName)?;
        let forbidden = |c: char| c.is_control() || matches!(c, '/' | '\\');
        if entry.name.is_empty() || entry.name.contains(forbidden) || !names.insert(&entry.name) {
            return Err(DraftRefusal::AttachmentName(position));
        }
        let media_type = &entry.media_type;
        within(media_type.len(), MAX_MEDIA_TYPE_BYTES, Bound::MediaType)?;
        if !is_media_type(media_type) {
            return Err(DraftRefusal::MediaType(position));
        }
        if entry.length > MAX_CONTENT_BYTES {
            return Err(DraftRefusal::TooLarge(Bound::Content));
        }
    }
    Ok(())
}

/// `type/subtype` in lower case without parameters.
fn is_media_type(raw: &str) -> bool {
    let byte = |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'+' | b'-');
    let part = |text: &str| !text.is_empty() && text.bytes().all(byte);
    raw.split_once('/')
        .is_some_and(|(kind, subtype)| part(kind) && part(subtype))
}

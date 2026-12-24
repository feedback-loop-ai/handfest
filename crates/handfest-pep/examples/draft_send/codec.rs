//! The canonical bytes of a draft, their strict decoder and the verification of the attachments'
//! contents against them.
//!
//! Every integer is 8 bytes big-endian. Every text carries its length and every list its count, so
//! no two drafts share bytes.

use std::fmt;

use handfest_core::ast::MandateId;
use handfest_core::operation::MAX_OPERATION_ID_BYTES;

use crate::draft::{
    AddressFault, Attachment, Bound, Draft, DraftRefusal, Fields, Member, MAX_ADDRESS_BYTES,
    MAX_ATTACHMENTS, MAX_BODY_BYTES, MAX_MEDIA_TYPE_BYTES, MAX_NAME_BYTES, MAX_RECIPIENTS,
    MAX_SUBJECT_BYTES,
};

const MAGIC: &[u8] = b"HANDFEST-EXAMPLE-DRAFT\0";
const FORMAT_VERSION: u64 = 1;

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    *MandateId::sha256(bytes).as_bytes()
}

pub(crate) fn encode(draft: &Draft) -> Vec<u8> {
    let fields = draft.fields();
    let mut out = MAGIC.to_vec();
    write_u64(&mut out, FORMAT_VERSION);
    write_text(&mut out, &fields.identity);
    out.extend_from_slice(&fields.blinding);
    write_text(&mut out, &fields.from);
    for (_, recipients) in fields.roles() {
        write_len(&mut out, recipients.len());
        for recipient in recipients {
            write_text(&mut out, recipient);
        }
    }
    write_text(&mut out, &fields.subject);
    write_text(&mut out, &fields.body);
    write_len(&mut out, fields.attachments.len());
    for entry in &fields.attachments {
        write_text(&mut out, &entry.name);
        write_text(&mut out, &entry.media_type);
        out.extend_from_slice(&entry.sha256);
        write_u64(&mut out, entry.length);
    }
    out
}

fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn write_len(out: &mut Vec<u8>, len: usize) {
    write_u64(out, len as u64);
}

fn write_text(out: &mut Vec<u8>, text: &str) {
    write_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

/// Accepts only the bytes that [`encode`] would write again for what they hold.
pub(crate) fn decode(bytes: &[u8]) -> Result<Draft, DraftRefusal> {
    let mut reader = Reader { rest: bytes };
    if reader.take(MAGIC.len())? != MAGIC {
        return Err(DraftRefusal::Encoding);
    }
    if reader.u64()? != FORMAT_VERSION {
        return Err(DraftRefusal::Version);
    }
    // In the order of the encoding.
    let fields = Fields {
        identity: reader.text(MAX_OPERATION_ID_BYTES, DraftRefusal::Identity)?,
        blinding: reader.array()?,
        from: reader.address(Member::From, 0)?,
        to: reader.recipients(Member::To)?,
        cc: reader.recipients(Member::Cc)?,
        bcc: reader.recipients(Member::Bcc)?,
        subject: reader.text(MAX_SUBJECT_BYTES, DraftRefusal::TooLarge(Bound::Subject))?,
        body: reader.text(MAX_BODY_BYTES, DraftRefusal::TooLarge(Bound::Body))?,
        attachments: reader.attachments()?,
    };
    if !reader.rest.is_empty() {
        return Err(DraftRefusal::Encoding);
    }
    let draft = Draft::new(fields)?;
    // An unsorted list or an upper-case domain is another spelling of the same draft.
    if encode(&draft) != bytes {
        return Err(DraftRefusal::Encoding);
    }
    Ok(draft)
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], DraftRefusal> {
        let split = self.rest.split_at_checked(len);
        let (taken, rest) = split.ok_or(DraftRefusal::Encoding)?;
        self.rest = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DraftRefusal> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    fn u64(&mut self) -> Result<u64, DraftRefusal> {
        self.array().map(u64::from_be_bytes)
    }

    /// A count or a length, judged before anything is reserved or read for it.
    fn len(&mut self, max: usize, over: DraftRefusal) -> Result<usize, DraftRefusal> {
        let len = usize::try_from(self.u64()?).ok();
        len.filter(|len| *len <= max).ok_or(over)
    }

    fn text(&mut self, max: usize, over: DraftRefusal) -> Result<String, DraftRefusal> {
        let len = self.len(max, over)?;
        let text = std::str::from_utf8(self.take(len)?).map_err(|_| DraftRefusal::Encoding)?;
        Ok(text.to_string())
    }

    fn address(&mut self, member: Member, position: usize) -> Result<String, DraftRefusal> {
        let over = DraftRefusal::Address {
            member,
            position,
            fault: AddressFault::Length,
        };
        self.text(MAX_ADDRESS_BYTES, over)
    }

    fn recipients(&mut self, member: Member) -> Result<Vec<String>, DraftRefusal> {
        let count = self.len(MAX_RECIPIENTS, DraftRefusal::TooLarge(Bound::Recipients))?;
        (0..count).map(|at| self.address(member, at)).collect()
    }

    fn attachments(&mut self) -> Result<Vec<Attachment>, DraftRefusal> {
        let count = self.len(MAX_ATTACHMENTS, DraftRefusal::TooLarge(Bound::Attachments))?;
        (0..count).map(|_| self.attachment()).collect()
    }

    fn attachment(&mut self) -> Result<Attachment, DraftRefusal> {
        let long_name = DraftRefusal::TooLarge(Bound::AttachmentName);
        let long_type = DraftRefusal::TooLarge(Bound::MediaType);
        Ok(Attachment {
            name: self.text(MAX_NAME_BYTES, long_name)?,
            media_type: self.text(MAX_MEDIA_TYPE_BYTES, long_type)?,
            sha256: self.array()?,
            length: self.u64()?,
        })
    }
}

/// The one verification of contents: one for each attachment entry, and each of the declared length
/// and digest.
pub(crate) fn verify_contents(draft: &Draft, contents: &[Vec<u8>]) -> Result<(), DraftRefusal> {
    let entries = &draft.fields().attachments;
    if contents.len() != entries.len() {
        return Err(DraftRefusal::ContentCount);
    }
    for (position, (entry, content)) in entries.iter().zip(contents).enumerate() {
        if content.len() as u64 != entry.length {
            return Err(DraftRefusal::Content(position));
        }
        if sha256(content) != entry.sha256 {
            return Err(DraftRefusal::Content(position));
        }
    }
    Ok(())
}

/// The canonical bytes of a draft, what they say and the contents that they name.
///
/// [`Self::new`] is its only constructor, so no parcel holds content that its bytes do not name.
pub(crate) struct Parcel {
    canonical: Vec<u8>,
    draft: Draft,
    contents: Vec<Vec<u8>>,
}

impl Parcel {
    pub(crate) fn new(canonical: Vec<u8>, contents: Vec<Vec<u8>>) -> Result<Self, DraftRefusal> {
        let draft = decode(&canonical)?;
        verify_contents(&draft, &contents)?;
        Ok(Self {
            canonical,
            draft,
            contents,
        })
    }

    pub(crate) fn canonical(&self) -> &[u8] {
        &self.canonical
    }

    pub(crate) const fn draft(&self) -> &Draft {
        &self.draft
    }

    pub(crate) fn contents(&self) -> &[Vec<u8>] {
        &self.contents
    }

    /// What the sender approves.
    pub(crate) fn digest(&self) -> [u8; 32] {
        sha256(&self.canonical)
    }
}

/// Shows no item, no byte and no content.
impl fmt::Debug for Parcel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parcel").finish_non_exhaustive()
    }
}

//! What the sender reads before signing. It runs on the sender's side, from the bytes that the
//! sender received, and takes neither the digest nor the text to sign from anyone.
//!
//! Every label is a fixed text that stands alone on its line from the first column and ends with a
//! colon. Every value is on indented lines of its own in quotes, so none can pass for a label or
//! for another field.

use std::fmt::{self, Write as _};

use handfest_core::ast::{encode_lower_hex, try_format_rfc3339_utc};

use crate::approval::{approval_text, digest_text, Parties};
use crate::codec::Parcel;
use crate::draft::Attachment;
use crate::outcome::Refusal;

/// The most characters between the quotes of one line.
const CHUNK: usize = 72;

/// The screen and the one text that the sender signs together with the shown window.
pub(crate) struct Review {
    pub(crate) screen: String,
    pub(crate) text: String,
}

/// Shows neither. The screen holds every item of the draft.
impl fmt::Debug for Review {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Review").finish_non_exhaustive()
    }
}

/// Shows every bound item of the draft, the text to be signed and the validity window.
pub(crate) fn review(
    parties: &Parties,
    canonical: &[u8],
    contents: &[Vec<u8>],
    valid_from: i64,
    valid_until: i64,
) -> Result<Review, Refusal> {
    let parcel = Parcel::new(canonical.to_vec(), contents.to_vec())?;
    let fields = parcel.draft().fields();
    let text = approval_text(parties, &fields.from, parcel.digest())?;
    let time = |seconds| try_format_rfc3339_utc(seconds).map_err(|_| Refusal::Window);
    let (from, until) = (time(valid_from)?, time(valid_until)?);

    let mut screen = Screen::default();
    screen.label("Handfest example draft, format 1");
    screen.field("Operation", &fields.identity);
    screen.field("Blinding value", &encode_lower_hex(&fields.blinding));
    screen.field("From", &fields.from);
    for (label, recipients) in ["To", "Cc", "Bcc"].into_iter().zip(fields.roles()) {
        screen.fields(label, recipients.1.iter().map(String::as_str));
    }
    screen.field("Subject", &fields.subject);
    screen.fields("Body", fields.body.split_inclusive('\n'));
    for (number, entry) in (1..).zip(&fields.attachments) {
        screen.attachment(number, entry);
    }
    screen.field("Approval digest", &digest_text(parcel.digest()));
    screen.label("Text to be signed");
    for line in text.lines() {
        screen.signed_line(line);
    }
    screen.field("Valid from", &from);
    screen.field("Valid until", &until);
    Ok(Review {
        screen: screen.0,
        text,
    })
}

#[derive(Default)]
struct Screen(String);

impl Screen {
    fn label(&mut self, label: &str) {
        self.0.push_str(label);
        self.0.push_str(":\n");
    }

    fn field(&mut self, label: &str, value: &str) {
        self.fields(label, Some(value).into_iter());
    }

    fn fields<'a>(&mut self, label: &str, values: impl Iterator<Item = &'a str>) {
        self.label(label);
        let before = self.0.len();
        for value in values.filter(|value| !value.is_empty()) {
            self.value(value);
        }
        if self.0.len() == before {
            self.0.push_str("  (none)\n");
        }
    }

    /// Writes one value in chunks, the first after two spaces and each further one after a `+` too.
    /// No escape is split.
    fn value(&mut self, value: &str) {
        let mut chunk = String::new();
        let mut start = "  \"";
        for c in value.chars() {
            let piece = escaped(c);
            if chunk.len() + piece.len() > CHUNK {
                let _ = writeln!(self.0, "{start}{chunk}\"");
                chunk.clear();
                start = "  +\"";
            }
            chunk.push_str(&piece);
        }
        let _ = writeln!(self.0, "{start}{chunk}\"");
    }

    fn attachment(&mut self, number: usize, entry: &Attachment) {
        self.field(&format!("Attachment {number} name"), &entry.name);
        self.field(
            &format!("Attachment {number} media type"),
            &entry.media_type,
        );
        self.field(
            &format!("Attachment {number} length"),
            &entry.length.to_string(),
        );
        let digest = encode_lower_hex(&entry.sha256);
        self.field(&format!("Attachment {number} SHA-256"), &digest);
    }

    /// The text as it is signed, not wrapped. Its own backslashes are already written as two, so a
    /// single one before `u{` is always the review's.
    fn signed_line(&mut self, line: &str) {
        self.0.push_str("| ");
        for c in line.chars() {
            if is_plain(c) {
                self.0.push(c);
            } else {
                self.0.push_str(&code_point(c));
            }
        }
        self.0.push('\n');
    }
}

const fn is_plain(c: char) -> bool {
    matches!(c, ' '..='~')
}

fn code_point(c: char) -> String {
    format!("\\u{{{:X}}}", u32::from(c))
}

fn escaped(c: char) -> String {
    match c {
        '\\' => "\\\\".to_string(),
        '"' => "\\\"".to_string(),
        '\n' => "\\n".to_string(),
        '\r' => "\\r".to_string(),
        '\t' => "\\t".to_string(),
        c if is_plain(c) => c.to_string(),
        c => code_point(c),
    }
}

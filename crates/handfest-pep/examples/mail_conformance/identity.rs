//! How the server names a mailbox: the accepted forms of an address and of an ID, and the directory
//! that turns one into the other.
//!
//! Nothing else makes a mailbox ID from an address. One change is made, to the case of the ASCII
//! letters of the domain. Everything else outside the accepted form is refused and never repaired.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

/// One entry of the directory. The ID is the server's own stable name, which is never used again.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mailbox {
    pub(crate) id: String,
    pub(crate) tenant: String,
    pub(crate) address: String,
}

/// Why a directory is not served. It names no entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectoryError {
    /// A mailbox ID outside its form, for example with a `/` or a `*`.
    MailboxForm,
    /// An address outside the accepted form, or with an upper-case letter in its domain.
    AddressForm,
    DuplicateMailbox,
    DuplicateAddress,
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MailboxForm => "a mailbox ID is not of the accepted form",
            Self::AddressForm => "a mailbox address is not of the accepted form",
            Self::DuplicateMailbox => "two mailboxes have one ID",
            Self::DuplicateAddress => "two mailboxes have one address",
        })
    }
}

impl std::error::Error for DirectoryError {}

/// The mailboxes of every tenant by their one address. It knows no alias.
#[derive(Debug)]
pub(crate) struct Directory(BTreeMap<String, Mailbox>);

impl Directory {
    pub(crate) fn load(mailboxes: &[Mailbox]) -> Result<Self, DirectoryError> {
        let mut by_address = BTreeMap::<String, Mailbox>::new();
        for mailbox in mailboxes {
            if !is_id(&mailbox.id) {
                return Err(DirectoryError::MailboxForm);
            }
            if canonical_address(&mailbox.address).as_ref() != Some(&mailbox.address) {
                return Err(DirectoryError::AddressForm);
            }
            if by_address.values().any(|known| known.id == mailbox.id) {
                return Err(DirectoryError::DuplicateMailbox);
            }
            let known = by_address.insert(mailbox.address.clone(), mailbox.clone());
            if known.is_some() {
                return Err(DirectoryError::DuplicateAddress);
            }
        }
        Ok(Self(by_address))
    }

    /// The mailbox of `tenant` with exactly this address, which [`canonical_address`] gave.
    pub(crate) fn resolve(&self, tenant: &str, address: &str) -> Option<&Mailbox> {
        let found = self.0.get(address)?;
        (found.tenant == tenant).then_some(found)
    }

    /// The mailbox with this ID, for the server's own side. No request names one.
    pub(crate) fn by_id(&self, id: &str) -> Option<&Mailbox> {
        self.0.values().find(|mailbox| mailbox.id == id)
    }
}

/// The one form of an accepted address, or nothing for every other text.
pub(crate) fn canonical_address(text: &str) -> Option<String> {
    let (local, domain) = text.split_once('@')?;
    let is_local = (1..=64).contains(&local.len())
        && local.split('.').all(|part| !part.is_empty())
        && local
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    let is_domain =
        domain.len() <= 253 && domain.contains('.') && domain.split('.').all(is_domain_label);
    (is_local && is_domain).then(|| format!("{local}@{}", domain.to_ascii_lowercase()))
}

fn is_domain_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Whether `text` has the form of a mailbox ID and of a message ID.
pub(crate) fn is_id(text: &str) -> bool {
    has_form(text, 64)
}

pub(crate) fn is_folder(text: &str) -> bool {
    has_form(text, 32)
}

fn has_form(text: &str, most: usize) -> bool {
    (1..=most).contains(&text.len())
        && text
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

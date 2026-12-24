//! The synthetic messages, what is served of each, and the two facts that the server vouches for.
//!
//! [`Message::code`] is the one reader of a stored code. Every path that serves, lists, searches or
//! offers one goes through it.

use std::collections::BTreeMap;
use std::fmt;

use handfest_core::ast::Scalar;
use handfest_core::profile::{ProfileFacts, ProfileObservation};
use handfest_pep::{Clock, FactProvider, FactQuery, FactsUnavailable, ListView, ViewUnavailable};
use serde::Deserialize;

use crate::closed::Part;
use crate::identity::{is_id, Mailbox};

const FROM_DOMAIN: &str = "message.from.domain";
const DMARC: &str = "message.auth.dmarc";
const STORE: &str = "mail.store";
const AUTHENTICATOR: &str = "mail.authenticator";
/// How long the server lets a read of its own state count.
const MAX_AGE_SECONDS: u64 = 30;
const PREVIEW_CHARACTERS: usize = 32;

/// One synthetic message as the published file states it. It never changes once it is stored.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Message {
    pub(crate) id: String,
    /// Stated for a message of a world. One that arrives gets its folder from its step.
    pub(crate) folder: Option<String>,
    sender_name: String,
    sender: String,
    recipient_name: String,
    subject: String,
    date: String,
    body: String,
    /// Whatever was extracted as the code, of any form.
    code: Option<String>,
    /// What the DMARC check gave when the message arrived.
    dmarc: String,
}

impl Message {
    /// The stored code, if it is 4 to 12 ASCII letters and digits. Any other text is no code.
    fn code(&self) -> Option<&str> {
        let code = self.code.as_deref()?;
        let is_code =
            (4..=12).contains(&code.len()) && code.bytes().all(|byte| byte.is_ascii_alphanumeric());
        is_code.then_some(code)
    }

    /// The value of one part, or none where the message does not carry it.
    fn part(&self, recipient: &str, part: Part) -> Option<String> {
        match part {
            Part::Code => self.code().map(str::to_string),
            Part::Headers => Some(format!(
                "From: {} <{}>\nTo: {} <{recipient}>\nSubject: {}\nDate: {}",
                self.sender_name, self.sender, self.recipient_name, self.subject, self.date
            )),
            Part::Body => Some(self.body.clone()),
            Part::Preview => Some(self.body.chars().take(PREVIEW_CHARACTERS).collect()),
        }
    }

    /// What follows the at sign, and nothing where there is none.
    fn sender_domain(&self) -> &str {
        self.sender.split_once('@').map_or("", |(_, domain)| domain)
    }
}

/// What the server's side can do to one fact of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Fault {
    Missing,
    Unknown,
    Unverified,
    /// The value names the producer of the other fact.
    Producer,
    /// The value was read for another message.
    OtherMessage,
    #[serde(rename = "read_seconds_ago")]
    ReadSecondsAgo(u32),
}

/// Why a message is not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreError {
    NoMailbox,
    /// A folder that is not one of the server's fixed set.
    NoFolder,
    /// A message ID outside its form, for example with a `/`.
    MessageForm,
    /// An ID is never used again.
    RepeatedMessage,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoMailbox => "there is no such mailbox",
            Self::NoFolder => "there is no such folder",
            Self::MessageForm => "a message ID is not of the accepted form",
            Self::RepeatedMessage => "a message ID is used twice",
        })
    }
}

impl std::error::Error for StoreError {}

pub(crate) struct Stored {
    message: Message,
    /// The address of its mailbox.
    recipient: String,
}

pub(crate) struct Store {
    folders: Vec<String>,
    /// By resource ID. Nothing is ever removed or changed.
    messages: BTreeMap<String, Stored>,
    /// By resource ID and fact.
    faults: BTreeMap<(String, String), Fault>,
    on_observe: Box<dyn Fn()>,
}

pub(crate) fn folder_id(mailbox: &str, folder: &str) -> String {
    format!("mailbox/{mailbox}/{folder}")
}

/// The last part of a resource ID, which is all that a caller is told of it.
pub(crate) fn last_part(resource_id: &str) -> &str {
    resource_id
        .rsplit_once('/')
        .map_or(resource_id, |(_, last)| last)
}

impl Store {
    pub(crate) fn new(folders: Vec<String>) -> Self {
        Self {
            folders,
            messages: BTreeMap::new(),
            faults: BTreeMap::new(),
            on_observe: Box::new(|| {}),
        }
    }

    /// Stores `message` for good and returns its resource ID.
    pub(crate) fn add(
        &mut self,
        mailbox: &Mailbox,
        folder: &str,
        message: Message,
    ) -> Result<String, StoreError> {
        if !self.folders.iter().any(|known| known == folder) {
            return Err(StoreError::NoFolder);
        }
        if !is_id(&message.id) {
            return Err(StoreError::MessageForm);
        }
        let id = format!("{}/{}", folder_id(&mailbox.id, folder), message.id);
        if self.messages.contains_key(&id) {
            return Err(StoreError::RepeatedMessage);
        }
        let recipient = mailbox.address.clone();
        let stored = Stored { message, recipient };
        self.messages.insert(id.clone(), stored);
        Ok(id)
    }

    /// Whether the message carries `part`, so that an event of it can be offered.
    pub(crate) fn carries(&self, resource_id: &str, part: Part) -> bool {
        self.served(resource_id, part).is_some()
    }

    fn served(&self, resource_id: &str, part: Part) -> Option<(&Stored, String)> {
        let stored = self.messages.get(resource_id)?;
        let value = stored.message.part(&stored.recipient, part)?;
        Some((stored, value))
    }

    /// Sets or clears the fault of one fact, also of a message that has not arrived yet.
    pub(crate) fn set_fault(&mut self, resource_id: &str, fact: &str, fault: Option<Fault>) {
        let of = (resource_id.to_string(), fact.to_string());
        match fault {
            Some(fault) => self.faults.insert(of, fault),
            None => self.faults.remove(&of),
        };
    }

    /// Has `hook` run on every observation, after the values were read.
    pub(crate) fn on_observe(&mut self, hook: Box<dyn Fn()>) {
        self.on_observe = hook;
    }

    /// Opens one part of one message. A message that lacks the part does not open, exactly like one
    /// that does not exist.
    pub(crate) fn open<'a, C: Clock>(
        &'a self,
        clock: &'a C,
        resource_id: &str,
        part: Part,
    ) -> Result<View<'a, C>, ViewUnavailable> {
        let (stored, value) = self.served(resource_id, part).ok_or(ViewUnavailable)?;
        Ok(View {
            store: self,
            clock,
            stored,
            value,
        })
    }

    /// Opens a folder of the fixed set. `opened` gets each message of which a field is read.
    pub(crate) fn open_folder<'a, C: Clock>(
        &'a self,
        clock: &'a C,
        folder_id: &str,
        opened: &'a mut Vec<String>,
    ) -> Result<FolderView<'a, C>, ViewUnavailable> {
        let mut folders = self.folders.iter();
        if !folders.any(|folder| folder == last_part(folder_id)) {
            return Err(ViewUnavailable);
        }
        let inside = format!("{folder_id}/");
        let rows = self.messages.iter();
        let rows = rows.filter(|(id, _)| id.starts_with(&inside));
        Ok(FolderView {
            store: self,
            clock,
            rows: rows.map(|(id, stored)| (id.as_str(), stored)).collect(),
            opened,
        })
    }

    /// States the asked facts of one message, each from the server's own record of it.
    fn facts(
        &self,
        clock: &impl Clock,
        stored: &Stored,
        query: &FactQuery<'_>,
    ) -> Result<ProfileFacts, FactsUnavailable> {
        let resource_id = &query.request.resource_id;
        let message = &stored.message;
        let mut facts = ProfileFacts::new();
        for (field, value, producer, other) in [
            (FROM_DOMAIN, message.sender_domain(), STORE, AUTHENTICATOR),
            (DMARC, &message.dmarc, AUTHENTICATOR, STORE),
        ] {
            if !query.fields.contains(&field) {
                continue;
            }
            let mut observation = ProfileObservation {
                value: Scalar::Str(value.to_string()),
                unit: None,
                producer: producer.into(),
                resource_kind: "message".into(),
                resource_id: resource_id.clone(),
                observed_at: clock.now_unix(),
                max_age_seconds: MAX_AGE_SECONDS,
                profile: query.profile.digest(),
            };
            // Each field is stated once, so nothing here is a duplicate.
            let _ = match self.faults.get(&(resource_id.clone(), field.to_string())) {
                None => facts.insert_verified(field, observation),
                Some(Fault::Missing) => Ok(()),
                Some(Fault::Unknown) => facts.insert_unknown(field),
                Some(Fault::Unverified) => facts.insert_unverified(field),
                Some(Fault::Producer) => {
                    observation.producer = other.into();
                    facts.insert_verified(field, observation)
                }
                Some(Fault::OtherMessage) => {
                    observation.resource_id.push_str("-other");
                    facts.insert_verified(field, observation)
                }
                Some(Fault::ReadSecondsAgo(ago)) => {
                    observation.observed_at -= i64::from(*ago);
                    facts.insert_verified(field, observation)
                }
            };
        }
        (self.on_observe)();
        Ok(facts)
    }
}

/// One part of one message, which nothing can change while the call borrows the store.
pub(crate) struct View<'a, C> {
    store: &'a Store,
    clock: &'a C,
    stored: &'a Stored,
    value: String,
}

impl<C> View<'_, C> {
    /// The value of the part. Call it inside a gate's use alone.
    pub(crate) fn value(&self) -> String {
        self.value.clone()
    }
}

impl<C: Clock> FactProvider for View<'_, C> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        self.store.facts(self.clock, self.stored, query)
    }
}

/// Every message of one folder, handed over without regard to the term or the cursor.
pub(crate) struct FolderView<'a, C> {
    store: &'a Store,
    clock: &'a C,
    rows: Vec<(&'a str, &'a Stored)>,
    opened: &'a mut Vec<String>,
}

impl<'a, C: Clock> ListView for FolderView<'a, C> {
    type Row = (&'a str, &'a Stored);

    fn candidates(&mut self) -> Result<Vec<(String, Self::Row)>, ViewUnavailable> {
        let rows = self.rows.iter();
        Ok(rows.map(|row| (row.0.to_string(), *row)).collect())
    }

    /// The two facts are about the message and not about an action, so every action gets one answer.
    fn facts(
        &mut self,
        (_, stored): &Self::Row,
        query: &FactQuery<'_>,
    ) -> Result<ProfileFacts, FactsUnavailable> {
        self.store.facts(self.clock, stored, query)
    }

    fn field(&mut self, (id, stored): &Self::Row, name: &str) -> Option<String> {
        if self.opened.last().map(String::as_str) != Some(*id) {
            self.opened.push((*id).to_string());
        }
        let part = match name {
            "code" => Part::Code,
            "headers" => Part::Headers,
            "body" => Part::Body,
            "preview" => Part::Preview,
            // The one other field of the description is the reference.
            _ => return Some(last_part(id).to_string()),
        };
        stored.message.part(&stored.recipient, part)
    }

    /// The order of the references themselves, which say nothing about the messages.
    fn order_value(&mut self, reference: &str) -> String {
        reference.to_string()
    }

    fn matches(&mut self, term: &str, values: &[(&str, &str)]) -> bool {
        values.iter().any(|(_, value)| value.contains(term))
    }
}

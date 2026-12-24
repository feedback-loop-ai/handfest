//! All that an adapter may name: the closed operations and replies, and the seam of an adapter.
//!
//! No type here has a member for a caller, a tenant or a fact.

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

/// A part of a message that a read, a wait or a subscription asks for.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub(crate) enum Part {
    Code,
    Headers,
    Body,
    Preview,
}

impl Part {
    pub(crate) fn named(word: &str) -> Option<Self> {
        match word {
            "code" => Some(Self::Code),
            "headers" => Some(Self::Headers),
            "body" => Some(Self::Body),
            "preview" => Some(Self::Preview),
            _ => None,
        }
    }
}

/// A word must be written as a JSON text. A derived reader alone also takes an object with the word
/// as its one member.
impl TryFrom<String> for Part {
    type Error = &'static str;

    fn try_from(word: String) -> Result<Self, Self::Error> {
        Self::named(&word).ok_or("no such part")
    }
}

/// What a list can show of a message. `Ref` is its opaque reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub(crate) enum Field {
    Code,
    Headers,
    Body,
    Preview,
    Ref,
}

impl TryFrom<String> for Field {
    type Error = &'static str;

    fn try_from(word: String) -> Result<Self, Self::Error> {
        Ok(match Part::named(&word) {
            Some(Part::Code) => Self::Code,
            Some(Part::Headers) => Self::Headers,
            Some(Part::Body) => Self::Body,
            Some(Part::Preview) => Self::Preview,
            None if word == "ref" => Self::Ref,
            None => return Err("no such field"),
        })
    }
}

/// Every value is as the request wrote it, and untrusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Operation {
    Read {
        address: String,
        folder: String,
        message: String,
        part: Part,
    },
    /// A search is a list with a term.
    List {
        address: String,
        folder: String,
        fields: Vec<Field>,
        limit: u32,
        term: Option<String>,
        cursor: Option<String>,
    },
    /// Answered by the first event that is shown, or by its end.
    Wait {
        address: String,
        folder: String,
        part: Part,
    },
    Subscribe {
        address: String,
        folder: String,
        part: Part,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) message: String,
    /// In the order asked.
    pub(crate) fields: Vec<(Field, String)>,
}

/// Everything that a caller is ever sent. Its JSON form is the body that both transports carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reply {
    Data {
        message: String,
        part: Part,
        value: String,
    },
    Page {
        rows: Vec<Row>,
        next: Option<String>,
    },
    Event {
        message: String,
        part: Part,
        value: String,
    },
    /// A wait or subscription has ended. It gives no cause.
    Ended,
    Refused,
    BadRequest,
    Unavailable,
}

/// Where a reply goes: the answer of a request, or the open stream of a subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    Answer,
    Stream,
}

/// One wire form. A value of this trait holds no state and is given nothing but wire input and
/// replies, so it has nothing to decide with.
pub(crate) trait Adapter {
    type Input;
    type Output;
    /// What a later reply must repeat of the request. Whoever holds the connection keeps it.
    type Id;

    /// The operation that `input` states, or none for a badly formed request.
    fn parse(&self, input: &Self::Input) -> (Self::Id, Option<Operation>);
    fn frame(&self, id: &Self::Id, channel: Channel, reply: &Reply) -> Self::Output;
}

impl Serialize for Reply {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut members = serializer.serialize_map(None)?;
        match self {
            Self::Data {
                message,
                part,
                value,
            }
            | Self::Event {
                message,
                part,
                value,
            } => {
                members.serialize_entry("message", message)?;
                members.serialize_entry(part, value)?;
            }
            Self::Page { rows, next } => {
                members.serialize_entry("rows", rows)?;
                if let Some(next) = next {
                    members.serialize_entry("next", next)?;
                }
            }
            Self::Ended => members.serialize_entry("ended", &true)?,
            Self::Refused => members.serialize_entry("error", "refused")?,
            Self::BadRequest => members.serialize_entry("error", "bad_request")?,
            Self::Unavailable => members.serialize_entry("error", "unavailable")?,
        }
        members.end()
    }
}

impl Serialize for Row {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut members = serializer.serialize_map(None)?;
        members.serialize_entry("message", &self.message)?;
        for (field, value) in &self.fields {
            members.serialize_entry(field, value)?;
        }
        members.end()
    }
}

/// A value that must be written as a JSON object. A derived reader alone also takes an array for a
/// struct, by position.
pub(crate) struct Object<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for Members<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, members: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(members)).map(Object)
            }
        }

        deserializer.deserialize_map(Members(PhantomData))
    }
}

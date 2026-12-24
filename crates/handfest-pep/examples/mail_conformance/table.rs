//! The typed form of the case table, `suite/cases.json`.
//!
//! A member that the format does not have, a repeated one and a step that no server could perform are
//! refused when the table is read. An expectation that a step does not state is none.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use handfest_core::profile::{ProfileDigest, ProfileRef};
use serde::de::Error;
use serde::{Deserialize, Deserializer};

use crate::closed::{Field, Operation, Part};
use crate::fixtures::{read, FixtureError, Names};
use crate::store::{Fault, Message};

/// The one version that this reader knows.
pub(crate) const VERSION: &str = "handfest.mail-conformance/v1";
pub(crate) const FILE: &str = "cases.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Table {
    version: String,
    pub(crate) profile: Pin,
    pub(crate) start: Start,
    pub(crate) sessions: Names<SessionSpec>,
    #[serde(deserialize_with = "distinct")]
    pub(crate) cases: Vec<Case>,
}

impl Table {
    pub(crate) fn load(dir: &Path) -> Result<Self, FixtureError> {
        let table: Self = read(dir, FILE)?;
        if table.version == VERSION {
            Ok(table)
        } else {
            Err(FixtureError::Version)
        }
    }
}

/// The definition that every grant and the server use.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pin {
    id: String,
    sha256: String,
}

impl Pin {
    pub(crate) fn reference(&self) -> Result<ProfileRef, FixtureError> {
        let digest = ProfileDigest::parse(&self.sha256).ok();
        let reference = digest.and_then(|digest| ProfileRef::new(&*self.id, digest).ok());
        reference.ok_or(FixtureError::ProfileDigest)
    }
}

/// The clocks at the start of every case and the bounds of the wait gate.
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    pub(crate) time: i64,
    pub(crate) monotonic_seconds: u64,
    pub(crate) max_open: usize,
    pub(crate) max_open_per_caller: usize,
    pub(crate) max_lifetime_seconds: u64,
    pub(crate) max_revocation_age_seconds: u64,
}

/// Who is calling, as the server's authentication established it, and what it presents.
#[derive(Deserialize)]
#[serde(try_from = "SessionText")]
pub(crate) struct SessionSpec {
    pub(crate) key: String,
    pub(crate) tenant: String,
    pub(crate) grants: Vec<String>,
    /// Those of `grants` whose signature is presented changed.
    pub(crate) damaged: Vec<String>,
    /// All that this caller may see of the fixtures, or none.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the tests alone search for what is hidden")
    )]
    pub(crate) sees: Option<Sees>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionText {
    key: String,
    tenant: String,
    grants: Vec<String>,
    #[serde(default)]
    damaged: Vec<String>,
    sees: Option<Sees>,
}

impl TryFrom<SessionText> for SessionSpec {
    type Error = &'static str;

    fn try_from(text: SessionText) -> Result<Self, &'static str> {
        if !text.damaged.iter().all(|name| text.grants.contains(name)) {
            return Err("a damaged grant is not among the grants");
        }
        Ok(Self {
            key: text.key,
            tenant: text.tenant,
            grants: text.grants,
            damaged: text.damaged,
            sees: text.sees,
        })
    }
}

/// The parts of the messages of one mailbox that a caller may see.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the tests alone search for what is hidden")
)]
pub(crate) struct Sees {
    pub(crate) mailbox: String,
    pub(crate) parts: Vec<Part>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Case {
    pub(crate) id: String,
    pub(crate) world: String,
    /// The case whose replies this one must repeat, byte for byte at each step.
    pub(crate) same_replies_as: Option<String>,
    /// The IDs of messages of which no session of this case may see anything.
    #[serde(default)]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the tests alone search for what is hidden")
    )]
    pub(crate) unseen: Vec<String>,
    pub(crate) steps: Vec<Step>,
}

/// One action, what happens inside it, and everything that must follow.
#[derive(Deserialize)]
#[serde(try_from = "StepText")]
pub(crate) struct Step {
    pub(crate) action: Action,
    pub(crate) during: Option<(Point, Act)>,
    /// The ledger fails for this step alone.
    pub(crate) ledger_fault: bool,
    pub(crate) expected: Expected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepText {
    action: Action,
    during: Option<During>,
    #[serde(default)]
    ledger_fault: bool,
    #[serde(default)]
    replies: Vec<ExpectedReply>,
    #[serde(default)]
    records: Vec<Record>,
    #[serde(default)]
    left_out: Vec<ExpectedRow>,
    #[serde(default)]
    opened: Vec<String>,
    #[serde(default)]
    endings: Vec<ExpectedEnding>,
}

impl TryFrom<StepText> for Step {
    type Error = &'static str;

    /// Only the wait gate reads the monotonic clock inside its committing transaction and runs a
    /// use that the server can enter, so those two points exist for an event alone.
    fn try_from(text: StepText) -> Result<Self, &'static str> {
        let during = text.during.map(During::act).transpose()?;
        if let Some((point, act)) = &during {
            match (point, &text.action) {
                (_, Action::Arrive(_)) | (Point::Observation, Action::Request(_)) => {}
                _ => return Err("this action does not have this point"),
            }
            if *point == Point::Commit && !matches!(act, Act::Advance(_)) {
                return Err("the ledger is locked during its commit");
            }
        }
        Ok(Self {
            action: text.action,
            during,
            ledger_fault: text.ledger_fault,
            expected: Expected {
                replies: text.replies,
                records: text.records,
                left_out: text.left_out,
                opened: text.opened,
                endings: text.endings,
            },
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    Request(Request),
    Arrive(Arrival),
    /// The server runs its regular check.
    Tick,
    Advance(Advance),
    /// The named revocation is recorded in the ledger.
    Revoke(String),
    Fault(FaultSpec),
    ClearFault(FactOf),
    /// The server is given the named directory, which it refuses.
    Load(Load),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) session: String,
    pub(crate) operation: Asked,
    /// By which later steps and replies name this request, or nothing.
    #[serde(default)]
    pub(crate) name: String,
    pub(crate) tamper: Option<Tamper>,
}

/// An operation as the table states it, apart from every wire form.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Asked {
    Read(AskedRead),
    List(AskedList),
    Wait(AskedWatch),
    Subscribe(AskedWatch),
}

impl Asked {
    /// What an adapter must make of the wire form, in which a named cursor is the text `cursor`.
    pub(crate) fn operation(&self, cursor: Option<&str>) -> Operation {
        match self {
            Self::Read(read) => Operation::Read {
                address: read.address.clone(),
                folder: read.folder.clone(),
                message: read.message.clone(),
                part: read.part,
            },
            Self::List(list) => Operation::List {
                address: list.address.clone(),
                folder: list.folder.clone(),
                fields: list.fields.clone(),
                limit: list.limit,
                term: list.term.clone(),
                cursor: cursor.map(str::to_string),
            },
            Self::Wait(watch) => Operation::Wait {
                address: watch.address.clone(),
                folder: watch.folder.clone(),
                part: watch.part,
            },
            Self::Subscribe(watch) => Operation::Subscribe {
                address: watch.address.clone(),
                folder: watch.folder.clone(),
                part: watch.part,
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AskedRead {
    #[serde(deserialize_with = "segment")]
    pub(crate) address: String,
    #[serde(deserialize_with = "segment")]
    pub(crate) folder: String,
    #[serde(deserialize_with = "segment")]
    pub(crate) message: String,
    pub(crate) part: Part,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AskedList {
    #[serde(deserialize_with = "segment")]
    pub(crate) address: String,
    #[serde(deserialize_with = "segment")]
    pub(crate) folder: String,
    pub(crate) fields: Vec<Field>,
    pub(crate) limit: u32,
    pub(crate) term: Option<String>,
    pub(crate) cursor: Option<CursorSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AskedWatch {
    #[serde(deserialize_with = "segment")]
    pub(crate) address: String,
    #[serde(deserialize_with = "segment")]
    pub(crate) folder: String,
    pub(crate) part: Part,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CursorSpec {
    /// The cursor of the page that the named request got.
    Of(String),
    Text(String),
}

/// A change of the wire form that no accepted operation has.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Tamper {
    Add(Added),
    Repeat(String),
    Array,
    UnknownOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Added {
    pub(crate) name: String,
    pub(crate) value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Arrival {
    pub(crate) mailbox: String,
    pub(crate) folder: String,
    pub(crate) message: Message,
}

/// How far each clock moves. Either can go back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Advance {
    pub(crate) wall_seconds: i64,
    pub(crate) monotonic_nanos: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FaultSpec {
    pub(crate) resource: String,
    pub(crate) fact: String,
    pub(crate) fault: Fault,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FactOf {
    pub(crate) resource: String,
    pub(crate) fact: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Load {
    pub(crate) directory: String,
    pub(crate) refusal: String,
}

/// A point inside an action at which something else happens once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Point {
    /// While the fact source is asked.
    Observation,
    /// Inside the committing transaction, after its clock was read.
    Commit,
    /// While the use runs.
    Use,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Act {
    Revoke(String),
    Advance(Advance),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct During {
    point: Point,
    revoke: Option<String>,
    advance: Option<Advance>,
}

impl During {
    fn act(self) -> Result<(Point, Act), &'static str> {
        let act = match (self.revoke, self.advance) {
            (Some(name), None) => Act::Revoke(name),
            (None, Some(by)) => Act::Advance(by),
            _ => return Err("a point has one act"),
        };
        Ok((self.point, act))
    }
}

pub(crate) struct Expected {
    pub(crate) replies: Vec<ExpectedReply>,
    pub(crate) records: Vec<Record>,
    pub(crate) left_out: Vec<ExpectedRow>,
    pub(crate) opened: Vec<String>,
    pub(crate) endings: Vec<ExpectedEnding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectedReply {
    /// The name of the request that gets it.
    pub(crate) to: String,
    pub(crate) reply: Told,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Told {
    Data(Shown),
    Page(Page),
    Event(Shown),
    Ended,
    Refused,
    BadRequest,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Shown {
    pub(crate) message: String,
    pub(crate) part: Part,
    pub(crate) value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page {
    /// Each with `message` and every asked field.
    pub(crate) rows: Vec<Names<String>>,
    /// Whether the page has a cursor. Its value is never stated.
    pub(crate) next: bool,
}

/// One receipt and the reason recorded beside it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) verdict: Verdict,
    /// Both are stated for a denial alone.
    pub(crate) code: Option<String>,
    pub(crate) reason: Option<String>,
    pub(crate) actor: String,
    pub(crate) action: String,
    pub(crate) kind: String,
    pub(crate) resource: String,
    pub(crate) grants: Vec<String>,
    pub(crate) time: i64,
    /// The grants that are charged, one call each.
    pub(crate) charged: Vec<String>,
    pub(crate) evaluated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    Permit,
    Deny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectedRow {
    pub(crate) resource: String,
    pub(crate) cause: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectedEnding {
    /// The name of the request that opened it.
    pub(crate) of: String,
    pub(crate) cause: String,
}

/// A name that one path segment of any transport can state.
fn segment<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let text = String::deserialize(deserializer)?;
    if text.contains(['/', '?']) {
        return Err(D::Error::custom("no path segment states this name"));
    }
    Ok(text)
}

/// Every case with an ID of its own. A twin names a case with as many steps.
fn distinct<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Case>, D::Error> {
    let cases = Vec::<Case>::deserialize(deserializer)?;
    let mut ids = BTreeSet::new();
    if !cases.iter().all(|case| ids.insert(&case.id)) {
        return Err(D::Error::custom("a repeated case"));
    }
    let steps: BTreeMap<_, _> = cases
        .iter()
        .map(|case| (&case.id, case.steps.len()))
        .collect();
    let paired = |case: &Case| {
        let twin = case.same_replies_as.as_ref();
        twin.is_none_or(|twin| steps.get(twin) == Some(&case.steps.len()))
    };
    if !cases.iter().all(paired) {
        return Err(D::Error::custom("a twin with other steps"));
    }
    Ok(cases)
}

//! The closed table from a broker operation to what a grant names, and the one definition that it
//! belongs to.
//!
//! The table is code on purpose: a row that could be edited apart from the signed digest would change
//! what a signed grant permits. The meaning that a signer reads is composed from the row, and a test
//! compares it with the definition. A new operation is a new table with a new definition revision.

use handfest_core::trust::TenantId;
use handfest_pep::Operation;

pub(crate) const PROFILE_ID: &str = "broker.runs.v1";
/// The digest of [`DEFINITION`], which every grant pins. Never computed from the bytes.
pub(crate) const PROFILE_SHA256: &str =
    "sha256:4975f0ee09e4f1fbf1fe2771992ed433f30dce892c9463dfaa73fc463e9191e1";
pub(crate) const DEFINITION: &[u8] = include_bytes!("broker-runs-v1.json");

/// What the broker does with the one queue or run that it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect {
    View,
    Claim,
    Append,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Queue,
    Run,
}

impl Kind {
    /// The resource kind that a grant names.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Queue => "queue",
            Self::Run => "run",
        }
    }
}

/// A rule of the broker's own. It holds for every grant and can only refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Precondition {
    Exists,
    WaitingEntry,
    NotCancelled,
    Assigned,
    HeadStored,
}

impl Precondition {
    const fn words(self) -> &'static str {
        match self {
            Self::Exists => "it exists in the realm of the caller",
            Self::WaitingEntry => "it has a waiting entry",
            Self::NotCancelled => "it is not cancelled",
            Self::Assigned => "it is assigned to the key of the caller",
            Self::HeadStored => "the head that the client states is the stored head",
        }
    }
}

pub(crate) struct Row {
    pub(crate) operation: &'static str,
    pub(crate) effect: Effect,
    pub(crate) action: &'static str,
    pub(crate) kind: Kind,
    summary: &'static str,
    pub(crate) preconditions: &'static [Precondition],
}

pub(crate) const TABLE: [Row; 4] = [
    Row {
        operation: "run.view",
        effect: Effect::View,
        action: "broker.run.view",
        kind: Kind::Run,
        summary: "read the state and the lines of one run",
        preconditions: &[Precondition::Exists],
    },
    Row {
        operation: "queue.claim",
        effect: Effect::Claim,
        action: "broker.queue.claim",
        kind: Kind::Queue,
        summary: "take the entry that the broker picks and make it a run assigned to the caller",
        preconditions: &[Precondition::Exists, Precondition::WaitingEntry],
    },
    Row {
        operation: "run.append",
        effect: Effect::Append,
        action: "broker.run.append",
        kind: Kind::Run,
        summary: "add one line to one run",
        preconditions: &[
            Precondition::Exists,
            Precondition::NotCancelled,
            Precondition::Assigned,
            Precondition::HeadStored,
        ],
    },
    Row {
        operation: "run.cancel",
        effect: Effect::Cancel,
        action: "broker.run.cancel",
        kind: Kind::Run,
        summary: "cancel one run for good",
        preconditions: &[Precondition::Exists, Precondition::NotCancelled],
    },
];

impl Row {
    /// What the definition says about the action, so that a signer reads the preconditions too.
    pub(crate) fn meaning(&self) -> String {
        let rules: Vec<_> = self.preconditions.iter().map(|rule| rule.words()).collect();
        format!(
            "Broker operation {}: {}. Resource realm/REALM/{}/NAME. Only if {}.",
            self.operation,
            self.summary,
            self.kind.as_str(),
            rules.join(" and "),
        )
    }
}

/// One operation of the table on one well-formed name.
pub(crate) struct Mapped {
    pub(crate) row: &'static Row,
    pub(crate) realm: TenantId,
    pub(crate) name: String,
}

impl Mapped {
    /// The one form in which the gate, the grants and the receipts name the resource.
    pub(crate) fn operation(&self) -> Operation {
        let kind = self.row.kind.as_str();
        Operation {
            action: self.row.action.into(),
            resource_kind: kind.into(),
            resource_id: format!("realm/{}/{kind}/{}", self.realm, self.name),
        }
    }
}

/// The only source of an action. An operation that the table lacks, and a name that is not of the
/// form of a tenant name, give nothing.
pub(crate) fn map(operation: &str, realm: &str, name: &str) -> Option<Mapped> {
    let row = TABLE.iter().find(|row| row.operation == operation)?;
    let realm = TenantId::parse(realm).ok()?;
    let name = TenantId::parse(name).ok()?.to_string();
    Some(Mapped { row, realm, name })
}

//! What a server says about one kind of collection, checked against the definition it serves.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{is_valid_field_path, ScalarKind};
use crate::profile::ProfileDefinition;

/// One named value of a row and the action that reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListField {
    pub name: String,
    /// The action of the definition that a grant must allow on the row to read this value.
    pub action: String,
    /// Whether a term is matched against this value when the caller asks for it.
    pub searchable: bool,
}

/// What a server states about a collection and its rows. It means nothing until
/// [`ListDescription::new`] has checked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListTerms {
    /// The action of a list or search call, on the collection.
    pub list_action: String,
    pub collection_kind: String,
    pub row_kind: String,
    pub fields: Vec<ListField>,
    /// The field whose value orders the rows. A call reads it even when it does not ask for it.
    pub order_field: String,
    /// The fact that is one for every row, so that a signed sum of it counts rows. The gate checks
    /// its type and unit and not that it is one: see
    /// [`authorize_list`](super::authorize_list).
    pub count_field: Option<String>,
}

/// A checked description. Every field and action in it is one that the definition declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListDescription {
    terms: ListTerms,
    order: ListField,
}

impl ListDescription {
    /// Checks `terms` against the definition that the grants pin.
    pub fn new(
        terms: ListTerms,
        definition: &ProfileDefinition,
    ) -> Result<Self, ListDescriptionError> {
        let declares = |action: &str, kind: &str| {
            definition
                .actions()
                .get(action)
                .is_some_and(|declared| declared.resource_kinds.contains(kind))
        };
        if !declares(&terms.list_action, &terms.collection_kind) {
            return Err(ListDescriptionError::ListAction);
        }
        let mut names = BTreeSet::new();
        for field in &terms.fields {
            let name = || field.name.clone();
            if !is_valid_field_path(&field.name) {
                return Err(ListDescriptionError::FieldName(name()));
            }
            if !names.insert(field.name.as_str()) {
                return Err(ListDescriptionError::RepeatedField(name()));
            }
            if field.action == terms.list_action {
                return Err(ListDescriptionError::ListActionReadsField(name()));
            }
            if !declares(&field.action, &terms.row_kind) {
                return Err(ListDescriptionError::FieldAction(name()));
            }
        }
        let order = find(&terms.fields, &terms.order_field)
            .cloned()
            .ok_or(ListDescriptionError::OrderField)?;
        if let Some(count) = &terms.count_field {
            let counts = definition
                .facts()
                .get(count)
                .is_some_and(|fact| fact.kind == ScalarKind::Decimal && fact.unit.is_some());
            if !counts {
                return Err(ListDescriptionError::CountField);
            }
        }
        Ok(Self { terms, order })
    }

    #[must_use]
    pub const fn terms(&self) -> &ListTerms {
        &self.terms
    }

    /// The field whose value orders the rows.
    #[must_use]
    pub const fn order_field(&self) -> &ListField {
        &self.order
    }

    pub(super) fn field(&self, name: &str) -> Option<&ListField> {
        find(&self.terms.fields, name)
    }
}

fn find<'a>(fields: &'a [ListField], name: &str) -> Option<&'a ListField> {
    fields.iter().find(|field| field.name == name)
}

/// Why a description cannot be served. The members are names from the description itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListDescriptionError {
    /// The definition does not declare the list action for the collection kind.
    ListAction,
    FieldName(String),
    RepeatedField(String),
    /// The list action is also the action of this field, so that a grant to read would list.
    ListActionReadsField(String),
    /// The definition does not declare the action of this field for the row kind.
    FieldAction(String),
    /// The order field is not among the fields.
    OrderField,
    /// The row count is not a decimal fact with a unit.
    CountField,
}

impl fmt::Display for ListDescriptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, field) = match self {
            Self::ListAction => (
                "the list action is not declared for the collection kind",
                None,
            ),
            Self::FieldName(name) => ("a field name is not well formed", Some(name)),
            Self::RepeatedField(name) => ("a field is described twice", Some(name)),
            Self::ListActionReadsField(name) => ("the list action reads a field", Some(name)),
            Self::FieldAction(name) => (
                "a field action is not declared for the row kind",
                Some(name),
            ),
            Self::OrderField => ("the order field is not described", None),
            Self::CountField => ("the row count is not a decimal fact with a unit", None),
        };
        f.write_str(what)?;
        field.map_or(Ok(()), |name| write!(f, ": {name:?}"))
    }
}

impl core::error::Error for ListDescriptionError {}

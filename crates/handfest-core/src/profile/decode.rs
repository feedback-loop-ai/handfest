//! Strict decoding of `handfest.domain-profile/v1` definition bytes.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use core::fmt;

use crate::ast::{is_valid_field_path, is_valid_ident, ResourceSel, ScalarKind};
use crate::exact_json::{parse_exact_json, reject_unknown_keys, ExactJson, JsonError};
use crate::gate::CONTEXT_TIME;
use crate::json_num::parse_canonical_json_int;

use super::{
    is_blank, is_reviewable_text, ActionDefinition, FactDefinition, ProfileDefinition,
    ResourceDefinition, CLOCK_PRODUCER, PROFILE_SCHEMA,
};

/// Optional member of a fact: the age in whole seconds from which it is refused.
const MAX_AGE: &str = "max_age_seconds";

/// Constraint a definition violates. Carries no definition text, which may be unsafe to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefinitionError {
    Utf8,
    Json,
    DuplicateMember,
    UnknownMember,
    MissingMember,
    MemberType,
    Schema,
    IdMismatch,
    EmptyVocabulary,
    Identifier,
    EmptyList,
    DuplicateListEntry,
    UnknownResourceKind,
    Scope,
    ScalarType,
    Unit,
    BlankMeaning,
    UnsafeText,
    Clock,
    MaxAge,
}

impl fmt::Display for DefinitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Utf8 => "not valid UTF-8",
            Self::Json => "not valid JSON",
            Self::DuplicateMember => "duplicate object member",
            Self::UnknownMember => "unknown object member",
            Self::MissingMember => "missing object member",
            Self::MemberType => "member has the wrong JSON type",
            Self::Schema => "unsupported schema tag",
            Self::IdMismatch => "definition ID differs from the configured ID",
            Self::EmptyVocabulary => "actions and resources must not be empty",
            Self::Identifier => "invalid identifier",
            Self::EmptyList => "list must not be empty",
            Self::DuplicateListEntry => "repeated list entry",
            Self::UnknownResourceKind => "action names an undeclared resource kind",
            Self::Scope => "invalid resource ID scope",
            Self::ScalarType => "unknown scalar type",
            Self::Unit => "invalid unit",
            Self::BlankMeaning => "meaning must not be blank",
            Self::UnsafeText => "text cannot be shown safely for review",
            Self::Clock => "invalid use of the intrinsic clock field or producer",
            Self::MaxAge => "maximum age must be a positive whole number of seconds in range",
        })
    }
}

impl core::error::Error for DefinitionError {}

type Members = BTreeMap<String, ExactJson>;

pub(super) fn decode_definition(
    bytes: &[u8],
    expected_id: &str,
) -> Result<ProfileDefinition, DefinitionError> {
    let text = core::str::from_utf8(bytes).map_err(|_| DefinitionError::Utf8)?;
    let root = parse_exact_json(text).map_err(|error| match error {
        JsonError::DuplicateKey(_) => DefinitionError::DuplicateMember,
        _ => DefinitionError::Json,
    })?;
    let root = closed_object(&root, &["schema", "id", "actions", "resources", "facts"])?;
    if string(&root["schema"])? != PROFILE_SCHEMA {
        return Err(DefinitionError::Schema);
    }
    if string(&root["id"])? != expected_id {
        return Err(DefinitionError::IdMismatch);
    }
    let resources = keyed(&root["resources"], is_valid_ident, decode_resource)?;
    let actions = keyed(&root["actions"], is_valid_field_path, decode_action)?;
    if actions.is_empty() || resources.is_empty() {
        return Err(DefinitionError::EmptyVocabulary);
    }
    if actions
        .values()
        .flat_map(|action| &action.resource_kinds)
        .any(|kind| !resources.contains_key(kind))
    {
        return Err(DefinitionError::UnknownResourceKind);
    }
    let facts = keyed(&root["facts"], is_valid_field_path, decode_fact)?;
    Ok(ProfileDefinition {
        actions,
        resources,
        facts,
    })
}

fn decode_action(_name: &str, value: &ExactJson) -> Result<ActionDefinition, DefinitionError> {
    let members = closed_object(value, &["meaning", "resource_kinds"])?;
    Ok(ActionDefinition {
        meaning: meaning(&members["meaning"])?,
        resource_kinds: identifier_set(&members["resource_kinds"], is_valid_ident)?,
    })
}

fn decode_resource(kind: &str, value: &ExactJson) -> Result<ResourceDefinition, DefinitionError> {
    let members = closed_object(value, &["meaning", "id_scope"])?;
    let scope = single_line(&members["id_scope"])?;
    let id_scope = ResourceSel::new(kind, scope).map_err(|_| DefinitionError::Scope)?;
    if id_scope.matches("") {
        return Err(DefinitionError::Scope);
    }
    Ok(ResourceDefinition {
        meaning: meaning(&members["meaning"])?,
        id_scope,
    })
}

fn decode_fact(field: &str, value: &ExactJson) -> Result<FactDefinition, DefinitionError> {
    let members = object_with(value, &["meaning", "type", "unit", "producers"], &[MAX_AGE])?;
    let fact = FactDefinition {
        meaning: meaning(&members["meaning"])?,
        kind: scalar_kind(string(&members["type"])?)?,
        unit: unit(&members["unit"])?,
        producers: identifier_set(&members["producers"], is_valid_field_path)?,
        max_age_seconds: members.get(MAX_AGE).map(max_age).transpose()?,
    };
    let numeric = matches!(fact.kind, ScalarKind::Int | ScalarKind::Decimal);
    if fact.unit.is_some() && !numeric {
        return Err(DefinitionError::Unit);
    }
    let valid_clock_use = if field == CONTEXT_TIME {
        fact.kind == ScalarKind::Timestamp
            && fact.producers.iter().all(|id| id == CLOCK_PRODUCER)
            && fact.max_age_seconds.is_none()
    } else {
        !fact.producers.contains(CLOCK_PRODUCER)
    };
    if !valid_clock_use {
        return Err(DefinitionError::Clock);
    }
    Ok(fact)
}

/// A positive integer token of at most `i64::MAX`.
fn max_age(value: &ExactJson) -> Result<u64, DefinitionError> {
    let ExactJson::Number(number) = value else {
        return Err(DefinitionError::MaxAge);
    };
    parse_canonical_json_int(number.as_str())
        .and_then(|seconds| u64::try_from(seconds).ok())
        .filter(|seconds| *seconds > 0)
        .ok_or(DefinitionError::MaxAge)
}

/// Exact lowercase spellings only; the policy-map decoder's extra aliases are not accepted.
fn scalar_kind(raw: &str) -> Result<ScalarKind, DefinitionError> {
    match raw {
        "str" => Ok(ScalarKind::Str),
        "int" => Ok(ScalarKind::Int),
        "decimal" => Ok(ScalarKind::Decimal),
        "bool" => Ok(ScalarKind::Bool),
        "timestamp" => Ok(ScalarKind::Timestamp),
        _ => Err(DefinitionError::ScalarType),
    }
}

fn unit(value: &ExactJson) -> Result<Option<String>, DefinitionError> {
    match value {
        ExactJson::Null => Ok(None),
        ExactJson::Str(unit) if is_valid_ident(unit) => Ok(Some(unit.clone())),
        _ => Err(DefinitionError::Unit),
    }
}

fn meaning(value: &ExactJson) -> Result<String, DefinitionError> {
    let text = single_line(value)?;
    if is_blank(text) {
        return Err(DefinitionError::BlankMeaning);
    }
    Ok(text.to_string())
}

/// Returns free text that is safe to show on one line, after JSON escapes have been decoded.
fn single_line(value: &ExactJson) -> Result<&str, DefinitionError> {
    let text = string(value)?;
    if text.contains('\n') || !is_reviewable_text(text) {
        return Err(DefinitionError::UnsafeText);
    }
    Ok(text)
}

fn string(value: &ExactJson) -> Result<&str, DefinitionError> {
    value.as_str().ok_or(DefinitionError::MemberType)
}

/// Returns an object with exactly the members `names`, so indexing by those names cannot fail.
fn closed_object<'a>(value: &'a ExactJson, names: &[&str]) -> Result<&'a Members, DefinitionError> {
    object_with(value, names, &[])
}

/// As [`closed_object`], but the object may also have members in `optional`.
fn object_with<'a>(
    value: &'a ExactJson,
    names: &[&str],
    optional: &[&str],
) -> Result<&'a Members, DefinitionError> {
    let members = value.as_object().ok_or(DefinitionError::MemberType)?;
    reject_unknown_keys(members, &[names, optional].concat(), "profile definition")
        .map_err(|_| DefinitionError::UnknownMember)?;
    if !names.iter().all(|name| members.contains_key(*name)) {
        return Err(DefinitionError::MissingMember);
    }
    Ok(members)
}

fn keyed<T>(
    value: &ExactJson,
    valid_key: fn(&str) -> bool,
    decode: fn(&str, &ExactJson) -> Result<T, DefinitionError>,
) -> Result<BTreeMap<String, T>, DefinitionError> {
    let members = value.as_object().ok_or(DefinitionError::MemberType)?;
    let mut out = BTreeMap::new();
    for (key, value) in members {
        if !valid_key(key) {
            return Err(DefinitionError::Identifier);
        }
        out.insert(key.clone(), decode(key, value)?);
    }
    Ok(out)
}

fn identifier_set(
    value: &ExactJson,
    valid: fn(&str) -> bool,
) -> Result<BTreeSet<String>, DefinitionError> {
    let ExactJson::Array(items) = value else {
        return Err(DefinitionError::MemberType);
    };
    if items.is_empty() {
        return Err(DefinitionError::EmptyList);
    }
    let mut out = BTreeSet::new();
    for item in items {
        let id = string(item)?;
        if !valid(id) {
            return Err(DefinitionError::Identifier);
        }
        if !out.insert(id.to_string()) {
            return Err(DefinitionError::DuplicateListEntry);
        }
    }
    Ok(out)
}

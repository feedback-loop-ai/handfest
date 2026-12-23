//! Strict decoding of `handfest.trust-policy/v1` documents.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::{
    HopRequirement, HopSelector, Tenancy, TenantId, TrustPolicyError, TrustRule,
    MAX_TRUST_POLICY_BYTES, TRUST_POLICY_SCHEMA,
};
use crate::ast::{ActionPat, KeyId, ResourceSel};
use crate::evidence::EvidenceRequirement;
use crate::exact_json::{parse_exact_json, reject_unknown_keys, ExactJson};

type Object = BTreeMap<String, ExactJson>;

const DOCUMENT: &str = "trust policy";

pub(super) fn decode_policy(bytes: &[u8]) -> Result<(Tenancy, Vec<TrustRule>), TrustPolicyError> {
    if bytes.len() > MAX_TRUST_POLICY_BYTES {
        return Err(TrustPolicyError::TooLarge);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| TrustPolicyError::NotUtf8)?;
    let root = parse_exact_json(text).map_err(TrustPolicyError::Json)?;
    let document = expect_object(&root, DOCUMENT, "document")?;

    // The version decides what the other fields mean, so it is checked before them.
    let schema = expect_str(document, DOCUMENT, "schema")?;
    if schema != TRUST_POLICY_SCHEMA {
        return Err(TrustPolicyError::UnsupportedSchema(schema.to_string()));
    }
    reject_unknown(document, &["schema", "tenancy", "rules"], DOCUMENT)?;
    let tenancy = match expect_str(document, DOCUMENT, "tenancy")? {
        "single" => Tenancy::Single,
        "multi" => Tenancy::Multi,
        other => return Err(unknown_name(DOCUMENT, "tenancy", other)),
    };

    let mut rules: Vec<TrustRule> = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, value) in expect_array(document, DOCUMENT, "rules")?
        .iter()
        .enumerate()
    {
        let rule = decode_rule(index, value, tenancy)?;
        if !seen.insert(identity(&rule)) {
            return Err(TrustPolicyError::Duplicate {
                path: rule_path(index),
                field: "rules",
            });
        }
        rules.push(rule);
    }
    if rules.is_empty() {
        return Err(TrustPolicyError::NoRules);
    }
    Ok((tenancy, rules))
}

fn rule_path(index: usize) -> String {
    format!("rule {index}")
}

/// What makes a rule the same rule: every field, with each list as a set.
type RuleIdentity = (
    Option<TenantId>,
    ResourceSel,
    BTreeSet<ActionPat>,
    BTreeSet<KeyId>,
    BTreeSet<HopRequirement>,
);

/// Rules are identical when they differ at most in the order of their lists.
fn identity(rule: &TrustRule) -> RuleIdentity {
    (
        rule.tenant.clone(),
        rule.resource.clone(),
        rule.actions.iter().cloned().collect(),
        rule.owners.iter().cloned().collect(),
        rule.require.iter().copied().collect(),
    )
}

fn decode_rule(
    index: usize,
    value: &ExactJson,
    tenancy: Tenancy,
) -> Result<TrustRule, TrustPolicyError> {
    let path = rule_path(index);
    let rule = expect_object(value, &path, "rule")?;
    reject_unknown(
        rule,
        &[
            "tenant",
            "resource_kind",
            "resource_pattern",
            "actions",
            "owners",
            "require",
        ],
        &path,
    )?;
    let tenant = decode_rule_tenant(index, rule, tenancy)?;
    let kind = expect_str(rule, &path, "resource_kind")?;
    let pattern = expect_str(rule, &path, "resource_pattern")?;
    let resource = ResourceSel::new(kind, pattern)
        .map_err(|err| invalid(&path, "resource", err.to_string()))?;

    let actions = decode_list(rule, &path, "actions", |_, entry| {
        ActionPat::parse(entry_str(entry, &path, "actions")?)
            .map_err(|err| invalid(&path, "actions", err.to_string()))
    })?;
    if actions.is_empty() {
        return Err(TrustPolicyError::NoActions { rule: index });
    }
    let owners = decode_list(rule, &path, "owners", |_, entry| {
        let raw = entry_str(entry, &path, "owners")?;
        // `KeyId` syntax accepts `*`, and no verifier can produce it.
        if raw.contains('*') {
            return Err(TrustPolicyError::OwnerWildcard { rule: index });
        }
        KeyId::parse(raw).map_err(|err| invalid(&path, "owners", err.to_string()))
    })?;
    if owners.is_empty() {
        return Err(TrustPolicyError::NoOwners { rule: index });
    }
    let require = decode_list(rule, &path, "require", |position, entry| {
        decode_requirement(entry, &format!("{path} requirement {position}"))
    })?;
    Ok(TrustRule {
        tenant,
        resource,
        actions,
        owners,
        require,
    })
}

fn decode_rule_tenant(
    index: usize,
    rule: &Object,
    tenancy: Tenancy,
) -> Result<Option<TenantId>, TrustPolicyError> {
    match (tenancy, rule.get("tenant")) {
        (Tenancy::Multi, Some(value)) => {
            TenantId::parse(entry_str(value, &rule_path(index), "tenant")?).map(Some)
        }
        (Tenancy::Multi, None) => Err(TrustPolicyError::RuleTenantMissing { rule: index }),
        (Tenancy::Single, Some(_)) => Err(TrustPolicyError::RuleTenantForbidden { rule: index }),
        (Tenancy::Single, None) => Ok(None),
    }
}

fn decode_requirement(value: &ExactJson, path: &str) -> Result<HopRequirement, TrustPolicyError> {
    let need = expect_object(value, path, "require")?;
    reject_unknown(need, &["evidence", "hop"], path)?;
    let evidence = match expect_str(need, path, "evidence")? {
        "identity" => EvidenceRequirement::Identity,
        "human_signature" => EvidenceRequirement::HumanSignature,
        "qualified_human_signature" => EvidenceRequirement::QualifiedHumanSignature,
        "organizational_seal" => EvidenceRequirement::OrganizationalSeal,
        "user_presence" => EvidenceRequirement::UserPresence,
        "user_verification" => EvidenceRequirement::UserVerification,
        other => return Err(unknown_name(path, "evidence", other)),
    };
    let hop = match expect_str(need, path, "hop")? {
        "root" => HopSelector::Root,
        "leaf" => HopSelector::Leaf,
        "every" => HopSelector::Every,
        other => return Err(unknown_name(path, "hop", other)),
    };
    Ok(HopRequirement { evidence, hop })
}

fn decode_list<T: Clone + Ord>(
    object: &Object,
    path: &str,
    field: &'static str,
    decode: impl Fn(usize, &ExactJson) -> Result<T, TrustPolicyError>,
) -> Result<Vec<T>, TrustPolicyError> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for (position, value) in expect_array(object, path, field)?.iter().enumerate() {
        let entry = decode(position, value)?;
        if !seen.insert(entry.clone()) {
            return Err(TrustPolicyError::Duplicate {
                path: path.to_string(),
                field,
            });
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn invalid(path: &str, field: &'static str, detail: String) -> TrustPolicyError {
    TrustPolicyError::InvalidValue {
        path: path.to_string(),
        field,
        detail,
    }
}

fn unknown_name(path: &str, field: &'static str, found: &str) -> TrustPolicyError {
    invalid(path, field, format!("unknown name '{found}'"))
}

fn reject_unknown(object: &Object, allowed: &[&str], path: &str) -> Result<(), TrustPolicyError> {
    reject_unknown_keys(object, allowed, path).map_err(TrustPolicyError::UnknownField)
}

fn expect_object<'a>(
    value: &'a ExactJson,
    path: &str,
    field: &'static str,
) -> Result<&'a Object, TrustPolicyError> {
    value
        .as_object()
        .ok_or_else(|| invalid(path, field, "expected a JSON object".to_string()))
}

fn expect_field<'a>(
    object: &'a Object,
    path: &str,
    field: &'static str,
) -> Result<&'a ExactJson, TrustPolicyError> {
    object
        .get(field)
        .ok_or_else(|| TrustPolicyError::MissingField {
            path: path.to_string(),
            field,
        })
}

fn expect_str<'a>(
    object: &'a Object,
    path: &str,
    field: &'static str,
) -> Result<&'a str, TrustPolicyError> {
    entry_str(expect_field(object, path, field)?, path, field)
}

fn entry_str<'a>(
    value: &'a ExactJson,
    path: &str,
    field: &'static str,
) -> Result<&'a str, TrustPolicyError> {
    value
        .as_str()
        .ok_or_else(|| invalid(path, field, "expected a JSON string".to_string()))
}

fn expect_array<'a>(
    object: &'a Object,
    path: &str,
    field: &'static str,
) -> Result<&'a [ExactJson], TrustPolicyError> {
    let ExactJson::Array(entries) = expect_field(object, path, field)? else {
        return Err(invalid(path, field, "expected a JSON array".to_string()));
    };
    Ok(entries)
}

//! Document, identity and cause-text proofs for the HF-108 operator trust policy.

use std::error::Error as _;

use handfest_core::ast::{KeyId, MandateId, ResourceSel};
use handfest_core::evidence::{EvidenceBindingError, EvidenceRequirement};
use handfest_core::exact_json::{JsonError, UnknownKeyError};
use handfest_core::trust::{
    TenantId, TrustCause, TrustDenial, TrustPolicy, TrustPolicyError, MAX_TRUST_POLICY_BYTES,
};
use serde_json::{json, Value};

fn owner(byte: u8) -> String {
    format!("ed25519:{}", format!("{byte:02x}").repeat(32))
}

/// A single-tenant document with two entries in every list, so that each can be reordered.
fn single() -> Value {
    json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": "repo",
            "resource_pattern": "acme/app",
            "actions": ["git.pr.merge", "git.pr.close"],
            "owners": [owner(0xa1), owner(0xa2)],
            "require": [
                { "evidence": "user_presence", "hop": "root" },
                { "evidence": "user_verification", "hop": "leaf" }
            ]
        }]
    })
}

fn multi() -> Value {
    let mut doc = single();
    doc["tenancy"] = json!("multi");
    doc["rules"][0]["tenant"] = json!("acme");
    doc
}

fn load(doc: &Value) -> Result<TrustPolicy, TrustPolicyError> {
    TrustPolicy::from_json_bytes(doc.to_string().as_bytes())
}

fn refusal(doc: &Value) -> TrustPolicyError {
    load(doc).expect_err("document must be refused")
}

/// Loads the single-tenant document after setting the value at `pointer`.
fn refusal_with(pointer: &str, value: Value) -> TrustPolicyError {
    let mut doc = single();
    *doc.pointer_mut(pointer).expect("existing pointer") = value;
    refusal(&doc)
}

fn without(mut doc: Value, parent: &str, field: &str) -> Value {
    let object = doc.pointer_mut(parent).unwrap().as_object_mut().unwrap();
    object.remove(field).expect("field to remove");
    doc
}

fn missing(path: &str, field: &'static str) -> TrustPolicyError {
    TrustPolicyError::MissingField {
        path: path.to_string(),
        field,
    }
}

fn invalid(path: &str, field: &'static str, detail: &str) -> TrustPolicyError {
    TrustPolicyError::InvalidValue {
        path: path.to_string(),
        field,
        detail: detail.to_string(),
    }
}

fn duplicate(path: &str, field: &'static str) -> TrustPolicyError {
    TrustPolicyError::Duplicate {
        path: path.to_string(),
        field,
    }
}

#[test]
fn hf108_valid_documents_bind_only_to_a_legal_tenant() {
    let acme = || TenantId::parse("acme").unwrap();
    let (one, many) = (load(&single()).unwrap(), load(&multi()).unwrap());
    one.clone().bind(None).unwrap();
    many.clone().bind(Some(acme())).unwrap();
    assert_eq!(
        one.bind(Some(acme())),
        Err(TrustPolicyError::TenantForbidden)
    );
    assert_eq!(many.bind(None), Err(TrustPolicyError::TenantRequired));

    let mut empty_require = single();
    empty_require["rules"][0]["require"] = json!([]);
    load(&empty_require).unwrap();
}

#[test]
fn hf108_policy_size_limit() {
    let mut bytes = single().to_string().into_bytes();
    bytes.resize(MAX_TRUST_POLICY_BYTES, b' ');
    TrustPolicy::from_json_bytes(&bytes).unwrap();
    bytes.push(b' ');
    assert_eq!(
        TrustPolicy::from_json_bytes(&bytes),
        Err(TrustPolicyError::TooLarge)
    );
}

#[test]
fn hf108_non_utf8_refused() {
    let text = single().to_string();
    let mut bytes = text.replace("acme/app", "acme/a?p").into_bytes();
    let at = bytes.iter().position(|&b| b == b'?').unwrap();
    bytes[at] = 0xff;
    assert_eq!(
        TrustPolicy::from_json_bytes(&bytes),
        Err(TrustPolicyError::NotUtf8)
    );
}

#[test]
fn hf108_unknown_schema_refused() {
    assert_eq!(
        refusal_with("/schema", json!("handfest.trust-policy/v2")),
        TrustPolicyError::UnsupportedSchema("handfest.trust-policy/v2".into())
    );
    // A later version may add fields, so the version is reported ahead of an unknown field.
    let mut newer = single();
    newer["schema"] = json!("handfest.trust-policy/v2");
    newer["added"] = json!(1);
    assert_eq!(
        refusal(&newer),
        TrustPolicyError::UnsupportedSchema("handfest.trust-policy/v2".into())
    );
    assert_eq!(
        refusal(&without(single(), "", "schema")),
        missing("trust policy", "schema")
    );
}

#[test]
fn hf108_unknown_and_duplicate_fields_refused() {
    let unknown = |pointer: &str, context: &str| {
        let mut doc = single();
        doc.pointer_mut(pointer).unwrap()["note"] = json!("x");
        assert_eq!(
            refusal(&doc),
            TrustPolicyError::UnknownField(UnknownKeyError {
                context: context.into(),
                key: "note".into(),
            })
        );
    };
    unknown("", "trust policy");
    unknown("/rules/0", "rule 0");
    unknown("/rules/0/require/1", "rule 0 requirement 1");

    let text = single().to_string();
    for (field, once) in [
        ("tenancy", r#""tenancy":"single""#),
        ("hop", r#""hop":"root""#),
    ] {
        assert!(text.contains(once), "{once}");
        let twice = text.replacen(once, &format!("{once},{once}"), 1);
        assert_eq!(
            TrustPolicy::from_json_bytes(twice.as_bytes()),
            Err(TrustPolicyError::Json(JsonError::DuplicateKey(
                field.into()
            )))
        );
    }
}

#[test]
fn hf108_tenancy_declaration_mandatory() {
    for doc in [single(), multi()] {
        assert_eq!(
            refusal(&without(doc, "", "tenancy")),
            missing("trust policy", "tenancy")
        );
    }
    assert_eq!(
        refusal_with("/tenancy", json!("any")),
        invalid("trust policy", "tenancy", "unknown name 'any'")
    );
}

#[test]
fn hf108_rule_tenant_declaration_refused() {
    let mut named = single();
    named["rules"][0]["tenant"] = json!("acme");
    assert_eq!(
        refusal(&named),
        TrustPolicyError::RuleTenantForbidden { rule: 0 }
    );
    assert_eq!(
        refusal(&without(multi(), "/rules/0", "tenant")),
        TrustPolicyError::RuleTenantMissing { rule: 0 }
    );
}

#[test]
fn hf108_tenant_characters_refused() {
    let longest = "a".repeat(128);
    for good in ["a", "0", "Acme.eu-west_1", longest.as_str()] {
        let mut doc = multi();
        doc["rules"][0]["tenant"] = json!(good);
        let tenant = TenantId::parse(good).unwrap();
        assert_eq!(tenant.to_string(), good);
        load(&doc).unwrap().bind(Some(tenant)).unwrap();
    }
    let too_long = "a".repeat(129);
    for bad in [
        "", "*", "acme*", "-a", ".a", "_a", "a b", "a/b", "é", "a\n", &too_long,
    ] {
        let mut doc = multi();
        doc["rules"][0]["tenant"] = json!(bad);
        assert_eq!(refusal(&doc), TrustPolicyError::InvalidTenant, "{bad:?}");
        assert_eq!(TenantId::parse(bad), Err(TrustPolicyError::InvalidTenant));
    }
    let mut number = multi();
    number["rules"][0]["tenant"] = json!(7);
    assert_eq!(
        refusal(&number),
        invalid("rule 0", "tenant", "expected a JSON string")
    );
}

#[test]
fn hf108_empty_sets_refused() {
    assert_eq!(refusal_with("/rules", json!([])), TrustPolicyError::NoRules);
    assert_eq!(
        refusal_with("/rules/0/actions", json!([])),
        TrustPolicyError::NoActions { rule: 0 }
    );
    assert_eq!(
        refusal_with("/rules/0/owners", json!([])),
        TrustPolicyError::NoOwners { rule: 0 }
    );
}

#[test]
fn hf108_require_field_mandatory() {
    for field in [
        "require",
        "resource_kind",
        "resource_pattern",
        "actions",
        "owners",
    ] {
        assert_eq!(
            refusal(&without(single(), "/rules/0", field)),
            missing("rule 0", field)
        );
    }
    assert_eq!(
        refusal(&without(single(), "", "rules")),
        missing("trust policy", "rules")
    );
}

#[test]
fn hf108_requirement_fields_mandatory() {
    assert_eq!(
        refusal(&without(single(), "/rules/0/require/0", "evidence")),
        missing("rule 0 requirement 0", "evidence")
    );
    assert_eq!(
        refusal(&without(single(), "/rules/0/require/1", "hop")),
        missing("rule 0 requirement 1", "hop")
    );
}

#[test]
fn hf108_owner_wildcard_refused() {
    for entry in ["ed25519:*", "ed25519:ab*", "*"] {
        assert_eq!(
            refusal_with("/rules/0/owners/1", json!(entry)),
            TrustPolicyError::OwnerWildcard { rule: 0 },
            "{entry}"
        );
    }
}

#[test]
fn hf108_duplicate_entries_refused() {
    for list in ["actions", "owners", "require"] {
        let mut doc = single();
        let entries = doc["rules"][0][list].as_array_mut().unwrap();
        entries.push(entries[0].clone());
        assert_eq!(refusal(&doc), duplicate("rule 0", list));
    }

    let with_copy = |change: &dyn Fn(&mut Value)| {
        let mut doc = single();
        let mut copy = doc["rules"][0].clone();
        change(&mut copy);
        doc["rules"].as_array_mut().unwrap().push(copy);
        doc
    };
    assert_eq!(refusal(&with_copy(&|_| {})), duplicate("rule 1", "rules"));
    for list in ["actions", "owners", "require"] {
        let reordered = with_copy(&|copy| copy[list].as_array_mut().unwrap().reverse());
        assert_eq!(
            load(&reordered),
            Err(duplicate("rule 1", "rules")),
            "{list}"
        );
        // A copy that differs in one entry of the list is another rule.
        load(&with_copy(&|copy| {
            copy[list].as_array_mut().unwrap().pop();
        }))
        .unwrap();
    }
    for (field, value) in [("resource_kind", "board"), ("resource_pattern", "acme/*")] {
        load(&with_copy(&|copy| copy[field] = json!(value))).unwrap();
    }
    // Neither the evidence nor the hop of a requirement alone makes two rules equal.
    for (field, value) in [("evidence", "user_verification"), ("hop", "every")] {
        load(&with_copy(&|copy| copy["require"][0][field] = json!(value))).unwrap();
    }
    let mut tenants = multi();
    let mut other = tenants["rules"][0].clone();
    other["tenant"] = json!("globex");
    tenants["rules"].as_array_mut().unwrap().push(other);
    load(&tenants).unwrap();
}

/// Long lists and many rules load, and a repeated entry at their end is still found. The documents
/// stay below the size limit, and the test sets no bound on the time.
#[test]
fn hf108_large_document_checked_for_duplicates() {
    let mut long = single();
    let actions = (0..80_000).map(|n| format!("a{n}"));
    long["rules"][0]["actions"] = actions.collect::<Vec<_>>().into();
    load(&long).unwrap();
    let list = long["rules"][0]["actions"].as_array_mut().unwrap();
    list.push(json!("a79999"));
    assert_eq!(refusal(&long), duplicate("rule 0", "actions"));

    let mut many = single();
    let rule = many["rules"][0].clone();
    let rules = many["rules"].as_array_mut().unwrap();
    for n in 1..2_000 {
        let mut other = rule.clone();
        other["actions"] = json!([format!("a{n}"), "b"]);
        rules.push(other);
    }
    load(&many).unwrap();
    let mut reordered = many["rules"][1_999].clone();
    reordered["actions"].as_array_mut().unwrap().reverse();
    many["rules"].as_array_mut().unwrap().push(reordered);
    assert_eq!(refusal(&many), duplicate("rule 2000", "rules"));
}

#[test]
fn hf108_invalid_values_refused() {
    let object = "expected a JSON object";
    let string = "expected a JSON string";
    let first = "rule 0 requirement 0";
    let bad_pattern = ResourceSel::new("repo", "a\nb").unwrap_err().to_string();
    let bad_owner = KeyId::parse("no-scheme").unwrap_err().to_string();
    for (pointer, value, path, field, detail) in [
        ("", json!([]), "trust policy", "document", object),
        ("/schema", json!(1), "trust policy", "schema", string),
        (
            "/rules",
            json!({}),
            "trust policy",
            "rules",
            "expected a JSON array",
        ),
        ("/rules/0", json!("x"), "rule 0", "rule", object),
        (
            "/rules/0/resource_kind",
            json!("bad kind"),
            "rule 0",
            "resource",
            "invalid resource kind: bad kind",
        ),
        (
            "/rules/0/resource_kind",
            json!(null),
            "rule 0",
            "resource_kind",
            string,
        ),
        (
            "/rules/0/resource_pattern",
            json!("a\nb"),
            "rule 0",
            "resource",
            &bad_pattern,
        ),
        (
            "/rules/0/actions/0",
            json!("*"),
            "rule 0",
            "actions",
            "invalid action pattern: invalid action segment '*'",
        ),
        ("/rules/0/actions/1", json!(1), "rule 0", "actions", string),
        (
            "/rules/0/owners/0",
            json!("no-scheme"),
            "rule 0",
            "owners",
            &bad_owner,
        ),
        ("/rules/0/owners/0", json!([]), "rule 0", "owners", string),
        (
            "/rules/0/require/0",
            json!("root"),
            first,
            "require",
            object,
        ),
        (
            "/rules/0/require/0/evidence",
            json!("passkey"),
            first,
            "evidence",
            "unknown name 'passkey'",
        ),
        (
            "/rules/0/require/0/hop",
            json!("middle"),
            first,
            "hop",
            "unknown name 'middle'",
        ),
    ] {
        assert_eq!(
            refusal_with(pointer, value),
            invalid(path, field, detail),
            "{pointer}"
        );
    }
    assert!(matches!(
        TrustPolicy::from_json_bytes(b"{").unwrap_err(),
        TrustPolicyError::Json(JsonError::Expected { .. })
    ));
}

#[test]
fn hf108_policy_identity_follows_content() {
    let bytes = multi().to_string();
    let policy = TrustPolicy::from_json_bytes(bytes.as_bytes()).unwrap();
    assert_eq!(
        policy.id().to_string(),
        MandateId::sha256(bytes.as_bytes()).to_string()
    );
    assert_eq!(policy.id(), load(&multi()).unwrap().id());
    for (pointer, value) in [
        ("/rules/0/owners/0", json!(owner(0xa3))),
        ("/rules/0/require/0/evidence", json!("identity")),
        ("/rules/0/require/0/hop", json!("every")),
        ("/rules/0/tenant", json!("globex")),
        ("/rules/0/resource_kind", json!("board")),
        ("/rules/0/resource_pattern", json!("acme/*")),
        ("/rules/0/actions/0", json!("git.pr.*")),
    ] {
        let mut doc = multi();
        *doc.pointer_mut(pointer).unwrap() = value;
        assert_ne!(load(&doc).unwrap().id(), policy.id(), "{pointer}");
    }
}

#[test]
fn hf108_cause_lines() {
    let policy = load(&single()).unwrap().id();
    let line = |tenant: Option<&str>, cause| {
        TrustDenial {
            policy,
            tenant: tenant.map(|raw| TenantId::parse(raw).unwrap()),
            cause,
        }
        .to_string()
    };
    assert_eq!(
        line(None, TrustCause::NoApplicableRule),
        format!("trust-policy {policy} cause=no_applicable_rule")
    );
    assert_eq!(
        line(Some("acme"), TrustCause::UntrustedOwnerRoot),
        format!("trust-policy {policy} tenant=\"acme\" cause=untrusted_owner_root")
    );
    let unmet = TrustCause::UnmetEvidence {
        hop: 2,
        requirement: EvidenceRequirement::UserPresence,
    };
    assert_eq!(
        line(None, unmet),
        format!("trust-policy {policy} cause=unmet_evidence hop=2 requirement=user_presence")
    );
    let binding = TrustCause::EvidenceBinding {
        hop: 1,
        source: EvidenceBindingError::InconsistentProof,
    };
    assert_eq!(
        line(Some("acme"), binding),
        format!(
            "trust-policy {policy} tenant=\"acme\" cause=evidence_binding hop=1 error=\"proof metadata does not match envelope, act, or sealed projection\""
        )
    );
}

#[test]
fn hf108_policy_error_texts() {
    for (err, text) in [
        (
            TrustPolicyError::TooLarge,
            "trust policy exceeds 1048576 bytes",
        ),
        (TrustPolicyError::NotUtf8, "trust policy is not valid UTF-8"),
        (
            TrustPolicyError::UnsupportedSchema("v2".into()),
            "unsupported trust policy schema 'v2'; expected 'handfest.trust-policy/v1'",
        ),
        (
            missing("rule 0", "require"),
            "rule 0: missing required field 'require'",
        ),
        (
            invalid("rule 0", "hop", "unknown name 'x'"),
            "rule 0: invalid 'hop': unknown name 'x'",
        ),
        (
            TrustPolicyError::NoRules,
            "trust policy must declare at least one rule",
        ),
        (
            TrustPolicyError::NoActions { rule: 1 },
            "rule 1: 'actions' must not be empty",
        ),
        (
            TrustPolicyError::NoOwners { rule: 1 },
            "rule 1: 'owners' must not be empty",
        ),
        (
            TrustPolicyError::OwnerWildcard { rule: 1 },
            "rule 1: an owner must be one exact key, without '*'",
        ),
        (
            duplicate("rule 1", "rules"),
            "rule 1: duplicate entry in 'rules'",
        ),
        (
            TrustPolicyError::RuleTenantMissing { rule: 1 },
            "rule 1: a multi-tenant policy requires 'tenant' in every rule",
        ),
        (
            TrustPolicyError::RuleTenantForbidden { rule: 1 },
            "rule 1: a single-tenant policy must not name a 'tenant'",
        ),
        (
            TrustPolicyError::InvalidTenant,
            "tenant must be 1 to 128 ASCII letters, digits, '.', '_' or '-', starting with a letter or digit",
        ),
        (
            TrustPolicyError::TenantRequired,
            "a multi-tenant trust policy requires a tenant",
        ),
        (
            TrustPolicyError::TenantForbidden,
            "a single-tenant trust policy does not accept a tenant",
        ),
    ] {
        assert_eq!(err.to_string(), text);
        assert!(err.source().is_none(), "{text}");
    }
    let json = TrustPolicyError::Json(JsonError::UnexpectedEof);
    assert_eq!(
        json.to_string(),
        "invalid trust policy JSON: unexpected end of JSON input"
    );
    assert_eq!(
        json.source().unwrap().to_string(),
        JsonError::UnexpectedEof.to_string()
    );
    let unknown = UnknownKeyError {
        context: "rule 0".into(),
        key: "note".into(),
    };
    let field = TrustPolicyError::UnknownField(unknown.clone());
    assert_eq!(field.to_string(), "unexpected rule 0 key 'note'");
    assert_eq!(field.source().unwrap().to_string(), unknown.to_string());
}

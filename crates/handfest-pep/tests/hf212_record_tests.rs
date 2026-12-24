//! The record format and its storage (HF-212). The frozen records were written by an encoder that
//! is not this crate's. All keys, grants and values are synthetic.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Barrier;

use handfest_anchors::{AnchorRegistry, Ed25519Keypair, SignedMandate, SignedRevocation};
use handfest_core::ast::{Decimal, KeyId, MandateId, Scalar, WindowLength};
use handfest_core::gate::{
    authorize_v2_with_revocations, ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedFacts,
};
use handfest_core::profile::ProfileDigest;
use handfest_core::receipt::{ReceiptV2, VerdictV2};
use handfest_pep::{
    replay_receipt, verify_mandate_chain, AcceptedTrust, DecisionRecord, DirectoryRecords,
    EntryCause, GrantInputs, ProfiledRecordInputs, RecordDirError, RecordError, RecordNames,
    RecordStore, RecordWriteError, RecordedInputs, RecordedItem, RecordedObservation,
    RecordedState, RecordedTrust, Redactable, MAX_RECORD_BYTES, MAX_RECORD_CHAIN, MAX_RECORD_FACTS,
    MAX_RECORD_REVOCATIONS, MAX_RECORD_SUMS, MAX_RECORD_USAGE,
};
use serde_json::{json, Value};
use tempfile::TempDir;

const GRANT: &str = include_str!("fixtures/hf212-grant-record.json");
const PROFILED: &str = include_str!("fixtures/hf212-profiled-record.json");

fn hash(text: &str) -> MandateId {
    MandateId::sha256(text.as_bytes())
}

fn mandate(words: &str, valid_from: i64) -> SignedMandate {
    SignedMandate {
        canonical_words: words.into(),
        anchor_id: "ed25519".into(),
        assurance: "software-key".into(),
        actor_kind: "software".into(),
        signer_key: format!("ed25519:{}", "11".repeat(32)),
        valid_from,
        valid_until: 1_760_003_600,
        signature_hex: "ab".repeat(64),
    }
}

fn revocation(words: &str) -> SignedRevocation {
    let same = mandate(words, 0);
    SignedRevocation {
        canonical_words: same.canonical_words,
        anchor_id: same.anchor_id,
        assurance: same.assurance,
        actor_kind: same.actor_kind,
        signer_key: same.signer_key,
        valid_from: same.valid_from,
        valid_until: same.valid_until,
        signature_hex: same.signature_hex,
    }
}

fn record(name: &str, inputs: RecordedInputs) -> DecisionRecord {
    DecisionRecord {
        receipt_hash: hash(name),
        decided_at: 1_760_000_500,
        previous_receipt_hash: None,
        chain: vec![
            Redactable::Value(mandate(
                "synthetic root\nwith \"quotes\" and \u{e9}",
                1_760_000_000,
            )),
            Redactable::Value(mandate("synthetic leaf", -5)),
        ],
        request: ActionRequest {
            actor_key: KeyId::parse(&format!("ed25519:{}", "22".repeat(32))).unwrap(),
            action: "payment.create".into(),
            resource_kind: "account".into(),
            resource_id: "acct/1".into(),
        },
        revocations: Vec::new(),
        usage: QuotaSnapshot::new(),
        inputs,
    }
}

fn decimal(text: &str) -> Decimal {
    Decimal::parse(text).unwrap()
}

fn grant_record() -> DecisionRecord {
    let facts = [
        ("amount", Scalar::Decimal(decimal("-12.5"))),
        ("approved", Scalar::Bool(true)),
        ("branch", Scalar::Str("main".into())),
        ("count", Scalar::Int(i64::MIN)),
        ("when", Scalar::Timestamp(1_760_000_400)),
    ];
    let facts = facts.map(|(field, value)| (field.to_string(), Redactable::Value(value)));
    let mut record = record(
        "grant",
        RecordedInputs::Grant(GrantInputs {
            facts: BTreeMap::from(facts),
            trust: RecordedTrust::Policy {
                policy: Redactable::Value("{\"synthetic\": \"policy\"}\n".into()),
                tenant: Some("acme".into()),
            },
        }),
    );
    record.previous_receipt_hash = Some(hash("before"));
    record.revocations = vec![Redactable::Value(revocation("synthetic revocation"))];
    let first = hash("root").min(hash("leaf"));
    let second = hash("root").max(hash("leaf"));
    record.usage.set_calls(first, 0);
    record.usage.set_sum(first, "EUR", "amount", decimal("0.0"));
    record
        .usage
        .set_sum(first, "USD", "amount", decimal("1.25"));
    record.usage.set_calls(second, u64::MAX);
    record
}

fn observed(value: Scalar, unit: Option<&str>) -> RecordedItem {
    RecordedItem {
        field: "amount".into(),
        state: RecordedState::Observed(RecordedObservation {
            value: Redactable::Value(value),
            unit: unit.map(str::to_string),
            producer: "synthetic-source".into(),
            resource_kind: "account".into(),
            resource_id: "acct/1".into(),
            observed_at: 1_760_000_490,
            max_age_seconds: u64::MAX,
            profile: ProfileDigest::sha256(b"definition"),
        }),
    }
}

fn profiled_record() -> DecisionRecord {
    let item = |field: &str, state| RecordedItem {
        field: field.into(),
        state,
    };
    record(
        "profiled",
        RecordedInputs::Profiled(ProfiledRecordInputs {
            items: vec![
                observed(Scalar::Decimal(decimal("3.0")), Some("EUR")),
                observed(Scalar::Int(2), None),
                item("branch", RecordedState::Unknown),
                item("count", RecordedState::Unverified),
            ],
            definition: Redactable::Value("synthetic definition".into()),
            blinding: Redactable::Value([0x5c; 32]),
        }),
    )
}

/// `text` with one change, which must be there to make.
fn changed(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "nothing to change: {from}");
    text.replacen(from, to, 1)
}

fn refusal(text: &str) -> RecordError {
    DecisionRecord::decode(text.as_bytes()).expect_err(text.get(..200).unwrap_or(text))
}

/// The record with one member set. It stays compact and ordered, so only the value is judged.
fn with(text: &str, pointer: &str, value: Value) -> String {
    let mut json: Value = serde_json::from_str(text).unwrap();
    *json.pointer_mut(pointer).expect(pointer) = value;
    json.to_string()
}

#[test]
fn hf212_frozen_records_fix_the_encoding() {
    for (frozen, typed) in [(GRANT, grant_record()), (PROFILED, profiled_record())] {
        assert_eq!(String::from_utf8(typed.encode().unwrap()).unwrap(), frozen);
        assert_eq!(DecisionRecord::decode(frozen.as_bytes()), Ok(typed));
    }
}

/// A record without a limit over a period keeps its bytes. Its frozen form above has no such member.
#[test]
fn hf206_usage_over_periods_has_one_encoding() {
    let mut record = grant_record();
    let window = |seconds| WindowLength::from_seconds(seconds).unwrap();
    let (first, second) = (
        hash("root").min(hash("leaf")),
        hash("root").max(hash("leaf")),
    );
    record.usage.set_window_calls(first, window(3_600), 2);
    let amount = decimal("1.5");
    record
        .usage
        .set_window_sum(first, "USD", "amount", window(60), amount);
    record.usage.set_window_calls(second, window(1), 0);
    let text = String::from_utf8(record.encode().unwrap()).unwrap();
    let member = format!(
        r#","window_usage":[{{"calls":[{{"calls":2,"seconds":3600}}],"mandate":"{first}","sums":[{{"amount":"1.5","field":"amount","seconds":60,"unit":"USD"}}]}},{{"calls":[{{"calls":0,"seconds":1}}],"mandate":"{second}","sums":[]}}]}}"#
    );
    assert_eq!(
        text,
        format!("{}{member}", GRANT.strip_suffix('}').unwrap())
    );
    assert_eq!(DecisionRecord::decode(text.as_bytes()), Ok(record));

    let pointer = "/window_usage/0/calls/0/seconds";
    for seconds in [json!(0), json!(31_622_401), json!(-1), json!("60")] {
        assert_eq!(
            refusal(&with(&text, pointer, seconds)),
            RecordError::Unreadable
        );
    }
    for value in [
        json!([]),
        json!([{"calls": [], "mandate": first.to_string(), "sums": []}, {"calls": [], "mandate": first.to_string(), "sums": []}]),
    ] {
        assert_eq!(
            refusal(&with(&text, "/window_usage", value)),
            RecordError::NotCanonical
        );
    }
    assert_eq!(
        refusal(&with(&text, "/window_usage", Value::Null)),
        RecordError::Unreadable
    );
}

#[test]
fn hf206_usage_over_periods_is_bounded() {
    let filled = |calls: u32, sums: u32, mandates: u32| {
        let mut record = grant_record();
        for mandate in 0..mandates {
            let mandate = hash(&format!("mandate {mandate}"));
            for seconds in 1..=calls {
                let window = WindowLength::from_seconds(seconds).unwrap();
                record.usage.set_window_calls(mandate, window, 1);
            }
            for seconds in 1..=sums {
                let window = WindowLength::from_seconds(seconds).unwrap();
                let one = decimal("1.0");
                record
                    .usage
                    .set_window_sum(mandate, "USD", "amount", window, one);
            }
        }
        record
    };
    let (sums, rows) = (MAX_RECORD_SUMS as u32, MAX_RECORD_USAGE as u32);
    accepted_and_refused(&filled(sums, 1, 1), &filled(sums + 1, 1, 1));
    accepted_and_refused(&filled(1, sums, 1), &filled(1, sums + 1, 1));
    accepted_and_refused(&filled(1, 1, rows), &filled(1, 1, rows + 1));
    refused_when_read(&filled(sums, 1, 1), "/window_usage/0/calls");
    refused_when_read(&filled(1, sums, 1), "/window_usage/0/sums");
    refused_when_read(&filled(1, 1, rows), "/window_usage");
}

#[test]
fn hf212_items_are_ordered_by_field_and_keep_their_order_within_one() {
    let mut shuffled = profiled_record();
    let RecordedInputs::Profiled(inputs) = &mut shuffled.inputs else {
        panic!("the record is profiled")
    };
    inputs.items.rotate_left(2);
    assert_eq!(shuffled.encode().unwrap(), PROFILED.as_bytes());

    let RecordedInputs::Profiled(inputs) = &mut shuffled.inputs else {
        panic!("the record is profiled")
    };
    inputs.items.reverse();
    assert_ne!(shuffled.encode().unwrap(), PROFILED.as_bytes());
}

#[test]
fn hf212_content_that_parses_in_other_bytes_is_not_canonical() {
    let calls = "\"calls\":18446744073709551615";
    let cases = [
        changed(GRANT, "{\"chain\"", "{\"added\":1,\"chain\""),
        changed(GRANT, "\"unit\":\"EUR\"", "\"unit\":\"EUR\",\"xtra\":null"),
        changed(GRANT, "{\"actor_kind\"", "{\"a\":1,\"actor_kind\""),
        // Order of members and of rows.
        changed(
            GRANT,
            "{\"field\":\"when\",\"value\":{\"type\":\"timestamp\",\"value\":1760000400}}",
            "{\"value\":{\"type\":\"timestamp\",\"value\":1760000400},\"field\":\"when\"}",
        ),
        changed(GRANT, "\"field\":\"when\"", "\"field\":\"aaaa\""),
        changed(GRANT, "\"unit\":\"USD\"", "\"unit\":\"AUD\""),
        changed(PROFILED, "\"field\":\"branch\"", "\"field\":\"zzzz\""),
        // Repeated rows.
        changed(GRANT, "\"field\":\"approved\"", "\"field\":\"amount\""),
        changed(GRANT, "\"unit\":\"USD\"", "\"unit\":\"EUR\""),
        changed(
            GRANT,
            &hash("root").max(hash("leaf")).to_string(),
            &hash("root").min(hash("leaf")).to_string(),
        ),
        // White space.
        changed(GRANT, "\"decided_at\":", "\"decided_at\": "),
        format!("{GRANT}\n"),
        format!(" {GRANT}"),
        // Spelling of numbers, amounts and strings.
        changed(
            GRANT,
            "\"decided_at\":1760000500",
            "\"decided_at\":17600005e2",
        ),
        changed(
            GRANT,
            "\"decided_at\":1760000500",
            "\"decided_at\":1760000500.0",
        ),
        changed(GRANT, calls, "\"calls\":18446744073709551615.0"),
        changed(GRANT, "\"1.25\"", "\"1.250\""),
        changed(GRANT, "\"main\"", "\"m\\u0061in\""),
    ];
    for case in cases {
        assert_eq!(refusal(&case), RecordError::NotCanonical, "{case}");
    }
}

#[test]
fn hf212_a_reordered_member_is_not_canonical() {
    let kind = "\"kind\":\"unpinned\"";
    let unpinned = with(GRANT, "/inputs/trust", json!({ "kind": "unpinned" }));
    assert!(DecisionRecord::decode(unpinned.as_bytes()).is_ok());
    let tail = "\"usage\":[]}";
    let empty = with(&unpinned, "/usage", json!([]));
    assert!(empty.contains(kind) && empty.ends_with(tail));
    let moved = format!(
        "{{\"usage\":[],{}}}",
        &empty[1..empty.len() - tail.len() - 1]
    );
    assert_eq!(refusal(&moved), RecordError::NotCanonical);
}

#[test]
fn hf212_every_missing_or_repeated_member_is_unreadable() {
    fn objects(value: &Value, at: &str, found: &mut Vec<String>) {
        let children: Vec<(String, &Value)> = match value {
            Value::Object(map) => {
                found.push(at.to_string());
                map.iter()
                    .map(|(key, child)| (key.clone(), child))
                    .collect()
            }
            Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(index, child)| (index.to_string(), child))
                .collect(),
            _ => Vec::new(),
        };
        for (key, child) in children {
            objects(child, &format!("{at}/{key}"), found);
        }
    }
    for text in [GRANT, PROFILED] {
        let json: Value = serde_json::from_str(text).unwrap();
        let mut found = Vec::new();
        objects(&json, "", &mut found);
        assert!(found.len() > 10);
        for at in found {
            let members: Vec<_> = json
                .pointer(&at)
                .unwrap()
                .as_object()
                .unwrap()
                .keys()
                .collect();
            for member in members {
                let mut without = json.clone();
                let object = without.pointer_mut(&at).unwrap().as_object_mut().unwrap();
                object.remove(member);
                assert_eq!(
                    refusal(&without.to_string()),
                    RecordError::Unreadable,
                    "{at}/{member}"
                );
            }
        }
    }
    let repeated = changed(GRANT, "{\"chain\"", "{\"schema\":\"x\",\"chain\"");
    assert_eq!(refusal(&repeated), RecordError::Unreadable);
}

#[test]
fn hf212_another_type_or_an_invalid_value_is_unreadable() {
    let bare_hash = "0".repeat(64);
    let upper_hash = format!("sha256:{}", "AB".repeat(32));
    let forms: [(&str, &[&str], Vec<Value>); 9] = [
        (
            GRANT,
            &[
                "/receipt_hash",
                "/previous_receipt_hash",
                "/usage/0/mandate",
            ],
            vec![
                json!(1),
                json!(bare_hash),
                json!(upper_hash),
                json!("sha256:00"),
            ],
        ),
        (
            GRANT,
            &["/request/actor_key"],
            vec![json!(1), json!(null), json!("no separator")],
        ),
        (
            GRANT,
            &[
                "/decided_at",
                "/chain/0/valid_from",
                "/revocations/0/valid_until",
            ],
            vec![json!("1"), json!(null), json!(0.5), json!(u64::MAX)],
        ),
        (
            GRANT,
            &["/usage/0/calls"],
            vec![json!("1"), json!(null), json!(-1), json!(0.5)],
        ),
        (
            GRANT,
            &["/usage/0/sums/0/amount", "/inputs/facts/0/value/value"],
            vec![
                json!(1),
                json!(null),
                json!("one"),
                json!("1"),
                json!("1e3"),
            ],
        ),
        (
            GRANT,
            &["/inputs/facts/3/value/value", "/inputs/facts/4/value/value"],
            vec![
                json!("1"),
                json!(null),
                json!(0.5),
                json!("2025-10-09T08:00:00Z"),
            ],
        ),
        (
            GRANT,
            &["/inputs/facts/1/value/value"],
            vec![json!("true"), json!(1), json!(null), json!([]), json!({})],
        ),
        (
            GRANT,
            &[
                "/schema",
                "/request/action",
                "/chain/0/canonical_words",
                "/inputs/facts/2/value/value",
                "/inputs/facts/2/field",
                "/inputs/facts/2/value/type",
                "/inputs/kind",
                "/inputs/trust/kind",
                "/inputs/trust/policy",
            ],
            vec![json!(1), json!(null), json!(true), json!(["text"])],
        ),
        (
            GRANT,
            &[
                "/chain",
                "/chain/0",
                "/request",
                "/usage",
                "/usage/0/sums",
                "/inputs",
            ],
            vec![json!("text"), json!(null), json!(7)],
        ),
    ];
    for (text, pointers, values) in forms {
        for pointer in pointers {
            for value in &values {
                let case = with(text, pointer, value.clone());
                assert_eq!(refusal(&case), RecordError::Unreadable, "{pointer} {value}");
            }
        }
    }
}

#[test]
fn hf212_another_type_or_an_invalid_profiled_value_is_unreadable() {
    let profiled = [
        ("/inputs/blinding", json!("5c")),
        ("/inputs/blinding", json!("5C".repeat(32))),
        ("/inputs/definition", json!(null)),
        ("/inputs/items/0/state", json!("seen")),
        ("/inputs/items/0/unit", json!(1)),
        ("/inputs/items/0/profile", json!("5c".repeat(32))),
        ("/inputs/items/0/observed_at", json!("now")),
        ("/inputs/items/0/max_age_seconds", json!(-1)),
        ("/inputs/items/0/value/type", json!("float")),
        ("/inputs/kind", json!("other")),
    ];
    for (pointer, value) in profiled {
        let case = with(PROFILED, pointer, value.clone());
        assert_eq!(refusal(&case), RecordError::Unreadable, "{pointer} {value}");
    }
    let other_trust = with(GRANT, "/inputs/trust/kind", json!("other"));
    assert_eq!(refusal(&other_trust), RecordError::Unreadable);
    let other_tenant = with(GRANT, "/inputs/trust/tenant", json!(1));
    assert_eq!(refusal(&other_tenant), RecordError::Unreadable);
    assert_eq!(
        refusal(&with(GRANT, "/chain", json!([]))),
        RecordError::Unreadable
    );
}

#[test]
fn hf212_text_that_is_no_json_document_is_unreadable() {
    for text in ["", "[]", "\"text\"", "{", "{}", "null"] {
        assert_eq!(refusal(text), RecordError::Unreadable, "{text}");
    }
    assert_eq!(refusal(&format!("{GRANT}x")), RecordError::Unreadable);
    assert_eq!(refusal(&format!("{GRANT}{GRANT}")), RecordError::Unreadable);
    assert_eq!(refusal(&format!("{GRANT}\0")), RecordError::Unreadable);
    let mut bytes = GRANT.as_bytes().to_vec();
    bytes.push(0xff);
    assert_eq!(DecisionRecord::decode(&bytes), Err(RecordError::Unreadable));
}

#[test]
fn hf212_only_a_later_version_is_unsupported() {
    let version = |schema: &str| changed(GRANT, "handfest.decision-record/v1", schema);
    for later in ["2", "10", "99999999999999999999999"] {
        let case = version(&format!("handfest.decision-record/v{later}"));
        assert_eq!(refusal(&case), RecordError::UnsupportedVersion, "{later}");
    }
    for other in ["v0", "v-1", "v01", "v", "v1 ", "v+2", "v2.0", "V2"] {
        let case = version(&format!("handfest.decision-record/{other}"));
        assert_eq!(refusal(&case), RecordError::Unreadable, "{other}");
    }
    assert_eq!(refusal(&version("other/v2")), RecordError::Unreadable);

    // A later version is not judged by any rule of version 1.
    let deep = format!("{}1{}", "[".repeat(20), "]".repeat(20));
    let later = format!("{{\"new\":{deep}, \"schema\":\"handfest.decision-record/v2\"}}\n");
    assert_eq!(refusal(&later), RecordError::UnsupportedVersion);
    let same = format!("{{\"new\":{deep},\"schema\":\"handfest.decision-record/v1\"}}");
    assert_eq!(refusal(&same), RecordError::TooLarge);
}

#[test]
fn hf212_nesting_is_bounded_at_six() {
    let nested = |levels: usize| {
        let value = format!("{}1{}", "[".repeat(levels), "]".repeat(levels));
        changed(
            GRANT,
            "{\"chain\"",
            &format!("{{\"added\":{value},\"chain\""),
        )
    };
    assert_eq!(refusal(&nested(5)), RecordError::NotCanonical);
    assert_eq!(refusal(&nested(6)), RecordError::TooLarge);
    assert_eq!(refusal(&nested(500)), RecordError::TooLarge);
}

fn accepted_and_refused(at_bound: &DecisionRecord, above: &DecisionRecord) {
    let bytes = at_bound.encode().unwrap();
    assert!(DecisionRecord::decode(&bytes).unwrap() == *at_bound);
    assert_eq!(above.encode(), Err(RecordError::TooLarge));
}

/// The same record with one more row put into the text, which only the reader can refuse.
fn refused_when_read(at_bound: &DecisionRecord, pointer: &str) {
    let text = String::from_utf8(at_bound.encode().unwrap()).unwrap();
    let mut json: Value = serde_json::from_str(&text).unwrap();
    let rows = json.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
    rows.push(rows[0].clone());
    assert_eq!(
        refusal(&json.to_string()),
        RecordError::TooLarge,
        "{pointer}"
    );
}

#[test]
fn hf212_counts_are_read_at_their_bounds_and_refused_above() {
    let build = |chain, revocations, facts, rows, sums| {
        let mut record = grant_record();
        record.chain = vec![Redactable::Value(mandate("words", 1)); chain];
        record.revocations = vec![Redactable::Value(revocation("words")); revocations];
        record.usage = QuotaSnapshot::new();
        for row in 0..rows {
            let id = hash(&format!("mandate {row}"));
            record.usage.set_calls(id, 1);
            for sum in 0..sums {
                let unit = format!("U{sum}");
                record.usage.set_sum(id, &unit, "amount", decimal("0.0"));
            }
        }
        let RecordedInputs::Grant(grant) = &mut record.inputs else {
            panic!("the record is a grant record")
        };
        grant.facts = (0..facts)
            .map(|at| (format!("f{at}"), Redactable::Value(Scalar::Int(at))))
            .collect();
        record
    };
    let facts = i64::try_from(MAX_RECORD_FACTS).unwrap();
    let cases = [
        (
            build(MAX_RECORD_CHAIN, 0, 0, 0, 0),
            build(MAX_RECORD_CHAIN + 1, 0, 0, 0, 0),
            "/chain",
        ),
        (
            build(1, MAX_RECORD_REVOCATIONS, 0, 0, 0),
            build(1, MAX_RECORD_REVOCATIONS + 1, 0, 0, 0),
            "/revocations",
        ),
        (
            build(1, 0, facts, 0, 0),
            build(1, 0, facts + 1, 0, 0),
            "/inputs/facts",
        ),
        (
            build(1, 0, 0, MAX_RECORD_USAGE, 0),
            build(1, 0, 0, MAX_RECORD_USAGE + 1, 0),
            "/usage",
        ),
        (
            build(1, 0, 0, 1, MAX_RECORD_SUMS),
            build(1, 0, 0, 1, MAX_RECORD_SUMS + 1),
            "/usage/0/sums",
        ),
    ];
    for (at_bound, above, pointer) in &cases {
        accepted_and_refused(at_bound, above);
        refused_when_read(at_bound, pointer);
    }

    let with_items = |count| {
        let mut record = profiled_record();
        let RecordedInputs::Profiled(inputs) = &mut record.inputs else {
            panic!("the record is profiled")
        };
        inputs.items = vec![observed(Scalar::Int(1), None); count];
        record
    };
    let at_bound = with_items(MAX_RECORD_FACTS);
    accepted_and_refused(&at_bound, &with_items(MAX_RECORD_FACTS + 1));
    refused_when_read(&at_bound, "/inputs/items");
}

fn with_policy(policy: String) -> DecisionRecord {
    let mut record = grant_record();
    let RecordedInputs::Grant(grant) = &mut record.inputs else {
        panic!("the record is a grant record")
    };
    grant.trust = RecordedTrust::Policy {
        policy: Redactable::Value(policy),
        tenant: None,
    };
    record
}

#[test]
fn hf212_the_size_is_bounded_and_holds_the_largest_trust_policy() {
    // Every byte of this policy takes six in JSON, which is the worst case.
    let largest = with_policy("\u{1}".repeat(handfest_core::trust::MAX_TRUST_POLICY_BYTES));
    let bytes = largest.encode().unwrap();
    assert!(DecisionRecord::decode(&bytes).unwrap() == largest);

    let around = with_policy(String::new()).encode().unwrap().len();
    let at_bound = with_policy("p".repeat(MAX_RECORD_BYTES - around));
    let above = with_policy("p".repeat(MAX_RECORD_BYTES - around + 1));
    assert_eq!(at_bound.encode().unwrap().len(), MAX_RECORD_BYTES);
    accepted_and_refused(&at_bound, &above);
    let text = String::from_utf8(at_bound.encode().unwrap()).unwrap();
    assert_eq!(refusal(&format!("{text} ")), RecordError::TooLarge);
}

#[test]
fn hf212_absent_and_explicit_zero_usage_encode_differently() {
    let mut absent = grant_record();
    absent.usage = QuotaSnapshot::new();
    let mut row = absent.clone();
    row.usage.set_calls(hash("root"), 0);
    let mut sum = row.clone();
    sum.usage
        .set_sum(hash("root"), "EUR", "amount", Decimal::ZERO);
    let encoded = [&absent, &row, &sum].map(|record| record.encode().unwrap());
    assert!(encoded[0] != encoded[1] && encoded[1] != encoded[2]);
    for (record, bytes) in [absent, row, sum].into_iter().zip(encoded) {
        assert_eq!(DecisionRecord::decode(&bytes), Ok(record));
    }
}

const REDACTABLE: [(&str, &str); 9] = [
    (GRANT, "/chain/0"),
    (GRANT, "/chain/1"),
    (GRANT, "/revocations/0"),
    (GRANT, "/inputs/facts/0/value"),
    (GRANT, "/inputs/facts/2/value"),
    (GRANT, "/inputs/trust/policy"),
    (PROFILED, "/inputs/items/0/value"),
    (PROFILED, "/inputs/definition"),
    (PROFILED, "/inputs/blinding"),
];

#[test]
fn hf212_the_redaction_marker_is_read_in_each_listed_place() {
    assert!(!grant_record().is_redacted() && !profiled_record().is_redacted());
    for (text, pointer) in REDACTABLE {
        let marked = with(text, pointer, json!({ "redacted": true }));
        let record = DecisionRecord::decode(marked.as_bytes()).expect(pointer);
        assert!(record.is_redacted(), "{pointer}");
        assert_eq!(record.encode().unwrap(), marked.as_bytes());
    }
}

#[test]
fn hf212_the_redaction_marker_is_unreadable_anywhere_else() {
    fn values(value: &Value, at: &str, found: &mut Vec<String>) {
        if !at.is_empty() {
            found.push(at.to_string());
        }
        if let Value::Object(map) = value {
            for (key, child) in map {
                values(child, &format!("{at}/{key}"), found);
            }
        }
        if let Value::Array(items) = value {
            for (index, child) in items.iter().enumerate() {
                values(child, &format!("{at}/{index}"), found);
            }
        }
    }
    for text in [GRANT, PROFILED] {
        let mut found = Vec::new();
        values(&serde_json::from_str(text).unwrap(), "", &mut found);
        let listed = |pointer: &str| {
            let parts: Vec<_> = pointer.split('/').skip(1).collect();
            matches!(
                parts[..],
                ["chain" | "revocations", _]
                    | ["inputs", "facts" | "items", _, "value"]
                    | ["inputs", "definition" | "blinding"]
                    | ["inputs", "trust", "policy"]
            )
        };
        let elsewhere: Vec<_> = found.iter().filter(|at| !listed(at)).collect();
        assert!(elsewhere.len() > 30);
        for pointer in elsewhere {
            let marked = with(text, pointer, json!({ "redacted": true }));
            assert_eq!(refusal(&marked), RecordError::Unreadable, "{pointer}");
        }
    }
}

#[test]
fn hf212_a_value_that_resembles_the_marker_is_not_one() {
    let lookalikes = [
        json!({ "redacted": false }),
        json!({ "redacted": "true" }),
        json!({ "redacted": 1 }),
        json!({ "redacted": true, "why": "asked" }),
        json!({ "Redacted": true }),
        json!({}),
        json!(true),
    ];
    for (text, pointer) in REDACTABLE {
        for value in &lookalikes {
            let case = with(text, pointer, value.clone());
            assert_eq!(refusal(&case), RecordError::Unreadable, "{pointer} {value}");
        }
    }
    let quoted = with(
        GRANT,
        "/inputs/facts/2/value/value",
        json!("{\"redacted\":true}"),
    );
    assert!(!DecisionRecord::decode(quoted.as_bytes())
        .unwrap()
        .is_redacted());
}

#[test]
fn hf212_debug_forms_and_errors_show_no_content() {
    for record in [grant_record(), profiled_record()] {
        let shown = [
            format!("{record:?}"),
            format!("{:?}", record.inputs),
            format!("{:?}", record.chain),
            match &record.inputs {
                RecordedInputs::Grant(grant) => {
                    format!("{grant:?} {:?} {:?}", grant.trust, grant.facts.values())
                }
                RecordedInputs::Profiled(profiled) => {
                    let states: Vec<_> = profiled.items.iter().map(|item| &item.state).collect();
                    let RecordedState::Observed(seen) = states[0] else {
                        panic!("the first item was observed")
                    };
                    format!("{profiled:?} {:?} {states:?} {seen:?}", profiled.items)
                }
            },
        ];
        for text in shown {
            for secret in [
                "synthetic",
                "main",
                "12.5",
                "acme",
                "acct",
                "92",
                "5c",
                "3.0",
            ] {
                assert!(!text.contains(secret), "{secret} in {text}");
            }
        }
    }
    let codes = [
        (RecordError::Unreadable, "record_unreadable"),
        (RecordError::NotCanonical, "not_canonical"),
        (RecordError::TooLarge, "too_large"),
        (RecordError::UnsupportedVersion, "unsupported_version"),
        (RecordError::NotARegularFile, "not_a_regular_file"),
    ];
    for (error, code) in codes {
        assert_eq!((error.code(), error.to_string().as_str()), (code, code));
    }
}

// Storage.

/// A directory that capture accepts.
fn closed_directory() -> TempDir {
    let directory = TempDir::new().unwrap();
    set_mode(directory.path(), 0o700);
    directory
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn listing(directory: &Path) -> BTreeSet<String> {
    let entries = fs::read_dir(directory).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

fn file_name(hash: &MandateId) -> String {
    let text = hash.to_string();
    format!("{}.json", text.strip_prefix("sha256:").unwrap())
}

#[test]
fn hf212_a_record_is_published_under_its_hash_for_the_owner_only() {
    let directory = closed_directory();
    let store = DirectoryRecords::for_capture(directory.path()).unwrap();
    assert_eq!(listing(directory.path()), BTreeSet::new());
    let hash = hash("grant");
    assert_eq!(store.read(&hash), Ok(None));
    assert_eq!(store.publish(&hash, GRANT.as_bytes()), Ok(()));

    let path = directory.path().join(file_name(&hash));
    assert_eq!(
        listing(directory.path()),
        BTreeSet::from([file_name(&hash)])
    );
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(store.read(&hash), Ok(Some(GRANT.as_bytes().to_vec())));

    // Identical bytes count as written. Other bytes fail, and the file stays.
    assert_eq!(store.publish(&hash, GRANT.as_bytes()), Ok(()));
    let other = store.publish(&hash, PROFILED.as_bytes());
    assert_eq!(other, Err(RecordWriteError::Taken));
    assert_eq!(fs::read(&path).unwrap(), GRANT.as_bytes());
    assert_eq!(
        listing(directory.path()),
        BTreeSet::from([file_name(&hash)])
    );
}

#[test]
fn hf212_a_listing_tells_records_from_other_files() {
    let directory = closed_directory();
    let hash = hash("grant");
    let record = file_name(&hash);
    fs::write(directory.path().join(&record), GRANT).unwrap();
    let upper = record.replace(".json", ".JSON");
    for name in [
        ".1-0.partial",
        "notes.json",
        "readme",
        &upper,
        &record[..64],
        &record[1..],
    ] {
        fs::write(directory.path().join(name), "x").unwrap();
    }
    let names = DirectoryRecords::for_replay(directory.path()).names();
    let records = BTreeSet::from([hash]);
    assert_eq!(
        names,
        Ok(RecordNames {
            records,
            other_files: 6
        })
    );
    let missing = DirectoryRecords::for_replay(&directory.path().join("missing"));
    assert!(missing.names().is_err());
}

#[test]
fn hf212_each_unusable_capture_directory_has_its_code() {
    let parent = closed_directory();
    let at = |name: &str| parent.path().join(name);
    let refused = |path: &Path, expected: RecordDirError, code: &str| {
        let err = DirectoryRecords::for_capture(path).expect_err(code);
        assert_eq!((err, err.code()), (expected, code), "{}", path.display());
    };
    refused(
        &at("missing"),
        RecordDirError::Missing,
        "capture_dir_missing",
    );

    fs::write(at("file"), "").unwrap();
    refused(
        &at("file"),
        RecordDirError::NotDirectory,
        "capture_dir_not_directory",
    );
    let below = at("file").join("below");
    refused(&below, RecordDirError::Unreadable, "capture_dir_unreadable");

    fs::create_dir(at("real")).unwrap();
    set_mode(&at("real"), 0o700);
    symlink(at("real"), at("link")).unwrap();
    let not_directory = RecordDirError::NotDirectory;
    refused(&at("link"), not_directory, "capture_dir_not_directory");
    refused(&at("link/"), not_directory, "capture_dir_not_directory");
    refused(&at("link/."), not_directory, "capture_dir_not_directory");

    for mode in [0o710, 0o720, 0o740, 0o701, 0o702, 0o704, 0o755] {
        set_mode(&at("real"), mode);
        refused(&at("real"), RecordDirError::Open, "capture_dir_open");
    }
    set_mode(&at("real"), 0o500);
    refused(
        &at("real"),
        RecordDirError::Unwritable,
        "capture_dir_unwritable",
    );
    set_mode(&at("real"), 0o700);
    assert!(DirectoryRecords::for_capture(&at("real/")).is_ok());
    assert_eq!(
        RecordDirError::UnsupportedPlatform.code(),
        "capture_unsupported_platform"
    );
}

#[test]
fn hf212_the_directory_is_checked_again_before_each_write() {
    let directory = closed_directory();
    let store = DirectoryRecords::for_capture(directory.path()).unwrap();
    set_mode(directory.path(), 0o750);
    let refused = store.publish(&hash("grant"), GRANT.as_bytes());
    assert_eq!(
        refused,
        Err(RecordWriteError::Directory(RecordDirError::Open))
    );
    assert_eq!(listing(directory.path()), BTreeSet::new());
    set_mode(directory.path(), 0o700);
    fs::remove_dir(directory.path()).unwrap();
    let refused = store.publish(&hash("grant"), GRANT.as_bytes());
    assert_eq!(
        refused,
        Err(RecordWriteError::Directory(RecordDirError::Missing))
    );
}

#[test]
fn hf212_two_writers_leave_two_whole_records() {
    let directory = closed_directory();
    let barrier = Barrier::new(2);
    let write = |name: &str, text: &str| {
        barrier.wait();
        let store = DirectoryRecords::for_capture(directory.path()).unwrap();
        store.publish(&hash(name), text.as_bytes()).unwrap();
    };
    std::thread::scope(|scope| {
        scope.spawn(|| write("grant", GRANT));
        scope.spawn(|| write("profiled", PROFILED));
    });
    let expected = [hash("grant"), hash("profiled")].map(|hash| file_name(&hash));
    assert_eq!(listing(directory.path()), BTreeSet::from(expected));
    let store = DirectoryRecords::for_replay(directory.path());
    for (name, text) in [("grant", GRANT), ("profiled", PROFILED)] {
        assert_eq!(store.read(&hash(name)), Ok(Some(text.into())));
    }
}

#[test]
fn hf212_only_a_regular_file_is_read_or_counts_as_written() {
    let directory = closed_directory();
    let store = DirectoryRecords::for_capture(directory.path()).unwrap();
    let elsewhere = directory.path().join("elsewhere");
    fs::write(&elsewhere, GRANT).unwrap();
    let at = |name: &str| directory.path().join(file_name(&hash(name)));
    symlink(&elsewhere, at("link")).unwrap();
    symlink(directory.path().join("nothing"), at("dangling")).unwrap();
    fs::create_dir(at("directory")).unwrap();
    let made = Command::new("mkfifo").arg(at("pipe")).status().unwrap();
    assert!(made.success());
    for name in ["link", "dangling", "directory", "pipe"] {
        let read = store.read(&hash(name));
        assert_eq!(read, Err(RecordError::NotARegularFile), "{name}");
        let written = store.publish(&hash(name), GRANT.as_bytes());
        assert_eq!(written, Err(RecordWriteError::Taken), "{name}");
    }
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), GRANT);
    assert!(fs::symlink_metadata(at("link")).unwrap().is_symlink());
}

#[test]
fn hf212_a_read_stops_one_byte_past_the_size_limit() {
    let directory = closed_directory();
    let name = file_name(&hash("large"));
    let file = fs::File::create(directory.path().join(name)).unwrap();
    file.set_len(MAX_RECORD_BYTES as u64 + 4096).unwrap();
    let store = DirectoryRecords::for_replay(directory.path());
    let bytes = store.read(&hash("large")).unwrap().unwrap();
    assert_eq!(bytes.len(), MAX_RECORD_BYTES + 1);
    assert_eq!(DecisionRecord::decode(&bytes), Err(RecordError::TooLarge));
}

// The records of two real decisions, which differ only in whether a zero was recorded.

/// A signed grant with a sum limit, and the record and receipt of one permit under it.
fn decided(usage: impl FnOnce(&mut QuotaSnapshot, MandateId)) -> (Vec<u8>, ReceiptV2) {
    let [owner, agent] = [1, 2].map(|seed| Ed25519Keypair::from_secret_bytes([seed; 32]));
    let words = format!(
        "HANDFEST v1\nFROM org \"A\" (key: {})\nTO agent \"B\" (key: {})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT 5 calls\n  AND 100.0 USD sum(resource.amount)\n",
        owner.key_id(),
        agent.key_id()
    );
    let signed = owner
        .sign_mandate(&words, "local-ed25519", 1_000, 9_000)
        .unwrap();
    let chain = verify_mandate_chain(std::slice::from_ref(&signed)).unwrap();
    let request = ActionRequest {
        actor_key: agent.key_id(),
        action: "pay.transfer".into(),
        resource_kind: "account".into(),
        resource_id: "ops-main".into(),
    };
    let amount = Scalar::Decimal(decimal("2.5"));
    let mut prior = QuotaSnapshot::new();
    usage(&mut prior, hash(&words));
    let receipt = authorize_v2_with_revocations(
        &chain,
        &request,
        &VerifiedFacts::new().with("resource.amount", amount.clone()),
        &prior,
        &RevocationSnapshot::new(),
        5_000,
        None,
    );
    assert_eq!(receipt.verdict(), VerdictV2::Permit);
    let facts = BTreeMap::from([("resource.amount".to_string(), Redactable::Value(amount))]);
    let record = DecisionRecord {
        receipt_hash: receipt.receipt_hash(),
        decided_at: 5_000,
        previous_receipt_hash: None,
        chain: vec![Redactable::Value(signed)],
        request,
        revocations: Vec::new(),
        usage: prior,
        inputs: RecordedInputs::Grant(GrantInputs {
            facts,
            trust: RecordedTrust::Unpinned,
        }),
    };
    (record.encode().unwrap(), receipt)
}

#[test]
fn hf212_absent_and_explicit_zero_records_reproduce_only_their_own_receipts() {
    let decisions = [
        decided(|_, _| {}),
        decided(|usage, id| usage.set_calls(id, 0)),
        decided(|usage, id| usage.set_sum(id, "USD", "resource.amount", Decimal::ZERO)),
    ];
    let accepted = AcceptedTrust::new(true, Vec::new());
    let verifier = AnchorRegistry::default_registry();
    for (at, (bytes, _)) in decisions.iter().enumerate() {
        for (other, (_, receipt)) in decisions.iter().enumerate() {
            // Named for the other receipt, so that only what is rebuilt can differ.
            let mut record = DecisionRecord::decode(bytes).unwrap();
            record.receipt_hash = receipt.receipt_hash();
            let renamed = record.encode().unwrap();
            let replayed = replay_receipt(&renamed, receipt, &verifier, &accepted);
            let replayed = replayed.map(|_| ()).map_err(|failure| failure.cause());
            if at == other {
                assert_eq!(replayed, Ok(()));
            } else {
                assert_ne!(*bytes, decisions[other].0);
                assert_eq!(replayed, Err(EntryCause::ReceiptDiffers), "{at} {other}");
            }
        }
    }
}

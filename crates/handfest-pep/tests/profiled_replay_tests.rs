//! Offline reproduction of recorded profiled decisions (HF-202). The fixture holds what a host
//! must keep: signed envelopes, definition bytes, request, supplied items, revocations in the order
//! added, usage, decision time, previous hash and blinding value. Keys and data are synthetic.

use std::cell::Cell;
use std::collections::BTreeMap;

use handfest_anchors::{sign_revocation_with, Ed25519Keypair, SignedMandate, SignedRevocation};
use handfest_core::ast::{ActorDecl, Decimal, KeyId, MandateId, Scalar};
use handfest_core::gate::{
    authorize_profiled_v2, ActionRequest, ProfiledDecisionV2, ProfiledInputs, QuotaSnapshot,
};
use handfest_core::profile::{
    resolve_profiled_chain, ProfileDigest, ProfileFacts, ProfileObservation, ProfileRef,
    ProfileRegistry, Supplied,
};
use handfest_core::receipt::{
    EvidenceBlinding, EvidenceState, ReceiptCursor, ReceiptInput, VerdictV2,
};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::ActorKind;
use handfest_pep::{
    decide_profiled, verify_profiled_mandate_chain, verify_revocations, Clock, FactProvider,
    FactQuery, FactsUnavailable, HostState,
};
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("fixtures/hf202-replay.json");

fn str_of<'a>(value: &'a Value, member: &str) -> &'a str {
    value[member].as_str().unwrap()
}

fn list<'a>(value: &'a Value, member: &str) -> &'a [Value] {
    value[member].as_array().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    std::array::from_fn(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).unwrap())
}

fn optional(value: &Value) -> Option<String> {
    (!value.is_null()).then(|| value.as_str().unwrap().to_string())
}

fn scalar(value: &Value) -> Scalar {
    let (kind, value) = value.as_object().unwrap().iter().next().unwrap();
    match kind.as_str() {
        "str" => Scalar::Str(value.as_str().unwrap().into()),
        "int" => Scalar::Int(value.as_i64().unwrap()),
        "decimal" => Scalar::Decimal(Decimal::parse(value.as_str().unwrap()).unwrap()),
        other => panic!("no fixture holds a {other}"),
    }
}

fn scalar_json(value: &Scalar) -> Value {
    match value {
        Scalar::Str(text) => json!({ "str": text }),
        Scalar::Int(number) => json!({ "int": number }),
        Scalar::Decimal(number) => json!({ "decimal": number.to_string() }),
        other => panic!("no fixture holds {other:?}"),
    }
}

fn supply(facts: &mut ProfileFacts, item: &Value) {
    let field = str_of(item, "field");
    match str_of(item, "state") {
        "unverified" => facts.insert_unverified(field).unwrap(),
        "unknown" => facts.insert_unknown(field).unwrap(),
        state => {
            assert_eq!(state, "observed");
            let observation = ProfileObservation {
                value: scalar(&item["value"]),
                unit: optional(&item["unit"]),
                producer: str_of(item, "producer").into(),
                resource_kind: str_of(item, "resource_kind").into(),
                resource_id: str_of(item, "resource_id").into(),
                observed_at: item["observed_at"].as_i64().unwrap(),
                max_age_seconds: item["max_age_seconds"].as_u64().unwrap(),
                profile: ProfileDigest::parse(str_of(item, "profile")).unwrap(),
            };
            facts.insert_verified(field, observation).unwrap();
        }
    }
}

fn item_json((field, item): (&str, &Supplied)) -> Value {
    match item {
        Supplied::Unverified => json!({ "field": field, "state": "unverified" }),
        Supplied::Unknown => json!({ "field": field, "state": "unknown" }),
        Supplied::Observed(seen) => json!({
            "field": field,
            "state": "observed",
            "value": scalar_json(&seen.value),
            "unit": seen.unit,
            "producer": seen.producer,
            "resource_kind": seen.resource_kind,
            "resource_id": seen.resource_id,
            "observed_at": seen.observed_at,
            "max_age_seconds": seen.max_age_seconds,
            "profile": seen.profile.to_string(),
        }),
    }
}

/// Prior usage as recorded. A grant or sum without a record stays absent.
fn usage(recorded: &[Value]) -> QuotaSnapshot {
    let mut usage = QuotaSnapshot::new();
    for row in recorded {
        let id = MandateId::parse(str_of(row, "mandate")).unwrap();
        if let Some(calls) = row["calls"].as_u64() {
            usage.set_calls(id, calls);
        }
        for sum in list(row, "sums") {
            let amount = Decimal::parse(str_of(sum, "amount")).unwrap();
            usage.set_sum(id, str_of(sum, "unit"), str_of(sum, "field"), amount);
        }
    }
    usage
}

/// Reproduces one recorded decision from its record alone: no clock, source or network.
fn replay(case: &Value) -> ProfiledDecisionV2 {
    let parse = |value: &Value| -> SignedMandate { serde_json::from_value(value.clone()).unwrap() };
    let signed: Vec<_> = list(case, "mandates").iter().map(parse).collect();
    let chain = verify_profiled_mandate_chain(&signed).unwrap();
    let parse =
        |value: &Value| -> SignedRevocation { serde_json::from_value(value.clone()).unwrap() };
    let revocations: Vec<_> = list(case, "revocations").iter().map(parse).collect();
    let revocations = verify_revocations(&revocations).unwrap();
    let definition = str_of(case, "definition");
    let digest = ProfileDigest::sha256(definition.as_bytes());
    let profile = ProfileRef::new(str_of(case, "profile_id"), digest).unwrap();
    let registry = ProfileRegistry::build(&[(profile, definition.as_bytes())]).unwrap();
    let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
    let request = &case["request"];
    let request = ActionRequest {
        actor_key: KeyId::parse(str_of(request, "actor_key")).unwrap(),
        action: str_of(request, "action").into(),
        resource_kind: str_of(request, "resource_kind").into(),
        resource_id: str_of(request, "resource_id").into(),
    };
    let mut facts = ProfileFacts::new();
    for item in list(case, "items") {
        supply(&mut facts, item);
    }
    let prev = optional(&case["prev_receipt_hash"]);
    let inputs = ProfiledInputs {
        request: &request,
        facts: &facts,
        usage: &usage(list(case, "usage")),
        revocations: &revocations,
        prev_receipt_hash: prev.map(|hash| MandateId::parse(&hash).unwrap()),
        blinding: EvidenceBlinding::new(unhex(str_of(case, "blinding"))),
        now: case["now"].as_i64().unwrap(),
    };
    authorize_profiled_v2(&resolved, &inputs)
}

fn evidence(decision: &ProfiledDecisionV2) -> String {
    let EvidenceState::Evaluated(digest) = decision.receipt.evidence() else {
        panic!("a profiled decision is always evaluated");
    };
    digest.to_string()
}

fn code(decision: &ProfiledDecisionV2) -> Option<u8> {
    match decision.receipt.verdict() {
        VerdictV2::Permit => None,
        VerdictV2::Deny(code) => Some(code.as_u8()),
    }
}

#[test]
fn recorded_inputs_reproduce_the_frozen_receipts_and_digests() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let mut cursor = ReceiptCursor::new();
    let mut codes = Vec::new();
    for case in fixture.as_array().unwrap() {
        let name = str_of(case, "name");
        let decision = replay(case);
        let frame = decision.receipt.encode();
        assert_eq!(hex(&frame), str_of(case, "frame"), "{name}");
        assert_eq!(evidence(&decision), str_of(case, "evidence"), "{name}");
        // The recorded receipts form one chain.
        cursor.append(ReceiptInput::V2(&frame)).unwrap();
        codes.push((name.to_string(), code(&decision)));
    }
    let expected = [
        ("permit", None),
        ("fact denial", Some(47)),
        ("revocation denial", Some(9)),
    ];
    assert_eq!(codes, expected.map(|(name, code)| (name.to_string(), code)));
}

#[test]
fn a_revocation_denial_replays_without_items_and_only_in_the_recorded_order() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let mut case = fixture[2].clone();
    assert!(list(&case, "items").is_empty());
    let [first, second] = list(&case, "revocations") else {
        panic!("two proofs of one revocation");
    };
    assert_eq!(first["canonical_words"], second["canonical_words"]);
    assert_ne!(first["valid_from"], second["valid_from"]);
    case["revocations"].as_array_mut().unwrap().reverse();
    let reversed = replay(&case);
    assert_eq!(code(&reversed), Some(9));
    assert_ne!(evidence(&reversed), str_of(&case, "evidence"));
}

/// The definition of the recorded decisions. `m.size` may come from two sources.
const DEFINITION: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "ops.v1",
  "actions": {
    "mail.send": { "meaning": "Send one message", "resource_kinds": ["mailbox"] }
  },
  "resources": {
    "mailbox": { "meaning": "One mailbox", "id_scope": "org/*" }
  },
  "facts": {
    "m.cost": { "meaning": "Charged amount", "type": "decimal", "unit": "USD", "producers": ["bank"] },
    "m.name": { "meaning": "Recipient name", "type": "str", "unit": null, "producers": ["gateway"] },
    "m.size": { "meaning": "Encoded size", "type": "int", "unit": "bytes", "producers": ["gateway", "meter"], "max_age_seconds": 300 }
  }
}
"#;
const TERMS: &str = "ALLOW mail.send\nON mailbox \"org/a\"\nWHERE m.name PREFIX \"ab\"\n  AND m.size <= 64\nLIMIT 5 calls\n  AND 9.0 USD sum(m.cost)";

fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

/// A root grant and its child, by the disposable keys 1 and 2 to the actor with key 3.
fn grants(profile: &ProfileRef) -> Vec<SignedMandate> {
    let mut link = String::new();
    let mut signed = Vec::new();
    for seed in [1, 2] {
        let text = format!(
            "HANDFEST v1\nPROFILE {profile}\n{link}FROM org \"A\" (key: {})\nTO org \"B\" (key: {})\nDELEGATION max {} hops\n{TERMS}\n",
            key(seed).key_id(),
            key(seed + 1).key_id(),
            5 - seed,
        );
        link = format!("PARENT {}\n", MandateId::sha256(text.as_bytes()));
        let grant = key(seed).sign_mandate(&text, "local-ed25519", 1_000, 9_000);
        signed.push(grant.unwrap());
    }
    signed
}

/// One revocation of the root grant from 4000, with a proof whose window starts at `from`.
fn revocation(root: &SignedMandate, from: i64) -> SignedRevocation {
    let issuer = key(1);
    let by = ActorDecl::new(ActorKind::Org, "A", issuer.key_id(), BTreeMap::new()).unwrap();
    let root = MandateId::sha256(root.canonical_words.as_bytes());
    let ast = RevocationAst::new(by, RevocationTarget::Mandate(root), 4_000, None).unwrap();
    let words = render_canonical_revocation(&ast);
    sign_revocation_with(&issuer, &words, "local-ed25519", from, 9_000).unwrap()
}

/// A server that keeps what its decisions read.
struct Recorder {
    now: Cell<i64>,
    sizes: Vec<(&'static str, i64)>,
}

impl Clock for Recorder {
    fn now_unix(&self) -> i64 {
        self.now.get()
    }
}

struct Records<'a>(&'a Recorder);

impl FactProvider for Records<'_> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        let host = self.0;
        // The lookup takes a second.
        host.now.set(host.now.get() + 1);
        let mut facts = ProfileFacts::new();
        let cost = Scalar::Decimal(Decimal::parse("1.25").unwrap());
        let mut rows = vec![
            ("m.cost", cost, Some("USD"), "bank"),
            ("m.name", Scalar::Str("abel".into()), None, "gateway"),
        ];
        for (producer, size) in &host.sizes {
            rows.push(("m.size", Scalar::Int(*size), Some("bytes"), producer));
        }
        for (field, value, unit, producer) in rows {
            let observation = ProfileObservation {
                value,
                unit: unit.map(str::to_string),
                producer: producer.into(),
                resource_kind: query.request.resource_kind.clone(),
                resource_id: query.request.resource_id.clone(),
                observed_at: host.now.get(),
                max_age_seconds: 60,
                profile: query.profile.digest(),
            };
            facts.insert_verified(field, observation).unwrap();
        }
        Ok(facts)
    }
}

/// Everything the recorded decisions were made from.
fn recording() -> Value {
    let digest = ProfileDigest::sha256(DEFINITION.as_bytes());
    let profile = ProfileRef::new("ops.v1", digest).unwrap();
    let bytes = [(profile.clone(), DEFINITION.as_bytes())];
    let registry = ProfileRegistry::build(&bytes).unwrap();
    let signed = grants(&profile);
    let chain = verify_profiled_mandate_chain(&signed).unwrap();
    let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
    let request = ActionRequest {
        actor_key: key(3).key_id(),
        action: "mail.send".into(),
        resource_kind: "mailbox".into(),
        resource_id: "org/a".into(),
    };
    // The child has a history. The root has none, and that stays visible.
    let sums = json!([{ "unit": "USD", "field": "m.cost", "amount": "7.5" }]);
    let child = resolved.chain_ids()[1].to_string();
    let used = json!([{ "mandate": child, "calls": 2, "sums": sums }]);
    let proofs = vec![revocation(&signed[0], 1_500), revocation(&signed[0], 1_400)];
    let mut prev = None;
    let mut cases = Vec::new();
    for (name, now, sizes, revoked) in [
        (
            "permit",
            5_000,
            vec![("meter", 32), ("gateway", 32)],
            vec![],
        ),
        (
            "fact denial",
            5_100,
            vec![("meter", 33), ("gateway", 32)],
            vec![],
        ),
        ("revocation denial", 5_200, vec![("meter", 32)], proofs),
    ] {
        let blinding = MandateId::sha256(name.as_bytes()).0;
        let host = Recorder {
            now: Cell::new(now),
            sizes,
        };
        let state = HostState {
            usage: &usage(used.as_array().unwrap()),
            revocations: &verify_revocations(&revoked).unwrap(),
            prev_receipt_hash: prev,
            blinding: EvidenceBlinding::new(blinding),
        };
        let made = decide_profiled(&resolved, &request, &mut Records(&host), &host, state);
        let receipt = &made.decision.receipt;
        cases.push(json!({
            "name": name,
            "profile_id": "ops.v1",
            "definition": DEFINITION,
            "mandates": signed,
            "request": {
                "actor_key": request.actor_key.to_string(),
                "action": request.action,
                "resource_kind": request.resource_kind,
                "resource_id": request.resource_id,
            },
            "items": made.facts.iter().map(item_json).collect::<Vec<_>>(),
            "revocations": revoked,
            "usage": used,
            "now": receipt.timestamp(),
            "prev_receipt_hash": prev.map(|hash| hash.to_string()),
            "blinding": hex(&blinding),
            "evidence": evidence(&made.decision),
            "frame": hex(&receipt.encode()),
        }));
        prev = Some(receipt.receipt_hash());
    }
    Value::Array(cases)
}

/// Shows that what the call returns, with the host's own inputs, is a complete record.
#[test]
fn the_fixture_is_the_recording_of_three_embedding_calls() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(recording(), fixture);
}

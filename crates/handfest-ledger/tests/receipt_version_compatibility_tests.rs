#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::collections::BTreeMap;
use std::path::Path;

use handfest_core::ast::{
    parse_rfc3339_utc, Decimal, HandfestAst, KeyId, MandateId, Quota, Scalar,
};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    authorize, authorize_v2, authorize_v2_with_revocations, build_denial_receipt,
    build_denial_receipt_v2, ActionRequest, DecisionReceipt, QuotaSnapshot, RevocationSnapshot,
    VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
};
use handfest_core::receipt::{
    verify_receipt_chain, ChargeKnowledge, EvidenceDigest, EvidenceKnowledge, EvidenceState,
    MandateChargeGroup, ReceiptCursor, ReceiptError, ReceiptInput, ReceiptResource, ReceiptV2,
    ReceiptVersion, RefusalCode, VerdictV2, VerifiedReceipt, VerifiedVerdict,
};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::SqliteLedger;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use common::copy_fixture;

const FIXTURE_JSON: &str = include_str!("fixtures/hf109_v1_receipts.json");
const V2_REFERENCE_TXT: &str = include_str!("fixtures/hf109_v2_reference.txt");
const EXPECTED_REFERENCE_CASES: [&str; 13] = [
    "cursor_empty_id_v1_successor",
    "cursor_v1_wrong_link_permit",
    "cursor_v2_genesis_permit",
    "cursor_v2_second_wrong_link",
    "cursor_v2_successor_1",
    "cursor_v2_successor_2",
    "mixed_asymmetric_permit",
    "mixed_asymmetric_permit_genesis",
    "mixed_evaluated_denial",
    "mixed_evaluated_denial_genesis",
    "mixed_evaluated_denial_wrong_link",
    "mixed_pre_gate_denial",
    "mixed_pre_gate_denial_genesis",
];

fn load_fixture() -> Value {
    serde_json::from_str(FIXTURE_JSON).expect("valid T001 JSON fixture")
}

fn make_verified_mandate(proof: VerifiedAnchorProof, ast: HandfestAst) -> VerifiedMandate {
    VerifiedMandate::legacy(ast, proof)
}

fn decode_lower_hex_strict(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() < 64 || !hex.len().is_multiple_of(2) {
        return Err("hex length must be even and >= 64".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err("non-lowercase-hex byte".to_string()),
        };
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

fn parse_v2_reference_frames(
    src: &str,
    expected_names: &[&str],
) -> Result<BTreeMap<String, (Vec<u8>, MandateId)>, String> {
    if !src.ends_with('\n') || src.contains('\r') {
        return Err("fixture must end with LF and contain no CR".into());
    }
    if src.ends_with("\n\n") || src.starts_with('\n') || src.contains("\n\n") {
        return Err("blank line in fixture".into());
    }
    let mut map = BTreeMap::new();
    let mut prev_name: Option<&str> = None;
    for line in src.split('\n') {
        if line.is_empty() {
            continue;
        }
        let Some((name, hex)) = line.split_once(' ') else {
            return Err("row missing single space separator".into());
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err("invalid case name".into());
        }
        if hex.contains(' ') {
            return Err("extra space in row".into());
        }
        if let Some(prev) = prev_name {
            if name == prev {
                return Err(format!("duplicate case name: {name}"));
            }
            if name < prev {
                return Err(format!("unsorted case name: {name}"));
            }
        }
        prev_name = Some(name);
        let bytes = decode_lower_hex_strict(hex)?;
        let trailer: [u8; 32] = bytes[bytes.len() - 32..].try_into().unwrap();
        if map
            .insert(name.to_string(), (bytes, MandateId(trailer)))
            .is_some()
        {
            return Err(format!("duplicate case name: {name}"));
        }
    }
    for &name in expected_names {
        if !map.contains_key(name) {
            return Err(format!("missing expected case: {name}"));
        }
    }
    if map.len() != expected_names.len() {
        return Err("extra unexpected case in fixture".into());
    }
    Ok(map)
}

type V2References = BTreeMap<String, (Vec<u8>, MandateId)>;

fn load_v2_references() -> V2References {
    parse_v2_reference_frames(V2_REFERENCE_TXT, &EXPECTED_REFERENCE_CASES)
        .expect("valid golden hf109_v2_reference.txt")
}

const V1_TIP: &str = "4e453393f45c021a881cb260ea49de66cebb7134e82ab513ac943988eed4b070";
const V1_EMPTY_ID_TIP: &str = "ef98307bd69483ce71ec8ef73752ded20f952956f69c2bcf675c7ef636f1d157";
const V2_SUCCESSOR_1_TIP: &str = "072ddc678b26589891acada43c5e9a31eab48ee3acaccbf7ad12a80408735499";
const HOP_ROOT: &str = "4837519dd3106b2cfdf02345370bc3d776c15b436afdbfbd26a7e1e72a6c3515";
const FEE_CHILD: &str = "31f942f19d8b45f43717d2ad2237242eda3b9514ff39e8390694e14ea8943ffb";
const PRIOR_CHILD: &str = "bc6570fa06b6e392ceca38b3437104bf4678b1492fd933f11bbfbb2fde09de59";
const PERMIT_DIGEST: &str = "79c9fc598dc699eb3bd3ccb00f165b2f99d9d8bed6dfe2a0152bea5efb980902";
const DENIAL_DIGEST: &str = "7d288e4a2f0bd432f1cad5b52a23b0feeea72f51406bd3668f2a1fa5e3d94d27";

fn id(hex: &str) -> MandateId {
    MandateId(decode_lower_hex_strict(hex).unwrap().try_into().unwrap())
}

/// One charge group with exactly one call and its (unit, field, amount) sums.
type LiteralGroup = (
    MandateId,
    &'static [(&'static str, &'static str, &'static str)],
);

/// The literal values of one golden v2 record, as every reader must report them.
struct GoldenFields {
    prev: Option<MandateId>,
    chain_ids: Vec<MandateId>,
    actor: (&'static str, &'static str),
    action: &'static str,
    resource: (&'static str, &'static str),
    timestamp: i64,
    verdict: VerdictV2,
    groups: Vec<LiteralGroup>,
    evidence: EvidenceState,
}

impl GoldenFields {
    fn synthetic_permit(prev: Option<MandateId>, group: LiteralGroup, timestamp: i64) -> Self {
        Self {
            prev,
            chain_ids: vec![group.0],
            actor: ("ed25519", "fixture"),
            action: "repo.read",
            resource: ("repo", "sample"),
            timestamp,
            verdict: VerdictV2::Permit,
            groups: vec![group],
            evidence: EvidenceState::Evaluated(EvidenceDigest([0x33; 32])),
        }
    }

    fn pre_gate(prev: Option<MandateId>, chain_ids: Vec<MandateId>, timestamp: i64) -> Self {
        Self {
            prev,
            chain_ids,
            actor: ("ed25519", "fixture"),
            action: "repo.read",
            resource: ("repo", "sample"),
            timestamp,
            verdict: VerdictV2::Deny(RefusalCode::PreGate),
            groups: vec![],
            evidence: EvidenceState::NotEvaluated,
        }
    }

    fn two_hop_permit(prev: Option<MandateId>) -> Self {
        Self {
            prev,
            chain_ids: vec![id(HOP_ROOT), id(FEE_CHILD)],
            actor: ("ed25519", "3333cccc"),
            action: "payment.transfer",
            resource: ("account", "acct-1"),
            timestamp: 1_795_543_290,
            verdict: VerdictV2::Permit,
            groups: vec![
                (
                    id(FEE_CHILD),
                    &[
                        ("EUR", "resource.fee", "1.5"),
                        ("USD", "resource.amount", "2.0"),
                    ],
                ),
                (id(HOP_ROOT), &[("USD", "resource.amount", "2.0")]),
            ],
            evidence: EvidenceState::Evaluated(EvidenceDigest(id(PERMIT_DIGEST).0)),
        }
    }

    fn two_hop_denial(prev: Option<MandateId>) -> Self {
        Self {
            chain_ids: vec![id(HOP_ROOT), id(PRIOR_CHILD)],
            verdict: VerdictV2::Deny(RefusalCode::SumQuotaExceeded),
            groups: vec![],
            evidence: EvidenceState::Evaluated(EvidenceDigest(id(DENIAL_DIGEST).0)),
            ..Self::two_hop_permit(prev)
        }
    }

    fn of(case: &str) -> Self {
        const NOW: i64 = 1_800_000_000;
        let (id11, id22) = (MandateId([0x11; 32]), MandateId([0x22; 32]));
        let filled = |byte| Some(MandateId([byte; 32]));
        let v1_tip = Some(id(V1_TIP));
        match case {
            "cursor_empty_id_v1_successor" => {
                Self::synthetic_permit(Some(id(V1_EMPTY_ID_TIP)), (id11, &[]), NOW + 10)
            }
            "cursor_v1_wrong_link_permit" => Self::synthetic_permit(filled(0x99), (id11, &[]), NOW),
            "cursor_v2_genesis_permit" => Self::synthetic_permit(None, (id11, &[]), NOW),
            "cursor_v2_second_wrong_link" => Self::pre_gate(filled(0xAA), vec![id11], NOW + 5),
            "cursor_v2_successor_1" => {
                let sums = &[("USD", "resource.amount", "1.0")];
                Self::synthetic_permit(v1_tip, (id11, sums), NOW)
            }
            "cursor_v2_successor_2" => {
                Self::pre_gate(Some(id(V2_SUCCESSOR_1_TIP)), vec![id11], NOW + 5)
            }
            "mixed_asymmetric_permit" => Self::two_hop_permit(v1_tip),
            "mixed_asymmetric_permit_genesis" => Self::two_hop_permit(None),
            "mixed_evaluated_denial" => Self::two_hop_denial(v1_tip),
            "mixed_evaluated_denial_genesis" => Self::two_hop_denial(None),
            "mixed_evaluated_denial_wrong_link" => Self::two_hop_denial(filled(0xDD)),
            "mixed_pre_gate_denial" => Self::pre_gate(v1_tip, vec![id22, id11], NOW),
            "mixed_pre_gate_denial_genesis" => Self::pre_gate(None, vec![id22, id11], NOW),
            other => panic!("no literal fields for {other}"),
        }
    }

    fn check_charges(&self, charges: &[MandateChargeGroup]) {
        assert_eq!(charges.len(), self.groups.len());
        for (group, (mandate, sums)) in charges.iter().zip(&self.groups) {
            assert_eq!((group.mandate_id(), group.calls()), (*mandate, 1));
            let read: Vec<_> = group
                .sums()
                .iter()
                .map(|s| (s.unit(), s.field(), s.amount()))
                .collect();
            let literal: Vec<_> = sums
                .iter()
                .map(|(unit, field, text)| (*unit, *field, Decimal::parse(text).unwrap()))
                .collect();
            assert_eq!(read, literal);
        }
    }

    /// Reads each public accessor of a produced or decoded receipt.
    fn check_receipt(&self, receipt: &ReceiptV2, tip: MandateId) {
        assert_eq!(receipt.prev_receipt_hash(), self.prev);
        assert_eq!(receipt.receipt_hash(), tip);
        assert_eq!(receipt.chain_ids(), self.chain_ids);
        let actor = receipt.actor_key();
        assert_eq!((actor.scheme(), actor.value()), self.actor);
        assert_eq!(receipt.action(), self.action);
        assert_eq!(
            (receipt.resource_kind(), receipt.resource_id()),
            self.resource
        );
        assert_eq!(receipt.timestamp(), self.timestamp);
        assert_eq!(receipt.verdict(), self.verdict);
        assert_eq!(receipt.evidence(), self.evidence);
        self.check_charges(receipt.charges());
    }

    /// Reads each public accessor of a cursor-verified view, then the receipt behind it.
    fn check_view(&self, view: &VerifiedReceipt, tip: MandateId) {
        assert_eq!(view.version(), ReceiptVersion::V2);
        assert_eq!(view.prev_receipt_hash(), self.prev);
        assert_eq!(view.receipt_hash(), tip);
        assert_eq!(view.chain_ids(), self.chain_ids);
        let actor = view.actor_key();
        assert_eq!((actor.scheme(), actor.value()), self.actor);
        assert_eq!(view.action(), self.action);
        let (kind, id) = self.resource;
        assert_eq!(view.resource(), ReceiptResource::Structured { kind, id });
        assert_eq!(view.timestamp(), self.timestamp);
        assert_eq!(view.verdict(), VerifiedVerdict::V2(self.verdict));
        let evidence = match self.evidence {
            EvidenceState::NotEvaluated => EvidenceKnowledge::NotEvaluated,
            EvidenceState::Evaluated(digest) => EvidenceKnowledge::Evaluated(digest),
        };
        assert_eq!(view.evidence(), evidence);
        let ChargeKnowledge::Known(charges) = view.charges() else {
            panic!("v2 charges must be known");
        };
        self.check_charges(charges);
        assert_eq!(view.as_v1(), None);
        self.check_receipt(view.as_v2().unwrap(), tip);
    }
}

/// Compares a receipt returned by a public producer with its golden frame and literal fields.
fn assert_produced(refs: &V2References, case: &str, receipt: &ReceiptV2) {
    let (frame, tip) = &refs[case];
    assert_eq!(
        (receipt.encode().as_slice(), receipt.receipt_hash()),
        (frame.as_slice(), *tip)
    );
    GoldenFields::of(case).check_receipt(receipt, *tip);
}

/// Appends the golden frame of `case`, reads the whole verified view and checks the new tip.
fn accept_v2(cursor: &mut ReceiptCursor, refs: &V2References, case: &str) {
    let (frame, tip) = &refs[case];
    let view = cursor.append(ReceiptInput::V2(frame)).unwrap();
    GoldenFields::of(case).check_view(&view, *tip);
    assert_eq!(cursor.last_version(), Some(ReceiptVersion::V2));
    cursor.verify_tip(Some(*tip)).unwrap();
}

fn projection_to_json(r: &DecisionReceipt) -> Value {
    let (verdict, deny_reason) = match &r.verdict {
        Verdict::Permit => ("Permit", Value::Null),
        Verdict::Deny { reason } => ("Deny", json!(reason)),
    };
    json!({
        "chain_ids": r.chain_ids.iter().map(|id| id.to_string()).collect::<Vec<_>>(),
        "actor_key": r.actor_key.to_string(),
        "actor_scheme": r.actor_key.scheme(),
        "actor_value": r.actor_key.value(),
        "action": r.action,
        "resource": r.resource,
        "timestamp": r.timestamp,
        "verdict": verdict,
        "deny_reason": deny_reason,
        "receipt_hash": r.receipt_hash.to_string(),
        "prev_receipt_hash": r.prev_receipt_hash.map(|h| h.to_string()),
    })
}

type DbDump = (Vec<Value>, Vec<Value>, Vec<Value>);

fn dump_db(path: &Path) -> DbDump {
    let conn = Connection::open(path).expect("open sqlite");
    let mut s1 = conn
        .prepare(
            "SELECT seq, prev_receipt_hash, receipt_hash, chain_ids_json, actor_key, action, \
             resource_kind, resource_id, timestamp, verdict, deny_reason \
             FROM receipts ORDER BY seq ASC",
        )
        .unwrap();
    let receipts = s1
        .query_map([], |row| {
            Ok(json!({
                "seq": row.get::<_, i64>(0)?,
                "prev_receipt_hash": row.get::<_, Option<String>>(1)?,
                "receipt_hash": row.get::<_, String>(2)?,
                "chain_ids_json": row.get::<_, String>(3)?,
                "actor_key": row.get::<_, String>(4)?,
                "action": row.get::<_, String>(5)?,
                "resource_kind": row.get::<_, String>(6)?,
                "resource_id": row.get::<_, String>(7)?,
                "timestamp": row.get::<_, i64>(8)?,
                "verdict": row.get::<_, String>(9)?,
                "deny_reason": row.get::<_, Option<String>>(10)?,
            }))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    let mut s2 = conn
        .prepare("SELECT mandate_id, calls FROM quota_calls ORDER BY mandate_id ASC")
        .unwrap();
    let calls = s2
        .query_map([], |row| {
            Ok(json!({
                "mandate_id": row.get::<_, String>(0)?,
                "calls": row.get::<_, i64>(1)?,
            }))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    let mut s3 = conn
        .prepare(
            "SELECT mandate_id, unit, field, total FROM quota_sums \
             ORDER BY mandate_id ASC, unit ASC, field ASC",
        )
        .unwrap();
    let sums = s3
        .query_map([], |row| {
            Ok(json!({
                "mandate_id": row.get::<_, String>(0)?,
                "unit": row.get::<_, String>(1)?,
                "field": row.get::<_, String>(2)?,
                "total": row.get::<_, String>(3)?,
            }))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    (receipts, calls, sums)
}

fn seed_checkpoint(path: &Path, checkpoint: &Value) {
    // Seed the frozen rows verbatim into a ledger that a v1 writer created.
    copy_fixture("v1_empty.sqlite", path.to_path_buf());
    let conn = Connection::open(path).expect("open sqlite for seed");
    for row in checkpoint["receipt_rows"].as_array().unwrap() {
        conn.execute(
            "INSERT INTO receipts (seq, prev_receipt_hash, receipt_hash, chain_ids_json, \
             actor_key, action, resource_kind, resource_id, timestamp, verdict, deny_reason) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                row["seq"].as_i64().unwrap(),
                row["prev_receipt_hash"].as_str(),
                row["receipt_hash"].as_str().unwrap(),
                row["chain_ids_json"].as_str().unwrap(),
                row["actor_key"].as_str().unwrap(),
                row["action"].as_str().unwrap(),
                row["resource_kind"].as_str().unwrap(),
                row["resource_id"].as_str().unwrap(),
                row["timestamp"].as_i64().unwrap(),
                row["verdict"].as_str().unwrap(),
                row["deny_reason"].as_str(),
            ],
        )
        .unwrap();
    }
    for row in checkpoint["quota_calls"].as_array().unwrap() {
        conn.execute(
            "INSERT INTO quota_calls (mandate_id, calls) VALUES (?1, ?2)",
            params![
                row["mandate_id"].as_str().unwrap(),
                row["calls"].as_i64().unwrap()
            ],
        )
        .unwrap();
    }
    for row in checkpoint["quota_sums"].as_array().unwrap() {
        conn.execute(
            "INSERT INTO quota_sums (mandate_id, unit, field, total) VALUES (?1, ?2, ?3, ?4)",
            params![
                row["mandate_id"].as_str().unwrap(),
                row["unit"].as_str().unwrap(),
                row["field"].as_str().unwrap(),
                row["total"].as_str().unwrap(),
            ],
        )
        .unwrap();
    }
}

/// The v1 receipts of a ledger, whose reasons are the recorded ones.
fn v1_receipts(ledger: &SqliteLedger) -> Vec<DecisionReceipt> {
    let decisions = ledger.list_receipts().unwrap();
    decisions
        .iter()
        .map(|decision| {
            let receipt = decision.receipt().as_v1().expect("a v1 record").clone();
            let reason = match &receipt.verdict {
                Verdict::Permit => None,
                Verdict::Deny { reason } => Some(reason.as_str()),
            };
            assert_eq!(decision.reason(), reason);
            receipt
        })
        .collect()
}

fn parse_facts(obj: &Value) -> VerifiedFacts {
    let mut facts = VerifiedFacts::new();
    for (k, entry) in obj.as_object().unwrap() {
        let val = match entry["type"].as_str().unwrap() {
            "Str" => Scalar::Str(entry["value"].as_str().unwrap().to_string()),
            "Decimal" => Scalar::Decimal(Decimal::parse(entry["value"].as_str().unwrap()).unwrap()),
            other => panic!("unexpected fact type {other}"),
        };
        facts.insert(k.clone(), val);
    }
    facts
}

fn parse_request(obj: &Value) -> ActionRequest {
    ActionRequest {
        actor_key: KeyId::parse(obj["actor_key"].as_str().unwrap()).unwrap(),
        action: obj["action"].as_str().unwrap().to_string(),
        resource_kind: obj["resource_kind"].as_str().unwrap().to_string(),
        resource_id: obj["resource_id"].as_str().unwrap().to_string(),
    }
}

fn assert_v1_view_matches_projection(view: &VerifiedReceipt, expected: &Value) {
    assert_eq!(view.version(), ReceiptVersion::V1);
    let exp_chain: Vec<MandateId> = expected["chain_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| MandateId::parse(s.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(view.chain_ids(), exp_chain.as_slice());
    assert_eq!(
        view.actor_key().scheme(),
        expected["actor_scheme"].as_str().unwrap()
    );
    assert_eq!(
        view.actor_key().value(),
        expected["actor_value"].as_str().unwrap()
    );
    assert_eq!(view.action(), expected["action"].as_str().unwrap());
    assert_eq!(
        view.resource(),
        ReceiptResource::LegacyRendered(expected["resource"].as_str().unwrap())
    );
    assert_eq!(view.timestamp(), expected["timestamp"].as_i64().unwrap());
    let exp_verdict = match expected["verdict"].as_str().unwrap() {
        "Permit" => Verdict::Permit,
        "Deny" => Verdict::Deny {
            reason: expected["deny_reason"].as_str().unwrap().to_string(),
        },
        other => panic!("unexpected verdict {other}"),
    };
    assert_eq!(view.verdict(), VerifiedVerdict::V1(&exp_verdict));
    assert_eq!(
        view.prev_receipt_hash(),
        expected["prev_receipt_hash"]
            .as_str()
            .map(|s| MandateId::parse(s).unwrap())
    );
    assert_eq!(
        view.receipt_hash(),
        MandateId::parse(expected["receipt_hash"].as_str().unwrap()).unwrap()
    );
    assert_eq!(view.charges(), ChargeKnowledge::Unavailable);
    assert_eq!(view.evidence(), EvidenceKnowledge::Unavailable);
    assert_eq!(
        view.as_v1().map(projection_to_json).as_ref(),
        Some(expected)
    );
    assert_eq!(view.as_v2(), None);
}

fn asymmetric_two_hop_fixture() -> (
    Vec<VerifiedMandate>,
    MandateId,
    MandateId,
    ActionRequest,
    VerifiedFacts,
    i64,
) {
    let root_base = parse_mandate(concat!(
        "HANDFEST v1\n",
        "FROM human \"alice\" (key: ed25519:1111aaaa)\n",
        "TO org \"ops\" (key: ed25519:2222bbbb)\n",
        "DELEGATION max 1 hop\n",
        "ALLOW payment.transfer\n",
        "ON account \"*\"\n",
        "LIMIT 10.0 USD sum(resource.amount)\n",
    ))
    .unwrap();
    let root_id = root_base.mandate_id();
    let child_base = parse_mandate(&format!(
        concat!(
            "HANDFEST v1\n",
            "PARENT {root_id}\n",
            "FROM org \"ops\" (key: ed25519:2222bbbb)\n",
            "TO agent \"bot\" (key: ed25519:3333cccc)\n",
            "DELEGATION max 0 hops\n",
            "ALLOW payment.transfer\n",
            "ON account \"acct-1\"\n",
            "LIMIT 5.0 USD sum(resource.amount)\n",
            "  AND 3.0 EUR sum(resource.fee)\n",
        ),
        root_id = root_id
    ))
    .unwrap();
    let child_id = child_base.mandate_id();
    let proof_for = |ast: &HandfestAst| VerifiedAnchorProof {
        anchor_id: "test-anchor".into(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: parse_rfc3339_utc("2026-11-24T17:00:00Z").unwrap(),
        valid_until: parse_rfc3339_utc("2026-11-25T02:00:00Z").unwrap(),
    };
    let chain = vec![
        make_verified_mandate(proof_for(&root_base), root_base),
        make_verified_mandate(proof_for(&child_base), child_base),
    ];
    let req = ActionRequest {
        actor_key: KeyId::parse("ed25519:3333cccc").unwrap(),
        action: "payment.transfer".into(),
        resource_kind: "account".into(),
        resource_id: "acct-1".into(),
    };
    let facts = VerifiedFacts::new()
        .with(
            "resource.amount",
            Scalar::Decimal(Decimal::parse("2.0").unwrap()),
        )
        .with(
            "resource.fee",
            Scalar::Decimal(Decimal::parse("1.5").unwrap()),
        );
    let now = parse_rfc3339_utc("2026-11-24T18:01:30Z").unwrap();
    (chain, root_id, child_id, req, facts, now)
}

#[test]
fn t017_current_v1_emission_matches_prepared_revision_checkpoints() {
    let fixture = load_fixture();
    assert_eq!(
        fixture["prepared_revision"].as_str().unwrap(),
        "85632cb3385dc49ca00e29d2e60a67e60c049edf"
    );

    // 1. Mixed-quota permit + chained denial on a completely empty fresh DB.
    let inputs = &fixture["mixed_quota_history"]["inputs"];
    let ast = parse_mandate(inputs["mandate_cnl"].as_str().unwrap()).unwrap();
    assert_eq!(
        ast.mandate_id().to_string(),
        inputs["mandate_id"].as_str().unwrap()
    );
    let proof_obj = &inputs["proof"];
    let proof = VerifiedAnchorProof {
        anchor_id: proof_obj["anchor_id"].as_str().unwrap().to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: KeyId::parse(proof_obj["signer_key"].as_str().unwrap()).unwrap(),
        actor_kind: ActorKind::Human,
        valid_from: proof_obj["valid_from"].as_i64().unwrap(),
        valid_until: proof_obj["valid_until"].as_i64().unwrap(),
    };
    let chain = vec![make_verified_mandate(proof, ast)];
    let req = parse_request(&inputs["request"]);

    // No ledger writer emits v1 receipts any more, so the core producer is compared with them.
    let mut usage = QuotaSnapshot::new();
    let mut previous = None;
    for (step, checkpoint) in [
        ("step1_permit", "after_step1"),
        ("step2_denial", "after_step2"),
    ] {
        let input = &inputs[step];
        let (verdict, receipt) = authorize(
            &chain,
            &req,
            &parse_facts(&input["facts"]),
            &usage,
            input["timestamp"].as_i64().unwrap(),
            previous,
        );
        assert_eq!(verdict == Verdict::Permit, step == "step1_permit");
        assert!(receipt.verify_hash());
        let checkpoint = &fixture["mixed_quota_history"]["checkpoints"][checkpoint];
        assert_eq!(
            projection_to_json(&receipt),
            checkpoint["returned_projection"]
        );
        assert_seeded_projections(checkpoint);
        usage = usage_after(checkpoint);
        previous = Some(receipt.receipt_hash);
    }
}

/// Seeds a frozen checkpoint and reads the same projections and rows back.
fn assert_seeded_projections(checkpoint: &Value) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seeded.db");
    seed_checkpoint(&path, checkpoint);
    let rows = v1_receipts(&SqliteLedger::open_read_only(&path).unwrap());
    let projections: Vec<Value> = rows.iter().map(projection_to_json).collect();
    assert_eq!(
        projections,
        *checkpoint["audited_projections"].as_array().unwrap()
    );
    let (receipts, calls, sums) = dump_db(&path);
    assert_eq!(Value::Array(receipts), checkpoint["receipt_rows"]);
    assert_eq!(Value::Array(calls), checkpoint["quota_calls"]);
    assert_eq!(Value::Array(sums), checkpoint["quota_sums"]);
}

fn usage_after(checkpoint: &Value) -> QuotaSnapshot {
    let mut usage = QuotaSnapshot::new();
    let id = |row: &Value| MandateId::parse(row["mandate_id"].as_str().unwrap()).unwrap();
    for row in checkpoint["quota_calls"].as_array().unwrap() {
        usage.set_calls(id(row), row["calls"].as_u64().unwrap());
    }
    for row in checkpoint["quota_sums"].as_array().unwrap() {
        usage.set_sum(
            id(row),
            row["unit"].as_str().unwrap(),
            row["field"].as_str().unwrap(),
            Decimal::parse(row["total"].as_str().unwrap()).unwrap(),
        );
    }
    usage
}

#[test]
fn t017_current_v1_pregate_emission_matches_prepared_checkpoint() {
    let fixture = load_fixture();
    // 2. Separate empty-ID pre-gate denial.
    let pg_inputs = &fixture["pre_gate_empty_id_history"]["inputs"];
    let pg_cp = &fixture["pre_gate_empty_id_history"]["checkpoint"];
    let request = parse_request(&pg_inputs["request"]);
    let pg_r = build_denial_receipt(
        vec![],
        request.actor_key,
        request.action,
        request.resource_kind,
        request.resource_id,
        pg_inputs["timestamp"].as_i64().unwrap(),
        pg_inputs["reason"].as_str().unwrap().to_string(),
        None,
    )
    .unwrap();
    assert!(pg_r.verify_hash());
    assert_eq!(projection_to_json(&pg_r), pg_cp["returned_projection"]);
    assert_seeded_projections(pg_cp);
}

#[test]
fn t017_v2_reference_fixture_loader_rejects_malformed_missing_extra_and_duplicate_rows() {
    let refs = load_v2_references();
    assert_eq!(refs.len(), EXPECTED_REFERENCE_CASES.len());

    let mut lines: Vec<_> = V2_REFERENCE_TXT.lines().collect();
    let first = lines[0];
    let (name, hex) = first.split_once(' ').unwrap();
    assert_eq!(name, "cursor_empty_id_v1_successor");
    assert_eq!(
        parse_v2_reference_frames(&format!("{first}\n"), &[name]).unwrap()[name],
        refs[name]
    );

    // Mutate one property at a time. Uppercase and odd-length examples keep the
    // newline and minimum width so that each reaches its intended guard.
    let reject = |input: &str, expected: &[&str], error: &str| {
        assert_eq!(
            parse_v2_reference_frames(input, expected).unwrap_err(),
            error
        );
    };
    let single = &[name];
    let ending = "fixture must end with LF and contain no CR";
    reject(first, single, ending);
    reject(&format!("{first}\r\n"), single, ending);
    reject(&format!("{first}\n\n"), single, "blank line in fixture");
    reject(&format!("\n{first}\n"), single, "blank line in fixture");
    reject(
        "no_space_here\n",
        &["no_space_here"],
        "row missing single space separator",
    );
    reject(&format!("{name}  {hex}\n"), single, "extra space in row");
    reject(&format!("{first} extra\n"), single, "extra space in row");
    reject(&format!(" {hex}\n"), single, "invalid case name");
    reject(
        &format!("{} {hex}\n", name.to_uppercase()),
        single,
        "invalid case name",
    );
    reject(
        &format!("{name} {}\n", hex.to_uppercase()),
        single,
        "non-lowercase-hex byte",
    );
    reject(
        &format!("{name} {hex}0\n"),
        single,
        "hex length must be even and >= 64",
    );
    reject(
        &format!("{name} 00\n"),
        single,
        "hex length must be even and >= 64",
    );

    let missing = format!("{}\n", lines[1..].join("\n"));
    reject(
        &missing,
        &EXPECTED_REFERENCE_CASES,
        "missing expected case: cursor_empty_id_v1_successor",
    );
    let extra = format!("{V2_REFERENCE_TXT}zzz_extra {}\n", "00".repeat(32));
    reject(
        &extra,
        &EXPECTED_REFERENCE_CASES,
        "extra unexpected case in fixture",
    );
    reject(
        &format!("{first}\n{V2_REFERENCE_TXT}"),
        &EXPECTED_REFERENCE_CASES,
        "duplicate case name: cursor_empty_id_v1_successor",
    );
    lines.swap(0, 1);
    let unsorted = format!("{}\n", lines.join("\n"));
    reject(
        &unsorted,
        &EXPECTED_REFERENCE_CASES,
        "unsorted case name: cursor_empty_id_v1_successor",
    );
}

#[test]
fn t017_every_v2_reference_row_decodes_to_its_literal_fields() {
    for (case, (frame, tip)) in &load_v2_references() {
        let decoded = ReceiptV2::decode(frame).unwrap();
        GoldenFields::of(case).check_receipt(&decoded, *tip);
        assert_eq!(&decoded.encode(), frame);
    }
}

#[test]
fn t017_frozen_v1_prefix_mixed_cursor_regression_recovery_and_empty_id_denial() {
    let refs = load_v2_references();
    let fixture = load_fixture();
    let cp2 = &fixture["mixed_quota_history"]["checkpoints"]["after_step2"];
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("seeded_v1.db");
    seed_checkpoint(&db_path, cp2);
    let before_dump = dump_db(&db_path);

    let ledger = SqliteLedger::open_read_only(&db_path).unwrap();
    assert_eq!(ledger.verify_integrity().unwrap(), 2);
    let rows = v1_receipts(&ledger);
    assert_eq!(rows.len(), 2);
    let proj_expected = cp2["audited_projections"].as_array().unwrap();
    assert_eq!(projection_to_json(&rows[0]), proj_expected[0]);
    assert_eq!(projection_to_json(&rows[1]), proj_expected[1]);
    let (h1, h2) = (rows[0].receipt_hash, rows[1].receipt_hash);

    let mut bad_r0 = rows[0].clone();
    bad_r0.prev_receipt_hash = Some(MandateId([0xAA; 32]));
    bad_r0.receipt_hash = bad_r0.compute_hash();
    assert!(bad_r0.verify_hash());
    let mut bad_r1 = rows[1].clone();
    bad_r1.prev_receipt_hash = Some(MandateId([0xBB; 32]));
    bad_r1.receipt_hash = bad_r1.compute_hash();
    assert!(bad_r1.verify_hash());

    let (wrong_v2_empty, _) = &refs["cursor_v1_wrong_link_permit"];
    let (v2_genesis, _) = &refs["cursor_v2_genesis_permit"];

    let mut cursor = ReceiptCursor::new();
    assert_eq!(
        cursor.append(ReceiptInput::V2(wrong_v2_empty)),
        Err(ReceiptError::PredecessorMismatch)
    );
    cursor.verify_tip(None).unwrap();
    assert_eq!(
        cursor.append(ReceiptInput::V1(&bad_r0)),
        Err(ReceiptError::PredecessorMismatch)
    );
    cursor.verify_tip(None).unwrap();

    let mut tampered = rows[0].clone();
    tampered.timestamp += 1;
    assert_eq!(
        cursor.append(ReceiptInput::V1(&tampered)),
        Err(ReceiptError::HashMismatch)
    );
    cursor.verify_tip(None).unwrap();

    let v0 = cursor.append(ReceiptInput::V1(&rows[0])).unwrap();
    assert_v1_view_matches_projection(&v0, &proj_expected[0]);
    cursor.verify_tip(Some(h1)).unwrap();

    assert_eq!(
        cursor.append(ReceiptInput::V1(&rows[0])),
        Err(ReceiptError::PredecessorMismatch)
    );
    cursor.verify_tip(Some(h1)).unwrap();
    assert_eq!(
        cursor.append(ReceiptInput::V2(wrong_v2_empty)),
        Err(ReceiptError::PredecessorMismatch)
    );
    assert_eq!(cursor.last_version(), Some(ReceiptVersion::V1));
    cursor.verify_tip(Some(h1)).unwrap();
    assert_eq!(
        cursor.append(ReceiptInput::V1(&bad_r1)),
        Err(ReceiptError::PredecessorMismatch)
    );
    cursor.verify_tip(Some(h1)).unwrap();

    let v1 = cursor.append(ReceiptInput::V1(&rows[1])).unwrap();
    assert_v1_view_matches_projection(&v1, &proj_expected[1]);
    cursor.verify_tip(Some(h2)).unwrap();

    assert_eq!(
        cursor.append(ReceiptInput::V2(v2_genesis)),
        Err(ReceiptError::PredecessorMismatch)
    );
    cursor.verify_tip(Some(h2)).unwrap();
    assert_eq!(dump_db(&db_path), before_dump);
}

#[test]
fn t017_frozen_v1_prefix_two_v2_successors_and_repeated_version_regression() {
    let refs = load_v2_references();
    let seeded = seed_mixed_v1_db("seeded_reg.db");
    let rows = &seeded.rows;
    let mut cursor = seeded.verified_prefix();
    let (_, tip_v2_1) = &refs["cursor_v2_successor_1"];
    accept_v2(&mut cursor, &refs, "cursor_v2_successor_1");

    let mut reg_v1 = rows[1].clone();
    reg_v1.prev_receipt_hash = Some(*tip_v2_1);
    reg_v1.receipt_hash = reg_v1.compute_hash();
    assert!(reg_v1.verify_hash());
    for _ in 0..2 {
        assert_eq!(
            cursor.append(ReceiptInput::V1(&reg_v1)),
            Err(ReceiptError::VersionRegression)
        );
        assert_eq!(cursor.last_version(), Some(ReceiptVersion::V2));
        cursor.verify_tip(Some(*tip_v2_1)).unwrap();
    }

    accept_v2(&mut cursor, &refs, "cursor_v2_successor_2");
    assert_eq!(dump_db(&seeded.path), seeded.before);
}

#[test]
fn t017_downgrade_precedence_hash_before_version_before_link_and_recovery() {
    let refs = load_v2_references();
    let seeded = seed_mixed_v1_db("seeded_downgrade_prec.db");
    let rows = &seeded.rows;
    let (_, tip_v2_1) = &refs["cursor_v2_successor_1"];
    let (v2_wrong, _) = &refs["cursor_v2_second_wrong_link"];

    let prefix_cursor = || {
        let mut c = seeded.verified_prefix();
        accept_v2(&mut c, &refs, "cursor_v2_successor_1");
        c
    };

    let wrong_prev = MandateId([0xEE; 32]);
    assert_ne!(wrong_prev, *tip_v2_1);
    for prev in [wrong_prev, *tip_v2_1] {
        let mut valid_v1 = rows[1].clone();
        valid_v1.prev_receipt_hash = Some(prev);
        valid_v1.receipt_hash = valid_v1.compute_hash();
        assert!(valid_v1.verify_hash());
        let mut stale_v1 = valid_v1.clone();
        stale_v1.receipt_hash.0[0] ^= 0x01;
        assert!(!stale_v1.verify_hash());

        // Stale hash fails with HashMismatch BEFORE VersionRegression/PredecessorMismatch.
        let mut c_stale = prefix_cursor();
        assert_eq!(
            c_stale.append(ReceiptInput::V1(&stale_v1)),
            Err(ReceiptError::HashMismatch)
        );
        assert_eq!(
            (c_stale.last_hash(), c_stale.last_version()),
            (Some(*tip_v2_1), Some(ReceiptVersion::V2))
        );
        accept_v2(&mut c_stale, &refs, "cursor_v2_successor_2");

        // Valid hash fails with VersionRegression BEFORE PredecessorMismatch.
        let mut c_valid = prefix_cursor();
        assert_eq!(
            c_valid.append(ReceiptInput::V1(&valid_v1)),
            Err(ReceiptError::VersionRegression)
        );
        assert_eq!(
            (c_valid.last_hash(), c_valid.last_version()),
            (Some(*tip_v2_1), Some(ReceiptVersion::V2))
        );
        accept_v2(&mut c_valid, &refs, "cursor_v2_successor_2");
    }

    // Valid v2 with wrong predecessor -> PredecessorMismatch, then same-cursor recovery.
    let mut c_v2_bad = prefix_cursor();
    assert_eq!(
        c_v2_bad.append(ReceiptInput::V2(v2_wrong)),
        Err(ReceiptError::PredecessorMismatch)
    );
    assert_eq!(
        (c_v2_bad.last_hash(), c_v2_bad.last_version()),
        (Some(*tip_v2_1), Some(ReceiptVersion::V2))
    );
    accept_v2(&mut c_v2_bad, &refs, "cursor_v2_successor_2");
    assert_eq!(dump_db(&seeded.path), seeded.before);
}

#[test]
fn t017_frozen_v1_empty_id_pregate_denial_and_empty_permit_refusal() {
    let refs = load_v2_references();
    let fixture = load_fixture();
    let pg_cp = &fixture["pre_gate_empty_id_history"]["checkpoint"];
    let pg_dir = tempfile::tempdir().unwrap();
    let pg_path = pg_dir.path().join("seeded_pregate.db");
    seed_checkpoint(&pg_path, pg_cp);
    let pg_before = dump_db(&pg_path);
    let pg_ledger = SqliteLedger::open_read_only(&pg_path).unwrap();
    assert_eq!(pg_ledger.verify_integrity().unwrap(), 1);
    let pg_rows = v1_receipts(&pg_ledger);
    assert_eq!(pg_rows.len(), 1);
    assert!(pg_rows[0].chain_ids.is_empty());

    let mut pg_cur = ReceiptCursor::new();
    let pg_view = pg_cur.append(ReceiptInput::V1(&pg_rows[0])).unwrap();
    assert_v1_view_matches_projection(&pg_view, &pg_cp["audited_projections"][0]);
    pg_cur.verify_tip(Some(pg_rows[0].receipt_hash)).unwrap();

    accept_v2(&mut pg_cur, &refs, "cursor_empty_id_v1_successor");
    assert_eq!(dump_db(&pg_path), pg_before);

    let mut empty_v1_permit = pg_rows[0].clone();
    empty_v1_permit.verdict = Verdict::Permit;
    empty_v1_permit.receipt_hash = empty_v1_permit.compute_hash();
    assert!(empty_v1_permit.verify_hash());
    let mut ep_cur = ReceiptCursor::new();
    assert_eq!(
        ep_cur.append(ReceiptInput::V1(&empty_v1_permit)),
        Err(ReceiptError::EmptyPermitChain)
    );
    ep_cur.verify_tip(None).unwrap();
}

#[test]
fn t017_public_v2_producers_extend_frozen_v1_prefix_without_mutating_sqlite() {
    let refs = load_v2_references();
    let seeded = seed_mixed_v1_db("seeded_producers.db");
    let v1_rows = &seeded.rows;
    assert_eq!(v1_rows.len(), 2);
    let v1_tip = v1_rows[1].receipt_hash;
    assert_eq!(
        format!("{}", v1_rows[0].receipt_hash),
        "sha256:15f6acc0e115ae32bb0c611c5bd3634c1eeabd9c0038d013b16aac5cd1d53191"
    );
    assert_eq!(
        format!("{v1_tip}"),
        "sha256:4e453393f45c021a881cb260ea49de66cebb7134e82ab513ac943988eed4b070"
    );

    let (chain, root_id, child_id, req, facts, now) = asymmetric_two_hop_fixture();
    let empty_u = QuotaSnapshot::new();
    let empty_revs = RevocationSnapshot::new();
    let linked_imp = authorize_v2(&chain, &req, &facts, &empty_u, now, Some(v1_tip));
    let linked_exp = authorize_v2_with_revocations(
        &chain,
        &req,
        &facts,
        &empty_u,
        &empty_revs,
        now,
        Some(v1_tip),
    );
    let (exp_perm_frame, exp_perm_tip) = &refs["mixed_asymmetric_permit"];
    assert_eq!(exp_perm_frame.len(), 519);
    assert_eq!(
        format!("{exp_perm_tip}"),
        "sha256:735c8b0f314a95fe9b38aa3f2edabcff133e46b04b4ac276fcc349104fc829e7"
    );
    for linked in [&linked_imp, &linked_exp] {
        assert_eq!(linked.chain_ids(), &[root_id, child_id]);
        assert_produced(&refs, "mixed_asymmetric_permit", linked);
    }

    let mut cursor = seeded.verified_prefix();
    let v2 = cursor
        .append(ReceiptInput::V2(&linked_exp.encode()))
        .unwrap();
    let literal = GoldenFields::of("mixed_asymmetric_permit");
    literal.check_view(&v2, *exp_perm_tip);
    // Old v1 tip refused as TipMismatch without changing cursor; trusted final tip succeeds.
    assert_eq!(
        cursor.verify_tip(Some(v1_tip)),
        Err(ReceiptError::TipMismatch)
    );
    assert_eq!(
        (cursor.last_hash(), cursor.last_version()),
        (Some(*exp_perm_tip), Some(ReceiptVersion::V2))
    );
    cursor.verify_tip(Some(*exp_perm_tip)).unwrap();

    let views = verify_receipt_chain(
        [
            ReceiptInput::V1(&v1_rows[0]),
            ReceiptInput::V1(&v1_rows[1]),
            ReceiptInput::V2(&linked_exp.encode()),
        ],
        Some(*exp_perm_tip),
    )
    .unwrap();
    let [first, second, last] = views.as_slice() else {
        panic!("expected three verified views");
    };
    assert_v1_view_matches_projection(first, &seeded.projections[0]);
    assert_v1_view_matches_projection(second, &seeded.projections[1]);
    literal.check_view(last, *exp_perm_tip);

    // Genesis control: matches golden mixed_asymmetric_permit_genesis, only prev & hash differ.
    let gen_perm = authorize_v2(&chain, &req, &facts, &empty_u, now, None);
    assert_produced(&refs, "mixed_asymmetric_permit_genesis", &gen_perm);
    let gen_exp =
        authorize_v2_with_revocations(&chain, &req, &facts, &empty_u, &empty_revs, now, None);
    assert_eq!(gen_exp, gen_perm);
    assert_eq!(gen_perm.charges(), linked_imp.charges());
    assert_eq!(gen_perm.evidence(), linked_imp.evidence());
    assert_ne!(gen_perm.receipt_hash(), linked_imp.receipt_hash());
    let mut c_gen = seeded.verified_prefix();
    assert_eq!(
        c_gen.append(ReceiptInput::V2(&gen_perm.encode())),
        Err(ReceiptError::PredecessorMismatch)
    );
    c_gen.verify_tip(Some(v1_tip)).unwrap();
    assert_eq!(dump_db(&seeded.path), seeded.before);
}

#[test]
fn t017_public_v2_pregate_denial_extends_frozen_v1_prefix() {
    let refs = load_v2_references();
    let seeded = seed_mixed_v1_db("seeded_pg_ext.db");
    let v1_rows = &seeded.rows;
    let v1_tip = v1_rows[1].receipt_hash;
    let (id11, id22) = (MandateId([0x11; 32]), MandateId([0x22; 32]));
    let pg_req = ActionRequest {
        actor_key: KeyId::new("ed25519", "fixture").unwrap(),
        action: "repo.read".into(),
        resource_kind: "repo".into(),
        resource_id: "sample".into(),
    };
    let pg_linked =
        build_denial_receipt_v2(vec![id22, id11], &pg_req, 1_800_000_000, Some(v1_tip)).unwrap();
    let (_, exp_pg_tip) = &refs["mixed_pre_gate_denial"];
    assert_eq!(pg_linked.encode().len(), 249);
    assert_produced(&refs, "mixed_pre_gate_denial", &pg_linked);

    let mut c_pg = seeded.verified_prefix();
    let pg_unlinked =
        build_denial_receipt_v2(vec![id22, id11], &pg_req, 1_800_000_000, None).unwrap();
    assert_produced(&refs, "mixed_pre_gate_denial_genesis", &pg_unlinked);
    assert_eq!(
        c_pg.append(ReceiptInput::V2(&pg_unlinked.encode())),
        Err(ReceiptError::PredecessorMismatch)
    );
    c_pg.verify_tip(Some(v1_tip)).unwrap();

    let pg_v = c_pg.append(ReceiptInput::V2(&pg_linked.encode())).unwrap();
    GoldenFields::of("mixed_pre_gate_denial").check_view(&pg_v, *exp_pg_tip);
    c_pg.verify_tip(Some(*exp_pg_tip)).unwrap();
    assert_eq!(dump_db(&seeded.path), seeded.before);
}

struct SeededV1 {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    rows: Vec<DecisionReceipt>,
    projections: Vec<Value>,
    before: DbDump,
}

impl SeededV1 {
    /// A fresh cursor after both frozen v1 rows, with each complete view read on the way.
    fn verified_prefix(&self) -> ReceiptCursor {
        assert_eq!((self.rows.len(), self.projections.len()), (2, 2));
        let mut cursor = ReceiptCursor::new();
        for (row, projection) in self.rows.iter().zip(&self.projections) {
            let view = cursor.append(ReceiptInput::V1(row)).unwrap();
            assert_v1_view_matches_projection(&view, projection);
        }
        assert_eq!(cursor.last_version(), Some(ReceiptVersion::V1));
        cursor.verify_tip(Some(id(V1_TIP))).unwrap();
        cursor
    }
}

fn seed_mixed_v1_db(name: &str) -> SeededV1 {
    let fixture = load_fixture();
    let cp2 = &fixture["mixed_quota_history"]["checkpoints"]["after_step2"];
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join(name);
    seed_checkpoint(&db_path, cp2);
    let before = dump_db(&db_path);
    let rows = v1_receipts(&SqliteLedger::open_read_only(&db_path).unwrap());
    SeededV1 {
        _dir: dir,
        path: db_path,
        rows,
        projections: cp2["audited_projections"].as_array().unwrap().clone(),
        before,
    }
}

/// Root and child read distinct priors on one key, and only the child's bound is crossed.
fn distinct_prior_denial_fixture() -> (
    Vec<VerifiedMandate>,
    ActionRequest,
    VerifiedFacts,
    QuotaSnapshot,
    i64,
) {
    let (chain, _, _, req, _, now) = asymmetric_two_hop_fixture();

    let mut rb = chain[0].ast.clone().into_builder();
    rb.limits =
        vec![Quota::sum(Decimal::parse("10.0").unwrap(), "USD", "resource.amount").unwrap()];
    let d_root = rb.build().unwrap();
    let d_rid = d_root.mandate_id();
    let mut cb = chain[1].ast.clone().into_builder();
    cb.parent = Some(d_rid);
    cb.limits = vec![Quota::sum(Decimal::parse("5.0").unwrap(), "USD", "resource.amount").unwrap()];
    let d_child = cb.build().unwrap();
    let d_cid = d_child.mandate_id();
    let d_chain = vec![
        make_verified_mandate(chain[0].proof.clone(), d_root),
        make_verified_mandate(chain[1].proof.clone(), d_child),
    ];
    let d_facts = VerifiedFacts::new().with(
        "resource.amount",
        Scalar::Decimal(Decimal::parse("2.0").unwrap()),
    );
    let mut d_usage = QuotaSnapshot::new();
    d_usage.set_sum(
        d_rid,
        "USD",
        "resource.amount",
        Decimal::parse("4.0").unwrap(),
    );
    d_usage.set_sum(
        d_cid,
        "USD",
        "resource.amount",
        Decimal::parse("5.0").unwrap(),
    );
    (d_chain, req, d_facts, d_usage, now)
}

#[test]
fn t017_public_v2_evaluated_denial_extends_frozen_v1_prefix() {
    let refs = load_v2_references();
    let seeded = seed_mixed_v1_db("seeded_eval_ext.db");
    let v1_rows = &seeded.rows;
    let v1_tip = v1_rows[1].receipt_hash;
    let (d_chain, req, d_facts, d_usage, now) = distinct_prior_denial_fixture();
    let revs = RevocationSnapshot::new();
    let produce = |prev| {
        [
            authorize_v2(&d_chain, &req, &d_facts, &d_usage, now, prev),
            authorize_v2_with_revocations(&d_chain, &req, &d_facts, &d_usage, &revs, now, prev),
        ]
    };

    let (_, exp_d_tip) = &refs["mixed_evaluated_denial"];
    for receipt in &produce(Some(v1_tip)) {
        assert_produced(&refs, "mixed_evaluated_denial", receipt);
        let mut c = seeded.verified_prefix();
        let view = c.append(ReceiptInput::V2(&receipt.encode())).unwrap();
        GoldenFields::of("mixed_evaluated_denial").check_view(&view, *exp_d_tip);
        c.verify_tip(Some(*exp_d_tip)).unwrap();
    }

    for (case, bad_prev) in [
        ("mixed_evaluated_denial_genesis", None),
        (
            "mixed_evaluated_denial_wrong_link",
            Some(MandateId([0xDD; 32])),
        ),
    ] {
        for bad in produce(bad_prev) {
            assert_produced(&refs, case, &bad);
            let mut c = seeded.verified_prefix();
            assert_eq!(
                c.append(ReceiptInput::V2(&bad.encode())),
                Err(ReceiptError::PredecessorMismatch)
            );
            c.verify_tip(Some(v1_tip)).unwrap();
            accept_v2(&mut c, &refs, "mixed_evaluated_denial");
        }
    }
    assert_eq!(dump_db(&seeded.path), seeded.before);
}

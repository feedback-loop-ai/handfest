use std::collections::BTreeMap;
use std::path::Path;

use handfest_core::ast::{
    parse_rfc3339_utc, Decimal, HandfestAst, KeyId, MandateId, Quota, Scalar,
};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{
    authorize_v2, authorize_v2_with_revocations, build_denial_receipt_v2, ActionRequest,
    DecisionReceipt, QuotaSnapshot, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts,
    VerifiedMandate,
};
use handfest_core::receipt::{
    verify_receipt_chain, ChargeKnowledge, EvidenceKnowledge, ReceiptCursor, ReceiptError,
    ReceiptInput, ReceiptResource, ReceiptVersion, RefusalCode, VerdictV2, VerifiedVerdict,
};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::SqliteLedger;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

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
    VerifiedMandate { ast, proof }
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

fn load_v2_references() -> BTreeMap<String, (Vec<u8>, MandateId)> {
    parse_v2_reference_frames(V2_REFERENCE_TXT, &EXPECTED_REFERENCE_CASES)
        .expect("valid golden hf109_v2_reference.txt")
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
    // Initialize canonical current schema via SqliteLedger::open, then seed frozen rows verbatim.
    let ledger = SqliteLedger::open(path).expect("init schema");
    drop(ledger);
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

fn assert_v1_view_matches_projection(
    view: &handfest_core::receipt::VerifiedReceipt,
    expected: &Value,
) {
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

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("current_v1_mixed.db");
    let mut ledger = SqliteLedger::open(&db_path).unwrap();

    // Step 1: permit.
    let s1 = &inputs["step1_permit"];
    let (v1, r1) = ledger
        .evaluate_and_record(
            &chain,
            &req,
            &parse_facts(&s1["facts"]),
            s1["timestamp"].as_i64().unwrap(),
        )
        .unwrap();
    assert_eq!(v1, Verdict::Permit);
    assert!(r1.verify_hash());
    let cp1 = &fixture["mixed_quota_history"]["checkpoints"]["after_step1"];
    assert_eq!(projection_to_json(&r1), cp1["returned_projection"]);
    assert_eq!(
        ledger
            .list_receipts()
            .unwrap()
            .iter()
            .map(projection_to_json)
            .collect::<Vec<_>>(),
        *cp1["audited_projections"].as_array().unwrap()
    );
    let (rows1, calls1, sums1) = dump_db(&db_path);
    assert_eq!(Value::Array(rows1), cp1["receipt_rows"]);
    assert_eq!(Value::Array(calls1), cp1["quota_calls"]);
    assert_eq!(Value::Array(sums1), cp1["quota_sums"]);

    // Step 2: chained denial.
    let s2 = &inputs["step2_denial"];
    let (v2, r2) = ledger
        .evaluate_and_record(
            &chain,
            &req,
            &parse_facts(&s2["facts"]),
            s2["timestamp"].as_i64().unwrap(),
        )
        .unwrap();
    assert!(matches!(v2, Verdict::Deny { .. }));
    assert!(r2.verify_hash());
    let cp2 = &fixture["mixed_quota_history"]["checkpoints"]["after_step2"];
    assert_eq!(projection_to_json(&r2), cp2["returned_projection"]);
    assert_eq!(
        ledger
            .list_receipts()
            .unwrap()
            .iter()
            .map(projection_to_json)
            .collect::<Vec<_>>(),
        *cp2["audited_projections"].as_array().unwrap()
    );
    let (rows2, calls2, sums2) = dump_db(&db_path);
    assert_eq!(Value::Array(rows2), cp2["receipt_rows"]);
    assert_eq!(Value::Array(calls2), cp2["quota_calls"]);
    assert_eq!(Value::Array(sums2), cp2["quota_sums"]);
}

#[test]
fn t017_current_v1_pregate_emission_matches_prepared_checkpoint() {
    let fixture = load_fixture();
    // 2. Separate empty-ID pre-gate denial on its own fresh DB.
    let pg_inputs = &fixture["pre_gate_empty_id_history"]["inputs"];
    let pg_cp = &fixture["pre_gate_empty_id_history"]["checkpoint"];
    let pg_dir = tempfile::tempdir().unwrap();
    let pg_path = pg_dir.path().join("current_v1_pregate.db");
    let mut pg_ledger = SqliteLedger::open(&pg_path).unwrap();
    let pg_r = pg_ledger
        .record_denial(
            vec![],
            &parse_request(&pg_inputs["request"]),
            pg_inputs["timestamp"].as_i64().unwrap(),
            pg_inputs["reason"].as_str().unwrap().to_string(),
        )
        .unwrap();
    assert!(pg_r.verify_hash());
    assert_eq!(projection_to_json(&pg_r), pg_cp["returned_projection"]);
    assert_eq!(
        pg_ledger
            .list_receipts()
            .unwrap()
            .iter()
            .map(projection_to_json)
            .collect::<Vec<_>>(),
        *pg_cp["audited_projections"].as_array().unwrap()
    );
    let (pg_rows, pg_calls, pg_sums) = dump_db(&pg_path);
    assert_eq!(Value::Array(pg_rows), pg_cp["receipt_rows"]);
    assert_eq!(Value::Array(pg_calls), pg_cp["quota_calls"]);
    assert_eq!(Value::Array(pg_sums), pg_cp["quota_sums"]);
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
fn t017_frozen_v1_prefix_mixed_cursor_regression_recovery_and_empty_id_denial() {
    let refs = load_v2_references();
    let fixture = load_fixture();
    let cp2 = &fixture["mixed_quota_history"]["checkpoints"]["after_step2"];
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("seeded_v1.db");
    seed_checkpoint(&db_path, cp2);
    let before_dump = dump_db(&db_path);

    let ledger = SqliteLedger::open_existing(&db_path).unwrap();
    assert_eq!(ledger.verify_integrity().unwrap(), 2);
    let rows = ledger.list_receipts().unwrap();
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
    let mut cursor = ReceiptCursor::new();
    cursor.append(ReceiptInput::V1(&rows[0])).unwrap();
    cursor.append(ReceiptInput::V1(&rows[1])).unwrap();

    let (v2_first, tip_v2_1) = &refs["cursor_v2_successor_1"];
    let (v2_second, tip_v2_2) = &refs["cursor_v2_successor_2"];

    let view_v2_1 = cursor.append(ReceiptInput::V2(v2_first)).unwrap();
    assert_eq!(view_v2_1.version(), ReceiptVersion::V2);
    cursor.verify_tip(Some(*tip_v2_1)).unwrap();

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

    let view_v2_2 = cursor.append(ReceiptInput::V2(v2_second)).unwrap();
    assert_eq!(view_v2_2.charges(), ChargeKnowledge::Known(&[]));
    assert_eq!(view_v2_2.evidence(), EvidenceKnowledge::NotEvaluated);
    cursor.verify_tip(Some(*tip_v2_2)).unwrap();
    assert_eq!(dump_db(&seeded.path), seeded.before);
}

#[test]
fn t017_downgrade_precedence_hash_before_version_before_link_and_recovery() {
    let refs = load_v2_references();
    let seeded = seed_mixed_v1_db("seeded_downgrade_prec.db");
    let rows = &seeded.rows;
    let (v2_first, tip_v2_1) = &refs["cursor_v2_successor_1"];
    let (v2_second, tip_v2_2) = &refs["cursor_v2_successor_2"];
    let (v2_wrong, _) = &refs["cursor_v2_second_wrong_link"];

    let prefix_cursor = || {
        let mut c = ReceiptCursor::new();
        c.append(ReceiptInput::V1(&rows[0])).unwrap();
        c.append(ReceiptInput::V1(&rows[1])).unwrap();
        c.append(ReceiptInput::V2(v2_first)).unwrap();
        c.verify_tip(Some(*tip_v2_1)).unwrap();
        assert_eq!(c.last_version(), Some(ReceiptVersion::V2));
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
        c_stale.append(ReceiptInput::V2(v2_second)).unwrap();
        assert_eq!(c_stale.last_version(), Some(ReceiptVersion::V2));
        c_stale.verify_tip(Some(*tip_v2_2)).unwrap();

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
        c_valid.append(ReceiptInput::V2(v2_second)).unwrap();
        assert_eq!(c_valid.last_version(), Some(ReceiptVersion::V2));
        c_valid.verify_tip(Some(*tip_v2_2)).unwrap();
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
    c_v2_bad.append(ReceiptInput::V2(v2_second)).unwrap();
    c_v2_bad.verify_tip(Some(*tip_v2_2)).unwrap();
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
    let pg_ledger = SqliteLedger::open_existing(&pg_path).unwrap();
    assert_eq!(pg_ledger.verify_integrity().unwrap(), 1);
    let pg_rows = pg_ledger.list_receipts().unwrap();
    assert_eq!(pg_rows.len(), 1);
    assert!(pg_rows[0].chain_ids.is_empty());

    let mut pg_cur = ReceiptCursor::new();
    let pg_view = pg_cur.append(ReceiptInput::V1(&pg_rows[0])).unwrap();
    assert_v1_view_matches_projection(&pg_view, &pg_cp["audited_projections"][0]);
    pg_cur.verify_tip(Some(pg_rows[0].receipt_hash)).unwrap();

    let (pg_succ, pg_succ_tip) = &refs["cursor_empty_id_v1_successor"];
    pg_cur.append(ReceiptInput::V2(pg_succ)).unwrap();
    pg_cur.verify_tip(Some(*pg_succ_tip)).unwrap();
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
        assert_eq!(linked.verdict(), VerdictV2::Permit);
        assert_eq!(linked.prev_receipt_hash(), Some(v1_tip));
        assert_eq!(linked.chain_ids(), &[root_id, child_id]);
        assert_eq!(
            (linked.encode().as_slice(), linked.receipt_hash()),
            (exp_perm_frame.as_slice(), *exp_perm_tip)
        );
    }

    let mut cursor = ReceiptCursor::new();
    let v0 = cursor.append(ReceiptInput::V1(&v1_rows[0])).unwrap();
    let v1 = cursor.append(ReceiptInput::V1(&v1_rows[1])).unwrap();
    assert_eq!(
        (v0.charges(), v0.evidence()),
        (ChargeKnowledge::Unavailable, EvidenceKnowledge::Unavailable)
    );
    assert_eq!(
        (v1.charges(), v1.evidence()),
        (ChargeKnowledge::Unavailable, EvidenceKnowledge::Unavailable)
    );
    cursor.verify_tip(Some(v1_tip)).unwrap();
    let v2 = cursor
        .append(ReceiptInput::V2(&linked_exp.encode()))
        .unwrap();
    assert_eq!(v2.prev_receipt_hash(), Some(v1_tip));
    assert_eq!(v2.chain_ids(), &[root_id, child_id]);
    assert!(matches!(v2.charges(), ChargeKnowledge::Known(g) if g.len() == 2));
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
    assert_eq!(views.len(), 3);

    // Genesis control: matches golden mixed_asymmetric_permit_genesis, only prev & hash differ.
    let (exp_gen_frame, exp_gen_tip) = &refs["mixed_asymmetric_permit_genesis"];
    let gen_perm = authorize_v2(&chain, &req, &facts, &empty_u, now, None);
    assert_eq!(
        (gen_perm.encode().as_slice(), gen_perm.receipt_hash()),
        (exp_gen_frame.as_slice(), *exp_gen_tip)
    );
    let gen_exp =
        authorize_v2_with_revocations(&chain, &req, &facts, &empty_u, &empty_revs, now, None);
    assert_eq!(gen_exp, gen_perm);
    assert_eq!(gen_perm.charges(), linked_imp.charges());
    assert_eq!(gen_perm.evidence(), linked_imp.evidence());
    assert_ne!(gen_perm.receipt_hash(), linked_imp.receipt_hash());
    let mut c_gen = ReceiptCursor::new();
    c_gen.append(ReceiptInput::V1(&v1_rows[0])).unwrap();
    c_gen.append(ReceiptInput::V1(&v1_rows[1])).unwrap();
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
    let (exp_pg_frame, exp_pg_tip) = &refs["mixed_pre_gate_denial"];
    assert_eq!(pg_linked.encode().len(), 249);
    assert_eq!(
        (pg_linked.encode().as_slice(), pg_linked.receipt_hash()),
        (exp_pg_frame.as_slice(), *exp_pg_tip)
    );

    let mut c_pg = ReceiptCursor::new();
    c_pg.append(ReceiptInput::V1(&v1_rows[0])).unwrap();
    c_pg.append(ReceiptInput::V1(&v1_rows[1])).unwrap();
    let pg_unlinked =
        build_denial_receipt_v2(vec![id22, id11], &pg_req, 1_800_000_000, None).unwrap();
    let (exp_unlinked, unlinked_tip) = &refs["mixed_pre_gate_denial_genesis"];
    assert_eq!(
        (pg_unlinked.encode().as_slice(), pg_unlinked.receipt_hash()),
        (exp_unlinked.as_slice(), *unlinked_tip)
    );
    assert_eq!(
        c_pg.append(ReceiptInput::V2(&pg_unlinked.encode())),
        Err(ReceiptError::PredecessorMismatch)
    );
    c_pg.verify_tip(Some(v1_tip)).unwrap();

    let pg_v = c_pg.append(ReceiptInput::V2(&pg_linked.encode())).unwrap();
    assert_eq!(
        pg_v.verdict(),
        VerifiedVerdict::V2(VerdictV2::Deny(RefusalCode::PreGate))
    );
    assert_eq!(pg_v.chain_ids(), &[id22, id11]);
    assert_eq!(pg_v.charges(), ChargeKnowledge::Known(&[]));
    assert_eq!(pg_v.evidence(), EvidenceKnowledge::NotEvaluated);
    c_pg.verify_tip(Some(*exp_pg_tip)).unwrap();
    assert_eq!(dump_db(&seeded.path), seeded.before);
}

struct SeededV1 {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    rows: Vec<DecisionReceipt>,
    before: DbDump,
}

fn seed_mixed_v1_db(name: &str) -> SeededV1 {
    let fixture = load_fixture();
    let cp2 = &fixture["mixed_quota_history"]["checkpoints"]["after_step2"];
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join(name);
    seed_checkpoint(&db_path, cp2);
    let before = dump_db(&db_path);
    let rows = SqliteLedger::open_existing(&db_path)
        .unwrap()
        .list_receipts()
        .unwrap();
    SeededV1 {
        _dir: dir,
        path: db_path,
        rows,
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
    let prefix = || {
        let mut c = ReceiptCursor::new();
        c.append(ReceiptInput::V1(&v1_rows[0])).unwrap();
        c.append(ReceiptInput::V1(&v1_rows[1])).unwrap();
        c
    };

    let (exp_d_frame, exp_d_tip) = &refs["mixed_evaluated_denial"];
    let verdict = VerdictV2::Deny(RefusalCode::SumQuotaExceeded);
    let linked = produce(Some(v1_tip));
    let evidence = linked[0].evidence();
    for receipt in &linked {
        assert_eq!(
            (receipt.encode().as_slice(), receipt.receipt_hash()),
            (exp_d_frame.as_slice(), *exp_d_tip)
        );
        let mut c = prefix();
        let view = c.append(ReceiptInput::V2(&receipt.encode())).unwrap();
        assert_eq!(view.prev_receipt_hash(), Some(v1_tip));
        assert_eq!(view.verdict(), VerifiedVerdict::V2(verdict));
        assert_eq!(view.charges(), ChargeKnowledge::Known(&[]));
        assert!(matches!(view.evidence(), EvidenceKnowledge::Evaluated(_)));
        c.verify_tip(Some(*exp_d_tip)).unwrap();
    }

    for (case, bad_prev) in [
        ("mixed_evaluated_denial_genesis", None),
        (
            "mixed_evaluated_denial_wrong_link",
            Some(MandateId([0xDD; 32])),
        ),
    ] {
        let (exp_bad_frame, exp_bad_tip) = &refs[case];
        for bad in produce(bad_prev) {
            assert_eq!(
                (bad.encode().as_slice(), bad.receipt_hash()),
                (exp_bad_frame.as_slice(), *exp_bad_tip)
            );
            assert_eq!((bad.verdict(), bad.evidence()), (verdict, evidence));
            assert!(bad.charges().is_empty());
            let mut c = prefix();
            assert_eq!(
                c.append(ReceiptInput::V2(&bad.encode())),
                Err(ReceiptError::PredecessorMismatch)
            );
            c.verify_tip(Some(v1_tip)).unwrap();
            c.append(ReceiptInput::V2(exp_d_frame)).unwrap();
            c.verify_tip(Some(*exp_d_tip)).unwrap();
        }
    }
    assert_eq!(dump_db(&seeded.path), seeded.before);
}

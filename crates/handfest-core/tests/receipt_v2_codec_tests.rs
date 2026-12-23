use handfest_core as fixture_types;

#[expect(
    dead_code,
    reason = "shared test oracle also provides evidence helpers used by other integration suites"
)]
#[path = "common/receipt_v2_oracle.rs"]
mod support;
use support::fixtures::{
    emit_prepare_row_cursor_result, emit_prepare_row_decoded, emit_prepare_row_verified,
};
use support::wire as oracle;

use std::error::Error as _;

use handfest_core::ast::{
    encode_lower_hex, AstError, Decimal, KeyId, MandateId, MAX_RFC3339_TIMESTAMP,
    MIN_RFC3339_TIMESTAMP,
};
use handfest_core::gate::build_denial_receipt;
use handfest_core::receipt::{
    verify_receipt_chain, ChargeKeyField, ChargeKnowledge, EvidenceDigest, EvidenceKnowledge,
    EvidenceState, FramingError, MandateChargeGroup, ReceiptCursor, ReceiptError, ReceiptField,
    ReceiptInput, ReceiptResource, ReceiptV2, ReceiptVersion, RefusalCode, VerdictV2,
    VerifiedReceipt, VerifiedVerdict, RECEIPT_V2_DOMAIN,
};
use handfest_core::Verdict;

type RawGroupSpec = ([u8; 32], u64, Vec<(String, String, String)>);
type FieldMutator = (Box<dyn Fn(&mut RawFrameBuilder)>, ReceiptError);

struct RawFrameBuilder {
    prev: Option<[u8; 32]>,
    chain_ids: Vec<[u8; 32]>,
    actor_scheme: String,
    actor_value: String,
    action: String,
    resource_kind: String,
    resource_id: String,
    timestamp: i64,
    verdict_flag: u8,
    refusal_code: Option<u8>,
    groups: Vec<RawGroupSpec>,
    evidence: Option<[u8; 32]>,
}

impl RawFrameBuilder {
    fn from_oracle(inp: oracle::OracleFrameInput) -> Self {
        let (verdict_flag, refusal_code) = match inp.verdict {
            oracle::OracleVerdict::Permit => (0, None),
            oracle::OracleVerdict::Deny(c) => (1, Some(c)),
        };
        Self {
            prev: inp.prev,
            chain_ids: inp.chain_ids,
            actor_scheme: inp.actor_scheme,
            actor_value: inp.actor_value,
            action: inp.action,
            resource_kind: inp.resource_kind,
            resource_id: inp.resource_id,
            timestamp: inp.timestamp,
            verdict_flag,
            refusal_code,
            groups: inp
                .charges
                .into_iter()
                .map(|g| {
                    (
                        g.mandate_id,
                        g.calls,
                        g.sums
                            .into_iter()
                            .map(|s| (s.unit, s.field, s.amount))
                            .collect(),
                    )
                })
                .collect(),
            evidence: inp.evidence,
        }
    }

    fn permit_one_sum(prev: Option<[u8; 32]>) -> Self {
        Self::from_oracle(oracle::one_sum_vector_input(prev))
    }

    fn permit_two_sum(prev: Option<[u8; 32]>) -> Self {
        Self::from_oracle(oracle::two_sum_vector_input(prev))
    }

    fn one_hop_permit() -> Self {
        let mut b = Self::permit_one_sum(None);
        b.chain_ids = vec![[0x11; 32]];
        b.groups = vec![(
            [0x11; 32],
            1,
            vec![("USD".into(), "resource.amount".into(), "1.0".into())],
        )];
        b
    }

    fn denial(code: u8, evidence: Option<[u8; 32]>) -> Self {
        let mut b = Self::one_hop_permit();
        b.verdict_flag = 1;
        b.refusal_code = Some(code);
        b.groups = vec![];
        b.evidence = evidence;
        b
    }

    fn to_oracle_input(&self) -> oracle::OracleFrameInput {
        let verdict = match self.verdict_flag {
            0 => oracle::OracleVerdict::Permit,
            1 => oracle::OracleVerdict::Deny(self.refusal_code.expect("denial code")),
            other => panic!("unexpected verdict flag {other} in to_oracle_input"),
        };
        oracle::OracleFrameInput {
            prev: self.prev,
            chain_ids: self.chain_ids.clone(),
            actor_scheme: self.actor_scheme.clone(),
            actor_value: self.actor_value.clone(),
            action: self.action.clone(),
            resource_kind: self.resource_kind.clone(),
            resource_id: self.resource_id.clone(),
            timestamp: self.timestamp,
            verdict,
            charges: self
                .groups
                .iter()
                .map(|(id, calls, sums)| oracle::OracleChargeGroup {
                    mandate_id: *id,
                    calls: *calls,
                    sums: sums
                        .iter()
                        .map(|(u, f, d)| oracle::OracleSum::new(u, f, d))
                        .collect(),
                })
                .collect(),
            evidence: self.evidence,
        }
    }

    fn body_bytes(&self) -> Vec<u8> {
        if self.verdict_flag <= 1 {
            return oracle::encode_v2_body(&self.to_oracle_input());
        }
        let mut clone = Self {
            prev: self.prev,
            chain_ids: self.chain_ids.clone(),
            actor_scheme: self.actor_scheme.clone(),
            actor_value: self.actor_value.clone(),
            action: self.action.clone(),
            resource_kind: self.resource_kind.clone(),
            resource_id: self.resource_id.clone(),
            timestamp: self.timestamp,
            verdict_flag: 0,
            refusal_code: None,
            groups: self.groups.clone(),
            evidence: self.evidence,
        };
        clone.verdict_flag = 0;
        let tmp = clone.to_oracle_input();
        let mut body = oracle::encode_v2_body(&tmp);
        // Replace verdict byte right after timestamp
        let mut pos = RECEIPT_V2_DOMAIN.len();
        pos += if self.prev.is_some() { 33 } else { 1 };
        pos += 8 + 32 * self.chain_ids.len();
        for s in [
            &self.actor_scheme,
            &self.actor_value,
            &self.action,
            &self.resource_kind,
            &self.resource_id,
        ] {
            pos += 8 + s.len();
        }
        pos += 8; // timestamp
        body[pos] = self.verdict_flag;
        body
    }

    fn seal(&self) -> (Vec<u8>, MandateId) {
        let (frame, digest) = oracle::rehash_body(&self.body_bytes());
        (frame, MandateId(digest))
    }

    fn with_trailer(&self, trailer: [u8; 32]) -> Vec<u8> {
        let mut frame = self.body_bytes();
        frame.extend_from_slice(&trailer);
        frame
    }
}

const TWO_SUMS: [(&str, &str, &str); 2] = [
    ("EUR", "resource.total", "2.0"),
    ("USD", "resource.amount", "0.0000000000000000000000000001"),
];

/// Group 11 carries one call and exactly the literal `sums`. Group 22 carries one call alone.
fn assert_vector_charges(charges: &[MandateChargeGroup], sums: &[(&str, &str, &str)]) {
    let calls: Vec<_> = charges
        .iter()
        .map(|group| (group.mandate_id(), group.calls()))
        .collect();
    assert_eq!(
        calls,
        [(MandateId([0x11; 32]), 1), (MandateId([0x22; 32]), 1)]
    );
    let read: Vec<_> = charges[0]
        .sums()
        .iter()
        .map(|sum| (sum.unit(), sum.field(), sum.amount()))
        .collect();
    let literal: Vec<_> = sums
        .iter()
        .map(|(unit, field, text)| (*unit, *field, Decimal::parse(text).unwrap()))
        .collect();
    assert_eq!(read, literal);
    assert!(charges[1].sums().is_empty());
}

fn assert_vector_view(view: &VerifiedReceipt, sums: &[(&str, &str, &str)]) {
    let ChargeKnowledge::Known(charges) = view.charges() else {
        panic!("v2 charges must be known");
    };
    assert_vector_charges(charges, sums);
    assert_eq!(
        view.evidence(),
        EvidenceKnowledge::Evaluated(EvidenceDigest([0x33; 32]))
    );
}

fn hex32(h: &str) -> MandateId {
    MandateId(oracle::decode_hex_32(h))
}

fn decode_hex_vec(h: &str) -> Vec<u8> {
    assert_eq!(h.len() % 2, 0);
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn assert_cursor_refusal_and_recovery(
    prefix: Option<&[u8]>,
    bad: &[u8],
    good: &[u8],
    expected_err: ReceiptError,
    expected_display: &str,
    good_tip: MandateId,
) {
    let dec_err = ReceiptV2::decode(bad).unwrap_err();
    assert_eq!(dec_err, expected_err);
    assert_eq!(dec_err.to_string(), expected_display);
    let mut cursor = ReceiptCursor::new();
    let (init_hash, init_ver) = match prefix {
        Some(p) => {
            let v = cursor.append(ReceiptInput::V2(p)).unwrap();
            (Some(v.receipt_hash()), Some(ReceiptVersion::V2))
        }
        None => (None, None),
    };
    let app_err = cursor.append(ReceiptInput::V2(bad)).unwrap_err();
    assert_eq!(app_err, expected_err);
    assert_eq!(app_err.to_string(), expected_display);
    assert_eq!(cursor.last_hash(), init_hash);
    assert_eq!(cursor.last_version(), init_ver);
    let ok = cursor.append(ReceiptInput::V2(good)).unwrap();
    assert_eq!(ok.receipt_hash(), good_tip);
    cursor.verify_tip(Some(good_tip)).unwrap();
}

const FROZEN_ONE_SUM_HEX: &str = concat!(
    "48414e44464553542d524543454950542d763200",
    "011010101010101010101010101010101010101010101010101010101010101010",
    "0000000000000002",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "000000000000000765643235353139",
    "000000000000000766697874757265",
    "00000000000000097265706f2e72656164",
    "00000000000000047265706f",
    "000000000000000673616d706c65",
    "000000006b49d200",
    "00",
    "0000000000000002",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "0000000000000001",
    "0000000000000001",
    "0000000000000003555344",
    "000000000000000f7265736f757263652e616d6f756e74",
    "000000000000001e302e30303030303030303030303030303030303030303030303030303031",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "0000000000000001",
    "0000000000000000",
    "013333333333333333333333333333333333333333333333333333333333333333",
    "1b8438b30c21ad9b6240fd5246d76bacea48a01773fff35211acf741829f7caa"
);

const FROZEN_TWO_SUM_HEX: &str = concat!(
    "48414e44464553542d524543454950542d763200",
    "011010101010101010101010101010101010101010101010101010101010101010",
    "0000000000000002",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "000000000000000765643235353139",
    "000000000000000766697874757265",
    "00000000000000097265706f2e72656164",
    "00000000000000047265706f",
    "000000000000000673616d706c65",
    "000000006b49d200",
    "00",
    "0000000000000002",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "0000000000000001",
    "0000000000000002",
    "0000000000000003455552",
    "000000000000000e7265736f757263652e746f74616c",
    "0000000000000003322e30",
    "0000000000000003555344",
    "000000000000000f7265736f757263652e616d6f756e74",
    "000000000000001e302e30303030303030303030303030303030303030303030303030303031",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "0000000000000001",
    "0000000000000000",
    "013333333333333333333333333333333333333333333333333333333333333333",
    "0e4c4175c89121db42aac906bca52d733d406cbf369a55a1198e8dce27d413e4"
);

#[test]
fn t005_frozen_one_sum_and_two_sum_vectors_and_inverse_order_refusal() {
    let frozen1 = decode_hex_vec(FROZEN_ONE_SUM_HEX);
    let (built1, hash1) = RawFrameBuilder::permit_one_sum(Some([0x10; 32])).seal();
    assert_eq!(built1, frozen1);
    assert_eq!(frozen1.len(), 448);
    assert_eq!(
        hash1,
        hex32("1b8438b30c21ad9b6240fd5246d76bacea48a01773fff35211acf741829f7caa")
    );

    let r1 = ReceiptV2::decode(&frozen1).expect("frozen one-sum decodes");
    assert_eq!(r1.encode(), frozen1);
    assert_eq!(r1.prev_receipt_hash(), Some(MandateId([0x10; 32])));
    assert_eq!(
        r1.chain_ids(),
        &[MandateId([0x22; 32]), MandateId([0x11; 32])]
    );
    assert_eq!(r1.actor_key(), &KeyId::new("ed25519", "fixture").unwrap());
    assert_eq!(r1.action(), "repo.read");
    assert_eq!(r1.resource_kind(), "repo");
    assert_eq!(r1.resource_id(), "sample");
    assert_eq!(r1.timestamp(), 1_800_000_000);
    assert_eq!(r1.verdict(), VerdictV2::Permit);
    assert_eq!(
        r1.evidence(),
        EvidenceState::Evaluated(EvidenceDigest([0x33; 32]))
    );
    assert_eq!(r1.charges().len(), 2);
    assert_eq!(r1.charges()[0].mandate_id(), MandateId([0x11; 32]));
    assert_eq!(r1.charges()[0].calls(), 1);
    assert_eq!(r1.charges()[0].sums()[0].unit(), "USD");
    assert_eq!(r1.charges()[0].sums()[0].field(), "resource.amount");
    assert_eq!(
        r1.charges()[0].sums()[0].amount(),
        Decimal::parse("0.0000000000000000000000000001").unwrap()
    );
    assert_eq!(r1.charges()[1].mandate_id(), MandateId([0x22; 32]));
    assert_eq!(r1.charges()[1].calls(), 1);
    assert!(r1.charges()[1].sums().is_empty());
    emit_prepare_row_decoded("P01_one_sum", &frozen1, &r1);

    let frozen2 = decode_hex_vec(FROZEN_TWO_SUM_HEX);
    let (built2, hash2) = RawFrameBuilder::permit_two_sum(Some([0x10; 32])).seal();
    assert_eq!(built2, frozen2);
    assert_eq!(frozen2.len(), 492);
    assert_eq!(
        hash2,
        hex32("0e4c4175c89121db42aac906bca52d733d406cbf369a55a1198e8dce27d413e4")
    );
    let r2 = ReceiptV2::decode(&frozen2).expect("frozen two-sum decodes");
    assert_eq!(r2.encode(), frozen2);
    assert_vector_charges(r2.charges(), &TWO_SUMS);
    assert_eq!(r2.verdict(), VerdictV2::Permit);
    assert_eq!(r2.evidence(), r1.evidence());
    emit_prepare_row_decoded("P02_two_sums", &frozen2, &r2);

    let mut inv = RawFrameBuilder::permit_two_sum(Some([0x10; 32]));
    inv.groups[0].2.reverse();
    assert_eq!(
        ReceiptV2::decode(&inv.seal().0),
        Err(ReceiptError::NonCanonicalChargeOrder)
    );
}

#[test]
fn t005_t006_unequal_length_keys_and_five_noncanonical_permutations() {
    let canonical_rows = [
        ("ALPHA", "resource.amount", "3.0"),
        ("ALPHA", "resource.z", "4.0"),
        ("USD", "resource.a", "5.0"),
    ];
    let make_frame = |perm: [usize; 3]| {
        let mut b = RawFrameBuilder::permit_one_sum(None);
        b.groups[0].2 = perm
            .iter()
            .map(|&i| {
                (
                    canonical_rows[i].0.to_string(),
                    canonical_rows[i].1.to_string(),
                    canonical_rows[i].2.to_string(),
                )
            })
            .collect();
        b.seal()
    };

    let (canon_frame, canon_hash) = make_frame([0, 1, 2]);
    assert_eq!(canon_frame.len(), 473);
    assert_eq!(
        canon_hash,
        hex32("9a3110a78293e2af787aa573f53815469c6ff94340ea998251bf6cca7b02942e")
    );
    let mut cursor = ReceiptCursor::new();
    let view = cursor.append(ReceiptInput::V2(&canon_frame)).unwrap();
    assert_eq!(view.as_v2().unwrap().encode(), canon_frame);
    assert_vector_view(&view, &canonical_rows);
    cursor.verify_tip(Some(canon_hash)).unwrap();
    emit_prepare_row_verified("P08_unequal_keys", &canon_frame, &view);

    for bad_perm in [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let (bad_frame, _) = make_frame(bad_perm);
        let mut c = ReceiptCursor::new();
        assert_eq!(
            c.append(ReceiptInput::V2(&bad_frame)),
            Err(ReceiptError::NonCanonicalChargeOrder)
        );
        assert_eq!(c.last_hash(), None);
    }
}

#[test]
fn t005_t006_repeated_chain_ids_and_max_scale_zero_mantissa() {
    let mut b1 = RawFrameBuilder::permit_two_sum(None);
    b1.chain_ids = vec![[0x22; 32], [0x11; 32], [0x22; 32]];
    let (f1, h1) = b1.seal();
    assert_eq!(f1.len(), 492);
    assert_eq!(
        h1,
        hex32("6af9b5e18d615227a0442470e5b615946c25dbc80177e32bec854500d3ec8d87")
    );
    let mut c1 = ReceiptCursor::new();
    let v1 = c1.append(ReceiptInput::V2(&f1)).unwrap();
    assert_eq!(
        v1.chain_ids(),
        &[
            MandateId([0x22; 32]),
            MandateId([0x11; 32]),
            MandateId([0x22; 32])
        ]
    );
    assert_eq!(v1.as_v2().unwrap().encode(), f1);
    assert_vector_view(&v1, &TWO_SUMS);
    c1.verify_tip(Some(h1)).unwrap();
    emit_prepare_row_verified("P11_ids_22_11_22", &f1, &v1);

    let mut b2 = RawFrameBuilder::permit_two_sum(None);
    b2.chain_ids = vec![[0x22; 32], [0x22; 32], [0x11; 32]];
    let (f2, h2) = b2.seal();
    assert_eq!(f2.len(), 492);
    assert_eq!(
        h2,
        hex32("33c7b31403c20afa27d92af0217ee21096630f4757473ba577cc15199d6f3e97")
    );
    let mut c2 = ReceiptCursor::new();
    let v2 = c2.append(ReceiptInput::V2(&f2)).unwrap();
    assert_eq!(
        v2.chain_ids(),
        &[
            MandateId([0x22; 32]),
            MandateId([0x22; 32]),
            MandateId([0x11; 32])
        ]
    );
    assert_eq!(v2.as_v2().unwrap().encode(), f2);
    assert_vector_view(&v2, &TWO_SUMS);
    c2.verify_tip(Some(h2)).unwrap();
    emit_prepare_row_verified("P12_ids_22_22_11", &f2, &v2);

    let mut dup = RawFrameBuilder::permit_two_sum(None);
    dup.chain_ids = vec![[0x22; 32], [0x11; 32], [0x22; 32]];
    dup.groups.push(([0x22; 32], 1, vec![]));
    let mut c_dup = ReceiptCursor::new();
    assert_eq!(
        c_dup.append(ReceiptInput::V2(&dup.seal().0)),
        Err(ReceiptError::DuplicateChargeKey)
    );
    assert_eq!(c_dup.last_hash(), None);

    let max_lit = "170141183460469231731687303715884105727.0";
    let mut bmax = RawFrameBuilder::one_hop_permit();
    bmax.groups[0].2 = vec![("USD".into(), "resource.amount".into(), max_lit.into())];
    let (fmax, hmax) = bmax.seal();
    let dmax = ReceiptV2::decode(&fmax).expect("max scale-zero mantissa decodes");
    assert_eq!(dmax.encode(), fmax);
    assert_eq!(dmax.receipt_hash(), hmax);
    assert_eq!(dmax.charges()[0].sums()[0].amount().mantissa(), i128::MAX);
    assert_eq!(dmax.charges()[0].sums()[0].amount().scale(), 0);
}

#[test]
fn t006_single_field_mutations_against_original_hash_all_fail() {
    let base = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    let (orig_frame, orig_hash) = base.seal();
    let orig_trailer = *orig_hash.as_bytes();
    let intact = ReceiptV2::decode(&orig_frame).unwrap();
    assert_eq!(intact.receipt_hash(), orig_hash);
    assert_eq!(intact.encode(), orig_frame);

    let mut bad_ver = orig_frame.clone();
    bad_ver[18] = b'3';
    assert_eq!(
        ReceiptV2::decode(&bad_ver),
        Err(ReceiptError::UnsupportedVersion)
    );

    let mut bad_trailer = orig_frame.clone();
    let last = bad_trailer.len() - 1;
    bad_trailer[last] ^= 0x01;
    assert_eq!(
        ReceiptV2::decode(&bad_trailer),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_prev = RawFrameBuilder::permit_one_sum(Some([0x19; 32]));
    assert_eq!(
        ReceiptV2::decode(&m_prev.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );
    m_prev.prev = None;
    assert_eq!(
        ReceiptV2::decode(&m_prev.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_chain = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_chain.chain_ids.reverse();
    assert_eq!(
        ReceiptV2::decode(&m_chain.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_actor = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_actor.actor_value = "other".to_string();
    assert_eq!(
        ReceiptV2::decode(&m_actor.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_action = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_action.action = "repo.write".to_string();
    assert_eq!(
        ReceiptV2::decode(&m_action.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_kind = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_kind.resource_kind = "issue".to_string();
    assert_eq!(
        ReceiptV2::decode(&m_kind.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_rid = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_rid.resource_id = "other".to_string();
    assert_eq!(
        ReceiptV2::decode(&m_rid.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_ts = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_ts.timestamp += 1;
    assert_eq!(
        ReceiptV2::decode(&m_ts.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );
}

#[test]
fn t006_single_charge_and_verdict_mutations_against_original_hash() {
    let base = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    let (_, orig_hash) = base.seal();
    let orig_trailer = *orig_hash.as_bytes();

    let mut m_mandate = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_mandate.groups[0].0 = [0x12; 32];
    assert_eq!(
        ReceiptV2::decode(&m_mandate.with_trailer(orig_trailer)),
        Err(ReceiptError::PermitChargeSetMismatch)
    );

    let mut m_calls = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_calls.groups[0].1 = 2;
    assert_eq!(
        ReceiptV2::decode(&m_calls.with_trailer(orig_trailer)),
        Err(ReceiptError::InvalidCallIncrement)
    );

    let mut m_unit = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_unit.groups[0].2[0].0 = "EUR".to_string();
    assert_eq!(
        ReceiptV2::decode(&m_unit.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_field = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_field.groups[0].2[0].1 = "resource.total".to_string();
    assert_eq!(
        ReceiptV2::decode(&m_field.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_dec = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_dec.groups[0].2[0].2 = "0.0000000000000000000000000002".to_string();
    assert_eq!(
        ReceiptV2::decode(&m_dec.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let mut m_ev = RawFrameBuilder::permit_one_sum(Some([0x10; 32]));
    m_ev.evidence = Some([0x34; 32]);
    assert_eq!(
        ReceiptV2::decode(&m_ev.with_trailer(orig_trailer)),
        Err(ReceiptError::HashMismatch)
    );

    let (_, deny_hash) = RawFrameBuilder::denial(28, Some([0x33; 32])).seal();
    let mut m_code = RawFrameBuilder::denial(27, Some([0x33; 32]));
    assert_eq!(
        ReceiptV2::decode(&m_code.with_trailer(*deny_hash.as_bytes())),
        Err(ReceiptError::HashMismatch)
    );
    m_code.verdict_flag = 0;
    m_code.refusal_code = None;
    assert_eq!(
        ReceiptV2::decode(&m_code.with_trailer(*deny_hash.as_bytes())),
        Err(ReceiptError::PermitChargeSetMismatch)
    );
}

#[test]
fn t006_version_header_short_domain_and_flag_matrix() {
    let (genesis, gen_tip) = RawFrameBuilder::permit_two_sum(None).seal();
    let (succ, succ_tip) = RawFrameBuilder::permit_one_sum(Some(*gen_tip.as_bytes())).seal();

    for (prefix, good, tip) in [
        (None, &genesis, gen_tip),
        (Some(genesis.as_slice()), &succ, succ_tip),
    ] {
        assert_cursor_refusal_and_recovery(
            prefix,
            b"HANDFEST-REC",
            good,
            ReceiptError::MalformedFraming(FramingError::Truncated),
            "malformed receipt framing: truncated receipt frame",
            tip,
        );
        assert_cursor_refusal_and_recovery(
            prefix,
            b"HANDXEST-REC",
            good,
            ReceiptError::InvalidHeader,
            "invalid receipt header",
            tip,
        );
    }

    let header_cases: &[(&[u8], ReceiptError, &str)] = &[
        (
            b"HANDFEST-RECEIPT-v\0",
            ReceiptError::InvalidHeader,
            "invalid receipt header",
        ),
        (
            b"HANDFEST-RECEIPT-v02\0",
            ReceiptError::InvalidHeader,
            "invalid receipt header",
        ),
        (
            b"HANDFEST-RECEIPT-v2x\0",
            ReceiptError::InvalidHeader,
            "invalid receipt header",
        ),
        (
            b"HANDFEST-RECEIPT-v-2\0",
            ReceiptError::InvalidHeader,
            "invalid receipt header",
        ),
        (
            b"HANDFEST-RECEIPT-v0\0",
            ReceiptError::UnsupportedVersion,
            "unsupported receipt version",
        ),
        (
            b"HANDFEST-RECEIPT-v1\0",
            ReceiptError::UnsupportedVersion,
            "unsupported receipt version",
        ),
        (
            b"HANDFEST-RECEIPT-v3\0",
            ReceiptError::UnsupportedVersion,
            "unsupported receipt version",
        ),
        // A shared leading or trailing digit cannot select the v2 decoder.
        (
            b"HANDFEST-RECEIPT-v12\0",
            ReceiptError::UnsupportedVersion,
            "unsupported receipt version",
        ),
        (
            b"HANDFEST-RECEIPT-v20\0",
            ReceiptError::UnsupportedVersion,
            "unsupported receipt version",
        ),
        (
            b"HANDFEST-RECEIPT-v22\0",
            ReceiptError::UnsupportedVersion,
            "unsupported receipt version",
        ),
        (
            b"HANDFEST-RECEIPT-v18446744073709551616\0",
            ReceiptError::UnsupportedVersion,
            "unsupported receipt version",
        ),
    ];
    for &(hdr, err, disp) in header_cases {
        let mut body = hdr.to_vec();
        body.extend_from_slice(&genesis[RECEIPT_V2_DOMAIN.len()..genesis.len() - 32]);
        let (rehashed, _) = oracle::rehash_body(&body);
        for input in [rehashed.as_slice(), hdr] {
            assert_cursor_refusal_and_recovery(None, input, &genesis, err, disp, gen_tip);
            assert_cursor_refusal_and_recovery(Some(&genesis), input, &succ, err, disp, succ_tip);
        }
    }
}

#[test]
fn t006_unterminated_prefixes_and_option_verdict_flags() {
    let (genesis, gen_tip) = RawFrameBuilder::permit_two_sum(None).seal();
    let (succ, succ_tip) = RawFrameBuilder::permit_one_sum(Some(*gen_tip.as_bytes())).seal();
    let prefix_cases: &[(&[u8], ReceiptError, &str)] = &[
        (
            b"",
            ReceiptError::MalformedFraming(FramingError::Truncated),
            "malformed receipt framing: truncated receipt frame",
        ),
        (
            b"HANDFEST-RECEIPT-v",
            ReceiptError::MalformedFraming(FramingError::Truncated),
            "malformed receipt framing: truncated receipt frame",
        ),
        (
            b"HANDFEST-RECEIPT-v2",
            ReceiptError::MalformedFraming(FramingError::Truncated),
            "malformed receipt framing: truncated receipt frame",
        ),
        (
            b"HANDFEST-RECEIPT-v2x",
            ReceiptError::InvalidHeader,
            "invalid receipt header",
        ),
        (
            b"HANDFEST-RECEIPT-v0",
            ReceiptError::MalformedFraming(FramingError::Truncated),
            "malformed receipt framing: truncated receipt frame",
        ),
        (
            b"HANDFEST-RECEIPT-v02",
            ReceiptError::InvalidHeader,
            "invalid receipt header",
        ),
        (
            RECEIPT_V2_DOMAIN,
            ReceiptError::MalformedFraming(FramingError::Truncated),
            "malformed receipt framing: truncated receipt frame",
        ),
    ];
    for &(input, err, disp) in prefix_cases {
        assert_cursor_refusal_and_recovery(None, input, &genesis, err, disp, gen_tip);
        assert_cursor_refusal_and_recovery(Some(&genesis), input, &succ, err, disp, succ_tip);
    }

    let mut bad_prev_body = genesis[..genesis.len() - 32].to_vec();
    bad_prev_body[RECEIPT_V2_DOMAIN.len()] = 2;
    let (bad_prev, _) = oracle::rehash_body(&bad_prev_body);
    let mut bad_ev_body = genesis[..genesis.len() - 32].to_vec();
    let ev_flag_pos = bad_ev_body.len() - 33;
    assert_eq!(bad_ev_body[ev_flag_pos], 1);
    bad_ev_body[ev_flag_pos] = 2;
    let (bad_ev, _) = oracle::rehash_body(&bad_ev_body);
    let mut bad_verdict = RawFrameBuilder::one_hop_permit();
    bad_verdict.verdict_flag = 2;
    let (bad_v, _) = bad_verdict.seal();
    for (input, err, disp) in [
        (
            bad_prev.as_slice(),
            ReceiptError::MalformedFraming(FramingError::InvalidOptionFlag),
            "malformed receipt framing: invalid option presence flag",
        ),
        (
            bad_ev.as_slice(),
            ReceiptError::MalformedFraming(FramingError::InvalidOptionFlag),
            "malformed receipt framing: invalid option presence flag",
        ),
        (
            bad_v.as_slice(),
            ReceiptError::MalformedFraming(FramingError::InvalidVerdictFlag),
            "malformed receipt framing: invalid verdict flag",
        ),
    ] {
        assert_cursor_refusal_and_recovery(None, input, &genesis, err, disp, gen_tip);
        assert_cursor_refusal_and_recovery(Some(&genesis), input, &succ, err, disp, succ_tip);
    }
}

#[test]
fn t006_surplus_body_byte_trailing_bytes_before_hash_check() {
    let (gen416, gen_tip) = RawFrameBuilder::permit_one_sum(None).seal();
    assert_eq!(gen416.len(), 416);
    assert_eq!(
        encode_lower_hex(gen_tip.as_bytes()),
        "e039f002e538473ad84ac0db33fe989a2e3b85cc9563b264397bc4f75cfc2f26"
    );
    let mut ext_body = gen416[..gen416.len() - 32].to_vec();
    ext_body.push(0x00);
    let (fresh417, fresh_hash) = oracle::rehash_body(&ext_body);
    assert_eq!(fresh417.len(), 417);
    assert_eq!(
        encode_lower_hex(&fresh_hash),
        "6a4ea5a7365c2bc8c9006fc8f0af8971dc8f2e7bd7b7f4ada16b926b5d6eab5c"
    );
    let mut stale417 = ext_body;
    stale417.extend_from_slice(gen_tip.as_bytes());
    assert_eq!(stale417.len(), 417);
    assert_eq!(
        FramingError::TrailingBytes.to_string(),
        "trailing bytes in receipt body"
    );
    for bad in [&fresh417, &stale417] {
        assert_cursor_refusal_and_recovery(
            None,
            bad,
            &gen416,
            ReceiptError::MalformedFraming(FramingError::TrailingBytes),
            "malformed receipt framing: trailing bytes in receipt body",
            gen_tip,
        );
    }
}

#[test]
fn t006_complete_wire_code_table_0_through_255() {
    use support::fixtures::REFUSAL_TABLE;
    for byte in 0u8..=255u8 {
        let ev = if byte == 1 { None } else { Some([0x33; 32]) };
        let (frame, hash) = RawFrameBuilder::denial(byte, ev).seal();
        if let Some(&(_, expected, expected_name)) =
            REFUSAL_TABLE.iter().find(|&&(c, _, _)| c == byte)
        {
            let decoded = ReceiptV2::decode(&frame).expect("assigned code decodes");
            let VerdictV2::Deny(code) = decoded.verdict() else {
                panic!("expected denial");
            };
            assert_eq!(code, expected);
            assert_eq!(code.as_u8(), byte);
            assert_eq!(code.name(), expected_name);
            assert_eq!(decoded.encode(), frame);
            assert_eq!(decoded.receipt_hash(), hash);
        } else {
            assert_eq!(
                ReceiptV2::decode(&frame),
                Err(ReceiptError::InvalidRefusalCode)
            );
        }
    }
}

#[test]
fn t006_signed_and_noncanonical_decimals_and_empty_permit_chain() {
    let mut neg = RawFrameBuilder::permit_one_sum(None);
    neg.groups[0].2[0].2 = "-1.0".to_string();
    let (neg_frame, neg_hash) = neg.seal();
    assert_eq!(neg_frame.len(), 390);
    assert_eq!(
        neg_hash,
        hex32("f2540a9632a7bab29221d0a9b44789948cded08979960a7f952436c16666e514")
    );
    let mut cursor = ReceiptCursor::new();
    let res = cursor.append(ReceiptInput::V2(&neg_frame));
    assert_eq!(res, Err(ReceiptError::InvalidChargeDecimal));
    assert_eq!(cursor.last_hash(), None);
    emit_prepare_row_cursor_result("P05_negative_delta", &neg_frame, &res);

    for bad_dec in ["1.00", "-0.0", "01.0", "1", "abc"] {
        let mut b = RawFrameBuilder::permit_one_sum(None);
        b.groups[0].2[0].2 = bad_dec.to_string();
        assert_eq!(
            cursor.append(ReceiptInput::V2(&b.seal().0)),
            Err(ReceiptError::InvalidChargeDecimal)
        );
        assert_eq!(cursor.last_hash(), None);
    }

    for good_dec in ["0.0", "1.0"] {
        let mut b = RawFrameBuilder::permit_one_sum(None);
        b.groups[0].2[0].2 = good_dec.to_string();
        let (frame, hash) = b.seal();
        let mut c = ReceiptCursor::new();
        let v = c.append(ReceiptInput::V2(&frame)).unwrap();
        let ChargeKnowledge::Known(groups) = v.charges() else {
            panic!("expected known charges");
        };
        assert_eq!(
            groups[0].sums()[0].amount(),
            Decimal::parse(good_dec).unwrap()
        );
        c.verify_tip(Some(hash)).unwrap();
    }

    let mut empty_permit = RawFrameBuilder::one_hop_permit();
    empty_permit.chain_ids.clear();
    empty_permit.groups.clear();
    let mut recovery = ReceiptCursor::new();
    assert_eq!(
        recovery.append(ReceiptInput::V2(&empty_permit.seal().0)),
        Err(ReceiptError::EmptyPermitChain)
    );
    assert_eq!(recovery.last_hash(), None);

    let (ok_frame, ok_hash) = RawFrameBuilder::one_hop_permit().seal();
    recovery.append(ReceiptInput::V2(&ok_frame)).unwrap();
    recovery.verify_tip(Some(ok_hash)).unwrap();
}

#[test]
fn t006_decoder_timestamp_matrix_and_request_sum_key_grammar() {
    for out_ts in [MIN_RFC3339_TIMESTAMP - 1, MAX_RFC3339_TIMESTAMP + 1] {
        let mut c = ReceiptCursor::new();
        let mut pg = RawFrameBuilder::denial(RefusalCode::PreGate.as_u8(), None);
        pg.timestamp = out_ts;
        assert_eq!(
            c.append(ReceiptInput::V2(&pg.seal().0)),
            Err(ReceiptError::InvalidReceiptField(ReceiptField::Timestamp))
        );
        assert_eq!(c.last_hash(), None);

        let mut perm = RawFrameBuilder::one_hop_permit();
        perm.timestamp = out_ts;
        assert_eq!(
            c.append(ReceiptInput::V2(&perm.seal().0)),
            Err(ReceiptError::InvalidReceiptField(ReceiptField::Timestamp))
        );
        assert_eq!(c.last_hash(), None);

        let mut inv = RawFrameBuilder::denial(RefusalCode::InvalidTime.as_u8(), Some([0x33; 32]));
        inv.timestamp = out_ts;
        let (it_frame, it_hash) = inv.seal();
        let view = c.append(ReceiptInput::V2(&it_frame)).unwrap();
        assert_eq!(view.timestamp(), out_ts);
        assert_eq!(
            view.verdict(),
            VerifiedVerdict::V2(VerdictV2::Deny(RefusalCode::InvalidTime))
        );
        assert_eq!(view.charges(), ChargeKnowledge::Known(&[]));
        assert_eq!(
            view.evidence(),
            EvidenceKnowledge::Evaluated(EvidenceDigest([0x33; 32]))
        );
        c.verify_tip(Some(it_hash)).unwrap();
    }

    for ts in [
        MIN_RFC3339_TIMESTAMP - 1,
        MAX_RFC3339_TIMESTAMP + 1,
        i64::MIN,
        i64::MAX,
    ] {
        let mut ec = RawFrameBuilder::denial(RefusalCode::EmptyChain.as_u8(), Some([0x33; 32]));
        ec.chain_ids.clear();
        ec.timestamp = ts;
        let (f, h) = ec.seal();
        let mut c = ReceiptCursor::new();
        assert_eq!(c.append(ReceiptInput::V2(&f)).unwrap().timestamp(), ts);
        c.verify_tip(Some(h)).unwrap();
    }

    for edge_ts in [MIN_RFC3339_TIMESTAMP, MAX_RFC3339_TIMESTAMP] {
        let mut pg = RawFrameBuilder::denial(RefusalCode::PreGate.as_u8(), None);
        pg.timestamp = edge_ts;
        assert_eq!(
            ReceiptV2::decode(&pg.seal().0).unwrap().timestamp(),
            edge_ts
        );

        let mut perm = RawFrameBuilder::one_hop_permit();
        perm.timestamp = edge_ts;
        assert_eq!(
            ReceiptV2::decode(&perm.seal().0).unwrap().timestamp(),
            edge_ts
        );
    }
}

#[test]
fn t006_request_and_sum_key_grammar_and_second_actor_scheme() {
    let bad_fields: Vec<FieldMutator> = vec![
        (
            Box::new(|b| b.action = "repo.*".into()),
            ReceiptError::InvalidReceiptField(ReceiptField::Action),
        ),
        (
            Box::new(|b| b.action = "repo..read".into()),
            ReceiptError::InvalidReceiptField(ReceiptField::Action),
        ),
        (
            Box::new(|b| b.resource_kind = "bad.kind".into()),
            ReceiptError::InvalidReceiptField(ReceiptField::ResourceKind),
        ),
        (
            Box::new(|b| b.resource_id = "bad\u{0001}id".into()),
            ReceiptError::InvalidReceiptField(ReceiptField::ResourceId),
        ),
        (
            Box::new(|b| b.resource_id = "bad\u{0085}id".into()),
            ReceiptError::InvalidReceiptField(ReceiptField::ResourceId),
        ),
        (
            Box::new(|b| b.actor_scheme = "9key".into()),
            ReceiptError::InvalidReceiptField(ReceiptField::ActorScheme),
        ),
        (
            Box::new(|b| b.actor_value = "".into()),
            ReceiptError::InvalidReceiptField(ReceiptField::ActorValue),
        ),
        (
            Box::new(|b| b.actor_value = "a,b".into()),
            ReceiptError::InvalidReceiptField(ReceiptField::ActorValue),
        ),
        (
            Box::new(|b| b.groups[0].2[0].0 = "bad.unit".into()),
            ReceiptError::InvalidChargeKey(ChargeKeyField::Unit),
        ),
        (
            Box::new(|b| b.groups[0].2[0].1 = "resource..amount".into()),
            ReceiptError::InvalidChargeKey(ChargeKeyField::Field),
        ),
    ];
    for (mutate, expected_err) in bad_fields {
        let mut b = RawFrameBuilder::one_hop_permit();
        mutate(&mut b);
        let mut c = ReceiptCursor::new();
        assert_eq!(c.append(ReceiptInput::V2(&b.seal().0)), Err(expected_err));
        c.verify_tip(None).unwrap();
    }

    let mut unicode_perm = RawFrameBuilder::one_hop_permit();
    unicode_perm.resource_id = "org/\"café\"\\path".to_string();
    let (uf, uh) = unicode_perm.seal();
    let mut uc = ReceiptCursor::new();
    let uv = uc.append(ReceiptInput::V2(&uf)).unwrap();
    assert_eq!(
        uv.resource(),
        ReceiptResource::Structured {
            kind: "repo",
            id: "org/\"café\"\\path"
        }
    );
    uc.verify_tip(Some(uh)).unwrap();

    for (code, ev) in [
        (RefusalCode::PreGate.as_u8(), None),
        (RefusalCode::InvalidAction.as_u8(), Some([0x33; 32])),
        (RefusalCode::InvalidResourceKind.as_u8(), Some([0x33; 32])),
        (RefusalCode::InvalidResourceId.as_u8(), Some([0x33; 32])),
    ] {
        let mut bad_actor = RawFrameBuilder::denial(code, ev);
        bad_actor.actor_scheme = "9key".into();
        assert_eq!(
            ReceiptV2::decode(&bad_actor.seal().0),
            Err(ReceiptError::InvalidReceiptField(ReceiptField::ActorScheme))
        );

        let mut raw_req = RawFrameBuilder::denial(code, ev);
        raw_req.action = "repo.*\n".into();
        raw_req.resource_kind = "bad.kind\n".into();
        raw_req.resource_id = "bad\u{0001}\u{0085}\n".into();
        let d = ReceiptV2::decode(&raw_req.seal().0).expect("denial keeps raw rejected UTF-8");
        assert_eq!(d.action(), "repo.*\n");
        assert_eq!(d.resource_kind(), "bad.kind\n");
        assert_eq!(d.resource_id(), "bad\u{0001}\u{0085}\n");
    }

    let mut other_scheme = RawFrameBuilder::permit_two_sum(None);
    other_scheme.actor_scheme = "other".into();
    let (of, oh) = other_scheme.seal();
    assert_eq!(of.len(), 458);
    assert_eq!(
        oh,
        hex32("d371a76a1927ce097bccf12d8afbf3c322474cc2063fe380e427a49ed96a130c")
    );
    let mut oc = ReceiptCursor::new();
    let ov = oc.append(ReceiptInput::V2(&of)).unwrap();
    assert_eq!(ov.actor_key(), &KeyId::new("other", "fixture").unwrap());
    assert_eq!(ov.as_v2().unwrap().encode(), of);
    oc.verify_tip(Some(oh)).unwrap();
    emit_prepare_row_verified("P18_scheme_other", &of, &ov);
}

#[test]
fn t006_domain_shape_matrix_and_synthetic_v2_cursor_links() {
    let mut unsorted_g = RawFrameBuilder::permit_one_sum(None);
    unsorted_g.groups.reverse();
    assert_eq!(
        ReceiptV2::decode(&unsorted_g.seal().0),
        Err(ReceiptError::NonCanonicalChargeOrder)
    );

    let mut dup_g = RawFrameBuilder::permit_one_sum(None);
    dup_g.groups.push(([0x11; 32], 1, vec![]));
    assert_eq!(
        ReceiptV2::decode(&dup_g.seal().0),
        Err(ReceiptError::DuplicateChargeKey)
    );

    for second_amt in ["1.0", "2.0"] {
        let mut dup_s = RawFrameBuilder::one_hop_permit();
        dup_s.groups[0]
            .2
            .push(("USD".into(), "resource.amount".into(), second_amt.into()));
        assert_eq!(
            ReceiptV2::decode(&dup_s.seal().0),
            Err(ReceiptError::DuplicateChargeKey)
        );
    }

    let mut missing_g = RawFrameBuilder::permit_one_sum(None);
    missing_g.groups.pop();
    assert_eq!(
        ReceiptV2::decode(&missing_g.seal().0),
        Err(ReceiptError::PermitChargeSetMismatch)
    );

    let mut extra_g = RawFrameBuilder::one_hop_permit();
    extra_g.groups.push(([0x22; 32], 1, vec![]));
    assert_eq!(
        ReceiptV2::decode(&extra_g.seal().0),
        Err(ReceiptError::PermitChargeSetMismatch)
    );

    let mut sub1 = RawFrameBuilder::one_hop_permit();
    sub1.groups[0].0 = [0x99; 32];
    let mut c_sub = ReceiptCursor::new();
    assert_eq!(
        c_sub.append(ReceiptInput::V2(&sub1.seal().0)),
        Err(ReceiptError::PermitChargeSetMismatch)
    );
    assert_eq!(c_sub.last_hash(), None);
    let (ok1, ok1_hash) = RawFrameBuilder::one_hop_permit().seal();
    c_sub.append(ReceiptInput::V2(&ok1)).unwrap();
    c_sub.verify_tip(Some(ok1_hash)).unwrap();

    let mut sub2 = RawFrameBuilder::permit_one_sum(None);
    sub2.groups[1].0 = [0x33; 32];
    assert_eq!(
        ReceiptV2::decode(&sub2.seal().0),
        Err(ReceiptError::PermitChargeSetMismatch)
    );

    for bad_calls in [0u64, 2u64] {
        let mut b = RawFrameBuilder::one_hop_permit();
        b.groups[0].1 = bad_calls;
        assert_eq!(
            ReceiptV2::decode(&b.seal().0),
            Err(ReceiptError::InvalidCallIncrement)
        );
    }

    let mut deny_charged =
        RawFrameBuilder::denial(RefusalCode::SumQuotaExceeded.as_u8(), Some([0x33; 32]));
    deny_charged.groups.push(([0x11; 32], 1, vec![]));
    assert_eq!(
        ReceiptV2::decode(&deny_charged.seal().0),
        Err(ReceiptError::ChargesOnDenial)
    );

    let mut perm_no_ev = RawFrameBuilder::one_hop_permit();
    perm_no_ev.evidence = None;
    assert_eq!(
        ReceiptV2::decode(&perm_no_ev.seal().0),
        Err(ReceiptError::InvalidEvidencePresence)
    );

    assert_eq!(
        ReceiptV2::decode(
            &RawFrameBuilder::denial(RefusalCode::PredicateFailed.as_u8(), None)
                .seal()
                .0
        ),
        Err(ReceiptError::InvalidEvidencePresence)
    );
    assert_eq!(
        ReceiptV2::decode(
            &RawFrameBuilder::denial(RefusalCode::PreGate.as_u8(), Some([0x33; 32]))
                .seal()
                .0
        ),
        Err(ReceiptError::InvalidEvidencePresence)
    );
}

#[test]
fn t006_synthetic_v2_cursor_links_and_tip_matrix() {
    let (genesis_frame, genesis_tip) = RawFrameBuilder::permit_two_sum(None).seal();
    assert_eq!(genesis_frame.len(), 460);
    assert_eq!(
        genesis_tip,
        hex32("a9ab0b08c00737638d6bf2b39d12784df317c6f382f972d2e760f17eb6128a59")
    );
    let (succ_frame, succ_tip) =
        RawFrameBuilder::permit_one_sum(Some(*genesis_tip.as_bytes())).seal();
    assert_eq!(succ_frame.len(), 448);
    assert_eq!(
        succ_tip,
        hex32("8730918ccbd731ce5c47b49b4f4c836554f574268e04b2bca8cbff892a314930")
    );

    let mut cursor = ReceiptCursor::new();
    cursor.verify_tip(None).unwrap();
    assert_eq!(
        cursor.verify_tip(Some(genesis_tip)),
        Err(ReceiptError::TipMismatch)
    );
    assert_eq!(
        cursor.append(ReceiptInput::V2(&succ_frame)),
        Err(ReceiptError::PredecessorMismatch)
    );
    assert_eq!((cursor.last_hash(), cursor.last_version()), (None, None));
    cursor.verify_tip(None).unwrap();

    let gv = cursor.append(ReceiptInput::V2(&genesis_frame)).unwrap();
    assert_eq!(gv.version(), ReceiptVersion::V2);
    cursor.verify_tip(Some(genesis_tip)).unwrap();
    emit_prepare_row_verified("P03_two_sum_genesis", &genesis_frame, &gv);
    assert_eq!(cursor.verify_tip(None), Err(ReceiptError::TipMismatch));
    assert_eq!(
        cursor.verify_tip(Some(MandateId([0xEE; 32]))),
        Err(ReceiptError::TipMismatch)
    );

    assert_eq!(
        cursor.append(ReceiptInput::V2(&genesis_frame)),
        Err(ReceiptError::PredecessorMismatch)
    );
    cursor.verify_tip(Some(genesis_tip)).unwrap();

    let (wrong_link, _) = RawFrameBuilder::permit_one_sum(Some([0xAA; 32])).seal();
    assert_eq!(
        cursor.append(ReceiptInput::V2(&wrong_link)),
        Err(ReceiptError::PredecessorMismatch)
    );
    cursor.verify_tip(Some(genesis_tip)).unwrap();

    cursor.append(ReceiptInput::V2(&succ_frame)).unwrap();
    cursor.verify_tip(Some(succ_tip)).unwrap();
    assert_eq!(
        cursor.verify_tip(Some(genesis_tip)),
        Err(ReceiptError::TipMismatch)
    );
    assert_eq!(cursor.verify_tip(None), Err(ReceiptError::TipMismatch));

    let pair = [
        ReceiptInput::V2(&genesis_frame),
        ReceiptInput::V2(&succ_frame),
    ];
    assert_eq!(verify_receipt_chain([], None), Ok(Vec::new()));
    assert_eq!(
        verify_receipt_chain([], Some(genesis_tip)),
        Err(ReceiptError::TipMismatch)
    );
    for wrong_tip in [None, Some(genesis_tip), Some(MandateId([0xEE; 32]))] {
        assert_eq!(
            verify_receipt_chain(pair, wrong_tip),
            Err(ReceiptError::TipMismatch)
        );
    }
    assert_eq!(
        verify_receipt_chain([pair[0], ReceiptInput::V2(&wrong_link)], None),
        Err(ReceiptError::PredecessorMismatch)
    );
    let views = verify_receipt_chain(pair, Some(succ_tip)).unwrap();
    assert_eq!(views.len(), 2);
    assert_eq!(
        encode_lower_hex(views[1].receipt_hash().as_bytes()),
        "8730918ccbd731ce5c47b49b4f4c836554f574268e04b2bca8cbff892a314930"
    );
    emit_prepare_row_verified("P04_linked_one_sum", &succ_frame, &views[1]);
}

#[test]
fn t006_exhaustive_raw_and_freshly_hashed_prefix_truncation_sweeps() {
    let (v_none, tip_none) = RawFrameBuilder::permit_one_sum(None).seal();
    let (v_10, _) = RawFrameBuilder::permit_one_sum(Some([0x10; 32])).seal();
    let (v_11, _) = RawFrameBuilder::permit_one_sum(Some([0x11; 32])).seal();
    assert_eq!((v_none.len(), v_10.len(), v_11.len()), (416, 448, 448));

    let mut raw_count = 0usize;
    let mut hashed_count = 0usize;
    let trunc_err = ReceiptError::MalformedFraming(FramingError::Truncated);

    for vec_frame in [&v_none, &v_10, &v_11] {
        for cut in 0..vec_frame.len() {
            let prefix = &vec_frame[..cut];
            assert_eq!(ReceiptV2::decode(prefix), Err(trunc_err), "raw cut {cut}");
            let mut cursor = ReceiptCursor::new();
            assert_eq!(cursor.append(ReceiptInput::V2(prefix)), Err(trunc_err));
            assert_eq!((cursor.last_hash(), cursor.last_version()), (None, None));
            cursor.append(ReceiptInput::V2(&v_none)).unwrap();
            cursor.verify_tip(Some(tip_none)).unwrap();
            raw_count += 1;
        }
        for cut in RECEIPT_V2_DOMAIN.len()..(vec_frame.len() - 32) {
            let (hashed, _) = oracle::rehash_body(&vec_frame[..cut]);
            assert_eq!(
                ReceiptV2::decode(&hashed),
                Err(trunc_err),
                "hashed cut {cut}"
            );
            let mut cursor = ReceiptCursor::new();
            assert_eq!(cursor.append(ReceiptInput::V2(&hashed)), Err(trunc_err));
            assert_eq!((cursor.last_hash(), cursor.last_version()), (None, None));
            cursor.append(ReceiptInput::V2(&v_none)).unwrap();
            cursor.verify_tip(Some(tip_none)).unwrap();
            hashed_count += 1;
        }
    }
    assert_eq!(raw_count, 1_312);
    assert_eq!(hashed_count, 1_156);
}

#[test]
fn t006_all_five_display_contracts() {
    let expected_codes = [
        (RefusalCode::PreGate, "PreGate"),
        (RefusalCode::InvalidMandate, "InvalidMandate"),
        (RefusalCode::EmptyChain, "EmptyChain"),
        (RefusalCode::InvalidTime, "InvalidTime"),
        (RefusalCode::InvalidRoot, "InvalidRoot"),
        (RefusalCode::InvalidProof, "InvalidProof"),
        (RefusalCode::Attenuation, "Attenuation"),
        (RefusalCode::ActorMismatch, "ActorMismatch"),
        (RefusalCode::RevokedMandate, "RevokedMandate"),
        (RefusalCode::RevokedKey, "RevokedKey"),
        (RefusalCode::InvalidAction, "InvalidAction"),
        (RefusalCode::InvalidResourceKind, "InvalidResourceKind"),
        (RefusalCode::InvalidResourceId, "InvalidResourceId"),
        (RefusalCode::ActionOutsideMandate, "ActionOutsideMandate"),
        (
            RefusalCode::ResourceOutsideMandate,
            "ResourceOutsideMandate",
        ),
        (RefusalCode::MissingPredicateFact, "MissingPredicateFact"),
        (
            RefusalCode::InvalidPredicateFactType,
            "InvalidPredicateFactType",
        ),
        (
            RefusalCode::InvalidPredicateTimestamp,
            "InvalidPredicateTimestamp",
        ),
        (RefusalCode::PredicateFailed, "PredicateFailed"),
        (RefusalCode::CallCounterOverflow, "CallCounterOverflow"),
        (RefusalCode::CallQuotaExhausted, "CallQuotaExhausted"),
        (RefusalCode::InvalidSumLimit, "InvalidSumLimit"),
        (RefusalCode::MissingSumFact, "MissingSumFact"),
        (RefusalCode::InvalidSumFactType, "InvalidSumFactType"),
        (RefusalCode::NegativeSumFact, "NegativeSumFact"),
        (RefusalCode::NegativePriorSum, "NegativePriorSum"),
        (RefusalCode::SumOverflow, "SumOverflow"),
        (RefusalCode::SumQuotaExceeded, "SumQuotaExceeded"),
        (RefusalCode::TrustPolicy, "TrustPolicy"),
    ];
    for (code, expected) in expected_codes {
        assert_eq!(code.to_string(), expected);
    }
    // The wire table states the names of the codes that profiled decisions added.
    let added = support::codes::REFUSAL_TABLE[expected_codes.len()..].iter();
    assert_eq!(added.len(), 18);
    for (byte, code, expected) in added {
        assert_eq!(code.to_string(), *expected, "{byte}");
    }
    for (field, expected) in [
        (ReceiptField::ActorScheme, "actor scheme"),
        (ReceiptField::ActorValue, "actor value"),
        (ReceiptField::Action, "action"),
        (ReceiptField::ResourceKind, "resource kind"),
        (ReceiptField::ResourceId, "resource ID"),
        (ReceiptField::Timestamp, "timestamp"),
    ] {
        assert_eq!(field.to_string(), expected);
        assert_eq!(
            ReceiptError::InvalidReceiptField(field).to_string(),
            format!("invalid receipt {expected}")
        );
    }
    for (field, expected) in [
        (ChargeKeyField::Unit, "unit"),
        (ChargeKeyField::Field, "field"),
    ] {
        assert_eq!(field.to_string(), expected);
        assert_eq!(
            ReceiptError::InvalidChargeKey(field).to_string(),
            format!("invalid charge {expected}")
        );
    }
}

#[test]
fn t006_framing_and_receipt_error_display_contracts() {
    for (err, expected) in [
        (FramingError::Truncated, "truncated receipt frame"),
        (
            FramingError::LengthOverflow,
            "length or count overflow in receipt frame",
        ),
        (
            FramingError::TrailingBytes,
            "trailing bytes in receipt body",
        ),
        (
            FramingError::InvalidOptionFlag,
            "invalid option presence flag",
        ),
        (FramingError::InvalidVerdictFlag, "invalid verdict flag"),
        (
            FramingError::InvalidUtf8,
            "invalid UTF-8 string in receipt frame",
        ),
    ] {
        assert_eq!(err.to_string(), expected);
        assert_eq!(
            ReceiptError::MalformedFraming(err).to_string(),
            format!("malformed receipt framing: {expected}")
        );
    }
    for (err, expected) in [
        (ReceiptError::InvalidHeader, "invalid receipt header"),
        (
            ReceiptError::UnsupportedVersion,
            "unsupported receipt version",
        ),
        (
            ReceiptError::InvalidRefusalCode,
            "invalid receipt refusal code",
        ),
        (ReceiptError::InvalidChargeDecimal, "invalid charge decimal"),
        (ReceiptError::DuplicateChargeKey, "duplicate charge key"),
        (
            ReceiptError::NonCanonicalChargeOrder,
            "noncanonical charge order",
        ),
        (ReceiptError::InvalidCallIncrement, "invalid call increment"),
        (ReceiptError::EmptyPermitChain, "empty permit chain"),
        (
            ReceiptError::PermitChargeSetMismatch,
            "permit charge set mismatch",
        ),
        (ReceiptError::ChargesOnDenial, "charges on denial"),
        (
            ReceiptError::InvalidEvidencePresence,
            "invalid evidence presence",
        ),
        (ReceiptError::HashMismatch, "receipt hash mismatch"),
        (
            ReceiptError::PredecessorMismatch,
            "receipt predecessor mismatch",
        ),
        (
            ReceiptError::VersionRegression,
            "receipt version regression",
        ),
        (ReceiptError::TipMismatch, "receipt tip mismatch"),
    ] {
        assert_eq!(err.to_string(), expected);
        assert!(err.source().is_none());
    }
    let digest = EvidenceDigest([0xAB; 32]);
    assert_eq!(digest.to_string(), format!("sha256:{}", "ab".repeat(32)));
    assert_eq!(
        format!("{digest:?}"),
        format!(r#"EvidenceDigest("sha256:{}")"#, "ab".repeat(32))
    );
}

fn assert_redacted_error_chain(
    bad: &[u8],
    good: &[u8],
    good_tip: MandateId,
    expected_err: ReceiptError,
    expected_disp: &str,
    markers: &[&str],
) {
    let assert_redacted = |err: &dyn std::error::Error| {
        for text in [err.to_string(), format!("{err:?}"), format!("{err:#?}")] {
            for marker in markers.iter().chain(&["AstError"]) {
                assert!(!text.contains(marker), "input in diagnostic");
            }
        }
    };
    let dec_err = ReceiptV2::decode(bad).unwrap_err();
    assert_eq!(dec_err, expected_err);
    assert_eq!(dec_err.to_string(), expected_disp);
    assert_redacted(&dec_err);
    assert!(dec_err.source().is_none());

    let mut cursor = ReceiptCursor::new();
    let app_err = cursor.append(ReceiptInput::V2(bad)).unwrap_err();
    assert_eq!(app_err, expected_err);
    let mut cur: Option<&dyn std::error::Error> = Some(&app_err);
    while let Some(e) = cur {
        assert_redacted(e);
        cur = e.source();
    }
    assert!(app_err.source().is_none());
    assert_eq!((cursor.last_hash(), cursor.last_version()), (None, None));
    cursor.append(ReceiptInput::V2(good)).unwrap();
    cursor.verify_tip(Some(good_tip)).unwrap();
}

#[test]
fn t006_redacted_actor_charge_key_and_decimal_diagnostics_and_v2_views() {
    let (good, good_tip) = RawFrameBuilder::permit_one_sum(None).seal();

    let scheme_marker = "private scheme 109";
    assert!(KeyId::new(scheme_marker, "fixture")
        .unwrap_err()
        .to_string()
        .contains(scheme_marker));
    let mut bad_s = RawFrameBuilder::permit_one_sum(None);
    bad_s.actor_scheme = scheme_marker.into();
    assert_redacted_error_chain(
        &bad_s.seal().0,
        &good,
        good_tip,
        ReceiptError::InvalidReceiptField(ReceiptField::ActorScheme),
        "invalid receipt actor scheme",
        &["private", "scheme 109"],
    );

    let val_marker = "private value 109";
    assert!(KeyId::new("ed25519", val_marker)
        .unwrap_err()
        .to_string()
        .contains(val_marker));
    let mut bad_v = RawFrameBuilder::permit_one_sum(None);
    bad_v.actor_value = val_marker.into();
    assert_redacted_error_chain(
        &bad_v.seal().0,
        &good,
        good_tip,
        ReceiptError::InvalidReceiptField(ReceiptField::ActorValue),
        "invalid receipt actor value",
        &["private", "value 109"],
    );

    // Each distinctive component counts as a leak on its own.
    let mut bad_u = RawFrameBuilder::permit_one_sum(None);
    bad_u.groups[0].2[0].0 = "private.unit109".into();
    assert_redacted_error_chain(
        &bad_u.seal().0,
        &good,
        good_tip,
        ReceiptError::InvalidChargeKey(ChargeKeyField::Unit),
        "invalid charge unit",
        &["private", "unit109"],
    );
    let mut bad_u2 = RawFrameBuilder::permit_one_sum(None);
    bad_u2.groups[0].2[0].0 = "bad.unit".into();
    let err = ReceiptV2::decode(&bad_u2.seal().0).unwrap_err();
    assert_eq!(err, ReceiptError::InvalidChargeKey(ChargeKeyField::Unit));
    assert_eq!(err.to_string(), "invalid charge unit");
    assert_eq!(format!("{err:?}"), "InvalidChargeKey(Unit)");

    let mut bad_f = RawFrameBuilder::permit_one_sum(None);
    bad_f.groups[0].2[0].1 = "resource..private_field109".into();
    assert_redacted_error_chain(
        &bad_f.seal().0,
        &good,
        good_tip,
        ReceiptError::InvalidChargeKey(ChargeKeyField::Field),
        "invalid charge field",
        &["resource", "private", "field109"],
    );
    let mut bad_f2 = RawFrameBuilder::permit_one_sum(None);
    bad_f2.groups[0].2[0].1 = "resource..amount".into();
    let err = ReceiptV2::decode(&bad_f2.seal().0).unwrap_err();
    assert_eq!(err, ReceiptError::InvalidChargeKey(ChargeKeyField::Field));
    assert_eq!(err.to_string(), "invalid charge field");
    assert_eq!(format!("{err:?}"), "InvalidChargeKey(Field)");
}

#[test]
fn t006_redacted_decimal_diagnostic_and_v2_views() {
    let (good, good_tip) = RawFrameBuilder::permit_one_sum(None).seal();
    let dec_marker = "private decimal 109";
    let ast_d = Decimal::parse(dec_marker).unwrap_err();
    assert!(matches!(ast_d, AstError::InvalidDecimal(ref msg) if msg.contains(dec_marker)));
    let mut bad_d = RawFrameBuilder::permit_one_sum(None);
    bad_d.groups[0].2[0].2 = dec_marker.into();
    let (bad_d_frame, bad_d_hash) = bad_d.seal();
    assert_eq!(bad_d_frame.len(), 405);
    assert_eq!(
        encode_lower_hex(bad_d_hash.as_bytes()),
        "044ec8eed13c3f6d01c205c078941ba6c0e04b2580f91cfbd798ccb588d186cc"
    );
    assert_redacted_error_chain(
        &bad_d_frame,
        &good,
        good_tip,
        ReceiptError::InvalidChargeDecimal,
        "invalid charge decimal",
        &["private", "decimal 109"],
    );

    let v1 = build_denial_receipt(
        vec![MandateId([0x01; 32])],
        KeyId::new("ed25519", "abcd").unwrap(),
        "repo.read".into(),
        "repo".into(),
        "r1".into(),
        1_795_543_290,
        "pre-gate".into(),
        None,
    )
    .unwrap();
    let (v2_frame, v2_tip) = RawFrameBuilder::permit_one_sum(Some(v1.receipt_hash.0)).seal();
    let views = verify_receipt_chain(
        [ReceiptInput::V1(&v1), ReceiptInput::V2(&v2_frame)],
        Some(v2_tip),
    )
    .unwrap();
    assert_eq!(views[0].as_v1(), Some(&v1));
    assert_eq!(views[0].as_v2(), None);
    assert_eq!(views[0].charges(), ChargeKnowledge::Unavailable);

    assert_eq!(views[1].as_v1(), None);
    let inner_v2 = views[1].as_v2().expect("v2 view exposes ReceiptV2");
    assert_eq!(inner_v2.receipt_hash(), v2_tip);
    let ChargeKnowledge::Known(borrowed) = views[1].charges() else {
        panic!("v2 view exposes Known charges");
    };
    assert!(!borrowed.is_empty());
    assert_eq!(borrowed.len(), inner_v2.charges().len());
    assert!(core::ptr::eq(
        borrowed.as_ptr(),
        inner_v2.charges().as_ptr()
    ));
}

#[test]
fn legacy_denial_reason_is_available_only_through_typed_receipt_fields() {
    let marker = "hf109privatev1";
    let denial = build_denial_receipt(
        vec![MandateId([0x01; 32])],
        KeyId::new("ed25519", "abcd").unwrap(),
        "repo.read".into(),
        "repo".into(),
        "r1".into(),
        1_795_543_290,
        marker.into(),
        None,
    )
    .unwrap();
    let (frame, tip) = RawFrameBuilder::permit_one_sum(Some(denial.receipt_hash.0)).seal();
    let input = ReceiptInput::V1(&denial);
    let views = verify_receipt_chain([input, ReceiptInput::V2(&frame)], Some(tip)).unwrap();
    let first = &views[0];
    assert!(matches!(first.as_v1(), Some(r) if r == &denial));
    assert!(matches!(first.verdict(), VerifiedVerdict::V1(v) if v == &denial.verdict));
    assert!(views[1].as_v2().is_some());
    for diagnostic in [first as &dyn std::fmt::Debug, &first.verdict(), &input] {
        assert!(
            !format!("{diagnostic:?}").contains(marker),
            "legacy reason in Debug"
        );
        assert!(
            !format!("{diagnostic:#?}").contains(marker),
            "legacy reason in alternate Debug"
        );
    }
}

#[test]
fn v1_inputs_keep_rendered_text_and_refuse_empty_permits_and_downgrades() {
    let legacy = |ids, prev| {
        build_denial_receipt(
            ids,
            KeyId::new("ed25519", "abcd").unwrap(),
            "repo.read".into(),
            "repo".into(),
            "r1".into(),
            1_795_543_290,
            "denied".into(),
            prev,
        )
        .unwrap()
    };
    let denial = legacy(vec![], None);
    let mut empty_permit = denial.clone();
    empty_permit.verdict = Verdict::Permit;
    empty_permit.receipt_hash = empty_permit.compute_hash();

    let mut cursor = ReceiptCursor::new();
    assert_eq!(
        cursor.append(ReceiptInput::V1(&empty_permit)),
        Err(ReceiptError::EmptyPermitChain)
    );
    assert_eq!((cursor.last_hash(), cursor.last_version()), (None, None));
    let view = cursor.append(ReceiptInput::V1(&denial)).unwrap();
    assert_eq!(view.action(), "repo.read");
    assert_eq!(
        view.resource(),
        ReceiptResource::LegacyRendered("repo \"r1\"")
    );

    let (frame, tip) = RawFrameBuilder::permit_one_sum(Some(denial.receipt_hash.0)).seal();
    cursor.append(ReceiptInput::V2(&frame)).unwrap();
    let downgrade = legacy(vec![MandateId([0x01; 32])], Some(tip));
    assert_eq!(
        cursor.append(ReceiptInput::V1(&downgrade)),
        Err(ReceiptError::VersionRegression)
    );
    assert_eq!(
        (cursor.last_hash(), cursor.last_version()),
        (Some(tip), Some(ReceiptVersion::V2))
    );
}

#[test]
fn rehashed_corrupt_domain_is_rejected_before_receipt_version_parsing() {
    let (valid, tip) = RawFrameBuilder::permit_one_sum(None).seal();
    for offset in 0..b"HANDFEST-RECEIPT-v".len() {
        let mut body = valid[..valid.len() - 32].to_vec();
        body[offset] ^= 1;
        let (invalid, _) = oracle::rehash_body(&body);
        assert_cursor_refusal_and_recovery(
            None,
            &invalid,
            &valid,
            ReceiptError::InvalidHeader,
            "invalid receipt header",
            tip,
        );
    }
}

#[test]
fn raw_inputs_have_value_independent_debug_output() {
    let a = ReceiptInput::V2(b"invalid");
    let b = ReceiptInput::V2(b"different invalid input");
    assert!(format!("{a:?}") == format!("{b:?}"));
    assert!(format!("{a:#?}") == format!("{b:#?}"));
}

#[test]
fn legacy_public_error_projections_keep_their_typed_ast_causes() {
    use handfest_core::gate::ChainStructureError;
    use handfest_core::revocation::RevocationProofError;
    let cause = AstError::InvalidPredicate("invalid predicate".into());
    let invalid = ChainStructureError::InvalidMandateAst {
        hop: 2,
        source: cause.clone(),
    };
    let revocation = RevocationProofError::InvalidAst(cause.clone());
    assert_eq!(
        invalid.to_string(),
        format!("hop 2: invalid mandate AST: {cause}")
    );
    assert_eq!(
        revocation.to_string(),
        format!("invalid revocation AST: {cause}")
    );
    for err in [&invalid as &dyn std::error::Error, &revocation] {
        assert_eq!(
            err.source().unwrap().downcast_ref::<AstError>(),
            Some(&cause)
        );
    }
}

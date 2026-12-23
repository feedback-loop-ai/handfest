//! Test support for decision receipts. Only the wire module implements reference framing.
//! The fixture helpers construct inputs and compare production results against that reference.

pub(crate) mod wire {
    //! Independent test-only reference encoder for HF-109 v2 decision receipts and private evidence
    //! preimages. Uses only `sha2` and `std`; shares zero production code with `handfest_core::receipt`.

    extern crate std;

    use std::collections::BTreeMap;
    use std::string::{String, ToString};
    use std::vec;
    use std::vec::Vec;

    use sha2::{Digest, Sha256};

    pub(crate) const ORACLE_V2_DOMAIN: &[u8] = b"HANDFEST-RECEIPT-v2\0";
    pub(crate) const ORACLE_EVIDENCE_DOMAIN: &[u8] = b"HANDFEST-RECEIPT-EVIDENCE-v1\0";

    pub(crate) const ACTOR_HUMAN: u8 = 0;
    pub(crate) const ACTOR_ORG: u8 = 1;
    pub(crate) const ACTOR_AGENT: u8 = 2;
    pub(crate) const ACTOR_SERVICE: u8 = 3;

    pub(crate) const ROLE_MANDATE: u8 = 0;
    pub(crate) const ROLE_ISSUER_KEY: u8 = 1;
    pub(crate) const ROLE_GRANTEE_KEY: u8 = 2;

    pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    pub(crate) fn to_lower_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    pub(crate) fn decode_hex_32(hex: &str) -> [u8; 32] {
        let raw = hex.strip_prefix("sha256:").unwrap_or(hex);
        assert_eq!(raw.len(), 64, "expected 64 hex chars, got {}", raw.len());
        let mut out = [0u8; 32];
        let bytes = raw.as_bytes();
        for i in 0..32 {
            out[i] = (hex_nibble(bytes[2 * i]) << 4) | hex_nibble(bytes[2 * i + 1]);
        }
        out
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("expected lowercase hex byte, got {b:#x}"),
        }
    }

    pub(crate) fn write_u64(buf: &mut Vec<u8>, v: u64) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn write_i64(buf: &mut Vec<u8>, v: i64) {
        buf.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn write_str(buf: &mut Vec<u8>, s: &str) {
        write_u64(buf, s.len() as u64);
        buf.extend_from_slice(s.as_bytes());
    }

    pub(crate) fn write_key(buf: &mut Vec<u8>, scheme: &str, value: &str) {
        write_str(buf, scheme);
        write_str(buf, value);
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct OracleSum {
        pub(crate) unit: String,
        pub(crate) field: String,
        pub(crate) amount: String,
    }

    impl OracleSum {
        pub(crate) fn new(unit: &str, field: &str, amount: &str) -> Self {
            Self {
                unit: unit.to_string(),
                field: field.to_string(),
                amount: amount.to_string(),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct OracleChargeGroup {
        pub(crate) mandate_id: [u8; 32],
        pub(crate) calls: u64,
        pub(crate) sums: Vec<OracleSum>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum OracleVerdict {
        Permit,
        Deny(u8),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct OracleFrameInput {
        pub(crate) prev: Option<[u8; 32]>,
        pub(crate) chain_ids: Vec<[u8; 32]>,
        pub(crate) actor_scheme: String,
        pub(crate) actor_value: String,
        pub(crate) action: String,
        pub(crate) resource_kind: String,
        pub(crate) resource_id: String,
        pub(crate) timestamp: i64,
        pub(crate) verdict: OracleVerdict,
        pub(crate) charges: Vec<OracleChargeGroup>,
        pub(crate) evidence: Option<[u8; 32]>,
    }

    pub(crate) fn encode_v2_body(input: &OracleFrameInput) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(ORACLE_V2_DOMAIN);
        match input.prev {
            None => buf.push(0),
            Some(prev) => {
                buf.push(1);
                buf.extend_from_slice(&prev);
            }
        }
        write_u64(&mut buf, input.chain_ids.len() as u64);
        for id in &input.chain_ids {
            buf.extend_from_slice(id);
        }
        write_key(&mut buf, &input.actor_scheme, &input.actor_value);
        write_str(&mut buf, &input.action);
        write_str(&mut buf, &input.resource_kind);
        write_str(&mut buf, &input.resource_id);
        write_i64(&mut buf, input.timestamp);
        match input.verdict {
            OracleVerdict::Permit => buf.push(0),
            OracleVerdict::Deny(code) => {
                buf.push(1);
                buf.push(code);
            }
        }
        write_u64(&mut buf, input.charges.len() as u64);
        for group in &input.charges {
            buf.extend_from_slice(&group.mandate_id);
            write_u64(&mut buf, group.calls);
            write_u64(&mut buf, group.sums.len() as u64);
            for sum in &group.sums {
                write_str(&mut buf, &sum.unit);
                write_str(&mut buf, &sum.field);
                write_str(&mut buf, &sum.amount);
            }
        }
        match input.evidence {
            None => buf.push(0),
            Some(digest) => {
                buf.push(1);
                buf.extend_from_slice(&digest);
            }
        }
        buf
    }

    pub(crate) fn rehash_body(body: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let trailer = sha256(body);
        let mut frame = Vec::with_capacity(body.len() + 32);
        frame.extend_from_slice(body);
        frame.extend_from_slice(&trailer);
        (frame, trailer)
    }

    pub(crate) fn encode_v2_frame(input: &OracleFrameInput) -> (Vec<u8>, [u8; 32]) {
        rehash_body(&encode_v2_body(input))
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum OracleRevSubject {
        Mandate([u8; 32]),
        Key(String, String),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum OracleEvValue {
        Absent,
        Str(String),
        Int(i64),
        Timestamp(i64),
        Decimal(String),
        Bool(bool),
        U64(u64),
        Digest([u8; 32]),
        Key(String, String),
        ActorKind(u8),
    }

    impl OracleEvValue {
        fn encode(&self) -> Vec<u8> {
            let mut buf = Vec::new();
            match self {
                Self::Absent => buf.push(0),
                Self::Str(s) => {
                    buf.push(1);
                    write_str(&mut buf, s);
                }
                Self::Int(n) => {
                    buf.push(2);
                    write_i64(&mut buf, *n);
                }
                Self::Timestamp(ts) => {
                    buf.push(3);
                    write_i64(&mut buf, *ts);
                }
                Self::Decimal(d) => {
                    buf.push(4);
                    write_str(&mut buf, d);
                }
                Self::Bool(b) => {
                    buf.push(5);
                    buf.push(u8::from(*b));
                }
                Self::U64(n) => {
                    buf.push(6);
                    write_u64(&mut buf, *n);
                }
                Self::Digest(d) => {
                    buf.push(7);
                    buf.extend_from_slice(d);
                }
                Self::Key(scheme, value) => {
                    buf.push(8);
                    write_key(&mut buf, scheme, value);
                }
                Self::ActorKind(tag) => {
                    buf.push(9);
                    buf.push(*tag);
                }
            }
            buf
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct OracleObservation {
        pub(crate) key: Vec<u8>,
        pub(crate) value: Vec<u8>,
    }

    fn hop_key(scope: u8, hop: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(9);
        k.push(scope);
        write_u64(&mut k, hop);
        k
    }

    fn rev_key(
        scope: u8,
        hop: u64,
        role: u8,
        subject: &OracleRevSubject,
        rev_id: Option<[u8; 32]>,
    ) -> Vec<u8> {
        let mut k = Vec::new();
        k.push(scope);
        write_u64(&mut k, hop);
        k.push(role);
        match subject {
            OracleRevSubject::Mandate(id) => k.extend_from_slice(id),
            OracleRevSubject::Key(scheme, value) => write_key(&mut k, scheme, value),
        }
        if let Some(id) = rev_id {
            k.extend_from_slice(&id);
        }
        k
    }

    pub(crate) fn obs_chain_presence(present: bool) -> OracleObservation {
        OracleObservation {
            key: vec![0],
            value: if present {
                OracleEvValue::Bool(true).encode()
            } else {
                OracleEvValue::Absent.encode()
            },
        }
    }

    pub(crate) fn obs_mandate_id(hop: u64, id: [u8; 32]) -> OracleObservation {
        OracleObservation {
            key: hop_key(1, hop),
            value: OracleEvValue::Digest(id).encode(),
        }
    }

    pub(crate) fn obs_clock(now: i64) -> OracleObservation {
        OracleObservation {
            key: vec![2],
            value: OracleEvValue::Timestamp(now).encode(),
        }
    }

    pub(crate) fn obs_proof_signer(hop: u64, scheme: &str, value: &str) -> OracleObservation {
        OracleObservation {
            key: hop_key(3, hop),
            value: OracleEvValue::Key(scheme.to_string(), value.to_string()).encode(),
        }
    }

    pub(crate) fn obs_proof_actor_kind(hop: u64, kind_tag: u8) -> OracleObservation {
        OracleObservation {
            key: hop_key(4, hop),
            value: OracleEvValue::ActorKind(kind_tag).encode(),
        }
    }

    pub(crate) fn obs_proof_valid_from(hop: u64, ts: i64) -> OracleObservation {
        OracleObservation {
            key: hop_key(5, hop),
            value: OracleEvValue::Timestamp(ts).encode(),
        }
    }

    pub(crate) fn obs_proof_valid_until(hop: u64, ts: i64) -> OracleObservation {
        OracleObservation {
            key: hop_key(6, hop),
            value: OracleEvValue::Timestamp(ts).encode(),
        }
    }

    pub(crate) fn obs_proof_anchor_id(hop: u64, anchor_id: &str) -> OracleObservation {
        OracleObservation {
            key: hop_key(7, hop),
            value: OracleEvValue::Str(anchor_id.to_string()).encode(),
        }
    }

    pub(crate) fn obs_request_actor(scheme: &str, value: &str) -> OracleObservation {
        OracleObservation {
            key: vec![8],
            value: OracleEvValue::Key(scheme.to_string(), value.to_string()).encode(),
        }
    }

    pub(crate) fn obs_request_action(action: &str) -> OracleObservation {
        OracleObservation {
            key: vec![9],
            value: OracleEvValue::Str(action.to_string()).encode(),
        }
    }

    pub(crate) fn obs_request_resource_kind(kind: &str) -> OracleObservation {
        OracleObservation {
            key: vec![10],
            value: OracleEvValue::Str(kind.to_string()).encode(),
        }
    }

    pub(crate) fn obs_request_resource_id(id: &str) -> OracleObservation {
        OracleObservation {
            key: vec![11],
            value: OracleEvValue::Str(id.to_string()).encode(),
        }
    }

    pub(crate) fn obs_revocation_match(
        hop: u64,
        role: u8,
        subject: &OracleRevSubject,
        matched: bool,
    ) -> OracleObservation {
        OracleObservation {
            key: rev_key(12, hop, role, subject, None),
            value: if matched {
                OracleEvValue::Bool(true).encode()
            } else {
                OracleEvValue::Absent.encode()
            },
        }
    }

    pub(crate) fn obs_revocation_effective_at(
        hop: u64,
        role: u8,
        subject: &OracleRevSubject,
        rev_id: [u8; 32],
        effective_at: i64,
    ) -> OracleObservation {
        OracleObservation {
            key: rev_key(13, hop, role, subject, Some(rev_id)),
            value: OracleEvValue::Timestamp(effective_at).encode(),
        }
    }

    pub(crate) fn obs_revocation_proof_valid_from(
        hop: u64,
        role: u8,
        subject: &OracleRevSubject,
        rev_id: [u8; 32],
        valid_from: i64,
    ) -> OracleObservation {
        OracleObservation {
            key: rev_key(14, hop, role, subject, Some(rev_id)),
            value: OracleEvValue::Timestamp(valid_from).encode(),
        }
    }

    pub(crate) fn obs_revocation_issuer(
        hop: u64,
        role: u8,
        subject: &OracleRevSubject,
        rev_id: [u8; 32],
        scheme: &str,
        value: &str,
    ) -> OracleObservation {
        OracleObservation {
            key: rev_key(15, hop, role, subject, Some(rev_id)),
            value: OracleEvValue::Key(scheme.to_string(), value.to_string()).encode(),
        }
    }

    pub(crate) fn obs_predicate_fact(
        hop: u64,
        ordinal: u64,
        field: &str,
        val: OracleEvValue,
    ) -> OracleObservation {
        let mut k = Vec::new();
        k.push(16);
        write_u64(&mut k, hop);
        write_u64(&mut k, ordinal);
        write_str(&mut k, field);
        OracleObservation {
            key: k,
            value: val.encode(),
        }
    }

    pub(crate) fn obs_predicate_clock(
        hop: u64,
        ordinal: u64,
        field: &str,
        now: i64,
    ) -> OracleObservation {
        let mut k = Vec::new();
        k.push(17);
        write_u64(&mut k, hop);
        write_u64(&mut k, ordinal);
        write_str(&mut k, field);
        OracleObservation {
            key: k,
            value: OracleEvValue::Timestamp(now).encode(),
        }
    }

    pub(crate) fn obs_call_prior(hop: u64, ordinal: u64, prior: Option<u64>) -> OracleObservation {
        let mut k = Vec::with_capacity(17);
        k.push(18);
        write_u64(&mut k, hop);
        write_u64(&mut k, ordinal);
        let value = match prior {
            None => OracleEvValue::Absent.encode(),
            Some(n) => OracleEvValue::U64(n).encode(),
        };
        OracleObservation { key: k, value }
    }

    pub(crate) fn obs_sum_fact(
        hop: u64,
        ordinal: u64,
        unit: &str,
        field: &str,
        val: OracleEvValue,
    ) -> OracleObservation {
        let mut k = Vec::new();
        k.push(19);
        write_u64(&mut k, hop);
        write_u64(&mut k, ordinal);
        write_str(&mut k, unit);
        write_str(&mut k, field);
        OracleObservation {
            key: k,
            value: val.encode(),
        }
    }

    pub(crate) fn obs_sum_prior(
        hop: u64,
        ordinal: u64,
        unit: &str,
        field: &str,
        prior: Option<&str>,
    ) -> OracleObservation {
        let mut k = Vec::new();
        k.push(20);
        write_u64(&mut k, hop);
        write_u64(&mut k, ordinal);
        write_str(&mut k, unit);
        write_str(&mut k, field);
        let value = match prior {
            None => OracleEvValue::Absent.encode(),
            Some(d) => OracleEvValue::Decimal(d.to_string()).encode(),
        };
        OracleObservation { key: k, value }
    }

    pub(crate) fn encode_evidence_preimage(
        observations: &[OracleObservation],
    ) -> (usize, Vec<u8>, [u8; 32]) {
        let mut ordered: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for obs in observations {
            if let Some(prev) = ordered.insert(obs.key.clone(), obs.value.clone()) {
                assert_eq!(prev, obs.value, "conflicting duplicate observation key");
            }
        }
        let count = ordered.len();
        let mut preimage = Vec::new();
        preimage.extend_from_slice(ORACLE_EVIDENCE_DOMAIN);
        for (k, v) in ordered {
            write_u64(&mut preimage, k.len() as u64);
            preimage.extend_from_slice(&k);
            preimage.extend_from_slice(&v);
        }
        let digest = sha256(&preimage);
        (count, preimage, digest)
    }

    pub(crate) fn one_sum_vector_input(prev: Option<[u8; 32]>) -> OracleFrameInput {
        OracleFrameInput {
            prev,
            chain_ids: vec![[0x22; 32], [0x11; 32]],
            actor_scheme: "ed25519".to_string(),
            actor_value: "fixture".to_string(),
            action: "repo.read".to_string(),
            resource_kind: "repo".to_string(),
            resource_id: "sample".to_string(),
            timestamp: 1_800_000_000,
            verdict: OracleVerdict::Permit,
            charges: vec![
                OracleChargeGroup {
                    mandate_id: [0x11; 32],
                    calls: 1,
                    sums: vec![OracleSum::new(
                        "USD",
                        "resource.amount",
                        "0.0000000000000000000000000001",
                    )],
                },
                OracleChargeGroup {
                    mandate_id: [0x22; 32],
                    calls: 1,
                    sums: Vec::new(),
                },
            ],
            evidence: Some([0x33; 32]),
        }
    }

    pub(crate) fn two_sum_vector_input(prev: Option<[u8; 32]>) -> OracleFrameInput {
        OracleFrameInput {
            prev,
            chain_ids: vec![[0x22; 32], [0x11; 32]],
            actor_scheme: "ed25519".to_string(),
            actor_value: "fixture".to_string(),
            action: "repo.read".to_string(),
            resource_kind: "repo".to_string(),
            resource_id: "sample".to_string(),
            timestamp: 1_800_000_000,
            verdict: OracleVerdict::Permit,
            charges: vec![
                OracleChargeGroup {
                    mandate_id: [0x11; 32],
                    calls: 1,
                    sums: vec![
                        OracleSum::new("EUR", "resource.total", "2.0"),
                        OracleSum::new("USD", "resource.amount", "0.0000000000000000000000000001"),
                    ],
                },
                OracleChargeGroup {
                    mandate_id: [0x22; 32],
                    calls: 1,
                    sums: Vec::new(),
                },
            ],
            evidence: Some([0x33; 32]),
        }
    }

    pub(crate) fn empty_pre_gate_input(prev: Option<[u8; 32]>) -> OracleFrameInput {
        OracleFrameInput {
            prev,
            chain_ids: Vec::new(),
            actor_scheme: "ed25519".to_string(),
            actor_value: "fixture".to_string(),
            action: "repo.read".to_string(),
            resource_kind: "repo".to_string(),
            resource_id: "sample".to_string(),
            timestamp: 1_800_000_000,
            verdict: OracleVerdict::Deny(1),
            charges: Vec::new(),
            evidence: None,
        }
    }
}

/// Typed test inputs, kept outside the production-independent wire encoder.
pub(crate) mod fixtures {
    extern crate std;
    use self::std::{collections::BTreeMap, format, string::ToString, vec, vec::Vec};
    use super::super::fixture_types as handfest_core;
    use super::wire as oracle;
    use handfest_core::ast::{parse_rfc3339_utc, Decimal, HandfestAst, KeyId, MandateId, Scalar};
    use handfest_core::cnl::parse_mandate;
    use handfest_core::gate::{
        ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
    };
    use handfest_core::receipt::{
        EvidenceDigest, EvidenceState, ReceiptError, ReceiptV2, RefusalCode, VerdictV2,
        VerifiedReceipt, VerifiedVerdict,
    };
    use handfest_core::revocation::{RevocationAst, RevocationId};
    use handfest_core::{ActorKind, AssuranceLevel};

    // The test inputs specify the wire assignment. Never derive it from a receipt.
    pub(crate) const REFUSAL_TABLE: [(u8, RefusalCode, &str); 29] = [
        (1, RefusalCode::PreGate, "PreGate"),
        (2, RefusalCode::InvalidMandate, "InvalidMandate"),
        (3, RefusalCode::EmptyChain, "EmptyChain"),
        (4, RefusalCode::InvalidTime, "InvalidTime"),
        (5, RefusalCode::InvalidRoot, "InvalidRoot"),
        (6, RefusalCode::InvalidProof, "InvalidProof"),
        (7, RefusalCode::Attenuation, "Attenuation"),
        (8, RefusalCode::ActorMismatch, "ActorMismatch"),
        (9, RefusalCode::RevokedMandate, "RevokedMandate"),
        (10, RefusalCode::RevokedKey, "RevokedKey"),
        (11, RefusalCode::InvalidAction, "InvalidAction"),
        (12, RefusalCode::InvalidResourceKind, "InvalidResourceKind"),
        (13, RefusalCode::InvalidResourceId, "InvalidResourceId"),
        (
            14,
            RefusalCode::ActionOutsideMandate,
            "ActionOutsideMandate",
        ),
        (
            15,
            RefusalCode::ResourceOutsideMandate,
            "ResourceOutsideMandate",
        ),
        (
            16,
            RefusalCode::MissingPredicateFact,
            "MissingPredicateFact",
        ),
        (
            17,
            RefusalCode::InvalidPredicateFactType,
            "InvalidPredicateFactType",
        ),
        (
            18,
            RefusalCode::InvalidPredicateTimestamp,
            "InvalidPredicateTimestamp",
        ),
        (19, RefusalCode::PredicateFailed, "PredicateFailed"),
        (20, RefusalCode::CallCounterOverflow, "CallCounterOverflow"),
        (21, RefusalCode::CallQuotaExhausted, "CallQuotaExhausted"),
        (22, RefusalCode::InvalidSumLimit, "InvalidSumLimit"),
        (23, RefusalCode::MissingSumFact, "MissingSumFact"),
        (24, RefusalCode::InvalidSumFactType, "InvalidSumFactType"),
        (25, RefusalCode::NegativeSumFact, "NegativeSumFact"),
        (26, RefusalCode::NegativePriorSum, "NegativePriorSum"),
        (27, RefusalCode::SumOverflow, "SumOverflow"),
        (28, RefusalCode::SumQuotaExceeded, "SumQuotaExceeded"),
        (29, RefusalCode::TrustPolicy, "TrustPolicy"),
    ];

    pub(crate) fn expected_code(code: RefusalCode) -> u8 {
        REFUSAL_TABLE
            .iter()
            .find(|(_, candidate, _)| *candidate == code)
            .expect("every typed refusal has an assigned byte")
            .0
    }

    fn verdict_outcome(verdict: VerdictV2) -> &'static str {
        match verdict {
            VerdictV2::Permit => "Permit",
            VerdictV2::Deny(code) => {
                REFUSAL_TABLE
                    .iter()
                    .find(|(_, candidate, _)| *candidate == code)
                    .expect("every typed refusal has an assigned name")
                    .2
            }
        }
    }

    fn error_outcome(err: ReceiptError) -> &'static str {
        match err {
            ReceiptError::MalformedFraming(_) => "MalformedFraming",
            ReceiptError::InvalidHeader => "InvalidHeader",
            ReceiptError::UnsupportedVersion => "UnsupportedVersion",
            ReceiptError::InvalidReceiptField(_) => "InvalidReceiptField",
            ReceiptError::InvalidRefusalCode => "InvalidRefusalCode",
            ReceiptError::InvalidChargeKey(_) => "InvalidChargeKey",
            ReceiptError::InvalidChargeDecimal => "InvalidChargeDecimal",
            ReceiptError::DuplicateChargeKey => "DuplicateChargeKey",
            ReceiptError::NonCanonicalChargeOrder => "NonCanonicalChargeOrder",
            ReceiptError::InvalidCallIncrement => "InvalidCallIncrement",
            ReceiptError::EmptyPermitChain => "EmptyPermitChain",
            ReceiptError::PermitChargeSetMismatch => "PermitChargeSetMismatch",
            ReceiptError::ChargesOnDenial => "ChargesOnDenial",
            ReceiptError::InvalidEvidencePresence => "InvalidEvidencePresence",
            ReceiptError::HashMismatch => "HashMismatch",
            ReceiptError::PredecessorMismatch => "PredecessorMismatch",
            ReceiptError::VersionRegression => "VersionRegression",
            ReceiptError::TipMismatch => "TipMismatch",
        }
    }

    fn print_prepare_row(case_id: &str, frame: &[u8], outcome: &'static str) {
        assert!(frame.len() >= 32, "frame too short for trailer");
        let trailer = &frame[frame.len() - 32..];
        std::println!(
            "HF109-PREPARE {case_id} {} {outcome} {}",
            frame.len(),
            oracle::to_lower_hex(trailer)
        );
    }

    pub(crate) fn emit_prepare_row_verified(
        case_id: &str,
        frame: &[u8],
        verified: &VerifiedReceipt,
    ) {
        assert!(frame.len() >= 32, "frame too short for trailer");
        let receipt = verified
            .as_v2()
            .expect("prepare inventory row must be a verified v2 receipt");
        assert_eq!(
            receipt.encode(),
            frame,
            "verified receipt must match exercised bytes"
        );
        assert_eq!(
            verified.receipt_hash().as_bytes(),
            &frame[frame.len() - 32..],
            "verified receipt hash must match frame trailer"
        );
        let VerifiedVerdict::V2(verdict) = verified.verdict() else {
            panic!("prepare inventory row must carry a v2 verdict");
        };
        print_prepare_row(case_id, frame, verdict_outcome(verdict));
    }

    pub(crate) fn emit_prepare_row_decoded(case_id: &str, frame: &[u8], receipt: &ReceiptV2) {
        assert!(frame.len() >= 32, "frame too short for trailer");
        assert_eq!(
            receipt.encode(),
            frame,
            "decoded receipt must match exercised bytes"
        );
        assert_eq!(
            receipt.receipt_hash().as_bytes(),
            &frame[frame.len() - 32..],
            "decoded receipt hash must match frame trailer"
        );
        print_prepare_row(case_id, frame, verdict_outcome(receipt.verdict()));
    }

    pub(crate) fn emit_prepare_row_cursor_result(
        case_id: &str,
        frame: &[u8],
        result: &Result<VerifiedReceipt, ReceiptError>,
    ) {
        match result {
            Ok(verified) => emit_prepare_row_verified(case_id, frame, verified),
            Err(err) => print_prepare_row(case_id, frame, error_outcome(*err)),
        }
    }

    pub(crate) const FIXTURE_NOW: i64 = 1_795_543_290;

    pub(crate) fn k(s: &str) -> KeyId {
        KeyId::parse(s).expect("valid key")
    }
    pub(crate) fn ts(s: &str) -> i64 {
        parse_rfc3339_utc(s).expect("valid ts")
    }
    pub(crate) fn dec(s: &str) -> Decimal {
        Decimal::parse(s).expect("valid decimal")
    }
    pub(crate) fn kind_tag(kind: ActorKind) -> u8 {
        match kind {
            ActorKind::Human => oracle::ACTOR_HUMAN,
            ActorKind::Org => oracle::ACTOR_ORG,
            ActorKind::Agent => oracle::ACTOR_AGENT,
            ActorKind::Service => oracle::ACTOR_SERVICE,
        }
    }
    pub(crate) fn make_verified_mandate(
        proof: VerifiedAnchorProof,
        ast: HandfestAst,
    ) -> VerifiedMandate {
        VerifiedMandate::legacy(ast, proof)
    }
    pub(crate) fn make_verified_revocation(
        proof: VerifiedAnchorProof,
        ast: RevocationAst,
    ) -> VerifiedRevocation {
        VerifiedRevocation::legacy(ast, proof)
    }

    pub(crate) fn proof_at(
        ast: &HandfestAst,
        assurance: AssuranceLevel,
        from: i64,
        until: i64,
    ) -> VerifiedAnchorProof {
        VerifiedAnchorProof {
            anchor_id: "test-anchor".to_string(),
            assurance,
            actor_kind: ast.from().kind(),
            signer_key: ast.from().key().clone(),
            valid_from: from,
            valid_until: until,
        }
    }

    pub(crate) fn valentin_root_ast() -> HandfestAst {
        parse_mandate(concat!(
            "HANDFEST v1\n",
            "FROM human \"valentin\" (key: ed25519:9b1e44a0, anchor: \"eidas-qes\", github: \"valentin\")\n",
            "TO agent \"brokkr:dispatcher\" (key: ed25519:3c8d19f2)\n",
            "DELEGATION max 1 hop\n",
            "ALLOW git.pr.merge\n",
            "ON repo \"feedback-loop-ai/*\"\n",
            "WHERE context.time >= 2026-11-24T17:10:00Z\n",
            "  AND context.time < 2026-11-25T01:10:00Z\n",
            "  AND resource.author == \"valentin\"\n",
            "  AND resource.ci_status == \"passing\"\n",
            "LIMIT 5 calls\n",
    ))
    .unwrap()
    }

    pub(crate) fn seat_child_ast(parent_id: MandateId) -> HandfestAst {
        parse_mandate(&format!(
            concat!(
                "HANDFEST v1\n",
                "PARENT {parent_id}\n",
                "FROM agent \"brokkr:dispatcher\" (key: ed25519:3c8d19f2)\n",
                "TO agent \"brokkr:seat:ship\" (key: ed25519:7f01aa99)\n",
                "DELEGATION max 0 hops\n",
                "ALLOW git.pr.merge\n",
                "ON repo \"feedback-loop-ai/handfest\"\n",
                "WHERE context.time >= 2026-11-24T18:00:00Z\n",
                "  AND context.time < 2026-11-24T18:03:00Z\n",
                "  AND resource.author == \"valentin\"\n",
                "  AND resource.ci_status == \"passing\"\n",
                "  AND resource.pr_number == 42\n",
                "LIMIT 1 call\n",
            ),
            parent_id = parent_id
        ))
        .unwrap()
    }

    pub(crate) fn prepared_two_hop() -> (
        Vec<VerifiedMandate>,
        MandateId,
        MandateId,
        ActionRequest,
        VerifiedFacts,
        i64,
    ) {
        let root = valentin_root_ast();
        let root_id = root.mandate_id();
        let child = seat_child_ast(root_id);
        let child_id = child.mandate_id();
        let p_root = proof_at(
            &root,
            AssuranceLevel::QualifiedQes,
            ts("2026-11-24T17:00:00Z"),
            ts("2026-11-25T02:00:00Z"),
        );
        let p_child = proof_at(
            &child,
            AssuranceLevel::LocalKey,
            ts("2026-11-24T17:59:00Z"),
            ts("2026-11-24T18:05:00Z"),
        );
        let chain = vec![
            make_verified_mandate(p_root, root),
            make_verified_mandate(p_child, child),
        ];
        let req = ActionRequest {
            actor_key: k("ed25519:7f01aa99"),
            action: "git.pr.merge".into(),
            resource_kind: "repo".into(),
            resource_id: "feedback-loop-ai/handfest".into(),
        };
        let facts = VerifiedFacts::new()
            .with("resource.author", Scalar::Str("valentin".into()))
            .with("resource.ci_status", Scalar::Str("passing".into()))
            .with("resource.pr_number", Scalar::Int(42));
        (chain, root_id, child_id, req, facts, FIXTURE_NOW)
    }

    pub(crate) fn hex32(h: &str) -> [u8; 32] {
        oracle::decode_hex_32(h)
    }

    #[derive(Default, Clone)]
    pub(crate) struct IndepEvidence(pub(crate) BTreeMap<Vec<u8>, Vec<u8>>);

    impl IndepEvidence {
        pub(crate) fn push(&mut self, obs: oracle::OracleObservation) {
            self.0.insert(obs.key, obs.value);
        }
        pub(crate) fn put(&mut self, key: Vec<u8>, val: Vec<u8>) {
            self.0.insert(key, val);
        }
        pub(crate) fn val_absent() -> Vec<u8> {
            oracle::obs_chain_presence(false).value
        }
        pub(crate) fn val_str(s: &str) -> Vec<u8> {
            oracle::obs_request_action(s).value
        }
        pub(crate) fn val_i64(n: i64) -> Vec<u8> {
            oracle::obs_predicate_fact(0, 0, "", oracle::OracleEvValue::Int(n)).value
        }
        pub(crate) fn val_ts(t: i64) -> Vec<u8> {
            oracle::obs_clock(t).value
        }
        pub(crate) fn val_dec(d: &str) -> Vec<u8> {
            oracle::obs_sum_prior(0, 0, "", "", Some(d)).value
        }
        pub(crate) fn val_bool(b: bool) -> Vec<u8> {
            oracle::obs_predicate_fact(0, 0, "", oracle::OracleEvValue::Bool(b)).value
        }
        pub(crate) fn val_u64(n: u64) -> Vec<u8> {
            oracle::obs_call_prior(0, 0, Some(n)).value
        }
        pub(crate) fn val_id(id: MandateId) -> Vec<u8> {
            oracle::obs_mandate_id(0, *id.as_bytes()).value
        }
        pub(crate) fn val_key(key: &KeyId) -> Vec<u8> {
            oracle::obs_request_actor(key.scheme(), key.value()).value
        }
        pub(crate) fn val_kind(kind: ActorKind) -> Vec<u8> {
            oracle::obs_proof_actor_kind(0, kind_tag(kind)).value
        }
        pub(crate) fn hop_key(scope: u8, hop: u64) -> Vec<u8> {
            let mut k = vec![scope];
            oracle::write_u64(&mut k, hop);
            k
        }
        pub(crate) fn rev_key(
            scope: u8,
            hop: u64,
            role: u8,
            subject: &[u8],
            rev_id: Option<RevocationId>,
        ) -> Vec<u8> {
            let mut k = vec![scope];
            oracle::write_u64(&mut k, hop);
            k.push(role);
            k.extend_from_slice(subject);
            if let Some(id) = rev_id {
                k.extend_from_slice(id.as_bytes());
            }
            k
        }
        pub(crate) fn pred_key(scope: u8, hop: u64, ord: u64, field: &str) -> Vec<u8> {
            let mut k = vec![scope];
            oracle::write_u64(&mut k, hop);
            oracle::write_u64(&mut k, ord);
            oracle::write_str(&mut k, field);
            k
        }
        pub(crate) fn call_key(hop: u64, ord: u64) -> Vec<u8> {
            oracle::obs_call_prior(hop, ord, None).key
        }
        pub(crate) fn sum_key(scope: u8, hop: u64, ord: u64, unit: &str, field: &str) -> Vec<u8> {
            let mut k = vec![scope];
            oracle::write_u64(&mut k, hop);
            oracle::write_u64(&mut k, ord);
            oracle::write_str(&mut k, unit);
            oracle::write_str(&mut k, field);
            k
        }
        pub(crate) fn add_valid_preamble(
            &mut self,
            chain: &[VerifiedMandate],
            req: &ActionRequest,
            now: i64,
            absent_revs: bool,
        ) {
            self.push(oracle::obs_chain_presence(true));
            self.push(oracle::obs_clock(now));
            self.push(oracle::obs_request_actor(
                req.actor_key.scheme(),
                req.actor_key.value(),
            ));
            self.push(oracle::obs_request_action(&req.action));
            self.push(oracle::obs_request_resource_kind(&req.resource_kind));
            self.push(oracle::obs_request_resource_id(&req.resource_id));
            for (i, vm) in chain.iter().enumerate() {
                let hop = i as u64;
                let mid = vm.ast.mandate_id();
                self.push(oracle::obs_mandate_id(hop, *mid.as_bytes()));
                self.push(oracle::obs_proof_signer(
                    hop,
                    vm.proof.signer_key.scheme(),
                    vm.proof.signer_key.value(),
                ));
                self.push(oracle::obs_proof_actor_kind(
                    hop,
                    kind_tag(vm.proof.actor_kind),
                ));
                self.push(oracle::obs_proof_valid_from(hop, vm.proof.valid_from));
                self.push(oracle::obs_proof_valid_until(hop, vm.proof.valid_until));
                self.push(oracle::obs_proof_anchor_id(hop, &vm.proof.anchor_id));
                if absent_revs {
                    let m_sub = oracle::OracleRevSubject::Mandate(*mid.as_bytes());
                    let f_sub = oracle::OracleRevSubject::Key(
                        vm.ast.from().key().scheme().into(),
                        vm.ast.from().key().value().into(),
                    );
                    let t_sub = oracle::OracleRevSubject::Key(
                        vm.ast.to().key().scheme().into(),
                        vm.ast.to().key().value().into(),
                    );
                    self.push(oracle::obs_revocation_match(
                        hop,
                        oracle::ROLE_MANDATE,
                        &m_sub,
                        false,
                    ));
                    self.push(oracle::obs_revocation_match(
                        hop,
                        oracle::ROLE_ISSUER_KEY,
                        &f_sub,
                        false,
                    ));
                    self.push(oracle::obs_revocation_match(
                        hop,
                        oracle::ROLE_GRANTEE_KEY,
                        &t_sub,
                        false,
                    ));
                }
            }
        }
        pub(crate) fn for_empty_chain() -> Self {
            let mut ev = Self::default();
            ev.push(oracle::obs_chain_presence(false));
            ev
        }
        pub(crate) fn observations(&self) -> Vec<oracle::OracleObservation> {
            self.0
                .iter()
                .map(|(k, v)| oracle::OracleObservation {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect()
        }
        pub(crate) fn seal(&self) -> (Vec<u8>, EvidenceDigest) {
            let (_, preimage, digest) = oracle::encode_evidence_preimage(&self.observations());
            (preimage, EvidenceDigest(digest))
        }
    }

    type SumTuple<'a> = (&'a str, &'a str, &'a str);
    pub(crate) type GroupSpec<'a> = (MandateId, u64, Vec<SumTuple<'a>>);

    pub(crate) fn frame_v2(
        prev: Option<MandateId>,
        chain_ids: &[MandateId],
        req: &ActionRequest,
        timestamp: i64,
        verdict: VerdictV2,
        groups: &[GroupSpec<'_>],
        evidence: EvidenceState,
    ) -> (Vec<u8>, MandateId) {
        let inp = oracle::OracleFrameInput {
            prev: prev.map(|p| *p.as_bytes()),
            chain_ids: chain_ids.iter().map(|id| *id.as_bytes()).collect(),
            actor_scheme: req.actor_key.scheme().into(),
            actor_value: req.actor_key.value().into(),
            action: req.action.clone(),
            resource_kind: req.resource_kind.clone(),
            resource_id: req.resource_id.clone(),
            timestamp,
            verdict: match verdict {
                VerdictV2::Permit => oracle::OracleVerdict::Permit,
                VerdictV2::Deny(c) => oracle::OracleVerdict::Deny(expected_code(c)),
            },
            charges: groups
                .iter()
                .map(|(gid, calls, sums)| oracle::OracleChargeGroup {
                    mandate_id: *gid.as_bytes(),
                    calls: *calls,
                    sums: sums
                        .iter()
                        .map(|(u, f, d)| oracle::OracleSum::new(u, f, d))
                        .collect(),
                })
                .collect(),
            evidence: match evidence {
                EvidenceState::NotEvaluated => None,
                EvidenceState::Evaluated(d) => Some(*d.as_bytes()),
            },
        };
        let (frame, digest) = oracle::encode_v2_frame(&inp);
        (frame, MandateId(digest))
    }

    pub(crate) fn proof_for(
        ast: &HandfestAst,
        assurance: AssuranceLevel,
        from: &str,
        until: &str,
    ) -> VerifiedAnchorProof {
        proof_at(ast, assurance, ts(from), ts(until))
    }
}

/// Shared observations and assertion helpers for the denial and revocation matrices.
pub(crate) mod refusals {
    use super::fixtures::{
        dec, expected_code, frame_v2, k, kind_tag, make_verified_mandate, make_verified_revocation,
        GroupSpec, FIXTURE_NOW,
    };
    extern crate std;
    use self::std::{
        collections::BTreeMap,
        string::{String, ToString},
        vec,
        vec::Vec,
    };
    use super::super::fixture_types as handfest_core;
    use super::wire as oracle;
    use handfest_core::ast::{
        encode_lower_hex, ActionPat, ActorDecl, HandfestAstBuilder, KeyId, MandateId, ResourceSel,
    };

    use handfest_core::gate::{
        authorize, authorize_v2, authorize_v2_with_revocations, authorize_with_revocations,
        ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts,
        VerifiedMandate, VerifiedRevocation,
    };
    use handfest_core::receipt::{
        ChargeKnowledge, EvidenceDigest, EvidenceKnowledge, EvidenceState, MandateChargeGroup,
        ReceiptCursor, ReceiptInput, ReceiptResource, ReceiptV2, ReceiptVersion, RefusalCode,
        VerdictV2, VerifiedReceipt, VerifiedVerdict,
    };
    use handfest_core::revocation::{RevocationAst, RevocationId, RevocationTarget};
    use handfest_core::{ActorKind, AssuranceLevel, Verdict};
    pub(crate) fn set_obs(
        obs: &mut Vec<oracle::OracleObservation>,
        item: oracle::OracleObservation,
    ) {
        obs.retain(|existing| existing.key != item.key);
        obs.push(item);
    }

    pub(crate) fn push_mandate_ids(
        obs: &mut Vec<oracle::OracleObservation>,
        chain: &[VerifiedMandate],
    ) {
        for (i, vm) in chain.iter().enumerate() {
            obs.push(oracle::obs_mandate_id(
                i as u64,
                *vm.ast.mandate_id().as_bytes(),
            ));
        }
    }

    pub(crate) fn push_proof_obs(
        obs: &mut Vec<oracle::OracleObservation>,
        hop: u64,
        p: &VerifiedAnchorProof,
    ) {
        obs.push(oracle::obs_proof_signer(
            hop,
            p.signer_key.scheme(),
            p.signer_key.value(),
        ));
        obs.push(oracle::obs_proof_actor_kind(hop, kind_tag(p.actor_kind)));
        obs.push(oracle::obs_proof_valid_from(hop, p.valid_from));
        obs.push(oracle::obs_proof_valid_until(hop, p.valid_until));
        obs.push(oracle::obs_proof_anchor_id(hop, &p.anchor_id));
    }

    fn push_absent_revs(obs: &mut Vec<oracle::OracleObservation>, chain: &[VerifiedMandate]) {
        for (i, vm) in chain.iter().enumerate() {
            let hop = i as u64;
            let m_sub = oracle::OracleRevSubject::Mandate(*vm.ast.mandate_id().as_bytes());
            let f_sub = oracle::OracleRevSubject::Key(
                vm.ast.from().key().scheme().into(),
                vm.ast.from().key().value().into(),
            );
            let t_sub = oracle::OracleRevSubject::Key(
                vm.ast.to().key().scheme().into(),
                vm.ast.to().key().value().into(),
            );
            obs.push(oracle::obs_revocation_match(
                hop,
                oracle::ROLE_MANDATE,
                &m_sub,
                false,
            ));
            obs.push(oracle::obs_revocation_match(
                hop,
                oracle::ROLE_ISSUER_KEY,
                &f_sub,
                false,
            ));
            obs.push(oracle::obs_revocation_match(
                hop,
                oracle::ROLE_GRANTEE_KEY,
                &t_sub,
                false,
            ));
        }
    }

    pub(crate) fn push_full_preamble(
        obs: &mut Vec<oracle::OracleObservation>,
        chain: &[VerifiedMandate],
        req: &ActionRequest,
        now: i64,
        include_absent_revs: bool,
        include_req_fields: bool,
    ) {
        push_mandate_ids(obs, chain);
        obs.push(oracle::obs_chain_presence(!chain.is_empty()));
        obs.push(oracle::obs_clock(now));
        for (i, vm) in chain.iter().enumerate() {
            push_proof_obs(obs, i as u64, &vm.proof);
        }
        obs.push(oracle::obs_request_actor(
            req.actor_key.scheme(),
            req.actor_key.value(),
        ));
        if include_absent_revs {
            push_absent_revs(obs, chain);
        }
        if include_req_fields {
            obs.push(oracle::obs_request_action(&req.action));
            obs.push(oracle::obs_request_resource_kind(&req.resource_kind));
            obs.push(oracle::obs_request_resource_id(&req.resource_id));
        }
    }

    fn expected_denial_frame(
        prev: Option<MandateId>,
        chain: &[VerifiedMandate],
        req: &ActionRequest,
        now: i64,
        code: RefusalCode,
        obs: &[oracle::OracleObservation],
    ) -> (usize, usize, [u8; 32], Vec<u8>, [u8; 32]) {
        let (obs_count, preimage, ev_digest) = oracle::encode_evidence_preimage(obs);
        let inp = oracle::OracleFrameInput {
            prev: prev.map(|id| id.0),
            chain_ids: chain
                .iter()
                .map(|vm| *vm.ast.mandate_id().as_bytes())
                .collect(),
            actor_scheme: req.actor_key.scheme().into(),
            actor_value: req.actor_key.value().into(),
            action: req.action.clone(),
            resource_kind: req.resource_kind.clone(),
            resource_id: req.resource_id.clone(),
            timestamp: now,
            verdict: oracle::OracleVerdict::Deny(expected_code(code)),
            charges: Vec::new(),
            evidence: Some(ev_digest),
        };
        let (frame, trailer) = oracle::encode_v2_frame(&inp);
        (obs_count, preimage.len(), ev_digest, frame, trailer)
    }

    pub(crate) fn expected_permit_frame(
        chain: &[VerifiedMandate],
        req: &ActionRequest,
        now: i64,
        charges: Vec<oracle::OracleChargeGroup>,
        obs: &[oracle::OracleObservation],
    ) -> (usize, usize, [u8; 32], Vec<u8>, [u8; 32]) {
        let (obs_count, preimage, ev_digest) = oracle::encode_evidence_preimage(obs);
        let mut sorted_charges = charges;
        sorted_charges.sort_by_key(|g| g.mandate_id);
        let inp = oracle::OracleFrameInput {
            prev: None,
            chain_ids: chain
                .iter()
                .map(|vm| *vm.ast.mandate_id().as_bytes())
                .collect(),
            actor_scheme: req.actor_key.scheme().into(),
            actor_value: req.actor_key.value().into(),
            action: req.action.clone(),
            resource_kind: req.resource_kind.clone(),
            resource_id: req.resource_id.clone(),
            timestamp: now,
            verdict: oracle::OracleVerdict::Permit,
            charges: sorted_charges,
            evidence: Some(ev_digest),
        };
        let (frame, trailer) = oracle::encode_v2_frame(&inp);
        (obs_count, preimage.len(), ev_digest, frame, trailer)
    }

    /// The values that one independent frame was built from, as every reader must report them.
    struct Reads<'a> {
        prev: Option<MandateId>,
        chain: &'a [VerifiedMandate],
        req: &'a ActionRequest,
        now: i64,
        verdict: VerdictV2,
        groups: &'a [GroupSpec<'a>],
    }

    impl Reads<'_> {
        /// Compares `receipt` with `frame`, appends it after `prefix`, and reads each public
        /// accessor of the produced receipt, the decoded receipt and the verified view.
        fn check(&self, receipt: &ReceiptV2, frame: &[u8], prefix: Option<&[u8]>) {
            assert_eq!(receipt.encode(), frame);
            let (body, trailer) = frame.split_at(frame.len() - 32);
            let tip = MandateId(trailer.try_into().unwrap());
            // An evaluated body ends with the digest that the oracle sealed.
            let digest = EvidenceDigest(body[body.len() - 32..].try_into().unwrap());
            let mut cursor = ReceiptCursor::new();
            if let Some(prefix) = prefix {
                cursor.append(ReceiptInput::V2(prefix)).unwrap();
            }
            let view = cursor.append(ReceiptInput::V2(frame)).unwrap();
            cursor.verify_tip(Some(tip)).unwrap();

            let ids: Vec<_> = self.chain.iter().map(|vm| vm.ast.mandate_id()).collect();
            let (actor, action) = (&self.req.actor_key, self.req.action.as_str());
            let (kind, id) = (&*self.req.resource_kind, &*self.req.resource_id);
            for read in [receipt, view.as_v2().unwrap()] {
                assert_eq!(
                    (read.prev_receipt_hash(), read.receipt_hash()),
                    (self.prev, tip)
                );
                assert_eq!((read.chain_ids(), read.actor_key()), (&ids[..], actor));
                assert_eq!((read.action(), read.timestamp()), (action, self.now));
                assert_eq!((read.resource_kind(), read.resource_id()), (kind, id));
                assert_eq!(read.verdict(), self.verdict);
                assert_eq!(read.evidence(), EvidenceState::Evaluated(digest));
                self.check_charges(read.charges());
            }
            assert_eq!(view.version(), ReceiptVersion::V2);
            assert_eq!(
                (view.prev_receipt_hash(), view.receipt_hash()),
                (self.prev, tip)
            );
            assert_eq!((view.chain_ids(), view.actor_key()), (&ids[..], actor));
            assert_eq!((view.action(), view.timestamp()), (action, self.now));
            assert_eq!(view.resource(), ReceiptResource::Structured { kind, id });
            assert_eq!(view.verdict(), VerifiedVerdict::V2(self.verdict));
            assert_eq!(view.evidence(), EvidenceKnowledge::Evaluated(digest));
            let ChargeKnowledge::Known(charges) = view.charges() else {
                panic!("v2 charges must be known");
            };
            self.check_charges(charges);
        }

        fn check_charges(&self, charges: &[MandateChargeGroup]) {
            assert_eq!(charges.len(), self.groups.len());
            for (group, (id, calls, sums)) in charges.iter().zip(self.groups) {
                assert_eq!((group.mandate_id(), group.calls()), (*id, *calls));
                let read = group
                    .sums()
                    .iter()
                    .map(|s| (s.unit(), s.field(), s.amount()));
                let expected = sums
                    .iter()
                    .map(|(unit, field, text)| (*unit, *field, dec(text)));
                assert!(
                    read.eq(expected),
                    "decoded sums differ from the literal charges"
                );
            }
        }
    }

    type DenialResult = (MandateId, usize, usize, [u8; 32], Vec<u8>, [u8; 32]);

    pub(crate) struct DenialCase<'a> {
        pub(crate) chain: &'a [VerifiedMandate],
        pub(crate) req: &'a ActionRequest,
        pub(crate) facts: &'a VerifiedFacts,
        pub(crate) usage: &'a QuotaSnapshot,
        pub(crate) now: i64,
        pub(crate) v1_reason: &'a str,
        pub(crate) code: RefusalCode,
        pub(crate) obs: &'a [oracle::OracleObservation],
    }

    pub(crate) fn deny(
        chain: &[VerifiedMandate],
        req: &ActionRequest,
        facts: &VerifiedFacts,
        usage: &QuotaSnapshot,
        now: i64,
        exp: (RefusalCode, &str, &[oracle::OracleObservation]),
    ) -> DenialResult {
        verify_denial_case(&DenialCase {
            chain,
            req,
            facts,
            usage,
            now,
            v1_reason: exp.1,
            code: exp.0,
            obs: exp.2,
        })
    }

    pub(crate) fn verify_denial_case(c: &DenialCase<'_>) -> DenialResult {
        verify_linked_denial_case(c, None)
    }

    /// Same comparison for a denial appended after an accepted `prefix` frame.
    pub(crate) fn verify_linked_denial_case(
        c: &DenialCase<'_>,
        prefix: Option<&[u8]>,
    ) -> DenialResult {
        let prev = prefix.map(|frame| MandateId(oracle::sha256(&frame[..frame.len() - 32])));
        let empty_revs = RevocationSnapshot::new();
        let (v1_a, r1_a) = authorize(c.chain, c.req, c.facts, c.usage, c.now, prev);
        let (v1_b, r1_b) =
            authorize_with_revocations(c.chain, c.req, c.facts, c.usage, &empty_revs, c.now, prev);
        assert_eq!(
            v1_a,
            Verdict::Deny {
                reason: c.v1_reason.into()
            }
        );
        assert_eq!(v1_b, v1_a);
        assert_eq!(r1_a.receipt_hash, r1_b.receipt_hash);
        assert!(r1_a.verify_hash());

        let (cnt, pre_len, ev_dig, exp_frame, exp_tr) =
            expected_denial_frame(prev, c.chain, c.req, c.now, c.code, c.obs);
        let r2_a = authorize_v2(c.chain, c.req, c.facts, c.usage, c.now, prev);
        let r2_b = authorize_v2_with_revocations(
            c.chain,
            c.req,
            c.facts,
            c.usage,
            &empty_revs,
            c.now,
            prev,
        );
        let reads = Reads {
            prev,
            chain: c.chain,
            req: c.req,
            now: c.now,
            verdict: VerdictV2::Deny(c.code),
            groups: &[],
        };
        for r2 in [&r2_a, &r2_b] {
            reads.check(r2, &exp_frame, prefix);
            assert_eq!(r2.receipt_hash(), MandateId(exp_tr));
        }
        (r1_a.receipt_hash, cnt, pre_len, ev_dig, exp_frame, exp_tr)
    }

    /// Permit counterpart of [`deny`]: both legacy routes permit and both v2 routes emit the
    /// independently framed charges and evidence, accepted by the public cursor.
    pub(crate) fn permit(
        chain: &[VerifiedMandate],
        req: &ActionRequest,
        facts: &VerifiedFacts,
        usage: &QuotaSnapshot,
        now: i64,
        exp: (&[GroupSpec<'_>], &[oracle::OracleObservation]),
    ) -> Vec<u8> {
        let empty_revs = RevocationSnapshot::new();
        for (verdict, legacy) in [
            authorize(chain, req, facts, usage, now, None),
            authorize_with_revocations(chain, req, facts, usage, &empty_revs, now, None),
        ] {
            assert_eq!(verdict, Verdict::Permit);
            assert!(legacy.verify_hash());
        }
        let ids: Vec<_> = chain.iter().map(|vm| vm.ast.mandate_id()).collect();
        let mut groups = exp.0.to_vec();
        groups.sort_by_key(|group| group.0);
        let digest = EvidenceDigest(oracle::encode_evidence_preimage(exp.1).2);
        let evidence = EvidenceState::Evaluated(digest);
        let (frame, _) = frame_v2(None, &ids, req, now, VerdictV2::Permit, &groups, evidence);
        let reads = Reads {
            prev: None,
            chain,
            req,
            now,
            verdict: VerdictV2::Permit,
            groups: &groups,
        };
        for receipt in [
            authorize_v2(chain, req, facts, usage, now, None),
            authorize_v2_with_revocations(chain, req, facts, usage, &empty_revs, now, None),
        ] {
            reads.check(&receipt, &frame, None);
        }
        frame
    }

    pub(crate) type FramePin<'a> = (usize, usize, usize, &'a str, &'a str);

    /// Compares an exercised genesis frame with its fixed mandate IDs, evidence and trailer.
    pub(crate) fn pinned_genesis(
        chain_ids: &[MandateId],
        frame: &[u8],
        obs: &[oracle::OracleObservation],
        pin: FramePin<'_>,
    ) -> VerifiedReceipt {
        let (count, preimage, digest) = oracle::encode_evidence_preimage(obs);
        let tip = oracle::sha256(&frame[..frame.len() - 32]);
        check_pins((count, preimage.len(), digest, frame, tip), pin);
        let mut cursor = ReceiptCursor::new();
        let view = cursor.append(ReceiptInput::V2(frame)).unwrap();
        assert_eq!(view.chain_ids(), chain_ids);
        assert_eq!(
            view.evidence(),
            EvidenceKnowledge::Evaluated(EvidenceDigest(digest))
        );
        cursor.verify_tip(Some(MandateId(tip))).unwrap();
        view
    }

    pub(crate) struct RevCtx<'a> {
        pub(crate) chain: &'a [VerifiedMandate],
        pub(crate) req: &'a ActionRequest,
        pub(crate) facts: &'a VerifiedFacts,
        pub(crate) now: i64,
    }

    impl<'a> RevCtx<'a> {
        pub(crate) fn new(
            chain: &'a [VerifiedMandate],
            req: &'a ActionRequest,
            facts: &'a VerifiedFacts,
            now: i64,
        ) -> Self {
            Self {
                chain,
                req,
                facts,
                now,
            }
        }
        pub(crate) fn deny_frame(
            &self,
            code: RefusalCode,
            obs: &[oracle::OracleObservation],
            pin: Option<FramePin<'_>>,
        ) -> (Vec<u8>, [u8; 32]) {
            let (c, p, e, f, t) =
                expected_denial_frame(None, self.chain, self.req, self.now, code, obs);
            if let Some(pin) = pin {
                check_pins((c, p, e, &f, t), pin);
            }
            (f, t)
        }
        pub(crate) fn permit_frame(
            &self,
            ids: &[MandateId],
            obs: &[oracle::OracleObservation],
            pin: Option<FramePin<'_>>,
        ) -> (Vec<u8>, [u8; 32]) {
            let (c, p, e, f, t) =
                expected_permit_frame(self.chain, self.req, self.now, call_only_charges(ids), obs);
            if let Some(pin) = pin {
                check_pins((c, p, e, &f, t), pin);
            }
            (f, t)
        }
        pub(crate) fn check_deny(
            &self,
            items: &[VerifiedRevocation],
            code: RefusalCode,
            rsn: &str,
            v1h: Option<&str>,
            ft: (&[u8], [u8; 32]),
        ) {
            let reason = rsn.into();
            self.check_orders(
                items,
                (Verdict::Deny { reason }, v1h),
                VerdictV2::Deny(code),
                ft,
            );
        }
        pub(crate) fn check_permit(
            &self,
            items: &[VerifiedRevocation],
            v1h: Option<&str>,
            ft: (&[u8], [u8; 32]),
        ) {
            self.check_orders(items, (Verdict::Permit, v1h), VerdictV2::Permit, ft);
        }

        /// Runs the explicit gate pair with `items` inserted in both orders.
        fn check_orders(
            &self,
            items: &[VerifiedRevocation],
            v1: (Verdict, Option<&str>),
            verdict: VerdictV2,
            (frame, tip): (&[u8], [u8; 32]),
        ) {
            let (chain, req, facts, now) = (self.chain, self.req, self.facts, self.now);
            let mut groups: Vec<GroupSpec<'_>> = match verdict {
                VerdictV2::Permit => chain
                    .iter()
                    .map(|vm| (vm.ast.mandate_id(), 1, vec![]))
                    .collect(),
                VerdictV2::Deny(_) => vec![],
            };
            groups.sort_by_key(|group| group.0);
            let reads = Reads {
                prev: None,
                chain,
                req,
                now,
                verdict,
                groups: &groups,
            };
            let usage = QuotaSnapshot::new();
            for rev_order in [false, true] {
                let snap = snap_from(items, rev_order);
                let (legacy, r1) =
                    authorize_with_revocations(chain, req, facts, &usage, &snap, now, None);
                assert_eq!(legacy, v1.0);
                if let Some(h) = v1.1 {
                    assert_eq!(encode_lower_hex(r1.receipt_hash.as_bytes()), h);
                }
                let r2 = authorize_v2_with_revocations(chain, req, facts, &usage, &snap, now, None);
                reads.check(&r2, frame, None);
                assert_eq!(r2.receipt_hash(), MandateId(tip));
            }
        }
    }

    pub(crate) fn key_sub(key: &KeyId) -> oracle::OracleRevSubject {
        oracle::OracleRevSubject::Key(key.scheme().into(), key.value().into())
    }

    fn call_only_charges(ids: &[MandateId]) -> Vec<oracle::OracleChargeGroup> {
        ids.iter()
            .map(|id| oracle::OracleChargeGroup {
                mandate_id: *id.as_bytes(),
                calls: 1,
                sums: Vec::new(),
            })
            .collect()
    }

    pub(crate) fn make_local_rev(
        by: ActorDecl,
        target: RevocationTarget,
        eff: i64,
        rsn: Option<&str>,
        win: (i64, i64),
        anchor: &str,
    ) -> (RevocationId, VerifiedRevocation) {
        let ast = RevocationAst::new(by.clone(), target, eff, rsn.map(str::to_string)).unwrap();
        let id = ast.revocation_id();
        let proof = VerifiedAnchorProof {
            anchor_id: anchor.into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: by.key().clone(),
            actor_kind: by.kind(),
            valid_from: win.0,
            valid_until: win.1,
        };
        (id, make_verified_revocation(proof, ast))
    }

    pub(crate) fn snap_from(items: &[VerifiedRevocation], rev_order: bool) -> RevocationSnapshot {
        let mut snap = RevocationSnapshot::new();
        let mut list = items.to_vec();
        if rev_order {
            list.reverse();
        }
        for r in list {
            let id = r.ast.revocation_id();
            assert_eq!(snap.insert(r).unwrap(), id);
        }
        snap
    }

    pub(crate) fn push_rev_cand(
        obs: &mut Vec<oracle::OracleObservation>,
        q: (u64, u8, &oracle::OracleRevSubject),
        rid: RevocationId,
        eff: i64,
        ps: Option<i64>,
        bk: Option<&KeyId>,
    ) {
        let rb = *rid.as_bytes();
        obs.push(oracle::obs_revocation_effective_at(q.0, q.1, q.2, rb, eff));
        if let Some(v) = ps {
            obs.push(oracle::obs_revocation_proof_valid_from(
                q.0, q.1, q.2, rb, v,
            ));
        }
        if let Some(k) = bk {
            obs.push(oracle::obs_revocation_issuer(
                q.0,
                q.1,
                q.2,
                rb,
                k.scheme(),
                k.value(),
            ));
        }
    }

    pub(crate) fn push_absent_revs_before(
        obs: &mut Vec<oracle::OracleObservation>,
        chain: &[VerifiedMandate],
        stop_hop: u64,
        stop_role: u8,
    ) {
        for (hi, vm) in chain.iter().enumerate() {
            let h = hi as u64;
            if h > stop_hop {
                break;
            }
            let m = oracle::OracleRevSubject::Mandate(*vm.ast.mandate_id().as_bytes());
            let (f, t) = (key_sub(vm.ast.from().key()), key_sub(vm.ast.to().key()));
            for (r, sub) in [
                (oracle::ROLE_MANDATE, &m),
                (oracle::ROLE_ISSUER_KEY, &f),
                (oracle::ROLE_GRANTEE_KEY, &t),
            ] {
                if h == stop_hop && r >= stop_role {
                    return;
                }
                obs.push(oracle::obs_revocation_match(h, r, sub, false));
            }
        }
    }

    pub(crate) fn build_five_series(
        target: RevocationTarget,
        by_self: &ActorDecl,
        by_up: &ActorDecl,
        reasons: [&str; 5],
        exp_ids: [&str; 5],
        win_ends: (i64, i64),
    ) -> Vec<(RevocationId, VerifiedRevocation)> {
        let other = ActorDecl::new(
            ActorKind::Human,
            "Other",
            k("ed25519:deadbeef"),
            BTreeMap::new(),
        )
        .unwrap();
        let specs = [
            (
                by_self,
                FIXTURE_NOW + 1,
                (FIXTURE_NOW - 30, FIXTURE_NOW + 60),
                reasons[0],
                exp_ids[0],
            ),
            (
                by_self,
                FIXTURE_NOW - 10,
                (FIXTURE_NOW + 1, FIXTURE_NOW + 60),
                reasons[1],
                exp_ids[1],
            ),
            (
                &other,
                FIXTURE_NOW - 10,
                (FIXTURE_NOW - 30, FIXTURE_NOW + 60),
                reasons[2],
                exp_ids[2],
            ),
            (
                by_self,
                FIXTURE_NOW - 10,
                (FIXTURE_NOW - 30, win_ends.0),
                reasons[3],
                exp_ids[3],
            ),
            (
                by_up,
                FIXTURE_NOW - 10,
                (FIXTURE_NOW - 30, win_ends.1),
                reasons[4],
                exp_ids[4],
            ),
        ];
        specs
            .into_iter()
            .map(|(by, eff, win, rsn, hex)| {
                let pair = make_local_rev(
                    by.clone(),
                    target.clone(),
                    eff,
                    Some(rsn),
                    win,
                    "test-anchor",
                );
                assert_eq!(encode_lower_hex(pair.0.as_bytes()), hex);
                pair
            })
            .collect()
    }

    pub(crate) fn push_skipped_0_1_2(
        obs: &mut Vec<oracle::OracleObservation>,
        q: (u64, u8, &oracle::OracleRevSubject),
        rows: &[(RevocationId, VerifiedRevocation)],
    ) {
        set_obs(obs, oracle::obs_revocation_match(q.0, q.1, q.2, true));
        let other_k = k("ed25519:deadbeef");
        push_rev_cand(obs, q, rows[0].0, FIXTURE_NOW + 1, None, None);
        push_rev_cand(
            obs,
            q,
            rows[1].0,
            FIXTURE_NOW - 10,
            Some(FIXTURE_NOW + 1),
            None,
        );
        push_rev_cand(
            obs,
            q,
            rows[2].0,
            FIXTURE_NOW - 10,
            Some(FIXTURE_NOW - 30),
            Some(&other_k),
        );
    }

    pub(crate) fn push_two_hop_preds_and_calls(
        obs: &mut Vec<oracle::OracleObservation>,
        pr_num: i64,
        stop_at_pr: bool,
    ) {
        for hop in [0u64, 1u64] {
            obs.push(oracle::obs_predicate_clock(
                hop,
                0,
                "context.time",
                FIXTURE_NOW,
            ));
            obs.push(oracle::obs_predicate_clock(
                hop,
                1,
                "context.time",
                FIXTURE_NOW,
            ));
            obs.push(oracle::obs_predicate_fact(
                hop,
                2,
                "resource.author",
                oracle::OracleEvValue::Str("valentin".into()),
            ));
            obs.push(oracle::obs_predicate_fact(
                hop,
                3,
                "resource.ci_status",
                oracle::OracleEvValue::Str("passing".into()),
            ));
        }
        obs.push(oracle::obs_predicate_fact(
            1,
            4,
            "resource.pr_number",
            oracle::OracleEvValue::Int(pr_num),
        ));
        obs.push(oracle::obs_call_prior(0, 0, None));
        if !stop_at_pr {
            obs.push(oracle::obs_call_prior(1, 0, None));
        }
    }

    pub(crate) fn check_pins(got: (usize, usize, [u8; 32], &[u8], [u8; 32]), exp: FramePin<'_>) {
        assert_eq!(
            (
                got.0,
                got.1,
                got.3.len(),
                encode_lower_hex(&got.2),
                encode_lower_hex(&got.4)
            ),
            (exp.0, exp.1, exp.2, exp.3.into(), exp.4.into())
        );
    }

    pub(crate) fn rep_key(c: char) -> KeyId {
        KeyId::new("ed25519", core::iter::repeat_n(c, 64).collect::<String>()).unwrap()
    }

    pub(crate) fn local_mandate(
        parent: Option<MandateId>,
        from: ActorDecl,
        to: ActorDecl,
        max_hops: u32,
        win: (i64, i64),
    ) -> VerifiedMandate {
        let proof = VerifiedAnchorProof {
            anchor_id: "local-ed25519".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: from.key().clone(),
            actor_kind: from.kind(),
            valid_from: win.0,
            valid_until: win.1,
        };
        let ast = HandfestAstBuilder {
            profile: None,
            parent,
            from,
            to,
            max_hops,
            allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
            on: vec![ResourceSel::new("repo", "feedback-loop-ai/*").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        make_verified_mandate(proof, ast)
    }

    pub(crate) fn three_hop_fixture() -> (
        ActorDecl,
        ActorDecl,
        Vec<VerifiedMandate>,
        ActionRequest,
        i64,
    ) {
        let (vf, vu, now) = (1_795_687_200i64, 1_795_723_200i64, 1_795_701_600i64);
        let alice =
            ActorDecl::new(ActorKind::Human, "Alice", rep_key('a'), BTreeMap::new()).unwrap();
        let bob = ActorDecl::new(ActorKind::Org, "Bob", rep_key('b'), BTreeMap::new()).unwrap();
        let carol =
            ActorDecl::new(ActorKind::Service, "Carol", rep_key('c'), BTreeMap::new()).unwrap();
        let agent =
            ActorDecl::new(ActorKind::Agent, "Agent", rep_key('d'), BTreeMap::new()).unwrap();
        let m0 = local_mandate(None, alice.clone(), bob.clone(), 2, (vf, vu));
        let m1 = local_mandate(
            Some(m0.ast.mandate_id()),
            bob.clone(),
            carol.clone(),
            1,
            (vf, vu),
        );
        let m2 = local_mandate(Some(m1.ast.mandate_id()), carol, agent.clone(), 0, (vf, vu));
        assert_eq!(
            encode_lower_hex(m0.ast.mandate_id().as_bytes()),
            "1f54e1a54497df98e45d4db455cac9f7a1d719bd1194e9ca81b0d351536b0200"
        );
        assert_eq!(
            encode_lower_hex(m1.ast.mandate_id().as_bytes()),
            "5f292b6b63f5515d509a6349b252521353e33ceb7df0ba9b6d7d3a4e2df0297b"
        );
        assert_eq!(
            encode_lower_hex(m2.ast.mandate_id().as_bytes()),
            "7683e952715bc8993b5cc8eb640ed57f523ffaf4a7091e80f7826f4deb6479fd"
        );
        let req = ActionRequest {
            actor_key: agent.key().clone(),
            action: "git.pr.merge".into(),
            resource_kind: "repo".into(),
            resource_id: "feedback-loop-ai/handfest".into(),
        };
        (alice, bob, vec![m0, m1, m2], req, now)
    }
}

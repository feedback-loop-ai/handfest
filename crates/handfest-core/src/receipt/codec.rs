//! Canonical binary v2 receipt framing, private charge accumulation, sealing, and bounded decoding.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::alloc::Layout;

use crate::ast::{
    is_valid_field_path, is_valid_ident, is_valid_quoted_str, is_valid_timestamp, sha256_bytes,
    Decimal, KeyId, MandateId,
};

use super::{
    ChargeKeyField, EvaluatedRefusalCode, EvidenceDigest, EvidenceState, FramingError,
    MandateChargeGroup, ReceiptError, ReceiptField, ReceiptV2, RefusalCode, SumCharge, VerdictV2,
    RECEIPT_V2_DOMAIN,
};

const RECEIPT_VERSION_PREFIX: &[u8] = b"HANDFEST-RECEIPT-v";
const TRAILER_LEN: usize = 32;
const MIN_CHAIN_ID_BYTES: usize = 32;
const MIN_GROUP_BYTES: usize = 48;
const MIN_SUM_BYTES: usize = 24;

pub(super) fn write_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_be_bytes());
}

pub(super) fn write_i64(buf: &mut Vec<u8>, value: i64) {
    buf.extend_from_slice(&value.to_be_bytes());
}

pub(super) fn write_str(buf: &mut Vec<u8>, value: &str) {
    write_u64(buf, value.len() as u64);
    buf.extend_from_slice(value.as_bytes());
}

pub(super) fn write_key(buf: &mut Vec<u8>, key: &KeyId) {
    write_str(buf, key.scheme());
    write_str(buf, key.value());
}

pub(super) fn write_decimal(buf: &mut Vec<u8>, decimal: Decimal) {
    write_str(buf, &format!("{decimal}"));
}

/// Private per-decision charge accumulator shared by the v2 gate and colocated codec tests.
#[derive(Default)]
pub(crate) struct ChargeAccumulator {
    per_mandate: BTreeMap<MandateId, BTreeMap<(String, String), Decimal>>,
}

impl ChargeAccumulator {
    pub(crate) const fn new() -> Self {
        Self {
            per_mandate: BTreeMap::new(),
        }
    }

    pub(crate) fn stage_sum(&mut self, mid: MandateId, unit: &str, field: &str, amount: Decimal) {
        self.per_mandate
            .entry(mid)
            .or_default()
            .insert((unit.to_string(), field.to_string()), amount.canonical());
    }

    pub(crate) fn finalize_permit(mut self, chain_ids: &[MandateId]) -> Vec<MandateChargeGroup> {
        for &mandate_id in chain_ids {
            self.per_mandate.entry(mandate_id).or_default();
        }
        self.per_mandate
            .into_iter()
            .map(|(mandate_id, sums)| MandateChargeGroup {
                mandate_id,
                calls: 1,
                sums: sums
                    .into_iter()
                    .map(|((unit, field), amount)| SumCharge {
                        unit,
                        field,
                        amount,
                    })
                    .collect(),
            })
            .collect()
    }
}

pub(crate) enum SealOutcome {
    EvaluatedPermit {
        charges: Vec<MandateChargeGroup>,
        evidence: EvidenceDigest,
    },
    EvaluatedDenial {
        code: EvaluatedRefusalCode,
        evidence: EvidenceDigest,
    },
    PreGateDenial,
}

pub(crate) struct SealInput {
    pub(crate) prev_receipt_hash: Option<MandateId>,
    pub(crate) chain_ids: Vec<MandateId>,
    pub(crate) actor_key: KeyId,
    pub(crate) action: String,
    pub(crate) resource_kind: String,
    pub(crate) resource_id: String,
    pub(crate) timestamp: i64,
    pub(crate) outcome: SealOutcome,
}

pub(crate) fn seal_receipt_v2(input: SealInput) -> ReceiptV2 {
    let (verdict, charges, evidence) = match input.outcome {
        SealOutcome::EvaluatedPermit { charges, evidence } => (
            VerdictV2::Permit,
            charges,
            EvidenceState::Evaluated(evidence),
        ),
        SealOutcome::EvaluatedDenial { code, evidence } => (
            VerdictV2::Deny(code.into_refusal_code()),
            Vec::new(),
            EvidenceState::Evaluated(evidence),
        ),
        SealOutcome::PreGateDenial => (
            VerdictV2::Deny(RefusalCode::PreGate),
            Vec::new(),
            EvidenceState::NotEvaluated,
        ),
    };
    let mut receipt = ReceiptV2 {
        prev_receipt_hash: input.prev_receipt_hash,
        chain_ids: input.chain_ids,
        actor_key: input.actor_key,
        action: input.action,
        resource_kind: input.resource_kind,
        resource_id: input.resource_id,
        timestamp: input.timestamp,
        verdict,
        charges,
        evidence,
        receipt_hash: MandateId([0u8; 32]),
    };
    let body = encode_v2_body(&receipt);
    receipt.receipt_hash = MandateId(sha256_bytes(&body));
    receipt
}

pub(super) fn encode_v2(receipt: &ReceiptV2) -> Vec<u8> {
    let mut out = encode_v2_body(receipt);
    out.extend_from_slice(receipt.receipt_hash.as_bytes());
    out
}

fn encode_v2_body(receipt: &ReceiptV2) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(RECEIPT_V2_DOMAIN);
    match receipt.prev_receipt_hash {
        None => buf.push(0u8),
        Some(prev) => {
            buf.push(1u8);
            buf.extend_from_slice(prev.as_bytes());
        }
    }
    write_u64(&mut buf, receipt.chain_ids.len() as u64);
    for id in &receipt.chain_ids {
        buf.extend_from_slice(id.as_bytes());
    }
    write_key(&mut buf, &receipt.actor_key);
    write_str(&mut buf, &receipt.action);
    write_str(&mut buf, &receipt.resource_kind);
    write_str(&mut buf, &receipt.resource_id);
    write_i64(&mut buf, receipt.timestamp);
    match receipt.verdict {
        VerdictV2::Permit => buf.push(0u8),
        VerdictV2::Deny(code) => {
            buf.push(1u8);
            buf.push(code.as_u8());
        }
    }
    write_u64(&mut buf, receipt.charges.len() as u64);
    for group in &receipt.charges {
        buf.extend_from_slice(group.mandate_id.as_bytes());
        write_u64(&mut buf, group.calls);
        write_u64(&mut buf, group.sums.len() as u64);
        for sum in &group.sums {
            write_str(&mut buf, &sum.unit);
            write_str(&mut buf, &sum.field);
            write_decimal(&mut buf, sum.amount);
        }
    }
    match receipt.evidence {
        EvidenceState::NotEvaluated => buf.push(0u8),
        EvidenceState::Evaluated(digest) => {
            buf.push(1u8);
            buf.extend_from_slice(digest.as_bytes());
        }
    }
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CountSite {
    ChainIds,
    ChargeGroups,
    GroupSums(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrField {
    ActorScheme,
    ActorValue,
    Action,
    ResourceKind,
    ResourceId,
    SumUnit,
    SumField,
    SumDecimal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayoutSite {
    ChainIds,
    RawGroups,
    TypedGroupsPre,
    RawSums,
    TypedSumsPre,
    StrBytes(StrField),
    ValidatedGroups,
    ValidatedSums,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CollKind {
    ChainIds,
    RawGroups,
    RawSums,
    TypedGroups,
    TypedSums,
}

fn checked_array_layout<T>(count: usize) -> Result<(), ReceiptError> {
    Layout::array::<T>(count)
        .map(|_| ())
        .map_err(|_| ReceiptError::MalformedFraming(FramingError::LengthOverflow))
}

trait DecodeHook {
    fn count_conv(&mut self, _s: CountSite, _raw: u64, _conv: Option<usize>) {}
    fn min_size(&mut self, _s: CountSite, _n: usize, _w: usize, _total: Option<usize>) {}
    fn str_len(&mut self, _f: StrField, _occ: usize, _raw: u64, _conv: Option<usize>) {}
    fn layout<T>(&mut self, _s: LayoutSite, _occ: usize, n: usize) -> Result<(), ReceiptError> {
        checked_array_layout::<T>(n)
    }
    fn reserve(&mut self, _k: CollKind, _occ: usize, _n: usize) {}
    fn str_alloc(&mut self, _f: StrField, _occ: usize, _len: usize) {}
    fn str_copy(&mut self, _f: StrField, _occ: usize, _len: usize) {}
}

struct NoopHook;
impl DecodeHook for NoopHook {}

fn reserve_vec<T, H: DecodeHook>(hook: &mut H, kind: CollKind, occ: usize, n: usize) -> Vec<T> {
    hook.reserve(kind, occ, n);
    Vec::with_capacity(n)
}

fn preflight_count<H: DecodeHook>(
    hook: &mut H,
    site: CountSite,
    raw: u64,
    min_width: usize,
    remaining: usize,
) -> Result<usize, ReceiptError> {
    let conv = usize::try_from(raw).ok();
    hook.count_conv(site, raw, conv);
    let count = conv.ok_or(ReceiptError::MalformedFraming(FramingError::LengthOverflow))?;
    let total = count.checked_mul(min_width);
    hook.min_size(site, count, min_width, total);
    let total = total.ok_or(ReceiptError::MalformedFraming(FramingError::LengthOverflow))?;
    if total > remaining {
        return Err(ReceiptError::MalformedFraming(FramingError::Truncated));
    }
    Ok(count)
}

fn classify_header(bytes: &[u8]) -> Result<(), ReceiptError> {
    let prefix_len = bytes.len().min(RECEIPT_VERSION_PREFIX.len());
    if bytes[..prefix_len] != RECEIPT_VERSION_PREFIX[..prefix_len] {
        return Err(ReceiptError::InvalidHeader);
    }
    if bytes.len() < RECEIPT_VERSION_PREFIX.len() {
        return Err(ReceiptError::MalformedFraming(FramingError::Truncated));
    }
    let rest = &bytes[RECEIPT_VERSION_PREFIX.len()..];
    let Some(&first) = rest.first() else {
        return Err(ReceiptError::MalformedFraming(FramingError::Truncated));
    };
    match first {
        b'0' => match rest.get(1) {
            None => Err(ReceiptError::MalformedFraming(FramingError::Truncated)),
            Some(&0) => Err(ReceiptError::UnsupportedVersion),
            Some(_) => Err(ReceiptError::InvalidHeader),
        },
        b'1'..=b'9' => {
            for (idx, &byte) in rest.iter().enumerate().skip(1) {
                match byte {
                    b'0'..=b'9' => {}
                    0 => {
                        return if &rest[..idx] == b"2" {
                            Ok(())
                        } else {
                            Err(ReceiptError::UnsupportedVersion)
                        };
                    }
                    _ => return Err(ReceiptError::InvalidHeader),
                }
            }
            Err(ReceiptError::MalformedFraming(FramingError::Truncated))
        }
        _ => Err(ReceiptError::InvalidHeader),
    }
}

struct FrameReader<'a, 'h, H> {
    bytes: &'a [u8],
    pos: usize,
    hook: &'h mut H,
}

impl<'a, 'h, H: DecodeHook> FrameReader<'a, 'h, H> {
    fn new(bytes: &'a [u8], hook: &'h mut H) -> Self {
        Self {
            bytes,
            pos: 0,
            hook,
        }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ReceiptError> {
        if len > self.remaining() {
            return Err(ReceiptError::MalformedFraming(FramingError::Truncated));
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ReceiptError> {
        let mut raw = [0u8; N];
        raw.copy_from_slice(self.take(N)?);
        Ok(raw)
    }

    fn read_u8(&mut self) -> Result<u8, ReceiptError> {
        Ok(self.take(1)?[0])
    }

    fn read_u64(&mut self) -> Result<u64, ReceiptError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    fn read_i64(&mut self) -> Result<i64, ReceiptError> {
        Ok(i64::from_be_bytes(self.read_array::<8>()?))
    }

    fn read_opt_32(&mut self) -> Result<Option<[u8; 32]>, ReceiptError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_array::<32>()?)),
            _ => Err(ReceiptError::MalformedFraming(
                FramingError::InvalidOptionFlag,
            )),
        }
    }

    fn checked_count(&mut self, site: CountSite, min_width: usize) -> Result<usize, ReceiptError> {
        let raw = self.read_u64()?;
        let rem = self.remaining();
        preflight_count(self.hook, site, raw, min_width, rem)
    }

    fn read_str_with_slice(
        &mut self,
        field: StrField,
        occ: usize,
    ) -> Result<(&'a str, String), ReceiptError> {
        let raw_len = self.read_u64()?;
        let conv = usize::try_from(raw_len).ok();
        self.hook.str_len(field, occ, raw_len, conv);
        let len = conv.ok_or(ReceiptError::MalformedFraming(FramingError::LengthOverflow))?;
        let slice = self.take(len)?;
        let text = core::str::from_utf8(slice)
            .map_err(|_| ReceiptError::MalformedFraming(FramingError::InvalidUtf8))?;
        self.hook
            .layout::<u8>(LayoutSite::StrBytes(field), occ, len)?;
        self.hook.str_alloc(field, occ, len);
        let mut owned = String::with_capacity(len);
        self.hook.str_copy(field, occ, len);
        owned.push_str(text);
        Ok((text, owned))
    }

    fn read_str(&mut self, field: StrField, occ: usize) -> Result<String, ReceiptError> {
        self.read_str_with_slice(field, occ).map(|(_, owned)| owned)
    }
}

struct RawSum {
    unit: String,
    field: String,
    decimal: String,
}
struct RawGroup {
    mandate_id: MandateId,
    calls: u64,
    sums: Vec<RawSum>,
}
enum RawVerdict {
    Permit,
    Deny(u8),
}

struct RawBody<'a> {
    prev_receipt_hash: Option<MandateId>,
    chain_ids: Vec<MandateId>,
    actor_scheme_ref: &'a str,
    actor_scheme: String,
    actor_value: String,
    action: String,
    resource_kind: String,
    resource_id: String,
    timestamp: i64,
    verdict: RawVerdict,
    groups: Vec<RawGroup>,
    evidence: Option<EvidenceDigest>,
}

pub(super) fn decode_v2(bytes: &[u8]) -> Result<ReceiptV2, ReceiptError> {
    decode_v2_with_hook(bytes, &mut NoopHook)
}

fn decode_v2_with_hook<H: DecodeHook>(
    bytes: &[u8],
    hook: &mut H,
) -> Result<ReceiptV2, ReceiptError> {
    classify_header(bytes)?;
    let after_header = &bytes[RECEIPT_V2_DOMAIN.len()..];
    if after_header.len() < TRAILER_LEN {
        return Err(ReceiptError::MalformedFraming(FramingError::Truncated));
    }
    let body_slice = &after_header[..after_header.len() - TRAILER_LEN];
    let trailer_slice = &after_header[after_header.len() - TRAILER_LEN..];
    let body_bytes = &bytes[..bytes.len() - TRAILER_LEN];

    let raw = {
        let mut reader = FrameReader::new(body_slice, hook);
        let raw = parse_raw_body(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(ReceiptError::MalformedFraming(FramingError::TrailingBytes));
        }
        raw
    };

    let mut trailer = [0u8; TRAILER_LEN];
    trailer.copy_from_slice(trailer_slice);
    let receipt = validate_raw_body(raw, MandateId(trailer), hook)?;
    if sha256_bytes(body_bytes) != trailer {
        return Err(ReceiptError::HashMismatch);
    }
    Ok(receipt)
}

fn parse_raw_body<'a, H: DecodeHook>(
    reader: &mut FrameReader<'a, '_, H>,
) -> Result<RawBody<'a>, ReceiptError> {
    let prev_receipt_hash = reader.read_opt_32()?.map(MandateId);
    let chain_count = reader.checked_count(CountSite::ChainIds, MIN_CHAIN_ID_BYTES)?;
    reader
        .hook
        .layout::<MandateId>(LayoutSite::ChainIds, 0, chain_count)?;
    let mut chain_ids = reserve_vec(reader.hook, CollKind::ChainIds, 0, chain_count);
    for _ in 0..chain_count {
        chain_ids.push(MandateId(reader.read_array::<32>()?));
    }

    let (actor_scheme_ref, actor_scheme) = reader.read_str_with_slice(StrField::ActorScheme, 0)?;
    let actor_value = reader.read_str(StrField::ActorValue, 0)?;
    let action = reader.read_str(StrField::Action, 0)?;
    let resource_kind = reader.read_str(StrField::ResourceKind, 0)?;
    let resource_id = reader.read_str(StrField::ResourceId, 0)?;
    let timestamp = reader.read_i64()?;
    let verdict = match reader.read_u8()? {
        0 => RawVerdict::Permit,
        1 => RawVerdict::Deny(reader.read_u8()?),
        _ => {
            return Err(ReceiptError::MalformedFraming(
                FramingError::InvalidVerdictFlag,
            ))
        }
    };
    let groups = parse_raw_groups(reader)?;
    let evidence = reader.read_opt_32()?.map(EvidenceDigest);
    Ok(RawBody {
        prev_receipt_hash,
        chain_ids,
        actor_scheme_ref,
        actor_scheme,
        actor_value,
        action,
        resource_kind,
        resource_id,
        timestamp,
        verdict,
        groups,
        evidence,
    })
}

fn parse_raw_groups<H: DecodeHook>(
    reader: &mut FrameReader<'_, '_, H>,
) -> Result<Vec<RawGroup>, ReceiptError> {
    let group_count = reader.checked_count(CountSite::ChargeGroups, MIN_GROUP_BYTES)?;
    reader
        .hook
        .layout::<RawGroup>(LayoutSite::RawGroups, 0, group_count)?;
    reader
        .hook
        .layout::<MandateChargeGroup>(LayoutSite::TypedGroupsPre, 0, group_count)?;
    let mut groups = reserve_vec(reader.hook, CollKind::RawGroups, 0, group_count);
    let mut sum_occ = 0usize;
    for g_idx in 0..group_count {
        let mandate_id = MandateId(reader.read_array::<32>()?);
        let calls = reader.read_u64()?;
        let sum_count = reader.checked_count(CountSite::GroupSums(g_idx), MIN_SUM_BYTES)?;
        reader
            .hook
            .layout::<RawSum>(LayoutSite::RawSums, g_idx, sum_count)?;
        reader
            .hook
            .layout::<SumCharge>(LayoutSite::TypedSumsPre, g_idx, sum_count)?;
        let mut sums = reserve_vec(reader.hook, CollKind::RawSums, g_idx, sum_count);
        for _ in 0..sum_count {
            let unit = reader.read_str(StrField::SumUnit, sum_occ)?;
            let field = reader.read_str(StrField::SumField, sum_occ)?;
            let decimal = reader.read_str(StrField::SumDecimal, sum_occ)?;
            sum_occ += 1;
            sums.push(RawSum {
                unit,
                field,
                decimal,
            });
        }
        groups.push(RawGroup {
            mandate_id,
            calls,
            sums,
        });
    }
    Ok(groups)
}

fn validate_raw_body<H: DecodeHook>(
    raw: RawBody<'_>,
    receipt_hash: MandateId,
    hook: &mut H,
) -> Result<ReceiptV2, ReceiptError> {
    let actor_key = KeyId::new(raw.actor_scheme, raw.actor_value).map_err(|_| {
        let field = if is_valid_ident(raw.actor_scheme_ref) {
            ReceiptField::ActorValue
        } else {
            ReceiptField::ActorScheme
        };
        ReceiptError::InvalidReceiptField(field)
    })?;
    let verdict = match raw.verdict {
        RawVerdict::Permit => VerdictV2::Permit,
        RawVerdict::Deny(code) => {
            VerdictV2::Deny(RefusalCode::from_u8(code).ok_or(ReceiptError::InvalidRefusalCode)?)
        }
    };
    validate_fields_for_verdict(
        &raw.action,
        &raw.resource_kind,
        &raw.resource_id,
        raw.timestamp,
        verdict,
    )?;
    let charges = validate_charges(&raw.chain_ids, raw.groups, verdict, hook)?;
    let evidence = validate_evidence(raw.evidence, verdict)?;
    Ok(ReceiptV2 {
        prev_receipt_hash: raw.prev_receipt_hash,
        chain_ids: raw.chain_ids,
        actor_key,
        action: raw.action,
        resource_kind: raw.resource_kind,
        resource_id: raw.resource_id,
        timestamp: raw.timestamp,
        verdict,
        charges,
        evidence,
        receipt_hash,
    })
}

fn validate_fields_for_verdict(
    action: &str,
    resource_kind: &str,
    resource_id: &str,
    timestamp: i64,
    verdict: VerdictV2,
) -> Result<(), ReceiptError> {
    match verdict {
        VerdictV2::Permit => {
            if !is_valid_field_path(action) {
                return Err(ReceiptError::InvalidReceiptField(ReceiptField::Action));
            }
            if !is_valid_ident(resource_kind) {
                return Err(ReceiptError::InvalidReceiptField(
                    ReceiptField::ResourceKind,
                ));
            }
            if !is_valid_quoted_str(resource_id) {
                return Err(ReceiptError::InvalidReceiptField(ReceiptField::ResourceId));
            }
            if !is_valid_timestamp(timestamp) {
                return Err(ReceiptError::InvalidReceiptField(ReceiptField::Timestamp));
            }
        }
        VerdictV2::Deny(RefusalCode::PreGate) if !is_valid_timestamp(timestamp) => {
            return Err(ReceiptError::InvalidReceiptField(ReceiptField::Timestamp));
        }
        VerdictV2::Deny(_) => {}
    }
    Ok(())
}

fn validate_charges<H: DecodeHook>(
    chain_ids: &[MandateId],
    raw_groups: Vec<RawGroup>,
    verdict: VerdictV2,
    hook: &mut H,
) -> Result<Vec<MandateChargeGroup>, ReceiptError> {
    if matches!(verdict, VerdictV2::Deny(_)) {
        return if raw_groups.is_empty() {
            Ok(Vec::new())
        } else {
            Err(ReceiptError::ChargesOnDenial)
        };
    }
    if chain_ids.is_empty() {
        return Err(ReceiptError::EmptyPermitChain);
    }
    hook.layout::<MandateChargeGroup>(LayoutSite::ValidatedGroups, 0, raw_groups.len())?;
    let mut groups: Vec<MandateChargeGroup> =
        reserve_vec(hook, CollKind::TypedGroups, 0, raw_groups.len());
    for (g_idx, rg) in raw_groups.into_iter().enumerate() {
        if groups
            .binary_search_by_key(&rg.mandate_id, |g| g.mandate_id)
            .is_ok()
        {
            return Err(ReceiptError::DuplicateChargeKey);
        }
        if groups
            .last()
            .is_some_and(|prev| rg.mandate_id < prev.mandate_id)
        {
            return Err(ReceiptError::NonCanonicalChargeOrder);
        }
        if rg.calls != 1 {
            return Err(ReceiptError::InvalidCallIncrement);
        }
        let sums = validate_group_sums(g_idx, rg.sums, hook)?;
        groups.push(MandateChargeGroup {
            mandate_id: rg.mandate_id,
            calls: rg.calls,
            sums,
        });
    }
    let expected: BTreeSet<MandateId> = chain_ids.iter().copied().collect();
    if groups.len() != expected.len()
        || !groups
            .iter()
            .zip(expected.iter())
            .all(|(g, id)| g.mandate_id == *id)
    {
        return Err(ReceiptError::PermitChargeSetMismatch);
    }
    Ok(groups)
}

fn validate_group_sums<H: DecodeHook>(
    g_idx: usize,
    raw_sums: Vec<RawSum>,
    hook: &mut H,
) -> Result<Vec<SumCharge>, ReceiptError> {
    hook.layout::<SumCharge>(LayoutSite::ValidatedSums, g_idx, raw_sums.len())?;
    let mut sums: Vec<SumCharge> = reserve_vec(hook, CollKind::TypedSums, g_idx, raw_sums.len());
    for raw in raw_sums {
        if !is_valid_ident(&raw.unit) {
            return Err(ReceiptError::InvalidChargeKey(ChargeKeyField::Unit));
        }
        if !is_valid_field_path(&raw.field) {
            return Err(ReceiptError::InvalidChargeKey(ChargeKeyField::Field));
        }
        if sums
            .binary_search_by(|s| {
                (s.unit.as_str(), s.field.as_str()).cmp(&(raw.unit.as_str(), raw.field.as_str()))
            })
            .is_ok()
        {
            return Err(ReceiptError::DuplicateChargeKey);
        }
        if sums
            .last()
            .is_some_and(|p| (raw.unit.as_str(), raw.field.as_str()) < (&p.unit, &p.field))
        {
            return Err(ReceiptError::NonCanonicalChargeOrder);
        }
        let amount = parse_canonical_nonnegative_decimal(&raw.decimal)?;
        sums.push(SumCharge {
            unit: raw.unit,
            field: raw.field,
            amount,
        });
    }
    Ok(sums)
}

fn parse_canonical_nonnegative_decimal(raw: &str) -> Result<Decimal, ReceiptError> {
    let parsed = Decimal::parse(raw).map_err(|_| ReceiptError::InvalidChargeDecimal)?;
    if parsed.is_negative() || format!("{parsed}") != raw {
        return Err(ReceiptError::InvalidChargeDecimal);
    }
    Ok(parsed)
}

fn validate_evidence(
    raw_evidence: Option<EvidenceDigest>,
    verdict: VerdictV2,
) -> Result<EvidenceState, ReceiptError> {
    match (verdict, raw_evidence) {
        (VerdictV2::Permit, Some(digest)) => Ok(EvidenceState::Evaluated(digest)),
        (VerdictV2::Deny(RefusalCode::PreGate), None) => Ok(EvidenceState::NotEvaluated),
        (VerdictV2::Deny(code), Some(digest)) if code != RefusalCode::PreGate => {
            Ok(EvidenceState::Evaluated(digest))
        }
        _ => Err(ReceiptError::InvalidEvidencePresence),
    }
}

#[cfg(test)]
use crate as fixture_types;

#[cfg(test)]
#[expect(
    dead_code,
    reason = "shared test oracle also contains evidence helpers used by integration tests"
)]
#[path = "../../tests/common/receipt_v2_oracle.rs"]
mod support;
#[cfg(test)]
use support::wire as oracle;

#[cfg(test)]
#[path = "codec_tests.rs"]
mod tests;

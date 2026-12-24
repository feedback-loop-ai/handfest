//! Private evaluated-evidence observation set and canonical SHA-256 commitment sealing.
//!
//! Raw observations and preimage bytes never cross the public receipt boundary or appear in
//! diagnostic text or `Debug` representations.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use sha2::{Digest, Sha256};

use crate::ast::{fmt_sha256_digest, Decimal, KeyId, MandateId, Scalar};
use crate::profile::{ProfileDigest, ProfileObservation, Supplied};
use crate::revocation::RevocationId;
use crate::ActorKind;

use super::codec::{write_decimal, write_i64, write_key, write_str, write_u64};

/// SHA-256 commitment over the canonical set of evidence that the evaluator recorded. For a list call
/// the facts of rows are in that set only through the derived blinding value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceDigest(pub [u8; 32]);

impl EvidenceDigest {
    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for EvidenceDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_sha256_digest(&self.0, f)
    }
}

impl fmt::Debug for EvidenceDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EvidenceDigest(\"{self}\")")
    }
}

/// Evidence commitment state on a v2 decision receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceState {
    /// Pre-gate refusal where no gate evaluation occurred.
    NotEvaluated,
    /// Single aggregate SHA-256 digest over what the evaluation recorded: every observation that the
    /// decision on one request reached. For a list call the facts of rows enter it only through the
    /// derived blinding value.
    Evaluated(EvidenceDigest),
}

/// Availability of the evaluated-evidence commitment on a verified receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceKnowledge {
    /// Historical v1 receipt: evaluated evidence was not committed.
    Unavailable,
    /// Authenticated v2 pre-gate refusal with no evaluation.
    NotEvaluated,
    /// Authenticated v2 single SHA-256 digest over the recorded evidence. For a list call the facts of
    /// rows enter it only through the derived blinding value.
    Evaluated(EvidenceDigest),
}

/// Secret 32-byte value in the evidence of one profile-aware decision. For one request the host adds
/// its own. For a list call the host's secret never enters the evidence: the list judgment derives
/// two values from it and adds those.
///
/// The evidence digest is unkeyed, so without this value anyone could confirm a guess at a fact
/// that takes few values. Handfest cannot check that it is random: the host must draw a fresh
/// unpredictable value for each decision, and keep and protect it with the recorded inputs.
/// There is no default and no public accessor, and `Debug` does not print it. Inside this crate the
/// list judgment reads it to derive its two values.
#[derive(Clone, Copy)]
pub struct EvidenceBlinding([u8; 32]);

impl EvidenceBlinding {
    /// Wraps a value the host drew for this one decision, or one of the two values that the list
    /// judgment derives.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for EvidenceBlinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EvidenceBlinding { .. }")
    }
}

const EVIDENCE_DOMAIN: &[u8] = b"HANDFEST-RECEIPT-EVIDENCE-v1\0";

const SCOPE_CHAIN_PRESENCE: u8 = 0;
const SCOPE_MANDATE_ID: u8 = 1;
const SCOPE_CLOCK: u8 = 2;
const SCOPE_PROOF_SIGNER: u8 = 3;
const SCOPE_PROOF_ACTOR_KIND: u8 = 4;
const SCOPE_PROOF_VALID_FROM: u8 = 5;
const SCOPE_PROOF_VALID_UNTIL: u8 = 6;
const SCOPE_PROOF_ANCHOR_ID: u8 = 7;
const SCOPE_REQUEST_ACTOR: u8 = 8;
const SCOPE_REQUEST_ACTION: u8 = 9;
const SCOPE_REQUEST_RESOURCE_KIND: u8 = 10;
const SCOPE_REQUEST_RESOURCE_ID: u8 = 11;
const SCOPE_REVOCATION_MATCH: u8 = 12;
const SCOPE_REVOCATION_EFFECTIVE_AT: u8 = 13;
const SCOPE_REVOCATION_PROOF_VALID_FROM: u8 = 14;
const SCOPE_REVOCATION_ISSUER: u8 = 15;
const SCOPE_PREDICATE_FACT: u8 = 16;
const SCOPE_PREDICATE_CLOCK: u8 = 17;
const SCOPE_CALL_PRIOR: u8 = 18;
const SCOPE_SUM_FACT: u8 = 19;
const SCOPE_SUM_PRIOR: u8 = 20;
const SCOPE_PROFILE: u8 = 21;
const SCOPE_BLINDING: u8 = 22;
const SCOPE_SUPPLIED: u8 = 23;

const TAG_ABSENT: u8 = 0;
const TAG_STR: u8 = 1;
const TAG_I64: u8 = 2;
const TAG_TIMESTAMP: u8 = 3;
const TAG_DECIMAL: u8 = 4;
const TAG_BOOL: u8 = 5;
const TAG_U64: u8 = 6;
const TAG_DIGEST: u8 = 7;
const TAG_KEY: u8 = 8;
const TAG_ACTOR_KIND: u8 = 9;
const TAG_OBSERVED: u8 = 10;
const TAG_UNVERIFIED: u8 = 11;
const TAG_UNKNOWN: u8 = 12;

#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum RevocationRole {
    Mandate = 0,
    IssuerKey = 1,
    GranteeKey = 2,
}

#[derive(Clone, Copy)]
pub(crate) enum RevocationSubject<'a> {
    Mandate(MandateId),
    Key(&'a KeyId),
}

/// Transient private recorder of reached evidence observations during one v2 evaluation.
pub(crate) struct EvidenceRecorder {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl EvidenceRecorder {
    pub(crate) const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub(crate) fn observe_chain_presence(&mut self, present: bool) {
        let key = alloc::vec![SCOPE_CHAIN_PRESENCE];
        let value = if present {
            encode_bool(true)
        } else {
            encode_absent()
        };
        self.record(key, value);
    }

    pub(crate) fn observe_mandate_id(&mut self, hop: usize, id: MandateId) {
        self.record(hop_key(SCOPE_MANDATE_ID, hop), encode_digest(id.as_bytes()));
    }

    pub(crate) fn observe_clock(&mut self, now: i64) {
        self.record(alloc::vec![SCOPE_CLOCK], encode_timestamp(now));
    }

    pub(crate) fn observe_proof_signer(&mut self, hop: usize, key: &KeyId) {
        self.record(hop_key(SCOPE_PROOF_SIGNER, hop), encode_key(key));
    }

    pub(crate) fn observe_proof_actor_kind(&mut self, hop: usize, kind: ActorKind) {
        self.record(
            hop_key(SCOPE_PROOF_ACTOR_KIND, hop),
            encode_actor_kind(kind),
        );
    }

    pub(crate) fn observe_proof_valid_from(&mut self, hop: usize, valid_from: i64) {
        self.record(
            hop_key(SCOPE_PROOF_VALID_FROM, hop),
            encode_timestamp(valid_from),
        );
    }

    pub(crate) fn observe_proof_valid_until(&mut self, hop: usize, valid_until: i64) {
        self.record(
            hop_key(SCOPE_PROOF_VALID_UNTIL, hop),
            encode_timestamp(valid_until),
        );
    }

    pub(crate) fn observe_proof_anchor_id(&mut self, hop: usize, anchor_id: &str) {
        self.record(hop_key(SCOPE_PROOF_ANCHOR_ID, hop), encode_str(anchor_id));
    }

    pub(crate) fn observe_request_actor(&mut self, key: &KeyId) {
        self.record(alloc::vec![SCOPE_REQUEST_ACTOR], encode_key(key));
    }

    pub(crate) fn observe_request_action(&mut self, action: &str) {
        self.record(alloc::vec![SCOPE_REQUEST_ACTION], encode_str(action));
    }

    pub(crate) fn observe_request_resource_kind(&mut self, kind: &str) {
        self.record(alloc::vec![SCOPE_REQUEST_RESOURCE_KIND], encode_str(kind));
    }

    pub(crate) fn observe_request_resource_id(&mut self, id: &str) {
        self.record(alloc::vec![SCOPE_REQUEST_RESOURCE_ID], encode_str(id));
    }

    pub(crate) fn observe_revocation_match(
        &mut self,
        hop: usize,
        role: RevocationRole,
        subject: RevocationSubject<'_>,
        matched: bool,
    ) {
        let key = revocation_query_key(SCOPE_REVOCATION_MATCH, hop, role, subject, None);
        let value = if matched {
            encode_bool(true)
        } else {
            encode_absent()
        };
        self.record(key, value);
    }

    pub(crate) fn observe_revocation_effective_at(
        &mut self,
        hop: usize,
        role: RevocationRole,
        subject: RevocationSubject<'_>,
        revocation_id: RevocationId,
        effective_at: i64,
    ) {
        let key = revocation_query_key(
            SCOPE_REVOCATION_EFFECTIVE_AT,
            hop,
            role,
            subject,
            Some(revocation_id),
        );
        self.record(key, encode_timestamp(effective_at));
    }

    pub(crate) fn observe_revocation_proof_valid_from(
        &mut self,
        hop: usize,
        role: RevocationRole,
        subject: RevocationSubject<'_>,
        revocation_id: RevocationId,
        valid_from: i64,
    ) {
        let key = revocation_query_key(
            SCOPE_REVOCATION_PROOF_VALID_FROM,
            hop,
            role,
            subject,
            Some(revocation_id),
        );
        self.record(key, encode_timestamp(valid_from));
    }

    pub(crate) fn observe_revocation_issuer(
        &mut self,
        hop: usize,
        role: RevocationRole,
        subject: RevocationSubject<'_>,
        revocation_id: RevocationId,
        issuer: &KeyId,
    ) {
        let key = revocation_query_key(
            SCOPE_REVOCATION_ISSUER,
            hop,
            role,
            subject,
            Some(revocation_id),
        );
        self.record(key, encode_key(issuer));
    }

    pub(crate) fn observe_predicate_fact(
        &mut self,
        hop: usize,
        ordinal: usize,
        field: &str,
        value: Option<&Scalar>,
    ) {
        let mut key = Vec::with_capacity(1 + 8 + 8 + 8 + field.len());
        key.push(SCOPE_PREDICATE_FACT);
        write_u64(&mut key, hop as u64);
        write_u64(&mut key, ordinal as u64);
        write_str(&mut key, field);
        let encoded = match value {
            None => encode_absent(),
            Some(scalar) => encode_scalar(scalar),
        };
        self.record(key, encoded);
    }

    pub(crate) fn observe_predicate_clock(
        &mut self,
        hop: usize,
        ordinal: usize,
        field: &str,
        now: i64,
    ) {
        let mut key = Vec::with_capacity(1 + 8 + 8 + 8 + field.len());
        key.push(SCOPE_PREDICATE_CLOCK);
        write_u64(&mut key, hop as u64);
        write_u64(&mut key, ordinal as u64);
        write_str(&mut key, field);
        self.record(key, encode_timestamp(now));
    }

    pub(crate) fn observe_call_prior(&mut self, hop: usize, ordinal: usize, prior: Option<u64>) {
        let mut key = Vec::with_capacity(1 + 8 + 8);
        key.push(SCOPE_CALL_PRIOR);
        write_u64(&mut key, hop as u64);
        write_u64(&mut key, ordinal as u64);
        let encoded = match prior {
            None => encode_absent(),
            Some(calls) => encode_u64(calls),
        };
        self.record(key, encoded);
    }

    pub(crate) fn observe_sum_fact(
        &mut self,
        hop: usize,
        ordinal: usize,
        unit: &str,
        field: &str,
        value: Option<&Scalar>,
    ) {
        let key = sum_key(SCOPE_SUM_FACT, hop, ordinal, unit, field);
        let encoded = match value {
            None => encode_absent(),
            Some(scalar) => encode_scalar(scalar),
        };
        self.record(key, encoded);
    }

    pub(crate) fn observe_sum_prior(
        &mut self,
        hop: usize,
        ordinal: usize,
        unit: &str,
        field: &str,
        prior: Option<Decimal>,
    ) {
        let key = sum_key(SCOPE_SUM_PRIOR, hop, ordinal, unit, field);
        let encoded = match prior {
            None => encode_absent(),
            Some(dec) => encode_decimal(dec),
        };
        self.record(key, encoded);
    }

    pub(crate) fn observe_profile(&mut self, digest: ProfileDigest) {
        self.record(alloc::vec![SCOPE_PROFILE], encode_digest(digest.as_bytes()));
    }

    pub(crate) fn observe_blinding(&mut self, blinding: EvidenceBlinding) {
        self.record(alloc::vec![SCOPE_BLINDING], encode_digest(&blinding.0));
    }

    /// Records everything supplied for one required field, or that nothing was. Items are numbered
    /// in the order of their bytes, so supply order leaves no trace.
    pub(crate) fn observe_supplied(
        &mut self,
        field: &str,
        items: &[Supplied],
        definition_limit: Option<u64>,
    ) {
        let mut encoded: Vec<_> = items
            .iter()
            .map(|item| encode_supplied(item, definition_limit))
            .collect();
        if encoded.is_empty() {
            encoded.push(encode_absent());
        }
        encoded.sort_unstable();
        for (index, item) in encoded.into_iter().enumerate() {
            let mut key = Vec::with_capacity(1 + 8 + field.len() + 8);
            key.push(SCOPE_SUPPLIED);
            write_str(&mut key, field);
            write_u64(&mut key, index as u64);
            self.record(key, item);
        }
    }

    /// Consumes all transient observations and seals one domain-separated SHA-256 digest.
    pub(crate) fn seal(self) -> EvidenceDigest {
        let mut hasher = Sha256::new();
        hasher.update(EVIDENCE_DOMAIN);
        for (key, value) in self.entries {
            hasher.update((key.len() as u64).to_be_bytes());
            hasher.update(&key);
            hasher.update(&value);
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        EvidenceDigest(out)
    }

    fn record(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.entries.insert(key, value);
    }
}

fn hop_key(scope: u8, hop: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(9);
    key.push(scope);
    write_u64(&mut key, hop as u64);
    key
}

fn revocation_query_key(
    scope: u8,
    hop: usize,
    role: RevocationRole,
    subject: RevocationSubject<'_>,
    revocation_id: Option<RevocationId>,
) -> Vec<u8> {
    let mut key = Vec::with_capacity(64);
    key.push(scope);
    write_u64(&mut key, hop as u64);
    key.push(role as u8);
    match subject {
        RevocationSubject::Mandate(id) => key.extend_from_slice(id.as_bytes()),
        RevocationSubject::Key(k) => write_key(&mut key, k),
    }
    if let Some(rev_id) = revocation_id {
        key.extend_from_slice(rev_id.as_bytes());
    }
    key
}

fn sum_key(scope: u8, hop: usize, ordinal: usize, unit: &str, field: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + 8 + 8 + 16 + unit.len() + field.len());
    key.push(scope);
    write_u64(&mut key, hop as u64);
    write_u64(&mut key, ordinal as u64);
    write_str(&mut key, unit);
    write_str(&mut key, field);
    key
}

fn encode_absent() -> Vec<u8> {
    alloc::vec![TAG_ABSENT]
}

fn encode_str(value: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 8 + value.len());
    buf.push(TAG_STR);
    write_str(&mut buf, value);
    buf
}

fn encode_i64(value: i64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9);
    buf.push(TAG_I64);
    write_i64(&mut buf, value);
    buf
}

fn encode_timestamp(value: i64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9);
    buf.push(TAG_TIMESTAMP);
    write_i64(&mut buf, value);
    buf
}

fn encode_decimal(value: Decimal) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    buf.push(TAG_DECIMAL);
    write_decimal(&mut buf, value);
    buf
}

fn encode_bool(value: bool) -> Vec<u8> {
    alloc::vec![TAG_BOOL, u8::from(value)]
}

fn encode_u64(value: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9);
    buf.push(TAG_U64);
    write_u64(&mut buf, value);
    buf
}

fn encode_digest(bytes: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(33);
    buf.push(TAG_DIGEST);
    buf.extend_from_slice(bytes);
    buf
}

fn encode_key(key: &KeyId) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 16 + key.scheme().len() + key.value().len());
    buf.push(TAG_KEY);
    write_key(&mut buf, key);
    buf
}

fn encode_actor_kind(kind: ActorKind) -> Vec<u8> {
    let byte = match kind {
        ActorKind::Human => 0u8,
        ActorKind::Org => 1u8,
        ActorKind::Agent => 2u8,
        ActorKind::Service => 3u8,
    };
    alloc::vec![TAG_ACTOR_KIND, byte]
}

pub(crate) fn encode_scalar(scalar: &Scalar) -> Vec<u8> {
    match scalar {
        Scalar::Str(s) => encode_str(s),
        Scalar::Int(n) => encode_i64(*n),
        Scalar::Timestamp(ts) => encode_timestamp(*ts),
        Scalar::Decimal(d) => encode_decimal(*d),
        Scalar::Bool(b) => encode_bool(*b),
    }
}

pub(crate) fn encode_supplied(item: &Supplied, definition_limit: Option<u64>) -> Vec<u8> {
    match item {
        Supplied::Unverified => alloc::vec![TAG_UNVERIFIED],
        Supplied::Unknown => alloc::vec![TAG_UNKNOWN],
        Supplied::Observed(observation) => encode_observation(observation, definition_limit),
    }
}

/// Every bound part in a fixed order, each with its own tag and length.
fn encode_observation(seen: &ProfileObservation, definition_limit: Option<u64>) -> Vec<u8> {
    let parts = [
        alloc::vec![TAG_OBSERVED],
        encode_scalar(&seen.value),
        seen.unit.as_deref().map_or_else(encode_absent, encode_str),
        encode_str(&seen.producer),
        encode_str(&seen.resource_kind),
        encode_str(&seen.resource_id),
        encode_timestamp(seen.observed_at),
        encode_u64(seen.max_age_seconds),
        encode_digest(seen.profile.as_bytes()),
        definition_limit.map_or_else(encode_absent, encode_u64),
    ];
    parts.concat()
}

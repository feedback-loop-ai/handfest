//! Evidence of a profiled decision, written down from the documented framing (HF-202).
//!
//! The new scopes 21 to 23 are encoded here, and the earlier ones by the reference encoder of
//! HF-109. Neither shares code with production. The walk through the checks is stated again for the
//! shape of the shared cases: every grant reads predicates first and then its quotas.

use handfest_core::ast::{Decimal, Quota, Scalar};
use handfest_core::profile::{ProfileObservation, Supplied};

use super::cases::Case;
use super::support::wire::{self, OracleEvValue, OracleObservation, OracleRevSubject};

/// Definition limit of a field of the shared definition.
fn definition_limit(field: &str) -> Option<u64> {
    (field == "m.size").then_some(300)
}

fn text(out: &mut Vec<u8>, value: &str) {
    out.push(1);
    wire::write_str(out, value);
}

/// The canonical text: no trailing zeros beyond the first fractional digit.
fn decimal(value: &Decimal) -> String {
    let scale = usize::from(value.scale());
    let digits = value.mantissa().unsigned_abs().to_string();
    let digits = format!("{digits:0>width$}", width = scale + 1);
    let (whole, fraction) = digits.split_at(digits.len() - scale);
    let fraction = fraction.trim_end_matches('0');
    let fraction = if fraction.is_empty() { "0" } else { fraction };
    let sign = if value.mantissa() < 0 { "-" } else { "" };
    format!("{sign}{whole}.{fraction}")
}

fn scalar(value: &Scalar) -> OracleEvValue {
    match value {
        Scalar::Str(value) => OracleEvValue::Str(value.clone()),
        Scalar::Int(value) => OracleEvValue::Int(*value),
        Scalar::Timestamp(value) => OracleEvValue::Timestamp(*value),
        Scalar::Decimal(value) => OracleEvValue::Decimal(decimal(value)),
        Scalar::Bool(value) => OracleEvValue::Bool(*value),
    }
}

fn observed(field: &str, seen: &ProfileObservation) -> Vec<u8> {
    let mut out = vec![0x0A];
    out.extend(scalar(&seen.value).encode());
    match &seen.unit {
        None => out.push(0),
        Some(unit) => text(&mut out, unit),
    }
    text(&mut out, &seen.producer);
    text(&mut out, &seen.resource_kind);
    text(&mut out, &seen.resource_id);
    out.push(3);
    wire::write_i64(&mut out, seen.observed_at);
    out.push(6);
    wire::write_u64(&mut out, seen.max_age_seconds);
    out.push(7);
    out.extend(wire::decode_hex_32(&seen.profile.to_string()));
    match definition_limit(field) {
        None => out.push(0),
        Some(limit) => {
            out.push(6);
            wire::write_u64(&mut out, limit);
        }
    }
    out
}

/// The entries of one required field.
fn supplied(case: &Case, field: &str) -> Vec<OracleObservation> {
    let mut items: Vec<Vec<u8>> = case
        .items
        .iter()
        .filter(|(name, _)| *name == field)
        .map(|(_, item)| match item {
            Supplied::Observed(seen) => observed(field, seen),
            Supplied::Unverified => vec![0x0B],
            Supplied::Unknown => vec![0x0C],
        })
        .collect();
    if items.is_empty() {
        items.push(vec![0]);
    }
    items.sort();
    (0u64..)
        .zip(items)
        .map(|(index, value)| {
            let mut key = vec![23];
            wire::write_str(&mut key, field);
            wire::write_u64(&mut key, index);
            OracleObservation { key, value }
        })
        .collect()
}

/// How far a decision got before it ended.
#[derive(Clone, Copy)]
pub(crate) enum Reached<'a> {
    /// The actor's key was compared and no revocation was looked up.
    Actor,
    /// The request's vocabulary was judged and no observation was read.
    Vocabulary,
    /// The last field whose items were judged.
    Field(&'a str),
    /// The last signed check of the leaf grant, counted from 0 in reading order; `None` when its
    /// action or resource already failed.
    Leaf(Option<usize>),
}

/// The digest of a case whose chain is the shared root and child, without revocations.
pub(crate) fn digest(case: &Case, reached: Reached<'_>) -> [u8; 32] {
    let mut seen = preamble(case);
    if !matches!(reached, Reached::Actor) {
        seen.extend(revocation_queries(case));
        let request = &case.request;
        seen.push(wire::obs_request_action(&request.action));
        seen.push(wire::obs_request_resource_kind(&request.resource_kind));
        seen.push(wire::obs_request_resource_id(&request.resource_id));
        let pinned = wire::sha256(case.body.as_bytes());
        for (scope, bytes) in [(21, pinned), (22, case.blinding)] {
            let mut value = vec![7];
            value.extend(bytes);
            let key = vec![scope];
            seen.push(OracleObservation { key, value });
        }
    }
    let last_field = match reached {
        Reached::Actor | Reached::Vocabulary => "",
        Reached::Field(field) => field,
        Reached::Leaf(_) => "~",
    };
    for field in ["a.amount", "m.name", "m.size"] {
        if field <= last_field {
            seen.extend(supplied(case, field));
        }
    }
    if let Reached::Leaf(last) = reached {
        seen.extend(signed_checks(case, 0, usize::MAX));
        if let Some(last) = last {
            seen.extend(signed_checks(case, 1, last));
        }
    }
    wire::encode_evidence_preimage(&seen).2
}

/// Mandates, clock, proofs and actor.
fn preamble(case: &Case) -> Vec<OracleObservation> {
    let mut out = vec![wire::obs_chain_presence(true), wire::obs_clock(case.now)];
    for (hop, grant) in (0u64..).zip(&case.chain) {
        let proof = &grant.proof;
        let signer = &proof.signer_key;
        out.extend([
            wire::obs_mandate_id(hop, grant.ast.mandate_id().0),
            wire::obs_proof_signer(hop, signer.scheme(), signer.value()),
            wire::obs_proof_actor_kind(hop, wire::ACTOR_ORG),
            wire::obs_proof_valid_from(hop, proof.valid_from),
            wire::obs_proof_valid_until(hop, proof.valid_until),
            wire::obs_proof_anchor_id(hop, &proof.anchor_id),
        ]);
    }
    let actor = &case.request.actor_key;
    out.push(wire::obs_request_actor(actor.scheme(), actor.value()));
    out
}

fn revocation_queries(case: &Case) -> Vec<OracleObservation> {
    let mut out = Vec::new();
    for (hop, grant) in (0u64..).zip(&case.chain) {
        let key = |key: &handfest_core::ast::KeyId| {
            OracleRevSubject::Key(key.scheme().to_string(), key.value().to_string())
        };
        for (role, subject) in [
            (
                wire::ROLE_MANDATE,
                OracleRevSubject::Mandate(grant.ast.mandate_id().0),
            ),
            (wire::ROLE_ISSUER_KEY, key(grant.ast.from().key())),
            (wire::ROLE_GRANTEE_KEY, key(grant.ast.to().key())),
        ] {
            out.push(wire::obs_revocation_match(hop, role, &subject, false));
        }
    }
    out
}

/// The predicate, call and sum reads of one grant, up to and including check `last`.
fn signed_checks(case: &Case, hop: usize, last: usize) -> Vec<OracleObservation> {
    let grant = &case.chain[hop];
    let at = hop as u64;
    let value = |field: &str| {
        let item = case.items.iter().find(|(name, _)| *name == field);
        let Some((_, Supplied::Observed(seen))) = item else {
            panic!("a grant is judged on observed values only");
        };
        scalar(&seen.value)
    };
    let usage = case.usage.per_mandate.get(&grant.ast.mandate_id());
    let mut checks: Vec<Vec<OracleObservation>> = Vec::new();
    for (ordinal, predicate) in (0u64..).zip(grant.ast.where_clauses()) {
        let field = predicate.field_path();
        checks.push(vec![wire::obs_predicate_fact(
            at,
            ordinal,
            field,
            value(field),
        )]);
    }
    for (ordinal, quota) in (0u64..).zip(grant.ast.limits()) {
        checks.push(match quota {
            Quota::Calls(_) => {
                let prior = usage.map(|usage| usage.calls);
                vec![wire::obs_call_prior(at, ordinal, prior)]
            }
            Quota::Sum { unit, field, .. } => {
                let amount = value(field);
                let negative =
                    matches!(&amount, OracleEvValue::Decimal(text) if text.starts_with('-'));
                let mut reads = vec![wire::obs_sum_fact(at, ordinal, unit, field, amount)];
                if !negative {
                    let prior = usage
                        .and_then(|usage| usage.sums.get(&(unit.clone(), field.clone())))
                        .map(decimal);
                    reads.push(wire::obs_sum_prior(
                        at,
                        ordinal,
                        unit,
                        field,
                        prior.as_deref(),
                    ));
                }
                reads
            }
            Quota::WindowCalls { .. } | Quota::WindowSum { .. } => {
                panic!("no oracle case holds a limit over a period of time")
            }
        });
    }
    checks
        .into_iter()
        .take(last.saturating_add(1))
        .flatten()
        .collect()
}

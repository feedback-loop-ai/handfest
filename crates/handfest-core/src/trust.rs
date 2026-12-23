//! Operator trust policy: who owns each resource, and what evidence each action on it needs.
//!
//! [`TrustBinding::authorize`] runs the existing gate first and can only turn its permit into a
//! denial. A policy never admits what the grant chain itself refuses.

mod decode;

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;
use core::slice;

use crate::ast::{fmt_sha256_digest, sha256_bytes, ActionPat, KeyId, MandateId, ResourceSel};
use crate::evidence::{EvidenceBindingError, EvidenceDecision, EvidenceRequirement};
use crate::exact_json::{JsonError, UnknownKeyError};
use crate::gate::{
    authorize_with_revocations, build_receipt, first_profiled_hop, ActionRequest, DecisionReceipt,
    QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use crate::Verdict;

/// Format version accepted by [`TrustPolicy::from_json_bytes`].
pub const TRUST_POLICY_SCHEMA: &str = "handfest.trust-policy/v1";

/// Largest accepted policy document in bytes (1 MiB).
pub const MAX_TRUST_POLICY_BYTES: usize = 1_048_576;

const MAX_TENANT_BYTES: usize = 128;

/// Content identity of a [`TrustPolicy`]: the SHA-256 digest of its exact bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustPolicyId([u8; 32]);

impl fmt::Display for TrustPolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_sha256_digest(&self.0, f)
    }
}

/// Operator-chosen tenant name (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`), compared byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TenantId(String);

impl TenantId {
    /// Parses a tenant name. There is no wildcard tenant.
    pub fn parse(raw: &str) -> Result<Self, TrustPolicyError> {
        let well_formed = raw.len() <= MAX_TENANT_BYTES
            && raw.starts_with(|c: char| c.is_ascii_alphanumeric())
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !well_formed {
            return Err(TrustPolicyError::InvalidTenant);
        }
        Ok(Self(raw.to_string()))
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tenancy {
    Single,
    Multi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HopSelector {
    Root,
    Leaf,
    Every,
}

impl HopSelector {
    /// Hop indexes selected on a non-empty chain of `len` grants.
    const fn hops(self, len: usize) -> Range<usize> {
        match self {
            Self::Root => 0..1,
            Self::Leaf => len - 1..len,
            Self::Every => 0..len,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct HopRequirement {
    evidence: EvidenceRequirement,
    hop: HopSelector,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustRule {
    tenant: Option<TenantId>,
    resource: ResourceSel,
    actions: Vec<ActionPat>,
    owners: Vec<KeyId>,
    require: Vec<HopRequirement>,
}

/// A whole, validated trust policy document. [`Self::from_json_bytes`] is its only constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPolicy {
    id: TrustPolicyId,
    tenancy: Tenancy,
    rules: Vec<TrustRule>,
}

impl TrustPolicy {
    /// Decodes and validates one policy document. Any fault refuses the whole document.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, TrustPolicyError> {
        let (tenancy, rules) = decode::decode_policy(bytes)?;
        Ok(Self {
            id: TrustPolicyId(sha256_bytes(bytes)),
            tenancy,
            rules,
        })
    }

    /// Returns the content identity named in every denial of this policy.
    #[must_use]
    pub const fn id(&self) -> TrustPolicyId {
        self.id
    }

    /// Pairs the policy with the tenant it is applied for: required by a multi-tenant policy and
    /// refused by a single-tenant one.
    pub fn bind(self, tenant: Option<TenantId>) -> Result<TrustBinding, TrustPolicyError> {
        match (self.tenancy, &tenant) {
            (Tenancy::Multi, None) => Err(TrustPolicyError::TenantRequired),
            (Tenancy::Single, Some(_)) => Err(TrustPolicyError::TenantForbidden),
            (Tenancy::Multi, Some(_)) | (Tenancy::Single, None) => Ok(TrustBinding {
                policy: self,
                tenant,
            }),
        }
    }
}

/// Inputs of the existing gate, borrowed for one [`TrustBinding::authorize`] ruling.
#[derive(Debug, Clone, Copy)]
pub struct GateInputs<'a> {
    pub chain: &'a [VerifiedMandate],
    pub request: &'a ActionRequest,
    pub facts: &'a VerifiedFacts,
    pub usage: &'a QuotaSnapshot,
    pub revocations: &'a RevocationSnapshot,
    pub now: i64,
    pub prev_receipt_hash: Option<MandateId>,
}

/// Why a trust policy refused a request that the grant chain permits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustCause {
    /// No rule covers this tenant, resource and action.
    NoApplicableRule,
    /// The root grant's signer is not an owner under every applicable rule.
    UntrustedOwnerRoot,
    /// The grant at `hop` does not carry `requirement` as verified evidence.
    UnmetEvidence {
        hop: usize,
        requirement: EvidenceRequirement,
    },
    /// The evidence attached to the grant at `hop` is not bound to that grant.
    EvidenceBinding {
        hop: usize,
        source: EvidenceBindingError,
    },
}

impl fmt::Display for TrustCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoApplicableRule => f.write_str("no_applicable_rule"),
            Self::UntrustedOwnerRoot => f.write_str("untrusted_owner_root"),
            Self::UnmetEvidence { hop, requirement } => {
                write!(f, "unmet_evidence hop={hop} requirement={requirement}")
            }
            Self::EvidenceBinding { hop, source } => {
                write!(f, "evidence_binding hop={hop} error=\"{source}\"")
            }
        }
    }
}

/// Attributable policy refusal. Its [`fmt::Display`] text is the receipt's denial reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDenial {
    pub policy: TrustPolicyId,
    pub tenant: Option<TenantId>,
    pub cause: TrustCause,
}

impl fmt::Display for TrustDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "trust-policy {} ", self.policy)?;
        if let Some(tenant) = &self.tenant {
            write!(f, "tenant=\"{tenant}\" ")?;
        }
        write!(f, "cause={}", self.cause)
    }
}

/// Outcome of [`TrustBinding::authorize`]. `denial` is present exactly when the policy refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRuling {
    pub verdict: Verdict,
    pub receipt: DecisionReceipt,
    pub denial: Option<TrustDenial>,
}

/// A trust policy paired with the tenant it is applied for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustBinding {
    policy: TrustPolicy,
    tenant: Option<TenantId>,
}

impl TrustBinding {
    /// Rules on one request: the existing gate first, then this policy on a permit.
    ///
    /// A denial of the existing gate is returned unchanged. A refusal by the policy is an ordinary
    /// v1 denial receipt whose reason is the [`TrustDenial`] text.
    #[must_use]
    pub fn authorize(&self, inputs: GateInputs<'_>) -> TrustRuling {
        let (verdict, receipt) = authorize_with_revocations(
            inputs.chain,
            inputs.request,
            inputs.facts,
            inputs.usage,
            inputs.revocations,
            inputs.now,
            inputs.prev_receipt_hash,
        );
        let ruled = match verdict {
            Verdict::Permit => self.admit_resource(
                inputs.chain,
                &inputs.request.action,
                &inputs.request.resource_kind,
                &inputs.request.resource_id,
            ),
            Verdict::Deny { .. } => Ok(()),
        };
        match ruled {
            Ok(()) => TrustRuling {
                verdict,
                receipt,
                denial: None,
            },
            Err(cause) => self.refuse(&inputs, receipt.chain_ids, cause),
        }
    }

    fn refuse(
        &self,
        inputs: &GateInputs<'_>,
        chain_ids: Vec<MandateId>,
        cause: TrustCause,
    ) -> TrustRuling {
        let denial = TrustDenial {
            policy: self.policy.id,
            tenant: self.tenant.clone(),
            cause,
        };
        let verdict = Verdict::Deny {
            reason: denial.to_string(),
        };
        let request = inputs.request;
        let receipt = build_receipt(
            chain_ids,
            request.actor_key.clone(),
            &request.action,
            (&request.resource_kind, &request.resource_id),
            inputs.now,
            verdict.clone(),
            inputs.prev_receipt_hash,
        );
        TrustRuling {
            verdict,
            receipt,
            denial: Some(denial),
        }
    }

    /// Returns `true` when this policy is certain to refuse `action` on every resource of
    /// `resource_kind` that `chain` could permit, or on `resource_id` when it is fixed.
    ///
    /// A chain that pins a profile is always refused, because the gate behind [`Self::authorize`]
    /// has no profile context. Tool discovery uses this to omit a tool. `false` promises nothing:
    /// the call itself is still ruled on by [`Self::authorize`].
    #[must_use]
    pub fn forecloses(
        &self,
        chain: &[VerifiedMandate],
        action: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> bool {
        let Some(leaf) = chain.last() else {
            return true;
        };
        if first_profiled_hop(chain).is_some() {
            return true;
        }
        if let Some(id) = resource_id {
            return self
                .admit_resource(chain, action, resource_kind, id)
                .is_err();
        }
        let (admitting, refusing): (Vec<&TrustRule>, Vec<&TrustRule>) = self
            .rules_for(action, resource_kind)
            .partition(|rule| admit_under(chain, slice::from_ref(rule)).is_ok());
        leaf.ast
            .on()
            .iter()
            .filter(|grant| grant.kind() == resource_kind)
            .all(|grant| {
                admitting
                    .iter()
                    .all(|rule| rule_has_no_effect(rule, grant, &refusing))
            })
    }

    fn admit_resource(
        &self,
        chain: &[VerifiedMandate],
        action: &str,
        resource_kind: &str,
        resource_id: &str,
    ) -> Result<(), TrustCause> {
        let rules: Vec<&TrustRule> = self
            .rules_for(action, resource_kind)
            .filter(|rule| rule.resource.matches(resource_id))
            .collect();
        admit_under(chain, &rules)
    }

    /// Rules of this binding's tenant for `action` on `resource_kind`, under any pattern.
    fn rules_for<'a>(
        &'a self,
        action: &'a str,
        resource_kind: &'a str,
    ) -> impl Iterator<Item = &'a TrustRule> {
        self.policy.rules.iter().filter(move |rule| {
            rule.tenant == self.tenant
                && rule.resource.kind() == resource_kind
                && rule.actions.iter().any(|pat| pat.matches(action))
        })
    }
}

/// Applies every rule in `rules` together to a non-empty `chain`.
fn admit_under(chain: &[VerifiedMandate], rules: &[&TrustRule]) -> Result<(), TrustCause> {
    if rules.is_empty() {
        return Err(TrustCause::NoApplicableRule);
    }
    let root_signer = &chain[0].proof.signer_key;
    if !rules.iter().all(|rule| rule.owners.contains(root_signer)) {
        return Err(TrustCause::UntrustedOwnerRoot);
    }
    for (hop, grant) in chain.iter().enumerate() {
        check_evidence_binding(grant)
            .map_err(|source| TrustCause::EvidenceBinding { hop, source })?;
    }
    // Sorted by hop, then requirement, so that rule and list order never shows in a cause.
    let wanted: BTreeSet<(usize, EvidenceRequirement)> = rules
        .iter()
        .flat_map(|rule| &rule.require)
        .flat_map(|need| need.hop.hops(chain.len()).map(|hop| (hop, need.evidence)))
        .collect();
    for (hop, requirement) in wanted {
        if !matches!(
            chain[hop].satisfies(requirement),
            Ok(EvidenceDecision::Satisfied)
        ) {
            return Err(TrustCause::UnmetEvidence { hop, requirement });
        }
    }
    Ok(())
}

/// Checks that any evidence attached to `grant` still belongs to it. The inquiry reports a binding
/// error whichever category it is asked about, so the category and the status do not matter here.
fn check_evidence_binding(grant: &VerifiedMandate) -> Result<(), EvidenceBindingError> {
    grant.inspect(EvidenceRequirement::Identity).map(|_| ())
}

/// Returns `true` when `rule`, which admits the chain by itself, permits nothing under `grant`.
fn rule_has_no_effect(rule: &TrustRule, grant: &ResourceSel, refusing: &[&TrustRule]) -> bool {
    !patterns_overlap(grant.pattern(), rule.resource.pattern())
        || refusing
            .iter()
            .any(|other| other.resource.subsumes(grant) || other.resource.subsumes(&rule.resource))
}

/// Returns `true` when some string matches both `*`-only patterns.
///
/// Walks both patterns from their ends. `row[i]` tells whether `short[i..]` and the part of `long`
/// read so far have a string in common.
fn patterns_overlap(a: &str, b: &str) -> bool {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let short = short.as_bytes();
    let end = short.len();
    let mut row = vec![false; end + 1];
    row[end] = true;
    for (i, &s) in short.iter().enumerate().rev() {
        row[i] = s == b'*' && row[i + 1];
    }
    for l in long.bytes().rev() {
        let mut diagonal = row[end];
        row[end] = diagonal && l == b'*';
        for (i, &s) in short.iter().enumerate().rev() {
            let previous = row[i];
            row[i] = if s == b'*' || l == b'*' {
                previous || row[i + 1]
            } else {
                s == l && diagonal
            };
            diagonal = previous;
        }
    }
    row[0]
}

/// Typed refusal of a trust policy document or of its pairing with a tenant.
///
/// `path` names the object at fault, for example `rule 0` or `rule 0 requirement 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustPolicyError {
    TooLarge,
    NotUtf8,
    Json(JsonError),
    UnsupportedSchema(String),
    MissingField {
        path: String,
        field: &'static str,
    },
    UnknownField(UnknownKeyError),
    InvalidValue {
        path: String,
        field: &'static str,
        detail: String,
    },
    NoRules,
    NoActions {
        rule: usize,
    },
    NoOwners {
        rule: usize,
    },
    OwnerWildcard {
        rule: usize,
    },
    /// A repeated list entry, or a rule identical to an earlier one (`field` is then `rules`).
    Duplicate {
        path: String,
        field: &'static str,
    },
    RuleTenantMissing {
        rule: usize,
    },
    RuleTenantForbidden {
        rule: usize,
    },
    InvalidTenant,
    TenantRequired,
    TenantForbidden,
}

impl fmt::Display for TrustPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "trust policy exceeds {MAX_TRUST_POLICY_BYTES} bytes"),
            Self::NotUtf8 => f.write_str("trust policy is not valid UTF-8"),
            Self::Json(err) => write!(f, "invalid trust policy JSON: {err}"),
            Self::UnsupportedSchema(found) => write!(
                f,
                "unsupported trust policy schema '{found}'; expected '{TRUST_POLICY_SCHEMA}'"
            ),
            Self::MissingField { path, field } => {
                write!(f, "{path}: missing required field '{field}'")
            }
            Self::UnknownField(err) => write!(f, "{err}"),
            Self::InvalidValue {
                path,
                field,
                detail,
            } => write!(f, "{path}: invalid '{field}': {detail}"),
            Self::NoRules => f.write_str("trust policy must declare at least one rule"),
            Self::NoActions { rule } => write!(f, "rule {rule}: 'actions' must not be empty"),
            Self::NoOwners { rule } => write!(f, "rule {rule}: 'owners' must not be empty"),
            Self::OwnerWildcard { rule } => {
                write!(f, "rule {rule}: an owner must be one exact key, without '*'")
            }
            Self::Duplicate { path, field } => write!(f, "{path}: duplicate entry in '{field}'"),
            Self::RuleTenantMissing { rule } => write!(
                f,
                "rule {rule}: a multi-tenant policy requires 'tenant' in every rule"
            ),
            Self::RuleTenantForbidden { rule } => write!(
                f,
                "rule {rule}: a single-tenant policy must not name a 'tenant'"
            ),
            Self::InvalidTenant => write!(
                f,
                "tenant must be 1 to {MAX_TENANT_BYTES} ASCII letters, digits, '.', '_' or '-', starting with a letter or digit"
            ),
            Self::TenantRequired => f.write_str("a multi-tenant trust policy requires a tenant"),
            Self::TenantForbidden => {
                f.write_str("a single-tenant trust policy does not accept a tenant")
            }
        }
    }
}

impl core::error::Error for TrustPolicyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Json(err) => Some(err),
            Self::UnknownField(err) => Some(err),
            Self::TooLarge
            | Self::NotUtf8
            | Self::UnsupportedSchema(_)
            | Self::MissingField { .. }
            | Self::InvalidValue { .. }
            | Self::NoRules
            | Self::NoActions { .. }
            | Self::NoOwners { .. }
            | Self::OwnerWildcard { .. }
            | Self::Duplicate { .. }
            | Self::RuleTenantMissing { .. }
            | Self::RuleTenantForbidden { .. }
            | Self::InvalidTenant
            | Self::TenantRequired
            | Self::TenantForbidden => None,
        }
    }
}

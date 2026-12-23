//! Vocabulary checks for profile-bound grants, chains, requests and observations.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{
    ActionPat, HandfestAst, MandateId, Predicate, PredicateOp, Quota, ResourceSel, ScalarKind,
};
use crate::cnl::render_canonical;
use crate::gate::{
    verify_chain_structure, verify_draft_chain_structure, ActionRequest, ChainStructureError,
    VerifiedFacts, VerifiedMandate, CONTEXT_TIME,
};
use crate::receipt::evidence::EvidenceRecorder;

use super::observation::{judge, Expected};
use super::{
    is_reviewable_line, is_reviewable_text, FactDefinition, ProfileDefinition, ProfileFacts,
    ProfileRef, ProfileRefusal, ProfileRefusalCode, ProfileRegistry, PROFILE_UNSAFE_REVIEW_TEXT,
};

/// Reason a profile-bound grant uses terms its pinned definition does not support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileGrantError {
    /// The canonical text or the envelope's anchor label cannot be shown safely for review.
    UnsafeReviewText,
    UndeclaredAction(ActionPat),
    UndeclaredResourceKind(ResourceSel),
    SelectorOutOfScope(ResourceSel),
    /// The action pattern has no declared pairing with any selected resource kind.
    ActionWithoutResource(ActionPat),
    /// The selector has no declared pairing with any allowed action.
    ResourceWithoutAction(ResourceSel),
    UndeclaredField(String),
    /// A predicate on this field does not fit its declared scalar type.
    PredicateType(String),
    /// A sum over this field does not fit its declared scalar type or unit.
    SumTypeOrUnit(String),
}

impl ProfileGrantError {
    /// Returns the stable machine-readable code of this failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsafeReviewText => PROFILE_UNSAFE_REVIEW_TEXT,
            Self::UndeclaredAction(_) => "profile_undeclared_action",
            Self::UndeclaredResourceKind(_) => "profile_undeclared_resource_kind",
            Self::SelectorOutOfScope(_) => "profile_selector_out_of_scope",
            Self::ActionWithoutResource(_) | Self::ResourceWithoutAction(_) => {
                "profile_incompatible_action_resource"
            }
            Self::UndeclaredField(_) => "profile_undeclared_field",
            Self::PredicateType(_) => "profile_predicate_type",
            Self::SumTypeOrUnit(_) => "profile_sum_type_or_unit",
        }
    }
}

impl fmt::Display for ProfileGrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafeReviewText => f.write_str("text cannot be shown safely for review"),
            Self::UndeclaredAction(action) => {
                write!(f, "action '{action}' matches no declared action")
            }
            Self::UndeclaredResourceKind(resource) => {
                write!(f, "resource kind '{}' is not declared", resource.kind())
            }
            Self::SelectorOutOfScope(resource) => write!(
                f,
                "resource '{resource}' exceeds the declared ID scope of its kind"
            ),
            Self::ActionWithoutResource(action) => write!(
                f,
                "action '{action}' supports none of the selected resource kinds"
            ),
            Self::ResourceWithoutAction(resource) => write!(
                f,
                "resource kind '{}' is supported by none of the allowed actions",
                resource.kind()
            ),
            Self::UndeclaredField(field) => write!(f, "field '{field}' is not declared"),
            Self::PredicateType(field) => {
                write!(f, "predicate on '{field}' does not fit its declared type")
            }
            Self::SumTypeOrUnit(field) => {
                write!(
                    f,
                    "sum over '{field}' does not fit its declared type or unit"
                )
            }
        }
    }
}

impl core::error::Error for ProfileGrantError {}

/// Error returned when a chain cannot be bound to the one definition it pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileChainError {
    Structure(ChainStructureError),
    /// The chain is unprofiled. No reference is ever inferred for it.
    BindingRequired,
    UnknownId(ProfileRef),
    UnknownRevision(ProfileRef),
    Grant {
        hop: usize,
        source: ProfileGrantError,
    },
}

impl ProfileChainError {
    /// Returns the stable machine-readable code of this failure.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Structure(source) => source.code(),
            Self::BindingRequired => "profile_binding_required",
            Self::UnknownId(_) => "profile_unknown_id",
            Self::UnknownRevision(_) => "profile_unknown_revision",
            Self::Grant { source, .. } => source.code(),
        }
    }
}

impl fmt::Display for ProfileChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Structure(source) => write!(f, "{source}"),
            Self::BindingRequired => f.write_str("mandate chain pins no profile"),
            Self::UnknownId(reference) => {
                write!(f, "no definition is configured for profile '{reference}'")
            }
            Self::UnknownRevision(reference) => write!(
                f,
                "only other revisions are configured for profile '{reference}'"
            ),
            Self::Grant { hop, source } => write!(f, "hop {hop}: {source}"),
        }
    }
}

impl core::error::Error for ProfileChainError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Structure(source) => Some(source),
            Self::Grant { source, .. } => Some(source),
            Self::BindingRequired | Self::UnknownId(_) | Self::UnknownRevision(_) => None,
        }
    }
}

impl From<ChainStructureError> for ProfileChainError {
    fn from(source: ChainStructureError) -> Self {
        Self::Structure(source)
    }
}

/// Verified chain bound to the single definition every hop pins.
///
/// Borrows both the chain and the registry snapshot, so later configuration changes cannot alter
/// what its terms mean.
#[derive(Debug, Clone)]
pub struct ResolvedProfiledChain<'a> {
    chain: &'a [VerifiedMandate],
    chain_ids: Vec<MandateId>,
    reference: &'a ProfileRef,
    definition: &'a ProfileDefinition,
}

impl<'a> ResolvedProfiledChain<'a> {
    /// Returns the ordered verified mandates.
    #[must_use]
    pub const fn chain(&self) -> &'a [VerifiedMandate] {
        self.chain
    }

    /// Returns the ordered canonical mandate IDs.
    #[must_use]
    pub fn chain_ids(&self) -> &[MandateId] {
        &self.chain_ids
    }

    /// Returns the profile reference signed at every hop.
    #[must_use]
    pub const fn reference(&self) -> &'a ProfileRef {
        self.reference
    }

    /// Returns the pinned definition.
    #[must_use]
    pub const fn definition(&self) -> &'a ProfileDefinition {
        self.definition
    }

    /// Returns every fact field the signed grants read, once each and in ascending order. A decision
    /// needs an observation of each. `context.time` is left out: the trusted gate time answers it.
    ///
    /// A list needs each for every row and judged action. It states a row count itself only where no
    /// signed condition reads that field.
    pub fn required_fields(&self) -> impl Iterator<Item = &'a str> {
        required_fields(self.chain).into_keys()
    }
}

/// Binds an anchor-verified, root-first chain to the definition it pins.
///
/// Checks the complete chain structure first, then resolves the common reference, then validates
/// the terms and review text of every grant in root-first order.
pub fn resolve_profiled_chain<'a>(
    chain: &'a [VerifiedMandate],
    registry: &'a ProfileRegistry,
) -> Result<ResolvedProfiledChain<'a>, ProfileChainError> {
    let chain_ids = verify_chain_structure(chain)?;
    let (reference, definition) = resolve_pin(&chain[0].ast, registry)?;
    for (hop, mandate) in chain.iter().enumerate() {
        validate_profiled_grant(definition, &mandate.ast)
            .and_then(|()| {
                if is_reviewable_line(&mandate.proof.anchor_id) {
                    Ok(())
                } else {
                    Err(ProfileGrantError::UnsafeReviewText)
                }
            })
            .map_err(|source| ProfileChainError::Grant { hop, source })?;
    }
    Ok(ResolvedProfiledChain {
        chain,
        chain_ids,
        reference,
        definition,
    })
}

/// Checks an unsigned, root-first draft chain exactly as [`resolve_profiled_chain`] checks a
/// verified one and returns the ordered draft IDs. Proves nothing about signatures.
pub fn preflight_profiled_drafts(
    drafts: &[HandfestAst],
    registry: &ProfileRegistry,
) -> Result<Vec<MandateId>, ProfileChainError> {
    let ids = verify_draft_chain_structure(drafts)?;
    let (_, definition) = resolve_pin(&drafts[0], registry)?;
    for (hop, draft) in drafts.iter().enumerate() {
        validate_profiled_grant(definition, draft)
            .map_err(|source| ProfileChainError::Grant { hop, source })?;
    }
    Ok(ids)
}

fn resolve_pin<'a>(
    root: &'a HandfestAst,
    registry: &'a ProfileRegistry,
) -> Result<(&'a ProfileRef, &'a ProfileDefinition), ProfileChainError> {
    let reference = root.profile().ok_or(ProfileChainError::BindingRequired)?;
    Ok((reference, registry.resolve(reference)?))
}

/// Checks one grant's canonical review text and every term against its pinned definition.
///
/// Establishes term validity only. Chain authority requires [`resolve_profiled_chain`].
pub fn validate_profiled_grant(
    definition: &ProfileDefinition,
    ast: &HandfestAst,
) -> Result<(), ProfileGrantError> {
    if !is_reviewable_text(&render_canonical(ast)) {
        return Err(ProfileGrantError::UnsafeReviewText);
    }
    for action in ast.allow() {
        if !definition.actions.keys().any(|name| action.matches(name)) {
            return Err(ProfileGrantError::UndeclaredAction(action.clone()));
        }
    }
    for resource in ast.on() {
        let Some(declared) = definition.resources.get(resource.kind()) else {
            return Err(ProfileGrantError::UndeclaredResourceKind(resource.clone()));
        };
        if !declared.id_scope.subsumes(resource) {
            return Err(ProfileGrantError::SelectorOutOfScope(resource.clone()));
        }
    }
    validate_pairings(definition, ast)?;
    for predicate in ast.where_clauses() {
        validate_predicate(definition, predicate)?;
    }
    for quota in ast.limits() {
        if let Quota::Sum { unit, field, .. } = quota {
            let fact = declared_fact(definition, field)?;
            if fact.kind != ScalarKind::Decimal || fact.unit.as_ref() != Some(unit) {
                return Err(ProfileGrantError::SumTypeOrUnit(field.clone()));
            }
        }
    }
    Ok(())
}

/// Every ALLOW and ON term must take part in at least one declared action/kind pairing.
fn validate_pairings(
    definition: &ProfileDefinition,
    ast: &HandfestAst,
) -> Result<(), ProfileGrantError> {
    let pairs = |action: &ActionPat, resource: &ResourceSel| {
        definition.actions.iter().any(|(name, declared)| {
            action.matches(name) && declared.resource_kinds.contains(resource.kind())
        })
    };
    for action in ast.allow() {
        if !ast.on().iter().any(|resource| pairs(action, resource)) {
            return Err(ProfileGrantError::ActionWithoutResource(action.clone()));
        }
    }
    for resource in ast.on() {
        if !ast.allow().iter().any(|action| pairs(action, resource)) {
            return Err(ProfileGrantError::ResourceWithoutAction(resource.clone()));
        }
    }
    Ok(())
}

fn declared_fact<'a>(
    definition: &'a ProfileDefinition,
    field: &str,
) -> Result<&'a FactDefinition, ProfileGrantError> {
    definition
        .facts
        .get(field)
        .ok_or_else(|| ProfileGrantError::UndeclaredField(field.into()))
}

fn validate_predicate(
    definition: &ProfileDefinition,
    predicate: &Predicate,
) -> Result<(), ProfileGrantError> {
    let kind = declared_fact(definition, predicate.field_path())?.kind;
    let fits = match predicate.op() {
        PredicateOp::Eq(value) => value.kind() == kind,
        PredicateOp::Gte(value)
        | PredicateOp::Gt(value)
        | PredicateOp::Lte(value)
        | PredicateOp::Lt(value) => value.kind() == kind && kind != ScalarKind::Bool,
        PredicateOp::In(values) => values.iter().all(|value| value.kind() == kind),
        PredicateOp::Prefix(_) => kind == ScalarKind::Str,
    };
    if !fits {
        return Err(ProfileGrantError::PredicateType(
            predicate.field_path().into(),
        ));
    }
    Ok(())
}

/// Checks a syntactically valid request against the pinned vocabulary.
pub(crate) fn check_request_vocabulary(
    resolved: &ResolvedProfiledChain<'_>,
    request: &ActionRequest,
) -> Result<(), ProfileRefusal> {
    judge_vocabulary(resolved.definition, request).map_err(|code| ProfileRefusal {
        code,
        hop: None,
        field: None,
    })
}

fn judge_vocabulary(
    definition: &ProfileDefinition,
    request: &ActionRequest,
) -> Result<(), ProfileRefusalCode> {
    let action = definition
        .actions
        .get(&request.action)
        .ok_or(ProfileRefusalCode::UndeclaredAction)?;
    let resource = definition
        .resources
        .get(&request.resource_kind)
        .ok_or(ProfileRefusalCode::UndeclaredResourceKind)?;
    if !action.resource_kinds.contains(&request.resource_kind) {
        return Err(ProfileRefusalCode::IncompatibleActionResource);
    }
    if !resource.id_scope.matches(&request.resource_id) {
        return Err(ProfileRefusalCode::ResourceOutOfScope);
    }
    Ok(())
}

/// Records and judges everything supplied for each field the chain requires, up to the first
/// refused one, and projects the agreed scalars for the ordinary policy checks.
pub(crate) fn check_required_facts(
    resolved: &ResolvedProfiledChain<'_>,
    request: &ActionRequest,
    facts: &ProfileFacts,
    now: i64,
    mut evidence: Option<&mut EvidenceRecorder>,
) -> Result<VerifiedFacts, ProfileRefusal> {
    let mut projected = VerifiedFacts::new();
    for (field, hop) in required_fields(resolved.chain) {
        let declared = &resolved.definition.facts[field];
        let items = facts.items(field);
        if let Some(evidence) = evidence.as_deref_mut() {
            evidence.observe_supplied(field, items, declared.max_age_seconds);
        }
        let expected = Expected {
            declared,
            request,
            profile: resolved.reference.digest(),
            now,
        };
        let value = judge(items, &expected).map_err(|code| ProfileRefusal {
            code,
            hop: Some(hop),
            field: Some(field.into()),
        })?;
        projected.insert(field, value);
    }
    Ok(projected)
}

/// Every field any hop reads, in ascending path order, with the earliest hop that reads it. The
/// intrinsic clock is excluded: its only value is the trusted gate time.
fn required_fields(chain: &[VerifiedMandate]) -> BTreeMap<&str, usize> {
    let mut required = BTreeMap::new();
    for (hop, mandate) in chain.iter().enumerate() {
        let predicates = mandate
            .ast
            .where_clauses()
            .iter()
            .map(Predicate::field_path);
        let sums = mandate.ast.limits().iter().filter_map(|quota| match quota {
            Quota::Calls(_) => None,
            Quota::Sum { field, .. } => Some(field.as_str()),
        });
        for field in predicates
            .chain(sums)
            .filter(|field| *field != CONTEXT_TIME)
        {
            required.entry(field).or_insert(hop);
        }
    }
    required
}

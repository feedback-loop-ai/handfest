//! Typed records, policy enumeration and every comparison of the migration walkthrough.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use handfest_anchors::{format_actor_kind, parse_actor_kind, parse_assurance};
use handfest_core::ast::{parse_rfc3339_utc, HandfestAst, KeyId, MandateId, Quota, ScalarKind};
use handfest_core::gate::VerifiedMandate;
use handfest_core::profile::{
    is_reviewable_line, is_reviewable_text, ProfileChainError, ProfileDefinition, ProfileDigest,
    ProfileGrantError, ProfileRef,
};
use handfest_core::{ActorKind, AssuranceLevel};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

/// The operator's working inputs, one entry per hop in chain order.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    pub(crate) profile: PlannedProfile,
    pub(crate) hops: Vec<PlannedHop>,
}

/// `<id>@sha256:<digest>=<path>`, exactly as the product commands take it.
#[derive(Debug, Clone)]
pub(crate) struct PlannedProfile {
    pub(crate) reference: ProfileRef,
    pub(crate) path: PathBuf,
}

impl<'de> Deserialize<'de> for PlannedProfile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let parts = raw.split_once('=').and_then(|(reference, path)| {
            let (id, digest) = reference.split_once('@')?;
            Some((ProfilePin::parse(id, digest)?, PathBuf::from(path)))
        });
        let (reference, path) = parts.ok_or_else(|| D::Error::custom("profile operand"))?;
        Ok(Self { reference, path })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlannedHop {
    pub(crate) source: PathBuf,
    pub(crate) draft: PathBuf,
    pub(crate) key: PathBuf,
    /// Left out only to show that the walkthrough never relies on the CLI default.
    pub(crate) anchor_id: Option<String>,
    pub(crate) valid_from: Timestamp,
    pub(crate) valid_until: Timestamp,
    pub(crate) proposed_mapping: Vec<Mapping>,
}

/// The issuer's independent approval, one entry per hop in chain order.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approved {
    #[serde(deserialize_with = "pin")]
    pub(crate) profile: ProfileRef,
    pub(crate) hops: Vec<ApprovedHop>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovedHop {
    pub(crate) source_words: String,
    #[serde(deserialize_with = "mandate_id")]
    pub(crate) source_id: MandateId,
    pub(crate) draft_words: String,
    #[serde(deserialize_with = "mandate_id")]
    pub(crate) draft_id: MandateId,
    /// Required on every hop, and `null` on the root.
    #[serde(deserialize_with = "parent_id")]
    pub(crate) parent: Option<MandateId>,
    #[serde(deserialize_with = "key_id")]
    pub(crate) signer: KeyId,
    #[serde(deserialize_with = "actor_kind")]
    pub(crate) actor_kind: ActorKind,
    #[serde(deserialize_with = "assurance")]
    pub(crate) assurance: AssuranceLevel,
    pub(crate) anchor_id: String,
    pub(crate) valid_from: Timestamp,
    pub(crate) valid_until: Timestamp,
    pub(crate) approved_mapping: Vec<Mapping>,
}

/// One source member, the replacement member it becomes and what the issuer says it means.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mapping {
    pub(crate) source_occurrence: usize,
    pub(crate) source_member: usize,
    pub(crate) target_occurrence: usize,
    pub(crate) target_member: usize,
    pub(crate) meaning: String,
}

impl Mapping {
    const fn source(&self) -> Coordinate {
        (self.source_occurrence, self.source_member)
    }

    const fn target(&self) -> Coordinate {
        (self.target_occurrence, self.target_member)
    }
}

/// UTC endpoint with the exact operand it was written as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Timestamp {
    pub(crate) text: String,
    pub(crate) seconds: i64,
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let seconds = parse_rfc3339_utc(&text).map_err(D::Error::custom)?;
        Ok(Self { text, seconds })
    }
}

/// Pin of a definition as two closed members.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilePin {
    id: String,
    digest: String,
}

impl ProfilePin {
    fn parse(id: &str, digest: &str) -> Option<ProfileRef> {
        ProfileRef::new(id, ProfileDigest::parse(digest).ok()?).ok()
    }
}

fn pin<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ProfileRef, D::Error> {
    let ProfilePin { id, digest } = ProfilePin::deserialize(deserializer)?;
    ProfilePin::parse(&id, &digest).ok_or_else(|| D::Error::custom("profile reference"))
}

fn mandate_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<MandateId, D::Error> {
    MandateId::parse(&String::deserialize(deserializer)?).map_err(D::Error::custom)
}

fn parent_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<MandateId>, D::Error> {
    let parent = Option::<String>::deserialize(deserializer)?;
    let parent = parent.map(|id| MandateId::parse(&id)).transpose();
    parent.map_err(D::Error::custom)
}

fn key_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<KeyId, D::Error> {
    KeyId::parse(&String::deserialize(deserializer)?).map_err(D::Error::custom)
}

fn actor_kind<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ActorKind, D::Error> {
    parse_actor_kind(&String::deserialize(deserializer)?).map_err(D::Error::custom)
}

fn assurance<'de, D: Deserializer<'de>>(deserializer: D) -> Result<AssuranceLevel, D::Error> {
    parse_assurance(&String::deserialize(deserializer)?).map_err(D::Error::custom)
}

/// One replacement draft with the exact bytes that are later signed.
#[derive(Debug, Clone)]
pub(crate) struct Draft {
    pub(crate) words: String,
    pub(crate) ast: HandfestAst,
}

/// Clause occurrence in renderer order and member index within it.
type Coordinate = (usize, usize);

/// Every policy member of a grant by coordinate, with its canonical term.
///
/// DELEGATION, ALLOW and ON are occurrences 0 to 2. Each WHERE predicate and then each LIMIT quota
/// follows as its own occurrence.
fn members(words: &str, ast: &HandfestAst) -> BTreeMap<Coordinate, String> {
    let mut members = BTreeMap::new();
    let budget = words.lines().find(|line| line.starts_with("DELEGATION "));
    members.insert((0, 0), budget.unwrap_or_default().to_string());
    for (index, action) in ast.allow().iter().enumerate() {
        members.insert((1, index), format!("ALLOW {action}"));
    }
    for (index, resource) in ast.on().iter().enumerate() {
        members.insert((2, index), format!("ON {resource}"));
    }
    // The canonical text puts every predicate and quota on a line of its own after ON.
    let restrictions = words.lines().skip_while(|line| !line.starts_with("ON "));
    let count = ast.where_clauses().len();
    for (index, line) in restrictions.skip(1).enumerate() {
        let clause = if index < count { "WHERE" } else { "LIMIT" };
        let term = line
            .trim_start()
            .split_once(' ')
            .map_or(line, |(_, term)| term);
        members.insert((3 + index, 0), format!("{clause} {term}"));
    }
    members
}

/// Why a mapping array does not describe the change from source to replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingFault {
    Missing,
    Duplicate,
    Extra,
    UnmappedReplacement,
    /// Two complete arrays disagree on a target or a meaning.
    Mismatch,
}

/// Requires each source member exactly once and every replacement member at least once.
pub(crate) fn check_mapping(
    source: (&str, &HandfestAst),
    draft: &Draft,
    mapping: &[Mapping],
) -> Result<(), MappingFault> {
    let sources = members(source.0, source.1);
    let targets = members(&draft.words, &draft.ast);
    let mapped: BTreeSet<_> = mapping.iter().map(Mapping::source).collect();
    let reached: BTreeSet<_> = mapping.iter().map(Mapping::target).collect();
    if sources.keys().any(|source| !mapped.contains(source)) {
        return Err(MappingFault::Missing);
    }
    if mapped.len() != mapping.len() {
        return Err(MappingFault::Duplicate);
    }
    if mapped.len() != sources.len() || reached.iter().any(|to| !targets.contains_key(to)) {
        return Err(MappingFault::Extra);
    }
    if reached.len() != targets.len() {
        return Err(MappingFault::UnmappedReplacement);
    }
    Ok(())
}

/// Compares two complete arrays by source coordinate.
pub(crate) fn compare_mappings(
    proposed: &[Mapping],
    approved: &[Mapping],
) -> Result<(), MappingFault> {
    let ordered = |mapping: &[Mapping]| {
        let mut mapping = mapping.to_vec();
        mapping.sort();
        mapping
    };
    if ordered(proposed) == ordered(approved) {
        Ok(())
    } else {
        Err(MappingFault::Mismatch)
    }
}

/// Private cause of a policy difference. The public line never tells which one it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyCause {
    SourceWords,
    SourceId,
    DraftWords,
    DraftId,
    Pin,
    Parent,
}

/// Compares an authenticated source with its approved words and ID.
pub(crate) fn compare_source(
    words: &str,
    ast: &HandfestAst,
    approved: &ApprovedHop,
) -> Result<(), PolicyCause> {
    if words != approved.source_words {
        return Err(PolicyCause::SourceWords);
    }
    if ast.mandate_id() != approved.source_id {
        return Err(PolicyCause::SourceId);
    }
    Ok(())
}

/// Compares a replacement with its approval. Drafts before signing and authenticated outputs
/// after it both pass through here.
pub(crate) fn compare_replacement(
    words: &str,
    ast: &HandfestAst,
    profile: &ProfileRef,
    approved: &ApprovedHop,
) -> Result<(), PolicyCause> {
    if words != approved.draft_words {
        return Err(PolicyCause::DraftWords);
    }
    if ast.mandate_id() != approved.draft_id {
        return Err(PolicyCause::DraftId);
    }
    if ast.profile() != Some(profile) {
        return Err(PolicyCause::Pin);
    }
    if ast.parent() != approved.parent {
        return Err(PolicyCause::Parent);
    }
    Ok(())
}

/// The proof operands of one hop, as claimed by one party.
#[derive(Debug, Clone)]
pub(crate) struct Operands {
    pub(crate) signer: KeyId,
    pub(crate) actor_kind: ActorKind,
    pub(crate) assurance: AssuranceLevel,
    pub(crate) anchor_id: Option<String>,
    pub(crate) valid_from: i64,
    pub(crate) valid_until: i64,
}

impl Operands {
    pub(crate) fn authenticated(grant: &VerifiedMandate) -> Self {
        let proof = &grant.proof;
        Self {
            signer: proof.signer_key.clone(),
            actor_kind: proof.actor_kind,
            assurance: proof.assurance,
            anchor_id: Some(proof.anchor_id.clone()),
            valid_from: proof.valid_from,
            valid_until: proof.valid_until,
        }
    }

    pub(crate) fn approved(hop: &ApprovedHop) -> Self {
        Self {
            signer: hop.signer.clone(),
            actor_kind: hop.actor_kind,
            assurance: hop.assurance,
            anchor_id: Some(hop.anchor_id.clone()),
            valid_from: hop.valid_from.seconds,
            valid_until: hop.valid_until.seconds,
        }
    }
}

/// First proof operand that differs, in the order the walkthrough reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperandFault {
    Signer,
    ActorKind,
    Assurance,
    MissingAnchor,
    Anchor,
    Start,
    End,
}

/// Requires every party to claim the same operands as `actual`.
pub(crate) fn compare_operands(
    actual: &Operands,
    parties: &[&Operands],
) -> Result<(), OperandFault> {
    let differs = |differs: fn(&Operands, &Operands) -> bool| {
        parties.iter().any(|party| differs(party, actual))
    };
    for (fault, found) in [
        (OperandFault::Signer, differs(|a, b| a.signer != b.signer)),
        (
            OperandFault::ActorKind,
            differs(|a, b| a.actor_kind != b.actor_kind),
        ),
        (
            OperandFault::Assurance,
            differs(|a, b| a.assurance != b.assurance),
        ),
        (OperandFault::MissingAnchor, actual.anchor_id.is_none()),
        (
            OperandFault::Anchor,
            differs(|a, b| a.anchor_id != b.anchor_id),
        ),
        (
            OperandFault::Start,
            differs(|a, b| a.valid_from != b.valid_from),
        ),
        (
            OperandFault::End,
            differs(|a, b| a.valid_until != b.valid_until),
        ),
    ] {
        if found {
            return Err(fault);
        }
    }
    Ok(())
}

/// Every text of one hop that a person is asked to read.
pub(crate) struct ReviewText<'a> {
    pub(crate) words: [&'a str; 2],
    pub(crate) labels: Vec<&'a str>,
}

impl ReviewText<'_> {
    pub(crate) fn is_safe(&self) -> bool {
        self.words.iter().all(|words| is_reviewable_text(words))
            && self.labels.iter().all(|label| is_reviewable_line(label))
    }
}

/// One accepted hop, ready to be shown to the issuer.
pub(crate) struct ReviewedHop<'a> {
    pub(crate) source: &'a VerifiedMandate,
    pub(crate) source_words: &'a str,
    pub(crate) draft: &'a Draft,
    pub(crate) mapping: &'a [Mapping],
}

fn quoted(label: &str) -> String {
    format!("\"{}\"", label.escape_default())
}

fn listed(names: &BTreeSet<String>) -> String {
    names
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Writes the complete review of a chain whose every check has passed. An action, resource kind or
/// field that the definition does not declare gives an error and no text.
pub(crate) fn render_review(
    reference: &ProfileRef,
    definition: &ProfileDefinition,
    hops: &[ReviewedHop<'_>],
) -> Result<String, ProfileChainError> {
    let mut out = format!(
        "selected definition: {} {}\nhops: {}\n",
        reference.id(),
        reference.digest(),
        hops.len()
    );
    for (index, hop) in hops.iter().enumerate() {
        let _ = write!(out, "\n=== hop {index} ===\n");
        write_hop(&mut out, hop);
        write_definition(&mut out, definition, &hop.draft.ast)
            .map_err(|source| ProfileChainError::Grant { hop: index, source })?;
    }
    out.push_str("\nThis is a proposal. Only the issuer's own record can approve it.\n");
    Ok(out)
}

fn write_hop(out: &mut String, hop: &ReviewedHop<'_>) {
    let operands = Operands::authenticated(hop.source);
    let anchor = operands.anchor_id.unwrap_or_default();
    let window = |seconds| handfest_core::ast::format_rfc3339_utc(seconds);
    let _ = write!(
        out,
        "source {}\n{}replacement {}\n{}signer: {}\nactor kind: {}\nanchor: {}\nstart: {}\nend: {}\n",
        hop.source.ast.mandate_id(),
        hop.source_words,
        hop.draft.ast.mandate_id(),
        hop.draft.words,
        operands.signer,
        format_actor_kind(operands.actor_kind),
        quoted(&anchor),
        window(operands.valid_from),
        window(operands.valid_until),
    );
    let sources = members(hop.source_words, &hop.source.ast);
    let targets = members(&hop.draft.words, &hop.draft.ast);
    let mut mapping: Vec<_> = hop.mapping.iter().collect();
    mapping.sort();
    out.push_str("proposed interpretation:\n");
    for entry in mapping {
        let ((from, member), (to, target)) = (entry.source(), entry.target());
        let _ = write!(
            out,
            "  [{from}.{member}] {}\n    -> [{to}.{target}] {}\n    proposed meaning: {}\n",
            sources[&entry.source()],
            targets[&entry.target()],
            entry.meaning
        );
    }
}

/// Writes what the pinned definition itself says about every term of one replacement.
fn write_definition(
    out: &mut String,
    definition: &ProfileDefinition,
    ast: &HandfestAst,
) -> Result<(), ProfileGrantError> {
    out.push_str("selected definition says:\n");
    for (index, pattern) in ast.allow().iter().enumerate() {
        let declared = definition.actions().iter();
        let mut matching = declared
            .filter(|(name, _)| pattern.matches(name))
            .peekable();
        if matching.peek().is_none() {
            return Err(ProfileGrantError::UndeclaredAction(pattern.clone()));
        }
        let _ = writeln!(out, "  [1.{index}] ALLOW {pattern} covers:");
        for (name, action) in matching {
            let kinds = listed(&action.resource_kinds);
            let _ = writeln!(out, "    {name}: {} (on {kinds})", action.meaning);
        }
    }
    for (index, resource) in ast.on().iter().enumerate() {
        let declared = definition
            .resources()
            .get(resource.kind())
            .ok_or_else(|| ProfileGrantError::UndeclaredResourceKind(resource.clone()))?;
        let _ = write!(
            out,
            "  [2.{index}] ON {resource}\n    {}: {} (scope {})\n",
            resource.kind(),
            declared.meaning,
            declared.id_scope
        );
    }
    let sums = ast.limits().iter().filter_map(|quota| match quota {
        Quota::Sum { field, .. } | Quota::WindowSum { field, .. } => Some(field.as_str()),
        Quota::Calls(_) | Quota::WindowCalls { .. } => None,
    });
    let predicates = ast.where_clauses().iter();
    let fields: BTreeSet<_> = predicates.map(|one| one.field_path()).chain(sums).collect();
    for field in fields {
        let fact = definition
            .facts()
            .get(field)
            .ok_or_else(|| ProfileGrantError::UndeclaredField(field.to_string()))?;
        let limit = fact.max_age_seconds.map_or(String::new(), |seconds| {
            format!(", younger than {seconds} seconds")
        });
        let _ = writeln!(
            out,
            "  {field}: {} (type {}, unit {}, produced by {}{limit})",
            fact.meaning,
            scalar_name(fact.kind),
            fact.unit.as_deref().unwrap_or("none"),
            listed(&fact.producers)
        );
    }
    Ok(())
}

const fn scalar_name(kind: ScalarKind) -> &'static str {
    match kind {
        ScalarKind::Str => "str",
        ScalarKind::Timestamp => "timestamp",
        ScalarKind::Decimal => "decimal",
        ScalarKind::Int => "int",
        ScalarKind::Bool => "bool",
    }
}

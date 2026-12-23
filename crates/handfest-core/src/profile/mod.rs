//! Versioned domain vocabularies ("profiles") pinned by signed `HANDFEST v1` mandates.
//!
//! A mandate names a profile by [`ProfileRef`]: a case-sensitive ID plus the SHA-256 digest of the
//! exact definition bytes. A [`ProfileRegistry`] is an immutable snapshot of trusted definitions,
//! and [`resolve_profiled_chain`] binds a verified chain to the one definition it pins.

mod decode;
mod validation;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use core::fmt;

use crate::ast::{
    fmt_sha256_digest, is_valid_field_path, parse_sha256_digest, sha256_bytes, AstError,
    ResourceSel, Scalar, ScalarKind,
};

pub use decode::DefinitionError;
pub(crate) use validation::check_request;
pub use validation::{
    preflight_profiled_drafts, resolve_profiled_chain, validate_profiled_grant, ProfileChainError,
    ProfileGrantError, ResolvedProfiledChain,
};

/// Schema tag required inside every profile definition.
pub const PROFILE_SCHEMA: &str = "handfest.domain-profile/v1";

/// Stable code for a profiled mandate evaluated without a trusted profile definition.
pub const PROFILE_CONTEXT_REQUIRED: &str = "profile_context_required";

/// Stable code for canonical text or labels that cannot be shown safely for review.
pub const PROFILE_UNSAFE_REVIEW_TEXT: &str = "profile_unsafe_review_text";

/// The only producer of the intrinsic clock field, reserved for that field.
pub(crate) const CLOCK_PRODUCER: &str = "handfest.clock";

/// Returns `true` for Unicode line/paragraph separators and Bidi formatting controls that can
/// spoof WYSIWYS mandate or identifier rendering in terminals and desktop dialogs.
#[must_use]
pub const fn is_forbidden_wysiwys_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` if multi-line canonical text can be shown for review: no control character other
/// than LF and no [`is_forbidden_wysiwys_char`] scalar.
#[must_use]
pub fn is_reviewable_text(text: &str) -> bool {
    !text
        .chars()
        .any(|c| (c.is_control() && c != '\n') || is_forbidden_wysiwys_char(c))
}

/// Returns `true` if a single-line label can be shown for review: at least one non-whitespace
/// scalar, no control character and no [`is_forbidden_wysiwys_char`] scalar.
#[must_use]
pub fn is_reviewable_line(text: &str) -> bool {
    !is_blank(text) && !text.contains('\n') && is_reviewable_text(text)
}

fn is_blank(text: &str) -> bool {
    text.chars().all(char::is_whitespace)
}

/// SHA-256 digest of the exact bytes of a profile definition (`sha256:<64-lowercase-hex>`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileDigest([u8; 32]);

impl ProfileDigest {
    /// Computes the digest of a complete definition byte sequence.
    #[must_use]
    pub fn sha256(bytes: &[u8]) -> Self {
        Self(sha256_bytes(bytes))
    }

    /// Parses a strict `sha256:<64-lowercase-hex>` digest string.
    pub fn parse(input: &str) -> Result<Self, ProfileDigestError> {
        parse_sha256_digest(input)
            .map(Self)
            .map_err(|detail| ProfileDigestError { detail })
    }
}

impl fmt::Display for ProfileDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_sha256_digest(&self.0, f)
    }
}

impl fmt::Debug for ProfileDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProfileDigest(\"{self}\")")
    }
}

/// Error returned for a malformed profile digest string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileDigestError {
    detail: String,
}

impl fmt::Display for ProfileDigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid profile digest: {}", self.detail)
    }
}

impl core::error::Error for ProfileDigestError {}

/// Immutable reference to one exact profile definition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileRef {
    id: String,
    digest: ProfileDigest,
}

impl ProfileRef {
    /// Creates a reference from a case-sensitive dotted identifier and a definition digest.
    pub fn new(id: impl Into<String>, digest: ProfileDigest) -> Result<Self, AstError> {
        let id = id.into();
        if !is_valid_field_path(&id) {
            return Err(AstError::InvalidFieldPath(id));
        }
        Ok(Self { id, digest })
    }

    /// Returns the case-sensitive profile identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the digest of the exact definition bytes.
    #[must_use]
    pub const fn digest(&self) -> ProfileDigest {
        self.digest
    }
}

impl fmt::Display for ProfileRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.id, self.digest)
    }
}

/// Operation denoted by one concrete action name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionDefinition {
    pub meaning: String,
    pub resource_kinds: BTreeSet<String>,
}

/// Objects identified by one resource kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDefinition {
    pub meaning: String,
    pub id_scope: ResourceSel,
}

/// Meaning, scalar type, unit and allowed producers of one fact field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactDefinition {
    pub meaning: String,
    pub kind: ScalarKind,
    pub unit: Option<String>,
    pub producers: BTreeSet<String>,
}

/// Validated vocabulary decoded from the exact bytes a [`ProfileRef`] pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileDefinition {
    actions: BTreeMap<String, ActionDefinition>,
    resources: BTreeMap<String, ResourceDefinition>,
    facts: BTreeMap<String, FactDefinition>,
}

impl ProfileDefinition {
    /// Returns every declared concrete action in ascending name order.
    #[must_use]
    pub const fn actions(&self) -> &BTreeMap<String, ActionDefinition> {
        &self.actions
    }

    /// Returns every declared resource kind in ascending name order.
    #[must_use]
    pub const fn resources(&self) -> &BTreeMap<String, ResourceDefinition> {
        &self.resources
    }

    /// Returns every declared fact field in ascending path order.
    #[must_use]
    pub const fn facts(&self) -> &BTreeMap<String, FactDefinition> {
        &self.facts
    }
}

/// Error returned when a set of configured definitions cannot form a registry snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileRegistryError {
    DuplicateReference(ProfileRef),
    DigestMismatch(ProfileRef),
    InvalidDefinition {
        reference: ProfileRef,
        source: DefinitionError,
    },
}

impl ProfileRegistryError {
    /// Returns the stable machine-readable code of this failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::DuplicateReference(_) => "profile_duplicate_reference",
            Self::DigestMismatch(_) => "profile_digest_mismatch",
            Self::InvalidDefinition { .. } => "profile_invalid_definition",
        }
    }
}

impl fmt::Display for ProfileRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateReference(reference) => {
                write!(f, "profile '{reference}' is configured more than once")
            }
            Self::DigestMismatch(reference) => {
                write!(f, "definition bytes do not match profile '{reference}'")
            }
            Self::InvalidDefinition { reference, source } => {
                write!(f, "invalid definition for profile '{reference}': {source}")
            }
        }
    }
}

impl core::error::Error for ProfileRegistryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidDefinition { source, .. } => Some(source),
            Self::DuplicateReference(_) | Self::DigestMismatch(_) => None,
        }
    }
}

/// Immutable snapshot of operator-trusted profile definitions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileRegistry {
    definitions: BTreeMap<ProfileRef, ProfileDefinition>,
}

impl ProfileRegistry {
    /// Rejects a repeated reference. Hosts that load bytes lazily call this before any read.
    pub fn check_unique<'a>(
        references: impl IntoIterator<Item = &'a ProfileRef>,
    ) -> Result<(), ProfileRegistryError> {
        let mut seen = BTreeSet::new();
        for reference in references {
            if !seen.insert(reference) {
                return Err(ProfileRegistryError::DuplicateReference(reference.clone()));
            }
        }
        Ok(())
    }

    /// Builds a snapshot from `(reference, exact definition bytes)` pairs.
    ///
    /// Fails as a whole on the first repeated reference, digest mismatch or invalid definition.
    /// All references are compared before any bytes are hashed, and bytes are hashed before they
    /// are decoded.
    pub fn build(entries: &[(ProfileRef, &[u8])]) -> Result<Self, ProfileRegistryError> {
        Self::check_unique(entries.iter().map(|(reference, _)| reference))?;
        let mut definitions = BTreeMap::new();
        for (reference, bytes) in entries {
            if ProfileDigest::sha256(bytes) != reference.digest {
                return Err(ProfileRegistryError::DigestMismatch(reference.clone()));
            }
            let definition = decode::decode_definition(bytes, &reference.id).map_err(|source| {
                ProfileRegistryError::InvalidDefinition {
                    reference: reference.clone(),
                    source,
                }
            })?;
            definitions.insert(reference.clone(), definition);
        }
        Ok(Self { definitions })
    }

    /// Returns the definition pinned by `reference`; never falls back to another revision.
    pub fn resolve(&self, reference: &ProfileRef) -> Result<&ProfileDefinition, ProfileChainError> {
        self.definitions.get(reference).ok_or_else(|| {
            if self
                .definitions
                .keys()
                .any(|known| known.id == reference.id)
            {
                ProfileChainError::UnknownRevision(reference.clone())
            } else {
                ProfileChainError::UnknownId(reference.clone())
            }
        })
    }
}

/// One observation whose producer the embedding host has authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileObservation {
    pub value: Scalar,
    pub unit: Option<String>,
    pub producer: String,
}

/// Error returned when a host supplies the same field twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateObservation {
    pub field: String,
}

impl DuplicateObservation {
    /// Returns the stable machine-readable code of this failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        "profile_duplicate_observation"
    }
}

impl fmt::Display for DuplicateObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl core::error::Error for DuplicateObservation {}

/// Per-request observations supplied by trusted embedding code.
///
/// Untrusted request data has no path to the verified form: a claim without authenticated
/// provenance is recorded as unverified, whatever producer it names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileFacts {
    entries: BTreeMap<String, Option<ProfileObservation>>,
}

impl ProfileFacts {
    /// Creates an empty observation map.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Records an observation from an authenticated producer.
    pub fn insert_verified(
        &mut self,
        field: impl Into<String>,
        observation: ProfileObservation,
    ) -> Result<(), DuplicateObservation> {
        self.insert(field.into(), Some(observation))
    }

    /// Records that a claim for `field` was present without authenticated provenance.
    pub fn insert_unverified(
        &mut self,
        field: impl Into<String>,
    ) -> Result<(), DuplicateObservation> {
        self.insert(field.into(), None)
    }

    fn insert(
        &mut self,
        field: String,
        observation: Option<ProfileObservation>,
    ) -> Result<(), DuplicateObservation> {
        if self.entries.contains_key(&field) {
            return Err(DuplicateObservation { field });
        }
        self.entries.insert(field, observation);
        Ok(())
    }
}

/// Closed set of reasons a profile-aware decision refuses a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRefusalCode {
    UndeclaredAction,
    UndeclaredResourceKind,
    IncompatibleActionResource,
    ResourceOutOfScope,
    FactMissing,
    FactUnverified,
    FactProducer,
    FactType,
    FactValue,
    FactUnit,
    ActionNotAllowed,
    ResourceNotMatched,
    PredicateFailed,
    CallsOverflow,
    CallsExhausted,
    SumNegativeLimit,
    SumNegativeDelta,
    SumNegativeUsage,
    SumOverflow,
    SumExceeded,
}

impl ProfileRefusalCode {
    /// Returns the stable wire code, which is also the complete receipt reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UndeclaredAction => "profile_undeclared_action",
            Self::UndeclaredResourceKind => "profile_undeclared_resource_kind",
            Self::IncompatibleActionResource => "profile_incompatible_action_resource",
            Self::ResourceOutOfScope => "profile_resource_out_of_scope",
            Self::FactMissing => "profile_fact_missing",
            Self::FactUnverified => "profile_fact_unverified",
            Self::FactProducer => "profile_fact_producer",
            Self::FactType => "profile_fact_type",
            Self::FactValue => "profile_fact_value",
            Self::FactUnit => "profile_fact_unit",
            Self::ActionNotAllowed => "profile_action_not_allowed",
            Self::ResourceNotMatched => "profile_resource_not_matched",
            Self::PredicateFailed => "profile_predicate_failed",
            Self::CallsOverflow => "profile_calls_overflow",
            Self::CallsExhausted => "profile_calls_exhausted",
            Self::SumNegativeLimit => "profile_sum_negative_limit",
            Self::SumNegativeDelta => "profile_sum_negative_delta",
            Self::SumNegativeUsage => "profile_sum_negative_usage",
            Self::SumOverflow => "profile_sum_overflow",
            Self::SumExceeded => "profile_sum_exceeded",
        }
    }
}

/// Typed refusal detail returned beside a profiled denial receipt.
///
/// Carries only the code and trusted positions: never a value, total or producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRefusal {
    pub code: ProfileRefusalCode,
    pub hop: Option<usize>,
    pub field: Option<String>,
}

impl fmt::Display for ProfileRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())
    }
}

impl core::error::Error for ProfileRefusal {}

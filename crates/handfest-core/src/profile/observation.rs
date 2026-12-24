//! Observations a trusted host supplies for one decision, and the one ordered judgment of them.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ast::Scalar;
use crate::gate::ActionRequest;

use super::{FactDefinition, ProfileDigest, ProfileRefusalCode};

/// One value whose source the embedding host has authenticated, bound to where it came from.
///
/// Every member is required: there is no default and no constructor. `Debug` prints no member.
///
/// The list judgment builds one such value itself: the row count, and only where no signed condition
/// reads that field. No source read it and no host supplied it. It holds the declared unit, the first
/// declared producer, the row, the decision time, the greatest age limit and the pinned digest.
///
/// # Every member is required
///
/// This observation is complete:
///
/// ```
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     value: Scalar::Int(32),
///     unit: Some("bytes".into()),
///     producer: "mail.gateway".into(),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
///     observed_at: 1_764_151_200,
///     max_age_seconds: 60,
///     profile: ProfileDigest::sha256(b"definition"),
/// };
/// ```
///
/// Without `value` it does not compile:
///
/// ```compile_fail,E0063
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     unit: Some("bytes".into()),
///     producer: "mail.gateway".into(),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
///     observed_at: 1_764_151_200,
///     max_age_seconds: 60,
///     profile: ProfileDigest::sha256(b"definition"),
/// };
/// ```
///
/// Without `unit` it does not compile:
///
/// ```compile_fail,E0063
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     value: Scalar::Int(32),
///     producer: "mail.gateway".into(),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
///     observed_at: 1_764_151_200,
///     max_age_seconds: 60,
///     profile: ProfileDigest::sha256(b"definition"),
/// };
/// ```
///
/// Without `producer` it does not compile:
///
/// ```compile_fail,E0063
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     value: Scalar::Int(32),
///     unit: Some("bytes".into()),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
///     observed_at: 1_764_151_200,
///     max_age_seconds: 60,
///     profile: ProfileDigest::sha256(b"definition"),
/// };
/// ```
///
/// Without `resource_kind` it does not compile:
///
/// ```compile_fail,E0063
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     value: Scalar::Int(32),
///     unit: Some("bytes".into()),
///     producer: "mail.gateway".into(),
///     resource_id: "mailbox/dispatch".into(),
///     observed_at: 1_764_151_200,
///     max_age_seconds: 60,
///     profile: ProfileDigest::sha256(b"definition"),
/// };
/// ```
///
/// Without `resource_id` it does not compile:
///
/// ```compile_fail,E0063
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     value: Scalar::Int(32),
///     unit: Some("bytes".into()),
///     producer: "mail.gateway".into(),
///     resource_kind: "mailbox".into(),
///     observed_at: 1_764_151_200,
///     max_age_seconds: 60,
///     profile: ProfileDigest::sha256(b"definition"),
/// };
/// ```
///
/// Without `observed_at` it does not compile:
///
/// ```compile_fail,E0063
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     value: Scalar::Int(32),
///     unit: Some("bytes".into()),
///     producer: "mail.gateway".into(),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
///     max_age_seconds: 60,
///     profile: ProfileDigest::sha256(b"definition"),
/// };
/// ```
///
/// Without `max_age_seconds` it does not compile:
///
/// ```compile_fail,E0063
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     value: Scalar::Int(32),
///     unit: Some("bytes".into()),
///     producer: "mail.gateway".into(),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
///     observed_at: 1_764_151_200,
///     profile: ProfileDigest::sha256(b"definition"),
/// };
/// ```
///
/// Without `profile` it does not compile:
///
/// ```compile_fail,E0063
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileDigest, ProfileObservation};
/// let _ = ProfileObservation {
///     value: Scalar::Int(32),
///     unit: Some("bytes".into()),
///     producer: "mail.gateway".into(),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
///     observed_at: 1_764_151_200,
///     max_age_seconds: 60,
/// };
/// ```
///
/// Nor can a default supply what is missing. `Clone` is there, `Default` is not:
///
/// ```
/// fn needs<T: Clone>() {}
/// needs::<handfest_core::profile::ProfileObservation>();
/// ```
///
/// ```compile_fail,E0277
/// fn needs<T: Default>() {}
/// needs::<handfest_core::profile::ProfileObservation>();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileObservation {
    pub value: Scalar,
    /// Unit of the value, or `None` for a fact that is declared without one.
    pub unit: Option<String>,
    /// Authenticated source, as the pinned definition names it.
    pub producer: String,
    /// Kind of the resource the value was read for.
    pub resource_kind: String,
    /// ID of the resource the value was read for, byte for byte as the request names it. In a list it
    /// is the row of the question.
    pub resource_id: String,
    /// When the source observed the value, in UTC seconds.
    pub observed_at: i64,
    /// The host's freshness limit. The definition can only tighten it. Zero is always stale.
    pub max_age_seconds: u64,
    /// Definition under which the value was read.
    pub profile: ProfileDigest,
}

impl fmt::Debug for ProfileObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProfileObservation { .. }")
    }
}

/// Error returned for every item supplied to a field that it duplicates or that was already
/// duplicated.
///
/// The item is kept, so ignoring this error does not hide it: a decision on one request that needs
/// the field is refused, and a list leaves the row out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateObservation {
    pub field: String,
}

impl DuplicateObservation {
    /// Returns the stable machine-readable code of this failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        ProfileRefusalCode::DuplicateObservation.as_str()
    }
}

impl fmt::Display for DuplicateObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl core::error::Error for DuplicateObservation {}

/// One item a host supplied for a field, or the row count that the list judgment puts into its own
/// copy of a list's set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Supplied {
    /// A value from an authenticated source, or the row count that core states.
    Observed(ProfileObservation),
    /// A claim without an authenticated source.
    Unverified,
    /// A source was asked and could not establish the value, or failed.
    Unknown,
}

/// Per-request observations supplied by trusted embedding code. Where the list judgment states a row
/// count, it does so in its own copy of a list's set and never in the set that the server supplied.
///
/// Untrusted request data has no path to the verified form: a claim without authenticated
/// provenance is recorded as unverified, whatever producer it names.
///
/// # What is not an observation
///
/// Only a [`ProfileObservation`] is accepted as a verified value. In each pair below the first program
/// compiles and the second, which offers something else and even asks for a conversion, does not.
///
/// A bare scalar:
///
/// ```
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// # let observation = ProfileObservation {
/// #     value: Scalar::Int(32),
/// #     unit: Some("bytes".into()),
/// #     producer: "mail.gateway".into(),
/// #     resource_kind: "mailbox".into(),
/// #     resource_id: "mailbox/dispatch".into(),
/// #     observed_at: 1_764_151_200,
/// #     max_age_seconds: 60,
/// #     profile: ProfileDigest::sha256(b"definition"),
/// # };
/// let _ = ProfileFacts::new().insert_verified("message.size", observation);
/// ```
///
/// ```compile_fail,E0277
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// # let observation = ProfileObservation {
/// #     value: Scalar::Int(32),
/// #     unit: Some("bytes".into()),
/// #     producer: "mail.gateway".into(),
/// #     resource_kind: "mailbox".into(),
/// #     resource_id: "mailbox/dispatch".into(),
/// #     observed_at: 1_764_151_200,
/// #     max_age_seconds: 60,
/// #     profile: ProfileDigest::sha256(b"definition"),
/// # };
/// let _ = ProfileFacts::new().insert_verified("message.size", Scalar::Int(32).into());
/// ```
///
/// A field of the request:
///
/// ```
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// # let observation = ProfileObservation {
/// #     value: Scalar::Int(32),
/// #     unit: Some("bytes".into()),
/// #     producer: "mail.gateway".into(),
/// #     resource_kind: "mailbox".into(),
/// #     resource_id: "mailbox/dispatch".into(),
/// #     observed_at: 1_764_151_200,
/// #     max_age_seconds: 60,
/// #     profile: ProfileDigest::sha256(b"definition"),
/// # };
/// # let request = ActionRequest {
/// #     actor_key: KeyId::new("ed25519", "00").unwrap(),
/// #     action: "mail.send".into(),
/// #     resource_kind: "mailbox".into(),
/// #     resource_id: "mailbox/dispatch".into(),
/// # };
/// let _ = ProfileFacts::new().insert_verified("message.size", observation);
/// ```
///
/// ```compile_fail,E0277
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// # let observation = ProfileObservation {
/// #     value: Scalar::Int(32),
/// #     unit: Some("bytes".into()),
/// #     producer: "mail.gateway".into(),
/// #     resource_kind: "mailbox".into(),
/// #     resource_id: "mailbox/dispatch".into(),
/// #     observed_at: 1_764_151_200,
/// #     max_age_seconds: 60,
/// #     profile: ProfileDigest::sha256(b"definition"),
/// # };
/// # let request = ActionRequest {
/// #     actor_key: KeyId::new("ed25519", "00").unwrap(),
/// #     action: "mail.send".into(),
/// #     resource_kind: "mailbox".into(),
/// #     resource_id: "mailbox/dispatch".into(),
/// # };
/// let _ = ProfileFacts::new().insert_verified("message.size", request.resource_id.into());
/// ```
///
/// A fact that a tool policy map took from a call or states itself:
///
/// ```
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// # let observation = ProfileObservation {
/// #     value: Scalar::Int(32),
/// #     unit: Some("bytes".into()),
/// #     producer: "mail.gateway".into(),
/// #     resource_kind: "mailbox".into(),
/// #     resource_id: "mailbox/dispatch".into(),
/// #     observed_at: 1_764_151_200,
/// #     max_age_seconds: 60,
/// #     profile: ProfileDigest::sha256(b"definition"),
/// # };
/// # let mapped: VerifiedFacts = VerifiedFacts::new().with("message.size", Scalar::Int(32));
/// let _ = ProfileFacts::new().insert_verified("message.size", observation);
/// ```
///
/// ```compile_fail,E0277
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// # let observation = ProfileObservation {
/// #     value: Scalar::Int(32),
/// #     unit: Some("bytes".into()),
/// #     producer: "mail.gateway".into(),
/// #     resource_kind: "mailbox".into(),
/// #     resource_id: "mailbox/dispatch".into(),
/// #     observed_at: 1_764_151_200,
/// #     max_age_seconds: 60,
/// #     profile: ProfileDigest::sha256(b"definition"),
/// # };
/// # let mapped: VerifiedFacts = VerifiedFacts::new().with("message.size", Scalar::Int(32));
/// let _ = ProfileFacts::new().insert_verified("message.size", mapped.get("message.size").unwrap().clone().into());
/// ```
///
/// Existing verified facts, as a whole:
///
/// ```
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// let _: ProfileFacts = ProfileFacts::new().into();
/// ```
///
/// ```compile_fail,E0277
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// let _: ProfileFacts = VerifiedFacts::new().into();
/// ```
///
/// And a request has no place for a fact:
///
/// ```
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// let request = ActionRequest {
///     actor_key: KeyId::new("ed25519", "00").unwrap(),
///     action: "mail.send".into(),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
/// };
/// ```
///
/// ```compile_fail,E0560
/// # use handfest_core::ast::{KeyId, Scalar};
/// # use handfest_core::gate::{ActionRequest, VerifiedFacts};
/// # use handfest_core::profile::{ProfileDigest, ProfileFacts, ProfileObservation};
/// let request = ActionRequest {
///     actor_key: KeyId::new("ed25519", "00").unwrap(),
///     action: "mail.send".into(),
///     resource_kind: "mailbox".into(),
///     resource_id: "mailbox/dispatch".into(),
///     facts: VerifiedFacts::new(),
/// };
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileFacts {
    entries: BTreeMap<String, Vec<Supplied>>,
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
        self.insert(field.into(), Supplied::Observed(observation))
    }

    /// Records that a claim for `field` was present without authenticated provenance.
    pub fn insert_unverified(
        &mut self,
        field: impl Into<String>,
    ) -> Result<(), DuplicateObservation> {
        self.insert(field.into(), Supplied::Unverified)
    }

    /// Records that a source was asked for `field` and could not establish its value.
    pub fn insert_unknown(&mut self, field: impl Into<String>) -> Result<(), DuplicateObservation> {
        self.insert(field.into(), Supplied::Unknown)
    }

    /// Returns every supplied item with its field, in ascending field order and, within a field,
    /// in the order supplied. A host records these to reproduce the decision.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Supplied)> {
        self.entries
            .iter()
            .flat_map(|(field, items)| items.iter().map(move |item| (field.as_str(), item)))
    }

    pub(super) fn items(&self, field: &str) -> &[Supplied] {
        self.entries.get(field).map_or(&[], Vec::as_slice)
    }

    /// A copy in which `field` holds `observation` and nothing else.
    pub(crate) fn with_only(&self, field: &str, observation: ProfileObservation) -> Self {
        let mut copy = self.clone();
        let only = alloc::vec![Supplied::Observed(observation)];
        copy.entries.insert(field.into(), only);
        copy
    }

    fn insert(&mut self, field: String, item: Supplied) -> Result<(), DuplicateObservation> {
        let items = self.entries.entry(field.clone()).or_default();
        items.push(item);
        if is_duplicated(items) {
            return Err(DuplicateObservation { field });
        }
        Ok(())
    }
}

/// Two observations of one producer, two unverified claims, two unknown answers, or an unverified
/// claim beside anything else.
fn is_duplicated(items: &[Supplied]) -> bool {
    items.iter().enumerate().any(|(at, item)| {
        items[at + 1..].iter().any(|other| match (item, other) {
            (Supplied::Observed(one), Supplied::Observed(two)) => one.producer == two.producer,
            (Supplied::Observed(_), Supplied::Unknown)
            | (Supplied::Unknown, Supplied::Observed(_)) => false,
            (Supplied::Unverified, _)
            | (_, Supplied::Unverified)
            | (Supplied::Unknown, Supplied::Unknown) => true,
        })
    })
}

/// What every observation of one required field is judged against.
pub(super) struct Expected<'a> {
    pub(super) declared: &'a FactDefinition,
    pub(super) request: &'a ActionRequest,
    pub(super) profile: ProfileDigest,
    pub(super) now: i64,
}

type Check = (
    ProfileRefusalCode,
    fn(&ProfileObservation, &Expected<'_>) -> bool,
);

/// The checks of single observations, in refusal order. Each predicate says that its check fails.
const CHECKS: [Check; 8] = [
    (ProfileRefusalCode::FactProducer, |seen, expected| {
        !expected.declared.producers.contains(&seen.producer)
    }),
    (ProfileRefusalCode::FactProfile, |seen, expected| {
        seen.profile != expected.profile
    }),
    (ProfileRefusalCode::FactResource, |seen, expected| {
        seen.resource_kind != expected.request.resource_kind
            || seen.resource_id != expected.request.resource_id
    }),
    (ProfileRefusalCode::FactValue, |seen, _| {
        seen.value.validate().is_err()
    }),
    (ProfileRefusalCode::FactType, |seen, expected| {
        seen.value.kind() != expected.declared.kind
    }),
    (ProfileRefusalCode::FactUnit, |seen, expected| {
        seen.unit != expected.declared.unit
    }),
    (ProfileRefusalCode::FactFuture, |seen, expected| {
        seen.observed_at > expected.now
    }),
    (ProfileRefusalCode::FactStale, |seen, expected| {
        let limit = expected
            .declared
            .max_age_seconds
            .map_or(seen.max_age_seconds, |most| most.min(seen.max_age_seconds));
        // 128 bits hold every sum of an `i64` and a `u64`.
        i128::from(expected.now) >= i128::from(seen.observed_at) + i128::from(limit)
    }),
];

/// Judges everything supplied for one required field and returns the agreed value in canonical
/// form. Each check covers all items before the next one starts, so supply order cannot matter.
pub(super) fn judge(
    items: &[Supplied],
    expected: &Expected<'_>,
) -> Result<Scalar, ProfileRefusalCode> {
    if is_duplicated(items) {
        return Err(ProfileRefusalCode::DuplicateObservation);
    }
    // An unverified claim is now the only item, and at most one answer is unknown.
    let observed = items
        .iter()
        .map(|item| match item {
            Supplied::Observed(observation) => Ok(observation),
            Supplied::Unverified => Err(ProfileRefusalCode::FactUnverified),
            Supplied::Unknown => Err(ProfileRefusalCode::FactUnknown),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let first = observed.first().ok_or(ProfileRefusalCode::FactMissing)?;
    for (code, fails) in CHECKS {
        if observed.iter().any(|seen| fails(seen, expected)) {
            return Err(code);
        }
    }
    if observed.iter().any(|seen| seen.value != first.value) {
        return Err(ProfileRefusalCode::FactConflict);
    }
    Ok(first.value.clone().canonicalize_value())
}

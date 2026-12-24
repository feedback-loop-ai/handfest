//! Embedding call for servers that decide on grants pinned to a domain profile (HF-202).
//!
//! The server supplies a [`FactProvider`] over its own authoritative state. [`decide_profiled`]
//! orders the clock, the source and the evaluator, and returns a sealed version 2 receipt.

use std::fmt;

use handfest_core::ast::MandateId;
use handfest_core::gate::{
    authorize_profiled_v2, refuse_before_observations, ActionRequest, ProfiledDecisionV2,
    ProfiledInputs, QuotaSnapshot, RevocationSnapshot,
};
use handfest_core::profile::{ProfileFacts, ProfileRef, ResolvedProfiledChain};
use handfest_core::receipt::EvidenceBlinding;

use crate::clock::Clock;

/// What a source is asked: the facts of exactly one resource, under one definition.
#[derive(Debug, Clone, Copy)]
pub struct FactQuery<'a> {
    /// The actor, the one action and the resource that the facts are for. In a decision on one
    /// request it is that request, and its identifiers come from the caller, so treat them as
    /// untrusted when looking them up. A [`ListGate`](crate::ListGate) asks about a row that its view
    /// handed over: the caller never made this request and never gave this ID, and the action can be
    /// the list action.
    pub request: &'a ActionRequest,
    /// The definition the grants pin. Each observation states its digest.
    pub profile: &'a ProfileRef,
    /// The fields the grants need, in ascending order. Observations of other fields are not read.
    pub fields: &'a [&'a str],
}

/// The source as a whole could not answer. It carries no detail, so that nothing the source holds
/// can reach a receipt or a message: log the cause on your own side.
///
/// Every field the grants need is then unknown. A decision on one request refuses it. A
/// [`ListGate`](crate::ListGate) leaves the row out that it asked about, and can still permit the
/// list. Grants that need no field are decided as if the source had answered, so this alone does not
/// stop their permit. A [`WaitGate`](crate::WaitGate) then withholds the use of that permit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactsUnavailable;

impl fmt::Display for FactsUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the fact source could not answer")
    }
}

impl std::error::Error for FactsUnavailable {}

/// A server's own source of facts.
///
/// Take each value from state the server controls and never from the caller, name the source you
/// authenticated, and bind the value to the resource you read it for. A lookup must change nothing
/// and reveal nothing to the caller: [`decide_profiled`] judges the signed grant terms only after
/// it, and a [`ResourceGate`](crate::ResourceGate) judges `ALLOW` and `ON` before it and conditions
/// and limits after it. A [`ListGate`](crate::ListGate) judges `ALLOW`, `ON` and the trust policy
/// before it, for the action of every field that a call reads on the row, and conditions after it.
///
/// ```
/// use handfest_core::ast::Scalar;
/// use handfest_core::profile::{ProfileFacts, ProfileObservation};
/// use handfest_pep::{FactProvider, FactQuery, FactsUnavailable};
///
/// /// Reads the store's own index: `(resource ID, size in bytes, time of reading)`.
/// struct Inventory(Vec<(String, i64, i64)>);
///
/// impl FactProvider for Inventory {
///     fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
///         let mut facts = ProfileFacts::new();
///         let found = self.0.iter().find(|(id, ..)| *id == query.request.resource_id);
///         if let Some((id, size, read_at)) = found {
///             let observation = ProfileObservation {
///                 value: Scalar::Int(*size),
///                 unit: Some("bytes".into()),
///                 producer: "storage.inventory".into(),
///                 resource_kind: "object".into(),
///                 resource_id: id.clone(),
///                 observed_at: *read_at,
///                 max_age_seconds: 30,
///                 profile: query.profile.digest(),
///             };
///             // A second item for one source is an error here. A decision that needs the field
///             // refuses, and a list leaves the row out.
///             facts
///                 .insert_verified("object.size", observation)
///                 .map_err(|_| FactsUnavailable)?;
///         }
///         Ok(facts)
///     }
/// }
/// ```
pub trait FactProvider {
    /// Returns everything the source can say about the fields of `query`. Leave out a field it
    /// knows nothing about, and mark one it could not establish as unknown.
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable>;
}

/// What the host states for one decision. No member has a default.
pub struct HostState<'a> {
    /// True prior consumption of every mandate of the chain.
    pub usage: &'a QuotaSnapshot,
    /// Current authenticated revocations.
    pub revocations: &'a RevocationSnapshot,
    /// Hash of the receipt this one follows, or `None` for the first.
    pub prev_receipt_hash: Option<MandateId>,
    /// Fresh for each call, unpredictable, and kept with the recorded inputs.
    pub blinding: EvidenceBlinding,
}

/// Outcome of one [`decide_profiled`] call. With the host's own inputs it holds what an auditor
/// needs to reproduce the receipt; the decision time is `decision.receipt.timestamp()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfiledEvaluation {
    pub decision: ProfiledDecisionV2,
    /// Everything the source supplied, or nothing when it was not asked. Confidential values
    /// stay in here: protect it like the source.
    pub facts: ProfileFacts,
}

/// Decides one request on a profiled chain with facts from the server's own source.
///
/// The call reads the clock and applies every check that needs no fact. If one fails, it returns
/// that refusal and asks the source nothing. Otherwise it asks the source once, reads the clock
/// again and decides from the start at that second reading. If the source fails, every field the
/// grants need is unknown; see [`FactsUnavailable`] for grants that need none.
///
/// **A permit is not an enforced permit.** This call records no receipt, charges no quota and
/// holds nothing still. Usage and revocations are those passed in, so it does not see a revocation
/// that arrives during the lookup, and two calls on the same usage can both permit. It takes no
/// trust policy: it establishes no owner binding and no evidence requirement.
#[must_use]
pub fn decide_profiled<P: FactProvider + ?Sized, C: Clock + ?Sized>(
    resolved: &ResolvedProfiledChain<'_>,
    request: &ActionRequest,
    provider: &mut P,
    clock: &C,
    state: HostState<'_>,
) -> ProfiledEvaluation {
    let mut facts = ProfileFacts::new();
    let first = inputs(request, &facts, &state, clock.now_unix());
    if let Some(decision) = refuse_before_observations(resolved, &first) {
        return ProfiledEvaluation { decision, facts };
    }
    facts = observe_required(resolved, request, provider);
    let second = inputs(request, &facts, &state, clock.now_unix());
    let decision = authorize_profiled_v2(resolved, &second);
    ProfiledEvaluation { decision, facts }
}

fn inputs<'a>(
    request: &'a ActionRequest,
    facts: &'a ProfileFacts,
    state: &HostState<'a>,
    now: i64,
) -> ProfiledInputs<'a> {
    ProfiledInputs {
        request,
        facts,
        usage: state.usage,
        revocations: state.revocations,
        prev_receipt_hash: state.prev_receipt_hash,
        blinding: state.blinding,
        now,
    }
}

/// Asks `provider` once for the fields the grants need. If it fails, each of them is unknown.
pub(crate) fn observe_required<P: FactProvider + ?Sized>(
    resolved: &ResolvedProfiledChain<'_>,
    request: &ActionRequest,
    provider: &mut P,
) -> ProfileFacts {
    let fields: Vec<_> = resolved.required_fields().collect();
    let query = FactQuery {
        request,
        profile: resolved.reference(),
        fields: &fields,
    };
    provider
        .observe(&query)
        .unwrap_or_else(|FactsUnavailable| all_unknown(&fields))
}

fn all_unknown(fields: &[&str]) -> ProfileFacts {
    let mut facts = ProfileFacts::new();
    for field in fields {
        // Each field occurs once. A second mark would be kept too, and refuse as a duplicate.
        let _ = facts.insert_unknown(*field);
    }
    facts
}

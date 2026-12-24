//! Deterministic choice of one eligible grant chain among several.
//!
//! A [`CandidateSet`] admits whole chains and orders them by their mandate IDs. [`select`] judges
//! them in that order, each one alone, and takes the first that the gate and the trust policy
//! permit. Candidates are never combined. The rule reads no clock and no input order, so the choice
//! can be repeated from the same inputs.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{KeyId, MandateId};
use crate::exact_json::write_json_string;
use crate::gate::{
    authorize_v2_with_reason, build_denial_receipt_v2, verify_legacy_chain_structure,
    ActionRequest, ChainStructureError, QuotaSnapshot, RevocationSnapshot, VerifiedFacts,
    VerifiedMandate,
};
use crate::receipt::{RefusalCode, VerdictV2};
use crate::trust::{GateInputs, TrustBinding, TrustDenial, TrustRuling};
use crate::Verdict;

/// Largest number of candidates in one set.
pub const MAX_CANDIDATES: usize = 16;

/// Largest number of mandates over all candidates of one set, counted with repeats.
pub const MAX_CANDIDATE_MANDATES: usize = 64;

/// First word of the reason of a [`Selection::NoMatch`].
const NO_ELIGIBLE_GRANT: &str = "no_eligible_grant";

/// Checks the limits of a set from the number of mandates of each candidate.
///
/// [`CandidateSet::new`] applies the same limits. A caller that loads candidates uses this first, so
/// that a set above a limit is refused before anything is read or verified.
pub fn check_candidate_limits(mandates: &[usize]) -> Result<(), SelectionError> {
    if mandates.is_empty() {
        return Err(SelectionError::NoCandidate);
    }
    let count = mandates.len();
    if count > MAX_CANDIDATES {
        return Err(SelectionError::TooManyCandidates { count });
    }
    let count = mandates
        .iter()
        .fold(0usize, |sum, n| sum.saturating_add(*n));
    if count > MAX_CANDIDATE_MANDATES {
        return Err(SelectionError::TooManyMandates { count });
    }
    Ok(())
}

/// One whole chain of an admitted [`CandidateSet`], root first, with its mandate IDs.
pub struct Candidate {
    chain_ids: Vec<MandateId>,
    chain: Vec<VerifiedMandate>,
}

impl Candidate {
    /// Returns the mandate IDs, root first.
    #[must_use]
    pub fn chain_ids(&self) -> &[MandateId] {
        &self.chain_ids
    }

    /// Returns the verified mandates, root first.
    #[must_use]
    pub fn chain(&self) -> &[VerifiedMandate] {
        &self.chain
    }
}

/// Names the mandates and quotes no grant text.
impl fmt::Debug for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Candidate")
            .field("chain_ids", &self.chain_ids)
            .finish_non_exhaustive()
    }
}

/// The chains offered for one request of one actor, admitted as a whole and in selection order.
///
/// Whoever builds a set decides which grants may be spent: take the chains from a source that the
/// requesting actor cannot write.
#[derive(Debug)]
pub struct CandidateSet {
    actor_key: KeyId,
    candidates: Vec<Candidate>,
}

impl CandidateSet {
    /// Admits `chains` for `actor_key`, or refuses all of them for the first fault.
    ///
    /// Every chain must have a sound structure and pin no profile, and no two may have the same
    /// sequence of mandate IDs. The order in which chains are given has no effect on a decision. It
    /// only gives the positions that an error names.
    ///
    /// Proves nothing about signatures, as the gate does not: the chains come from a verifier.
    pub fn new(
        actor_key: KeyId,
        chains: Vec<Vec<VerifiedMandate>>,
    ) -> Result<Self, SelectionError> {
        let mandates: Vec<usize> = chains.iter().map(Vec::len).collect();
        check_candidate_limits(&mandates)?;
        let mut positioned = Vec::with_capacity(chains.len());
        for (candidate, chain) in chains.into_iter().enumerate() {
            let chain_ids = verify_legacy_chain_structure(&chain)
                .map_err(|source| SelectionError::UnsoundCandidate { candidate, source })?;
            positioned.push((candidate, Candidate { chain_ids, chain }));
        }
        // Raw digest bytes from the root. A chain that is a prefix of another comes first.
        positioned.sort_by(|(_, a), (_, b)| a.chain_ids.cmp(&b.chain_ids));
        for ((first, a), (second, b)) in positioned.iter().zip(positioned.iter().skip(1)) {
            if a.chain_ids == b.chain_ids {
                return Err(SelectionError::DuplicateCandidate {
                    first: *first,
                    second: *second,
                });
            }
        }
        Ok(Self {
            actor_key,
            candidates: positioned.into_iter().map(|(_, kept)| kept).collect(),
        })
    }

    /// Returns the actor that the set was built for.
    #[must_use]
    pub const fn actor_key(&self) -> &KeyId {
        &self.actor_key
    }

    /// Returns the candidates in selection order.
    #[must_use]
    pub fn candidates(&self) -> &[Candidate] {
        &self.candidates
    }
}

/// Everything that [`select`] decides from, beside the candidates.
///
/// `usage` holds the prior usage of every mandate of every candidate. A mandate without an entry
/// counts as unused for a lifetime limit. A limit over a period whose usage is not supplied is
/// refused. `trust` is the operator's policy. `None` establishes no owner binding and no evidence
/// requirement.
#[derive(Clone, Copy)]
pub struct SelectionInputs<'a> {
    pub request: &'a ActionRequest,
    pub facts: &'a VerifiedFacts,
    pub usage: &'a QuotaSnapshot,
    pub revocations: &'a RevocationSnapshot,
    pub now: i64,
    pub prev_receipt_hash: Option<MandateId>,
    pub trust: Option<&'a TrustBinding>,
}

/// A candidate that was judged and refused. It holds no fact, condition or observed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedCandidate {
    pub chain_ids: Vec<MandateId>,
    pub code: RefusalCode,
    /// The policy's refusal, present exactly for [`RefusalCode::TrustPolicy`].
    pub denial: Option<TrustDenial>,
}

/// Outcome of [`select`]. Its receipt is the one record of the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// The ruling on the chosen chain, or on the only chain whatever its verdict. It is the ruling
    /// that this chain alone would get from the same inputs.
    Ruled(TrustRuling),
    /// None of two or more candidates is eligible. The receipt is a pre-gate denial that names no
    /// chain, and `refused` lists every candidate in selection order.
    NoMatch {
        ruling: TrustRuling,
        refused: Vec<RefusedCandidate>,
    },
    /// The request comes from another actor than the set was built for. No candidate was judged.
    ActorMismatch(TrustRuling),
}

impl Selection {
    /// Returns the ruling to record, whichever way it was reached.
    #[must_use]
    pub const fn ruling(&self) -> &TrustRuling {
        match self {
            Self::Ruled(ruling) | Self::NoMatch { ruling, .. } | Self::ActorMismatch(ruling) => {
                ruling
            }
        }
    }
}

/// Judges one chain: the gate, then the policy when there is one.
///
/// Without a policy this establishes no owner binding and no evidence requirement.
#[must_use]
pub fn judge_chain(trust: Option<&TrustBinding>, inputs: GateInputs<'_>) -> TrustRuling {
    if let Some(policy) = trust {
        return policy.authorize(inputs);
    }
    let (verdict, receipt) = authorize_v2_with_reason(
        inputs.chain,
        inputs.request,
        inputs.facts,
        inputs.usage,
        inputs.revocations,
        inputs.now,
        inputs.prev_receipt_hash,
    );
    TrustRuling {
        verdict,
        receipt,
        denial: None,
    }
}

/// Chooses the first eligible candidate of `set`, in its order, and rules on the request.
///
/// Only a denial by the gate or the policy moves on to the next candidate, and no candidate is
/// judged after a permit. With one candidate its own ruling is returned, a denial included.
///
/// A request of another actor than [`CandidateSet::actor_key`] is denied before anything is judged.
/// Fails only where a denial that names no choice cannot be recorded because `now` is out of range.
pub fn select(
    set: &CandidateSet,
    inputs: SelectionInputs<'_>,
) -> Result<Selection, SelectionError> {
    select_with(set, inputs, |candidate| {
        let gate = GateInputs {
            chain: candidate.chain(),
            request: inputs.request,
            facts: inputs.facts,
            usage: inputs.usage,
            revocations: inputs.revocations,
            now: inputs.now,
            prev_receipt_hash: inputs.prev_receipt_hash,
        };
        judge_chain(inputs.trust, gate)
    })
}

fn select_with(
    set: &CandidateSet,
    inputs: SelectionInputs<'_>,
    mut judge: impl FnMut(&Candidate) -> TrustRuling,
) -> Result<Selection, SelectionError> {
    let request = inputs.request;
    if request.actor_key != set.actor_key {
        let chain_ids = match set.candidates() {
            [only] => only.chain_ids.clone(),
            _ => Vec::new(),
        };
        let bound = ActionRequest {
            actor_key: set.actor_key.clone(),
            ..request.clone()
        };
        let reason = actor_mismatch_reason(&request.actor_key, &set.actor_key);
        return pre_gate_denial(chain_ids, &bound, inputs, reason).map(Selection::ActorMismatch);
    }
    let mut refused = Vec::new();
    for candidate in set.candidates() {
        let ruling = judge(candidate);
        match ruling.receipt.verdict() {
            VerdictV2::Deny(code) if set.candidates().len() > 1 => refused.push(RefusedCandidate {
                chain_ids: candidate.chain_ids.clone(),
                code,
                denial: ruling.denial,
            }),
            VerdictV2::Permit | VerdictV2::Deny(_) => return Ok(Selection::Ruled(ruling)),
        }
    }
    let ruling = pre_gate_denial(Vec::new(), request, inputs, no_match_reason(&refused))?;
    Ok(Selection::NoMatch { ruling, refused })
}

/// The denial of a request without a judged chain. Its only fault is a time out of range.
fn pre_gate_denial(
    chain_ids: Vec<MandateId>,
    request: &ActionRequest,
    inputs: SelectionInputs<'_>,
    reason: String,
) -> Result<TrustRuling, SelectionError> {
    let timestamp = inputs.now;
    let receipt = build_denial_receipt_v2(chain_ids, request, timestamp, inputs.prev_receipt_hash)
        .map_err(|_| SelectionError::TimeOutOfRange { timestamp })?;
    Ok(TrustRuling {
        verdict: Verdict::Deny { reason },
        receipt,
        denial: None,
    })
}

/// The reason of a request whose actor is not the one that an engine or a set was built for.
#[must_use]
pub fn actor_mismatch_reason(request_actor: &KeyId, expected: &KeyId) -> String {
    format!("request actor_key '{request_actor}' does not match engine actor_key '{expected}'")
}

/// The token, one space and a JSON array with one object for each refused candidate.
///
/// Built from typed codes only. The gate's own reason may quote observed values.
fn no_match_reason(refused: &[RefusedCandidate]) -> String {
    let mut out = String::from(NO_ELIGIBLE_GRANT);
    out.push(' ');
    write_list(&mut out, refused, |out, candidate| {
        out.push_str("{\"chain_ids\":");
        write_list(out, &candidate.chain_ids, |out, id| {
            write_json_string(&id.to_string(), out);
        });
        out.push_str(",\"code\":");
        write_json_string(candidate.code.name(), out);
        if let Some(denial) = &candidate.denial {
            out.push_str(",\"denial\":");
            write_json_string(&denial.to_string(), out);
        }
        out.push('}');
    });
    out
}

fn write_list<T>(out: &mut String, items: &[T], mut write: impl FnMut(&mut String, &T)) {
    out.push('[');
    for (at, item) in items.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        write(out, item);
    }
    out.push(']');
}

/// Refusal of a whole candidate set. Nothing was decided.
///
/// Positions are zero-based and follow the order in which the candidates were given. The texts name
/// positions, codes and hops and quote no grant text, and no [`core::error::Error::source`] is
/// exposed that would.
#[derive(Clone, PartialEq, Eq)]
pub enum SelectionError {
    NoCandidate,
    TooManyCandidates {
        count: usize,
    },
    TooManyMandates {
        count: usize,
    },
    /// Two candidates have the same sequence of mandate IDs.
    DuplicateCandidate {
        first: usize,
        second: usize,
    },
    /// The chain at `candidate` cannot be judged: its structure is not sound or it pins a profile.
    UnsoundCandidate {
        candidate: usize,
        source: ChainStructureError,
    },
    /// The decision time cannot be recorded in a denial.
    TimeOutOfRange {
        timestamp: i64,
    },
}

impl fmt::Display for SelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCandidate => f.write_str("no candidate chain was given"),
            Self::TooManyCandidates { count } => {
                write!(f, "{count} candidate chains exceed the limit of {MAX_CANDIDATES}")
            }
            Self::TooManyMandates { count } => write!(
                f,
                "{count} mandates over all candidate chains exceed the limit of {MAX_CANDIDATE_MANDATES}"
            ),
            Self::DuplicateCandidate { first, second } => write!(
                f,
                "candidates {first} and {second} have the same sequence of mandate IDs"
            ),
            Self::UnsoundCandidate { candidate, source } => {
                write!(f, "candidate {candidate}: ")?;
                write_structure_fault(source, f)
            }
            Self::TimeOutOfRange { timestamp } => write!(
                f,
                "decision time {timestamp} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
            ),
        }
    }
}

/// Names the fault and its hop. The error's own text may quote the grant.
fn write_structure_fault(source: &ChainStructureError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match source {
        ChainStructureError::EmptyChain => f.write_str("empty_chain"),
        ChainStructureError::RootHasParent => f.write_str("root_has_parent hop=0"),
        ChainStructureError::InvalidMandateAst { hop, .. } => {
            write!(f, "invalid_mandate hop={hop}")
        }
        ChainStructureError::MaxHopsExceeded { hop, .. } => {
            write!(f, "max_hops_exceeded hop={}", hop + 1)
        }
        ChainStructureError::AttenuationFailed { hop, .. } => {
            write!(f, "{} hop={}", source.code(), hop + 1)
        }
        ChainStructureError::ProfileContextRequired { hop } => {
            write!(f, "{} hop={hop}", source.code())
        }
    }
}

/// The text of [`fmt::Display`], so that a debug form quotes no grant text either.
impl fmt::Debug for SelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SelectionError")
            .field(&format_args!("{self}"))
            .finish()
    }
}

impl core::error::Error for SelectionError {}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::cnl::parse_mandate;
    use crate::gate::VerifiedAnchorProof;
    use crate::AssuranceLevel;

    const NOW: i64 = 1_764_000_000;
    const AGENT: &str = "ed25519:dd";

    fn chain(name: &str) -> Vec<VerifiedMandate> {
        let words = format!(
            "HANDFEST v1\nFROM human \"{name}\" (key: ed25519:aa)\nTO agent \"bot\" (key: {AGENT})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"acme/*\"\n"
        );
        let ast = parse_mandate(&words).unwrap();
        let proof = VerifiedAnchorProof {
            anchor_id: "test-anchor".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: ast.from().key().clone(),
            actor_kind: ast.from().kind(),
            valid_from: NOW - 100,
            valid_until: NOW + 100,
        };
        vec![VerifiedMandate::legacy(ast, proof)]
    }

    /// Selects with a judgment that denies the first `denied` candidates it is given, and returns
    /// the outcome with the candidates that were judged, in order.
    fn counted(actor: &str, denied: usize) -> (Selection, Vec<Vec<MandateId>>, CandidateSet) {
        let chains = ["one", "two", "three"].map(chain).to_vec();
        let set = CandidateSet::new(KeyId::parse(AGENT).unwrap(), chains).unwrap();
        let request = |resource_id: &str| ActionRequest {
            actor_key: KeyId::parse(actor).unwrap(),
            action: "git.pr.merge".into(),
            resource_kind: "repo".into(),
            resource_id: resource_id.into(),
        };
        let (allowed, outside) = (request("acme/app"), request("other/app"));
        let (facts, usage) = (VerifiedFacts::new(), QuotaSnapshot::new());
        let revocations = RevocationSnapshot::new();
        let inputs = SelectionInputs {
            request: &allowed,
            facts: &facts,
            usage: &usage,
            revocations: &revocations,
            now: NOW,
            prev_receipt_hash: None,
            trust: None,
        };
        let mut judged = Vec::new();
        let selection = select_with(&set, inputs, |candidate| {
            let refuse = judged.len() < denied;
            judged.push(candidate.chain_ids().to_vec());
            let gate = GateInputs {
                chain: candidate.chain(),
                request: if refuse { &outside } else { &allowed },
                facts: &facts,
                usage: &usage,
                revocations: &revocations,
                now: NOW,
                prev_receipt_hash: None,
            };
            judge_chain(None, gate)
        });
        (selection.unwrap(), judged, set)
    }

    #[test]
    fn hf205_judges_each_candidate_at_most_once() {
        for denied in 0..=3 {
            let (selection, judged, set) = counted(AGENT, denied);
            let order: Vec<_> = set.candidates().iter().map(Candidate::chain_ids).collect();
            // Every candidate before the first permit, and none after it.
            assert_eq!(judged, order[..(denied + 1).min(3)]);
            match selection {
                Selection::Ruled(ruling) => {
                    assert_eq!(ruling.verdict, Verdict::Permit);
                    assert_eq!(ruling.receipt.chain_ids(), order[denied]);
                }
                Selection::NoMatch { refused, .. } => {
                    assert_eq!((denied, refused.len()), (3, 3));
                }
                Selection::ActorMismatch(_) => panic!("the actor is the one of the set"),
            }
        }
        let (selection, judged, _) = counted("ed25519:ee", 0);
        assert!(matches!(selection, Selection::ActorMismatch(_)));
        assert!(judged.is_empty(), "a mismatch judges nothing");
    }
}

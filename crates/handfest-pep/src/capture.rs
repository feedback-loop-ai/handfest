//! Capture of the inputs of a decision (HF-212), after its commit and before it takes effect.
//!
//! A permit whose record cannot be written is withheld: the ledger keeps it with its charges, and
//! the caller gets a [`CaptureFailure`]. A denial is returned unchanged and its failure reported.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use handfest_anchors::{
    format_actor_kind, format_assurance, AnchorVerifier, SignedMandate, SignedRevocation,
};
use handfest_core::ast::{KeyId, MandateId};
use handfest_core::cnl::render_canonical;
use handfest_core::gate::{
    ProfiledInputs, QuotaSnapshot, RevocationSnapshot, VerifiedAnchorProof, VerifiedMandate,
    VerifiedRevocation,
};
use handfest_core::profile::Supplied;
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::{parse_canonical_revocation, RevocationId, RevocationTarget};
use handfest_core::trust::{TrustBinding, TrustPolicyError, TrustRuling};
use handfest_core::Verdict;
use handfest_ledger::{AtomicEvalRequest, DecisionReads, DecisionReadsLedger, StoredRevocation};

use crate::chain::verify_profiled_mandate_chain_with;
use crate::error::PepError;
use crate::record::{
    DecisionRecord, GrantInputs, ProfiledRecordInputs, RecordError, RecordStore, RecordedInputs,
    RecordedItem, RecordedObservation, RecordedState, RecordedTrust, Redactable,
};
use crate::replay::{replay_receipt, AcceptedTrust};
use crate::trust::PolicyDocument;

/// Why a record was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureFault {
    /// The record could not be made durable, or the directory fails its check.
    WriteFailed,
    /// The held envelopes or policy are not those of the decision. It would recur on every one.
    InputsUnavailable,
    /// A bound of the record format.
    RecordTooLarge,
}

impl CaptureFault {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::WriteFailed => "capture_write_failed",
            Self::InputsUnavailable => "capture_inputs_unavailable",
            Self::RecordTooLarge => "capture_record_too_large",
        }
    }

    /// Whether a long-running program must stop once it has withheld a permit for this.
    #[must_use]
    pub const fn stops_the_program(self) -> bool {
        match self {
            Self::WriteFailed | Self::InputsUnavailable => true,
            Self::RecordTooLarge => false,
        }
    }
}

impl fmt::Display for CaptureFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CaptureFault {}

impl From<RecordError> for CaptureFault {
    fn from(err: RecordError) -> Self {
        match err {
            RecordError::TooLarge => Self::RecordTooLarge,
            RecordError::Unreadable
            | RecordError::NotCanonical
            | RecordError::UnsupportedVersion
            | RecordError::NotARegularFile => Self::InputsUnavailable,
        }
    }
}

/// A decision that is in the ledger and has no record. It names nothing but the receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureFailure {
    fault: CaptureFault,
    receipt_hash: MandateId,
    is_permit: bool,
}

impl CaptureFailure {
    #[must_use]
    pub const fn fault(&self) -> CaptureFault {
        self.fault
    }

    #[must_use]
    pub const fn receipt_hash(&self) -> MandateId {
        self.receipt_hash
    }

    /// What a user is told. It is one of two fixed sentences.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        if self.is_permit {
            "the decision is recorded and charged but not captured; nothing ran"
        } else {
            "the denial is recorded but not captured"
        }
    }

    /// The one-line JSON form that every program writes to its error stream.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        format!(
            r#"{{"error":"capture_failed","code":"{}","receipt_hash":"{}","message":"{}"}}"#,
            self.fault.code(),
            self.receipt_hash,
            self.message()
        )
    }
}

impl fmt::Display for CaptureFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.fault.code(), self.message())
    }
}

impl std::error::Error for CaptureFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.fault)
    }
}

/// The signed mandates in force, shared with whoever reloads the chain.
///
/// Replace them together with the verified chain. A decision on another chain is not captured.
#[derive(Clone)]
pub struct ChainEnvelopes(Arc<RwLock<Vec<SignedMandate>>>);

impl ChainEnvelopes {
    #[must_use]
    pub fn new(signed: Vec<SignedMandate>) -> Self {
        Self(Arc::new(RwLock::new(signed)))
    }

    pub fn replace(&self, signed: Vec<SignedMandate>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = signed;
    }

    fn current(&self) -> Vec<SignedMandate> {
        let held = self.0.read().unwrap_or_else(PoisonError::into_inner);
        held.clone()
    }
}

impl fmt::Debug for ChainEnvelopes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainEnvelopes").finish_non_exhaustive()
    }
}

/// The signed and exact forms of what the decisions of one program are made from.
pub struct CaptureSources {
    pub chain: ChainEnvelopes,
    /// Revocations given to the program beside the ledger, in the order of their files.
    pub revocations: Vec<SignedRevocation>,
    /// The trust policy in force, or nothing for an unpinned program.
    pub policy: Option<PolicyDocument>,
}

impl fmt::Debug for CaptureSources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureSources").finish_non_exhaustive()
    }
}

/// Receives the failed record of a denial, which its caller does not see otherwise.
pub type DenialReporter = Box<dyn Fn(&CaptureFailure) + Send + Sync>;

/// Writes one record for each decision that is evaluated through it.
pub struct Capture {
    store: Box<dyn RecordStore>,
    chain: ChainEnvelopes,
    revocations: Vec<HeldRevocation>,
    trust: RecordedTrust,
    binding: Option<TrustBinding>,
    report_denial: DenialReporter,
}

/// A supplied revocation with what the selection rule compares.
struct HeldRevocation {
    signed: SignedRevocation,
    /// Absent where the words do not parse. No evaluation can have used it then.
    selection: Option<(RevocationId, i64)>,
}

impl HeldRevocation {
    fn new(signed: SignedRevocation) -> Self {
        let selection = parse_canonical_revocation(&signed.canonical_words)
            .ok()
            .map(|ast| {
                (
                    ast.revocation_id(),
                    ast.effective_at().max(signed.valid_from),
                )
            });
        Self { signed, selection }
    }
}

impl fmt::Debug for Capture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Capture").finish_non_exhaustive()
    }
}

impl Capture {
    /// Fails if the policy document does not bind.
    pub fn new(
        store: impl RecordStore + 'static,
        sources: CaptureSources,
        report_denial: DenialReporter,
    ) -> Result<Self, TrustPolicyError> {
        let (trust, binding) = match sources.policy {
            None => (RecordedTrust::Unpinned, None),
            Some(document) => {
                let binding = document.bind()?;
                let policy = String::from_utf8(document.bytes);
                let policy = policy.map_err(|_| TrustPolicyError::NotUtf8)?;
                let policy = Redactable::Value(policy);
                let tenant = document.tenant;
                (RecordedTrust::Policy { policy, tenant }, Some(binding))
            }
        };
        let revocations = sources.revocations.into_iter();
        Ok(Self {
            store: Box::new(store),
            chain: sources.chain,
            revocations: revocations.map(HeldRevocation::new).collect(),
            trust,
            binding,
            report_denial,
        })
    }

    /// Rules on `eval` in `ledger`, under `binding` when there is one, and records what was read.
    ///
    /// A permit is returned only once its record is durable. Until then nothing may act on it.
    pub fn evaluate<L: DecisionReadsLedger>(
        &self,
        ledger: &mut L,
        eval: AtomicEvalRequest<'_>,
        binding: Option<&TrustBinding>,
    ) -> Result<TrustRuling, PepError> {
        let (ruling, reads) = ledger.evaluate_and_record_with_reads(eval, binding)?;
        let Err(fault) = self.write_record(eval, binding, &ruling.receipt, reads) else {
            return Ok(ruling);
        };
        let failure = CaptureFailure {
            fault,
            receipt_hash: ruling.receipt.receipt_hash(),
            is_permit: ruling.verdict == Verdict::Permit,
        };
        if failure.is_permit {
            return Err(PepError::Capture(failure));
        }
        (self.report_denial)(&failure);
        Ok(ruling)
    }

    fn write_record(
        &self,
        eval: AtomicEvalRequest<'_>,
        binding: Option<&TrustBinding>,
        receipt: &ReceiptV2,
        reads: DecisionReads,
    ) -> Result<(), CaptureFault> {
        let envelopes = self.chain.current();
        if !is_chain_of(&envelopes, eval.chain) || self.binding.as_ref() != binding {
            return Err(CaptureFault::InputsUnavailable);
        }
        let scope = RevocationScope::of(eval.chain);
        let stored = reads.revocations.iter();
        let mut revocations: Vec<_> = stored
            .filter(|record| scope.covers(&record.verified))
            .map(stored_envelope)
            .collect();
        let supplied = supplied_envelopes(&scope, &self.revocations, eval.extra_revocations)?;
        revocations.extend(supplied);
        let facts = eval.facts.0.iter();
        let record = DecisionRecord {
            receipt_hash: receipt.receipt_hash(),
            decided_at: eval.now,
            previous_receipt_hash: reads.previous_receipt_hash,
            chain: envelopes.into_iter().map(Redactable::Value).collect(),
            request: eval.request.clone(),
            revocations: revocations.into_iter().map(Redactable::Value).collect(),
            usage: reads.usage,
            inputs: RecordedInputs::Grant(GrantInputs {
                facts: facts
                    .map(|(field, value)| (field.clone(), Redactable::Value(value.clone())))
                    .collect(),
                trust: self.trust.clone(),
            }),
        };
        let bytes = record.encode()?;
        self.store
            .publish(&record.receipt_hash, &bytes)
            .map_err(|_| CaptureFault::WriteFailed)
    }
}

/// Whether the envelopes are those that `chain` was verified from.
fn is_chain_of(envelopes: &[SignedMandate], chain: &[VerifiedMandate]) -> bool {
    envelopes.len() == chain.len()
        && envelopes.iter().zip(chain).all(|(signed, verified)| {
            let stated = StatedProof {
                anchor_id: &signed.anchor_id,
                assurance: &signed.assurance,
                actor_kind: &signed.actor_kind,
                signer_key: &signed.signer_key,
                window: (signed.valid_from, signed.valid_until),
            };
            signed.canonical_words == render_canonical(&verified.ast) && stated.is(&verified.proof)
        })
}

/// Whether `signed` carries the proof of `verified`. Their words are the same, because the caller
/// chose `signed` by its identifier, which is the digest of the words.
fn has_proof_of(signed: &SignedRevocation, verified: &VerifiedRevocation) -> bool {
    let stated = StatedProof {
        anchor_id: &signed.anchor_id,
        assurance: &signed.assurance,
        actor_kind: &signed.actor_kind,
        signer_key: &signed.signer_key,
        window: (signed.valid_from, signed.valid_until),
    };
    stated.is(&verified.proof)
}

/// The members of an envelope that a verified proof repeats.
struct StatedProof<'a> {
    anchor_id: &'a str,
    assurance: &'a str,
    actor_kind: &'a str,
    signer_key: &'a str,
    window: (i64, i64),
}

impl StatedProof<'_> {
    fn is(&self, proof: &VerifiedAnchorProof) -> bool {
        self.anchor_id == proof.anchor_id
            && self.assurance == format_assurance(proof.assurance)
            && self.actor_kind == format_actor_kind(proof.actor_kind)
            && self.signer_key == proof.signer_key.to_string()
            && self.window == (proof.valid_from, proof.valid_until)
    }
}

/// The mandates and keys of a chain. A revocation of anything else cannot change its decision.
struct RevocationScope {
    mandates: BTreeSet<MandateId>,
    keys: BTreeSet<KeyId>,
}

impl RevocationScope {
    fn of(chain: &[VerifiedMandate]) -> Self {
        let keys = chain
            .iter()
            .flat_map(|mandate| [mandate.ast.from().key(), mandate.ast.to().key()]);
        Self {
            mandates: chain
                .iter()
                .map(|mandate| mandate.ast.mandate_id())
                .collect(),
            keys: keys.cloned().collect(),
        }
    }

    fn covers(&self, revocation: &VerifiedRevocation) -> bool {
        match revocation.ast.target() {
            RevocationTarget::Mandate(id) => self.mandates.contains(id),
            RevocationTarget::Key(key) => self.keys.contains(key),
        }
    }
}

fn stored_envelope(record: &StoredRevocation) -> SignedRevocation {
    record.with_envelope_fields(|fields, signature_hex| SignedRevocation {
        canonical_words: fields.canonical_words.to_string(),
        anchor_id: fields.anchor_id.to_string(),
        assurance: fields.assurance.to_string(),
        actor_kind: fields.actor_kind.to_string(),
        signer_key: fields.signer_key.to_string(),
        valid_from: fields.valid_from,
        valid_until: fields.valid_until,
        signature_hex: signature_hex.to_string(),
    })
}

/// The envelopes behind the revocations of `used` that can apply, in the order they are held.
///
/// Among the envelopes of one revocation it takes the one that a [`RevocationSnapshot`] keeps: the
/// earliest cutoff, and the first on a tie. That one must be what the evaluation used.
fn supplied_envelopes(
    scope: &RevocationScope,
    held: &[HeldRevocation],
    used: &RevocationSnapshot,
) -> Result<Vec<SignedRevocation>, CaptureFault> {
    let mut selected: BTreeMap<RevocationId, (i64, usize)> = BTreeMap::new();
    for (at, revocation) in held.iter().enumerate() {
        if let Some((id, cutoff)) = revocation.selection {
            let kept = selected.entry(id).or_insert((cutoff, at));
            if cutoff < kept.0 {
                *kept = (cutoff, at);
            }
        }
    }
    let mut places = BTreeSet::new();
    for (id, revocation) in used.iter().filter(|(_, used)| scope.covers(used)) {
        let (_, at) = selected.get(id).ok_or(CaptureFault::InputsUnavailable)?;
        if !has_proof_of(&held[*at].signed, revocation) {
            return Err(CaptureFault::InputsUnavailable);
        }
        places.insert(*at);
    }
    let taken = places.into_iter().map(|at| held[at].signed.clone());
    Ok(taken.collect())
}

/// What a host gave to and received from one profile-aware evaluation.
pub struct ProfiledDecisionSources<'a> {
    /// Signed mandates, root first.
    pub mandates: &'a [SignedMandate],
    /// Signed revocations in the order in which they were added to the inputs.
    pub revocations: &'a [SignedRevocation],
    /// The exact bytes of the definition that the mandates pin.
    pub definition: &'a [u8],
    /// The bytes that the blinding value of `inputs` was made from, which cannot be read back.
    pub blinding: [u8; 32],
    pub inputs: &'a ProfiledInputs<'a>,
    pub receipt: &'a ReceiptV2,
}

impl fmt::Debug for ProfiledDecisionSources<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfiledDecisionSources")
            .finish_non_exhaustive()
    }
}

/// Builds the record of one profile-aware decision and returns its bytes, for a host that keeps
/// them itself. It writes nothing.
///
/// The bytes are returned only if they reproduce the receipt, so that a wrong blinding value,
/// definition or envelope is found while the host still has the right one.
pub fn profiled_record<V: AnchorVerifier + ?Sized>(
    sources: &ProfiledDecisionSources<'_>,
    verifier: &V,
) -> Result<Vec<u8>, CaptureFault> {
    let unavailable = CaptureFault::InputsUnavailable;
    let chain = verify_profiled_mandate_chain_with(verifier, sources.mandates);
    let chain = chain.map_err(|_| unavailable)?;
    let definition = std::str::from_utf8(sources.definition).map_err(|_| unavailable)?;
    let inputs = sources.inputs;
    let scope = RevocationScope::of(&chain);
    let held = sources.revocations.iter().cloned().map(HeldRevocation::new);
    let held: Vec<_> = held.collect();
    let revocations = supplied_envelopes(&scope, &held, inputs.revocations)?;
    let usage = inputs.usage.per_mandate.iter();
    let windows = inputs.usage.windows.iter();
    let items = inputs.facts.iter();
    let record = DecisionRecord {
        receipt_hash: sources.receipt.receipt_hash(),
        decided_at: inputs.now,
        previous_receipt_hash: inputs.prev_receipt_hash,
        chain: sources
            .mandates
            .iter()
            .cloned()
            .map(Redactable::Value)
            .collect(),
        request: inputs.request.clone(),
        revocations: revocations.into_iter().map(Redactable::Value).collect(),
        usage: QuotaSnapshot {
            per_mandate: usage
                .filter(|(id, _)| scope.mandates.contains(id))
                .map(|(id, row)| (*id, row.clone()))
                .collect(),
            windows: windows
                .filter(|(id, _)| scope.mandates.contains(id))
                .map(|(id, row)| (*id, row.clone()))
                .collect(),
        },
        inputs: RecordedInputs::Profiled(ProfiledRecordInputs {
            items: items.map(recorded_item).collect(),
            definition: Redactable::Value(definition.to_string()),
            blinding: Redactable::Value(sources.blinding),
        }),
    };
    let bytes = record.encode()?;
    let unpinned = AcceptedTrust::new(true, Vec::new());
    replay_receipt(&bytes, sources.receipt, verifier, &unpinned).map_err(|_| unavailable)?;
    Ok(bytes)
}

fn recorded_item((field, item): (&str, &Supplied)) -> RecordedItem {
    let state = match item {
        Supplied::Unverified => RecordedState::Unverified,
        Supplied::Unknown => RecordedState::Unknown,
        Supplied::Observed(seen) => RecordedState::Observed(RecordedObservation {
            value: Redactable::Value(seen.value.clone()),
            unit: seen.unit.clone(),
            producer: seen.producer.clone(),
            resource_kind: seen.resource_kind.clone(),
            resource_id: seen.resource_id.clone(),
            observed_at: seen.observed_at,
            max_age_seconds: seen.max_age_seconds,
            profile: seen.profile,
        }),
    };
    RecordedItem {
        field: field.to_string(),
        state,
    }
}

//! The trusted host: it draws the identity of a draft, keeps one intent for each approved one and
//! hands that intent to a provider at most once.
//!
//! One send has one decision path: the identified call with its check for fresh authority. The
//! check follows the claim in every run, and the bytes to hand over are read and compared after it.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use handfest_anchors::SignedMandate;
use handfest_core::ast::encode_lower_hex;
use handfest_core::gate::{RevocationSnapshot, VerifiedMandate};
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::receipt::{ReceiptV2, RefusalCode, VerdictV2};
use handfest_core::select::CandidateSet;
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_pep::{
    authorize_operation, check_fresh_authority, Authorization, Clock, OperationCall,
    OperationLedger, OperationRecord,
};

use crate::approval::{approval_text, check_approval, question, screen, Parties, Question};
use crate::codec::{decode, sha256, verify_contents, Parcel};
use crate::draft::DraftRefusal;
use crate::outbox::{Kept, Outbox};
use crate::outcome::{AdmitError, Cause, Changed, Closed, HostFailure, Outcome, Refusal};
use crate::proposal::Proposal;

/// The source of the policy or the revocations gave no answer.
#[derive(Debug)]
pub(crate) struct SourceUnavailable;

/// Where the host reads its trust policy and revocations. A failed reading is an error and never
/// an empty or an earlier value.
pub(crate) trait TrustSource {
    /// The present bytes of a trust policy of single tenancy.
    fn policy(&self) -> Result<Vec<u8>, SourceUnavailable>;

    /// The present revocations that are not in the ledger, authenticated by the source.
    fn revocations(&self) -> Result<RevocationSnapshot, SourceUnavailable>;
}

/// What a provider said about one handoff. Accepted is not delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    Accepted,
    Refused,
}

/// The one way out. Only a provider can give one effect for one idempotency key, and a host does
/// not rely on it.
pub(crate) trait Provider {
    /// Takes the compared bytes themselves. `None` is no answer: the effect may have happened.
    fn send(&mut self, parcel: CheckedParcel, idempotency_key: &str) -> Option<Answer>;
}

/// The durable steps of a dispatch, in order. An observer is told of each once it is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    IntentDurable,
    Authorized,
    Claimed,
    Checked,
    Compared,
    HandedOff,
    Recorded,
}

/// The bytes and contents that were compared with the approval and the permit. [`checked`] is its
/// only constructor, so a provider can be given nothing else.
pub(crate) struct CheckedParcel {
    identity: String,
    canonical: Vec<u8>,
    contents: Vec<Vec<u8>>,
}

impl CheckedParcel {
    pub(crate) fn canonical(&self) -> &[u8] {
        &self.canonical
    }

    pub(crate) fn contents(&self) -> &[Vec<u8>] {
        &self.contents
    }

    /// Stable for one intent and different for another. It shows no item of the draft.
    fn idempotency_key(&self) -> String {
        let domain = b"HANDFEST-EXAMPLE-IDEMPOTENCY-v1\0";
        encode_lower_hex(&sha256(&[domain, self.identity.as_bytes()].concat()))
    }
}

/// What the bytes to hand over must agree with.
pub(crate) struct Expected<'a> {
    pub(crate) operation: &'a OperationId,
    pub(crate) parties: &'a Parties,
    /// The text that the sender signed.
    pub(crate) approved: &'a str,
    /// The payload of the permit that was just checked again.
    pub(crate) payload: Payload,
}

/// The comparison right before the handoff. It judges one reading of the draft and its contents.
pub(crate) fn checked(
    canonical: Vec<u8>,
    contents: Vec<Vec<u8>>,
    expected: &Expected<'_>,
) -> Result<CheckedParcel, Changed> {
    let draft = decode(&canonical).map_err(|_| Changed::Draft)?;
    if draft.operation() != expected.operation {
        return Err(Changed::Draft);
    }
    let digest = sha256(&canonical);
    let text = approval_text(expected.parties, &draft.fields().from, digest);
    if text.as_deref() != Ok(expected.approved) {
        return Err(Changed::Approval);
    }
    if Payload::Digest(digest) != expected.payload {
        return Err(Changed::Payload);
    }
    verify_contents(&draft, &contents).map_err(|_| Changed::Attachment)?;
    Ok(CheckedParcel {
        identity: draft.fields().identity.clone(),
        canonical,
        contents,
    })
}

/// Everything of a host but its provider. The agent can write none of it.
pub(crate) struct Host<L, C, S> {
    pub(crate) parties: Parties,
    pub(crate) ledger: L,
    pub(crate) clock: C,
    pub(crate) source: S,
    pub(crate) outbox: Outbox,
    /// The file that holds the commitment key. An intent keeps this path and never the key.
    pub(crate) key_file: PathBuf,
}

/// An approval whose text and signature were checked against a draft.
struct Approved {
    text: String,
    chain: Vec<VerifiedMandate>,
    question: Question,
}

/// The inputs of the identified call, all of them from the kept intent.
struct Intent {
    operation: OperationId,
    approved: String,
    candidates: CandidateSet,
    question: Question,
    payload: Payload,
}

/// One reading of the host's sources.
struct Trusted {
    policy: TrustBinding,
    revocations: RevocationSnapshot,
}

impl<L: OperationLedger, C: Clock, S: TrustSource> Host<L, C, S> {
    /// Gives a proposal the two values that no agent may choose. `entropy` returns unpredictable
    /// bytes, new ones with each call.
    pub(crate) fn draft(
        &self,
        proposal: Proposal,
        mut entropy: impl FnMut() -> [u8; 32],
    ) -> Result<Parcel, DraftRefusal> {
        let identity = format!("send-{}", encode_lower_hex(&entropy()[..16]));
        proposal.into_parcel(identity, entropy())
    }

    /// Keeps one durable intent for an approved draft and gives its identity.
    ///
    /// Every call checks the offered draft, its contents and the approval, also where the intent
    /// exists already. It keeps the first approval of an identity.
    pub(crate) fn admit(
        &self,
        canonical: &[u8],
        contents: &[Vec<u8>],
        approval: &SignedMandate,
    ) -> Result<OperationId, AdmitError> {
        let parcel = Parcel::new(canonical.to_vec(), contents.to_vec()).map_err(Refusal::Draft)?;
        let approved = self.approved(&parcel, approval)?;
        let operation = parcel.draft().operation();
        let mut kept = self.outbox.load(operation).map_err(store)?;
        if kept.is_none() {
            let policy = self.policy().map_err(|_| Refusal::PolicyUnreadable)?;
            screen(&approved.chain, &approved.question, &policy)?;
            // Another attempt may publish first. Then its intent is the one that is compared.
            self.outbox
                .publish(&parcel, approval, &self.key_file)
                .map_err(store)?;
            kept = self.outbox.load(operation).map_err(store)?;
        }
        if kept.ok_or(HostFailure::Store)?.canonical != canonical {
            return Err(Refusal::OtherDraft.into());
        }
        self.outbox.sync().map_err(store)?;
        Ok(operation.clone())
    }

    /// Hands a kept intent to the provider, once at most while the outbox keeps its claim, or says
    /// why not.
    ///
    /// It takes nothing but the identity, so that every retry uses the inputs of the first attempt.
    pub(crate) fn dispatch(
        &mut self,
        operation: &OperationId,
        provider: &mut impl Provider,
        mut observe: impl FnMut(Step),
    ) -> Result<Outcome, HostFailure> {
        if let Some(ended) = self.outbox.ended(operation).map_err(store)? {
            return Ok(ended);
        }
        let kept = self.outbox.load(operation).map_err(store)?;
        let kept = kept.ok_or(HostFailure::NoIntent)?;
        let key_file = kept.key_file.clone();
        let intent = match self.intent(operation, kept) {
            Ok(intent) => intent,
            Err(refusal) => return Ok(Outcome::Refused(refusal)),
        };
        // The attempt that published it may have failed or died before it made the intent durable.
        self.outbox.sync().map_err(store)?;
        observe(Step::IntentDurable);

        let trusted = self.trusted(HostFailure::Policy, HostFailure::Revocations)?;
        let key = read_key(&key_file).ok_or(HostFailure::Key)?;
        let call = intent.call(&key, &trusted);
        // The authority of a committing call is dropped. It is older than the claim.
        let permit = match authorize_operation(&mut self.ledger, call, &self.clock)
            .map_err(HostFailure::Undecided)?
        {
            Authorization::Permitted(authority) => authority.record().clone(),
            Authorization::Replayed(record) if record.is_permit() => record,
            Authorization::Replayed(record) | Authorization::Denied(record) => {
                return Ok(denied(record.receipt()));
            }
            Authorization::ActorMismatch { receipt, .. } => return Ok(denied(&receipt)),
        };
        observe(Step::Authorized);

        if !self.outbox.claim(operation).map_err(store)? {
            let ended = self.outbox.ended(operation).map_err(store)?;
            return Ok(ended.unwrap_or(Outcome::Unknown));
        }
        observe(Step::Claimed);
        let closed = match self.release(&intent, &key, &permit, &mut observe) {
            Err(cause) => Closed::NotHandedOff(cause),
            Ok(parcel) => {
                let idempotency_key = parcel.idempotency_key();
                let answer = provider.send(parcel, &idempotency_key);
                observe(Step::HandedOff);
                match answer {
                    Some(Answer::Accepted) => Closed::Accepted,
                    Some(Answer::Refused) => Closed::ProviderRefused,
                    None => return Ok(Outcome::Unknown),
                }
            }
        };
        let recorded = self.outbox.close(operation, closed);
        recorded.map_err(|_| HostFailure::NotRecorded)?;
        observe(Step::Recorded);
        Ok(closed.into())
    }

    /// The claimed part: asks for fresh authority under the present policy and revocations, and
    /// compares the bytes to hand over with what was approved and permitted.
    fn release(
        &mut self,
        intent: &Intent,
        key: &CommitmentKey,
        permit: &OperationRecord,
        observe: &mut impl FnMut(Step),
    ) -> Result<CheckedParcel, Cause> {
        let trusted = self.trusted(Cause::PolicyUnreadable, Cause::RevocationsUnreadable)?;
        let call = intent.call(key, &trusted);
        let authority = check_fresh_authority(&mut self.ledger, call, permit, &self.clock)
            .map_err(|refused| Cause::of(&refused))?;
        observe(Step::Checked);
        let read = self.outbox.load_draft(&intent.operation);
        let (canonical, contents) = read.map_err(|_| Changed::Unreadable)?;
        let expected = Expected {
            operation: &intent.operation,
            parties: &self.parties,
            approved: &intent.approved,
            payload: authority.payload(),
        };
        let parcel = checked(canonical, contents, &expected)?;
        observe(Step::Compared);
        Ok(parcel)
    }

    /// Accepts only the one text that this host renders for the parcel, with a sound signature.
    fn approved(&self, parcel: &Parcel, approval: &SignedMandate) -> Result<Approved, Refusal> {
        let (mailbox, digest) = (&parcel.draft().fields().from, parcel.digest());
        let text = approval_text(&self.parties, mailbox, digest)?;
        let chain = check_approval(&text, approval)?;
        Ok(Approved {
            text,
            chain,
            question: question(&self.parties, mailbox, digest),
        })
    }

    /// Checks a kept intent as an offered one is checked, and that it is the one of its identity.
    fn intent(&self, operation: &OperationId, kept: Kept) -> Result<Intent, Refusal> {
        let parcel = Parcel::new(kept.canonical, kept.contents)?;
        if parcel.draft().operation() != operation {
            return Err(Refusal::IdentityMismatch);
        }
        let approved = self.approved(&parcel, &kept.approval)?;
        let actor = approved.question.request.actor_key.clone();
        // The chain was verified just now and holds the one approval, so the set takes it.
        let candidates =
            CandidateSet::new(actor, vec![approved.chain]).map_err(|_| Refusal::NotThisApproval)?;
        Ok(Intent {
            operation: operation.clone(),
            approved: approved.text,
            candidates,
            question: approved.question,
            payload: Payload::Digest(parcel.digest()),
        })
    }

    /// Reads the policy now. Bytes that are not a policy of single tenancy are as good as none.
    fn policy(&self) -> Result<TrustBinding, SourceUnavailable> {
        let policy = TrustPolicy::from_json_bytes(&self.source.policy()?);
        let bound = policy.and_then(|policy| policy.bind(None));
        bound.map_err(|_| SourceUnavailable)
    }

    /// Reads both sources now, with the error for each that cannot be read.
    fn trusted<E>(&self, no_policy: E, no_revocations: E) -> Result<Trusted, E> {
        Ok(Trusted {
            policy: self.policy().map_err(|_| no_policy)?,
            revocations: self.source.revocations().map_err(|_| no_revocations)?,
        })
    }
}

impl Intent {
    fn call<'a>(&'a self, key: &'a CommitmentKey, trusted: &'a Trusted) -> OperationCall<'a> {
        OperationCall {
            operation: &self.operation,
            key,
            payload: self.payload,
            candidates: &self.candidates,
            request: &self.question.request,
            facts: &self.question.facts,
            extra_revocations: &trusted.revocations,
            trust: Some(&trusted.policy),
        }
    }
}

fn denied(receipt: &ReceiptV2) -> Outcome {
    match receipt.verdict() {
        VerdictV2::Deny(code) => Outcome::Denied(code),
        // No denial has the receipt of a permit. If one had, it would still be no permit.
        VerdictV2::Permit => Outcome::Denied(RefusalCode::PreGate),
    }
}

/// Reads exactly 32 bytes. A file of another length is no key: it is never cut or padded.
fn read_key(path: &Path) -> Option<CommitmentKey> {
    let mut bytes = Vec::new();
    let mut file = File::open(path).ok()?.take(33);
    file.read_to_end(&mut bytes).ok()?;
    bytes.try_into().ok().map(CommitmentKey::new)
}

fn store(_: io::Error) -> HostFailure {
    HostFailure::Store
}

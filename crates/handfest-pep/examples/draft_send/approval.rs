//! What a sender approves: one mandate text that names one draft digest, and nothing else.
//!
//! The condition on the digest, the fact that a host commits for it and the request are built here
//! alone, so that the screen, the identified call and the fresh check judge the same.

use std::slice;

use handfest_anchors::SignedMandate;
use handfest_core::ast::{
    ActionPat, ActorDecl, AstError, HandfestAstBuilder, KeyId, MandateId, Predicate, Quota,
    ResourceSel, Scalar,
};
use handfest_core::cnl::try_render_canonical;
use handfest_core::gate::{
    ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::trust::{GateInputs, TrustBinding};
use handfest_core::{ActorKind, Verdict};
use handfest_pep::verify_mandate_chain;

use crate::outcome::{PolicyCause, Refusal};

const ACTION: &str = "mail.send";
const RESOURCE_KIND: &str = "mailbox";
const DIGEST_FACT: &str = "draft.sha256";

/// The two actors of every approval, from the configuration of the host.
#[derive(Clone)]
pub(crate) struct Parties {
    sender: ActorDecl,
    agent: ActorDecl,
}

impl Parties {
    /// Each actor has a kind, a name and a key, and no further attribute.
    pub(crate) fn new(
        sender: (ActorKind, &str, KeyId),
        agent: (ActorKind, &str, KeyId),
    ) -> Result<Self, AstError> {
        let actor = |(kind, name, key)| ActorDecl::new(kind, name, key, [].into());
        Ok(Self {
            sender: actor(sender)?,
            agent: actor(agent)?,
        })
    }
}

/// A draft digest as the approval text, the committed fact and the review spell it.
pub(crate) fn digest_text(digest: [u8; 32]) -> String {
    MandateId(digest).to_string()
}

/// The one text whose signature approves the draft with this digest from this mailbox.
pub(crate) fn approval_text(
    parties: &Parties,
    mailbox: &str,
    digest: [u8; 32],
) -> Result<String, Refusal> {
    // The parties and the mailbox were judged before, so this cannot fail. If it did, there would
    // be no text that could approve the draft.
    render(parties, mailbox, digest).map_err(|_| Refusal::NotThisApproval)
}

fn render(parties: &Parties, mailbox: &str, digest: [u8; 32]) -> Result<String, AstError> {
    let named = Predicate::eq(DIGEST_FACT, Scalar::Str(digest_text(digest)))?;
    let ast = HandfestAstBuilder {
        profile: None,
        parent: None,
        from: parties.sender.clone(),
        to: parties.agent.clone(),
        max_hops: 0,
        allow: vec![ActionPat::parse(ACTION)?],
        on: vec![ResourceSel::new(RESOURCE_KIND, mailbox)?],
        where_clauses: vec![named],
        limits: vec![Quota::Calls(1)],
    };
    try_render_canonical(&ast.build()?)
}

/// What Handfest is asked about one draft.
pub(crate) struct Question {
    pub(crate) request: ActionRequest,
    pub(crate) facts: VerifiedFacts,
}

/// The request to send from this mailbox, with the committed fact of this digest.
pub(crate) fn question(parties: &Parties, mailbox: &str, digest: [u8; 32]) -> Question {
    Question {
        request: ActionRequest {
            actor_key: parties.agent.key().clone(),
            action: ACTION.to_string(),
            resource_kind: RESOURCE_KIND.to_string(),
            resource_id: mailbox.to_string(),
        },
        facts: VerifiedFacts::new().with(DIGEST_FACT, Scalar::Str(digest_text(digest))),
    }
}

/// Accepts only the exact `text` with a signature that verifies, whatever else would permit.
pub(crate) fn check_approval(
    text: &str,
    signed: &SignedMandate,
) -> Result<Vec<VerifiedMandate>, Refusal> {
    if signed.canonical_words != text {
        return Err(Refusal::NotThisApproval);
    }
    verify_mandate_chain(slice::from_ref(signed)).map_err(|_| Refusal::Signature)
}

/// Asks the trust policy whether it admits a checked approval at all, before an intent is kept.
///
/// It records and charges nothing. Expiry, revocation and usage are left to the decision, so it
/// judges at the approval's own start.
pub(crate) fn screen(
    chain: &[VerifiedMandate],
    question: &Question,
    policy: &TrustBinding,
) -> Result<(), Refusal> {
    let ruling = policy.authorize(GateInputs {
        chain,
        request: &question.request,
        facts: &question.facts,
        usage: &QuotaSnapshot::new(),
        revocations: &RevocationSnapshot::new(),
        now: chain[0].proof.valid_from,
        prev_receipt_hash: None,
    });
    match (ruling.verdict, ruling.denial) {
        (_, Some(denial)) => Err(Refusal::Policy(PolicyCause::of(&denial.cause))),
        (Verdict::Permit, None) => Ok(()),
        // The gate itself refuses at the approval's start only where its window is empty.
        (Verdict::Deny { .. }, None) => Err(Refusal::Signature),
    }
}

//! The approval: which signed texts count, and what Handfest itself judges of one.

use std::slice;

use handfest_anchors::{signing_payload, MandateSigner as _, SignedMandate};
use handfest_core::ast::encode_lower_hex;
use handfest_core::evidence::EvidenceBindingError;
use handfest_core::gate::{authorize_v2, QuotaSnapshot, VerifiedMandate};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::trust::TrustCause;
use handfest_core::ActorKind;
use handfest_pep::verify_mandate_chain;

use crate::approval::{approval_text, check_approval, question, screen, Parties, Question};
use crate::codec::{encode, sha256, Parcel};
use crate::draft::{Draft, DraftRefusal};
use crate::draft_cases::{Message, EDITS};
use crate::outcome::{AdmitError, PolicyCause, Refusal};
use crate::world::{
    approve, key, parties, policy, policy_bytes, sign, text_for, World, AGENT, NOW, SENDER, START,
    STRANGER,
};

const MAILBOX: &str = "Desk@example.org";

fn question_for(parcel: &Parcel) -> Question {
    question(&parties(), MAILBOX, parcel.digest())
}

fn judged(chain: &[VerifiedMandate], question: &Question) -> VerdictV2 {
    let (request, facts) = (&question.request, &question.facts);
    let usage = QuotaSnapshot::new();
    authorize_v2(chain, request, facts, &usage, NOW, None).verdict()
}

/// A text of the sender for the agent with other terms than those of an approval.
fn wider(terms: &str) -> String {
    let approval = text_for(&Message::sample().parcel());
    let actors: String = approval.split_inclusive('\n').take(4).collect();
    format!("{actors}{terms}\n")
}

#[test]
fn the_approval_is_this_text() {
    let parcel = Message::sample().parcel();
    let expected = format!(
        "HANDFEST v1\n\
         FROM human \"Dana Example\" (key: {})\n\
         TO agent \"desk-agent\" (key: {})\n\
         DELEGATION max 0 hops\n\
         ALLOW mail.send\n\
         ON mailbox \"Desk@example.org\"\n\
         WHERE draft.sha256 == \"sha256:{}\"\n\
         LIMIT 1 call\n",
        key(SENDER).key_id(),
        key(AGENT).key_id(),
        encode_lower_hex(&parcel.digest()),
    );
    assert_eq!(text_for(&parcel), expected);
}

/// A wildcard that would permit every send approves no draft.
#[test]
fn a_grant_without_a_digest_is_refused() {
    let parcel = Message::sample().parcel();
    let text = text_for(&parcel);
    check_approval(&text, &approve(&parcel)).unwrap();
    for terms in [
        "ALLOW mail.*\nON mailbox \"*\"\nLIMIT 1 call",
        "ALLOW mail.send\nON mailbox \"*\"\nLIMIT 1 call",
        "ALLOW mail.*\nON mailbox \"Desk@example.org\"\nLIMIT 1 call",
        "ALLOW mail.send\nON mailbox \"Desk@example.org\"\nLIMIT 1 call",
    ] {
        let grant = sign(SENDER, &wider(terms));
        let chain = verify_mandate_chain(slice::from_ref(&grant)).unwrap();
        // It is a sound grant that permits the request, and still not the approval of this draft.
        assert_eq!(judged(&chain, &question_for(&parcel)), VerdictV2::Permit);
        let refused = check_approval(&text, &grant).unwrap_err();
        assert_eq!(refused, Refusal::NotThisApproval, "{terms}");
    }
}

/// Handfest judges the request and the fact that the host builds, and denies another digest.
#[test]
fn handfest_denies_another_digest() {
    let approved = Message::sample().parcel();
    let mut edited = Message::sample();
    edited.fields.subject.push('!');
    let edited = edited.parcel();

    let named = encode_lower_hex(&approved.digest());
    let wildcard = wider(&format!(
        "ALLOW mail.*\nON mailbox \"*\"\nWHERE draft.sha256 == \"sha256:{named}\""
    ));
    for grant in [approve(&approved), sign(SENDER, &wildcard)] {
        let chain = verify_mandate_chain(&[grant]).unwrap();
        assert_eq!(judged(&chain, &question_for(&approved)), VerdictV2::Permit);
        let denied = VerdictV2::Deny(RefusalCode::PredicateFailed);
        assert_eq!(judged(&chain, &question_for(&edited)), denied);
    }
}

/// The sender's words under a signature that another key made over the same envelope.
fn forged(parcel: &Parcel, seed: u8) -> SignedMandate {
    let mut forged = approve(parcel);
    let signature = key(seed).sign_payload(&signing_payload(&forged)).unwrap();
    forged.signature_hex = encode_lower_hex(&signature);
    forged
}

#[test]
fn only_the_senders_signature_of_the_exact_text_counts() {
    let parcel = Message::sample().parcel();
    let text = text_for(&parcel);
    let chain = check_approval(&text, &approve(&parcel)).unwrap();
    assert_eq!(chain.len(), 1);
    for seed in [AGENT, STRANGER] {
        let refused = check_approval(&text, &forged(&parcel, seed)).unwrap_err();
        assert_eq!(refused, Refusal::Signature);
        // Its own text names its own key, so it is another text.
        let own = text.replace(
            &key(SENDER).key_id().to_string(),
            &key(seed).key_id().to_string(),
        );
        let refused = check_approval(&text, &sign(seed, &own)).unwrap_err();
        assert_eq!(refused, Refusal::NotThisApproval);
    }
}

/// Only the configured actors count. A name could otherwise carry any text into the approval.
#[test]
fn another_kind_name_or_attribute_is_refused() {
    let parcel = Message::sample().parcel();
    let text = text_for(&parcel);
    let owner = policy(SENDER, "[]");
    let (sender, agent) = (key(SENDER).key_id(), key(AGENT).key_id());
    let named = |from, to| {
        let parties = Parties::new(from, to).unwrap();
        approval_text(&parties, MAILBOX, parcel.digest()).unwrap()
    };
    let (human, bot) = ("Dana Example", "desk-agent");
    let agent_key = format!("(key: {agent})");
    for other in [
        named(
            (ActorKind::Org, human, sender.clone()),
            (ActorKind::Agent, bot, agent.clone()),
        ),
        named(
            (ActorKind::Human, "Dana", sender.clone()),
            (ActorKind::Agent, bot, agent.clone()),
        ),
        named(
            (ActorKind::Human, human, sender.clone()),
            (ActorKind::Service, bot, agent.clone()),
        ),
        named(
            (ActorKind::Human, human, sender),
            (ActorKind::Agent, "desk", agent.clone()),
        ),
        text.replace(&agent_key, &format!("(key: {agent}, team: \"desk\")")),
    ] {
        let signed = sign(SENDER, &other);
        // Handfest and the policy would take it.
        let chain = check_approval(&other, &signed).unwrap();
        screen(&chain, &question_for(&parcel), &owner).unwrap();
        let refused = check_approval(&text, &signed).unwrap_err();
        assert_eq!(refused, Refusal::NotThisApproval, "{other}");
    }
}

#[test]
fn the_screen_names_why_the_policy_refuses() {
    let parcel = Message::sample().parcel();
    let chain = check_approval(&text_for(&parcel), &approve(&parcel)).unwrap();
    let screened = |policy| screen(&chain, &question_for(&parcel), &policy);
    screened(policy(SENDER, "[]")).unwrap();
    let another_owner = screened(policy(STRANGER, "[]")).unwrap_err();
    assert_eq!(
        another_owner,
        Refusal::Policy(PolicyCause::UntrustedOwnerRoot)
    );
    let require = r#"[{"evidence": "user_presence", "hop": "root"}]"#;
    let unmet = screened(policy(SENDER, require)).unwrap_err();
    assert_eq!(unmet, Refusal::Policy(PolicyCause::UnmetEvidence));

    let mut elsewhere = Message::sample();
    elsewhere.fields.from = "desk@example.net".to_string();
    let elsewhere = elsewhere.parcel();
    let chain = check_approval(&text_for(&elsewhere), &approve(&elsewhere)).unwrap();
    let question = question(&parties(), "desk@example.net", elsewhere.digest());
    let no_rule = screen(&chain, &question, &policy(SENDER, "[]")).unwrap_err();
    assert_eq!(no_rule, Refusal::Policy(PolicyCause::NoApplicableRule));

    // No verifier gives a grant whose evidence belongs to another, so only the name is judged.
    let source = EvidenceBindingError::Unattached;
    let unbound = TrustCause::EvidenceBinding { hop: 0, source };
    assert_eq!(PolicyCause::of(&unbound), PolicyCause::EvidenceBinding);
}

/// An empty window verifies, and the gate then refuses it at every time.
#[test]
fn an_empty_window_is_a_signature_refusal() {
    let parcel = Message::sample().parcel();
    let text = text_for(&parcel);
    let empty = key(SENDER).sign_mandate(&text, "local-ed25519", START, START);
    let chain = check_approval(&text, &empty.unwrap()).unwrap();
    let refused = screen(&chain, &question_for(&parcel), &policy(SENDER, "[]")).unwrap_err();
    assert_eq!(refused, Refusal::Signature);
}

/// Offers bytes and contents and requires the refusal, with every file as it was.
#[track_caller]
fn refuses(world: &World, offered: (&[u8], &[Vec<u8>]), approval: &SignedMandate, cause: Refusal) {
    let before = world.state();
    match world.host().admit(offered.0, offered.1, approval) {
        Err(AdmitError::Refused(refused)) => assert_eq!(refused, cause),
        other => panic!("{other:?} instead of {cause:?}"),
    }
    assert!(world.state() == before, "a refusal changed a file");
}

fn offer(parcel: &Parcel) -> (&[u8], &[Vec<u8>]) {
    (parcel.canonical(), parcel.contents())
}

/// Runs the case on a host without an intent and on one that keeps the sample's.
fn with_and_without_intent(case: impl Fn(&World)) {
    let world = World::new();
    case(&world);
    world.admitted(&Message::sample());
    case(&world);
}

#[test]
fn each_edit_is_refused_with_nothing_changed() {
    let approval = approve(&Message::sample().parcel());
    with_and_without_intent(|world| {
        for (item, edit) in EDITS {
            let mut edited = Message::sample();
            edit(&mut edited);
            println!("{item}");
            let parcel = edited.parcel();
            refuses(world, offer(&parcel), &approval, Refusal::NotThisApproval);
        }
    });
}

/// The approved bytes with other content beside them, which their digest does not notice.
#[test]
fn other_content_under_the_approved_bytes_is_refused() {
    let message = Message::sample();
    let approved = message.parcel();
    let approval = approve(&approved);

    let mut changed = message.contents.clone();
    changed[1][0] ^= 1;
    let mut more = message.contents.clone();
    more.push(Vec::new());
    let fewer = message.contents[..1].to_vec();
    // Signed bytes that declare a wrong length beside the right digest.
    let mut longer = message.fields.clone();
    longer.attachments[0].length += 1;
    let longer = encode(&Draft::new(longer).unwrap());
    let text = approval_text(&parties(), MAILBOX, sha256(&longer)).unwrap();
    let longer_approval = sign(SENDER, &text);

    with_and_without_intent(|world| {
        for (contents, cause) in [
            (&changed, DraftRefusal::Content(1)),
            (&more, DraftRefusal::ContentCount),
            (&fewer, DraftRefusal::ContentCount),
        ] {
            let offered = (approved.canonical(), contents.as_slice());
            refuses(world, offered, &approval, Refusal::Draft(cause));
        }
        let cause = Refusal::Draft(DraftRefusal::Content(0));
        refuses(world, (&longer, &message.contents), &longer_approval, cause);
    });
}

#[test]
fn the_agents_or_another_keys_signature_sends_nothing() {
    let parcel = Message::sample().parcel();
    let world = World::new();
    for seed in [AGENT, STRANGER] {
        let forged = forged(&parcel, seed);
        refuses(&world, offer(&parcel), &forged, Refusal::Signature);
    }
    let other = sign(SENDER, &wider("ALLOW mail.*\nON mailbox \"*\""));
    refuses(&world, offer(&parcel), &other, Refusal::NotThisApproval);
    assert_eq!(world.recorded(), (0, 0, vec![]));
}

/// The sender's key is the configured one and signs the exact text, and does not own the mailbox.
#[test]
fn a_policy_with_another_owner_refuses_at_admission() {
    let parcel = Message::sample().parcel();
    let world = World::new();
    *world.trust.policy.borrow_mut() = Some(policy_bytes(STRANGER, "[]"));
    let cause = Refusal::Policy(PolicyCause::UntrustedOwnerRoot);
    refuses(&world, offer(&parcel), &approve(&parcel), cause);
    assert_eq!(world.recorded(), (0, 0, vec![]));
}

/// The identity is an item of the draft, so the same message under a second one is a second draft.
#[test]
fn another_identity_is_another_draft() {
    let first = Message::sample();
    let world = World::new();
    world.admitted(&first);
    let mut second = first.clone();
    second.fields.identity = "send-again".to_string();
    let (approval, second) = (approve(&first.parcel()), second.parcel());
    refuses(&world, offer(&second), &approval, Refusal::NotThisApproval);
}

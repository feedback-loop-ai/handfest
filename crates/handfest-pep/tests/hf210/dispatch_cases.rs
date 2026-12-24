//! One approved draft gives one permit, one charge and one handoff, on one decision path.

use handfest_core::gate::RefusalCause;
use handfest_core::profile::{ProfileChainError, ProfileDigest, ProfileFacts, ProfileRef};
use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::{
    verify_mandate_envelopes, Caller, FactProvider, FactQuery, FactsUnavailable, GateCall,
    GateOutcome, Operation, Permit, ResourceGate, ViewUnavailable,
};

use crate::draft_cases::Message;
use crate::fake_provider::{Digests, FakeProvider};
use crate::host::Step;
use crate::outcome::Outcome;
use crate::world::{approve, key, policy, World, AGENT, SENDER};

/// The hex SHA-256 of `HANDFEST-EXAMPLE-IDEMPOTENCY-v1`, one zero byte and the sample's identity,
/// computed with Python's `hashlib`.
const SAMPLE_KEY: &str = "f966f496813fcf104b1bfa5ffa3885dcd84b66082fb95e420f42388da134fe5d";

#[test]
fn one_send_one_permit_one_charge() {
    let (world, message) = (World::new(), Message::sample());
    let operation = world.admitted(&message);
    assert_eq!(world.recorded(), (0, 0, vec![]));

    let mut provider = FakeProvider::accepting();
    let mut steps = Vec::new();
    let outcome = world.dispatch(&operation, &mut provider, |step| steps.push(step));
    assert_eq!(outcome.unwrap(), Outcome::Accepted);
    assert_eq!(
        steps,
        [
            Step::IntentDurable,
            Step::Authorized,
            Step::Claimed,
            Step::Checked,
            Step::Compared,
            Step::HandedOff,
            Step::Recorded,
        ]
    );
    let approved = Digests::of(&message.parcel());
    assert_eq!(provider.calls, [(SAMPLE_KEY.to_string(), approved.clone())]);
    assert_eq!(provider.effects, [approved]);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
    let intents = std::fs::read_dir(world.outbox_dir()).unwrap();
    assert_eq!(intents.count(), 1);
}

const DEFINITION: &str = r#"{
  "schema": "handfest.domain-profile/v1",
  "id": "synthetic-mail.v1",
  "actions": {
    "mail.send": { "meaning": "Send one message", "resource_kinds": ["mailbox"] }
  },
  "resources": {
    "mailbox": { "meaning": "One mailbox", "id_scope": "*@example.org" }
  },
  "facts": {}
}
"#;

struct NoView;

impl FactProvider for NoView {
    fn observe(&mut self, _: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        Err(FactsUnavailable)
    }
}

/// The approval pins no profile, so the path of the resource gate and the wait gate above it is
/// closed to it. One send cannot be decided there a second time.
#[test]
fn the_resource_gate_refuses_the_approval() {
    let (world, message) = (World::new(), Message::sample());
    let chain = verify_mandate_envelopes(&[approve(&message.parcel())]).unwrap();
    let digest = ProfileDigest::sha256(DEFINITION.as_bytes());
    let mut gate = ResourceGate::new(
        policy(SENDER, "[]"),
        ProfileRef::new("synthetic-mail.v1", digest).unwrap(),
        DEFINITION.as_bytes(),
        world.ledger(),
        &world.time,
    )
    .unwrap();
    let call = GateCall {
        chain: &chain,
        caller: &Caller {
            actor_key: key(AGENT).key_id(),
            tenant: None,
        },
        operation: &Operation {
            action: "mail.send".into(),
            resource_kind: "mailbox".into(),
            resource_id: message.fields.from,
        },
        blinding: EvidenceBlinding::new([7; 32]),
    };
    let open = |_: &Operation| Ok::<_, ViewUnavailable>(NoView);
    let used = |_: &mut NoView, _: Permit<'_>| Ok::<_, ()>(());
    let GateOutcome::Refused(refused) = gate.enforce(call, open, used).unwrap() else {
        panic!("the approval passed the resource gate");
    };
    let unprofiled = RefusalCause::Grants(ProfileChainError::BindingRequired);
    assert_eq!(refused.refusal.cause, unprofiled);
    assert_eq!(world.recorded(), (1, 0, vec![]));
}

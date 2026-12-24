//! What the host reports for each behavior of a provider, and what only the provider can prevent.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};

use handfest_core::receipt::RefusalCode;

use crate::draft_cases::Message;
use crate::fake_provider::{Behavior, Digests, FakeProvider};
use crate::outcome::{Cause, Changed, Closed, Outcome, PolicyCause};
use crate::world::World;

/// The host calls once and reports only what it was told. It cannot tell a lost answer from a
/// failure before or after the effect, so all three stay unknown.
#[test]
fn each_behavior_with_and_without_a_key() {
    for honors_keys in [true, false] {
        for (behavior, effects, ended) in [
            (Behavior::Accept, 1, Outcome::Accepted),
            (Behavior::Refuse, 0, Outcome::ProviderRefused),
            (Behavior::LoseAnswer, 1, Outcome::Unknown),
            (Behavior::CrashBeforeEffect, 0, Outcome::Unknown),
            (Behavior::CrashAfterEffect, 1, Outcome::Unknown),
        ] {
            let case = format!("{behavior:?}, keys {honors_keys}");
            let (world, message) = (World::new(), Message::sample());
            let operation = world.admitted(&message);
            let mut provider = FakeProvider::new(behavior, honors_keys);
            let run = AssertUnwindSafe(|| world.dispatch(&operation, &mut provider, |_| {}));
            let first = catch_unwind(run);
            let crashes = [Behavior::CrashBeforeEffect, Behavior::CrashAfterEffect];
            match first {
                Ok(outcome) => assert_eq!(outcome.unwrap(), ended, "{case}"),
                Err(_) => assert!(crashes.contains(&behavior), "{case}"),
            }
            // The next provider would accept. It is not asked.
            provider.behavior = Behavior::Accept;
            for _restart in 0..2 {
                let again = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
                assert_eq!(again.unwrap(), ended, "{case}");
            }
            let sent = Digests::of(&message.parcel());
            assert_eq!(provider.calls.len(), 1, "{case}");
            assert_eq!(provider.calls[0].1, sent, "{case}");
            assert_eq!(provider.effects, vec![sent; effects], "{case}");
            assert_eq!(world.recorded(), (1, 1, vec![1]), "{case}");
        }
    }
}

/// An outbox that was restored from before the claim has forgotten it. This is outside the
/// contract, and only a provider that honors the key keeps it to one effect.
#[test]
fn a_restored_outbox_sends_twice() {
    for (honors_keys, effects) in [(true, 1), (false, 2)] {
        let (world, message) = (World::new(), Message::sample());
        let operation = world.admitted(&message);
        let mut provider = FakeProvider::new(Behavior::Accept, honors_keys);
        for _copy in 0..2 {
            let outcome = world.dispatch(&operation, &mut provider, |_| {});
            assert_eq!(outcome.unwrap(), Outcome::Accepted);
            for forgotten in ["claim", "outcome"] {
                fs::remove_file(world.intent_dir(&operation).join(forgotten)).unwrap();
            }
        }
        assert_eq!(provider.calls.len(), 2);
        assert_eq!(provider.calls[0], provider.calls[1]);
        assert_eq!(provider.effects.len(), effects, "keys {honors_keys}");
        assert_eq!(world.recorded(), (1, 1, vec![1]));

        // The key belongs to one intent, so a second draft has another.
        let mut second = message;
        second.fields.identity = "send-again".to_string();
        let operation = world.admitted(&second);
        world.dispatch(&operation, &mut provider, |_| {}).unwrap();
        assert_ne!(provider.calls[2].0, provider.calls[0].0);
        assert_eq!(provider.effects.len(), effects + 1);
    }
}

/// Every outcome that is kept reads back as itself, and nothing else reads as an outcome.
#[test]
fn a_stored_outcome_reads_back() {
    let causes = [
        (Cause::Refused(RefusalCode::RevokedMandate), "refused 9"),
        (
            Cause::Policy(PolicyCause::NoApplicableRule),
            "policy no-applicable-rule",
        ),
        (
            Cause::Policy(PolicyCause::UntrustedOwnerRoot),
            "policy untrusted-owner-root",
        ),
        (
            Cause::Policy(PolicyCause::UnmetEvidence),
            "policy unmet-evidence",
        ),
        (
            Cause::Policy(PolicyCause::EvidenceBinding),
            "policy evidence-binding",
        ),
        (Cause::PolicyUnreadable, "policy-unreadable"),
        (Cause::RevocationsUnreadable, "revocations-unreadable"),
        (Cause::CheckFailed, "check-failed"),
        (Cause::Changed(Changed::Draft), "changed draft"),
        (Cause::Changed(Changed::Approval), "changed approval"),
        (Cause::Changed(Changed::Payload), "changed payload"),
        (Cause::Changed(Changed::Attachment), "changed attachment"),
        (Cause::Changed(Changed::Unreadable), "changed unreadable"),
    ];
    let mut kept = vec![
        (Closed::Accepted, "accepted\n".to_string()),
        (Closed::ProviderRefused, "provider-refused\n".to_string()),
    ];
    kept.extend(causes.map(|(cause, words)| {
        let line = format!("not-handed-off {words}\n");
        (Closed::NotHandedOff(cause), line)
    }));
    for (closed, line) in kept {
        assert_eq!(closed.line(), line);
        assert_eq!(Closed::read(&line), Some(closed), "{line}");
        for other in [line.trim_end(), &format!("{line}\n"), &format!(" {line}")] {
            assert_eq!(Closed::read(other), None, "{other:?}");
        }
    }
    for other in [
        "",
        "\n",
        "sent\n",
        "Accepted\n",
        "accepted 1\n",
        "not-handed-off\n",
        "not-handed-off unknown\n",
        "not-handed-off refused 0\n",
        "not-handed-off refused 09\n",
        "not-handed-off refused 300\n",
        "not-handed-off refused x\n",
        "not-handed-off policy x\n",
        "not-handed-off changed x\n",
        "not-handed-off changed draft x\n",
        "not-handed-off x draft\n",
    ] {
        assert_eq!(Closed::read(other), None, "{other:?}");
    }
}

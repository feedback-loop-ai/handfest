//! A send that is revoked, expired or no longer admitted is not handed off, up to the last check.

use std::sync::mpsc;
use std::thread;

use handfest_anchors::{verify_revocation, SignedRevocation};
use handfest_core::ast::ActorDecl;
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::RevocationSnapshot;
use handfest_core::operation::OperationId;
use handfest_core::receipt::RefusalCode;
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_ledger::SqliteLedger;

use crate::draft_cases::Message;
use crate::fake_provider::FakeProvider;
use crate::host::Step;
use crate::outcome::{AdmitError, Cause, HostFailure, Outcome, PolicyCause, Refusal};
use crate::world::{approve, key, policy_bytes, World, AGENT, END, SENDER, START, STRANGER};

#[derive(Debug, Clone, Copy)]
enum Revoked {
    Mandate,
    SenderKey,
    AgentKey,
}

/// The genuine revocation of a part of the sample's approval, in force since [`START`].
fn revocation(revoked: Revoked) -> SignedRevocation {
    let approval = approve(&Message::sample().parcel());
    let approval = parse_mandate(&approval.canonical_words).unwrap();
    let (seed, by): (_, &ActorDecl) = match revoked {
        Revoked::Mandate | Revoked::SenderKey => (SENDER, approval.from()),
        Revoked::AgentKey => (AGENT, approval.to()),
    };
    let target = match revoked {
        Revoked::Mandate => RevocationTarget::Mandate(approval.mandate_id()),
        Revoked::SenderKey | Revoked::AgentKey => RevocationTarget::Key(by.key().clone()),
    };
    let ast = RevocationAst::new(by.clone(), target, START, None).unwrap();
    let words = render_canonical_revocation(&ast);
    let signed = key(seed).sign_revocation(&words, "local-ed25519", START, END);
    signed.unwrap()
}

/// How the send loses its ground.
#[derive(Debug, Clone, Copy)]
enum Withdrawal {
    /// Recorded in the ledger by another handle.
    Stored(Revoked),
    /// Known to the host's own source.
    Extra(Revoked),
    Expiry,
    Policy,
}

const WITHDRAWALS: [Withdrawal; 8] = [
    Withdrawal::Stored(Revoked::Mandate),
    Withdrawal::Stored(Revoked::SenderKey),
    Withdrawal::Stored(Revoked::AgentKey),
    Withdrawal::Extra(Revoked::Mandate),
    Withdrawal::Extra(Revoked::SenderKey),
    Withdrawal::Extra(Revoked::AgentKey),
    Withdrawal::Expiry,
    Withdrawal::Policy,
];

impl Withdrawal {
    fn happen(self, world: &World) {
        match self {
            Self::Stored(revoked) => {
                let signed = revocation(revoked);
                let verified = verify_revocation(&signed).unwrap();
                let mut ledger = world.ledger();
                let recorded = ledger.record_revocation(&verified, &signed.signature_hex);
                recorded.unwrap();
            }
            Self::Extra(revoked) => {
                let mut known = RevocationSnapshot::new();
                let verified = verify_revocation(&revocation(revoked)).unwrap();
                known.insert(verified).unwrap();
                *world.trust.revocations.borrow_mut() = Some(known);
            }
            Self::Expiry => world.time.0.set(END),
            Self::Policy => {
                *world.trust.policy.borrow_mut() = Some(policy_bytes(STRANGER, "[]"));
            }
        }
    }

    /// The code of the recorded denial, and the cause after the claim.
    fn refusals(self) -> (RefusalCode, Cause) {
        let code = match self {
            Self::Stored(Revoked::Mandate) | Self::Extra(Revoked::Mandate) => {
                RefusalCode::RevokedMandate
            }
            Self::Stored(_) | Self::Extra(_) => RefusalCode::RevokedKey,
            Self::Expiry => RefusalCode::InvalidProof,
            Self::Policy => {
                let cause = Cause::Policy(PolicyCause::UntrustedOwnerRoot);
                return (RefusalCode::TrustPolicy, cause);
            }
        };
        (code, Cause::Refused(code))
    }
}

/// Dispatches a kept intent, during which `happen` runs at `at`.
fn dispatched(at: Step, happen: impl Fn(&World)) -> (World, OperationId, FakeProvider, Outcome) {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let ended = world.dispatch(&operation, &mut provider, |step| {
        if step == at {
            happen(&world);
        }
    });
    (world, operation, provider, ended.unwrap())
}

#[test]
fn each_withdrawal_at_each_point() {
    for withdrawal in WITHDRAWALS {
        let (code, cause) = withdrawal.refusals();
        let points = [
            (Step::IntentDurable, Outcome::Denied(code), vec![]),
            (Step::Authorized, Outcome::NotHandedOff(cause), vec![1]),
            (Step::Claimed, Outcome::NotHandedOff(cause), vec![1]),
        ];
        for (point, expected, charges) in points {
            let case = format!("{withdrawal:?} at {point:?}");
            let (world, operation, mut provider, ended) =
                dispatched(point, |world| withdrawal.happen(world));
            assert_eq!(ended, expected, "{case}");
            let again = world.dispatch(&operation, &mut provider, |step| {
                assert_eq!(step, Step::IntentDurable, "{case}");
            });
            assert_eq!(again.unwrap(), expected, "{case}");
            assert_eq!(provider.calls, [], "{case}");
            assert_eq!(world.recorded(), (1, 1, charges), "{case}");
            let claimed = world.intent_dir(&operation).join("claim").exists();
            assert_eq!(claimed, point != Step::IntentDurable, "{case}");
        }
    }
}

/// The window that the guide states: nothing in Handfest stops what the last check allowed.
#[test]
fn after_the_check_it_is_too_late() {
    let late = Withdrawal::Stored(Revoked::Mandate);
    let (world, _, provider, ended) = dispatched(Step::Checked, |world| late.happen(world));
    assert_eq!(ended, Outcome::Accepted);
    assert_eq!(provider.effects.len(), 1);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

/// Another handle holds a read snapshot from the claim until the check has failed, so the check
/// waits for the ledger's own five seconds and gives no answer.
#[test]
fn a_check_that_fails_sends_nothing() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let file = world.ledger_file();
    let (held, holds) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (claimed, claim) = mpsc::channel::<()>();
    let ended = thread::scope(|scope| {
        scope.spawn(move || {
            claim.recv().unwrap();
            let ledger = SqliteLedger::open_read_only(file).unwrap();
            let read = ledger.with_read_snapshot(|_| {
                held.send(()).unwrap();
                // It ends when the dispatch has ended, or when the case has failed.
                let _ = released.recv();
                Ok(())
            });
            read.unwrap();
        });
        let ended = world.dispatch(&operation, &mut provider, |step| {
            if step == Step::Claimed {
                claimed.send(()).unwrap();
                holds.recv().unwrap();
            }
        });
        // Without a claim the other handle stops waiting too, and the case fails.
        drop((claimed, release));
        ended
    });
    assert_eq!(ended.unwrap(), Outcome::NotHandedOff(Cause::CheckFailed));
    let again = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
    assert_eq!(again.unwrap(), Outcome::NotHandedOff(Cause::CheckFailed));
    assert_eq!(provider.calls, []);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

type Happening = Box<dyn Fn(&World)>;

/// Neither a policy nor a revocation that cannot be read is taken as none.
#[test]
fn an_unreadable_source_sends_nothing() {
    let several = r#"{"schema": "handfest.trust-policy/v1", "tenancy": "multi", "rules": [{"tenant": "acme", "resource_kind": "mailbox", "resource_pattern": "*", "actions": ["mail.send"], "owners": ["OWNER"], "require": []}]}"#;
    let several = several.replace("OWNER", &key(SENDER).key_id().to_string());
    let policy = |bytes: Option<Vec<u8>>| -> Happening {
        Box::new(move |world| (*world.trust.policy.borrow_mut()).clone_from(&bytes))
    };
    let no_revocations = |world: &World| *world.trust.revocations.borrow_mut() = None;
    let sources: [(&str, Happening, bool); 4] = [
        ("no policy", policy(None), true),
        ("no JSON", policy(Some(b"{}".to_vec())), true),
        ("several tenants", policy(Some(several.into_bytes())), true),
        ("no revocations", Box::new(no_revocations), false),
    ];
    for (case, fail, of_policy) in sources {
        let (world, mut provider) = (World::new(), FakeProvider::accepting());
        let message = Message::sample();
        if of_policy {
            fail(&world);
            let before = world.state();
            let refused = world.admit(&message, &approve(&message.parcel()));
            let unreadable = matches!(refused, Err(AdmitError::Refused(Refusal::PolicyUnreadable)));
            assert!(unreadable, "{case}: {refused:?}");
            assert!(world.state() == before, "{case}");
            *world.trust.policy.borrow_mut() = Some(policy_bytes(SENDER, "[]"));
        }
        let operation = world.admitted(&message);
        fail(&world);
        let failed = world.dispatch(&operation, &mut provider, |step| {
            assert_eq!(step, Step::IntentDurable, "{case}");
        });
        let named = match &failed {
            Err(HostFailure::Policy) => of_policy,
            Err(HostFailure::Revocations) => !of_policy,
            _ => false,
        };
        assert!(named, "{case}: {failed:?}");
        assert_eq!(world.recorded(), (0, 0, vec![]), "{case}");
        assert!(!world.intent_dir(&operation).join("claim").exists());

        let (world, _, after, ended) = dispatched(Step::Claimed, &fail);
        let cause = if of_policy {
            Cause::PolicyUnreadable
        } else {
            Cause::RevocationsUnreadable
        };
        assert_eq!(ended, Outcome::NotHandedOff(cause), "{case}");
        assert_eq!(world.recorded(), (1, 1, vec![1]), "{case}");
        assert_eq!((provider.calls, after.calls), (vec![], vec![]), "{case}");
    }
}

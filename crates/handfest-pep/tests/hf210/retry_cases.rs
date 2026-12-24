//! One intent, one decision, one charge and at most one handoff, however often a host stops and
//! however many attempts run.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Barrier;
use std::thread;

use handfest_core::gate::RevocationSnapshot;
use handfest_core::operation::{CommitmentKey, OperationId, Payload};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::select::CandidateSet;
use handfest_pep::{
    authorize_operation, verify_mandate_chain, Authorization, FixedClock, OperationCall,
    OperationError,
};

use crate::approval::question;
use crate::draft_cases::Message;
use crate::fake_provider::{Digests, FakeProvider};
use crate::host::Step;
use crate::outcome::{AdmitError, HostFailure, Outcome, Refusal};
use crate::world::{
    approve, key, parties, policy, text_for, World, AGENT, END, NOW, SENDER, START,
};

/// The names of what stands in the outbox.
fn kept_in(world: &World) -> Vec<String> {
    let entries = fs::read_dir(world.outbox_dir()).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn two_admissions_one_intent() {
    let world = World::new();
    let (root, start) = (&world.root, &Barrier::new(2));
    let admitted = thread::scope(|scope| {
        let attempts = [0, 1].map(|_| {
            scope.spawn(move || {
                let (host, message) = (World::at(root), Message::sample());
                start.wait();
                host.admitted(&message)
            })
        });
        attempts.map(|attempt| attempt.join().unwrap())
    });
    assert!(admitted[0] == admitted[1]);
    assert_eq!(kept_in(&world).len(), 1);
    let kept = world.outbox().load(&admitted[0]).unwrap().unwrap();
    let parcel = Message::sample().parcel();
    assert_eq!(kept.canonical, parcel.canonical());
    assert_eq!(kept.contents, parcel.contents());
}

/// The publication itself keeps the first intent. Admission looks for one first, so only a direct
/// call shows it.
#[test]
fn a_second_publication_changes_nothing() {
    let (world, parcel) = (World::new(), Message::sample().parcel());
    let first = approve(&parcel);
    let later = key(SENDER).sign_mandate(&text_for(&parcel), "local-ed25519", START, END + 1);
    let publish = |approval| {
        let outbox = world.outbox();
        outbox
            .publish(&parcel, approval, &world.key_file())
            .unwrap()
    };
    assert!(publish(&first));
    let before = world.state();
    assert!(!publish(&later.unwrap()));
    assert!(world.state() == before);
    let kept = world.outbox().load(parcel.draft().operation()).unwrap();
    assert_eq!(kept.unwrap().approval.valid_until, END);
}

/// Only an intent in the way means that another attempt was first. Anything else there is a fault.
#[test]
fn a_file_in_the_way_of_an_intent_is_a_fault() {
    let (world, parcel) = (World::new(), Message::sample().parcel());
    let intent = world.intent_dir(parcel.draft().operation());
    fs::write(&intent, "in the way").unwrap();
    let outbox = world.outbox();
    let published = outbox.publish(&parcel, &approve(&parcel), &world.key_file());
    assert!(published.is_err(), "{published:?}");
    assert_eq!(fs::read(&intent).unwrap(), b"in the way");
    assert_eq!(kept_in(&world).len(), 1);
}

/// A dead host leaves its unfinished directory behind.
#[test]
fn an_unfinished_directory_is_no_intent() {
    let (world, message) = (World::new(), Message::sample());
    let left = world.outbox_dir().join(".left");
    fs::create_dir(&left).unwrap();
    fs::write(left.join("draft"), message.parcel().canonical()).unwrap();
    let operation = message.parcel().draft().operation().clone();
    assert!(world.outbox().load(&operation).unwrap().is_none());
    assert!(world.admitted(&message) == operation);
    assert!(world.outbox().load(&operation).unwrap().is_some());
}

/// A fault of the outbox says nothing about the draft, so it is no refusal.
#[test]
fn an_unusable_outbox_is_a_store_failure() {
    let (world, message) = (World::new(), Message::sample());
    let approval = approve(&message.parcel());
    let dir = world.outbox_dir();
    let failed = || {
        let answer = world.admit(&message, &approval);
        assert!(
            matches!(answer, Err(AdmitError::Failed(HostFailure::Store))),
            "{answer:?}"
        );
    };
    fs::remove_dir(&dir).unwrap();
    fs::write(&dir, NOW.to_string()).unwrap();
    failed();
    let operation = message.parcel().draft().operation().clone();
    assert!(
        world.outbox().load(&operation).is_err(),
        "not an absent intent"
    );
    // A host whose outbox is gone does not go on with a new one.
    fs::remove_file(&dir).unwrap();
    failed();
    assert!(!dir.exists());
    // An intent that cannot be read whole is not an absent one.
    world.outbox().create().unwrap();
    let intent = world.admitted(&message);
    let name = kept_in(&world).pop().unwrap();
    fs::remove_file(dir.join(name).join("approval.json")).unwrap();
    failed();
    assert!(world.outbox().load(&intent).is_err());
}

#[test]
fn other_content_under_a_used_identity() {
    let (world, first) = (World::new(), Message::sample());
    world.admitted(&first);
    let mut second = first;
    second.fields.body.push_str("One more line.\n");
    let before = world.state();
    let refused = world.admit(&second, &approve(&second.parcel()));
    assert!(
        matches!(refused, Err(AdmitError::Refused(Refusal::OtherDraft))),
        "{refused:?}"
    );
    assert!(world.state() == before);
}

const STEPS: [Step; 7] = [
    Step::IntentDurable,
    Step::Authorized,
    Step::Claimed,
    Step::Checked,
    Step::Compared,
    Step::HandedOff,
    Step::Recorded,
];

/// Starts a host twice after one that ended at `last`, and requires one charge, at most one call and
/// that a claimed intent is only reported. `called` says how often the ended host called.
fn restart_after(last: Step, world: &World, operation: &OperationId, called: usize) {
    let mut provider = FakeProvider::accepting();
    let (ended, calls) = match last {
        Step::IntentDurable | Step::Authorized => (Outcome::Accepted, 1),
        Step::Claimed | Step::Checked | Step::Compared | Step::HandedOff => (Outcome::Unknown, 0),
        Step::Recorded => (Outcome::Accepted, 0),
    };
    let claimed = calls == 0;
    if claimed {
        // Nothing of this is read for a claimed intent.
        *world.trust.policy.borrow_mut() = None;
        *world.trust.revocations.borrow_mut() = None;
        fs::remove_file(world.key_file()).unwrap();
    }
    for restart in 0..2 {
        let outcome = world.dispatch(operation, &mut provider, |step| {
            assert!(!claimed && restart == 0, "{step:?} after {last:?}");
        });
        assert_eq!(outcome.unwrap(), ended, "{last:?}");
        assert_eq!(provider.calls.len(), calls, "{last:?}");
        assert_eq!(world.recorded(), (1, 1, vec![1]), "{last:?}");
    }
    assert!(called + calls <= 1, "{last:?}");
    assert_eq!(kept_in(world).len(), 1);
}

#[test]
fn a_stop_after_each_step() {
    for last in STEPS {
        let (world, mut provider) = (World::new(), FakeProvider::accepting());
        let operation = world.admitted(&Message::sample());
        world.stop_after(&operation, &mut provider, last);
        let called = usize::from(matches!(last, Step::HandedOff | Step::Recorded));
        assert_eq!(provider.calls.len(), called, "{last:?}");
        restart_after(last, &world, &operation, called);
    }
}

const CHILD_ROOT: &str = "HF210_HOST";
const CHILD_LAST: &str = "HF210_LAST_STEP";

/// Runs in a process of its own, which dies right after the step that its environment names.
#[test]
fn hf210_host_child() {
    let Some(root) = std::env::var_os(CHILD_ROOT) else {
        return;
    };
    let last = std::env::var(CHILD_LAST).unwrap();
    let world = World::at(&PathBuf::from(root));
    let operation = world.admitted(&Message::sample());
    let ended = world.dispatch(&operation, &mut FakeProvider::accepting(), |step| {
        if format!("{step:?}") == last {
            std::process::abort();
        }
    });
    panic!("the host outlived {last}: {ended:?}");
}

/// A process that dies unwinds nothing and closes no file.
#[test]
fn a_dead_process_after_each_step() {
    for last in STEPS {
        let world = World::new();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "retry_cases::hf210_host_child", "--nocapture"])
            .env(CHILD_ROOT, &world.root)
            .env(CHILD_LAST, format!("{last:?}"))
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.signal(), Some(6), "{last:?}: {printed}");
        let operation = Message::sample().parcel().draft().operation().clone();
        // Its provider is gone with it. It was called exactly where the step says so.
        let called = usize::from(matches!(last, Step::HandedOff | Step::Recorded));
        restart_after(last, &world, &operation, called);
    }
}

/// Dispatches on a ledger handle of its own, and waits with the permit for the other attempt.
fn attempt(root: &Path, operation: &OperationId, permitted: &Barrier) -> (Outcome, usize) {
    let mut provider = FakeProvider::accepting();
    let mut met = false;
    let ended = World::at(root).dispatch(operation, &mut provider, |step| {
        if step == Step::Authorized {
            met = true;
            permitted.wait();
        }
    });
    // An attempt that ends earlier fails here and does not leave the other one waiting.
    if !met {
        permitted.wait();
    }
    (ended.unwrap(), provider.calls.len())
}

/// Both hold the recorded permit when they try to claim.
#[test]
fn two_attempts_one_call() {
    let world = World::new();
    let operation = &world.admitted(&Message::sample());
    let (root, permitted) = (&world.root, &Barrier::new(2));
    let attempts = thread::scope(|scope| {
        let attempts = [0, 1].map(|_| scope.spawn(|| attempt(root, operation, permitted)));
        attempts.map(|attempt| attempt.join().unwrap())
    });
    for (ended, calls) in attempts {
        // The other attempt sees the claim, and the answer only if it is already there.
        let known = ended == Outcome::Accepted || (calls, ended) == (0, Outcome::Unknown);
        assert!(known, "{ended:?} after {calls} calls");
    }
    assert_eq!(attempts[0].1 + attempts[1].1, 1);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

#[test]
fn intent_is_durable_before_the_first_call() {
    let (world, message) = (World::new(), Message::sample());
    let operation = world.admitted(&message);
    let mut seen = false;
    let sent = world.dispatch(&operation, &mut FakeProvider::accepting(), |step| {
        if step == Step::IntentDurable {
            let kept = world.outbox().load(&operation).unwrap().unwrap();
            assert_eq!(kept.canonical, message.parcel().canonical());
            assert_eq!(kept.contents, message.contents);
            assert_eq!(kept.approval.canonical_words, text_for(&message.parcel()));
            assert_eq!(kept.key_file, world.key_file());
            assert_eq!(world.recorded(), (0, 0, vec![]));
            seen = true;
        }
    });
    assert_eq!(sent.unwrap(), Outcome::Accepted);
    assert!(seen);
}

#[test]
fn a_dispatch_without_an_intent_is_named() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = OperationId::parse("send-nothing").unwrap();
    let ended = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
    assert!(matches!(ended, Err(HostFailure::NoIntent)), "{ended:?}");
    assert_eq!(provider.calls, []);
    assert_eq!(world.recorded(), (0, 0, vec![]));
}

#[test]
fn a_claim_that_cannot_be_made_sends_nothing() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let ended = world.dispatch(&operation, &mut provider, |step| {
        assert!(step != Step::Claimed);
        if step == Step::Authorized {
            fs::remove_dir_all(world.intent_dir(&operation)).unwrap();
        }
    });
    assert!(matches!(ended, Err(HostFailure::Store)), "{ended:?}");
    assert_eq!(provider.calls, []);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

/// Makes the syncs of `dir` fail with mode 0300. This has no effect for a superuser.
fn set_mode(dir: &Path, mode: u32) {
    fs::set_permissions(dir, Permissions::from_mode(mode)).unwrap();
}

/// A directory that can be changed and not read cannot be synced. The intent is published there and
/// is not durable, so nothing is recorded or sent, by the first attempt or by a later one.
#[test]
fn an_intent_that_is_not_durable_is_not_sent() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let message = Message::sample();
    let parcel = message.parcel();
    let operation = parcel.draft().operation();
    set_mode(&world.outbox_dir(), 0o300);
    // The first call publishes it, and the second finds it.
    let admitted = [(); 2].map(|()| world.admit(&message, &approve(&parcel)));
    let ended = world.dispatch(operation, &mut provider, |step| panic!("{step:?}"));
    set_mode(&world.outbox_dir(), 0o700);
    for admitted in admitted {
        assert!(
            matches!(admitted, Err(AdmitError::Failed(HostFailure::Store))),
            "{admitted:?}"
        );
    }
    assert!(matches!(ended, Err(HostFailure::Store)), "{ended:?}");
    assert!(world.outbox().load(operation).unwrap().is_some());
    assert_eq!(provider.calls, []);
    assert_eq!(world.recorded(), (0, 0, vec![]));

    let ended = world.dispatch(operation, &mut provider, |_| {});
    assert_eq!(ended.unwrap(), Outcome::Accepted);
    assert_eq!(provider.calls.len(), 1);
}

/// A claim that is not durable sends nothing. While the outbox keeps it, no later attempt sends
/// either.
#[test]
fn a_claim_that_is_not_durable_is_not_sent() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let intent = world.intent_dir(&operation);
    let ended = world.dispatch(&operation, &mut provider, |step| {
        assert!(step != Step::Claimed);
        if step == Step::Authorized {
            set_mode(&intent, 0o300);
        }
    });
    set_mode(&intent, 0o700);
    assert!(matches!(ended, Err(HostFailure::Store)), "{ended:?}");
    let again = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
    assert_eq!(again.unwrap(), Outcome::Unknown);
    assert_eq!(provider.calls, []);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

/// While the attempt with the claim has no answer yet, every other one is told that it is unknown.
#[test]
fn an_attempt_beside_a_claimed_one_is_told_unknown() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let mut beside = None;
    let ended = world.dispatch(&operation, &mut provider, |step| {
        if step == Step::Claimed {
            let mut other = FakeProvider::accepting();
            let ended = world.dispatch(&operation, &mut other, |step| panic!("{step:?}"));
            beside = Some((ended.unwrap(), other.calls.len()));
        }
    });
    assert_eq!(beside, Some((Outcome::Unknown, 0)));
    assert_eq!(ended.unwrap(), Outcome::Accepted);
}

/// An attempt that holds the permit loses the claim to one that then dies without an answer.
#[test]
fn an_attempt_that_loses_the_claim_is_told_unknown() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let ended = world.dispatch(&operation, &mut provider, |step| {
        assert!(step != Step::Claimed);
        if step == Step::Authorized {
            world.stop_after(&operation, &mut FakeProvider::accepting(), Step::Claimed);
        }
    });
    assert_eq!(ended.unwrap(), Outcome::Unknown);
    assert_eq!(provider.calls, []);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

/// An attempt that holds the permit loses the claim to one that finishes. It reports what that one
/// recorded.
#[test]
fn an_attempt_that_loses_the_claim_reads_the_recorded_outcome() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let mut winner = FakeProvider::accepting();
    let ended = world.dispatch(&operation, &mut provider, |step| {
        assert!(step != Step::Claimed);
        if step == Step::Authorized {
            let first = world.dispatch(&operation, &mut winner, |_| {});
            assert_eq!(first.unwrap(), Outcome::Accepted);
        }
    });
    assert_eq!(ended.unwrap(), Outcome::Accepted);
    assert_eq!((provider.calls.len(), winner.calls.len()), (0, 1));
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

/// The outcome is in place and its directory was not synced. The caller is told so, and a later
/// attempt reads the true answer.
#[test]
fn an_outcome_that_is_not_durable_is_reported() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let intent = world.intent_dir(&operation);
    let ended = world.dispatch(&operation, &mut provider, |step| {
        assert!(step != Step::Recorded);
        if step == Step::HandedOff {
            set_mode(&intent, 0o300);
        }
    });
    set_mode(&intent, 0o700);
    assert!(matches!(ended, Err(HostFailure::NotRecorded)), "{ended:?}");
    let again = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
    assert_eq!(again.unwrap(), Outcome::Accepted);
    assert_eq!(provider.calls.len(), 1);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

/// The provider answered and the host cannot keep it. It says so, and never sends again.
#[test]
fn an_unwritable_outcome_is_not_sent_again() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    let ended = world.dispatch(&operation, &mut provider, |step| {
        assert!(step != Step::Recorded);
        if step == Step::HandedOff {
            fs::create_dir(world.intent_dir(&operation).join("outcome")).unwrap();
        }
    });
    assert!(matches!(ended, Err(HostFailure::NotRecorded)), "{ended:?}");
    let again = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
    assert_eq!(again.unwrap(), Outcome::Unknown);
    assert_eq!(provider.calls.len(), 1);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

/// A key that is cut, padded or replaced would turn every later retry into a conflict.
#[test]
fn an_unusable_key_file_records_nothing() {
    let (world, message) = (World::new(), Message::sample());
    let mut provider = FakeProvider::accepting();
    let operation = world.admitted(&message);
    let file = world.key_file();
    let good = fs::read(&file).unwrap();
    let mut fails = |case: &str| {
        let ended = world.dispatch(&operation, &mut provider, |step| {
            assert_eq!(step, Step::IntentDurable);
        });
        assert!(matches!(ended, Err(HostFailure::Key)), "{case}: {ended:?}");
        assert_eq!(provider.calls, [], "{case}");
        assert_eq!(world.recorded(), (0, 0, vec![]), "{case}");
        assert!(!world.intent_dir(&operation).join("claim").exists());
    };
    fs::remove_file(&file).unwrap();
    fails("missing");
    fs::create_dir(&file).unwrap();
    fails("a directory");
    fs::remove_dir(&file).unwrap();
    fs::write(&file, &good[..31]).unwrap();
    fails("31 bytes");
    fs::write(&file, [&good[..], &[0xc7]].concat()).unwrap();
    fails("33 bytes");

    fs::write(&file, &good).unwrap();
    let sent = world.dispatch(&operation, &mut provider, |_| {});
    assert_eq!(sent.unwrap(), Outcome::Accepted);
    assert_eq!(provider.effects, [Digests::of(&message.parcel())]);
}

/// The intent names the key file, so a host that is configured with another one since still finds
/// its decision. Another key under the kept name finds none.
#[test]
fn a_retry_uses_the_key_file_of_the_intent() {
    let (world, mut provider) = (World::new(), FakeProvider::accepting());
    let operation = world.admitted(&Message::sample());
    world.stop_after(&operation, &mut provider, Step::Authorized);
    let good = fs::read(world.key_file()).unwrap();
    fs::write(world.key_file(), [0x11; 32]).unwrap();
    let ended = world.dispatch(&operation, &mut provider, |_| {});
    let conflict = HostFailure::Undecided(OperationError::Conflict);
    assert_eq!(ended.unwrap_err().to_string(), conflict.to_string());
    assert!(!world.intent_dir(&operation).join("claim").exists());

    fs::write(world.key_file(), good).unwrap();
    let mut host = world.host();
    host.key_file = world.root.join("other.key");
    fs::write(&host.key_file, [0x11; 32]).unwrap();
    let ended = host.dispatch(&operation, &mut provider, |_| {});
    assert_eq!(ended.unwrap(), Outcome::Accepted);
    assert_eq!(world.recorded(), (1, 1, vec![1]));
}

/// The host refuses a second identity before it asks. If one asked all the same, the one call of
/// the approval is used up.
#[test]
fn a_second_identity_is_denied_and_uncharged() {
    let (world, message) = (World::new(), Message::sample());
    let operation = world.admitted(&message);
    let sent = world.dispatch(&operation, &mut FakeProvider::accepting(), |_| {});
    assert_eq!(sent.unwrap(), Outcome::Accepted);

    let parcel = message.parcel();
    let chain = verify_mandate_chain(&[approve(&parcel)]).unwrap();
    let asked = question(&parties(), &message.fields.from, parcel.digest());
    let call = OperationCall {
        operation: &OperationId::parse("send-again").unwrap(),
        key: &CommitmentKey::new([0xc7; 32]),
        payload: Payload::Digest(parcel.digest()),
        candidates: &CandidateSet::new(key(AGENT).key_id(), vec![chain]).unwrap(),
        request: &asked.request,
        facts: &asked.facts,
        extra_revocations: &RevocationSnapshot::new(),
        trust: Some(&policy(SENDER, "[]")),
    };
    let ruled = authorize_operation(&mut world.ledger(), call, &FixedClock::new(NOW)).unwrap();
    let Authorization::Denied(record) = ruled else {
        panic!("{ruled:?}");
    };
    let used_up = VerdictV2::Deny(RefusalCode::CallQuotaExhausted);
    assert_eq!(record.receipt().verdict(), used_up);
    assert_eq!(world.recorded(), (2, 2, vec![1]));
}

/// Both signatures give one mandate, so the ledger cannot tell them apart. The intent keeps the
/// first, and an expired send stays expired.
#[test]
fn a_later_signature_does_not_revive() {
    let (world, message) = (World::new(), Message::sample());
    let operation = world.admitted(&message);
    world.time.0.set(END);
    let text = text_for(&message.parcel());
    let later = key(SENDER).sign_mandate(&text, "local-ed25519", START, END + 1_000);
    assert!(world.admit(&message, &later.unwrap()).unwrap() == operation);

    let mut provider = FakeProvider::accepting();
    for _restart in 0..2 {
        let ended = world.dispatch(&operation, &mut provider, |_| {});
        assert_eq!(ended.unwrap(), Outcome::Denied(RefusalCode::InvalidProof));
    }
    assert_eq!(provider.calls, []);
    assert_eq!(world.recorded(), (1, 1, vec![]));
}

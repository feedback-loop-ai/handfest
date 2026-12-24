//! Data that is changed in the outbox while a send is under way never reaches the provider.

use std::fs;
use std::thread;

use handfest_core::operation::{OperationId, Payload};

use crate::approval::Parties;
use crate::codec::{encode, Parcel};
use crate::draft::{Draft, DraftRefusal};
use crate::draft_cases::{Message, EDITS};
use crate::fake_provider::{Digests, FakeProvider};
use crate::host::{checked, Expected, Step};
use crate::outcome::{Cause, Changed, HostFailure, Outcome, Refusal};
use crate::world::{parties, text_for, World};

/// Puts another draft and its contents in the place of the kept ones.
fn overwrite(world: &World, operation: &OperationId, message: &Message) {
    let intent = world.intent_dir(operation);
    let draft = Draft::new(message.fields.clone()).unwrap();
    fs::write(intent.join("draft"), encode(&draft)).unwrap();
    for at in 0..16 {
        let file = intent.join(format!("attachment-{at}"));
        match message.contents.get(at) {
            Some(content) => fs::write(file, content).unwrap(),
            None if file.exists() => fs::remove_file(file).unwrap(),
            None => {}
        }
    }
}

type Tamper = Box<dyn Fn(&World, &OperationId)>;

/// Every change of the kept data, with the refusal of a run that loads it and the cause of one that
/// only compares it.
fn changes() -> Vec<(&'static str, Tamper, Result<Refusal, ()>, Changed)> {
    let mut changes: Vec<(_, Tamper, _, _)> = Vec::new();
    for (item, edit) in EDITS {
        let mut edited = Message::sample();
        edit(&mut edited);
        let (loaded, compared) = if item == "identity" {
            (Refusal::IdentityMismatch, Changed::Draft)
        } else {
            (Refusal::NotThisApproval, Changed::Approval)
        };
        let tamper = move |world: &World, operation: &_| overwrite(world, operation, &edited);
        changes.push((item, Box::new(tamper), Ok(loaded), compared));
    }
    let file = |name: &'static str, bytes: Option<&'static [u8]>| -> Tamper {
        Box::new(move |world, operation| {
            let file = world.intent_dir(operation).join(name);
            match bytes {
                Some(bytes) => fs::write(file, bytes).unwrap(),
                None => fs::remove_file(file).unwrap(),
            }
        })
    };
    let refused = |cause| Ok(Refusal::Draft(cause));
    changes.extend([
        (
            "content alone",
            file("attachment-0", Some(b"a,b\n9,9\n")),
            refused(DraftRefusal::Content(0)),
            Changed::Attachment,
        ),
        (
            "content removed",
            file("attachment-1", None),
            refused(DraftRefusal::ContentCount),
            Changed::Attachment,
        ),
        (
            "content added",
            file("attachment-2", Some(b"")),
            refused(DraftRefusal::ContentCount),
            Changed::Attachment,
        ),
        (
            "no draft",
            file("draft", Some(b"Dear example")),
            refused(DraftRefusal::Encoding),
            Changed::Draft,
        ),
        (
            "draft removed",
            file("draft", None),
            Err(()),
            Changed::Unreadable,
        ),
    ]);
    changes
}

/// Changed after the approval and before the first run, the item is refused and nothing is charged.
fn changed_before_the_first_run() {
    for (item, tamper, loaded, _) in changes() {
        let (world, mut provider) = (World::new(), FakeProvider::accepting());
        let operation = world.admitted(&Message::sample());
        tamper(&world, &operation);
        for _restart in 0..2 {
            let ended = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
            match (ended, loaded) {
                (Ok(ended), Ok(cause)) => assert_eq!(ended, Outcome::Refused(cause), "{item}"),
                (Err(HostFailure::Store), Err(())) => {}
                (ended, _) => panic!("{item}: {ended:?}"),
            }
        }
        assert_eq!(world.recorded(), (0, 0, vec![]), "{item}");
        assert!(!world.intent_dir(&operation).join("claim").exists());
        assert_eq!(provider.calls, [], "{item}");
    }
}

/// Changed in a run that has loaded it, the item closes the intent as not handed off.
fn changed_at(stage: Step) {
    for (item, tamper, _, compared) in changes() {
        let (world, mut provider) = (World::new(), FakeProvider::accepting());
        let operation = world.admitted(&Message::sample());
        let ended = world.dispatch(&operation, &mut provider, |step| {
            if step == stage {
                tamper(&world, &operation);
            }
        });
        let closed = Outcome::NotHandedOff(Cause::Changed(compared));
        assert_eq!(ended.unwrap(), closed, "{item} at {stage:?}");
        let again = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
        assert_eq!(again.unwrap(), closed, "{item} at {stage:?}");
        assert_eq!(world.recorded(), (1, 1, vec![1]), "{item} at {stage:?}");
        assert_eq!(provider.calls, [], "{item} at {stage:?}");
    }
}

/// Every item at every stage before the comparison. The stages do not share anything.
#[test]
fn no_stage_lets_a_changed_item_through() {
    thread::scope(|scope| {
        scope.spawn(changed_before_the_first_run);
        for stage in [Step::Authorized, Step::Claimed, Step::Checked] {
            scope.spawn(move || changed_at(stage));
        }
    });
}

/// One change of each kind that a run can load.
const KINDS: [&str; 4] = ["identity", "bcc removed", "content alone", "no draft"];

/// The permit and the charge of an earlier run stand, and the changed draft is still refused before
/// anything is claimed.
#[test]
fn a_change_between_two_runs_keeps_the_earlier_charge() {
    for (item, tamper, loaded, _) in changes() {
        if !KINDS.contains(&item) {
            continue;
        }
        let (world, mut provider) = (World::new(), FakeProvider::accepting());
        let operation = world.admitted(&Message::sample());
        world.stop_after(&operation, &mut provider, Step::Authorized);
        assert_eq!(world.recorded(), (1, 1, vec![1]), "{item}");
        tamper(&world, &operation);
        let ended = world.dispatch(&operation, &mut provider, |step| panic!("{step:?}"));
        assert_eq!(ended.unwrap(), Outcome::Refused(loaded.unwrap()), "{item}");
        assert_eq!(world.recorded(), (1, 1, vec![1]), "{item}");
        assert!(!world.intent_dir(&operation).join("claim").exists());
        assert_eq!(provider.calls, [], "{item}");
    }
}

/// The compared bytes are the ones that are handed over. The outbox is not read again.
#[test]
fn a_change_after_the_comparison_is_not_read() {
    let message = Message::sample();
    for (item, tamper, _, _) in changes() {
        if !KINDS.contains(&item) {
            continue;
        }
        let (world, mut provider) = (World::new(), FakeProvider::accepting());
        let operation = world.admitted(&message);
        let ended = world.dispatch(&operation, &mut provider, |step| {
            if step == Step::Compared {
                tamper(&world, &operation);
            }
        });
        assert_eq!(ended.unwrap(), Outcome::Accepted, "{item}");
        assert_eq!(provider.effects, [Digests::of(&message.parcel())], "{item}");
    }
}

/// In a dispatch several comparisons can stop one change. Here only one of them can.
#[test]
fn each_comparison_alone() {
    let approved = Message::sample().parcel();
    let (parties, text): (Parties, String) = (parties(), text_for(&approved));
    let compare = |parcel: &Parcel, contents: &[Vec<u8>], operation, text, payload| {
        let expected = Expected {
            operation,
            parties: &parties,
            approved: text,
            payload: Payload::Digest(payload),
        };
        let compared = checked(parcel.canonical().to_vec(), contents.to_vec(), &expected);
        compared.map(|parcel| Digests::of(&approved) == given(&parcel))
    };
    let operation = approved.draft().operation();
    let (digest, contents) = (approved.digest(), approved.contents());
    let good = compare(&approved, contents, operation, &text, digest);
    assert_eq!(good, Ok(true));

    let other = OperationId::parse("send-other").unwrap();
    let identity = compare(&approved, contents, &other, &text, digest);
    assert_eq!(identity, Err(Changed::Draft));
    let mut edited = Message::sample();
    edited.fields.subject.push('!');
    let other = text_for(&edited.parcel());
    let approval = compare(&approved, contents, operation, &other, digest);
    assert_eq!(approval, Err(Changed::Approval));
    let payload = compare(&approved, contents, operation, &text, [0; 32]);
    assert_eq!(payload, Err(Changed::Payload));
    let mut changed = contents.to_vec();
    changed[1].reverse();
    let attachment = compare(&approved, &changed, operation, &text, digest);
    assert_eq!(attachment, Err(Changed::Attachment));
}

fn given(parcel: &crate::host::CheckedParcel) -> Digests {
    Digests::new(parcel.canonical(), parcel.contents())
}

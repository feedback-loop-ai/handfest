//! One intent, one decision, one charge and at most one handoff, however often a host stops and
//! however many attempts run.

use std::fs;
use std::sync::Barrier;
use std::thread;

use crate::draft_cases::Message;
use crate::outcome::{AdmitError, HostFailure, Refusal};
use crate::world::{approve, key, text_for, World, END, NOW, SENDER, START};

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

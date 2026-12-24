//! A provider in memory. It keeps digests of what it was given, sends nothing and has no file.

use std::collections::BTreeMap;

use crate::codec::{sha256, Parcel};
use crate::host::{Answer, CheckedParcel, Provider};

/// What the provider does with a handoff. A crash is a panic of the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Behavior {
    Accept,
    Refuse,
    /// The effect happens and no answer arrives.
    LoseAnswer,
    CrashBeforeEffect,
    CrashAfterEffect,
}

/// The digests of the canonical bytes and of each attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Digests([u8; 32], Vec<[u8; 32]>);

impl Digests {
    pub(crate) fn new(canonical: &[u8], contents: &[Vec<u8>]) -> Self {
        let contents = contents.iter().map(|content| sha256(content));
        Self(sha256(canonical), contents.collect())
    }

    pub(crate) fn of(parcel: &Parcel) -> Self {
        Self::new(parcel.canonical(), parcel.contents())
    }
}

#[derive(Debug)]
pub(crate) struct FakeProvider {
    pub(crate) behavior: Behavior,
    honors_keys: bool,
    /// Every handoff, with the idempotency key that came with it.
    pub(crate) calls: Vec<(String, Digests)>,
    pub(crate) effects: Vec<Digests>,
    known: BTreeMap<String, Digests>,
}

impl FakeProvider {
    pub(crate) const fn new(behavior: Behavior, honors_keys: bool) -> Self {
        Self {
            behavior,
            honors_keys,
            calls: Vec::new(),
            effects: Vec::new(),
            known: BTreeMap::new(),
        }
    }

    /// One that accepts and knows no idempotency key, so that every handoff has an effect.
    pub(crate) const fn accepting() -> Self {
        Self::new(Behavior::Accept, false)
    }
}

impl Provider for FakeProvider {
    fn send(&mut self, parcel: CheckedParcel, idempotency_key: &str) -> Option<Answer> {
        let given = Digests::new(parcel.canonical(), parcel.contents());
        let key = idempotency_key.to_string();
        self.calls.push((key.clone(), given.clone()));
        match self.behavior {
            Behavior::CrashBeforeEffect => panic!("the provider fails before its effect"),
            Behavior::Refuse => return Some(Answer::Refused),
            Behavior::Accept | Behavior::LoseAnswer | Behavior::CrashAfterEffect => {}
        }
        let known = self.known.get(&key).filter(|_| self.honors_keys);
        if known.is_some_and(|known| *known != given) {
            return Some(Answer::Refused);
        }
        if known.is_none() {
            self.effects.push(given.clone());
            self.known.insert(key, given);
        }
        match self.behavior {
            Behavior::LoseAnswer => None,
            Behavior::CrashAfterEffect => panic!("the provider fails after its effect"),
            _ => Some(Answer::Accepted),
        }
    }
}

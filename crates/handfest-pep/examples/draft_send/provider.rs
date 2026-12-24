//! The provider of the demonstration. It lives in memory, keeps digests and sends nothing.

use std::collections::BTreeMap;

use crate::codec::sha256;
use crate::host::{Answer, CheckedParcel, Provider};

/// The digests of the canonical bytes and of each attachment's content.
type Digests = ([u8; 32], Vec<[u8; 32]>);

/// Accepts every handoff and honors idempotency keys: one key has one effect.
#[derive(Default)]
pub(crate) struct AcceptingProvider {
    pub(crate) calls: usize,
    /// The one effect of each key.
    effects: BTreeMap<String, Digests>,
}

impl AcceptingProvider {
    pub(crate) fn effects(&self) -> usize {
        self.effects.len()
    }
}

impl Provider for AcceptingProvider {
    fn send(&mut self, parcel: CheckedParcel, idempotency_key: &str) -> Option<Answer> {
        self.calls += 1;
        let contents = parcel.contents().iter().map(|content| sha256(content));
        let given = (sha256(parcel.canonical()), contents.collect());
        let first = self.effects.entry(idempotency_key.to_string());
        Some(if *first.or_insert_with(|| given.clone()) == given {
            Answer::Accepted
        } else {
            Answer::Refused
        })
    }
}

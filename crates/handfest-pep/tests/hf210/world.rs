//! What the cases share: disposable keys, the configured parties, a trust policy and a fixed time.

use handfest_anchors::{Ed25519Keypair, SignedMandate};
use handfest_core::trust::{TrustBinding, TrustPolicy};
use handfest_core::ActorKind;

use crate::approval::{approval_text, Parties};
use crate::codec::Parcel;

pub(crate) const NOW: i64 = 1_795_600_000;
/// Every approval is valid in `[START, END)` unless a case says otherwise.
pub(crate) const START: i64 = NOW - 100;
pub(crate) const END: i64 = NOW + 100;

/// Seeds of the disposable keys.
pub(crate) const SENDER: u8 = 1;
pub(crate) const AGENT: u8 = 2;
pub(crate) const STRANGER: u8 = 3;

pub(crate) fn key(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

pub(crate) fn parties() -> Parties {
    Parties::new(
        (ActorKind::Human, "Dana Example", key(SENDER).key_id()),
        (ActorKind::Agent, "desk-agent", key(AGENT).key_id()),
    )
    .unwrap()
}

/// A single-tenancy policy under which key `owner` owns every mailbox of example.org.
pub(crate) fn policy_bytes(owner: u8, require: &str) -> Vec<u8> {
    format!(
        r#"{{"schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [{{"resource_kind": "mailbox", "resource_pattern": "*@example.org", "actions": ["mail.send"], "owners": ["{}"], "require": {require}}}]}}"#,
        key(owner).key_id()
    )
    .into_bytes()
}

pub(crate) fn policy(owner: u8, require: &str) -> TrustBinding {
    let policy = TrustPolicy::from_json_bytes(&policy_bytes(owner, require)).unwrap();
    policy.bind(None).unwrap()
}

pub(crate) fn sign(seed: u8, text: &str) -> SignedMandate {
    let signed = key(seed).sign_mandate(text, "local-ed25519", START, END);
    signed.unwrap()
}

/// The one text that approves the parcel.
pub(crate) fn text_for(parcel: &Parcel) -> String {
    approval_text(&parties(), &parcel.draft().fields().from, parcel.digest()).unwrap()
}

/// The approval of the parcel by its sender.
pub(crate) fn approve(parcel: &Parcel) -> SignedMandate {
    sign(SENDER, &text_for(parcel))
}

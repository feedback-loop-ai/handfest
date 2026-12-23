//! Signed three-hop chains that differ only in which grants pin a profile (HF-201).
//!
//! Enforcement-point suites include this file by path, and each of them uses every item.

use handfest_anchors::{Ed25519Keypair, SignedMandate};
use handfest_core::ast::{parse_rfc3339_utc, MandateId};
use handfest_core::gate::ChainStructureError;
use handfest_core::lattice::NarrowError;
use handfest_core::profile::{ProfileDigest, ProfileRef};

/// An instant inside every proof window.
pub(crate) const NOW: &str = "2026-11-26T12:00:00Z";
/// Action, resource kind and resource ID that every hop allows.
pub(crate) const REQUEST: [&str; 3] = ["mail.send", "mailbox", "dispatch"];

/// A chain that an entry point without profile context must refuse with `error`.
pub(crate) struct Refused {
    pub(crate) shape: &'static str,
    pub(crate) signed: Vec<SignedMandate>,
    pub(crate) error: ChainStructureError,
}

/// Issuer of hop `index`. Hop 2 is granted to `key(3)`.
pub(crate) fn key(index: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0xA0 + index; 32])
}

/// The chain without a profile, limited to `calls` calls at every hop.
pub(crate) fn control(calls: u32) -> Vec<SignedMandate> {
    chain([false; 3], calls)
}

/// Every other shape, with the refusal it must meet.
pub(crate) fn refused() -> [Refused; 4] {
    let context = ChainStructureError::ProfileContextRequired { hop: 0 };
    let broken = |hop, pinned_parent: bool| ChainStructureError::AttenuationFailed {
        hop,
        source: Box::new(NarrowError::ProfileMismatch {
            parent: pinned_parent.then(pin),
            child: (!pinned_parent).then(pin),
        }),
    };
    [
        ("all hops", [true, true, true], context),
        ("root", [true, false, false], broken(0, true)),
        ("middle", [false, true, false], broken(0, false)),
        ("leaf", [false, false, true], broken(1, false)),
    ]
    .map(|(shape, pinned, error)| Refused {
        shape,
        signed: chain(pinned, 5),
        error,
    })
}

fn pin() -> ProfileRef {
    ProfileRef::new("mail.delivery.v1", ProfileDigest::sha256(b"never loaded")).unwrap()
}

fn chain(pinned: [bool; 3], calls: u32) -> Vec<SignedMandate> {
    let mut parent = String::new();
    let mut signed = Vec::new();
    for (index, pinned) in (0u8..).zip(pinned) {
        let profile = if pinned {
            format!("PROFILE {}\n", pin())
        } else {
            String::new()
        };
        let text = format!(
            "HANDFEST v1\n{profile}{parent}FROM org \"A{index}\" (key: {})\nTO org \"A{}\" (key: {})\nDELEGATION max {} hops\nALLOW mail.send\nON mailbox \"dispatch\"\nLIMIT {calls} calls\n",
            key(index).key_id(),
            index + 1,
            key(index + 1).key_id(),
            4 - index,
        );
        parent = format!("PARENT {}\n", MandateId::sha256(text.as_bytes()));
        let window = ["2026-11-26T10:00:00Z", "2026-11-26T20:00:00Z"];
        let [from, until] = window.map(|instant| parse_rfc3339_utc(instant).unwrap());
        let grant = key(index).sign_mandate(&text, "local-ed25519", from, until);
        signed.push(grant.unwrap());
    }
    signed
}

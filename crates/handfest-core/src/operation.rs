//! The identity of an operation that a host may ask for more than once, and the keyed commitment to
//! the request behind it.
//!
//! The host names each action that it intends to take once and sends the same name with every
//! retry. A ledger keeps the digest of that name and the [`Commitment`], so that it can tell a
//! retry from a different request under a name that is already used.
//!
//! This module holds the one encoding of both. It writes text, keys, counts and typed values with
//! the writers of the receipt module.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use sha2::{Digest, Sha256};

use crate::ast::sha256_bytes;
use crate::gate::{ActionRequest, VerifiedFacts};
use crate::receipt::codec::{write_key, write_str, write_u64};
use crate::receipt::evidence::encode_scalar;
use crate::select::CandidateSet;
use crate::trust::TenantId;

/// Largest number of bytes in one [`OperationId`].
pub const MAX_OPERATION_ID_BYTES: usize = 128;

const ID_DOMAIN: &[u8] = b"HANDFEST-OPERATION-ID-v1\0";
const KEY_DOMAIN: &[u8] = b"HANDFEST-OPERATION-KEY-v1\0";
const COMMITMENT_DOMAIN: &[u8] = b"HANDFEST-OPERATION-COMMITMENT-v1\0";

/// The name that a host gives to one intended action: 1 to 128 bytes of `A-Z a-z 0-9 . _ : -`,
/// compared byte for byte.
///
/// The host chooses it before its first attempt and keeps it for every retry. [`Self::parse`] is
/// the only constructor: Handfest makes up, changes and defaults no identity.
#[derive(Clone, PartialEq, Eq)]
pub struct OperationId(String);

impl OperationId {
    /// Accepts `raw` as it stands or refuses it.
    pub fn parse(raw: &str) -> Result<Self, OperationIdError> {
        if raw.is_empty() {
            return Err(OperationIdError::Empty);
        }
        let len = raw.len();
        if len > MAX_OPERATION_ID_BYTES {
            return Err(OperationIdError::TooLong { len });
        }
        let allowed =
            |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-');
        match raw.bytes().position(|byte| !allowed(byte)) {
            Some(index) => Err(OperationIdError::ForbiddenByte { index }),
            None => Ok(Self(raw.to_string())),
        }
    }

    /// The digest that a ledger stores and looks up. It is not keyed, so it hides nothing that can
    /// be guessed: a changed commitment key must lead to a conflict and not to a missed record.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = ID_DOMAIN.to_vec();
        write_str(&mut buf, &self.0);
        sha256_bytes(&buf)
    }
}

/// Shows the length and not the text, which a host may have taken from a client.
impl fmt::Debug for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationId")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Why a text is not an [`OperationId`]. It never quotes the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationIdError {
    Empty,
    TooLong {
        len: usize,
    },
    /// The byte at `index`, counted from zero, is outside the alphabet.
    ForbiddenByte {
        index: usize,
    },
}

impl fmt::Display for OperationIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("operation identity is empty"),
            Self::TooLong { len } => write!(
                f,
                "operation identity of {len} bytes exceeds the limit of {MAX_OPERATION_ID_BYTES}"
            ),
            Self::ForbiddenByte { index } => write!(
                f,
                "operation identity has a byte outside A-Z a-z 0-9 . _ : - at position {index}"
            ),
        }
    }
}

impl core::error::Error for OperationIdError {}

/// The 32-byte secret under which a host commits to its requests.
///
/// The host draws it once, keeps it secret and passes the same one with every attempt: a changed key
/// turns each retry into a conflict. It has no accessor, no comparison and no serialized form, and
/// `Debug` does not print it. It is not wiped from memory.
pub struct CommitmentKey([u8; 32]);

impl CommitmentKey {
    /// Wraps the secret that the host holds.
    #[must_use]
    pub const fn new(secret: [u8; 32]) -> Self {
        Self(secret)
    }
}

impl fmt::Debug for CommitmentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CommitmentKey { .. }")
    }
}

/// What the action will send to its provider. There is no default: a host states either one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Payload {
    /// The action carries nothing beside the request itself.
    Absent,
    /// A 32-byte digest that the host computed over the exact bytes it will send.
    Digest([u8; 32]),
}

/// Shows that there is a digest and not its bytes: a payload with few possibilities can be guessed
/// from them.
impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "Absent",
            Self::Digest(_) => "Digest(..)",
        })
    }
}

/// Everything that a [`Commitment`] binds, beside the identity and the key.
///
/// The decision time, usage, revocations, the rules of a trust policy, signatures and validity
/// windows are not here, so a change of them alone leaves a retry a retry.
#[derive(Clone, Copy)]
pub struct CommitmentInputs<'a> {
    pub candidates: &'a CandidateSet,
    pub request: &'a ActionRequest,
    pub facts: &'a VerifiedFacts,
    /// The tenant that the trust policy is applied for, if there is one.
    pub tenant: Option<&'a TenantId>,
    pub payload: Payload,
}

impl CommitmentInputs<'_> {
    /// Every variable part carries its length or count, so two different inputs never share an
    /// encoding.
    fn encode(&self) -> Vec<u8> {
        let mut buf = COMMITMENT_DOMAIN.to_vec();
        let request = self.request;
        write_key(&mut buf, &request.actor_key);
        match self.tenant {
            None => buf.push(0),
            Some(tenant) => {
                buf.push(1);
                write_str(&mut buf, &tenant.to_string());
            }
        }
        write_str(&mut buf, &request.action);
        write_str(&mut buf, &request.resource_kind);
        write_str(&mut buf, &request.resource_id);
        write_u64(&mut buf, self.facts.0.len() as u64);
        for (name, value) in &self.facts.0 {
            write_str(&mut buf, name);
            buf.extend(encode_scalar(value));
        }
        match self.payload {
            Payload::Absent => buf.push(0),
            Payload::Digest(digest) => {
                buf.push(1);
                buf.extend(digest);
            }
        }
        let candidates = self.candidates.candidates();
        write_u64(&mut buf, candidates.len() as u64);
        for candidate in candidates {
            write_u64(&mut buf, candidate.chain_ids().len() as u64);
            for id in candidate.chain_ids() {
                buf.extend(id.as_bytes());
            }
        }
        buf
    }
}

/// A keyed digest of one request under one identity.
///
/// Without the key it confirms no guess at a bound value. Equal requests under two identities have
/// unrelated commitments, because the identity enters the key.
pub struct Commitment([u8; 32]);

impl Commitment {
    /// Commits to `inputs` under `key` for `operation`.
    #[must_use]
    pub fn compute(
        key: &CommitmentKey,
        operation: &OperationId,
        inputs: &CommitmentInputs<'_>,
    ) -> Self {
        let mut label = KEY_DOMAIN.to_vec();
        label.extend(operation.digest());
        let identity_key = hmac_sha256(&key.0, &label);
        Self(hmac_sha256(&identity_key, &inputs.encode()))
    }

    /// The bytes that a ledger stores and compares.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// HMAC-SHA-256 (RFC 2104) with a key of 32 bytes, which both uses have.
pub(crate) fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let pad = |byte: u8| {
        let mut block = [byte; BLOCK];
        for (padded, secret) in block.iter_mut().zip(key) {
            *padded ^= secret;
        }
        block
    };
    let inner = Sha256::new().chain_update(pad(0x36)).chain_update(message);
    let outer = Sha256::new().chain_update(pad(0x5c));
    outer.chain_update(inner.finalize()).finalize().into()
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::ast::encode_lower_hex;

    /// Cases 1 to 5 of RFC 4231. A key below the block size is padded with zeros by the definition
    /// of HMAC, so the zeros that fill it up to 32 bytes here change nothing. Cases 6 and 7 have keys
    /// longer than a block, which this function does not take.
    #[test]
    fn hf207_hmac_gives_the_rfc_4231_vectors() {
        let counted: Vec<u8> = (1..=25).collect();
        let cases: [(&[u8], &[u8], &str); 5] = [
            (
                &[0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                &[0xaa; 20],
                &[0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                &counted,
                &[0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            // The RFC gives the first 16 bytes.
            (
                &[0x0c; 20],
                b"Test With Truncation",
                "a3b6167473100ee06e0c796c2955552b",
            ),
        ];
        for (key, message, expected) in cases {
            let mut padded = vec![0; 32];
            padded[..key.len()].copy_from_slice(key);
            let mac = hmac_sha256(&padded.try_into().unwrap(), message);
            let mac = encode_lower_hex(&mac);
            assert!(mac.starts_with(expected), "{mac}");
        }
    }
}

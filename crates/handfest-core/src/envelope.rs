//! Shared `HANDFEST v1` envelope framing, typed wire spellings, and checked lowercase-hex syntax.

use alloc::vec::Vec;
use core::fmt;

use sha2::{Digest, Sha256};

use crate::{ActorKind, AssuranceLevel};

/// Domain-separation prefix for `HANDFEST v1` mandate signing payloads.
pub const MANDATE_SIGNING_DOMAIN_PREFIX: &[u8] = b"handfest-v1-envelope\0";

/// Domain-separation prefix for `HANDFEST REVOKE v1` signing payloads.
pub const REVOCATION_SIGNING_DOMAIN_PREFIX: &[u8] = b"handfest-v1-revoke\0";

/// Private domain-separation prefix for verified-evidence assertion binding digests.
pub const VERIFIED_EVIDENCE_BINDING_DOMAIN: &[u8] = b"handfest-v1-verified-evidence\0";

/// Number of 8-byte fixed framing words in a v1 signing payload:
/// five length prefixes (`anchor_id`, `assurance`, `actor_kind`, `signer_key`, `canonical_words`)
/// plus two big-endian `i64` timestamps (`valid_from`, `valid_until`).
const V1_FIXED_FRAMING_BYTES: u64 = 8 * 7;

/// Borrowed raw fields for a `HANDFEST v1` mandate or revocation signing payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawEnvelopeFields<'a> {
    pub anchor_id: &'a str,
    pub assurance: &'a str,
    pub actor_kind: &'a str,
    pub signer_key: &'a str,
    pub valid_from: i64,
    pub valid_until: i64,
    pub canonical_words: &'a str,
}

/// Byte lengths of the variable fields in a `HANDFEST v1` signing payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawEnvelopeFieldLens {
    pub domain_prefix_len: usize,
    pub anchor_id_len: usize,
    pub assurance_len: usize,
    pub actor_kind_len: usize,
    pub signer_key_len: usize,
    pub canonical_words_len: usize,
}

impl RawEnvelopeFields<'_> {
    /// Returns the exact variable-field byte lengths for checked size accounting.
    #[must_use]
    pub const fn field_lens(&self, domain_prefix_len: usize) -> RawEnvelopeFieldLens {
        RawEnvelopeFieldLens {
            domain_prefix_len,
            anchor_id_len: self.anchor_id.len(),
            assurance_len: self.assurance.len(),
            actor_kind_len: self.actor_kind.len(),
            signer_key_len: self.signer_key.len(),
            canonical_words_len: self.canonical_words.len(),
        }
    }
}

/// Error returned when a framing length cannot be represented without overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingLengthError {
    LengthNotRepresentable,
}

impl fmt::Display for FramingLengthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthNotRepresentable => {
                f.write_str("framed byte length is not representable without overflow")
            }
        }
    }
}

impl core::error::Error for FramingLengthError {}

/// Syntax error returned when validating a non-empty even lowercase-hex assertion string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureHexError {
    Empty,
    OddLength { bytes: usize },
    InvalidDigit { offset: usize },
}

impl fmt::Display for SignatureHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("signature hex must not be empty"),
            Self::OddLength { bytes } => {
                write!(f, "signature hex must have even length, got {bytes} bytes")
            }
            Self::InvalidDigit { offset } => {
                write!(
                    f,
                    "signature hex contains non-lowercase-hex byte at offset {offset}"
                )
            }
        }
    }
}

impl core::error::Error for SignatureHexError {}

/// Error returned when validating a fixed byte-length lowercase-hex string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExactHexError {
    LengthNotRepresentable {
        expected_bytes: usize,
    },
    WrongLength {
        expected_chars: usize,
        actual_chars: usize,
    },
    InvalidDigit {
        offset: usize,
    },
}

impl fmt::Display for ExactHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthNotRepresentable { expected_bytes } => {
                write!(
                    f,
                    "expected hex length for {expected_bytes} bytes is not representable"
                )
            }
            Self::WrongLength {
                expected_chars,
                actual_chars,
            } => {
                write!(
                    f,
                    "expected {expected_chars} lowercase hex chars, got {actual_chars}"
                )
            }
            Self::InvalidDigit { offset } => {
                write!(
                    f,
                    "expected lowercase hexadecimal digits only (invalid byte at offset {offset})"
                )
            }
        }
    }
}

impl core::error::Error for ExactHexError {}

/// Error returned when validating a non-empty bounded lowercase-hex payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedHexError {
    Empty,
    OddLength {
        chars: usize,
    },
    ExceedsMaxBytes {
        actual_bytes: usize,
        max_bytes: usize,
    },
    InvalidDigit {
        offset: usize,
    },
}

impl fmt::Display for BoundedHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("expected non-empty lowercase hex string"),
            Self::OddLength { chars } => {
                write!(
                    f,
                    "expected even-length lowercase hex string, got {chars} chars"
                )
            }
            Self::ExceedsMaxBytes {
                actual_bytes,
                max_bytes,
            } => {
                write!(
                    f,
                    "hex payload length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
                )
            }
            Self::InvalidDigit { offset } => {
                write!(
                    f,
                    "expected lowercase hexadecimal digits only (invalid byte at offset {offset})"
                )
            }
        }
    }
}

impl core::error::Error for BoundedHexError {}

/// Formats an [`ActorKind`] into its canonical case-sensitive wire/CNL spelling.
#[must_use]
pub const fn format_actor_kind(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::Human => "human",
        ActorKind::Org => "org",
        ActorKind::Agent => "agent",
        ActorKind::Service => "service",
    }
}

/// Parses an exact case-sensitive [`ActorKind`] spelling.
#[must_use]
pub fn parse_actor_kind(raw: &str) -> Option<ActorKind> {
    if raw == format_actor_kind(ActorKind::Human) {
        Some(ActorKind::Human)
    } else if raw == format_actor_kind(ActorKind::Org) {
        Some(ActorKind::Org)
    } else if raw == format_actor_kind(ActorKind::Agent) {
        Some(ActorKind::Agent)
    } else if raw == format_actor_kind(ActorKind::Service) {
        Some(ActorKind::Service)
    } else {
        None
    }
}

/// Formats an [`AssuranceLevel`] into its canonical case-sensitive wire spelling.
#[must_use]
pub const fn format_assurance(level: AssuranceLevel) -> &'static str {
    match level {
        AssuranceLevel::LocalKey => "local_key",
        AssuranceLevel::CryptoWallet => "crypto_wallet",
        AssuranceLevel::Passkey => "passkey",
        AssuranceLevel::SubstantialEidas => "substantial_eidas",
        AssuranceLevel::QualifiedQes => "qualified_qes",
    }
}

/// Parses an exact case-sensitive [`AssuranceLevel`] spelling.
#[must_use]
pub fn parse_assurance(raw: &str) -> Option<AssuranceLevel> {
    if raw == format_assurance(AssuranceLevel::LocalKey) {
        Some(AssuranceLevel::LocalKey)
    } else if raw == format_assurance(AssuranceLevel::CryptoWallet) {
        Some(AssuranceLevel::CryptoWallet)
    } else if raw == format_assurance(AssuranceLevel::Passkey) {
        Some(AssuranceLevel::Passkey)
    } else if raw == format_assurance(AssuranceLevel::SubstantialEidas) {
        Some(AssuranceLevel::SubstantialEidas)
    } else if raw == format_assurance(AssuranceLevel::QualifiedQes) {
        Some(AssuranceLevel::QualifiedQes)
    } else {
        None
    }
}

/// Decodes a single lowercase hexadecimal ASCII byte into its 4-bit value.
#[must_use]
pub const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Validates that every byte in `input` is a lowercase hexadecimal ASCII digit,
/// returning the zero-based byte offset of the first invalid byte on failure.
pub fn validate_lower_hex_digits(input: &str) -> Result<(), usize> {
    for (offset, byte) in input.bytes().enumerate() {
        if decode_lower_hex_nibble(byte).is_none() {
            return Err(offset);
        }
    }
    Ok(())
}

/// Validates that `input` is a non-empty, even-length, lowercase hexadecimal ASCII string.
pub fn validate_signature_hex(input: &str) -> Result<(), SignatureHexError> {
    if input.is_empty() {
        return Err(SignatureHexError::Empty);
    }
    if !input.len().is_multiple_of(2) {
        return Err(SignatureHexError::OddLength { bytes: input.len() });
    }
    validate_lower_hex_digits(input).map_err(|offset| SignatureHexError::InvalidDigit { offset })
}

/// Validates that `input` encodes exactly `expected_bytes` bytes in lowercase hexadecimal ASCII.
///
/// Checks representability of `expected_bytes * 2` before multiplying, compares length before
/// checking digits, and accepts `expected_bytes == 0` with an empty string.
pub fn validate_lower_hex_exact(input: &str, expected_bytes: usize) -> Result<(), ExactHexError> {
    let expected_chars = expected_bytes
        .checked_mul(2)
        .ok_or(ExactHexError::LengthNotRepresentable { expected_bytes })?;
    if input.len() != expected_chars {
        return Err(ExactHexError::WrongLength {
            expected_chars,
            actual_chars: input.len(),
        });
    }
    validate_lower_hex_digits(input).map_err(|offset| ExactHexError::InvalidDigit { offset })
}

/// Validates a non-empty, even-length lowercase hexadecimal ASCII payload bounded by `max_bytes`.
///
/// Checks in order: non-empty, even length, byte length `<= max_bytes`, lowercase hex digits.
pub fn validate_lower_hex_bounded(input: &str, max_bytes: usize) -> Result<usize, BoundedHexError> {
    if input.is_empty() {
        return Err(BoundedHexError::Empty);
    }
    if !input.len().is_multiple_of(2) {
        return Err(BoundedHexError::OddLength { chars: input.len() });
    }
    let actual_bytes = input.len() / 2;
    if actual_bytes > max_bytes {
        return Err(BoundedHexError::ExceedsMaxBytes {
            actual_bytes,
            max_bytes,
        });
    }
    validate_lower_hex_digits(input).map_err(|offset| BoundedHexError::InvalidDigit { offset })?;
    Ok(actual_bytes)
}

fn checked_usize_to_u64(len: usize) -> Result<u64, FramingLengthError> {
    u64::try_from(len).map_err(|_| FramingLengthError::LengthNotRepresentable)
}

/// Computes the exact byte length of a `HANDFEST v1` signing payload using checked arithmetic.
pub fn checked_v1_signing_payload_len(
    lens: RawEnvelopeFieldLens,
) -> Result<u64, FramingLengthError> {
    let mut total = checked_usize_to_u64(lens.domain_prefix_len)?
        .checked_add(V1_FIXED_FRAMING_BYTES)
        .ok_or(FramingLengthError::LengthNotRepresentable)?;
    for part in [
        lens.anchor_id_len,
        lens.assurance_len,
        lens.actor_kind_len,
        lens.signer_key_len,
        lens.canonical_words_len,
    ] {
        let part_u64 = checked_usize_to_u64(part)?;
        total = total
            .checked_add(part_u64)
            .ok_or(FramingLengthError::LengthNotRepresentable)?;
    }
    Ok(total)
}

/// Computes the exact byte length of the evidence binding hash input using checked arithmetic.
pub fn checked_binding_input_len(
    v1_payload_len: u64,
    signature_hex_len: usize,
) -> Result<u64, FramingLengthError> {
    let domain_len = checked_usize_to_u64(VERIFIED_EVIDENCE_BINDING_DOMAIN.len())?;
    let sig_len = checked_usize_to_u64(signature_hex_len)?;
    domain_len
        .checked_add(8)
        .and_then(|n| n.checked_add(v1_payload_len))
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(sig_len))
        .ok_or(FramingLengthError::LengthNotRepresentable)
}

/// Computes the preallocation capacity for a `HANDFEST v1` signing payload using checked arithmetic.
///
/// A Rust allocation's byte length cannot exceed `isize::MAX`; a representable `u64` wire length
/// above that allocation limit is rejected with the same typed framing refusal.
pub fn checked_v1_payload_capacity(
    lens: RawEnvelopeFieldLens,
) -> Result<usize, FramingLengthError> {
    let total = checked_v1_signing_payload_len(lens)?;
    if total > isize::MAX as u64 {
        return Err(FramingLengthError::LengthNotRepresentable);
    }
    Ok(total as usize)
}

fn stream_len_prefixed_str<F: FnMut(&[u8])>(write: &mut F, value: &str) {
    let len = u64::try_from(value.len()).expect("in-memory string length fits in u64");
    write(&len.to_be_bytes());
    write(value.as_bytes());
}

/// Streams a `HANDFEST v1` signing payload in the single canonical field order shared by
/// allocating raw payload construction and streaming binding digests.
fn stream_v1_signing_payload<F: FnMut(&[u8])>(
    domain_prefix: &[u8],
    fields: RawEnvelopeFields<'_>,
    mut write: F,
) {
    write(domain_prefix);
    stream_len_prefixed_str(&mut write, fields.anchor_id);
    stream_len_prefixed_str(&mut write, fields.assurance);
    stream_len_prefixed_str(&mut write, fields.actor_kind);
    stream_len_prefixed_str(&mut write, fields.signer_key);
    write(&fields.valid_from.to_be_bytes());
    write(&fields.valid_until.to_be_bytes());
    stream_len_prefixed_str(&mut write, fields.canonical_words);
}

/// Builds the domain-separated, length-prefixed `HANDFEST v1` signing payload bytes,
/// preserving exact caller strings.
#[must_use]
pub fn build_v1_signing_payload(domain_prefix: &[u8], fields: RawEnvelopeFields<'_>) -> Vec<u8> {
    let capacity = checked_v1_payload_capacity(fields.field_lens(domain_prefix.len())).unwrap_or(0);
    let mut payload = Vec::with_capacity(capacity);
    stream_v1_signing_payload(domain_prefix, fields, |chunk| {
        payload.extend_from_slice(chunk);
    });
    payload
}

/// Computes the private SHA-256 verified-evidence binding digest by streaming the exact
/// `HANDFEST v1` signing payload and exact assertion hex string under
/// [`VERIFIED_EVIDENCE_BINDING_DOMAIN`].
pub(crate) fn compute_evidence_binding_digest(
    domain_prefix: &[u8],
    fields: RawEnvelopeFields<'_>,
    signature_hex: &str,
) -> [u8; 32] {
    let payload_len = checked_v1_signing_payload_len(fields.field_lens(domain_prefix.len()))
        .expect("in-memory envelope payload length fits in u64");
    let _total_len = checked_binding_input_len(payload_len, signature_hex.len())
        .expect("in-memory binding input length fits in u64");
    let sig_len =
        u64::try_from(signature_hex.len()).expect("in-memory signature length fits in u64");

    let mut hasher = Sha256::new();
    hasher.update(VERIFIED_EVIDENCE_BINDING_DOMAIN);
    hasher.update(payload_len.to_be_bytes());
    stream_v1_signing_payload(domain_prefix, fields, |chunk| {
        hasher.update(chunk);
    });
    hasher.update(sig_len.to_be_bytes());
    hasher.update(signature_hex.as_bytes());

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    fn zero_lens() -> RawEnvelopeFieldLens {
        RawEnvelopeFieldLens {
            domain_prefix_len: 0,
            anchor_id_len: 0,
            assurance_len: 0,
            actor_kind_len: 0,
            signer_key_len: 0,
            canonical_words_len: 0,
        }
    }

    fn assert_exact_hex_adjacent_lengths() {
        // Zero-byte exact hex is legal for empty input and rejects non-empty.
        assert_eq!(validate_lower_hex_exact("", 0), Ok(()));
        assert_eq!(
            validate_lower_hex_exact("00", 0),
            Err(ExactHexError::WrongLength {
                expected_chars: 0,
                actual_chars: 2,
            })
        );

        // Legal exact sizes and adjacent invalid lengths.
        assert_eq!(validate_lower_hex_exact("00", 1), Ok(()));
        assert_eq!(
            validate_lower_hex_exact("0", 1),
            Err(ExactHexError::WrongLength {
                expected_chars: 2,
                actual_chars: 1,
            })
        );
        assert_eq!(
            validate_lower_hex_exact("000", 1),
            Err(ExactHexError::WrongLength {
                expected_chars: 2,
                actual_chars: 3,
            })
        );
        // Length checked before invalid digits.
        assert_eq!(
            validate_lower_hex_exact("ZZ", 2),
            Err(ExactHexError::WrongLength {
                expected_chars: 4,
                actual_chars: 2,
            })
        );
        assert_eq!(
            validate_lower_hex_exact("0G", 1),
            Err(ExactHexError::InvalidDigit { offset: 1 })
        );
    }

    fn assert_exact_hex_representable_boundaries() {
        // Highest representable exact byte count (usize::MAX / 2) compares length without overflow.
        let max_exact_bytes = usize::MAX / 2;
        assert_eq!(
            validate_lower_hex_exact("", max_exact_bytes),
            Err(ExactHexError::WrongLength {
                expected_chars: max_exact_bytes * 2,
                actual_chars: 0,
            })
        );
        // Historical wraparound regressions from review 5394 (checked & release identical, zero panic).
        let wrap_zero = (usize::MAX / 2) + 1;
        assert_eq!(
            validate_lower_hex_exact("", wrap_zero),
            Err(ExactHexError::LengthNotRepresentable {
                expected_bytes: wrap_zero,
            })
        );
        let wrap_one = (usize::MAX / 2) + 2;
        assert_eq!(
            validate_lower_hex_exact("00", wrap_one),
            Err(ExactHexError::LengthNotRepresentable {
                expected_bytes: wrap_one,
            })
        );
        assert_eq!(
            validate_lower_hex_exact("aa", usize::MAX),
            Err(ExactHexError::LengthNotRepresentable {
                expected_bytes: usize::MAX,
            })
        );
    }

    fn assert_bounded_and_signature_boundaries() {
        // Bounded validator precedence: empty -> odd -> over-limit -> digits.
        assert_eq!(
            validate_lower_hex_bounded("", 0),
            Err(BoundedHexError::Empty)
        );
        assert_eq!(
            validate_lower_hex_bounded("G", 0),
            Err(BoundedHexError::OddLength { chars: 1 })
        );
        assert_eq!(
            validate_lower_hex_bounded("GG", 0),
            Err(BoundedHexError::ExceedsMaxBytes {
                actual_bytes: 1,
                max_bytes: 0,
            })
        );
        assert_eq!(
            validate_lower_hex_bounded("0000", 1),
            Err(BoundedHexError::ExceedsMaxBytes {
                actual_bytes: 2,
                max_bytes: 1,
            })
        );
        assert_eq!(
            validate_lower_hex_bounded("0G", 1),
            Err(BoundedHexError::InvalidDigit { offset: 1 })
        );
        assert_eq!(validate_lower_hex_bounded("0a", 1), Ok(1));
        assert_eq!(validate_lower_hex_bounded("0a", usize::MAX), Ok(1));

        // Signature hex syntax validator.
        assert_eq!(validate_signature_hex(""), Err(SignatureHexError::Empty));
        assert_eq!(
            validate_signature_hex("0"),
            Err(SignatureHexError::OddLength { bytes: 1 })
        );
        assert_eq!(
            validate_signature_hex("0G"),
            Err(SignatureHexError::InvalidDigit { offset: 1 })
        );
        assert_eq!(validate_signature_hex("0123456789abcdef"), Ok(()));
    }

    #[test]
    fn hf107_hex_length_boundaries_exact_and_bounded() {
        assert_exact_hex_adjacent_lengths();
        assert_exact_hex_representable_boundaries();
        assert_bounded_and_signature_boundaries();
    }

    fn assert_v1_framing_boundaries() {
        let zero = zero_lens();
        assert_eq!(checked_v1_signing_payload_len(zero), Ok(56));
        assert_eq!(checked_v1_payload_capacity(zero), Ok(56));

        // Adjacent overflow boundary in checked_v1_signing_payload_len.
        let near_max = RawEnvelopeFieldLens {
            domain_prefix_len: usize::MAX - 56,
            ..zero
        };
        assert_eq!(
            checked_v1_signing_payload_len(near_max),
            Ok(u64::try_from(usize::MAX).unwrap())
        );
        let over_domain = RawEnvelopeFieldLens {
            domain_prefix_len: usize::MAX - 55,
            ..zero
        };
        if usize::BITS == 64 {
            assert_eq!(
                checked_v1_signing_payload_len(over_domain),
                Err(FramingLengthError::LengthNotRepresentable)
            );
            assert_eq!(
                checked_v1_payload_capacity(over_domain),
                Err(FramingLengthError::LengthNotRepresentable)
            );
        }
        let over_field = RawEnvelopeFieldLens {
            domain_prefix_len: usize::MAX - 56,
            anchor_id_len: 1,
            ..zero
        };
        if usize::BITS == 64 {
            assert_eq!(
                checked_v1_signing_payload_len(over_field),
                Err(FramingLengthError::LengthNotRepresentable)
            );
        }
    }

    fn assert_binding_and_display_boundaries() {
        // Binding input framing boundaries.
        let fixed_overhead = u64::try_from(VERIFIED_EVIDENCE_BINDING_DOMAIN.len()).unwrap() + 16;
        assert_eq!(
            checked_binding_input_len(u64::MAX - fixed_overhead, 0),
            Ok(u64::MAX)
        );
        assert_eq!(
            checked_binding_input_len(u64::MAX - fixed_overhead + 1, 0),
            Err(FramingLengthError::LengthNotRepresentable)
        );
        assert_eq!(
            checked_binding_input_len(u64::MAX - fixed_overhead, 1),
            Err(FramingLengthError::LengthNotRepresentable)
        );
        assert_eq!(
            checked_binding_input_len(613, 128),
            Ok(30 + 8 + 613 + 8 + 128)
        );
        assert_display_variants();
    }

    fn assert_display_variants() {
        // Exercise Display on all error variants.
        assert!(FramingLengthError::LengthNotRepresentable
            .to_string()
            .contains("overflow"));
        assert!(SignatureHexError::Empty.to_string().contains("empty"));
        assert!(SignatureHexError::OddLength { bytes: 1 }
            .to_string()
            .contains("1 bytes"));
        assert!(SignatureHexError::InvalidDigit { offset: 1 }
            .to_string()
            .contains("offset 1"));
        assert!(ExactHexError::LengthNotRepresentable { expected_bytes: 9 }
            .to_string()
            .contains("9 bytes"));
        assert!(ExactHexError::WrongLength {
            expected_chars: 4,
            actual_chars: 2,
        }
        .to_string()
        .contains("expected 4"));
        assert!(ExactHexError::InvalidDigit { offset: 0 }
            .to_string()
            .contains("offset 0"));
        assert!(BoundedHexError::Empty.to_string().contains("non-empty"));
        assert!(BoundedHexError::OddLength { chars: 3 }
            .to_string()
            .contains("3 chars"));
        assert!(BoundedHexError::ExceedsMaxBytes {
            actual_bytes: 5,
            max_bytes: 4,
        }
        .to_string()
        .contains("5 bytes exceeds maximum 4 bytes"));
        assert!(BoundedHexError::InvalidDigit { offset: 2 }
            .to_string()
            .contains("offset 2"));
    }

    #[test]
    fn hf107_hex_length_boundaries_framing_and_error_display() {
        assert_v1_framing_boundaries();
        assert_binding_and_display_boundaries();
    }

    #[test]
    fn hf107_payload_capacity_allocation_limit() {
        let zero = zero_lens();
        let max = isize::MAX as usize;
        let at_limit = RawEnvelopeFieldLens {
            domain_prefix_len: max - 56,
            ..zero
        };
        assert_eq!(checked_v1_signing_payload_len(at_limit), Ok(max as u64));
        assert_eq!(checked_v1_payload_capacity(at_limit), Ok(max));
        let over_alloc = RawEnvelopeFieldLens {
            domain_prefix_len: max - 55,
            ..zero
        };
        assert_eq!(
            checked_v1_signing_payload_len(over_alloc),
            Ok(max as u64 + 1)
        );
        assert_eq!(
            checked_v1_payload_capacity(over_alloc),
            Err(FramingLengthError::LengthNotRepresentable)
        );
        // The same allocation limit applies to every variable field and split contribution.
        for index in 0..=6 {
            let mut fields = [0usize; 6];
            let total = max + 1;
            if index < 6 {
                fields[index] = total - 56;
            } else {
                fields[0] = (total - 56) / 2;
                fields[5] = total - 56 - fields[0];
            }
            let lens = RawEnvelopeFieldLens {
                domain_prefix_len: fields[0],
                anchor_id_len: fields[1],
                assurance_len: fields[2],
                actor_kind_len: fields[3],
                signer_key_len: fields[4],
                canonical_words_len: fields[5],
            };
            assert_eq!(checked_v1_signing_payload_len(lens), Ok(total as u64));
            assert_eq!(
                checked_v1_payload_capacity(lens),
                Err(FramingLengthError::LengthNotRepresentable)
            );
        }
        if usize::BITS == 64 {
            // The u64 framing length stays representable at u64::MAX, but allocation capacity does not.
            let at_wire_limit = RawEnvelopeFieldLens {
                domain_prefix_len: usize::MAX - 56,
                ..zero
            };
            assert_eq!(checked_v1_signing_payload_len(at_wire_limit), Ok(u64::MAX));
            assert_eq!(
                checked_v1_payload_capacity(at_wire_limit),
                Err(FramingLengthError::LengthNotRepresentable)
            );
        }
    }
}

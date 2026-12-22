//! Strict lowercase-hex decoders shared by every trust-anchor codec in this crate.

use handfest_core::envelope::{
    validate_lower_hex_bounded, validate_lower_hex_exact, validate_signature_hex, BoundedHexError,
    ExactHexError, SignatureHexError,
};

pub(crate) fn decode_lower_hex_fixed<const N: usize>(input: &str) -> Result<[u8; N], String> {
    validate_lower_hex_exact(input, N).map_err(|err| match err {
        ExactHexError::LengthNotRepresentable { expected_bytes } => {
            format!("expected hex length for {expected_bytes} bytes is not representable")
        }
        ExactHexError::WrongLength {
            expected_chars,
            actual_chars,
        } => format!("expected {expected_chars} lowercase hex chars, got {actual_chars}"),
        ExactHexError::InvalidDigit { .. } => {
            "expected lowercase hexadecimal digits only".to_string()
        }
    })?;
    let mut out = [0u8; N];
    hex::decode_to_slice(input, &mut out).map_err(|err| err.to_string())?;
    Ok(out)
}

pub(crate) fn decode_lower_hex_vec(input: &str) -> Result<Vec<u8>, String> {
    validate_signature_hex(input).map_err(|err| match err {
        SignatureHexError::Empty => "expected non-empty lowercase hex string".to_string(),
        SignatureHexError::OddLength { bytes } => {
            format!("expected even-length lowercase hex string, got {bytes} chars")
        }
        SignatureHexError::InvalidDigit { .. } => {
            "expected lowercase hexadecimal digits only".to_string()
        }
    })?;
    hex::decode(input).map_err(|err| err.to_string())
}

pub(crate) fn decode_lower_hex_var(input: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    validate_lower_hex_bounded(input, max_bytes).map_err(|err| match err {
        BoundedHexError::Empty => "expected non-empty lowercase hex string".to_string(),
        BoundedHexError::OddLength { chars } => {
            format!("expected even-length lowercase hex string, got {chars} chars")
        }
        BoundedHexError::ExceedsMaxBytes {
            actual_bytes,
            max_bytes,
        } => format!("hex payload length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"),
        BoundedHexError::InvalidDigit { .. } => {
            "expected lowercase hexadecimal digits only".to_string()
        }
    })?;
    hex::decode(input).map_err(|err| err.to_string())
}

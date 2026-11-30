//! Strict lowercase-hex decoders shared by every trust-anchor codec in this crate.

fn ensure_lower_hex_digits(input: &str) -> Result<(), String> {
    if !input
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("expected lowercase hexadecimal digits only".to_string());
    }
    Ok(())
}

pub(crate) fn decode_lower_hex_fixed<const N: usize>(input: &str) -> Result<[u8; N], String> {
    let expected_len = N * 2;
    if input.len() != expected_len {
        return Err(format!(
            "expected {expected_len} lowercase hex chars, got {}",
            input.len()
        ));
    }
    ensure_lower_hex_digits(input)?;
    let mut out = [0u8; N];
    hex::decode_to_slice(input, &mut out).map_err(|err| err.to_string())?;
    Ok(out)
}

pub(crate) fn decode_lower_hex_vec(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("expected non-empty lowercase hex string".to_string());
    }
    if !input.len().is_multiple_of(2) {
        return Err(format!(
            "expected even-length lowercase hex string, got {} chars",
            input.len()
        ));
    }
    ensure_lower_hex_digits(input)?;
    hex::decode(input).map_err(|err| err.to_string())
}

pub(crate) fn decode_lower_hex_var(input: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("expected non-empty lowercase hex string".to_string());
    }
    if !input.len().is_multiple_of(2) {
        return Err(format!(
            "expected even-length lowercase hex string, got {} chars",
            input.len()
        ));
    }
    let byte_len = input.len() / 2;
    if byte_len > max_bytes {
        return Err(format!(
            "hex payload length {byte_len} bytes exceeds maximum {max_bytes} bytes"
        ));
    }
    ensure_lower_hex_digits(input)?;
    hex::decode(input).map_err(|err| err.to_string())
}

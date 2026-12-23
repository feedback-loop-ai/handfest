//! HMAC-SHA-256 for 32-byte keys (RFC 2104) over the hash that the rest of the core uses.

use sha2::{Digest, Sha256};

/// Block size of SHA-256 in bytes.
const BLOCK: usize = 64;

/// The authentication code of `message` under `key`.
pub(super) fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let inner = Sha256::new()
        .chain_update(pad(key, 0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(key, 0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

fn pad(key: &[u8; 32], byte: u8) -> [u8; BLOCK] {
    let mut block = [byte; BLOCK];
    for (at, key) in block.iter_mut().zip(key) {
        *at ^= key;
    }
    block
}

/// Compares two codes without stopping at the first byte that differs.
pub(super) fn same_code(one: &[u8; 32], two: &[u8; 32]) -> bool {
    let difference = one.iter().zip(two).fold(0, |seen, (one, two)| {
        core::hint::black_box(seen | (one ^ two))
    });
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::encode_lower_hex;

    fn key(bytes: &[u8]) -> [u8; 32] {
        let mut key = [0; 32];
        key[..bytes.len()].copy_from_slice(bytes);
        key
    }

    /// The cases of RFC 4231 whose keys have at most 32 bytes. HMAC pads a shorter key with zeros.
    #[test]
    fn published_vectors_hold() {
        let counting: [u8; 25] = core::array::from_fn(|at| u8::try_from(at + 1).unwrap());
        let vectors: [(&[u8], &[u8], &str); 4] = [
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
                &counting,
                &[0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
        ];
        for (secret, message, code) in vectors {
            assert_eq!(encode_lower_hex(&hmac_sha256(&key(secret), message)), code);
        }
    }

    #[test]
    fn codes_are_the_same_only_when_every_byte_is() {
        let code = [7; 32];
        assert!(same_code(&code, &code));
        for at in 0..32 {
            let mut other = code;
            other[at] ^= 1;
            assert!(!same_code(&code, &other), "byte {at}");
        }
    }
}

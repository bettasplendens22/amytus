//! Fixed-size wire records (PROTOCOL.md §5).
//!
//! Every record is exactly [`RECORD_LEN`] bytes; ciphertext length is
//! metadata, so padding is mandatory and lives INSIDE the AEAD plaintext
//! (`payload_len (2) ‖ payload ‖ zeros`) where it is indistinguishable from
//! content. No cleartext type bytes, no key IDs, no version fields.

use std::error::Error;
use std::fmt;

use crate::crypto::outer::{NONCE_LEN, TAG_LEN};

/// Every wire record is exactly this long.
pub const RECORD_LEN: usize = 2048;
/// ML-KEM-768 ciphertext length (FIPS 203) — the init record prefix.
pub const KEM_CIPHERTEXT_LEN: usize = 1088;
/// Length prefix inside the padded plaintext.
const LEN_PREFIX: usize = 2;

/// Padded inner plaintext of a session record:
/// `RECORD_LEN - nonce - tag`.
pub const SESSION_INNER_LEN: usize = RECORD_LEN - NONCE_LEN - TAG_LEN;
/// Padded inner plaintext of an init record:
/// `RECORD_LEN - kem_ct - nonce - tag`.
pub const INIT_INNER_LEN: usize = RECORD_LEN - KEM_CIPHERTEXT_LEN - NONCE_LEN - TAG_LEN;
/// Largest payload a session record can carry.
pub const MAX_SESSION_PAYLOAD: usize = SESSION_INNER_LEN - LEN_PREFIX;
/// Largest payload an init record can carry (the Olm PreKey message).
pub const MAX_INIT_PAYLOAD: usize = INIT_INNER_LEN - LEN_PREFIX;

/// Envelope framing failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// Payload does not fit the fixed inner size.
    Oversize,
    /// Padded plaintext is inconsistent (bad length prefix).
    Malformed,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize => f.write_str("payload exceeds fixed record capacity"),
            Self::Malformed => f.write_str("padded plaintext is inconsistent"),
        }
    }
}

impl Error for EnvelopeError {}

/// Pads `payload` to exactly `padded_len`: `len (2, BE) ‖ payload ‖ zeros`.
pub fn pad(payload: &[u8], padded_len: usize) -> Result<Vec<u8>, EnvelopeError> {
    if payload.len() + LEN_PREFIX > padded_len {
        return Err(EnvelopeError::Oversize);
    }
    let mut out = vec![0u8; padded_len];
    let len = payload.len() as u16;
    out[..LEN_PREFIX].copy_from_slice(&len.to_be_bytes());
    out[LEN_PREFIX..LEN_PREFIX + payload.len()].copy_from_slice(payload);
    Ok(out)
}

/// Recovers the payload from a padded plaintext. Never panics on arbitrary
/// input (fuzz target surface).
pub fn unpad(padded: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    if padded.len() < LEN_PREFIX {
        return Err(EnvelopeError::Malformed);
    }
    let len = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    if LEN_PREFIX + len > padded.len() {
        return Err(EnvelopeError::Malformed);
    }
    Ok(padded[LEN_PREFIX..LEN_PREFIX + len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_unpad_round_trips() {
        let payload = b"hello padded world";
        let padded = pad(payload, SESSION_INNER_LEN).expect("pad");
        assert_eq!(padded.len(), SESSION_INNER_LEN);
        assert_eq!(unpad(&padded).expect("unpad"), payload);
    }

    #[test]
    fn empty_payload_round_trips() {
        let padded = pad(b"", INIT_INNER_LEN).expect("pad");
        assert_eq!(unpad(&padded).expect("unpad"), b"");
    }

    #[test]
    fn oversize_payload_is_rejected() {
        let too_big = vec![0u8; MAX_SESSION_PAYLOAD + 1];
        assert!(matches!(
            pad(&too_big, SESSION_INNER_LEN),
            Err(EnvelopeError::Oversize)
        ));
    }

    #[test]
    fn max_payload_exactly_fits() {
        let max = vec![0xAB; MAX_SESSION_PAYLOAD];
        let padded = pad(&max, SESSION_INNER_LEN).expect("pad");
        assert_eq!(unpad(&padded).expect("unpad"), max);
    }

    #[test]
    fn inconsistent_length_prefix_is_rejected() {
        let mut padded = pad(b"x", SESSION_INNER_LEN).expect("pad");
        // Claim a length larger than the buffer.
        padded[0] = 0xFF;
        padded[1] = 0xFF;
        assert!(matches!(unpad(&padded), Err(EnvelopeError::Malformed)));
    }

    #[test]
    fn arbitrary_input_never_panics() {
        let mut noise = [0u8; SESSION_INNER_LEN];
        for round in 0..200usize {
            getrandom::fill(&mut noise).expect("randomness");
            let _ = unpad(&noise);
            let _ = unpad(&noise[..round % noise.len()]);
        }
    }
}

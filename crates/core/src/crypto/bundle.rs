//! Contact bundle (PROTOCOL.md §2): the payload a contact card carries.
//!
//! Fixed binary layout, one Ed25519 signature over a domain-separation
//! context ‖ version byte ‖ Curve25519 key ‖ fallback key ‖ ML-KEM key —
//! the version byte is covered too. The bundle travels out-of-band only —
//! never on the wire.

use std::error::Error;
use std::fmt;

use ml_kem::ml_kem_768::EncapsulationKey;
use vodozemac::olm::Account;
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};

/// Bundle format version (out-of-band only; never on the wire).
pub const BUNDLE_VERSION: u8 = 1;
/// ML-KEM-768 public (encapsulation) key length (FIPS 203).
pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
/// Ed25519 signature length.
pub const SIGNATURE_LEN: usize = 64;
/// Serialized bundle length:
/// `version(1) ‖ ed25519(32) ‖ curve25519(32) ‖ fallback(32) ‖ pqk(1184) ‖ sig(64)`.
pub const BUNDLE_LEN: usize = 1 + 32 + 32 + 32 + MLKEM768_PUBLIC_KEY_LEN + SIGNATURE_LEN;

const SIGNING_CONTEXT: &[u8] = b"am-v1/bundle";

/// Bundle parsing/issuing failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum BundleError {
    /// Serialized bundle has the wrong length.
    Length,
    /// Unknown bundle format version.
    Version,
    /// A key failed to parse.
    Key,
    /// The ML-KEM public key failed validation.
    PqKey,
    /// The signature failed to parse or verify.
    Signature,
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length => f.write_str("bundle has wrong length"),
            Self::Version => f.write_str("unknown bundle version"),
            Self::Key => f.write_str("bundle key failed to parse"),
            Self::PqKey => f.write_str("ML-KEM public key failed validation"),
            Self::Signature => f.write_str("bundle signature invalid"),
        }
    }
}

impl Error for BundleError {}

/// A parsed, signature-verified contact bundle.
pub struct ContactBundle {
    /// Ed25519 identity key — the root of trust, verified via safety numbers.
    pub identity_ed25519: Ed25519PublicKey,
    /// Curve25519 identity key (Olm 3DH + outer-layer binding).
    pub identity_curve25519: Curve25519PublicKey,
    /// Olm fallback key (reusable one-time key; a shared card cannot be
    /// exhausted or race two scanners).
    pub fallback_key: Curve25519PublicKey,
    /// ML-KEM-768 encapsulation key for the post-quantum outer layer.
    pub pq_key: [u8; MLKEM768_PUBLIC_KEY_LEN],
    signature: Ed25519Signature,
}

fn signed_payload(
    curve_ik: &Curve25519PublicKey,
    fallback: &Curve25519PublicKey,
    pq_key: &[u8; MLKEM768_PUBLIC_KEY_LEN],
) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(SIGNING_CONTEXT.len() + 1 + 32 + 32 + MLKEM768_PUBLIC_KEY_LEN);
    message.extend_from_slice(SIGNING_CONTEXT);
    message.push(BUNDLE_VERSION);
    message.extend_from_slice(curve_ik.as_bytes());
    message.extend_from_slice(fallback.as_bytes());
    message.extend_from_slice(pq_key);
    message
}

impl ContactBundle {
    /// Issues a bundle for `account`, generating the fallback key if none
    /// exists yet (unpublished fallback keys are reused across issuances).
    pub(crate) fn issue(
        account: &mut Account,
        pq_key: &[u8; MLKEM768_PUBLIC_KEY_LEN],
    ) -> Result<Self, BundleError> {
        let fallback = match account.fallback_key().into_values().next() {
            Some(key) => key,
            None => {
                account.generate_fallback_key();
                account
                    .fallback_key()
                    .into_values()
                    .next()
                    .ok_or(BundleError::Key)?
            }
        };

        let identity_keys = account.identity_keys();
        let message = signed_payload(&identity_keys.curve25519, &fallback, pq_key);
        let signature = account.sign(&message);

        Ok(Self {
            identity_ed25519: identity_keys.ed25519,
            identity_curve25519: identity_keys.curve25519,
            fallback_key: fallback,
            pq_key: *pq_key,
            signature,
        })
    }

    /// Serializes to the fixed card layout.
    pub fn to_bytes(&self) -> [u8; BUNDLE_LEN] {
        let mut out = [0u8; BUNDLE_LEN];
        out[0] = BUNDLE_VERSION;
        out[1..33].copy_from_slice(self.identity_ed25519.as_bytes());
        out[33..65].copy_from_slice(self.identity_curve25519.as_bytes());
        out[65..97].copy_from_slice(self.fallback_key.as_bytes());
        out[97..97 + MLKEM768_PUBLIC_KEY_LEN].copy_from_slice(&self.pq_key);
        out[BUNDLE_LEN - SIGNATURE_LEN..].copy_from_slice(&self.signature.to_bytes());
        out
    }

    /// Parses and verifies a serialized bundle. Rejects wrong length,
    /// unknown version, malformed keys, an invalid ML-KEM key, and any
    /// signature mismatch. Never panics on arbitrary input (fuzzed).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        if bytes.len() != BUNDLE_LEN {
            return Err(BundleError::Length);
        }
        if bytes[0] != BUNDLE_VERSION {
            return Err(BundleError::Version);
        }

        let ed_bytes: &[u8; 32] = bytes[1..33].try_into().map_err(|_| BundleError::Length)?;
        let identity_ed25519 =
            Ed25519PublicKey::from_slice(ed_bytes).map_err(|_| BundleError::Key)?;
        let identity_curve25519 =
            Curve25519PublicKey::from_slice(&bytes[33..65]).map_err(|_| BundleError::Key)?;
        let fallback_key =
            Curve25519PublicKey::from_slice(&bytes[65..97]).map_err(|_| BundleError::Key)?;

        let pq_key: [u8; MLKEM768_PUBLIC_KEY_LEN] = bytes[97..97 + MLKEM768_PUBLIC_KEY_LEN]
            .try_into()
            .map_err(|_| BundleError::Length)?;
        // FIPS 203 encapsulation-key check (modulus/encoding validation).
        if EncapsulationKey::new(&pq_key.into()).is_err() {
            return Err(BundleError::PqKey);
        }

        let signature = Ed25519Signature::from_slice(&bytes[BUNDLE_LEN - SIGNATURE_LEN..])
            .map_err(|_| BundleError::Signature)?;

        let message = signed_payload(&identity_curve25519, &fallback_key, &pq_key);
        identity_ed25519
            .verify(&message, &signature)
            .map_err(|_| BundleError::Signature)?;

        Ok(Self {
            identity_ed25519,
            identity_curve25519,
            fallback_key,
            pq_key,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::identity::Identity;

    fn bundle_bytes() -> [u8; BUNDLE_LEN] {
        let mut id = Identity::generate().expect("generate");
        id.bundle().expect("bundle").to_bytes()
    }

    #[test]
    fn round_trips_through_serialization() {
        let mut id = Identity::generate().expect("generate");
        let bundle = id.bundle().expect("bundle");
        let bytes = bundle.to_bytes();
        assert_eq!(bytes.len(), BUNDLE_LEN);

        let parsed = ContactBundle::from_bytes(&bytes).expect("parse");
        assert_eq!(
            parsed.identity_curve25519.to_bytes(),
            bundle.identity_curve25519.to_bytes()
        );
        assert_eq!(
            parsed.fallback_key.to_bytes(),
            bundle.fallback_key.to_bytes()
        );
        assert_eq!(parsed.pq_key, bundle.pq_key);
    }

    #[test]
    fn tampered_pq_key_is_rejected() {
        let mut bytes = bundle_bytes();
        bytes[200] ^= 0x01; // inside the pq_key region
        assert!(matches!(
            ContactBundle::from_bytes(&bytes),
            Err(BundleError::Signature) | Err(BundleError::PqKey)
        ));
    }

    #[test]
    fn tampered_identity_key_is_rejected() {
        let mut bytes = bundle_bytes();
        bytes[40] ^= 0x01; // inside the curve25519 identity key
        assert!(matches!(
            ContactBundle::from_bytes(&bytes),
            Err(BundleError::Signature) | Err(BundleError::Key)
        ));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let mut bytes = bundle_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        assert!(matches!(
            ContactBundle::from_bytes(&bytes),
            Err(BundleError::Signature)
        ));
    }

    #[test]
    fn wrong_length_and_version_are_rejected() {
        assert!(matches!(
            ContactBundle::from_bytes(&[0u8; 10]),
            Err(BundleError::Length)
        ));

        let mut bytes = bundle_bytes();
        bytes[0] = 0xFF;
        assert!(matches!(
            ContactBundle::from_bytes(&bytes),
            Err(BundleError::Version)
        ));
    }

    #[test]
    fn arbitrary_input_never_panics() {
        // Mini-fuzz on stable: the parser must fail cleanly, never panic.
        let mut noise = [0u8; BUNDLE_LEN];
        for round in 0..200u32 {
            getrandom::fill(&mut noise).expect("randomness");
            noise[0] = if round % 2 == 0 {
                BUNDLE_VERSION
            } else {
                noise[0]
            };
            let _ = ContactBundle::from_bytes(&noise);
            let _ = ContactBundle::from_bytes(&noise[..round as usize % BUNDLE_LEN]);
        }
    }
}

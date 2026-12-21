//! Post-quantum outer layer (PROTOCOL.md §3–§4).
//!
//! Every Olm ciphertext travels wrapped in XChaCha20-Poly1305 under
//! directional keys derived from the ML-KEM-768 shared secret and bound to
//! both parties' Curve25519 identity keys. This layer is what a quantum
//! adversary still faces after breaking every X25519 term of Olm's key
//! agreement (PQXDH-class scope — see THREAT_MODEL.md §3). Classical FS/PCS
//! come from the Olm Double Ratchet running underneath, untouched.
//!
//! Two key kinds exist (PROTOCOL.md §3): the single **init key**, bound to
//! the responder only, sealing the one init record; and the **directional
//! session keys**, bound to both identities, sealing everything after.

use std::cmp::Ordering;
use std::error::Error;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::bundle::MLKEM768_PUBLIC_KEY_LEN;
use crate::protocol::envelope::KEM_CIPHERTEXT_LEN;

/// ML-KEM-768 shared secrets are 32 bytes (FIPS 203).
pub const SHARED_SECRET_LEN: usize = 32;
/// XChaCha20-Poly1305 key length.
pub const OUTER_KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 extended nonce length.
pub const NONCE_LEN: usize = 24;
/// Poly1305 authentication tag length.
pub const TAG_LEN: usize = 16;
/// Curve25519 identity public keys are 32 bytes.
pub const IDENTITY_KEY_LEN: usize = 32;

const INFO_A2B: &[u8] = b"am-v1/pq-outer/a2b";
const INFO_B2A: &[u8] = b"am-v1/pq-outer/b2a";
const INFO_INIT: &[u8] = b"am-v1/pq-init";
const INFO_REKEY_LO: &[u8] = b"am-v1/pq-rekey/lo";
const INFO_REKEY_HI: &[u8] = b"am-v1/pq-rekey/hi";

/// Big-endian `u64` re-key epoch.
const EPOCH_LEN: usize = 8;
/// SHA-256 digest length.
const DIGEST_LEN: usize = 32;
/// Per-exchange context bound into both re-key labels:
/// `epoch (8) ‖ SHA-256(ek) (32) ‖ SHA-256(ct) (32)`.
const REKEY_CONTEXT_LEN: usize = EPOCH_LEN + 2 * DIGEST_LEN;

/// Role this endpoint played during session establishment (PROTOCOL.md §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Scanned the peer's bundle and encapsulated to its ML-KEM key.
    Initiator,
    /// Published the bundle and decapsulated the incoming `kem_ct`.
    Responder,
}

/// Outer-layer failures. Deliberately unspecific on the open path: telling
/// callers *why* authentication failed would hand an oracle to whoever
/// feeds us records.
#[derive(Debug)]
#[non_exhaustive]
pub enum OuterError {
    /// The record is too short to contain a nonce and a tag.
    Malformed,
    /// Key derivation failed: a re-key between equal identities, or an
    /// HKDF expand error (cannot happen for the fixed output length; kept
    /// as an error instead of a panic path).
    Derive,
    /// Sealing failed (nonce generation or AEAD internals).
    Seal,
    /// Authentication failed: wrong key, wrong direction, or tampering.
    Open,
}

impl fmt::Display for OuterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("outer record too short"),
            Self::Derive => f.write_str("outer key derivation failed"),
            Self::Seal => f.write_str("outer seal failed"),
            Self::Open => f.write_str("outer authentication failed"),
        }
    }
}

impl Error for OuterError {}

/// A 32-byte AEAD key. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct OuterKey([u8; OUTER_KEY_LEN]);

/// Seals `plaintext` under `key`: `nonce ‖ ciphertext`, fresh 24-byte
/// random nonce per record (collision-safe at XChaCha20's nonce size).
/// Crate-internal: also the sealing primitive for encrypted storage, which
/// binds the record's context via `aad`. Wire records pass an
/// empty AAD — byte-identical to sealing without one.
pub(crate) fn seal_with(
    key: &[u8; OUTER_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, OuterError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| OuterError::Seal)?;

    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| OuterError::Seal)?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| OuterError::Seal)?;

    let mut record = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    record.extend_from_slice(&nonce);
    record.extend_from_slice(&ciphertext);
    Ok(record)
}

/// Opens a `nonce ‖ ciphertext` record under `key` with the given `aad`.
pub(crate) fn open_with(
    key: &[u8; OUTER_KEY_LEN],
    aad: &[u8],
    record: &[u8],
) -> Result<Vec<u8>, OuterError> {
    if record.len() < NONCE_LEN + TAG_LEN {
        return Err(OuterError::Malformed);
    }
    let (nonce, ciphertext) = record.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| OuterError::Malformed)?;

    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| OuterError::Open)?;
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| OuterError::Open)
}

/// The directional outer AEAD for one established session.
///
/// Holds exactly two keys: one to seal outbound records, one to open
/// inbound ones. Static for the session lifetime in v1 (PROTOCOL.md §3):
/// the protocol does not re-key sessions yet. [`rekey`](Self::rekey) is the
/// derivation step for that; it returns a fresh layer and leaves this one
/// untouched.
pub struct OuterLayer {
    seal_key: OuterKey,
    open_key: OuterKey,
}

impl OuterLayer {
    /// Derives both directional keys (PROTOCOL.md §3 step 5).
    ///
    /// The HKDF salt binds both Curve25519 identity keys in
    /// initiator-then-responder order, so a `kem_ct` captured from one
    /// pairing derives useless keys in any other (mix-and-match rejection).
    /// The caller owns `ss` and must zeroize it after this returns — the
    /// handshake controls the secret's lifetime, not this module.
    pub fn derive(
        role: Role,
        ss: &[u8; SHARED_SECRET_LEN],
        initiator_ik: &[u8; IDENTITY_KEY_LEN],
        responder_ik: &[u8; IDENTITY_KEY_LEN],
    ) -> Result<Self, OuterError> {
        let mut salt = [0u8; 2 * IDENTITY_KEY_LEN];
        salt[..IDENTITY_KEY_LEN].copy_from_slice(initiator_ik);
        salt[IDENTITY_KEY_LEN..].copy_from_slice(responder_ik);

        let hk = Hkdf::<Sha256>::new(Some(&salt), ss);
        let mut a2b = OuterKey([0u8; OUTER_KEY_LEN]);
        let mut b2a = OuterKey([0u8; OUTER_KEY_LEN]);
        hk.expand(INFO_A2B, &mut a2b.0)
            .map_err(|_| OuterError::Derive)?;
        hk.expand(INFO_B2A, &mut b2a.0)
            .map_err(|_| OuterError::Derive)?;

        Ok(match role {
            Role::Initiator => Self {
                seal_key: a2b,
                open_key: b2a,
            },
            Role::Responder => Self {
                seal_key: b2a,
                open_key: a2b,
            },
        })
    }

    /// Derives the next directional key pair from this one and a fresh
    /// ML-KEM-768 exchange (`ek`, `ct`, shared secret `ss`).
    ///
    /// The new secret is MIXED with both current keys (HKDF salt
    /// `K_lo ‖ K_hi`, ordered by identity) rather than replacing them, so a
    /// weak or failed KEM step can never leave the session worse off than
    /// before. Each direction gets its own label, and `epoch` plus SHA-256
    /// of `ek` and `ct` bind the derived keys to this one exchange. `self`
    /// is not modified: the caller decides how long the old layer stays
    /// usable. Equal identities are rejected. Caller zeroizes `ss`.
    pub fn rekey(
        &self,
        own_ik: &[u8; IDENTITY_KEY_LEN],
        peer_ik: &[u8; IDENTITY_KEY_LEN],
        epoch: u64,
        ek: &[u8; MLKEM768_PUBLIC_KEY_LEN],
        ct: &[u8; KEM_CIPHERTEXT_LEN],
        ss: &[u8; SHARED_SECRET_LEN],
    ) -> Result<Self, OuterError> {
        let own_is_lo = match own_ik.cmp(peer_ik) {
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => return Err(OuterError::Derive),
        };
        let (k_lo, k_hi) = if own_is_lo {
            (&self.seal_key, &self.open_key)
        } else {
            (&self.open_key, &self.seal_key)
        };

        let mut salt = Zeroizing::new([0u8; 2 * OUTER_KEY_LEN]);
        salt[..OUTER_KEY_LEN].copy_from_slice(&k_lo.0);
        salt[OUTER_KEY_LEN..].copy_from_slice(&k_hi.0);
        let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), ss);

        let mut context = [0u8; REKEY_CONTEXT_LEN];
        context[..EPOCH_LEN].copy_from_slice(&epoch.to_be_bytes());
        context[EPOCH_LEN..EPOCH_LEN + DIGEST_LEN].copy_from_slice(&Sha256::digest(ek));
        context[EPOCH_LEN + DIGEST_LEN..].copy_from_slice(&Sha256::digest(ct));

        let expand = |label: &[u8]| -> Result<OuterKey, OuterError> {
            let mut info = Vec::with_capacity(label.len() + REKEY_CONTEXT_LEN);
            info.extend_from_slice(label);
            info.extend_from_slice(&context);
            let mut derived = OuterKey([0u8; OUTER_KEY_LEN]);
            hk.expand(&info, &mut derived.0)
                .map_err(|_| OuterError::Derive)?;
            Ok(derived)
        };
        let lo = expand(INFO_REKEY_LO)?;
        let hi = expand(INFO_REKEY_HI)?;

        Ok(if own_is_lo {
            Self {
                seal_key: lo,
                open_key: hi,
            }
        } else {
            Self {
                seal_key: hi,
                open_key: lo,
            }
        })
    }

    /// Exports both keys for encrypted persistence: `seal_key ‖ open_key`.
    /// The caller MUST store this only inside the encrypted store.
    pub(crate) fn export(&self) -> [u8; 2 * OUTER_KEY_LEN] {
        let mut out = [0u8; 2 * OUTER_KEY_LEN];
        out[..OUTER_KEY_LEN].copy_from_slice(&self.seal_key.0);
        out[OUTER_KEY_LEN..].copy_from_slice(&self.open_key.0);
        out
    }

    /// Rebuilds the layer from an [`export`](Self::export) blob.
    pub(crate) fn import(bytes: &[u8; 2 * OUTER_KEY_LEN]) -> Self {
        let mut seal_key = OuterKey([0u8; OUTER_KEY_LEN]);
        let mut open_key = OuterKey([0u8; OUTER_KEY_LEN]);
        seal_key.0.copy_from_slice(&bytes[..OUTER_KEY_LEN]);
        open_key.0.copy_from_slice(&bytes[OUTER_KEY_LEN..]);
        Self { seal_key, open_key }
    }

    /// Seals `plaintext` for the outbound direction: `nonce ‖ ciphertext`.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, OuterError> {
        seal_with(&self.seal_key.0, b"", plaintext)
    }

    /// Opens an inbound `nonce ‖ ciphertext` record.
    pub fn open(&self, record: &[u8]) -> Result<Vec<u8>, OuterError> {
        open_with(&self.open_key.0, b"", record)
    }
}

/// Single-key AEAD for the init record (PROTOCOL.md §3 step 4).
///
/// Bound to the responder identity only: when the responder opens the init
/// record the initiator's identity is still inside the sealed payload, and
/// binding to the responder alone is sufficient — only the responder can
/// decapsulate `kem_ct` in the first place.
pub struct InitSeal {
    key: OuterKey,
}

impl InitSeal {
    /// Derives the init key from the KEM shared secret and the responder's
    /// Curve25519 identity key. Caller zeroizes `ss` when done with it.
    pub fn derive(
        ss: &[u8; SHARED_SECRET_LEN],
        responder_ik: &[u8; IDENTITY_KEY_LEN],
    ) -> Result<Self, OuterError> {
        let hk = Hkdf::<Sha256>::new(Some(responder_ik), ss);
        let mut key = OuterKey([0u8; OUTER_KEY_LEN]);
        hk.expand(INFO_INIT, &mut key.0)
            .map_err(|_| OuterError::Derive)?;
        Ok(Self { key })
    }

    /// Seals the init payload: `nonce ‖ ciphertext`.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, OuterError> {
        seal_with(&self.key.0, b"", plaintext)
    }

    /// Opens an init payload record.
    pub fn open(&self, record: &[u8]) -> Result<Vec<u8>, OuterError> {
        open_with(&self.key.0, b"", record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS: [u8; SHARED_SECRET_LEN] = [0x11; SHARED_SECRET_LEN];
    const IK_A: [u8; IDENTITY_KEY_LEN] = [0xAA; IDENTITY_KEY_LEN];
    const IK_B: [u8; IDENTITY_KEY_LEN] = [0xBB; IDENTITY_KEY_LEN];
    const EK: [u8; MLKEM768_PUBLIC_KEY_LEN] = [0x22; MLKEM768_PUBLIC_KEY_LEN];
    const CT: [u8; KEM_CIPHERTEXT_LEN] = [0x33; KEM_CIPHERTEXT_LEN];
    const REKEY_SS: [u8; SHARED_SECRET_LEN] = [0x44; SHARED_SECRET_LEN];

    fn pair() -> (OuterLayer, OuterLayer) {
        let a = OuterLayer::derive(Role::Initiator, &SS, &IK_A, &IK_B).expect("derive");
        let b = OuterLayer::derive(Role::Responder, &SS, &IK_A, &IK_B).expect("derive");
        (a, b)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn round_trips_in_both_directions() {
        let (a, b) = pair();

        let to_b = a.seal(b"ping").expect("seal a->b");
        assert_eq!(b.open(&to_b).expect("open at b"), b"ping");

        let to_a = b.seal(b"pong").expect("seal b->a");
        assert_eq!(a.open(&to_a).expect("open at a"), b"pong");
    }

    #[test]
    fn directions_are_isolated() {
        let (a, _b) = pair();
        // A sealing for B must not be able to open its own record: seal and
        // open keys differ per direction.
        let record = a.seal(b"ping").expect("seal");
        assert!(matches!(a.open(&record), Err(OuterError::Open)));
    }

    #[test]
    fn identity_binding_rejects_mix_and_match() {
        let a = OuterLayer::derive(Role::Initiator, &SS, &IK_A, &IK_B).expect("derive");
        // Same shared secret, different claimed identities — the PROTOCOL.md
        // §3 salt binding must make the keys incompatible.
        let ik_c = [0xCC; IDENTITY_KEY_LEN];
        let b_wrong = OuterLayer::derive(Role::Responder, &SS, &ik_c, &IK_B).expect("derive");

        let record = a.seal(b"ping").expect("seal");
        assert!(matches!(b_wrong.open(&record), Err(OuterError::Open)));
    }

    #[test]
    fn wrong_shared_secret_fails_to_open() {
        let a = OuterLayer::derive(Role::Initiator, &SS, &IK_A, &IK_B).expect("derive");
        let other_ss = [0x22; SHARED_SECRET_LEN];
        let b_wrong = OuterLayer::derive(Role::Responder, &other_ss, &IK_A, &IK_B).expect("derive");

        let record = a.seal(b"ping").expect("seal");
        assert!(matches!(b_wrong.open(&record), Err(OuterError::Open)));
    }

    #[test]
    fn tampered_record_is_rejected() {
        let (a, b) = pair();
        let mut record = a.seal(b"ping").expect("seal");
        let last = record.len() - 1;
        record[last] ^= 0x01;
        assert!(matches!(b.open(&record), Err(OuterError::Open)));
    }

    #[test]
    fn truncated_record_is_malformed() {
        let (_a, b) = pair();
        let too_short = vec![0u8; NONCE_LEN + TAG_LEN - 1];
        assert!(matches!(b.open(&too_short), Err(OuterError::Malformed)));
    }

    #[test]
    fn nonces_are_fresh_per_seal() {
        let (a, _b) = pair();
        let r1 = a.seal(b"ping").expect("seal");
        let r2 = a.seal(b"ping").expect("seal");
        assert_ne!(r1, r2, "two seals of identical plaintext must differ");
    }

    #[test]
    fn init_seal_round_trips_and_binds_responder() {
        let init_a = InitSeal::derive(&SS, &IK_B).expect("derive");
        let init_b = InitSeal::derive(&SS, &IK_B).expect("derive");

        let record = init_a.seal(b"prekey").expect("seal");
        assert_eq!(init_b.open(&record).expect("open"), b"prekey");

        // Wrong responder identity must derive an incompatible init key.
        let init_wrong = InitSeal::derive(&SS, &IK_A).expect("derive");
        assert!(matches!(init_wrong.open(&record), Err(OuterError::Open)));
    }

    #[test]
    fn derivation_is_stable_kat() {
        // Snapshot KAT (PROTOCOL.md §6.2): fixed inputs must always derive
        // these exact keys. A failure here means the derivation changed —
        // which is a protocol break, not a refactor.
        let a = OuterLayer::derive(Role::Initiator, &SS, &IK_A, &IK_B).expect("derive");
        assert_eq!(
            hex(&a.seal_key.0),
            "eabeb565cdecafcd5251bce81d9c22a54b30652d3b8f2d103d0cb3b40ad87963",
            "a2b key drifted"
        );
        assert_eq!(
            hex(&a.open_key.0),
            "5b14d33bb7720e360676945705dc0a3ff6227f37c704a2a169debdf2a109a114",
            "b2a key drifted"
        );
    }

    /// Re-keys `layer` at epoch 1 with the shared test exchange.
    fn rekey_once(
        layer: &OuterLayer,
        own_ik: &[u8; IDENTITY_KEY_LEN],
        peer_ik: &[u8; IDENTITY_KEY_LEN],
    ) -> OuterLayer {
        layer
            .rekey(own_ik, peer_ik, 1, &EK, &CT, &REKEY_SS)
            .expect("rekey")
    }

    /// Derives the handshake pair for the given identities, then re-keys
    /// both sides with the shared test exchange.
    fn rekeyed_pair(
        initiator_ik: &[u8; IDENTITY_KEY_LEN],
        responder_ik: &[u8; IDENTITY_KEY_LEN],
    ) -> (OuterLayer, OuterLayer) {
        let a =
            OuterLayer::derive(Role::Initiator, &SS, initiator_ik, responder_ik).expect("derive");
        let b =
            OuterLayer::derive(Role::Responder, &SS, initiator_ik, responder_ik).expect("derive");
        let new_a = rekey_once(&a, initiator_ik, responder_ik);
        let new_b = rekey_once(&b, responder_ik, initiator_ik);
        (new_a, new_b)
    }

    /// Asserts that a record sealed by `sender` does not open at `receiver`.
    fn assert_rejects(sender: &OuterLayer, receiver: &OuterLayer) {
        let record = sender.seal(b"ping").expect("seal");
        assert!(matches!(receiver.open(&record), Err(OuterError::Open)));
    }

    #[test]
    fn rekey_is_mirrored() {
        // Both identity orderings: initiator smaller, then initiator larger.
        for (initiator_ik, responder_ik) in [(IK_A, IK_B), (IK_B, IK_A)] {
            let (a, b) = rekeyed_pair(&initiator_ik, &responder_ik);

            let to_b = a.seal(b"ping").expect("seal a->b");
            assert_eq!(b.open(&to_b).expect("open at b"), b"ping");

            let to_a = b.seal(b"pong").expect("seal b->a");
            assert_eq!(a.open(&to_a).expect("open at a"), b"pong");

            assert_rejects(&a, &a);
            assert_rejects(&b, &b);
        }
    }

    #[test]
    fn rekey_changes_both_keys_and_retires_the_old_ones() {
        let (old_a, old_b) = pair();
        let (new_a, new_b) = rekeyed_pair(&IK_A, &IK_B);

        assert_rejects(&old_a, &new_b);
        assert_rejects(&old_b, &new_a);
        assert_rejects(&new_a, &old_b);
        assert_rejects(&new_b, &old_a);
    }

    #[test]
    fn rekey_binds_epoch_transcript_and_secret() {
        let (a, b) = pair();
        let new_a = rekey_once(&a, &IK_A, &IK_B);

        let mut other_ek = EK;
        other_ek[0] ^= 0x01;
        let mut other_ct = CT;
        other_ct[0] ^= 0x01;
        let mut other_ss = REKEY_SS;
        other_ss[0] ^= 0x01;
        let old_ss = [0x55; SHARED_SECRET_LEN];
        let other_old = OuterLayer::derive(Role::Responder, &old_ss, &IK_A, &IK_B).expect("derive");

        let variants = [
            b.rekey(&IK_B, &IK_A, 2, &EK, &CT, &REKEY_SS),
            b.rekey(&IK_B, &IK_A, 1, &other_ek, &CT, &REKEY_SS),
            b.rekey(&IK_B, &IK_A, 1, &EK, &other_ct, &REKEY_SS),
            b.rekey(&IK_B, &IK_A, 1, &EK, &CT, &other_ss),
            other_old.rekey(&IK_B, &IK_A, 1, &EK, &CT, &REKEY_SS),
        ];
        for variant in variants {
            let new_b = variant.expect("rekey b");
            assert_rejects(&new_a, &new_b);
            assert_rejects(&new_b, &new_a);
        }
    }

    #[test]
    fn rekey_rejects_equal_identities() {
        let (a, _b) = pair();
        assert!(matches!(
            a.rekey(&IK_A, &IK_A, 1, &EK, &CT, &REKEY_SS),
            Err(OuterError::Derive)
        ));
    }

    #[test]
    fn rekey_derivation_is_stable_kat() {
        // Snapshot KAT: the handshake layer from `derivation_is_stable_kat`,
        // re-keyed with fixed inputs, must always derive these exact keys.
        // IK_A < IK_B, so the initiator seals with K_lo and opens with K_hi.
        let (a, _b) = pair();
        let new_a = rekey_once(&a, &IK_A, &IK_B);
        assert_eq!(
            hex(&new_a.seal_key.0),
            "74691f31f09245a27a5107511f2b1cac45bf859476d686b350c76933adc39173",
            "re-keyed lo key drifted"
        );
        assert_eq!(
            hex(&new_a.open_key.0),
            "a64b5b72a351d82e9db910993848f5e5c821782321e5d99e95ca62332fdc156d",
            "re-keyed hi key drifted"
        );
    }
}

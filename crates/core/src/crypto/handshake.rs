//! Session establishment (PROTOCOL.md §3): building and parsing the init
//! record. `respond` consumes attacker-controlled bytes and is a
//! first-class fuzz target — it must never panic.

use std::error::Error;
use std::fmt;

use ml_kem::kem::Decapsulate;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use vodozemac::olm::{OlmMessage, PreKeyMessage, SessionConfig};
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::envelope::{self, INIT_INNER_LEN, KEM_CIPHERTEXT_LEN, RECORD_LEN};

use super::bundle::ContactBundle;
use super::identity::Identity;
use super::outer::{InitSeal, OuterError, OuterLayer, Role, SHARED_SECRET_LEN};
use super::session::EstablishedSession;

/// Handshake failures. `respond` errors are deliberately coarse: this path
/// processes attacker-controlled input.
#[derive(Debug)]
#[non_exhaustive]
pub enum HandshakeError {
    /// The OS randomness source failed.
    Randomness,
    /// The record is structurally invalid.
    Malformed,
    /// Outer-layer sealing/opening failed.
    Outer(OuterError),
    /// Olm session creation or encryption failed.
    Olm,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Randomness => f.write_str("OS randomness source failed"),
            Self::Malformed => f.write_str("malformed init record"),
            Self::Outer(e) => write!(f, "outer layer failed: {e}"),
            Self::Olm => f.write_str("olm session establishment failed"),
        }
    }
}

impl Error for HandshakeError {}

/// Initiator side: establishes the session and produces the complete
/// 2048-byte init record
/// (`kem_ct ‖ nonce ‖ AEAD_{K_init}(padded PreKey message)`), which carries
/// `first_plaintext` as the first ratcheted message.
pub fn initiate(
    identity: &mut Identity,
    bundle: &ContactBundle,
    first_plaintext: &[u8],
) -> Result<(EstablishedSession, Vec<u8>), HandshakeError> {
    let mut olm = identity
        .account
        .create_outbound_session(
            SessionConfig::version_1(),
            bundle.identity_curve25519,
            bundle.fallback_key,
        )
        .map_err(|_| HandshakeError::Olm)?;

    let prekey_bytes = match olm
        .encrypt(first_plaintext)
        .map_err(|_| HandshakeError::Olm)?
    {
        OlmMessage::PreKey(message) => message.to_bytes(),
        // A fresh outbound session always emits PreKey messages.
        OlmMessage::Normal(_) => return Err(HandshakeError::Olm),
    };

    // The bundle parser already validated the key, but rebuild defensively:
    // `EncapsulationKey::new` re-runs the FIPS 203 encoding check.
    let pq_key =
        EncapsulationKey::new(&bundle.pq_key.into()).map_err(|_| HandshakeError::Malformed)?;
    // `encapsulate_deterministic` fed with FRESH OS randomness per call —
    // exactly the uniform-bytes contract its docs require. Chosen over the
    // rng-trait path to avoid a rand_core dependency.
    let mut randomness = [0u8; 32];
    getrandom::fill(&mut randomness).map_err(|_| HandshakeError::Randomness)?;
    let (kem_ct, mut shared) = pq_key.encapsulate_deterministic(&randomness.into());
    randomness.zeroize();

    // `Zeroizing` instead of manual calls: every return path — including the
    // `?` ones below — wipes the shared secret on drop.
    let mut ss = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    ss.copy_from_slice(shared.as_slice());
    shared.as_mut_slice().zeroize();

    let initiator_ik = identity.curve25519_identity();
    let responder_ik = bundle.identity_curve25519.to_bytes();

    let init = InitSeal::derive(&ss, &responder_ik).map_err(HandshakeError::Outer)?;
    let outer = OuterLayer::derive(Role::Initiator, &ss, &initiator_ik, &responder_ik)
        .map_err(HandshakeError::Outer)?;

    let padded =
        envelope::pad(&prekey_bytes, INIT_INNER_LEN).map_err(|_| HandshakeError::Malformed)?;
    let sealed = init.seal(&padded).map_err(HandshakeError::Outer)?;

    let mut record = Vec::with_capacity(RECORD_LEN);
    record.extend_from_slice(kem_ct.as_slice());
    record.extend_from_slice(&sealed);
    debug_assert_eq!(record.len(), RECORD_LEN);

    Ok((EstablishedSession::new(olm, outer), record))
}

/// What a successful [`respond`] yields.
pub struct RespondOutcome {
    /// The freshly established session.
    pub session: EstablishedSession,
    /// The first plaintext carried inside the handshake.
    pub first_plaintext: Vec<u8>,
    /// The initiator's Curve25519 identity key — authenticated by Olm's
    /// 3DH, not self-claimed.
    pub peer_identity: [u8; 32],
}

/// Responder side: parses a 2048-byte init record, establishes the inbound
/// session, and returns it with the first plaintext.
///
/// Never panics on arbitrary input — fuzz target.
pub fn respond(identity: &mut Identity, record: &[u8]) -> Result<RespondOutcome, HandshakeError> {
    if record.len() != RECORD_LEN {
        return Err(HandshakeError::Malformed);
    }
    let (ct_bytes, sealed) = record.split_at(KEM_CIPHERTEXT_LEN);
    let ct_array: [u8; KEM_CIPHERTEXT_LEN] =
        ct_bytes.try_into().map_err(|_| HandshakeError::Malformed)?;
    let kem_ct = Ciphertext::from(ct_array);

    // Rebuilt from the 64-byte seed; decapsulation is infallible by design
    // (FIPS 203 implicit rejection yields a pseudorandom secret on bad ct,
    // which then simply fails the outer-layer AEAD below).
    let pq_secret = DecapsulationKey::from_seed(identity.pq_secret.0.into());
    let mut shared = pq_secret.decapsulate(&kem_ct);
    // `Zeroizing`: every `?` below wipes the shared secret on drop.
    let mut ss = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    ss.copy_from_slice(shared.as_slice());
    shared.as_mut_slice().zeroize();

    let own_ik = identity.curve25519_identity();
    let init = InitSeal::derive(&ss, &own_ik).map_err(HandshakeError::Outer)?;
    let padded = init.open(sealed).map_err(HandshakeError::Outer)?;
    let prekey_bytes = envelope::unpad(&padded).map_err(|_| HandshakeError::Malformed)?;
    let prekey = PreKeyMessage::from_bytes(&prekey_bytes).map_err(|_| HandshakeError::Malformed)?;
    let their_ik = prekey.identity_key();

    let inbound = identity
        .account
        .create_inbound_session(SessionConfig::version_1(), their_ik, &prekey)
        // Olm rejected the PreKey message (bad keys, wrong config).
        .map_err(|_| HandshakeError::Olm)?;

    let outer = OuterLayer::derive(Role::Responder, &ss, &their_ik.to_bytes(), &own_ik)
        .map_err(HandshakeError::Outer)?;

    Ok(RespondOutcome {
        session: EstablishedSession::new(inbound.session, outer),
        first_plaintext: inbound.plaintext,
        peer_identity: their_ik.to_bytes(),
    })
}

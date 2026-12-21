//! An established session: the Olm Double Ratchet running under the
//! post-quantum outer layer (PROTOCOL.md §4), producing and consuming
//! fixed-size wire records (§5).
//!
//! The outer layer is re-keyed in numbered epochs (epoch 0 = handshake
//! keys). One epoch is a three-step exchange carried inside ordinary
//! session records: the initiator offers a fresh ML-KEM-768 encapsulation
//! key, the responder answers with a ciphertext, and both derive the next
//! key pair with [`OuterLayer::rekey`]. Nobody seals under new keys before
//! it knows the peer can open them: the initiator switches when it gets
//! the ciphertext (the responder already holds the new keys), the
//! responder switches when the first record under the new keys arrives.

use std::cmp::Ordering;
use std::error::Error;
use std::fmt;

use ml_kem::kem::Decapsulate;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use sha2::{Digest, Sha256};
use vodozemac::olm::{OlmMessage, Session};
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::envelope::{self, KEM_CIPHERTEXT_LEN, RECORD_LEN, SESSION_INNER_LEN};

use super::bundle::MLKEM768_PUBLIC_KEY_LEN;
use super::identity::{MLKEM_SEED_LEN, public_from_seed};
use super::outer::{IDENTITY_KEY_LEN, OUTER_KEY_LEN, OuterError, OuterLayer, SHARED_SECRET_LEN};

/// Big-endian `u64` epoch in the export layout.
const EPOCH_LEN: usize = 8;
/// One exported layer: `seal_key ‖ open_key`.
const LAYER_LEN: usize = 2 * OUTER_KEY_LEN;
/// SHA-256 digest of the encapsulation key a pending answer belongs to.
const EK_DIGEST_LEN: usize = 32;
/// Fixed export prefix: `epoch ‖ current layer ‖ confirmed ‖ slot tag`.
const HEADER_LEN: usize = EPOCH_LEN + LAYER_LEN + 1 + 1;
/// Export body of a pending next layer: `layer ‖ epoch ‖ ek digest ‖ ct`.
const NEXT_BODY_LEN: usize = LAYER_LEN + EPOCH_LEN + EK_DIGEST_LEN + KEM_CIPHERTEXT_LEN;
/// Export body of an outstanding offer: `epoch ‖ seed`.
const OFFER_BODY_LEN: usize = EPOCH_LEN + MLKEM_SEED_LEN;

const SLOT_EMPTY: u8 = 0;
const SLOT_PREVIOUS: u8 = 1;
const SLOT_NEXT: u8 = 2;
const FLAG_ABSENT: u8 = 0;
const FLAG_PRESENT: u8 = 1;

/// Session-record failures. Coarse on the open path (attacker-controlled
/// input; also probed benignly during trial dispatch).
#[derive(Debug)]
#[non_exhaustive]
pub enum SessionError {
    /// Record or inner framing is structurally invalid.
    Malformed,
    /// Outer layer rejected the record.
    Outer(OuterError),
    /// Olm rejected the inner message.
    Olm,
    /// A re-key step failed (randomness source or key derivation).
    Rekey,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed session record"),
            Self::Outer(e) => write!(f, "outer layer failed: {e}"),
            Self::Olm => f.write_str("olm decryption failed"),
            Self::Rekey => f.write_str("outer layer re-key failed"),
        }
    }
}

impl Error for SessionError {}

/// Turn rule for re-key epochs: the party with the numerically smaller
/// Curve25519 identity key (byte-wise comparison) initiates odd epochs, the
/// larger one even epochs. Equal identities initiate nothing.
pub fn initiates_epoch(
    epoch: u64,
    own_ik: &[u8; IDENTITY_KEY_LEN],
    peer_ik: &[u8; IDENTITY_KEY_LEN],
) -> bool {
    let odd = epoch % 2 == 1;
    match own_ik.cmp(peer_ik) {
        Ordering::Less => odd,
        Ordering::Greater => !odd,
        Ordering::Equal => false,
    }
}

/// Our re-key offer for one epoch: a fresh ML-KEM-768 encapsulation key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyOffer {
    /// The epoch this offer opens.
    pub epoch: u64,
    /// The encapsulation key the peer must answer.
    pub ek: [u8; MLKEM768_PUBLIC_KEY_LEN],
}

/// Which keys opened an inbound record, and what that changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenedUnder {
    /// The current keys; nothing changed.
    Current,
    /// The current keys, for the first time since we switched to them: the
    /// peer has switched too.
    Confirmed,
    /// The previous epoch's keys, kept for records still in flight.
    Previous,
    /// The pending next keys: the peer has switched, so we switched too.
    Promoted,
}

/// The responder's pending next layer: opening only, until the peer seals
/// under it.
struct PendingNext {
    layer: OuterLayer,
    epoch: u64,
    ek_digest: [u8; EK_DIGEST_LEN],
    ct: [u8; KEM_CIPHERTEXT_LEN],
}

/// The one extra opening layer a session may hold besides the current one.
enum Slot {
    Empty,
    Previous(OuterLayer),
    Next(Box<PendingNext>),
}

/// Our outstanding offer as initiator. The seed is the only secret; the
/// encapsulation key is re-expanded from it on demand.
struct PendingOffer {
    epoch: u64,
    seed: Zeroizing<[u8; MLKEM_SEED_LEN]>,
}

/// Which layer authenticated a record (before any state change).
enum Opener {
    Current,
    Previous,
    Next,
}

/// Bounds-checked reader over an export blob.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], SessionError> {
        let (head, tail) = self
            .rest
            .split_at_checked(len)
            .ok_or(SessionError::Malformed)?;
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], SessionError> {
        let bytes = self.take(N)?;
        bytes.try_into().map_err(|_| SessionError::Malformed)
    }

    fn byte(&mut self) -> Result<u8, SessionError> {
        Ok(self.array::<1>()?[0])
    }

    fn epoch(&mut self) -> Result<u64, SessionError> {
        Ok(u64::from_be_bytes(self.array::<EPOCH_LEN>()?))
    }

    fn layer(&mut self) -> Result<OuterLayer, SessionError> {
        let mut keys = Zeroizing::new([0u8; LAYER_LEN]);
        keys.copy_from_slice(self.take(LAYER_LEN)?);
        Ok(OuterLayer::import(&keys))
    }

    fn seed(&mut self) -> Result<Zeroizing<[u8; MLKEM_SEED_LEN]>, SessionError> {
        let mut seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        seed.copy_from_slice(self.take(MLKEM_SEED_LEN)?);
        Ok(seed)
    }
}

/// Appends one layer's keys, wiping the temporary copy.
fn put_layer(out: &mut Vec<u8>, layer: &OuterLayer) {
    let keys = Zeroizing::new(layer.export());
    out.extend_from_slice(keys.as_slice());
}

/// Decrypts an encrypted Olm pickle.
fn olm_from_pickle(pickled: &[u8], pickle_key: &[u8; 32]) -> Result<Session, SessionError> {
    let pickled = std::str::from_utf8(pickled).map_err(|_| SessionError::Malformed)?;
    let pickle = vodozemac::olm::SessionPickle::from_encrypted(pickled, pickle_key)
        .map_err(|_| SessionError::Malformed)?;
    Ok(Session::from_pickle(pickle))
}

/// One 1:1 session: Olm ratchet + directional outer AEAD, re-keyed in
/// epochs. Holds at most two opening layers at any time.
pub struct EstablishedSession {
    olm: Session,
    /// Current layer: the only one that ever seals.
    outer: OuterLayer,
    epoch: u64,
    slot: Slot,
    offer: Option<PendingOffer>,
    /// Whether the peer has been seen sealing under the current layer.
    confirmed: bool,
}

impl EstablishedSession {
    pub(crate) fn new(olm: Session, outer: OuterLayer) -> Self {
        Self {
            olm,
            outer,
            epoch: 0,
            slot: Slot::Empty,
            offer: None,
            confirmed: true,
        }
    }

    /// Globally unique Olm session id (base64).
    pub fn session_id(&self) -> String {
        self.olm.session_id()
    }

    /// Current outer-layer epoch (0 = handshake keys).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Exports the full session state for encrypted persistence.
    /// Integers are big-endian:
    ///
    /// ```text
    /// epoch (8) ‖ current seal key (32) ‖ current open key (32) ‖
    /// confirmed (1: 0 | 1) ‖ slot tag (1: 0 none, 1 previous, 2 next) ‖
    ///   [tag 1: seal key (32) ‖ open key (32)]
    ///   [tag 2: seal key (32) ‖ open key (32) ‖ epoch (8) ‖
    ///           SHA-256(ek) (32) ‖ ct (1088)] ‖
    /// offer flag (1: 0 | 1) ‖ [flag 1: epoch (8) ‖ ML-KEM seed (64)] ‖
    /// encrypted Olm pickle (utf-8, the rest)
    /// ```
    ///
    /// The blob holds key material: store it only inside the encrypted
    /// store.
    pub fn export(&self, pickle_key: &[u8; 32]) -> Vec<u8> {
        let pickled = self.olm.pickle().encrypt(pickle_key);
        let slot_len = match &self.slot {
            Slot::Empty => 0,
            Slot::Previous(_) => LAYER_LEN,
            Slot::Next(_) => NEXT_BODY_LEN,
        };
        let offer_len = if self.offer.is_some() {
            OFFER_BODY_LEN
        } else {
            0
        };
        // Exact capacity: no reallocation leaves stray copies of keys.
        let mut out = Vec::with_capacity(HEADER_LEN + slot_len + 1 + offer_len + pickled.len());

        out.extend_from_slice(&self.epoch.to_be_bytes());
        put_layer(&mut out, &self.outer);
        out.push(u8::from(self.confirmed));
        match &self.slot {
            Slot::Empty => out.push(SLOT_EMPTY),
            Slot::Previous(layer) => {
                out.push(SLOT_PREVIOUS);
                put_layer(&mut out, layer);
            }
            Slot::Next(next) => {
                out.push(SLOT_NEXT);
                put_layer(&mut out, &next.layer);
                out.extend_from_slice(&next.epoch.to_be_bytes());
                out.extend_from_slice(&next.ek_digest);
                out.extend_from_slice(&next.ct);
            }
        }
        match &self.offer {
            None => out.push(FLAG_ABSENT),
            Some(offer) => {
                out.push(FLAG_PRESENT);
                out.extend_from_slice(&offer.epoch.to_be_bytes());
                out.extend_from_slice(offer.seed.as_slice());
            }
        }
        out.extend_from_slice(pickled.as_bytes());
        out
    }

    /// Rebuilds a session from an [`export`](Self::export) blob. Strict:
    /// unknown tags or flags, truncated input, or an inconsistent re-key
    /// state are rejected as [`SessionError::Malformed`].
    pub fn import(bytes: &[u8], pickle_key: &[u8; 32]) -> Result<Self, SessionError> {
        let mut reader = Reader { rest: bytes };
        let epoch = reader.epoch()?;
        let outer = reader.layer()?;
        let confirmed = match reader.byte()? {
            FLAG_ABSENT => false,
            FLAG_PRESENT => true,
            _ => return Err(SessionError::Malformed),
        };
        let slot = match reader.byte()? {
            SLOT_EMPTY => Slot::Empty,
            SLOT_PREVIOUS => Slot::Previous(reader.layer()?),
            SLOT_NEXT => {
                let layer = reader.layer()?;
                let next_epoch = reader.epoch()?;
                let ek_digest = reader.array::<EK_DIGEST_LEN>()?;
                let ct = reader.array::<KEM_CIPHERTEXT_LEN>()?;
                Slot::Next(Box::new(PendingNext {
                    layer,
                    epoch: next_epoch,
                    ek_digest,
                    ct,
                }))
            }
            _ => return Err(SessionError::Malformed),
        };
        let offer = match reader.byte()? {
            FLAG_ABSENT => None,
            FLAG_PRESENT => {
                let offer_epoch = reader.epoch()?;
                let seed = reader.seed()?;
                Some(PendingOffer {
                    epoch: offer_epoch,
                    seed,
                })
            }
            _ => return Err(SessionError::Malformed),
        };

        // A pending answer and an own offer are mutually exclusive, and
        // both always target the epoch right after the current one.
        let following = epoch.checked_add(1);
        let consistent = match (&slot, &offer) {
            (Slot::Next(_), Some(_)) => false,
            (Slot::Next(next), None) => Some(next.epoch) == following,
            (_, Some(offer)) => Some(offer.epoch) == following,
            (_, None) => true,
        };
        if !consistent {
            return Err(SessionError::Malformed);
        }

        Ok(Self {
            olm: olm_from_pickle(reader.rest, pickle_key)?,
            outer,
            epoch,
            slot,
            offer,
            confirmed,
        })
    }

    /// Rebuilds a session from the earlier export layout
    /// `seal key (32) ‖ open key (32) ‖ encrypted Olm pickle (utf-8)`,
    /// which predates re-keying: the result is at epoch 0 with no re-key in
    /// progress.
    pub fn import_legacy(bytes: &[u8], pickle_key: &[u8; 32]) -> Result<Self, SessionError> {
        let mut reader = Reader { rest: bytes };
        let outer = reader.layer()?;
        let olm = olm_from_pickle(reader.rest, pickle_key)?;
        Ok(Self::new(olm, outer))
    }

    /// Encrypts one plaintext into a complete 2048-byte session record:
    /// `outer( pad( olm_type (1) ‖ olm_ciphertext ) )`. Always sealed under
    /// the current layer.
    pub fn seal_record(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SessionError> {
        let (message_type, ciphertext) = self
            .olm
            .encrypt(plaintext)
            .map_err(|_| SessionError::Olm)?
            .to_parts();

        let mut inner = Vec::with_capacity(1 + ciphertext.len());
        // The Olm message type stays INSIDE the AEAD — never on the wire.
        inner.push(u8::try_from(message_type).map_err(|_| SessionError::Malformed)?);
        inner.extend_from_slice(&ciphertext);

        let padded =
            envelope::pad(&inner, SESSION_INNER_LEN).map_err(|_| SessionError::Malformed)?;
        let record = self.outer.seal(&padded).map_err(SessionError::Outer)?;
        debug_assert_eq!(record.len(), RECORD_LEN);
        Ok(record)
    }

    /// Opens a 2048-byte session record. Fails cheaply (outer AEAD) for
    /// records that belong to other sessions — that property is what makes
    /// trial dispatch affordable. Never panics on arbitrary input.
    pub fn open_record(&mut self, record: &[u8]) -> Result<Vec<u8>, SessionError> {
        let (plaintext, _) = self.open_record_traced(record)?;
        Ok(plaintext)
    }

    /// Like [`open_record`](Self::open_record), and also reports which keys
    /// opened the record. Tries the current layer, then the extra one (at
    /// most two AEAD attempts; Olm is only reached once one succeeds).
    /// Re-key state changes only after Olm also accepted the message.
    pub fn open_record_traced(
        &mut self,
        record: &[u8],
    ) -> Result<(Vec<u8>, OpenedUnder), SessionError> {
        if record.len() != RECORD_LEN {
            return Err(SessionError::Malformed);
        }
        let (padded, opener) = match self.outer.open(record) {
            Ok(padded) => (padded, Opener::Current),
            Err(OuterError::Open) => self.open_with_slot(record)?,
            Err(e) => return Err(SessionError::Outer(e)),
        };
        let plaintext = self.decrypt_inner(&padded)?;

        let under = match opener {
            Opener::Current if self.confirmed => OpenedUnder::Current,
            Opener::Current => {
                self.confirmed = true;
                OpenedUnder::Confirmed
            }
            Opener::Previous => OpenedUnder::Previous,
            Opener::Next => {
                self.promote_next();
                OpenedUnder::Promoted
            }
        };
        Ok((plaintext, under))
    }

    /// Second and last AEAD attempt: the extra layer, if one is held.
    fn open_with_slot(&self, record: &[u8]) -> Result<(Vec<u8>, Opener), SessionError> {
        let (layer, opener) = match &self.slot {
            Slot::Empty => return Err(SessionError::Outer(OuterError::Open)),
            Slot::Previous(layer) => (layer, Opener::Previous),
            Slot::Next(next) => (&next.layer, Opener::Next),
        };
        let padded = layer.open(record).map_err(SessionError::Outer)?;
        Ok((padded, opener))
    }

    /// Unpads and Olm-decrypts an outer-opened record body.
    fn decrypt_inner(&mut self, padded: &[u8]) -> Result<Vec<u8>, SessionError> {
        let inner = envelope::unpad(padded).map_err(|_| SessionError::Malformed)?;
        if inner.is_empty() {
            return Err(SessionError::Malformed);
        }

        let message = OlmMessage::from_parts(usize::from(inner[0]), &inner[1..])
            .map_err(|_| SessionError::Malformed)?;
        self.olm.decrypt(&message).map_err(|_| SessionError::Olm)
    }

    /// Responder switch: the pending next layer becomes current, the old
    /// current one is kept for opening only.
    fn promote_next(&mut self) {
        match std::mem::replace(&mut self.slot, Slot::Empty) {
            Slot::Next(next) => {
                // Copied out through a wiped buffer, so that the boxed
                // layer drops in place and erases its keys on the heap.
                let layer = OuterLayer::import(&Zeroizing::new(next.layer.export()));
                self.slot = Slot::Previous(std::mem::replace(&mut self.outer, layer));
                self.epoch = next.epoch;
                self.confirmed = true;
            }
            other => self.slot = other,
        }
    }

    /// Starts (or repeats) our offer for the next epoch, if it is our turn.
    ///
    /// An outstanding offer is returned again unchanged: exactly one
    /// encapsulation key exists per epoch. A new one is generated only when
    /// the turn rule ([`initiates_epoch`]) gives us the next epoch and we
    /// are not answering one of the peer's. Otherwise `Ok(None)`.
    pub fn rekey_offer(
        &mut self,
        own_ik: &[u8; IDENTITY_KEY_LEN],
        peer_ik: &[u8; IDENTITY_KEY_LEN],
    ) -> Result<Option<RekeyOffer>, SessionError> {
        if let Some(offer) = &self.offer {
            return Ok(Some(RekeyOffer {
                epoch: offer.epoch,
                ek: public_from_seed(&offer.seed),
            }));
        }
        let Some(epoch) = self.epoch.checked_add(1) else {
            return Ok(None);
        };
        if matches!(self.slot, Slot::Next(_)) || !initiates_epoch(epoch, own_ik, peer_ik) {
            return Ok(None);
        }

        let mut seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| SessionError::Rekey)?;
        let ek = public_from_seed(&seed);
        self.offer = Some(PendingOffer { epoch, seed });
        Ok(Some(RekeyOffer { epoch, ek }))
    }

    /// Answers the peer's offer for `epoch` with an ML-KEM-768 ciphertext.
    ///
    /// Ignored (`Ok(None)`, no state change) unless `epoch` is the next one,
    /// it is the peer's turn, and we hold no offer of our own; an invalid
    /// `ek` is ignored too. The first answer for an epoch is final: the same
    /// `ek` gets the same ciphertext again, a different one gets nothing.
    /// The derived layer is held for opening only; sealing keeps using the
    /// current keys until the peer is seen using the new ones.
    pub fn rekey_respond(
        &mut self,
        own_ik: &[u8; IDENTITY_KEY_LEN],
        peer_ik: &[u8; IDENTITY_KEY_LEN],
        epoch: u64,
        ek: &[u8; MLKEM768_PUBLIC_KEY_LEN],
    ) -> Result<Option<[u8; KEM_CIPHERTEXT_LEN]>, SessionError> {
        if self.epoch.checked_add(1) != Some(epoch)
            || self.offer.is_some()
            || !initiates_epoch(epoch, peer_ik, own_ik)
        {
            return Ok(None);
        }

        let mut ek_digest = [0u8; EK_DIGEST_LEN];
        ek_digest.copy_from_slice(&Sha256::digest(ek));
        if let Slot::Next(next) = &self.slot {
            let same_offer = next.epoch == epoch && next.ek_digest == ek_digest;
            return Ok(same_offer.then_some(next.ct));
        }

        // FIPS 203 encapsulation-key check, as for bundle keys.
        let Ok(pq_key) = EncapsulationKey::new(&(*ek).into()) else {
            return Ok(None);
        };
        // Fresh OS randomness per call, as in the handshake.
        let mut randomness = [0u8; 32];
        getrandom::fill(&mut randomness).map_err(|_| SessionError::Rekey)?;
        let (kem_ct, mut shared) = pq_key.encapsulate_deterministic(&randomness.into());
        randomness.zeroize();

        let mut ss = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        ss.copy_from_slice(shared.as_slice());
        shared.as_mut_slice().zeroize();

        let mut ct = [0u8; KEM_CIPHERTEXT_LEN];
        ct.copy_from_slice(kem_ct.as_slice());
        let layer = self
            .outer
            .rekey(own_ik, peer_ik, epoch, ek, &ct, &ss)
            .map_err(|_| SessionError::Rekey)?;

        self.slot = Slot::Next(Box::new(PendingNext {
            layer,
            epoch,
            ek_digest,
            ct,
        }));
        Ok(Some(ct))
    }

    /// Completes our offer for `epoch` with the peer's ciphertext and
    /// switches to the new keys at once (the peer already holds them). The
    /// old layer is kept for opening only and the offer's seed is erased.
    ///
    /// Returns `Ok(false)` (ignored) unless we hold an offer for `epoch`.
    pub fn rekey_finish(
        &mut self,
        own_ik: &[u8; IDENTITY_KEY_LEN],
        peer_ik: &[u8; IDENTITY_KEY_LEN],
        epoch: u64,
        ct: &[u8; KEM_CIPHERTEXT_LEN],
    ) -> Result<bool, SessionError> {
        let Some(offer) = self.offer.as_ref().filter(|offer| offer.epoch == epoch) else {
            return Ok(false);
        };
        // Decapsulation is infallible (FIPS 203 implicit rejection): a bad
        // ct derives keys the peer does not have, which never open.
        let dk = DecapsulationKey::from_seed((*offer.seed).into());
        let ek = public_from_seed(&offer.seed);
        let mut shared = dk.decapsulate(&Ciphertext::from(*ct));
        let mut ss = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        ss.copy_from_slice(shared.as_slice());
        shared.as_mut_slice().zeroize();

        let next = self
            .outer
            .rekey(own_ik, peer_ik, epoch, &ek, ct, &ss)
            .map_err(|_| SessionError::Rekey)?;
        self.slot = Slot::Previous(std::mem::replace(&mut self.outer, next));
        self.epoch = epoch;
        self.offer = None;
        self.confirmed = false;
        Ok(true)
    }

    /// Whether the previous epoch's keys are still held for opening.
    pub fn has_previous_keys(&self) -> bool {
        matches!(self.slot, Slot::Previous(_))
    }

    /// Drops the previous epoch's keys; records still sealed under them no
    /// longer open. No effect on a pending next layer.
    pub fn drop_previous_keys(&mut self) {
        if matches!(self.slot, Slot::Previous(_)) {
            self.slot = Slot::Empty;
        }
    }

    /// Whether a re-key is under way: our offer is outstanding, or we
    /// answered the peer's and wait for it to switch.
    pub fn rekey_in_progress(&self) -> bool {
        self.offer.is_some() || matches!(self.slot, Slot::Next(_))
    }

    /// Whether our own offer for the next epoch is outstanding (sent or
    /// not, and not yet answered).
    pub fn offer_pending(&self) -> bool {
        self.offer.is_some()
    }

    /// Whether we switched keys and have not yet seen the peer seal under
    /// them.
    pub fn awaiting_confirmation(&self) -> bool {
        !self.confirmed
    }

    /// Number of layers currently able to open records (1 or 2).
    pub fn opening_key_count(&self) -> usize {
        if matches!(self.slot, Slot::Empty) {
            1
        } else {
            2
        }
    }
}

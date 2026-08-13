//! An established session: the Olm Double Ratchet running under the
//! post-quantum outer layer (PROTOCOL.md §4), producing and consuming
//! fixed-size wire records (§5).

use std::error::Error;
use std::fmt;

use vodozemac::olm::{OlmMessage, Session};

use crate::protocol::envelope::{self, RECORD_LEN, SESSION_INNER_LEN};

use super::outer::{OuterError, OuterLayer};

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
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed session record"),
            Self::Outer(e) => write!(f, "outer layer failed: {e}"),
            Self::Olm => f.write_str("olm decryption failed"),
        }
    }
}

impl Error for SessionError {}

/// One 1:1 session: Olm ratchet + directional outer AEAD.
pub struct EstablishedSession {
    olm: Session,
    outer: OuterLayer,
}

impl EstablishedSession {
    pub(crate) fn new(olm: Session, outer: OuterLayer) -> Self {
        Self { olm, outer }
    }

    /// Globally unique Olm session id (base64).
    pub fn session_id(&self) -> String {
        self.olm.session_id()
    }

    /// Exports the session for encrypted persistence:
    /// `outer keys (64) ‖ encrypted Olm pickle (utf-8)`.
    pub fn export(&self, pickle_key: &[u8; 32]) -> Vec<u8> {
        let outer = self.outer.export();
        let pickled = self.olm.pickle().encrypt(pickle_key);
        let mut out = Vec::with_capacity(outer.len() + pickled.len());
        out.extend_from_slice(&outer);
        out.extend_from_slice(pickled.as_bytes());
        out
    }

    /// Rebuilds a session from an [`export`](Self::export) blob.
    pub fn import(bytes: &[u8], pickle_key: &[u8; 32]) -> Result<Self, SessionError> {
        const OUTER_EXPORT_LEN: usize = 64;
        if bytes.len() <= OUTER_EXPORT_LEN {
            return Err(SessionError::Malformed);
        }
        let outer_bytes: &[u8; OUTER_EXPORT_LEN] = bytes[..OUTER_EXPORT_LEN]
            .try_into()
            .map_err(|_| SessionError::Malformed)?;
        let pickled =
            std::str::from_utf8(&bytes[OUTER_EXPORT_LEN..]).map_err(|_| SessionError::Malformed)?;
        let pickle = vodozemac::olm::SessionPickle::from_encrypted(pickled, pickle_key)
            .map_err(|_| SessionError::Malformed)?;
        Ok(Self {
            olm: Session::from_pickle(pickle),
            outer: OuterLayer::import(outer_bytes),
        })
    }

    /// Encrypts one plaintext into a complete 2048-byte session record:
    /// `outer( pad( olm_type (1) ‖ olm_ciphertext ) )`.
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
        if record.len() != RECORD_LEN {
            return Err(SessionError::Malformed);
        }
        let padded = self.outer.open(record).map_err(SessionError::Outer)?;
        let inner = envelope::unpad(&padded).map_err(|_| SessionError::Malformed)?;
        if inner.is_empty() {
            return Err(SessionError::Malformed);
        }

        let message = OlmMessage::from_parts(usize::from(inner[0]), &inner[1..])
            .map_err(|_| SessionError::Malformed)?;
        self.olm.decrypt(&message).map_err(|_| SessionError::Olm)
    }
}

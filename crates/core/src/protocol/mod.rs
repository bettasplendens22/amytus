//! Protocol layer: fixed-size wire records and inbound dispatch.
//!
//! Dispatch is trial processing (PROTOCOL.md §5): a record carries no
//! cleartext type information, so receivers try known sessions first
//! (cheap outer-AEAD rejection) and fall back to treating the record as a
//! handshake init.

pub mod envelope;

use std::error::Error;
use std::fmt;

use crate::crypto::handshake::{self, HandshakeError};
use crate::crypto::identity::Identity;
use crate::crypto::session::EstablishedSession;

/// Result of dispatching one inbound record.
pub enum Inbound {
    /// A known session decrypted the record.
    Message {
        /// Index into the sessions slice that opened the record.
        session_index: usize,
        /// The decrypted payload.
        plaintext: Vec<u8>,
    },
    /// The record was a valid handshake init: a new session was created.
    NewSession {
        /// The freshly established session (caller stores it). Boxed: the
        /// session state is much larger than the other variant.
        session: Box<EstablishedSession>,
        /// The first message carried inside the handshake.
        first_plaintext: Vec<u8>,
        /// The initiator's Curve25519 identity (authenticated by Olm 3DH).
        peer_identity: [u8; 32],
    },
}

/// Dispatch failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum DispatchError {
    /// The record has the wrong length.
    Malformed,
    /// No session opened the record and it is not a valid handshake init.
    Unrecognized(HandshakeError),
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("record has wrong length"),
            Self::Unrecognized(e) => write!(f, "record not recognized: {e}"),
        }
    }
}

impl Error for DispatchError {}

/// Processes one inbound 2048-byte record by trial (PROTOCOL.md §5).
pub fn dispatch(
    identity: &mut Identity,
    sessions: &mut [EstablishedSession],
    record: &[u8],
) -> Result<Inbound, DispatchError> {
    if record.len() != envelope::RECORD_LEN {
        return Err(DispatchError::Malformed);
    }

    for (session_index, session) in sessions.iter_mut().enumerate() {
        if let Ok(plaintext) = session.open_record(record) {
            return Ok(Inbound::Message {
                session_index,
                plaintext,
            });
        }
    }

    match handshake::respond(identity, record) {
        Ok(outcome) => Ok(Inbound::NewSession {
            session: Box::new(outcome.session),
            first_plaintext: outcome.first_plaintext,
            peer_identity: outcome.peer_identity,
        }),
        Err(e) => Err(DispatchError::Unrecognized(e)),
    }
}

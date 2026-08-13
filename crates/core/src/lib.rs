//! am-core — the security-critical core of the amytus messenger.
//!
//! Layering, top to bottom:
//!
//! ```text
//! crypto    PQ-hybrid handshake (X25519 + ML-KEM-768) → Double Ratchet
//! protocol  session state machine + fixed-size envelope framing
//! transport `MixnetTransport` trait; Nym (Sphinx/SURB) implementation
//! storage   encrypted at-rest store (redb + XChaCha20-Poly1305, Argon2id)
//! ```
//!
//! Public-API rules (ADR D5b, see ARCHITECTURE.md): the embedder-facing
//! facade ([`messenger::Messenger`]) exposes only FFI-clean types, owns its
//! Tokio runtime internally, and takes the storage directory by injection.

// The workspace lints already forbid unsafe code; this local pragma makes
// the promise tamper-evident in THIS file: removing it — or the workspace
// inheritance — shows up in review.
#![forbid(unsafe_code)]

pub mod crypto;
pub mod messenger;
pub mod protocol;
pub mod storage;
pub mod transport;

//! Crypto layer (PROTOCOL.md governs this module).
//!
//! Architecture (ADR D7b): Olm sessions via `vodozemac`, unmodified, wrapped
//! in the post-quantum outer layer implemented here. Custom security-critical surface
//! is deliberately small: the outer layer, the contact bundle, and the
//! handshake glue. The handshake parser is a first-class fuzzing target.

pub mod bundle;
pub mod handshake;
pub mod identity;
pub mod outer;
pub mod session;

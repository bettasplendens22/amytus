//! Fuzz target: the handshake init-record parser (PROTOCOL.md §3/§5) —
//! the highest-value target: it consumes attacker-controlled bytes with
//! access to KEM decapsulation and Olm session creation.

#![no_main]

use std::sync::{Mutex, OnceLock};

use am_core::crypto::identity::Identity;
use libfuzzer_sys::fuzz_target;

static IDENTITY: OnceLock<Mutex<Identity>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let identity = IDENTITY.get_or_init(|| {
        Mutex::new(Identity::generate().expect("identity generation is infallible here"))
    });
    if let Ok(mut identity) = identity.lock() {
        let _ = am_core::crypto::handshake::respond(&mut identity, data);
    }
});

//! Fuzz target: the contact-bundle parser (PROTOCOL.md §2).
//! Must never panic or OOM on arbitrary input.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = am_core::crypto::bundle::ContactBundle::from_bytes(data);
});

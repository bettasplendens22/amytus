//! Fuzz target: the wire-format unpadding path (PROTOCOL.md §5).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = am_core::protocol::envelope::unpad(data);
});

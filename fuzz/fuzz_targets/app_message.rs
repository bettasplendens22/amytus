//! Fuzz target: the inner application-message decoder (PROTOCOL.md §5
//! kind registry).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    am_core::messenger::fuzz_decode_app_message(data);
});

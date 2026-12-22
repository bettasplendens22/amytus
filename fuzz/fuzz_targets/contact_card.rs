//! Fuzz target: the complete contact-card parser (PROTOCOL.md §2).
//! Must never panic or OOM on arbitrary input.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    am_core::messenger::fuzz_parse_contact_card(data);
});

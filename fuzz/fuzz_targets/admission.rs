#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ircord_e2ee::fuzz::admission(data));

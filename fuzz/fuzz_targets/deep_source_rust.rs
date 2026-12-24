//! libFuzzer entry for the `source_rust` target of `fuzz-local/src/targets.rs`.
#![no_main]

#[allow(unused_imports)]
use cuts_fuzz::common;
use libfuzzer_sys::fuzz_target;

#[path = "../../fuzz-local/src/targets.rs"]
mod targets;

fuzz_target!(|data: &[u8]| targets::libfuzzer("source_rust", data));

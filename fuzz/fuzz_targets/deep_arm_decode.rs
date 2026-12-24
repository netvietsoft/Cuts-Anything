//! libFuzzer entry for the `arm_decode` target of `fuzz-local/src/targets.rs`.
#![no_main]

#[allow(unused_imports)]
use cuts_fuzz::common;
use libfuzzer_sys::fuzz_target;

#[path = "../../fuzz-local/src/targets.rs"]
mod targets;

fuzz_target!(|data: &[u8]| targets::libfuzzer("arm_decode", data));

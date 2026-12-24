#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| cuts_fuzz::run("fuzz_win_driver_audit", data));

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| cuts_fuzz::run("dmg_block_map", data));

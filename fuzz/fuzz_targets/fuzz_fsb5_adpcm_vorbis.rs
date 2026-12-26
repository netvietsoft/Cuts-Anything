#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| cuts_fuzz::run("fuzz_fsb5_adpcm_vorbis", data));

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| did_webplus_fuzz::check_update_rules(data));

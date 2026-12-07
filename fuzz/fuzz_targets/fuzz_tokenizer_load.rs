#![no_main]
use libfuzzer_sys::fuzz_target;
use tuetoken_core::TueTokenizer;

fuzz_target!(|data: &[u8]| {
    let _ = TueTokenizer::from_json_bytes(data);
});

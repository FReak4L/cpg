#![no_main]

use cryptopay_server::routes::{WireEncoding, negotiate_encoding_values};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    let headers: Vec<&str> = raw.split('\n').collect();
    let result = negotiate_encoding_values(headers.iter().copied());
    if let Some(enc) = result {
        assert!(matches!(
            enc,
            WireEncoding::Brotli | WireEncoding::Gzip | WireEncoding::Identity
        ));
    }
});

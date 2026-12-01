#![no_main]

use cryptopay_server::i18n::Locale;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    if let Some(locale) = Locale::from_code(&raw) {
        let meta = locale.meta();
        assert_eq!(Locale::from_code(meta.code), Some(locale));
        assert!(locale.minified_json().starts_with('{'));
    }
});

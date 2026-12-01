#![no_main]

use cryptopay_crypto::reject_secret_material;
use cryptopay_risk::{FeedKind, normalize_addr, normalize_ip, parse_feed_bytes};
use cryptopay_types::{EvmAddress, TonAddress, TronAddress};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);

    if let Ok(addr) = EvmAddress::parse(&text) {
        let eip55 = addr.to_eip55();
        assert_eq!(EvmAddress::parse(&eip55), Ok(addr));
    }
    if let Ok(addr) = TronAddress::parse(&text) {
        let b58 = addr.to_base58();
        assert_eq!(TronAddress::parse_base58(&b58), Ok(addr));
    }
    if let Ok(addr) = TonAddress::parse(&text) {
        let uq = addr.to_non_bounceable_uq();
        assert_eq!(TonAddress::parse(&uq), Ok(addr));
    }

    let _ = reject_secret_material(&text);
    let _ = cryptopay_server::email_receipt::validate_strict_email(&text);
    for family in ["evm", "tron", "ton"] {
        let _ = normalize_addr(family, &text);
    }
    let _ = normalize_ip(&text);

    const KINDS: [FeedKind; 6] = [
        FeedKind::OfacEvmTxt,
        FeedKind::OfacTronTxt,
        FeedKind::MewDarklistJson,
        FeedKind::PhishingDomainsTxt,
        FeedKind::BadIpsTxt,
        FeedKind::SpamhausDropTxt,
    ];
    let kind = KINDS[data.first().copied().unwrap_or(0) as usize % KINDS.len()];
    let _ = parse_feed_bytes(kind, data);
});

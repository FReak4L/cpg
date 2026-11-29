//! Clean-Funds AML/KYT Risk Engine, `256 KiB` Lock-Free Threat Bloom Filter, Live On-Chain
//! Sanctions & Stablecoin Freeze Probers, Self-Hosted MIT `ALTCHA` Proof-of-Work,
//! Free Permissive Threat-Intel Feed Syncer, and Two-Way Anti-Phishing Sanitizer (`cryptopay-risk`).
//!
//! - `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` inherited from workspace.
//! - Zero bundled GPL/AGPL/CC-BY-NC code or datasets (strictly permissive built-in feeds).

pub mod altcha;
pub mod bloom;
pub mod error;
pub mod feeds;
pub mod goplus;
pub mod kyt_plugin;
pub mod onchain;
pub mod sanitize;
pub mod scoring;

pub use altcha::{
    AltchaChallenge, AltchaSolution, DEFAULT_ALTCHA_MAX_NUMBER, issue_altcha_challenge,
    solve_altcha_challenge, verify_altcha_solution,
};
pub use bloom::{BLOOM_BYTES, ThreatBloom, normalize_addr};
pub use error::RiskError;
pub use feeds::{
    DEFAULT_PERMISSIVE_FEEDS, FeedKind, MAX_FEED_BYTES, ParsedThreatRecords, PermissiveFeedSpec,
    build_bloom_from_records, fetch_bounded_bytes, fetch_bounded_bytes_unchecked_url,
    parse_feed_bytes,
};
pub use goplus::{
    GOPLUS_DEFAULT_BASE_URL, GoPlusFlags, parse_goplus_response, query_goplus_address_security,
};
pub use kyt_plugin::{
    KytCredentials, KytProviderKind, KytReport, KytScreeningPolicy, query_commercial_kyt,
    query_commercial_kyt_unchecked_url, should_invoke_commercial_kyt,
};
pub use onchain::{
    CHAINALYSIS_SANCTIONS_ORACLE, ETH_USDT_CONTRACT, OnChainScreenResult, TON_USDT_MASTER,
    TRON_USDT_CONTRACT, decode_abi_bool, screen_sender_onchain,
};
pub use sanitize::{extract_ascii_domain, sanitize_merchant_text, validate_allowed_host};
pub use scoring::{
    BehavioralRiskSignals, OnChainRiskSignals, RiskBand, RiskVerdict, evaluate_risk,
};

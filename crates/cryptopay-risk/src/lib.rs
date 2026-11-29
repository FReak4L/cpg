//! Clean-Funds AML/KYT Risk Engine, `256 KiB` Lock-Free Threat Bloom Filter, Live On-Chain
//! Sanctions & Stablecoin Freeze Probers, Self-Hosted MIT `ALTCHA` Proof-of-Work, and
//! Two-Way Anti-Phishing Sanitizer (`cryptopay-risk`).
//!
//! - `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` inherited from workspace.
//! - Zero bundled GPL/AGPL/CC-BY-NC code or datasets (strictly permissive built-in feeds).

pub mod altcha;
pub mod bloom;
pub mod error;
pub mod sanitize;
pub mod scoring;

pub use altcha::{
    AltchaChallenge, AltchaSolution, DEFAULT_ALTCHA_MAX_NUMBER, issue_altcha_challenge,
    solve_altcha_challenge, verify_altcha_solution,
};
pub use bloom::{BLOOM_BYTES, ThreatBloom, normalize_addr};
pub use error::RiskError;
pub use sanitize::{extract_ascii_domain, sanitize_merchant_text, validate_allowed_host};
pub use scoring::{
    BehavioralRiskSignals, OnChainRiskSignals, RiskBand, RiskVerdict, evaluate_risk,
};

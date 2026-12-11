use std::time::Duration;

use cryptopay_chains::{read_bounded_json, validate_public_url};
use cryptopay_types::Chain;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::error::RiskError;

const MAX_KYT_BYTES: usize = 128 * 1024;
const KYT_TIMEOUT: Duration = Duration::from_secs(4);

/// Supported optional operator-configured commercial KYT providers (disabled by default -> `$0/month`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KytProviderKind {
    AmlBot,
    MistTrack,
}

impl KytProviderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AmlBot => "amlbot",
            Self::MistTrack => "misttrack",
        }
    }
}

/// Cost-control gate for optional commercial KYT screening (defaults: disabled, `>= $100`, skip verified CEX).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KytScreeningPolicy {
    pub enabled: bool,
    pub min_usd_cents: u64,
    pub skip_verified_cex: bool,
}

impl Default for KytScreeningPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_usd_cents: 10_000,
            skip_verified_cex: true,
        }
    }
}

/// Returns `true` ONLY when commercial KYT is enabled, the invoice meets the USD floor, and
/// (when `skip_verified_cex` is set) the sender is not on our verified CEX hot-wallet allowlist.
pub const fn should_invoke_commercial_kyt(
    policy: &KytScreeningPolicy,
    invoice_usd_cents: u64,
    is_verified_cex_sender: bool,
) -> bool {
    if !policy.enabled {
        return false;
    }
    if invoice_usd_cents < policy.min_usd_cents {
        return false;
    }
    if policy.skip_verified_cex && is_verified_cex_sender {
        return false;
    }
    true
}

/// Normalized output returned by an optional commercial KYT provider (`0..=100` integer risk score).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KytReport {
    pub provider: String,
    pub risk_score_0_100: u8,
    pub summary: String,
}

/// Credentials held strictly in RAM (`Zeroizing`, redacted in `Debug`).
pub struct KytCredentials {
    pub kind: KytProviderKind,
    pub endpoint_url: String,
    pub api_key: Zeroizing<String>,
}

impl std::fmt::Debug for KytCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KytCredentials")
            .field("kind", &self.kind)
            .field("endpoint_url", &self.endpoint_url)
            .finish_non_exhaustive()
    }
}

/// Queries an operator-configured commercial KYT provider (`AMLBot` / `MistTrack`) enforcing HTTPS-only
/// pre-DNS URL validation and `128 KiB` bounded JSON decoding.
pub async fn query_commercial_kyt(
    client: &reqwest::Client,
    creds: &KytCredentials,
    chain: Chain,
    sender_address: &str,
    tx_hash: Option<&str>,
) -> Result<KytReport, RiskError> {
    let _ = validate_public_url(&creds.endpoint_url).map_err(|_| {
        RiskError::UnsafeInput("commercial KYT endpoint must be a valid public https:// URL")
    })?;
    query_commercial_kyt_unchecked_url(client, creds, chain, sender_address, tx_hash).await
}

/// Loopback-testable inner KYT requester (called after [`validate_public_url`] in production).
pub async fn query_commercial_kyt_unchecked_url(
    client: &reqwest::Client,
    creds: &KytCredentials,
    chain: Chain,
    sender_address: &str,
    tx_hash: Option<&str>,
) -> Result<KytReport, RiskError> {
    let key = creds.api_key.as_str().trim();
    if key.is_empty() || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(RiskError::UnsafeInput("invalid commercial KYT API key"));
    }
    let addr = sender_address.trim();
    if addr.is_empty() || addr.len() > 128 || addr.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(RiskError::UnsafeInput(
            "invalid sender address for commercial KYT",
        ));
    }
    let body = json!({
        "chain": chain.as_str(),
        "address": addr,
        "tx_hash": tx_hash,
    });
    let resp = client
        .post(&creds.endpoint_url)
        .timeout(KYT_TIMEOUT)
        .header("Authorization", format!("Bearer {key}"))
        .json(&body)
        .send()
        .await
        .map_err(|e| RiskError::UpstreamUnavailable {
            provider: creds.kind.as_str().to_owned(),
            detail: if e.is_timeout() {
                "timeout".to_owned()
            } else {
                "transport_error".to_owned()
            },
        })?
        .error_for_status()
        .map_err(|e| RiskError::UpstreamUnavailable {
            provider: creds.kind.as_str().to_owned(),
            detail: format!("http_status_{}", e.status().map_or(0, |s| s.as_u16())),
        })?;
    let val = read_bounded_json(resp, creds.kind.as_str(), MAX_KYT_BYTES)
        .await
        .map_err(|e| RiskError::UpstreamUnavailable {
            provider: creds.kind.as_str().to_owned(),
            detail: e.to_string(),
        })?;

    let raw_score = val
        .get("risk_score")
        .or_else(|| val.get("score"))
        .and_then(parse_kyt_score_ceil_0_100)
        .ok_or_else(|| RiskError::UpstreamUnavailable {
            provider: creds.kind.as_str().to_owned(),
            detail: "missing numeric risk_score".to_owned(),
        })?;
    let capped = raw_score.min(100);
    let summary = val
        .get("label")
        .or_else(|| val.get("summary"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("commercial_kyt")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    Ok(KytReport {
        provider: creds.kind.as_str().to_owned(),
        risk_score_0_100: capped,
        summary,
    })
}

/// Parses an integer or decimal JSON risk score (`82`, `82.5`, `"69.1"`) strictly via integer
/// parsing with ceiling rounding (ZERO floating-point arithmetic, fail-safe upward rounding!).
fn parse_kyt_score_ceil_0_100(val: &serde_json::Value) -> Option<u8> {
    let raw_str = match val {
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.trim().to_owned(),
        _ => return None,
    };
    if raw_str.is_empty() || raw_str.starts_with('-') {
        return None;
    }
    let clean = raw_str.strip_prefix('+').unwrap_or(&raw_str);
    let (int_part, frac_part) = match clean.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (clean, None),
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = int_part.parse::<u64>().ok()?;
    let bump = match frac_part {
        None => 0_u64,
        Some(f) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            u64::from(f.bytes().any(|b| b != b'0'))
        }
    };
    let ceiled = base.saturating_add(bump).min(100);
    u8::try_from(ceiled).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kyt_policy_defaults_to_zero_cost_and_skips_cex_or_small_orders() {
        let def = KytScreeningPolicy::default();
        assert!(!should_invoke_commercial_kyt(&def, 50_000, false));

        let enabled = KytScreeningPolicy {
            enabled: true,
            min_usd_cents: 10_000,
            skip_verified_cex: true,
        };
        assert!(!should_invoke_commercial_kyt(&enabled, 9_999, false));
        assert!(!should_invoke_commercial_kyt(&enabled, 50_000, true));
        assert!(should_invoke_commercial_kyt(&enabled, 10_000, false));
    }

    #[test]
    fn kyt_score_parser_handles_integers_and_decimal_ceil_without_floats() {
        assert_eq!(parse_kyt_score_ceil_0_100(&json!(75)), Some(75));
        assert_eq!(parse_kyt_score_ceil_0_100(&json!(69.1)), Some(70));
        assert_eq!(parse_kyt_score_ceil_0_100(&json!(69.00)), Some(69));
        assert_eq!(parse_kyt_score_ceil_0_100(&json!("82.4")), Some(83));
        assert_eq!(parse_kyt_score_ceil_0_100(&json!(150.5)), Some(100));
        assert_eq!(parse_kyt_score_ceil_0_100(&json!(-5)), None);
        assert_eq!(parse_kyt_score_ceil_0_100(&json!("nan")), None);
    }
}

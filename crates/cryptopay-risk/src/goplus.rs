use std::time::Duration;

use cryptopay_chains::read_bounded_json;
use cryptopay_types::{Chain, EvmAddress, TronAddress};
use serde::{Deserialize, Serialize};

use crate::error::RiskError;

/// Default zero-API-key `GoPlus` public security endpoint (live-verified `HTTP 200` on EVM + TRON).
pub const GOPLUS_DEFAULT_BASE_URL: &str = "https://api.gopluslabs.io";
const MAX_GOPLUS_BYTES: usize = 128 * 1024;
const GOPLUS_TIMEOUT: Duration = Duration::from_millis(2_500);

const SEVERE_GOPLUS_FIELDS: &[&str] = &[
    "sanctioned",
    "stealing_attack",
    "mixer",
    "money_laundering",
    "darkweb_transactions",
    "cybercrime",
    "blackmail_activities",
    "financial_crime",
];

const MEDIUM_GOPLUS_FIELDS: &[&str] = &[
    "phishing_activities",
    "blacklist_doubt",
    "gas_abuse",
    "honeypot_related_address",
    "fake_token",
    "malicious_mining_activities",
];

/// Parsed summary of `GoPlus` 20-flag address security evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoPlusFlags {
    pub severe_count: u8,
    pub medium_count: u8,
    pub triggered_names: Vec<String>,
}

/// Queries `GoPlus` free `/api/v1/address_security/{addr}?chain_id={id}` with strict `2.5s` timeout,
/// strict canonical address validation, `128 KiB` response cap, and HTTP-200 soft-error detection (`code != 1`).
/// Returns empty flags cleanly for unsupported chains (`TON`).
pub async fn query_goplus_address_security(
    client: &reqwest::Client,
    base_url: &str,
    chain: Chain,
    address: &str,
) -> Result<GoPlusFlags, RiskError> {
    let Some(chain_id) = goplus_chain_id(chain) else {
        return Ok(GoPlusFlags::default());
    };
    let clean_addr = if chain.is_evm() {
        EvmAddress::parse(address)
            .map_err(|_| RiskError::UnsafeInput("invalid EVM address for GoPlus query"))?
            .to_eip55()
    } else {
        TronAddress::parse_base58(address)
            .map_err(|_| RiskError::UnsafeInput("invalid TRON address for GoPlus query"))?
            .to_base58()
    };
    let url = format!(
        "{}/api/v1/address_security/{clean_addr}?chain_id={chain_id}",
        base_url.trim_end_matches('/')
    );
    let resp = client
        .get(&url)
        .timeout(GOPLUS_TIMEOUT)
        .send()
        .await
        .map_err(|e| RiskError::UpstreamUnavailable {
            provider: "goplus".to_owned(),
            detail: if e.is_timeout() {
                "timeout".to_owned()
            } else {
                "transport_error".to_owned()
            },
        })?
        .error_for_status()
        .map_err(|e| RiskError::UpstreamUnavailable {
            provider: "goplus".to_owned(),
            detail: format!("http_status_{}", e.status().map_or(0, |s| s.as_u16())),
        })?;
    let json_val = read_bounded_json(resp, "goplus", MAX_GOPLUS_BYTES)
        .await
        .map_err(|e| RiskError::UpstreamUnavailable {
            provider: "goplus".to_owned(),
            detail: e.to_string(),
        })?;
    let api_code = json_val.get("code").and_then(serde_json::Value::as_i64);
    if api_code != Some(1) {
        return Err(RiskError::UpstreamUnavailable {
            provider: "goplus".to_owned(),
            detail: format!("goplus_api_code_{}", api_code.unwrap_or(-1)),
        });
    }
    Ok(parse_goplus_response(&json_val))
}

/// Parses a `GoPlus` JSON payload cleanly into [`GoPlusFlags`].
pub fn parse_goplus_response(payload: &serde_json::Value) -> GoPlusFlags {
    let mut out = GoPlusFlags::default();
    let Some(res) = payload.get("result").and_then(serde_json::Value::as_object) else {
        return out;
    };
    for &key in SEVERE_GOPLUS_FIELDS {
        if res.get(key).and_then(serde_json::Value::as_str) == Some("1") {
            out.severe_count = out.severe_count.saturating_add(1);
            out.triggered_names.push(key.to_owned());
        }
    }
    for &key in MEDIUM_GOPLUS_FIELDS {
        if res.get(key).and_then(serde_json::Value::as_str) == Some("1") {
            out.medium_count = out.medium_count.saturating_add(1);
            out.triggered_names.push(key.to_owned());
        }
    }
    out
}

const fn goplus_chain_id(chain: Chain) -> Option<&'static str> {
    match chain {
        Chain::Ethereum => Some("1"),
        Chain::Bsc => Some("56"),
        Chain::Arbitrum => Some("42161"),
        Chain::Base => Some("8453"),
        Chain::Polygon => Some("137"),
        Chain::Tron => Some("tron"),
        Chain::Ton => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_goplus_severe_and_medium_flags_accurately() {
        let payload = json!({
            "code": 1,
            "message": "OK",
            "result": {
                "stealing_attack": "1",
                "mixer": "1",
                "phishing_activities": "1",
                "sanctioned": "0"
            }
        });
        let parsed = parse_goplus_response(&payload);
        assert_eq!(parsed.severe_count, 2);
        assert_eq!(parsed.medium_count, 1);
        assert!(
            parsed
                .triggered_names
                .contains(&"stealing_attack".to_owned())
        );
        assert!(
            parsed
                .triggered_names
                .contains(&"phishing_activities".to_owned())
        );
    }
}

use std::collections::HashMap;
use std::hash::BuildHasher;

use cryptopay_chains::{ChainRpcPool, MAX_RPC_RESPONSE_BYTES, ProviderEndpoint, read_bounded_json};
use cryptopay_types::{Asset, Chain, EvmAddress, PaymentRail, TonAddress, TronAddress};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Live-verified Chainalysis Sanctions Oracle (`isSanctioned(address)` = `0xdf592f7d`).
/// Deployed identically on Ethereum, BSC, Arbitrum, and Polygon (NOT deployed on Base -> cross-query Ethereum!).
pub const CHAINALYSIS_SANCTIONS_ORACLE: &str = "0x40C57923924B5c5c5455c48D93317139ADDaC8fb";
pub const CHAINALYSIS_IS_SANCTIONED_SELECTOR: &str = "0xdf592f7d";
/// Ethereum L1 Tether USDT `isBlackListed(address)` selector (`0xe47d6060`).
pub const ETH_USDT_CONTRACT: &str = "0xdAC17F958D2ee523a2206206994597C13D831ec7";
pub const USDT_IS_BLACKLISTED_SELECTOR: &str = "0xe47d6060";
/// Ethereum L1 Circle USDC contract (cross-checked for ALL EVM chains including BSC!).
pub const ETH_USDC_CONTRACT: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
/// Circle Native USDC `isBlacklisted(address)` selector (`0xfe575a87`, live on ETH/Arb/Base/Polygon).
pub const USDC_IS_BLACKLISTED_SELECTOR: &str = "0xfe575a87";
/// Official TRON TRC-20 USDT contract (`getBlackListStatus(address)`).
pub const TRON_USDT_CONTRACT: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
/// Official TON USDT Jetton Master contract (`get_status` on user `JettonWallet`).
pub const TON_USDT_MASTER: &str = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";

/// Aggregated result of zero-API-key live on-chain sanctions, stablecoin freeze, and fresh-wallet probes.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainScreenResult {
    pub is_sanctioned: bool,
    pub is_token_frozen: bool,
    pub is_ton_scam: bool,
    pub sender_tx_count: Option<u64>,
    pub checked_sources: Vec<String>,
    /// True when any required sanctions or stablecoin issuer-freeze probe failed (partial RPC outage).
    #[serde(default)]
    pub required_checks_degraded: bool,
}

impl OnChainScreenResult {
    /// Returns `true` when ZERO on-chain screening sources responded OR any required sanctions /
    /// issuer-freeze probe failed, feeding `OnChainRiskSignals::onchain_screening_degraded` so the
    /// risk engine fails CLOSED instead of silently clearing into Cold Vault!
    pub fn all_critical_checks_failed(&self) -> bool {
        self.checked_sources.is_empty() || self.required_checks_degraded
    }
}

/// Runs free, zero-API-key on-chain screening concurrently against our independent RPC pools:
/// - **EVM:** Chainalysis Sanctions Oracle (full fallback `[Ethereum, Arbitrum, Polygon, Bsc]` for Base & outages)
///   plus Ethereum L1 USDT `isBlackListed`, Ethereum L1 Circle USDC `isBlacklisted` (cross-checked for ALL EVM
///   chains including BSC), native-chain Circle USDC `isBlacklisted`, and `eth_getTransactionCount`.
///   Security queries check up to 2 providers in parallel so ANY `true` flags sanctioned/frozen.
/// - **TRON:** `TR7NHq...` USDT `getBlackListStatus(address)` across up to 2 independent TRON RPCs concurrently.
/// - **TON:** `TONAPI v2` `/accounts/{addr}` (`is_scam`) + `Toncenter v3` USDT `JettonWallet::get_status`
///   (checked for BOTH `USDT` and native `TON` deposits, with full multi-provider failover).
pub async fn screen_sender_onchain<S: BuildHasher>(
    client: &reqwest::Client,
    pools: &HashMap<Chain, ChainRpcPool, S>,
    chain: Chain,
    _asset: Asset,
    sender_addr: &str,
) -> OnChainScreenResult {
    if chain.is_evm() {
        return screen_evm_sender(client, pools, chain, sender_addr).await;
    }
    if chain == Chain::Tron {
        return screen_tron_sender(client, pools, sender_addr).await;
    }
    screen_ton_sender(client, pools, sender_addr).await
}

#[allow(clippy::too_many_lines)]
async fn screen_evm_sender<S: BuildHasher>(
    client: &reqwest::Client,
    pools: &HashMap<Chain, ChainRpcPool, S>,
    chain: Chain,
    sender_addr: &str,
) -> OnChainScreenResult {
    let mut out = OnChainScreenResult::default();
    let Ok(evm_addr) = EvmAddress::parse(sender_addr) else {
        return out;
    };
    let padded_20 = format!("{:0>64}", hex::encode(evm_addr.as_bytes()));
    let oracle_data = format!("{CHAINALYSIS_IS_SANCTIONED_SELECTOR}{padded_20}");
    let tether_calldata = format!("{USDT_IS_BLACKLISTED_SELECTOR}{padded_20}");
    let circle_calldata = format!("{USDC_IS_BLACKLISTED_SELECTOR}{padded_20}");
    let eip55 = evm_addr.to_eip55();

    // 1. Chainalysis Sanctions Oracle fallback order (Base has NO bytecode -> try ETH, Arb, Poly, BSC!)
    let oracle_candidates: Vec<Chain> = if chain == Chain::Base {
        vec![Chain::Ethereum, Chain::Arbitrum, Chain::Polygon, Chain::Bsc]
    } else {
        let mut v = vec![chain];
        for fb in [Chain::Ethereum, Chain::Arbitrum] {
            if fb != chain {
                v.push(fb);
            }
        }
        v
    };

    let oracle_fut = async {
        for cand in oracle_candidates {
            if let Some(pool) = pools.get(&cand)
                && let Some(hit) = evm_call_bool_fail_safe(
                    client,
                    &pool.providers,
                    CHAINALYSIS_SANCTIONS_ORACLE,
                    &oracle_data,
                )
                .await
            {
                return Some((cand, hit));
            }
        }
        None
    };

    // 2. Ethereum L1 USDT `isBlackListed` (cross-checked for ALL EVM chains!)
    let tether_l1_fut = async {
        let pool = pools.get(&Chain::Ethereum)?;
        evm_call_bool_fail_safe(client, &pool.providers, ETH_USDT_CONTRACT, &tether_calldata).await
    };

    // 3. Ethereum L1 Circle USDC `isBlacklisted` (cross-checked for ALL EVM chains — closes BSC gap!)
    let circle_l1_fut = async {
        let pool = pools.get(&Chain::Ethereum)?;
        evm_call_bool_fail_safe(client, &pool.providers, ETH_USDC_CONTRACT, &circle_calldata).await
    };

    // 4. Native-chain Circle USDC `isBlacklisted` (for Arbitrum, Base, Polygon — Ethereum already checked above)
    let native_circle_fut = async {
        if matches!(chain, Chain::Ethereum | Chain::Bsc) {
            return None;
        }
        let usdc_spec = (PaymentRail {
            chain,
            asset: Asset::Usdc,
        })
        .spec()
        .ok()?;
        let contract = usdc_spec.contract?;
        let pool = pools.get(&chain)?;
        evm_call_bool_fail_safe(client, &pool.providers, contract.address, &circle_calldata).await
    };

    // 5. Fresh-wallet nonce heuristic (`eth_getTransactionCount`)
    let nonce_fut = async {
        let pool = pools.get(&chain)?;
        evm_tx_count_failover(client, &pool.providers, &eip55).await
    };

    let (oracle_res, tether_l1_res, circle_l1_res, native_circle_res, nonce_res) = tokio::join!(
        oracle_fut,
        tether_l1_fut,
        circle_l1_fut,
        native_circle_fut,
        nonce_fut
    );

    if let Some((used_chain, hit)) = oracle_res {
        out.checked_sources
            .push(format!("chainalysis_oracle:{}", used_chain.as_str()));
        if hit {
            out.is_sanctioned = true;
        }
    } else {
        out.required_checks_degraded = true;
    }
    let has_eth_pool = pools.contains_key(&Chain::Ethereum);
    if let Some(hit) = tether_l1_res {
        out.checked_sources.push("eth_usdt_blacklist".to_owned());
        if hit {
            out.is_token_frozen = true;
        }
    } else if has_eth_pool {
        out.required_checks_degraded = true;
    }
    if let Some(hit) = circle_l1_res {
        out.checked_sources.push("eth_usdc_blacklist".to_owned());
        if hit {
            out.is_token_frozen = true;
        }
    } else if has_eth_pool {
        out.required_checks_degraded = true;
    }
    if let Some(hit) = native_circle_res {
        out.checked_sources
            .push(format!("{}_usdc_blacklist", chain.as_str()));
        if hit {
            out.is_token_frozen = true;
        }
    } else if !matches!(chain, Chain::Ethereum | Chain::Bsc) && pools.contains_key(&chain) {
        out.required_checks_degraded = true;
    }
    out.sender_tx_count = nonce_res;
    out
}

async fn screen_tron_sender<S: BuildHasher>(
    client: &reqwest::Client,
    pools: &HashMap<Chain, ChainRpcPool, S>,
    sender_addr: &str,
) -> OnChainScreenResult {
    let mut out = OnChainScreenResult::default();
    let Ok(tron_addr) = TronAddress::parse(sender_addr) else {
        return out;
    };
    let Some(pool) = pools.get(&Chain::Tron) else {
        return out;
    };
    let param = format!("{:0>64}", hex::encode(tron_addr.as_bytes()));
    let payload = json!({
        "owner_address": TRON_USDT_CONTRACT,
        "contract_address": TRON_USDT_CONTRACT,
        "function_selector": "getBlackListStatus(address)",
        "parameter": param,
        "visible": true
    });

    // Query up to 2 providers concurrently so a single stale/rogue RPC returning false cannot mask a true freeze!
    let mut any_ok = false;
    let mut any_true = false;
    if pool.providers.len() >= 2 {
        let (r1, r2) = tokio::join!(
            tron_blacklist_once(client, &pool.providers[0], &payload),
            tron_blacklist_once(client, &pool.providers[1], &payload),
        );
        for (ep, res) in [(&pool.providers[0], r1), (&pool.providers[1], r2)] {
            if let Some(is_bl) = res {
                any_ok = true;
                out.checked_sources
                    .push(format!("tron_usdt_blacklist:{}", ep.name));
                if is_bl {
                    any_true = true;
                }
            }
        }
        if !any_ok {
            for ep in &pool.providers[2..] {
                if let Some(is_bl) = tron_blacklist_once(client, ep, &payload).await {
                    any_ok = true;
                    out.checked_sources
                        .push(format!("tron_usdt_blacklist:{}", ep.name));
                    if is_bl {
                        any_true = true;
                    }
                    break;
                }
            }
        }
    } else if let Some(ep) = pool.providers.first()
        && let Some(is_bl) = tron_blacklist_once(client, ep, &payload).await
    {
        any_ok = true;
        out.checked_sources
            .push(format!("tron_usdt_blacklist:{}", ep.name));
        if is_bl {
            any_true = true;
        }
    }
    if any_ok && any_true {
        out.is_token_frozen = true;
    } else if !any_ok {
        out.required_checks_degraded = true;
    }
    out
}

async fn tron_blacklist_once(
    client: &reqwest::Client,
    ep: &ProviderEndpoint,
    payload: &serde_json::Value,
) -> Option<bool> {
    let url = format!(
        "{}/wallet/triggerconstantcontract",
        ep.url.trim_end_matches('/')
    );
    let resp = client.post(&url).json(payload).send().await.ok()?;
    let resp_ok = resp.error_for_status().ok()?;
    let val = read_bounded_json(resp_ok, &ep.name, MAX_RPC_RESPONSE_BYTES)
        .await
        .ok()?;
    let hex_word = val
        .get("constant_result")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(serde_json::Value::as_str)?;
    decode_abi_bool(hex_word)
}

#[allow(clippy::too_many_lines)]
async fn screen_ton_sender<S: BuildHasher>(
    client: &reqwest::Client,
    pools: &HashMap<Chain, ChainRpcPool, S>,
    sender_addr: &str,
) -> OnChainScreenResult {
    let mut out = OnChainScreenResult::default();
    let Ok(ton_addr) = TonAddress::parse(sender_addr) else {
        return out;
    };
    let Some(pool) = pools.get(&Chain::Ton) else {
        return out;
    };
    let uq = ton_addr.to_non_bounceable_uq();

    // 1. TONAPI v2 free account reputation (`is_scam`) with full multi-provider failover
    let tonapi_fut = async {
        for ta in pool.providers.iter().filter(|p| p.name.contains("tonapi")) {
            let url = format!("{}/accounts/{uq}", ta.url.trim_end_matches('/'));
            let Ok(resp) = client.get(&url).send().await else {
                continue;
            };
            let Ok(resp_ok) = resp.error_for_status() else {
                continue;
            };
            let Ok(val) = read_bounded_json(resp_ok, &ta.name, MAX_RPC_RESPONSE_BYTES).await else {
                continue;
            };
            let Some(is_scam) = val.get("is_scam").and_then(serde_json::Value::as_bool) else {
                continue;
            };
            return Some(is_scam);
        }
        None
    };

    // 2. Toncenter v3 TON USDT JettonWallet `get_status` (checked for BOTH USDT & native TON senders!)
    let toncenter_fut = async {
        for tc in pool
            .providers
            .iter()
            .filter(|p| p.name.contains("toncenter"))
        {
            let base = tc.url.trim_end_matches('/');
            let jw_url = format!(
                "{base}/jetton/wallets?owner_address={uq}&jetton_address={TON_USDT_MASTER}&limit=1"
            );
            let Ok(resp) = client.get(&jw_url).send().await else {
                continue;
            };
            let Ok(resp_ok) = resp.error_for_status() else {
                continue;
            };
            let Ok(val) = read_bounded_json(resp_ok, &tc.name, MAX_RPC_RESPONSE_BYTES).await else {
                continue;
            };
            let Some(wallets) = val
                .get("jetton_wallets")
                .and_then(serde_json::Value::as_array)
            else {
                continue;
            };
            if wallets.is_empty() {
                // Sender genuinely has no TON USDT jetton wallet -> cleanly checked, not frozen
                return Some(false);
            }
            let Some(jw_addr) = wallets
                .first()
                .and_then(|w| w.get("address"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let run_url = format!("{base}/runGetMethod");
            let body = json!({ "address": jw_addr, "method": "get_status", "stack": [] });
            let Ok(st_resp) = client.post(&run_url).json(&body).send().await else {
                continue;
            };
            let Ok(st_ok) = st_resp.error_for_status() else {
                continue;
            };
            let Ok(st_val) = read_bounded_json(st_ok, &tc.name, MAX_RPC_RESPONSE_BYTES).await
            else {
                continue;
            };
            if st_val.get("exit_code").and_then(serde_json::Value::as_i64) != Some(0) {
                continue;
            }
            if let Some(status_raw) = st_val
                .get("stack")
                .and_then(serde_json::Value::as_array)
                .and_then(|s| s.first())
                .and_then(|item| item.get("value"))
                .and_then(serde_json::Value::as_str)
                && let Some(status_num) = parse_ton_stack_num(status_raw)
            {
                return Some(status_num != 0);
            }
        }
        None
    };

    let (tonapi_res, toncenter_res) = tokio::join!(tonapi_fut, toncenter_fut);
    let has_tonapi = pool.providers.iter().any(|p| p.name.contains("tonapi"));
    let has_toncenter = pool.providers.iter().any(|p| p.name.contains("toncenter"));
    if let Some(is_scam) = tonapi_res {
        out.checked_sources
            .push("tonapi_account_reputation".to_owned());
        if is_scam {
            out.is_ton_scam = true;
        }
    } else if has_tonapi {
        out.required_checks_degraded = true;
    }
    if let Some(is_frozen) = toncenter_res {
        out.checked_sources
            .push("ton_usdt_jetton_get_status".to_owned());
        if is_frozen {
            out.is_token_frozen = true;
        }
    } else if has_toncenter {
        out.required_checks_degraded = true;
    }
    out
}

/// Fail-safe EVM `eth_call` boolean check: queries up to 2 providers concurrently and returns `Some(true)`
/// if **ANY** responding provider flags `true` (defeats a single stale/rogue RPC masking a sanctions hit!).
async fn evm_call_bool_fail_safe(
    client: &reqwest::Client,
    providers: &[ProviderEndpoint],
    contract: &str,
    data: &str,
) -> Option<bool> {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{ "to": contract, "data": data }, "latest"]
    });
    if providers.len() >= 2 {
        let (r1, r2) = tokio::join!(
            evm_call_bool_once(client, &providers[0], &payload),
            evm_call_bool_once(client, &providers[1], &payload),
        );
        match (r1, r2) {
            (Some(true), _) | (_, Some(true)) => return Some(true),
            (Some(false), _) | (_, Some(false)) => return Some(false),
            (None, None) => {
                for ep in &providers[2..] {
                    if let Some(parsed) = evm_call_bool_once(client, ep, &payload).await {
                        return Some(parsed);
                    }
                }
                return None;
            }
        }
    }
    for ep in providers {
        if let Some(parsed) = evm_call_bool_once(client, ep, &payload).await {
            return Some(parsed);
        }
    }
    None
}

async fn evm_call_bool_once(
    client: &reqwest::Client,
    ep: &ProviderEndpoint,
    payload: &serde_json::Value,
) -> Option<bool> {
    let resp = client.post(&ep.url).json(payload).send().await.ok()?;
    let resp_ok = resp.error_for_status().ok()?;
    let val = read_bounded_json(resp_ok, &ep.name, MAX_RPC_RESPONSE_BYTES)
        .await
        .ok()?;
    let hex_res = val.get("result").and_then(serde_json::Value::as_str)?;
    decode_abi_bool(hex_res)
}

/// Parses a `Toncenter v3` `runGetMethod` numeric stack value (`"0x0"`, `"0x00"`, `"0"`, `"0x3"`, `"3"`).
pub fn parse_ton_stack_num(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex_body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_body, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

async fn evm_tx_count_failover(
    client: &reqwest::Client,
    providers: &[ProviderEndpoint],
    eip55_addr: &str,
) -> Option<u64> {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getTransactionCount",
        "params": [eip55_addr, "latest"]
    });
    for ep in providers {
        let Ok(resp) = client.post(&ep.url).json(&payload).send().await else {
            continue;
        };
        let Ok(resp_ok) = resp.error_for_status() else {
            continue;
        };
        let Ok(val) = read_bounded_json(resp_ok, &ep.name, MAX_RPC_RESPONSE_BYTES).await else {
            continue;
        };
        if let Some(hex_str) = val.get("result").and_then(serde_json::Value::as_str)
            && let Some(body) = hex_str
                .strip_prefix("0x")
                .or_else(|| hex_str.strip_prefix("0X"))
            && let Ok(n) = u64::from_str_radix(body, 16)
        {
            return Some(n);
        }
    }
    None
}

/// Strictly decodes a 32-byte ABI boolean word (`0x00..00` -> `Some(false)`, `0x00..01` -> `Some(true)`).
/// Rejects empty `"0x"` (undeployed contract on Base!) and malformed words.
pub fn decode_abi_bool(raw: &str) -> Option<bool> {
    let body = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    if body.len() != 64 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if body[..62].bytes().any(|b| b != b'0') {
        return None;
    }
    match &body[62..64] {
        "00" => Some(false),
        "01" => Some(true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_bool_decoder_rejects_empty_undeployed_base_result() {
        assert_eq!(decode_abi_bool("0x"), None);
        assert_eq!(
            decode_abi_bool(&format!("0x{}00", "0".repeat(62))),
            Some(false)
        );
        assert_eq!(
            decode_abi_bool(&format!("0x{}01", "0".repeat(62))),
            Some(true)
        );
        assert_eq!(decode_abi_bool(&format!("0x{}02", "0".repeat(62))), None);
    }

    async fn spawn_ton_mock(
        tonapi_body: serde_json::Value,
        toncenter_body: serde_json::Value,
    ) -> HashMap<Chain, ChainRpcPool> {
        use axum::{Json, Router, routing::get};
        use tokio::net::TcpListener;

        let app = Router::new()
            .route(
                "/accounts/{uq}",
                get(move || {
                    let body = tonapi_body.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/jetton/wallets",
                get(move || {
                    let body = toncenter_body.clone();
                    async move { Json(body) }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut pools = HashMap::new();
        pools.insert(
            Chain::Ton,
            ChainRpcPool {
                chain: Chain::Ton,
                providers: vec![
                    ProviderEndpoint {
                        name: "tonapi_mock".to_owned(),
                        url: format!("http://{addr}"),
                    },
                    ProviderEndpoint {
                        name: "toncenter_mock".to_owned(),
                        url: format!("http://{addr}"),
                    },
                ],
            },
        );
        pools
    }

    #[tokio::test]
    async fn ton_screening_fails_closed_on_missing_or_malformed_fields_and_clears_empty_wallets() {
        let client = reqwest::Client::new();
        let sender = TonAddress::new(0, [0x22_u8; 32]).to_non_bounceable_uq();

        // 1. Missing `is_scam` and missing `jetton_wallets` (e.g. HTTP 200 soft error) -> degraded!
        let pools = spawn_ton_mock(
            json!({ "error": "rate_limited" }),
            json!({ "error": "busy" }),
        )
        .await;
        let res = screen_sender_onchain(&client, &pools, Chain::Ton, Asset::Ton, &sender).await;
        assert!(res.required_checks_degraded);
        assert!(res.all_critical_checks_failed());
        assert_eq!(res.checked_sources, Vec::<String>::new());

        // 2. Non-bool `is_scam` and wallet entry missing `address` -> degraded!
        let pools = spawn_ton_mock(
            json!({ "is_scam": "false" }),
            json!({ "jetton_wallets": [{ "balance": "100" }] }),
        )
        .await;
        let res = screen_sender_onchain(&client, &pools, Chain::Ton, Asset::Ton, &sender).await;
        assert!(res.required_checks_degraded);
        assert_eq!(res.checked_sources, Vec::<String>::new());

        // 3. Valid `is_scam: false`, non-array `jetton_wallets: null` -> still degraded!
        let pools = spawn_ton_mock(
            json!({ "is_scam": false }),
            json!({ "jetton_wallets": null }),
        )
        .await;
        let res = screen_sender_onchain(&client, &pools, Chain::Ton, Asset::Ton, &sender).await;
        assert!(res.required_checks_degraded);
        assert!(res.all_critical_checks_failed());
        assert_eq!(res.checked_sources, vec!["tonapi_account_reputation"]);

        // 4. Valid `is_scam: false` and explicit empty `jetton_wallets: []` -> clean, not degraded!
        let pools =
            spawn_ton_mock(json!({ "is_scam": false }), json!({ "jetton_wallets": [] })).await;
        let res = screen_sender_onchain(&client, &pools, Chain::Ton, Asset::Ton, &sender).await;
        assert!(!res.required_checks_degraded);
        assert!(!res.all_critical_checks_failed());
        assert!(!res.is_ton_scam);
        assert!(!res.is_token_frozen);
        assert_eq!(res.checked_sources.len(), 2);
    }
}

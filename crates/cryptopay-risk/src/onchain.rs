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
/// Circle Native USDC `isBlacklisted(address)` selector (`0xfe575a87`, live on ETH/Arb/Base/Polygon).
pub const USDC_IS_BLACKLISTED_SELECTOR: &str = "0xfe575a87";
/// Official TRON TRC-20 USDT contract (`getBlackListStatus(address)`).
pub const TRON_USDT_CONTRACT: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
/// Official TON USDT Jetton Master contract (`get_status` on user `JettonWallet`).
pub const TON_USDT_MASTER: &str = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";

/// Aggregated result of zero-API-key live on-chain sanctions, stablecoin freeze, and fresh-wallet probes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainScreenResult {
    pub is_sanctioned: bool,
    pub is_token_frozen: bool,
    pub is_ton_scam: bool,
    pub sender_tx_count: Option<u64>,
    pub checked_sources: Vec<String>,
}

/// Runs free, zero-API-key on-chain screening directly against our independent RPC pools:
/// - **EVM:** Chainalysis Sanctions Oracle (automatically cross-querying Ethereum when `chain == Base`,
///   where the oracle is not deployed!) + Ethereum USDT `isBlackListed` (cross-checked for all EVM chains!)
///   + chain-native USDC `isBlacklisted` + `eth_getTransactionCount` fresh-wallet nonce!
/// - **TRON:** `TR7NHq...` USDT `getBlackListStatus(address)` via `/wallet/triggerconstantcontract`.
/// - **TON:** `TONAPI v2` `/accounts/{addr}` (`is_scam`, `status`) + `Toncenter v3` USDT `JettonWallet::get_status`.
pub async fn screen_sender_onchain<S: BuildHasher>(
    client: &reqwest::Client,
    pools: &HashMap<Chain, ChainRpcPool, S>,
    chain: Chain,
    asset: Asset,
    sender_addr: &str,
) -> OnChainScreenResult {
    if chain.is_evm() {
        return screen_evm_sender(client, pools, chain, sender_addr).await;
    }
    if chain == Chain::Tron {
        return screen_tron_sender(client, pools, sender_addr).await;
    }
    screen_ton_sender(client, pools, asset, sender_addr).await
}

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

    // 1. Chainalysis Sanctions Oracle: Base has NO deployment (`0x`) -> cross-query Ethereum (fallback Arbitrum)!
    let oracle_chain = if chain == Chain::Base {
        if pools.contains_key(&Chain::Ethereum) { Chain::Ethereum } else { Chain::Arbitrum }
    } else {
        chain
    };
    if let Some(pool) = pools.get(&oracle_chain)
        && let Some(hit) = evm_call_bool_failover(client, &pool.providers, CHAINALYSIS_SANCTIONS_ORACLE, &oracle_data).await
    {
        out.checked_sources.push(format!("chainalysis_oracle:{}", oracle_chain.as_str()));
        if hit {
            out.is_sanctioned = true;
        }
    }

    // 2. Ethereum L1 USDT `isBlackListed` (cross-checked for ALL EVM chains since BSC/Arb/Poly USDT revert!)
    if let Some(eth_pool) = pools.get(&Chain::Ethereum)
        && let Some(hit) = evm_call_bool_failover(client, &eth_pool.providers, ETH_USDT_CONTRACT, &tether_calldata).await
    {
        out.checked_sources.push("eth_usdt_blacklist".to_owned());
        if hit {
            out.is_token_frozen = true;
        }
    }

    // 3. Native Circle USDC `isBlacklisted` (live-supported on ETH, Arbitrum, Base, Polygon)
    if let Ok(usdc_spec) = (PaymentRail { chain, asset: Asset::Usdc }).spec()
        && let Some(contract) = usdc_spec.contract
        && chain != Chain::Bsc
        && let Some(pool) = pools.get(&chain)
        && let Some(hit) = evm_call_bool_failover(client, &pool.providers, contract.address, &circle_calldata).await
    {
        out.checked_sources.push(format!("{}_usdc_blacklist", chain.as_str()));
        if hit {
            out.is_token_frozen = true;
        }
    }

    // 4. Fresh-wallet nonce heuristic (`eth_getTransactionCount`)
    if let Some(pool) = pools.get(&chain)
        && let Some(nonce) = evm_tx_count_failover(client, &pool.providers, &evm_addr.to_eip55()).await
    {
        out.sender_tx_count = Some(nonce);
    }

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

    for ep in &pool.providers {
        let url = format!("{}/wallet/triggerconstantcontract", ep.url.trim_end_matches('/'));
        let Ok(resp) = client.post(&url).json(&payload).send().await else { continue };
        let Ok(resp_ok) = resp.error_for_status() else { continue };
        let Ok(val) = read_bounded_json(resp_ok, &ep.name, MAX_RPC_RESPONSE_BYTES).await else { continue };
        if let Some(hex_word) = val
            .get("constant_result")
            .and_then(serde_json::Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(serde_json::Value::as_str)
            && let Some(is_bl) = decode_abi_bool(hex_word)
        {
            out.checked_sources.push(format!("tron_usdt_blacklist:{}", ep.name));
            if is_bl {
                out.is_token_frozen = true;
            }
            break;
        }
    }
    out
}

async fn screen_ton_sender<S: BuildHasher>(
    client: &reqwest::Client,
    pools: &HashMap<Chain, ChainRpcPool, S>,
    asset: Asset,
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

    // 1. TONAPI v2 free account reputation (`is_scam` + account status)
    if let Some(ta) = pool.providers.iter().find(|p| p.name.contains("tonapi")) {
        let url = format!("{}/accounts/{uq}", ta.url.trim_end_matches('/'));
        if let Ok(resp) = client.get(&url).send().await
            && let Ok(resp_ok) = resp.error_for_status()
            && let Ok(val) = read_bounded_json(resp_ok, &ta.name, MAX_RPC_RESPONSE_BYTES).await
        {
            out.checked_sources.push("tonapi_account_reputation".to_owned());
            if val.get("is_scam").and_then(serde_json::Value::as_bool) == Some(true) {
                out.is_ton_scam = true;
            }
        }
    }

    // 2. Toncenter v3 TON USDT JettonWallet `get_status` (non-zero = issuer frozen!)
    if asset == Asset::Usdt
        && let Some(tc) = pool.providers.iter().find(|p| p.name.contains("toncenter"))
    {
        let base = tc.url.trim_end_matches('/');
        let jw_url = format!("{base}/jetton/wallets?owner_address={uq}&jetton_address={TON_USDT_MASTER}&limit=1");
        if let Ok(resp) = client.get(&jw_url).send().await
            && let Ok(resp_ok) = resp.error_for_status()
            && let Ok(val) = read_bounded_json(resp_ok, &tc.name, MAX_RPC_RESPONSE_BYTES).await
            && let Some(jw_addr) = val
                .get("jetton_wallets")
                .and_then(serde_json::Value::as_array)
                .and_then(|a| a.first())
                .and_then(|w| w.get("address"))
                .and_then(serde_json::Value::as_str)
        {
            let run_url = format!("{base}/runGetMethod");
            let body = json!({ "address": jw_addr, "method": "get_status", "stack": [] });
            if let Ok(st_resp) = client.post(&run_url).json(&body).send().await
                && let Ok(st_ok) = st_resp.error_for_status()
                && let Ok(st_val) = read_bounded_json(st_ok, &tc.name, MAX_RPC_RESPONSE_BYTES).await
                && st_val.get("exit_code").and_then(serde_json::Value::as_i64) == Some(0)
            {
                out.checked_sources.push("ton_usdt_jetton_get_status".to_owned());
                if let Some(status_hex) = st_val
                    .get("stack")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|s| s.first())
                    .and_then(|item| item.get("value"))
                    .and_then(serde_json::Value::as_str)
                    && status_hex != "0x0"
                    && status_hex != "0"
                {
                    out.is_token_frozen = true;
                }
            }
        }
    }
    out
}

async fn evm_call_bool_failover(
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
    for ep in providers {
        let Ok(resp) = client.post(&ep.url).json(&payload).send().await else { continue };
        let Ok(resp_ok) = resp.error_for_status() else { continue };
        let Ok(val) = read_bounded_json(resp_ok, &ep.name, MAX_RPC_RESPONSE_BYTES).await else { continue };
        if let Some(hex_res) = val.get("result").and_then(serde_json::Value::as_str)
            && let Some(parsed) = decode_abi_bool(hex_res)
        {
            return Some(parsed);
        }
    }
    None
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
        let Ok(resp) = client.post(&ep.url).json(&payload).send().await else { continue };
        let Ok(resp_ok) = resp.error_for_status() else { continue };
        let Ok(val) = read_bounded_json(resp_ok, &ep.name, MAX_RPC_RESPONSE_BYTES).await else { continue };
        if let Some(hex_str) = val.get("result").and_then(serde_json::Value::as_str)
            && let Some(body) = hex_str.strip_prefix("0x").or_else(|| hex_str.strip_prefix("0X"))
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
        assert_eq!(decode_abi_bool(&format!("0x{}00", "0".repeat(62))), Some(false));
        assert_eq!(decode_abi_bool(&format!("0x{}01", "0".repeat(62))), Some(true));
        assert_eq!(decode_abi_bool(&format!("0x{}02", "0".repeat(62))), None);
    }
}

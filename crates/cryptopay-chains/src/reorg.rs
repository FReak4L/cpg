use cryptopay_types::Chain;
use serde_json::json;

use crate::error::ChainError;
use crate::quorum::{ProviderEndpoint, run_quorum_2_of_n};
use crate::ssrf::{MAX_RPC_RESPONSE_BYTES, read_bounded_json};

/// Post-confirmation blockchain reorg verifier using strict **2-of-N Independent RPC Quorum**.
///
/// - **EVM (`Ethereum`, `Bsc`, `Arbitrum`, `Base`, `Polygon`):** Queries `eth_getBlockByNumber`
///   across independent RPCs and compares canonical 64-hex block hash against `expected_block_hash`.
///   Returns `Ok(true)` when >=2 independent RPCs agree the block hash is STILL canonical,
///   `Ok(false)` ONLY when >=2 independent RPCs agree the block hash changed (confirmed reorg!),
///   and `Err(ChainError::QuorumNotReached)` if RPCs disagree or are unreachable (never false-freezes!).
/// - **TRON (`Chain::Tron`):** Queries finalized `/walletsolidity/getblockbynum` across independent
///   TRON RPCs and verifies canonical 64-hex `blockID`.
/// - **TON (`Chain::Ton`):** Masterchain-finalized TON transactions are BFT-final and cannot reorg
///   once finalized; returns `Ok(true)` immediately.
pub async fn verify_block_still_canonical(
    client: &reqwest::Client,
    providers: &[ProviderEndpoint],
    chain: Chain,
    block_number: u64,
    expected_block_hash: &str,
) -> Result<bool, ChainError> {
    if chain == Chain::Ton {
        return Ok(true);
    }
    let expected_norm = normalize_block_hash(expected_block_hash)?;
    let client_cloned = client.clone();

    let quorum = run_quorum_2_of_n(providers, move |ep| {
        let c = client_cloned.clone();
        let exp = expected_norm.clone();
        async move {
            let actual_opt = if chain.is_evm() {
                fetch_evm_block_hash(&c, &ep, block_number).await?
            } else {
                fetch_tron_solidity_block_hash(&c, &ep, block_number).await?
            };
            Ok(actual_opt.is_some_and(|actual| actual == exp))
        }
    })
    .await?;

    Ok(quorum.value)
}

async fn fetch_evm_block_hash(
    client: &reqwest::Client,
    ep: &ProviderEndpoint,
    block_number: u64,
) -> Result<Option<String>, ChainError> {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getBlockByNumber",
        "params": [format!("0x{block_number:x}"), false]
    });
    let resp = client
        .post(&ep.url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: e.to_string(),
        })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: e.to_string(),
        })?;
    let val = read_bounded_json(resp, &ep.name, MAX_RPC_RESPONSE_BYTES).await?;
    if val.get("error").is_some() {
        return Err(ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: "eth_getBlockByNumber returned JSON-RPC error".to_owned(),
        });
    }
    let Some(block_obj) = val.get("result").and_then(serde_json::Value::as_object) else {
        // `result: null` means block number does not exist on this chain (reorged past tip!)
        return Ok(None);
    };
    let hash_str = block_obj
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData("EVM block missing hash"))?;
    Ok(Some(normalize_block_hash(hash_str)?))
}

async fn fetch_tron_solidity_block_hash(
    client: &reqwest::Client,
    ep: &ProviderEndpoint,
    block_number: u64,
) -> Result<Option<String>, ChainError> {
    let url = format!(
        "{}/walletsolidity/getblockbynum",
        ep.url.trim_end_matches('/')
    );
    let payload = json!({ "num": block_number });
    let resp = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: e.to_string(),
        })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: e.to_string(),
        })?;
    let val = read_bounded_json(resp, &ep.name, MAX_RPC_RESPONSE_BYTES).await?;
    let Some(block_id) = val.get("blockID").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    Ok(Some(normalize_block_hash(block_id)?))
}

/// Normalizes a 32-byte block hash (with or without `0x`) to 64-char lowercase hex.
pub fn normalize_block_hash(raw: &str) -> Result<String, ChainError> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if body.len() != 64 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ChainError::InvalidTxHash("block hash must be 64 hex chars"));
    }
    Ok(body.to_ascii_lowercase())
}

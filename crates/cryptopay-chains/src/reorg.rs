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
        async move {
            let actual_opt = if chain.is_evm() {
                fetch_evm_block_hash(&c, &ep, block_number).await?
            } else {
                fetch_tron_solidity_block_hash(&c, &ep, block_number).await?
            };
            Ok(actual_opt)
        }
    })
    .await?;

    Ok(quorum.value.as_deref() == Some(expected_norm.as_str()))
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
    if !matches!(val.get("error"), None | Some(serde_json::Value::Null)) {
        return Err(ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: "eth_getBlockByNumber returned JSON-RPC error".to_owned(),
        });
    }
    let result_val = val.get("result").ok_or_else(|| ChainError::RpcTransport {
        provider: ep.name.clone(),
        detail: "eth_getBlockByNumber response missing result field".to_owned(),
    })?;
    if result_val.is_null() {
        // Explicit `result: null` means block number does not exist on this chain (reorged past tip!)
        return Ok(None);
    }
    let block_obj = result_val
        .as_object()
        .ok_or_else(|| ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: "eth_getBlockByNumber result is neither object nor null".to_owned(),
        })?;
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
    // TRON nodes often return HTTP 200 with {"Error": "..."} or {"code": "..."} on transient rate-limit/RPC faults.
    // Treat error payloads as transport errors instead of Ok(None) so outages never trigger false reorg holds!
    if val.get("Error").is_some()
        || val.get("error").is_some()
        || val.get("message").is_some()
        || val.get("code").is_some()
    {
        return Err(ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: "TRON solidity getblockbynum returned HTTP 200 error payload".to_owned(),
        });
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tron_http_200_error_json_is_transport_error_not_false_reorg() {
        let app = Router::new().route(
            "/walletsolidity/getblockbynum",
            post(|| async { Json(json!({"Error": "rate limit exceeded"})) }),
        );
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l1, app.clone()).await.unwrap() });
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let app2 = Router::new().route(
            "/walletsolidity/getblockbynum",
            post(|| async { Json(json!({"Error": "backend busy"})) }),
        );
        tokio::spawn(async move { axum::serve(l2, app2).await.unwrap() });

        let providers = vec![
            ProviderEndpoint::new_test_loopback("tron1", format!("http://{a1}")),
            ProviderEndpoint::new_test_loopback("tron2", format!("http://{a2}")),
        ];
        let client = reqwest::Client::new();
        let res = verify_block_still_canonical(
            &client,
            &providers,
            Chain::Tron,
            123_456,
            &"aa".repeat(32),
        )
        .await;
        assert!(
            matches!(res, Err(ChainError::QuorumNotReached { .. })),
            "HTTP 200 TRON error must NOT be treated as a confirmed reorg (Ok(false)), got {res:?}"
        );
    }

    #[tokio::test]
    async fn evm_json_rpc_null_error_field_is_ignored_and_canonical_block_verifies() {
        let canonical = format!("0x{}", "cc".repeat(32));
        let mk_app = |h: String| {
            Router::new().route(
                "/",
                post(move || {
                    let h = h.clone();
                    async move {
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "error": null,
                            "result": { "hash": h }
                        }))
                    }
                }),
            )
        };
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l1, mk_app(canonical.clone())).await.unwrap() });
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let canonical2 = format!("0x{}", "cc".repeat(32));
        tokio::spawn(async move { axum::serve(l2, mk_app(canonical2)).await.unwrap() });

        let providers = vec![
            ProviderEndpoint::new_test_loopback("evm1", format!("http://{a1}")),
            ProviderEndpoint::new_test_loopback("evm2", format!("http://{a2}")),
        ];
        let client = reqwest::Client::new();
        let ok = verify_block_still_canonical(
            &client,
            &providers,
            Chain::Ethereum,
            1_000,
            &format!("0x{}", "cc".repeat(32)),
        )
        .await
        .expect("JSON-RPC response with `error: null` must be treated as success");
        assert!(ok);
    }

    #[tokio::test]
    async fn evm_missing_result_field_is_transport_error_not_false_reorg() {
        let mk_app = || {
            Router::new().route(
                "/",
                post(|| async {
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": null
                    }))
                }),
            )
        };
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l1, mk_app()).await.unwrap() });
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l2, mk_app()).await.unwrap() });

        let providers = vec![
            ProviderEndpoint::new_test_loopback("evm1", format!("http://{a1}")),
            ProviderEndpoint::new_test_loopback("evm2", format!("http://{a2}")),
        ];
        let client = reqwest::Client::new();
        let res = verify_block_still_canonical(
            &client,
            &providers,
            Chain::Ethereum,
            1_000,
            &format!("0x{}", "dd".repeat(32)),
        )
        .await;
        assert!(
            matches!(res, Err(ChainError::QuorumNotReached { .. })),
            "missing result field must be transport error, not false reorg Ok(false): {res:?}"
        );
    }
}

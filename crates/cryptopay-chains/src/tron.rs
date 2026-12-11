use cryptopay_types::{Asset, AtomicAmount, Chain, PaymentRail, TronAddress};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::ChainError;
use crate::evm::ERC20_TRANSFER_TOPIC0;
use crate::quorum::{ProviderEndpoint, QuorumResult, run_quorum_2_of_n};
use crate::ssrf::{MAX_RPC_RESPONSE_BYTES, read_bounded_json};

/// Validates TRON transaction hash syntax (64 lowercase/uppercase ASCII hex chars, no `0x`).
pub fn validate_tron_tx_hash(tx_hash: &str) -> Result<String, ChainError> {
    let trimmed = tx_hash.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ChainError::InvalidTxHash(
            "TRON tx hash must be 64 hex chars without 0x",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Subset of TRON `/walletsolidity/gettransactionbyid` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TronTxRecord {
    pub tx_id: String,
    /// Must equal `"SUCCESS"` — rejects `"OUT_OF_ENERGY"`, `"REVERT"`, `"FAILED"`.
    pub contract_ret: String,
    /// `"TransferContract"` for native TRX, `"TriggerSmartContract"` for TRC-20.
    pub contract_type: String,
    /// Present for `TransferContract` (native TRX): sender hex (`41...`) or Base58 (`T...`).
    pub owner_address: Option<String>,
    /// Present for `TransferContract` (native TRX): recipient hex (`41...`) or Base58 (`T...`).
    pub to_address: Option<String>,
    /// Present for `TransferContract` (native TRX): amount in sun (`1 TRX = 10^6 sun`).
    pub amount_sun: Option<u128>,
}

/// Single TRC-20 event log from `/walletsolidity/gettransactioninfobyid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TronEventLog {
    /// 20-byte contract hex (no `41` prefix in `TronGrid` logs!) or `41...` hex.
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
}

/// Subset of `/walletsolidity/gettransactioninfobyid` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TronTxInfo {
    pub id: String,
    pub block_number: u64,
    pub block_hash: String,
    pub block_timestamp_ms: u64,
    /// `receipt.result`: absent or `"SUCCESS"` for valid execution; `"OUT_OF_ENERGY"` / `"REVERT"` on failure!
    pub receipt_result: Option<String>,
    /// `true` ONLY when returned from `/walletsolidity/*` (finalized ~19-block SR consensus).
    pub is_solidity_confirmed: bool,
    #[serde(default)]
    pub logs: Vec<TronEventLog>,
}

/// Verified incoming TRON transfer (`Eq` for 2-of-N RPC Quorum consensus).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTronTransfer {
    pub asset: Asset,
    pub tx_hash: String,
    pub log_index: u32,
    pub block_number: u64,
    pub block_hash: String,
    pub block_timestamp_unix: u64,
    pub from: TronAddress,
    pub to: TronAddress,
    pub contract: Option<TronAddress>,
    pub amount: AtomicAmount,
}

/// Verifies a finalized native **TRX** (`TransferContract`) transaction.
pub fn verify_tron_trx_tx(
    tx: &TronTxRecord,
    info: &TronTxInfo,
    expected_recipient: TronAddress,
    invoice_created_unix: u64,
) -> Result<VerifiedTronTransfer, ChainError> {
    let tx_hash = validate_tron_tx_hash(&tx.tx_id)?;
    check_tron_common_guards(tx, info, &tx_hash, invoice_created_unix)?;
    if tx.contract_type != "TransferContract" {
        return Err(ChainError::InvalidAbiData(
            "expected TRON TransferContract for native TRX",
        ));
    }

    let to_str = tx.to_address.as_deref().ok_or(ChainError::WrongRecipient)?;
    let to = parse_tron_any(to_str)?;
    if to != expected_recipient {
        return Err(ChainError::WrongRecipient);
    }
    let from_str = tx
        .owner_address
        .as_deref()
        .ok_or(ChainError::InvalidAbiData("missing TRON owner_address"))?;
    let from = parse_tron_any(from_str)?;
    let amount = tx
        .amount_sun
        .filter(|&v| v > 0)
        .ok_or(ChainError::InvalidAbiData(
            "TRON TransferContract amount_sun must be > 0",
        ))?;

    Ok(VerifiedTronTransfer {
        asset: Asset::Trx,
        tx_hash,
        log_index: 0,
        block_number: info.block_number,
        block_hash: info.block_hash.clone(),
        block_timestamp_unix: info.block_timestamp_ms / 1000,
        from,
        to,
        contract: None,
        amount: AtomicAmount(amount),
    })
}

/// Verifies a finalized **TRC-20 USDT** (`TriggerSmartContract` + `Transfer` logs) transaction.
/// - Enforces byte-level `[u8; 20]` contract comparison against hardcoded `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`.
/// - Enforces BOTH `tx.contract_ret == "SUCCESS"` AND `info.receipt_result != OUT_OF_ENERGY/REVERT`.
/// - Supports CEX batch withdrawals emitting multiple `Transfer` logs in one `tx_id` (distinct `log_index`).
pub fn verify_tron_trc20_tx(
    tx: &TronTxRecord,
    info: &TronTxInfo,
    expected_recipient: TronAddress,
    invoice_created_unix: u64,
) -> Result<Vec<VerifiedTronTransfer>, ChainError> {
    let tx_hash = validate_tron_tx_hash(&tx.tx_id)?;
    check_tron_common_guards(tx, info, &tx_hash, invoice_created_unix)?;
    if tx.contract_type != "TriggerSmartContract" {
        return Err(ChainError::InvalidAbiData(
            "expected TRON TriggerSmartContract for TRC-20",
        ));
    }

    let spec = PaymentRail {
        chain: Chain::Tron,
        asset: Asset::Usdt,
    }
    .spec()?;
    let official_contract = TronAddress::parse_base58(
        spec.contract
            .ok_or(ChainError::InvalidAbiData("missing TRC-20 contract spec"))?
            .address,
    )?;

    let mut matched = Vec::new();
    let mut saw_wrong_contract_to_recipient = false;

    for (idx, log) in info.logs.iter().enumerate() {
        if log.topics.len() != 3 {
            continue;
        }
        let Ok(t0) = parse_hex_32_raw(&log.topics[0]) else {
            continue;
        };
        if t0 != ERC20_TRANSFER_TOPIC0 {
            continue;
        }
        let Ok(log_contract) = parse_tron_any(&log.address) else {
            continue;
        };
        if log_contract != official_contract {
            if let Ok(to) = parse_tron_topic_addr(&log.topics[2])
                && to == expected_recipient
            {
                saw_wrong_contract_to_recipient = true;
            }
            continue;
        }
        let from = parse_tron_topic_addr(&log.topics[1])?;
        let to = parse_tron_topic_addr(&log.topics[2])?;
        if to != expected_recipient {
            continue;
        }
        let data_bytes = parse_hex_32_raw(&log.data)?;
        if data_bytes[..16].iter().any(|&b| b != 0) {
            return Err(ChainError::InvalidAbiData(
                "TRC-20 uint256 value exceeds u128",
            ));
        }
        let mut amt_buf = [0_u8; 16];
        amt_buf.copy_from_slice(&data_bytes[16..32]);
        let amount = u128::from_be_bytes(amt_buf);
        if amount == 0 {
            continue;
        }
        let log_index = u32::try_from(idx)
            .map_err(|_| ChainError::InvalidAbiData("TRON log index exceeds u32"))?;

        matched.push(VerifiedTronTransfer {
            asset: Asset::Usdt,
            tx_hash: tx_hash.clone(),
            log_index,
            block_number: info.block_number,
            block_hash: info.block_hash.clone(),
            block_timestamp_unix: info.block_timestamp_ms / 1000,
            from,
            to,
            contract: Some(official_contract),
            amount: AtomicAmount(amount),
        });
    }

    if matched.is_empty() {
        if saw_wrong_contract_to_recipient {
            return Err(ChainError::FakeContract);
        }
        return Err(ChainError::WrongRecipient);
    }
    Ok(matched)
}

fn check_tron_common_guards(
    tx: &TronTxRecord,
    info: &TronTxInfo,
    expected_tx_hash: &str,
    invoice_created_unix: u64,
) -> Result<(), ChainError> {
    let info_id = validate_tron_tx_hash(&info.id)?;
    if info_id != expected_tx_hash {
        return Err(ChainError::InvalidAbiData(
            "TRON tx_id and info.id mismatch",
        ));
    }
    if tx.contract_ret != "SUCCESS" {
        return Err(ChainError::TxReverted(format!(
            "TRON contractRet={}",
            tx.contract_ret
        )));
    }
    if let Some(res) = &info.receipt_result
        && res != "SUCCESS"
    {
        return Err(ChainError::TxReverted(format!("TRON receipt.result={res}")));
    }
    if !info.is_solidity_confirmed {
        return Err(ChainError::FinalityNotReached {
            tx_block: info.block_number,
            finalized_block: 0,
        });
    }
    if (info.block_timestamp_ms / 1000) < invoice_created_unix {
        return Err(ChainError::PreInvoiceTx);
    }
    Ok(())
}

fn parse_tron_any(input: &str) -> Result<TronAddress, ChainError> {
    let s = input.trim();
    if s.starts_with('T') {
        Ok(TronAddress::parse_base58(s)?)
    } else {
        Ok(TronAddress::parse_log_hex(s)?)
    }
}

fn parse_hex_32_raw(input: &str) -> Result<[u8; 32], ChainError> {
    let body = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .unwrap_or(input.trim());
    if body.len() != 64 {
        return Err(ChainError::InvalidAbiData(
            "TRON ABI word must be 64 hex chars",
        ));
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(body, &mut out)
        .map_err(|_| ChainError::InvalidAbiData("invalid TRON 32-byte hex"))?;
    Ok(out)
}

fn parse_tron_topic_addr(topic: &str) -> Result<TronAddress, ChainError> {
    let raw = parse_hex_32_raw(topic)?;
    if raw[..12].iter().any(|&b| b != 0) {
        return Err(ChainError::InvalidAbiData(
            "TRON indexed address topic has non-zero upper 12 bytes",
        ));
    }
    let mut addr = [0_u8; 20];
    addr.copy_from_slice(&raw[12..32]);
    Ok(TronAddress::from_bytes(addr))
}

/// Live 2-of-N Independent RPC Quorum verifier for finalized TRON Solidity transactions
/// (`/walletsolidity/gettransactionbyid` + `/walletsolidity/gettransactioninfobyid` + `/walletsolidity/getblockbynum`).
pub async fn fetch_and_verify_tron_tx(
    client: &reqwest::Client,
    providers: &[ProviderEndpoint],
    asset: Asset,
    tx_hash_input: &str,
    expected_recipient: TronAddress,
    invoice_created_unix: u64,
) -> Result<QuorumResult<Vec<VerifiedTronTransfer>>, ChainError> {
    let tx_hash = validate_tron_tx_hash(tx_hash_input)?;
    let _ = PaymentRail {
        chain: Chain::Tron,
        asset,
    }
    .spec()?;
    let client_cloned = client.clone();

    run_quorum_2_of_n(providers, move |ep| {
        let c = client_cloned.clone();
        let h = tx_hash.clone();
        async move {
            let base = ep.url.trim_end_matches('/');
            let tx_json = tron_post(
                &c,
                &ep.name,
                &format!("{base}/walletsolidity/gettransactionbyid"),
                json!({"value": h}),
            )
            .await?;
            let raw_tx_id = tx_json
                .get("txID")
                .and_then(serde_json::Value::as_str)
                .ok_or(ChainError::TxNotFound)?;
            let tx_id = validate_tron_tx_hash(raw_tx_id)?;
            if tx_id != h {
                return Err(ChainError::InvalidAbiData(
                    "TRON gettransactionbyid txID mismatch",
                ));
            }
            let info_json = tron_post(
                &c,
                &ep.name,
                &format!("{base}/walletsolidity/gettransactioninfobyid"),
                json!({"value": &tx_id}),
            )
            .await?;
            let block_number = info_json
                .get("blockNumber")
                .and_then(serde_json::Value::as_u64)
                .ok_or(ChainError::TxNotFound)?;
            let block_timestamp_ms = info_json
                .get("blockTimeStamp")
                .and_then(serde_json::Value::as_u64)
                .ok_or(ChainError::InvalidAbiData(
                    "TRON tx info missing blockTimeStamp",
                ))?;
            let blk_json = tron_post(
                &c,
                &ep.name,
                &format!("{base}/walletsolidity/getblock"),
                json!({"id_or_num": block_number.to_string(), "detail": false}),
            )
            .await?;
            let block_hash = blk_json
                .get("blockID")
                .and_then(serde_json::Value::as_str)
                .ok_or(ChainError::InvalidAbiData(
                    "TRON solidity block missing blockID",
                ))?
                .to_ascii_lowercase();

            let (record, info) = parse_tron_solidity_responses(
                &tx_id,
                &tx_json,
                &info_json,
                block_number,
                block_hash,
                block_timestamp_ms,
            );
            match asset {
                Asset::Trx => Ok(vec![verify_tron_trx_tx(
                    &record,
                    &info,
                    expected_recipient,
                    invoice_created_unix,
                )?]),
                Asset::Usdt => {
                    verify_tron_trc20_tx(&record, &info, expected_recipient, invoice_created_unix)
                }
                _ => Err(ChainError::InvalidAbiData("unsupported asset on TRON")),
            }
        }
    })
    .await
}

fn parse_tron_solidity_responses(
    tx_id: &str,
    tx_json: &serde_json::Value,
    info_json: &serde_json::Value,
    block_number: u64,
    block_hash: String,
    block_timestamp_ms: u64,
) -> (TronTxRecord, TronTxInfo) {
    let contract_ret = tx_json
        .pointer("/ret/0/contractRet")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("UNKNOWN")
        .to_owned();
    let contract_type = tx_json
        .pointer("/raw_data/contract/0/type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let param_val = tx_json.pointer("/raw_data/contract/0/parameter/value");
    let record = TronTxRecord {
        tx_id: tx_id.to_owned(),
        contract_ret,
        contract_type,
        owner_address: param_val
            .and_then(|v| v.get("owner_address"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        to_address: param_val
            .and_then(|v| v.get("to_address"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        amount_sun: param_val
            .and_then(|v| v.get("amount"))
            .and_then(serde_json::Value::as_u64)
            .map(u128::from),
    };

    let receipt_result = info_json
        .pointer("/receipt/result")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let logs: Vec<TronEventLog> = info_json
        .get("log")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let address = item.get("address")?.as_str()?.to_owned();
                    let topics = item
                        .get("topics")?
                        .as_array()?
                        .iter()
                        .filter_map(|t| t.as_str().map(str::to_owned))
                        .collect();
                    let data = item.get("data")?.as_str()?.to_owned();
                    Some(TronEventLog {
                        address,
                        topics,
                        data,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let info_id = info_json
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let info = TronTxInfo {
        id: info_id,
        block_number,
        block_hash,
        block_timestamp_ms,
        receipt_result,
        is_solidity_confirmed: true,
        logs,
    };
    (record, info)
}

async fn tron_post(
    client: &reqwest::Client,
    provider: &str,
    url: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, ChainError> {
    let mut raw =
        client
            .post(url)
            .json(&body)
            .send()
            .await
            .map_err(|e| ChainError::RpcTransport {
                provider: provider.to_owned(),
                detail: e.to_string(),
            })?;
    if matches!(
        raw.status(),
        reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
    ) {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        raw = client
            .post(url)
            .json(&body)
            .send()
            .await
            .map_err(|e| ChainError::RpcTransport {
                provider: provider.to_owned(),
                detail: e.to_string(),
            })?;
    }
    let raw = raw
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: provider.to_owned(),
            detail: e.to_string(),
        })?;
    read_bounded_json(raw, provider, MAX_RPC_RESPONSE_BYTES).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};
    use tokio::net::TcpListener;

    async fn spawn_mock_tron(
        tx_resp: serde_json::Value,
        info_resp: serde_json::Value,
        blk_resp: serde_json::Value,
    ) -> String {
        let app = Router::new()
            .route(
                "/walletsolidity/gettransactionbyid",
                post(move || {
                    let v = tx_resp.clone();
                    async move { Json(v) }
                }),
            )
            .route(
                "/walletsolidity/gettransactioninfobyid",
                post(move || {
                    let v = info_resp.clone();
                    async move { Json(v) }
                }),
            )
            .route(
                "/walletsolidity/getblock",
                post(move || {
                    let v = blk_resp.clone();
                    async move { Json(v) }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn tron_fetch_verifies_txid_and_info_id_match_requested_hash() {
        let req_hash = "ab".repeat(32);
        let wrong_hash = "cd".repeat(32);
        let sender = TronAddress::from_bytes([0x11; 20]);
        let recipient = TronAddress::from_bytes([0x22; 20]);

        let valid_tx = |tx_id: &str| {
            json!({
                "txID": tx_id,
                "ret": [{"contractRet": "SUCCESS"}],
                "raw_data": {
                    "contract": [{
                        "type": "TransferContract",
                        "parameter": {
                            "value": {
                                "owner_address": sender.to_base58(),
                                "to_address": recipient.to_base58(),
                                "amount": 5_000_000_u64
                            }
                        }
                    }]
                }
            })
        };
        let blk = json!({"blockID": "99".repeat(32)});
        let client = reqwest::Client::new();

        // 1. Mismatched tx_json["txID"] -> rejected!
        let bad_tx_1 = spawn_mock_tron(
            valid_tx(&wrong_hash),
            json!({"id": wrong_hash, "blockNumber": 100, "blockTimeStamp": 1_796_000_500_000_u64}),
            blk.clone(),
        )
        .await;
        let bad_tx_2 = spawn_mock_tron(
            valid_tx(&wrong_hash),
            json!({"id": wrong_hash, "blockNumber": 100, "blockTimeStamp": 1_796_000_500_000_u64}),
            blk.clone(),
        )
        .await;
        let bad_tx_eps = vec![
            ProviderEndpoint::new_test_loopback("t1", bad_tx_1),
            ProviderEndpoint::new_test_loopback("t2", bad_tx_2),
        ];
        assert!(
            fetch_and_verify_tron_tx(
                &client,
                &bad_tx_eps,
                Asset::Trx,
                &req_hash,
                recipient,
                1_796_000_000
            )
            .await
            .is_err()
        );

        // 2. Mismatched or missing info_json["id"] -> rejected (NOT hardcoded to tx_id)!
        let bad_info_1 = spawn_mock_tron(
            valid_tx(&req_hash),
            json!({"id": wrong_hash, "blockNumber": 100, "blockTimeStamp": 1_796_000_500_000_u64}),
            blk.clone(),
        )
        .await;
        let bad_info_2 = spawn_mock_tron(
            valid_tx(&req_hash),
            json!({"blockNumber": 100, "blockTimeStamp": 1_796_000_500_000_u64}),
            blk.clone(),
        )
        .await;
        let bad_info_eps = vec![
            ProviderEndpoint::new_test_loopback("t1", bad_info_1),
            ProviderEndpoint::new_test_loopback("t2", bad_info_2),
        ];
        assert!(
            fetch_and_verify_tron_tx(
                &client,
                &bad_info_eps,
                Asset::Trx,
                &req_hash,
                recipient,
                1_796_000_000
            )
            .await
            .is_err()
        );

        // 3. Matching txID (uppercase normalized) and info.id -> 2-of-2 quorum succeeds!
        let good_1 = spawn_mock_tron(
            valid_tx(&req_hash.to_ascii_uppercase()),
            json!({"id": req_hash, "blockNumber": 100, "blockTimeStamp": 1_796_000_500_000_u64}),
            blk.clone(),
        )
        .await;
        let good_2 = spawn_mock_tron(
            valid_tx(&req_hash),
            json!({"id": req_hash.to_ascii_uppercase(), "blockNumber": 100, "blockTimeStamp": 1_796_000_500_000_u64}),
            blk,
        )
        .await;
        let good_eps = vec![
            ProviderEndpoint::new_test_loopback("t1", good_1),
            ProviderEndpoint::new_test_loopback("t2", good_2),
        ];
        let q = fetch_and_verify_tron_tx(
            &client,
            &good_eps,
            Asset::Trx,
            &req_hash,
            recipient,
            1_796_000_000,
        )
        .await
        .expect("matching TRON txID and info.id must verify");
        assert_eq!(q.value[0].tx_hash, req_hash);
        assert_eq!(q.value[0].amount, AtomicAmount(5_000_000));
    }
}

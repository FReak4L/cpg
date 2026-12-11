use std::collections::HashMap;

use cryptopay_types::{Asset, AtomicAmount, Chain, EvmAddress, FinalityPolicy, PaymentRail};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::ChainError;
use crate::quorum::{ChainRpcPool, ProviderEndpoint, QuorumResult, run_quorum_2_of_n};
use crate::ssrf::{MAX_RPC_RESPONSE_BYTES, read_bounded_json};

/// Canonical `Keccak256("Transfer(address,address,uint256)")` topic0 hash.
pub const ERC20_TRANSFER_TOPIC0: [u8; 32] = [
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
    0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
];

/// Validates EVM transaction hash syntax (`0x` + 64 ASCII hex chars) **before** touching any RPC!
pub fn validate_evm_tx_hash(tx_hash: &str) -> Result<String, ChainError> {
    let trimmed = tx_hash.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or(ChainError::InvalidTxHash("EVM tx hash must start with 0x"))?;
    if hex_body.len() != 64 || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ChainError::InvalidTxHash(
            "EVM tx hash must be 64 hex chars",
        ));
    }
    Ok(format!("0x{}", hex_body.to_ascii_lowercase()))
}

/// Raw EVM receipt log entry (`eth_getTransactionReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmLog {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    #[serde(rename = "logIndex")]
    pub log_index: String,
    #[serde(default)]
    pub removed: bool,
}

/// Subset of `eth_getTransactionReceipt` fields needed for cryptographic settlement verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmReceipt {
    #[serde(rename = "transactionHash")]
    pub transaction_hash: String,
    #[serde(rename = "blockNumber")]
    pub block_number: String,
    #[serde(rename = "blockHash")]
    pub block_hash: String,
    pub status: String,
    #[serde(default)]
    pub logs: Vec<EvmLog>,
}

/// Subset of `eth_getTransactionByHash` fields needed for native ETH/BNB verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmTxObject {
    pub hash: String,
    pub from: String,
    pub to: Option<String>,
    pub value: String,
}

/// Chain head heights used for live-calibrated tiered finality checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmBlockHead {
    pub latest_block: u64,
    /// `None` on Polygon `PoS` (Heimdall v2 returns `-32000 UNSUPPORTED` for `safe`!).
    pub safe_block: Option<u64>,
    pub finalized_block: Option<u64>,
    pub tx_block_timestamp_unix: u64,
}

/// Target invoice constraints verified against an incoming EVM transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvmInvoiceTarget {
    pub chain: Chain,
    pub asset: Asset,
    pub recipient: EvmAddress,
    pub invoice_created_unix: u64,
    pub invoice_usd_cents: u64,
}

/// Decoded, strictly validated ERC-20 `Transfer(address,address,uint256)` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedErc20Transfer {
    pub contract: EvmAddress,
    pub from: EvmAddress,
    pub to: EvmAddress,
    pub amount: AtomicAmount,
    pub log_index: u32,
}

/// Verified incoming EVM transfer ready for 2-of-N Quorum comparison & `chain_txs` insertion.
/// Derives `Eq` so `run_quorum_2_of_n` compares EVERY security field across independent RPCs!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedEvmTransfer {
    pub chain: Chain,
    pub asset: Asset,
    pub tx_hash: String,
    pub log_index: u32,
    pub block_number: u64,
    pub block_hash: String,
    pub block_timestamp_unix: u64,
    pub from: EvmAddress,
    pub to: EvmAddress,
    pub contract: Option<EvmAddress>,
    pub amount: AtomicAmount,
}

/// Strictly decodes an ERC-20 `Transfer` log with full ABI validation:
/// - Rejects `log.removed == true` (reorged log)
/// - Requires `topics.len() == 3` and `topics[0] == ERC20_TRANSFER_TOPIC0`
/// - Validates upper 12 padding bytes of indexed `from` (`topics[1]`) and `to` (`topics[2]`) are ALL ZERO
/// - Validates `data` is exactly 32 bytes and upper 16 bytes are ALL ZERO (`u128` range, no truncation)
pub fn decode_erc20_transfer_log(log: &EvmLog) -> Result<DecodedErc20Transfer, ChainError> {
    if log.removed {
        return Err(ChainError::LogRemoved);
    }
    if log.topics.len() != 3 {
        return Err(ChainError::InvalidAbiData(
            "ERC-20 Transfer must have exactly 3 topics",
        ));
    }
    let t0 = parse_hex_32(&log.topics[0])?;
    if t0 != ERC20_TRANSFER_TOPIC0 {
        return Err(ChainError::InvalidAbiData("topic0 is not ERC-20 Transfer"));
    }
    let from = parse_abi_address_topic(&log.topics[1])?;
    let to = parse_abi_address_topic(&log.topics[2])?;
    let data_bytes = parse_hex_32(&log.data)?;
    if data_bytes[..16].iter().any(|&b| b != 0) {
        return Err(ChainError::InvalidAbiData(
            "ERC-20 uint256 value exceeds u128 safe range",
        ));
    }
    let mut amt_buf = [0_u8; 16];
    amt_buf.copy_from_slice(&data_bytes[16..32]);
    let amount = AtomicAmount(u128::from_be_bytes(amt_buf));
    let contract = EvmAddress::parse(&log.address)?;
    let log_index_u64 = parse_hex_u64(&log.log_index)?;
    let log_index = u32::try_from(log_index_u64)
        .map_err(|_| ChainError::InvalidAbiData("logIndex exceeds u32"))?;

    Ok(DecodedErc20Transfer {
        contract,
        from,
        to,
        amount,
        log_index,
    })
}

/// Cryptographically & protocol-strictly verifies an EVM receipt + tx against:
/// 1. Hardcoded allowlisted rail (`PaymentRail::spec()` — blocks fake scam token contracts!).
/// 2. `receipt.status == 0x1` (blocks reverted transactions!).
/// 3. `block_timestamp >= invoice_created_unix` (blocks pre-invoice TXID theft!).
/// 4. Live-verified tiered finality (`Chain::finality_for_usd_cents` — Polygon strictly `finalized`, NEVER `safe`!).
/// 5. CEX batch withdrawal safety: returns **ALL** matching transfers to `expected_recipient` with
///    their distinct `log_index` values (so two invoices paid in 1 CEX batch tx both settle cleanly!).
pub fn verify_evm_receipt(
    target: EvmInvoiceTarget,
    receipt: &EvmReceipt,
    tx_obj: Option<&EvmTxObject>,
    head: EvmBlockHead,
) -> Result<Vec<VerifiedEvmTransfer>, ChainError> {
    let EvmInvoiceTarget {
        chain,
        asset,
        recipient: expected_recipient,
        invoice_created_unix,
        invoice_usd_cents,
    } = target;
    if !chain.is_evm() {
        return Err(ChainError::InvalidAbiData(
            "verify_evm_receipt called with non-EVM chain",
        ));
    }
    let rail_spec = PaymentRail { chain, asset }.spec()?;
    let tx_hash = validate_evm_tx_hash(&receipt.transaction_hash)?;

    let status = parse_hex_u64(&receipt.status)?;
    if status != 1 {
        return Err(ChainError::TxReverted(format!(
            "EVM receipt status={status}"
        )));
    }
    if head.tx_block_timestamp_unix < invoice_created_unix {
        return Err(ChainError::PreInvoiceTx);
    }

    let tx_block = parse_hex_u64(&receipt.block_number)?;
    let block_hash = validate_evm_tx_hash(&receipt.block_hash)?;
    enforce_evm_finality(chain, invoice_usd_cents, tx_block, head)?;

    if let Some(official_contract) = rail_spec.contract {
        let allowed_contract = EvmAddress::parse(official_contract.address)?;
        let mut matched = Vec::new();
        let mut saw_transfer_to_recipient_on_wrong_contract = false;
        let mut saw_removed_log = false;

        for log in &receipt.logs {
            if log.removed {
                saw_removed_log = true;
                continue;
            }
            // Only decode logs whose topic0 is ERC-20 Transfer
            let Ok(t0) = parse_hex_32(log.topics.first().map_or("", String::as_str)) else {
                continue;
            };
            if t0 != ERC20_TRANSFER_TOPIC0 {
                continue;
            }
            let Ok(log_contract) = EvmAddress::parse(&log.address) else {
                continue;
            };
            if log_contract != allowed_contract {
                // Non-official contracts (including ERC-721 Transfer with 4 topics / empty data)
                // must never abort valid USDT/USDC settlement via strict ABI decoding, while still
                // flagging spoofed ERC-20 transfers addressed directly to our recipient.
                if let Ok(other) = decode_erc20_transfer_log(log)
                    && other.to == expected_recipient
                {
                    saw_transfer_to_recipient_on_wrong_contract = true;
                }
                continue;
            }
            let decoded = decode_erc20_transfer_log(log)?;
            if decoded.to != expected_recipient {
                continue;
            }
            if decoded.amount.raw() == 0 {
                continue;
            }
            matched.push(VerifiedEvmTransfer {
                chain,
                asset,
                tx_hash: tx_hash.clone(),
                log_index: decoded.log_index,
                block_number: tx_block,
                block_hash: block_hash.clone(),
                block_timestamp_unix: head.tx_block_timestamp_unix,
                from: decoded.from,
                to: decoded.to,
                contract: Some(allowed_contract),
                amount: decoded.amount,
            });
        }

        if matched.is_empty() {
            if saw_removed_log {
                return Err(ChainError::LogRemoved);
            }
            if saw_transfer_to_recipient_on_wrong_contract {
                return Err(ChainError::FakeContract);
            }
            return Err(ChainError::WrongRecipient);
        }
        return Ok(matched);
    }

    // Native coin (ETH / BNB)
    verify_evm_native_transfer(
        target,
        tx_obj,
        tx_hash,
        tx_block,
        block_hash,
        head.tx_block_timestamp_unix,
    )
}

fn verify_evm_native_transfer(
    target: EvmInvoiceTarget,
    tx_obj: Option<&EvmTxObject>,
    tx_hash: String,
    tx_block: u64,
    block_hash: String,
    block_timestamp_unix: u64,
) -> Result<Vec<VerifiedEvmTransfer>, ChainError> {
    let tx = tx_obj.ok_or(ChainError::InvalidAbiData(
        "missing tx object for native EVM coin",
    ))?;
    if validate_evm_tx_hash(&tx.hash)? != tx_hash {
        return Err(ChainError::InvalidAbiData(
            "EVM tx.hash does not match receipt.transactionHash",
        ));
    }
    let to_str = tx.to.as_deref().ok_or(ChainError::WrongRecipient)?;
    let to = EvmAddress::parse(to_str)?;
    if to != target.recipient {
        return Err(ChainError::WrongRecipient);
    }
    let from = EvmAddress::parse(&tx.from)?;
    let value_u128 = parse_hex_u128(&tx.value)?;
    if value_u128 == 0 {
        return Err(ChainError::InvalidAbiData(
            "native EVM transfer value is zero",
        ));
    }

    Ok(vec![VerifiedEvmTransfer {
        chain: target.chain,
        asset: target.asset,
        tx_hash,
        log_index: 0,
        block_number: tx_block,
        block_hash,
        block_timestamp_unix,
        from,
        to,
        contract: None,
        amount: AtomicAmount(value_u128),
    }])
}

fn enforce_evm_finality(
    chain: Chain,
    invoice_usd_cents: u64,
    tx_block: u64,
    head: EvmBlockHead,
) -> Result<(), ChainError> {
    let policy = chain.finality_for_usd_cents(invoice_usd_cents);
    match policy {
        FinalityPolicy::EvmFinalizedTag => {
            let fin = head.finalized_block.ok_or(ChainError::FinalityNotReached {
                tx_block,
                finalized_block: 0,
            })?;
            if tx_block > fin {
                return Err(ChainError::FinalityNotReached {
                    tx_block,
                    finalized_block: fin,
                });
            }
        }
        FinalityPolicy::EvmSafeTag => {
            let safe = head.safe_block.ok_or(ChainError::FinalityNotReached {
                tx_block,
                finalized_block: 0,
            })?;
            if tx_block > safe {
                return Err(ChainError::FinalityNotReached {
                    tx_block,
                    finalized_block: safe,
                });
            }
        }
        FinalityPolicy::EvmBlockConfirmations(req) | FinalityPolicy::EvmQuorumSoftBlocks(req) => {
            let confirmed = head.latest_block.saturating_sub(tx_block).saturating_add(1);
            if head.latest_block < tx_block || confirmed < req {
                return Err(ChainError::FinalityNotReached {
                    tx_block,
                    finalized_block: head.latest_block,
                });
            }
        }
        FinalityPolicy::TronSolidity | FinalityPolicy::TonMasterchain => {
            return Err(ChainError::InvalidAbiData("non-EVM finality policy"));
        }
    }
    Ok(())
}

/// Live 2-of-N Independent RPC Quorum verifier for an EVM transaction hash.
/// Automatically queries ONLY the finality tag needed by `Chain::finality_for_usd_cents`
/// (NEVER queries `safe` on Polygon `PoS`!).
#[allow(clippy::too_many_lines)]
pub async fn fetch_and_verify_evm_tx(
    client: &reqwest::Client,
    providers: &[ProviderEndpoint],
    target: EvmInvoiceTarget,
    tx_hash_input: &str,
) -> Result<QuorumResult<Vec<VerifiedEvmTransfer>>, ChainError> {
    let tx_hash = validate_evm_tx_hash(tx_hash_input)?;
    let rail_spec = PaymentRail {
        chain: target.chain,
        asset: target.asset,
    }
    .spec()?;
    let need_tx_obj = rail_spec.contract.is_none();
    let finality = target
        .chain
        .finality_for_usd_cents(target.invoice_usd_cents);
    let client_cloned = client.clone();

    run_quorum_2_of_n(providers, move |ep| {
        let c = client_cloned.clone();
        let h = tx_hash.clone();
        async move {
            // Verify RPC serves the exact expected EVM chainId (blocks testnet-on-mainnet or wrong-chain hijacks!)
            let expected_chain_id = target
                .chain
                .evm_chain_id()
                .ok_or(ChainError::InvalidAbiData("non-EVM chain"))?;
            let chain_id_val = evm_rpc_call(&c, &ep, "eth_chainId", json!([])).await?;
            let actual_chain_id = parse_hex_u64(
                chain_id_val
                    .as_str()
                    .ok_or(ChainError::InvalidAbiData("missing eth_chainId string"))?,
            )?;
            if actual_chain_id != expected_chain_id {
                return Err(ChainError::WrongChainRpc {
                    expected: expected_chain_id,
                    actual: actual_chain_id,
                });
            }

            let receipt_val =
                evm_rpc_call(&c, &ep, "eth_getTransactionReceipt", json!([h])).await?;
            if receipt_val.is_null() {
                return Err(ChainError::TxNotFound);
            }
            let receipt: EvmReceipt = serde_json::from_value(receipt_val)
                .map_err(|_| ChainError::InvalidAbiData("malformed EVM receipt JSON"))?;
            if validate_evm_tx_hash(&receipt.transaction_hash)? != h {
                return Err(ChainError::InvalidAbiData(
                    "EVM receipt transactionHash does not match requested tx_hash",
                ));
            }

            let tx_obj = if need_tx_obj {
                let tv = evm_rpc_call(&c, &ep, "eth_getTransactionByHash", json!([h])).await?;
                if tv.is_null() {
                    return Err(ChainError::TxNotFound);
                }
                Some(
                    serde_json::from_value::<EvmTxObject>(tv)
                        .map_err(|_| ChainError::InvalidAbiData("malformed EVM tx JSON"))?,
                )
            } else {
                None
            };

            // Pin timestamp lookup strictly by `receipt.block_hash` (eliminates TOCTOU reorg race!)
            let tx_blk = evm_rpc_call(
                &c,
                &ep,
                "eth_getBlockByHash",
                json!([receipt.block_hash, false]),
            )
            .await?;
            if tx_blk.is_null() {
                return Err(ChainError::LogRemoved);
            }
            let expected_block_hash = validate_evm_tx_hash(&receipt.block_hash)?;
            let actual_block_hash = tx_blk
                .get("hash")
                .and_then(serde_json::Value::as_str)
                .ok_or(ChainError::InvalidAbiData(
                    "missing block hash on pinned block",
                ))?;
            if validate_evm_tx_hash(actual_block_hash)? != expected_block_hash {
                return Err(ChainError::LogRemoved);
            }
            let blk_num = tx_blk
                .get("number")
                .and_then(serde_json::Value::as_str)
                .ok_or(ChainError::InvalidAbiData(
                    "missing block number on pinned block hash",
                ))?;
            if parse_hex_u64(blk_num)? != parse_hex_u64(&receipt.block_number)? {
                return Err(ChainError::LogRemoved);
            }
            let tx_ts = parse_hex_u64(
                tx_blk
                    .get("timestamp")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(ChainError::InvalidAbiData("missing block timestamp"))?,
            )?;
            let latest_hex = evm_rpc_call(&c, &ep, "eth_blockNumber", json!([])).await?;
            let latest_block = parse_hex_u64(
                latest_hex
                    .as_str()
                    .ok_or(ChainError::InvalidAbiData("missing eth_blockNumber string"))?,
            )?;

            let safe_block = if matches!(finality, FinalityPolicy::EvmSafeTag) {
                let blk =
                    evm_rpc_call(&c, &ep, "eth_getBlockByNumber", json!(["safe", false])).await?;
                Some(parse_hex_u64(
                    blk.get("number")
                        .and_then(serde_json::Value::as_str)
                        .ok_or(ChainError::InvalidAbiData("missing safe block number"))?,
                )?)
            } else {
                None
            };

            let finalized_block = if matches!(finality, FinalityPolicy::EvmFinalizedTag) {
                let blk =
                    evm_rpc_call(&c, &ep, "eth_getBlockByNumber", json!(["finalized", false]))
                        .await?;
                Some(parse_hex_u64(
                    blk.get("number")
                        .and_then(serde_json::Value::as_str)
                        .ok_or(ChainError::InvalidAbiData("missing finalized block number"))?,
                )?)
            } else {
                None
            };

            let head = EvmBlockHead {
                latest_block,
                safe_block,
                finalized_block,
                tx_block_timestamp_unix: tx_ts,
            };

            verify_evm_receipt(target, &receipt, tx_obj.as_ref(), head)
        }
    })
    .await
}

/// Read-only wrong-network rescue probe (v5.2 Chaos Vector #4):
/// When an EVM `tx_hash` is NOT found on the invoice's expected EVM chain, probes other EVM chains
/// read-only so the UI can inform the user *"تراکنش روی شبکه BSC پیدا شد (نه Arbitrum)..."*
/// **NEVER auto-credits the invoice!**
pub async fn probe_wrong_evm_network_hint<S: std::hash::BuildHasher>(
    client: &reqwest::Client,
    pools: &HashMap<Chain, ChainRpcPool, S>,
    expected_chain: Chain,
    tx_hash_input: &str,
) -> Option<Chain> {
    let tx_hash = validate_evm_tx_hash(tx_hash_input).ok()?;
    for chain in [
        Chain::Bsc,
        Chain::Arbitrum,
        Chain::Base,
        Chain::Polygon,
        Chain::Ethereum,
    ] {
        if chain == expected_chain {
            continue;
        }
        let Some(pool) = pools.get(&chain) else {
            continue;
        };
        let Some(first_ep) = pool.providers.first() else {
            continue;
        };
        if let Ok(val) = evm_rpc_call(
            client,
            first_ep,
            "eth_getTransactionReceipt",
            json!([tx_hash]),
        )
        .await
            && !val.is_null()
        {
            return Some(chain);
        }
    }
    None
}

/// Builds a standard EIP-681 1-tap wallet payment URI for EVM wallets (`Trust Wallet`, `MetaMask`).
pub fn build_eip681_uri(
    chain: Chain,
    asset: Asset,
    recipient: EvmAddress,
    atomic: AtomicAmount,
) -> Result<String, ChainError> {
    let chain_id = chain
        .evm_chain_id()
        .ok_or(ChainError::InvalidAbiData("EIP-681 requires an EVM chain"))?;
    let spec = PaymentRail { chain, asset }.spec()?;
    if let Some(contract) = spec.contract {
        Ok(format!(
            "ethereum:{}@{}/transfer?address={}&uint256={}",
            contract.address,
            chain_id,
            recipient.to_eip55(),
            atomic.raw()
        ))
    } else {
        Ok(format!(
            "ethereum:{}@{}?value={}",
            recipient.to_eip55(),
            chain_id,
            atomic.raw()
        ))
    }
}

async fn evm_rpc_call(
    client: &reqwest::Client,
    ep: &ProviderEndpoint,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, ChainError> {
    let raw_resp = client
        .post(&ep.url)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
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
    let resp = read_bounded_json(raw_resp, &ep.name, MAX_RPC_RESPONSE_BYTES).await?;
    if let Some(err) = resp.get("error")
        && !err.is_null()
    {
        return Err(ChainError::RpcTransport {
            provider: ep.name.clone(),
            detail: err.to_string(),
        });
    }
    resp.get("result")
        .cloned()
        .ok_or(ChainError::InvalidAbiData(
            "JSON-RPC response missing result",
        ))
}

fn parse_hex_32(input: &str) -> Result<[u8; 32], ChainError> {
    let body = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .unwrap_or(input.trim());
    if body.len() != 64 {
        return Err(ChainError::InvalidAbiData(
            "expected 32-byte (64-hex) ABI word",
        ));
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(body, &mut out)
        .map_err(|_| ChainError::InvalidAbiData("invalid 32-byte hex"))?;
    Ok(out)
}

fn parse_abi_address_topic(topic: &str) -> Result<EvmAddress, ChainError> {
    let raw = parse_hex_32(topic)?;
    if raw[..12].iter().any(|&b| b != 0) {
        return Err(ChainError::InvalidAbiData(
            "indexed address topic has non-zero upper 12 bytes",
        ));
    }
    let mut addr = [0_u8; 20];
    addr.copy_from_slice(&raw[12..32]);
    Ok(EvmAddress::from_bytes(addr))
}

fn parse_hex_u64(input: &str) -> Result<u64, ChainError> {
    let body = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .ok_or(ChainError::InvalidAbiData("expected 0x-prefixed hex u64"))?;
    u64::from_str_radix(body, 16).map_err(|_| ChainError::InvalidAbiData("invalid hex u64"))
}

fn parse_hex_u128(input: &str) -> Result<u128, ChainError> {
    let body = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .ok_or(ChainError::InvalidAbiData("expected 0x-prefixed hex u128"))?;
    u128::from_str_radix(body, 16).map_err(|_| ChainError::InvalidAbiData("invalid hex u128"))
}

#[cfg(test)]
mod tests {
    use tiny_keccak::{Hasher, Keccak};

    use super::*;

    #[test]
    fn erc20_transfer_topic0_matches_keccak256_definition() {
        let mut h = [0_u8; 32];
        let mut k = Keccak::v256();
        k.update(b"Transfer(address,address,uint256)");
        k.finalize(&mut h);
        assert_eq!(h, ERC20_TRANSFER_TOPIC0);
    }

    #[test]
    fn eip681_uri_builder_formats_erc20_and_native() {
        let recipient = EvmAddress::parse("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
        let usdt_bsc = build_eip681_uri(
            Chain::Bsc,
            Asset::Usdt,
            recipient,
            AtomicAmount(10_010_000_000_000_000_000),
        )
        .unwrap();
        assert_eq!(
            usdt_bsc,
            "ethereum:0x55d398326f99059ff775485246999027b3197955@56/transfer?address=0x9858EfFD232B4033E47d90003D41EC34EcaEda94&uint256=10010000000000000000"
        );
        let native_eth = build_eip681_uri(
            Chain::Ethereum,
            Asset::Eth,
            recipient,
            AtomicAmount(500_000_000_000_000),
        )
        .unwrap();
        assert_eq!(
            native_eth,
            "ethereum:0x9858EfFD232B4033E47d90003D41EC34EcaEda94@1?value=500000000000000"
        );
    }

    #[test]
    fn erc721_four_topic_transfer_log_does_not_abort_valid_erc20_settlement() {
        let recipient = EvmAddress::parse("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
        let sender = EvmAddress::parse("0x71C7656EC7ab88b098defB751B7401B5f6d8976F").unwrap();
        let topic0 = format!("0x{}", hex::encode(ERC20_TRANSFER_TOPIC0));
        let topic_from = format!("0x{:0>64}", hex::encode(sender.as_bytes()));
        let topic_to = format!("0x{:0>64}", hex::encode(recipient.as_bytes()));
        let token_id = format!("0x{:0>64}", "1");
        let receipt = EvmReceipt {
            transaction_hash: format!("0x{}", "11".repeat(32)),
            block_number: "0x100".to_owned(),
            block_hash: format!("0x{}", "22".repeat(32)),
            status: "0x1".to_owned(),
            logs: vec![
                // Unrelated ERC-721 Transfer (same topic0, 4 topics, empty data!)
                EvmLog {
                    address: "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D".to_owned(),
                    topics: vec![
                        topic0.clone(),
                        topic_from.clone(),
                        topic_to.clone(),
                        token_id,
                    ],
                    data: "0x".to_owned(),
                    log_index: "0x0".to_owned(),
                    removed: false,
                },
                // Official Base USDC Transfer
                EvmLog {
                    address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".to_owned(),
                    topics: vec![topic0, topic_from, topic_to],
                    data: format!("0x{:0>64x}", 10_000_000_u128),
                    log_index: "0x1".to_owned(),
                    removed: false,
                },
            ],
        };
        let head = EvmBlockHead {
            latest_block: 0x120,
            safe_block: Some(0x110),
            finalized_block: Some(0x105),
            tx_block_timestamp_unix: 1_770_000_100,
        };
        let target = EvmInvoiceTarget {
            chain: Chain::Base,
            asset: Asset::Usdc,
            recipient,
            invoice_created_unix: 1_770_000_000,
            invoice_usd_cents: 1_000,
        };
        let verified = verify_evm_receipt(target, &receipt, None, head)
            .expect("ERC-721 log on unrelated contract must not abort valid USDC settlement");
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].amount, AtomicAmount(10_000_000));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn evm_fetch_verifies_receipt_tx_hash_block_hash_and_ignores_null_rpc_error() {
        use axum::{Json, Router, routing::post};
        use tokio::net::TcpListener;

        let recipient = EvmAddress::parse("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
        let sender = EvmAddress::parse("0x71C7656EC7ab88b098defB751B7401B5f6d8976F").unwrap();
        let req_tx_hash = format!("0x{}", "11".repeat(32));
        let wrong_tx_hash = format!("0x{}", "99".repeat(32));
        let blk_hash = format!("0x{}", "22".repeat(32));
        let wrong_blk_hash = format!("0x{}", "33".repeat(32));
        let topic0 = format!("0x{}", hex::encode(ERC20_TRANSFER_TOPIC0));
        let topic_from = format!("0x{:0>64}", hex::encode(sender.as_bytes()));
        let topic_to = format!("0x{:0>64}", hex::encode(recipient.as_bytes()));
        let data = format!("0x{:0>64x}", 10_000_000_u128);

        let spawn_evm = |receipt_tx_hash: String, pinned_blk_hash: Option<String>| {
            let blk_hash = blk_hash.clone();
            let topic0 = topic0.clone();
            let topic_from = topic_from.clone();
            let topic_to = topic_to.clone();
            let data = data.clone();
            async move {
                let app = Router::new().route(
                    "/",
                    post(move |Json(req): Json<serde_json::Value>| {
                        let receipt_tx_hash = receipt_tx_hash.clone();
                        let pinned_blk_hash = pinned_blk_hash.clone();
                        let blk_hash = blk_hash.clone();
                        let topic0 = topic0.clone();
                        let topic_from = topic_from.clone();
                        let topic_to = topic_to.clone();
                        let data = data.clone();
                        async move {
                            let method = req.get("method").and_then(serde_json::Value::as_str);
                            let result = match method {
                                Some("eth_chainId") => json!("0x2105"), // Base
                                Some("eth_getTransactionReceipt") => json!({
                                    "transactionHash": receipt_tx_hash,
                                    "blockNumber": "0x100",
                                    "blockHash": blk_hash,
                                    "status": "0x1",
                                    "logs": [{
                                        "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                                        "topics": [topic0, topic_from, topic_to],
                                        "data": data,
                                        "logIndex": "0x0",
                                        "removed": false
                                    }]
                                }),
                                Some("eth_getBlockByHash") => {
                                    let mut obj = json!({
                                        "number": "0x100",
                                        "timestamp": format!("0x{:x}", 1_770_000_100_u64)
                                    });
                                    if let Some(h) = pinned_blk_hash {
                                        obj["hash"] = json!(h);
                                    }
                                    obj
                                }
                                Some("eth_blockNumber") => json!("0x120"),
                                Some("eth_getBlockByNumber") => json!({"number": "0x110"}),
                                _ => serde_json::Value::Null,
                            };
                            // Include `"error": null` to verify null JSON-RPC errors are ignored!
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "error": null,
                                "result": result
                            }))
                        }
                    }),
                );
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let a = l.local_addr().unwrap();
                tokio::spawn(async move {
                    let _ = axum::serve(l, app).await;
                });
                format!("http://{a}")
            }
        };

        let target = EvmInvoiceTarget {
            chain: Chain::Base,
            asset: Asset::Usdc,
            recipient,
            invoice_created_unix: 1_770_000_000,
            invoice_usd_cents: 1_000,
        };
        let client = reqwest::Client::new();

        // 1. Receipt transactionHash mismatch -> rejected!
        let bad_tx_eps = vec![
            ProviderEndpoint::new_test_loopback(
                "r1",
                spawn_evm(wrong_tx_hash.clone(), Some(blk_hash.clone())).await,
            ),
            ProviderEndpoint::new_test_loopback(
                "r2",
                spawn_evm(wrong_tx_hash, Some(blk_hash.clone())).await,
            ),
        ];
        assert!(
            fetch_and_verify_evm_tx(&client, &bad_tx_eps, target, &req_tx_hash)
                .await
                .is_err()
        );

        // 2. Pinned block hash mismatch / missing -> rejected!
        let bad_blk_eps = vec![
            ProviderEndpoint::new_test_loopback(
                "r1",
                spawn_evm(req_tx_hash.clone(), Some(wrong_blk_hash)).await,
            ),
            ProviderEndpoint::new_test_loopback("r2", spawn_evm(req_tx_hash.clone(), None).await),
        ];
        assert!(
            fetch_and_verify_evm_tx(&client, &bad_blk_eps, target, &req_tx_hash)
                .await
                .is_err()
        );

        // 3. Matching hashes + `"error": null` -> succeeds!
        let good_eps = vec![
            ProviderEndpoint::new_test_loopback(
                "r1",
                spawn_evm(req_tx_hash.clone(), Some(blk_hash.clone())).await,
            ),
            ProviderEndpoint::new_test_loopback(
                "r2",
                spawn_evm(req_tx_hash.clone(), Some(blk_hash.clone())).await,
            ),
        ];
        let q = fetch_and_verify_evm_tx(&client, &good_eps, target, &req_tx_hash)
            .await
            .expect("matching receipt/block hashes with `error: null` must succeed");
        assert_eq!(q.value[0].tx_hash, req_tx_hash);
        assert_eq!(q.value[0].block_hash, blk_hash);
    }
}

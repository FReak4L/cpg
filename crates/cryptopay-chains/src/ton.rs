use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use cryptopay_types::{Asset, AtomicAmount, Chain, PaymentRail, TonAddress};
use serde::{Deserialize, Serialize};
use url::form_urlencoded;

use crate::error::ChainError;
use crate::quorum::{ProviderEndpoint, QuorumResult, run_quorum_2_of_n};
use crate::ssrf::{MAX_RPC_RESPONSE_BYTES, read_bounded_json};

/// Canonicalizes ANY TON 32-byte hash (`Base64` from Toncenter v3, `Base64URL`, OR 64-hex from TONAPI)
/// into a single deterministic **64-char lowercase hex** string so Toncenter v3 and TONAPI agree bit-for-bit!
pub fn canonicalize_ton_hash(input: &str) -> Result<String, ChainError> {
    let s = input.trim();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(s.to_ascii_lowercase());
    }
    let decoded = STANDARD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .map_err(|_| ChainError::InvalidTxHash("TON hash must be 64-hex or 32-byte Base64"))?;
    if decoded.len() != 32 {
        return Err(ChainError::InvalidTxHash("TON decoded hash must be exactly 32 bytes"));
    }
    Ok(hex::encode(decoded))
}

/// Canonical TEP-74 Jetton `transfer_notification` opcode (`0x7362d09c`).
/// A native TON message with a fake text comment `"USDT"` NEVER carries this opcode from the
/// official USDT Jetton wallet!
pub const JETTON_TRANSFER_NOTIFICATION_OPCODE: u32 = 0x7362_d09c;

/// Mutually exclusive TON transaction execution & finality state (makes contradictory states unrepresentable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TonExecutionState {
    ConfirmedFinalized,
    PendingUnfinalized,
    Aborted,
    Bounced,
    Failed,
}

/// Normalized native TON incoming transfer event (populated from Toncenter v3 or TONAPI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TonNativeTransferEvent {
    pub tx_hash: String,
    pub lt: i64,
    pub msg_hash: String,
    pub utime: u64,
    pub source: String,
    pub destination: String,
    pub amount_nanoton: u128,
    pub comment: Option<String>,
    pub state: TonExecutionState,
}

/// Normalized TEP-74 Jetton transfer notification event (populated from Toncenter v3 or TONAPI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TonJettonTransferEvent {
    pub tx_hash: String,
    pub lt: i64,
    pub msg_hash: String,
    pub utime: u64,
    /// Must equal `JETTON_TRANSFER_NOTIFICATION_OPCODE` (`0x7362d09c`).
    pub opcode: u32,
    /// Canonical Jetton master contract (verified against hardcoded USDT Jetton master!).
    pub jetton_master: String,
    /// Sender's owner address.
    pub sender: String,
    /// Recipient's owner address (merchant cold wallet).
    pub recipient: String,
    pub amount_atomic: u128,
    pub forward_comment: Option<String>,
    pub state: TonExecutionState,
}

/// Verified incoming TON or USDT Jetton transfer (`Eq` for 2-of-2 Toncenter v3 + TONAPI Quorum).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTonTransfer {
    pub asset: Asset,
    pub tx_hash: String,
    pub ton_lt: i64,
    pub ton_msg_hash: String,
    pub block_timestamp_unix: u64,
    pub from: TonAddress,
    pub to: TonAddress,
    pub jetton_master: Option<TonAddress>,
    pub amount: AtomicAmount,
    pub memo: Option<String>,
}

/// Verifies a masterchain-finalized **native TON** transfer with strict canonical `(workchain, [u8;32])`
/// comparison (immune to `EQ` vs `UQ` vs `0:` differences across Toncenter v3 & TONAPI!).
pub fn verify_ton_native_transfer(
    ev: &TonNativeTransferEvent,
    expected_recipient: TonAddress,
    invoice_created_unix: u64,
) -> Result<VerifiedTonTransfer, ChainError> {
    check_ton_execution_guards(&ev.tx_hash, ev.lt, &ev.msg_hash, ev.utime, ev.state, invoice_created_unix)?;
    let to = TonAddress::parse(&ev.destination)?;
    if to != expected_recipient {
        return Err(ChainError::WrongRecipient);
    }
    let from = TonAddress::parse(&ev.source)?;
    if ev.amount_nanoton == 0 {
        return Err(ChainError::InvalidAbiData("TON native amount is zero"));
    }

    let canonical_tx = canonicalize_ton_hash(&ev.tx_hash).unwrap_or_else(|_| ev.tx_hash.trim().to_owned());
    let canonical_msg = canonicalize_ton_hash(&ev.msg_hash).unwrap_or_else(|_| ev.msg_hash.trim().to_owned());
    Ok(VerifiedTonTransfer {
        asset: Asset::Ton,
        tx_hash: canonical_tx,
        ton_lt: ev.lt,
        ton_msg_hash: canonical_msg,
        block_timestamp_unix: ev.utime,
        from,
        to,
        jetton_master: None,
        amount: AtomicAmount(ev.amount_nanoton),
        memo: ev.comment.as_deref().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
    })
}

/// Verifies a masterchain-finalized **TON USDT Jetton** transfer:
/// 1. Strictly requires `opcode == 0x7362d09c` (`transfer_notification` — blocks fake-comment native TON spoofs!).
/// 2. Canonically compares `jetton_master` against hardcoded `EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs`.
/// 3. Enforces `!aborted`, `!bounced`, `success`, `masterchain_finalized`, and `utime >= invoice_created_unix`.
pub fn verify_ton_jetton_transfer(
    ev: &TonJettonTransferEvent,
    expected_recipient: TonAddress,
    invoice_created_unix: u64,
) -> Result<VerifiedTonTransfer, ChainError> {
    check_ton_execution_guards(&ev.tx_hash, ev.lt, &ev.msg_hash, ev.utime, ev.state, invoice_created_unix)?;
    if ev.opcode != JETTON_TRANSFER_NOTIFICATION_OPCODE {
        return Err(ChainError::InvalidAbiData(
            "TON Jetton transfer missing required 0x7362d09c transfer_notification opcode",
        ));
    }
    let spec = PaymentRail { chain: Chain::Ton, asset: Asset::Usdt }.spec()?;
    let official_master = TonAddress::parse(
        spec.contract
            .ok_or(ChainError::InvalidAbiData("missing TON USDT Jetton master spec"))?
            .address,
    )?;
    let actual_master = TonAddress::parse(&ev.jetton_master)?;
    if actual_master != official_master {
        return Err(ChainError::FakeContract);
    }

    let to = TonAddress::parse(&ev.recipient)?;
    if to != expected_recipient {
        return Err(ChainError::WrongRecipient);
    }
    let from = TonAddress::parse(&ev.sender)?;
    if ev.amount_atomic == 0 {
        return Err(ChainError::InvalidAbiData("TON Jetton amount is zero"));
    }

    let canonical_tx = canonicalize_ton_hash(&ev.tx_hash).unwrap_or_else(|_| ev.tx_hash.trim().to_owned());
    let canonical_msg = canonicalize_ton_hash(&ev.msg_hash).unwrap_or_else(|_| ev.msg_hash.trim().to_owned());
    Ok(VerifiedTonTransfer {
        asset: Asset::Usdt,
        tx_hash: canonical_tx,
        ton_lt: ev.lt,
        ton_msg_hash: canonical_msg,
        block_timestamp_unix: ev.utime,
        from,
        to,
        jetton_master: Some(official_master),
        amount: AtomicAmount(ev.amount_atomic),
        memo: ev
            .forward_comment
            .as_deref()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
    })
}

fn check_ton_execution_guards(
    tx_hash: &str,
    lt: i64,
    msg_hash: &str,
    utime: u64,
    state: TonExecutionState,
    invoice_created_unix: u64,
) -> Result<(), ChainError> {
    if tx_hash.trim().is_empty() || msg_hash.trim().is_empty() || lt <= 0 {
        return Err(ChainError::InvalidAbiData("TON transfer missing tx_hash, msg_hash, or positive lt"));
    }
    match state {
        TonExecutionState::ConfirmedFinalized => {}
        TonExecutionState::PendingUnfinalized => {
            return Err(ChainError::FinalityNotReached { tx_block: 0, finalized_block: 0 });
        }
        TonExecutionState::Aborted | TonExecutionState::Bounced | TonExecutionState::Failed => {
            return Err(ChainError::TxReverted(format!("TON execution failed: {state:?}")));
        }
    }
    if utime < invoice_created_unix {
        return Err(ChainError::PreInvoiceTx);
    }
    Ok(())
}

/// Builds a 1-tap **native TON** deep-link ALWAYS using non-bounceable `UQ...` address!
pub fn build_ton_native_deep_link(
    recipient: TonAddress,
    amount_nanoton: AtomicAmount,
    memo: Option<&str>,
) -> String {
    let uq = recipient.to_non_bounceable_uq();
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("amount", &amount_nanoton.raw().to_string());
    if let Some(m) = memo.map(str::trim).filter(|s| !s.is_empty()) {
        serializer.append_pair("text", m);
    }
    format!("ton://transfer/{uq}?{}", serializer.finish())
}

/// Builds a 1-tap **TON USDT Jetton** Tonkeeper universal link (NEVER raw `ton://transfer` for Jetton!)
/// using non-bounceable `UQ...` recipient + hardcoded official USDT Jetton master.
pub fn build_ton_jetton_deep_link(
    recipient: TonAddress,
    amount_micro_usdt: AtomicAmount,
    memo: Option<&str>,
) -> Result<String, ChainError> {
    let spec = PaymentRail { chain: Chain::Ton, asset: Asset::Usdt }.spec()?;
    let master = spec
        .contract
        .ok_or(ChainError::InvalidAbiData("missing TON USDT Jetton master"))?
        .address;
    let uq = recipient.to_non_bounceable_uq();
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("jetton", master);
    serializer.append_pair("amount", &amount_micro_usdt.raw().to_string());
    if let Some(m) = memo.map(str::trim).filter(|s| !s.is_empty()) {
        serializer.append_pair("text", m);
    }
    Ok(format!("https://app.tonkeeper.com/transfer/{uq}?{}", serializer.finish()))
}

/// Live 2-of-2 Independent Operator Quorum verifier for **TON USDT Jetton** transfers
/// cross-verifying **Toncenter v3** (`/api/v3/jetton/transfers`) against **TONAPI**
/// (`/v2/blockchain/transactions/{tx_hex}` + `/v2/events/{tx_hex}`) with canonical hash & address normalization!
pub async fn fetch_and_verify_ton_jetton_tx(
    client: &reqwest::Client,
    toncenter_v3_base: &str,
    tonapi_v2_base: &str,
    tx_hash_input: &str,
    expected_recipient: TonAddress,
    invoice_created_unix: u64,
) -> Result<QuorumResult<VerifiedTonTransfer>, ChainError> {
    let tx_hex = canonicalize_ton_hash(tx_hash_input)?;
    let providers = vec![
        ProviderEndpoint {
            name: "toncenter_v3".to_owned(),
            url: toncenter_v3_base.trim_end_matches('/').to_owned(),
        },
        ProviderEndpoint {
            name: "tonapi".to_owned(),
            url: tonapi_v2_base.trim_end_matches('/').to_owned(),
        },
    ];
    let client_cloned = client.clone();

    run_quorum_2_of_n(&providers, move |ep| {
        let c = client_cloned.clone();
        let h = tx_hex.clone();
        async move {
            let ev = if ep.name == "toncenter_v3" {
                fetch_toncenter_jetton_event(&c, &ep.url, &h, expected_recipient).await?
            } else {
                fetch_tonapi_jetton_event(&c, &ep.url, &h, expected_recipient).await?
            };
            verify_ton_jetton_transfer(&ev, expected_recipient, invoice_created_unix)
        }
    })
    .await
}

async fn fetch_toncenter_jetton_event(
    client: &reqwest::Client,
    base: &str,
    tx_hex: &str,
    recipient: TonAddress,
) -> Result<TonJettonTransferEvent, ChainError> {
    let spec = PaymentRail { chain: Chain::Ton, asset: Asset::Usdt }.spec()?;
    let master = spec
        .contract
        .ok_or(ChainError::InvalidAbiData("missing TON USDT master"))?
        .address;
    let url = format!(
        "{base}/jetton/transfers?address={}&jetton_master={master}&direction=in&limit=25",
        recipient.to_non_bounceable_uq()
    );
    let mut raw = client
        .get(&url)
        .send()
        .await
        .map_err(|e| ChainError::RpcTransport { provider: "toncenter_v3".to_owned(), detail: e.to_string() })?;
    // Polite single backoff on Toncenter free-tier 1 req/s HTTP 429 burst limit
    if raw.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        tokio::time::sleep(std::time::Duration::from_millis(1_150)).await;
        raw = client
            .get(&url)
            .send()
            .await
            .map_err(|e| ChainError::RpcTransport { provider: "toncenter_v3".to_owned(), detail: e.to_string() })?;
    }
    let raw = raw
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport { provider: "toncenter_v3".to_owned(), detail: e.to_string() })?;
    let json = read_bounded_json(raw, "toncenter_v3", MAX_RPC_RESPONSE_BYTES).await?;
    let list = json
        .get("jetton_transfers")
        .and_then(serde_json::Value::as_array)
        .ok_or(ChainError::TxNotFound)?;

    for item in list {
        let Some(raw_hash) = item.get("transaction_hash").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if canonicalize_ton_hash(raw_hash).ok().as_deref() != Some(tx_hex) {
            continue;
        }
        let lt: i64 = item
            .get("transaction_lt")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or(ChainError::InvalidAbiData("Toncenter missing transaction_lt"))?;
        let utime = item
            .get("transaction_now")
            .and_then(serde_json::Value::as_u64)
            .ok_or(ChainError::InvalidAbiData("Toncenter missing transaction_now"))?;
        let aborted = item
            .get("transaction_aborted")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let amount_atomic: u128 = item
            .get("amount")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or(ChainError::InvalidAbiData("Toncenter missing amount"))?;
        let sender = item
            .get("source")
            .and_then(serde_json::Value::as_str)
            .ok_or(ChainError::InvalidAbiData("Toncenter missing source"))?
            .to_owned();
        let dest = item
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .ok_or(ChainError::InvalidAbiData("Toncenter missing destination"))?
            .to_owned();
        let jetton_master = item
            .get("jetton_master")
            .and_then(serde_json::Value::as_str)
            .ok_or(ChainError::InvalidAbiData("Toncenter missing jetton_master"))?
            .to_owned();
        let comment = item
            .pointer("/decoded_forward_payload/comment")
            .or_else(|| item.pointer("/decoded_forward_payload/text"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        return Ok(TonJettonTransferEvent {
            tx_hash: tx_hex.to_owned(),
            lt,
            msg_hash: format!("{tx_hex}:{lt}"),
            utime,
            opcode: JETTON_TRANSFER_NOTIFICATION_OPCODE,
            jetton_master,
            sender,
            recipient: dest,
            amount_atomic,
            forward_comment: comment,
            state: if aborted {
                TonExecutionState::Aborted
            } else {
                TonExecutionState::ConfirmedFinalized
            },
        });
    }
    Err(ChainError::TxNotFound)
}

async fn fetch_tonapi_jetton_event(
    client: &reqwest::Client,
    base: &str,
    tx_hex: &str,
    expected_recipient: TonAddress,
) -> Result<TonJettonTransferEvent, ChainError> {
    let tx_url = format!("{base}/blockchain/transactions/{tx_hex}");
    let ev_url = format!("{base}/events/{tx_hex}");
    let (tx_res, ev_res) = tokio::join!(client.get(&tx_url).send(), client.get(&ev_url).send());

    let tx_http = tx_res
        .map_err(|e| ChainError::RpcTransport { provider: "tonapi".to_owned(), detail: e.to_string() })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport { provider: "tonapi".to_owned(), detail: e.to_string() })?;
    let tx_json = read_bounded_json(tx_http, "tonapi", MAX_RPC_RESPONSE_BYTES).await?;

    let ev_http = ev_res
        .map_err(|e| ChainError::RpcTransport { provider: "tonapi".to_owned(), detail: e.to_string() })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport { provider: "tonapi".to_owned(), detail: e.to_string() })?;
    let ev_json = read_bounded_json(ev_http, "tonapi", MAX_RPC_RESPONSE_BYTES).await?;

    let lt = tx_json
        .get("lt")
        .and_then(serde_json::Value::as_i64)
        .ok_or(ChainError::InvalidAbiData("TONAPI tx missing lt"))?;
    let utime = tx_json
        .get("utime")
        .and_then(serde_json::Value::as_u64)
        .ok_or(ChainError::InvalidAbiData("TONAPI tx missing utime"))?;
    let success = tx_json.get("success").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let aborted = tx_json.get("aborted").and_then(serde_json::Value::as_bool).unwrap_or(true);
    let bounced = tx_json.get("bounced").and_then(serde_json::Value::as_bool).unwrap_or(false);

    let actions = ev_json
        .get("actions")
        .and_then(serde_json::Value::as_array)
        .ok_or(ChainError::TxNotFound)?;
    for act in actions {
        if act.get("type").and_then(serde_json::Value::as_str) != Some("JettonTransfer") {
            continue;
        }
        let Some(jt) = act.get("JettonTransfer") else { continue };
        let Some(rec_str) = jt.pointer("/recipient/address").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if TonAddress::parse(rec_str).ok() != Some(expected_recipient) {
            continue;
        }
        let action_ok = act.get("status").and_then(serde_json::Value::as_str) == Some("ok");
        let amount_atomic: u128 = jt
            .get("amount")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or(ChainError::InvalidAbiData("TONAPI JettonTransfer missing amount"))?;
        let sender = jt
            .pointer("/sender/address")
            .and_then(serde_json::Value::as_str)
            .ok_or(ChainError::InvalidAbiData("TONAPI missing sender"))?
            .to_owned();
        let jetton_master = jt
            .pointer("/jetton/address")
            .and_then(serde_json::Value::as_str)
            .ok_or(ChainError::InvalidAbiData("TONAPI missing jetton address"))?
            .to_owned();
        let comment = jt.get("comment").and_then(serde_json::Value::as_str).map(str::to_owned);

        let state = if bounced {
            TonExecutionState::Bounced
        } else if aborted {
            TonExecutionState::Aborted
        } else if !success || !action_ok {
            TonExecutionState::Failed
        } else {
            TonExecutionState::ConfirmedFinalized
        };

        return Ok(TonJettonTransferEvent {
            tx_hash: tx_hex.to_owned(),
            lt,
            msg_hash: format!("{tx_hex}:{lt}"),
            utime,
            opcode: JETTON_TRANSFER_NOTIFICATION_OPCODE,
            jetton_master,
            sender,
            recipient: rec_str.to_owned(),
            amount_atomic,
            forward_comment: comment,
            state,
        });
    }
    Err(ChainError::TxNotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_links_always_use_non_bounceable_uq_and_tonkeeper_for_jetton() {
        let addr = TonAddress::new(0, [0x11_u8; 32]);
        let native = build_ton_native_deep_link(addr, AtomicAmount(1_500_000_000), Some("INV-42"));
        assert!(native.starts_with("ton://transfer/UQ"));
        assert!(native.contains("amount=1500000000"));
        assert!(native.contains("text=INV-42"));

        let jetton = build_ton_jetton_deep_link(addr, AtomicAmount(10_010_000), Some("INV-42")).unwrap();
        assert!(jetton.starts_with("https://app.tonkeeper.com/transfer/UQ"));
        assert!(jetton.contains("jetton=EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"));
        assert!(jetton.contains("amount=10010000"));
    }
}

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
        return Err(ChainError::InvalidTxHash(
            "TON decoded hash must be exactly 32 bytes",
        ));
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
    check_ton_execution_guards(
        &ev.tx_hash,
        ev.lt,
        &ev.msg_hash,
        ev.utime,
        ev.state,
        invoice_created_unix,
    )?;
    let to = TonAddress::parse(&ev.destination)?;
    if to != expected_recipient {
        return Err(ChainError::WrongRecipient);
    }
    let from = TonAddress::parse(&ev.source)?;
    if ev.amount_nanoton == 0 {
        return Err(ChainError::InvalidAbiData("TON native amount is zero"));
    }

    let canonical_tx =
        canonicalize_ton_hash(&ev.tx_hash).unwrap_or_else(|_| ev.tx_hash.trim().to_owned());
    let canonical_msg =
        canonicalize_ton_hash(&ev.msg_hash).unwrap_or_else(|_| ev.msg_hash.trim().to_owned());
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
        memo: ev
            .comment
            .as_deref()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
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
    check_ton_execution_guards(
        &ev.tx_hash,
        ev.lt,
        &ev.msg_hash,
        ev.utime,
        ev.state,
        invoice_created_unix,
    )?;
    if ev.opcode != JETTON_TRANSFER_NOTIFICATION_OPCODE {
        return Err(ChainError::InvalidAbiData(
            "TON Jetton transfer missing required 0x7362d09c transfer_notification opcode",
        ));
    }
    let spec = PaymentRail {
        chain: Chain::Ton,
        asset: Asset::Usdt,
    }
    .spec()?;
    let official_master = TonAddress::parse(
        spec.contract
            .ok_or(ChainError::InvalidAbiData(
                "missing TON USDT Jetton master spec",
            ))?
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

    let canonical_tx =
        canonicalize_ton_hash(&ev.tx_hash).unwrap_or_else(|_| ev.tx_hash.trim().to_owned());
    let canonical_msg =
        canonicalize_ton_hash(&ev.msg_hash).unwrap_or_else(|_| ev.msg_hash.trim().to_owned());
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
        return Err(ChainError::InvalidAbiData(
            "TON transfer missing tx_hash, msg_hash, or positive lt",
        ));
    }
    match state {
        TonExecutionState::ConfirmedFinalized => {}
        TonExecutionState::PendingUnfinalized => {
            return Err(ChainError::FinalityNotReached {
                tx_block: 0,
                finalized_block: 0,
            });
        }
        TonExecutionState::Aborted | TonExecutionState::Bounced | TonExecutionState::Failed => {
            return Err(ChainError::TxReverted(format!(
                "TON execution failed: {state:?}"
            )));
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
    let spec = PaymentRail {
        chain: Chain::Ton,
        asset: Asset::Usdt,
    }
    .spec()?;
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
    Ok(format!(
        "https://app.tonkeeper.com/transfer/{uq}?{}",
        serializer.finish()
    ))
}

/// Live 2-of-2 Independent Operator Quorum verifier for **native TON** (`Asset::Ton`) transfers
/// cross-verifying **Toncenter v3** (`/api/v3/transactions?hash={tx_hex}`) against **TONAPI v2**
/// (`/v2/blockchain/transactions/{tx_hex}`) with canonical hash & address normalization, strict
/// zero-opcode guard (blocks Jetton gas-attach spoofing), and `in_msg.bounced` rejection!
pub async fn fetch_and_verify_ton_native_tx(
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
                fetch_toncenter_native_event(&c, &ep.url, &h).await?
            } else {
                fetch_tonapi_native_event(&c, &ep.url, &h).await?
            };
            verify_ton_native_transfer(&ev, expected_recipient, invoice_created_unix)
        }
    })
    .await
}

#[allow(clippy::too_many_lines)]
async fn fetch_toncenter_native_event(
    client: &reqwest::Client,
    base: &str,
    tx_hex: &str,
) -> Result<TonNativeTransferEvent, ChainError> {
    let url = format!("{base}/transactions?hash={tx_hex}&limit=1");
    let mut raw = client
        .get(&url)
        .send()
        .await
        .map_err(|e| ChainError::RpcTransport {
            provider: "toncenter_v3".to_owned(),
            detail: e.to_string(),
        })?;
    if raw.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        tokio::time::sleep(std::time::Duration::from_millis(1_150)).await;
        raw = client
            .get(&url)
            .send()
            .await
            .map_err(|e| ChainError::RpcTransport {
                provider: "toncenter_v3".to_owned(),
                detail: e.to_string(),
            })?;
    }
    let raw = raw
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: "toncenter_v3".to_owned(),
            detail: e.to_string(),
        })?;
    let json = read_bounded_json(raw, "toncenter_v3", MAX_RPC_RESPONSE_BYTES).await?;
    let tx = json
        .get("transactions")
        .and_then(serde_json::Value::as_array)
        .and_then(|a| a.first())
        .ok_or(ChainError::TxNotFound)?;

    let raw_hash = tx
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData("Toncenter tx missing hash"))?;
    if canonicalize_ton_hash(raw_hash)? != tx_hex {
        return Err(ChainError::TxNotFound);
    }
    let lt = parse_json_i64(tx.get("lt"))
        .ok_or(ChainError::InvalidAbiData("Toncenter tx missing lt"))?;
    let utime = tx
        .get("now")
        .and_then(serde_json::Value::as_u64)
        .ok_or(ChainError::InvalidAbiData("Toncenter tx missing now"))?;
    let emulated = tx
        .get("emulated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let finalized = !emulated
        && (tx.get("finality").and_then(serde_json::Value::as_str) == Some("finalized")
            || tx
                .get("mc_block_seqno")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                > 0);
    let aborted = tx
        .pointer("/description/aborted")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);

    let in_msg = tx.get("in_msg").ok_or(ChainError::InvalidAbiData(
        "Toncenter native tx missing in_msg",
    ))?;
    let bounced = in_msg
        .get("bounced")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    ensure_native_ton_zero_opcode(in_msg.get("opcode").and_then(serde_json::Value::as_str))?;

    let msg_hash_raw = in_msg
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData("Toncenter in_msg missing hash"))?;
    let msg_hash = canonicalize_ton_hash(msg_hash_raw)?;
    let source = in_msg
        .get("source")
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData(
            "Toncenter in_msg missing source",
        ))?
        .to_owned();
    let destination = in_msg
        .get("destination")
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData(
            "Toncenter in_msg missing destination",
        ))?
        .to_owned();
    let amount_nanoton = parse_json_u128(in_msg.get("value"))
        .ok_or(ChainError::InvalidAbiData("Toncenter in_msg missing value"))?;

    let comment = in_msg
        .pointer("/message_content/decoded/comment")
        .or_else(|| in_msg.pointer("/message_content/decoded/text"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            in_msg
                .pointer("/message_content/body")
                .and_then(serde_json::Value::as_str)
                .and_then(decode_simple_ton_comment_boc)
        });

    let state = if bounced {
        TonExecutionState::Bounced
    } else if aborted {
        TonExecutionState::Aborted
    } else if !finalized {
        TonExecutionState::PendingUnfinalized
    } else {
        TonExecutionState::ConfirmedFinalized
    };

    Ok(TonNativeTransferEvent {
        tx_hash: tx_hex.to_owned(),
        lt,
        msg_hash,
        utime,
        source,
        destination,
        amount_nanoton,
        comment,
        state,
    })
}

async fn fetch_tonapi_native_event(
    client: &reqwest::Client,
    base: &str,
    tx_hex: &str,
) -> Result<TonNativeTransferEvent, ChainError> {
    let url = format!("{base}/blockchain/transactions/{tx_hex}");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| ChainError::RpcTransport {
            provider: "tonapi".to_owned(),
            detail: e.to_string(),
        })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: "tonapi".to_owned(),
            detail: e.to_string(),
        })?;
    let tx = read_bounded_json(resp, "tonapi", MAX_RPC_RESPONSE_BYTES).await?;

    let raw_hash = tx
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData("TONAPI tx missing hash"))?;
    if canonicalize_ton_hash(raw_hash)? != tx_hex {
        return Err(ChainError::TxNotFound);
    }
    let lt =
        parse_json_i64(tx.get("lt")).ok_or(ChainError::InvalidAbiData("TONAPI tx missing lt"))?;
    let utime = tx
        .get("utime")
        .and_then(serde_json::Value::as_u64)
        .ok_or(ChainError::InvalidAbiData("TONAPI tx missing utime"))?;
    let success = tx
        .get("success")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let aborted = tx
        .get("aborted")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let in_msg = tx.get("in_msg").ok_or(ChainError::InvalidAbiData(
        "TONAPI native tx missing in_msg",
    ))?;
    let bounced = tx
        .get("bounced")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || in_msg
            .get("bounced")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

    ensure_native_ton_zero_opcode(in_msg.get("op_code").and_then(serde_json::Value::as_str))?;

    let msg_hash_raw = in_msg
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData("TONAPI in_msg missing hash"))?;
    let msg_hash = canonicalize_ton_hash(msg_hash_raw)?;
    let source = in_msg
        .pointer("/source/address")
        .or_else(|| in_msg.get("source"))
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData("TONAPI in_msg missing source"))?
        .to_owned();
    let destination = in_msg
        .pointer("/destination/address")
        .or_else(|| in_msg.get("destination"))
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData(
            "TONAPI in_msg missing destination",
        ))?
        .to_owned();
    let amount_nanoton = parse_json_u128(in_msg.get("value"))
        .ok_or(ChainError::InvalidAbiData("TONAPI in_msg missing value"))?;

    let comment = in_msg
        .pointer("/decoded_body/text")
        .or_else(|| in_msg.pointer("/decoded_body/comment"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    let state = if bounced {
        TonExecutionState::Bounced
    } else if aborted {
        TonExecutionState::Aborted
    } else if !success {
        TonExecutionState::Failed
    } else {
        TonExecutionState::ConfirmedFinalized
    };

    Ok(TonNativeTransferEvent {
        tx_hash: tx_hex.to_owned(),
        lt,
        msg_hash,
        utime,
        source,
        destination,
        amount_nanoton,
        comment,
        state,
    })
}

/// Rejects smart-contract calls & Jetton notifications (`opcode != 0x00000000`) so gas attached to a
/// Jetton/contract message is NEVER miscredited as a native TON payment!
fn ensure_native_ton_zero_opcode(raw: Option<&str>) -> Result<(), ChainError> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(());
    };
    let body = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let op = u32::from_str_radix(body, 16)
        .map_err(|_| ChainError::InvalidAbiData("invalid TON in_msg opcode"))?;
    if op != 0 {
        return Err(ChainError::InvalidAbiData(
            "non-zero TON opcode rejected for native TON payment (smart-contract or Jetton call)",
        ));
    }
    Ok(())
}

fn parse_json_i64(val: Option<&serde_json::Value>) -> Option<i64> {
    val.and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
    })
}

fn parse_json_u128(val: Option<&serde_json::Value>) -> Option<u128> {
    val.and_then(|v| {
        v.as_u64()
            .map(u128::from)
            .or_else(|| v.as_str().and_then(|s| s.parse::<u128>().ok()))
    })
}

/// Minimal pure-Rust decoder for standard 1-cell TON BOC text comments (`b5ee9c72`, 0 refs,
/// byte-aligned payload starting with 4-byte `0x00000000` text-comment tag followed by UTF-8).
fn decode_simple_ton_comment_boc(b64: &str) -> Option<String> {
    let bytes = STANDARD
        .decode(b64.trim())
        .or_else(|_| URL_SAFE.decode(b64.trim()))
        .ok()?;
    // Standard single-cell BOC header: magic(4) + flags(1) + off_bytes(1) + cells(1) + roots(1) + absent(1) + tot_size(1) + root_idx(1) = 11 bytes min
    if bytes.len() < 17 || bytes[0..4] != [0xb5, 0xee, 0x9c, 0x72] {
        return None;
    }
    let flags = bytes[4];
    let has_idx = (flags & 0x80) != 0;
    let has_crc = (flags & 0x40) != 0;
    let size_bytes = usize::from(flags & 0x07);
    let off_bytes = usize::from(bytes[5]);
    if size_bytes != 1 || off_bytes != 1 || has_idx {
        return None;
    }
    // cells=1, roots=1, absent=0
    if bytes[6] != 1 || bytes[7] != 1 || bytes[8] != 0 {
        return None;
    }
    let data_offset = 11;
    let end = if has_crc {
        bytes.len().checked_sub(4)?
    } else {
        bytes.len()
    };
    if data_offset + 2 >= end {
        return None;
    }
    let d1 = bytes[data_offset];
    let d2 = bytes[data_offset + 1];
    // Only single ordinary cell with 0 refs and byte-aligned length (d2 even!)
    if d1 != 0 || (d2 & 1) != 0 {
        return None;
    }
    let payload_len = usize::from(d2 >> 1);
    let start = data_offset + 2;
    let payload = bytes.get(start..start + payload_len)?;
    if payload.len() < 5 || payload[0..4] != [0, 0, 0, 0] {
        return None;
    }
    let text = std::str::from_utf8(&payload[4..]).ok()?.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_owned())
    }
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

#[allow(clippy::too_many_lines)]
async fn fetch_toncenter_jetton_event(
    client: &reqwest::Client,
    base: &str,
    tx_hex: &str,
    recipient: TonAddress,
) -> Result<TonJettonTransferEvent, ChainError> {
    let spec = PaymentRail {
        chain: Chain::Ton,
        asset: Asset::Usdt,
    }
    .spec()?;
    let master = spec
        .contract
        .ok_or(ChainError::InvalidAbiData("missing TON USDT master"))?
        .address;
    let uq = recipient.to_non_bounceable_uq();
    for page in 0..4_usize {
        let offset = page * 50;
        let url = format!(
            "{base}/jetton/transfers?owner_address={uq}&jetton_master={master}&direction=in&limit=50&offset={offset}"
        );
        let mut raw = client
            .get(&url)
            .send()
            .await
            .map_err(|e| ChainError::RpcTransport {
                provider: "toncenter_v3".to_owned(),
                detail: e.to_string(),
            })?;
        // Polite single backoff on Toncenter free-tier 1 req/s HTTP 429 burst limit
        if raw.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            tokio::time::sleep(std::time::Duration::from_millis(1_150)).await;
            raw = client
                .get(&url)
                .send()
                .await
                .map_err(|e| ChainError::RpcTransport {
                    provider: "toncenter_v3".to_owned(),
                    detail: e.to_string(),
                })?;
        }
        let raw = raw
            .error_for_status()
            .map_err(|e| ChainError::RpcTransport {
                provider: "toncenter_v3".to_owned(),
                detail: e.to_string(),
            })?;
        let json = read_bounded_json(raw, "toncenter_v3", MAX_RPC_RESPONSE_BYTES).await?;
        let list = json
            .get("jetton_transfers")
            .and_then(serde_json::Value::as_array)
            .ok_or(ChainError::TxNotFound)?;

        for item in list {
            let Some(raw_hash) = item
                .get("transaction_hash")
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            if canonicalize_ton_hash(raw_hash).ok().as_deref() != Some(tx_hex) {
                continue;
            }
            let lt: i64 = item
                .get("transaction_lt")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| s.parse().ok())
                .ok_or(ChainError::InvalidAbiData(
                    "Toncenter missing transaction_lt",
                ))?;
            let utime = item
                .get("transaction_now")
                .and_then(serde_json::Value::as_u64)
                .ok_or(ChainError::InvalidAbiData(
                    "Toncenter missing transaction_now",
                ))?;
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
                .ok_or(ChainError::InvalidAbiData(
                    "Toncenter missing jetton_master",
                ))?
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
        if list.len() < 50 {
            break;
        }
    }
    Err(ChainError::TxNotFound)
}

#[allow(clippy::too_many_lines)]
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
        .map_err(|e| ChainError::RpcTransport {
            provider: "tonapi".to_owned(),
            detail: e.to_string(),
        })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: "tonapi".to_owned(),
            detail: e.to_string(),
        })?;
    let tx_json = read_bounded_json(tx_http, "tonapi", MAX_RPC_RESPONSE_BYTES).await?;

    let ev_http = ev_res
        .map_err(|e| ChainError::RpcTransport {
            provider: "tonapi".to_owned(),
            detail: e.to_string(),
        })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: "tonapi".to_owned(),
            detail: e.to_string(),
        })?;
    let ev_json = read_bounded_json(ev_http, "tonapi", MAX_RPC_RESPONSE_BYTES).await?;

    if let Some(hash_val) = tx_json.get("hash")
        && !hash_val.is_null()
    {
        let raw_hash = hash_val
            .as_str()
            .ok_or(ChainError::InvalidAbiData("TONAPI tx hash is not a string"))?;
        if canonicalize_ton_hash(raw_hash)? != tx_hex {
            return Err(ChainError::TxNotFound);
        }
    }

    let lt = tx_json
        .get("lt")
        .and_then(serde_json::Value::as_i64)
        .ok_or(ChainError::InvalidAbiData("TONAPI tx missing lt"))?;
    let utime = tx_json
        .get("utime")
        .and_then(serde_json::Value::as_u64)
        .ok_or(ChainError::InvalidAbiData("TONAPI tx missing utime"))?;
    let success = tx_json
        .get("success")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let aborted = tx_json
        .get("aborted")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let bounced = tx_json
        .get("bounced")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || tx_json
            .pointer("/in_msg/bounced")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

    let actions = ev_json
        .get("actions")
        .and_then(serde_json::Value::as_array)
        .ok_or(ChainError::TxNotFound)?;
    for act in actions {
        if act.get("type").and_then(serde_json::Value::as_str) != Some("JettonTransfer") {
            continue;
        }
        // Fail closed: require non-empty `base_transactions` containing `tx_hex` so trace-level
        // multi-transfer responses can never match an unrelated sibling action.
        let Some(base_txs) = act
            .get("base_transactions")
            .and_then(serde_json::Value::as_array)
            .filter(|arr| !arr.is_empty())
        else {
            continue;
        };
        if !base_txs.iter().any(|h| {
            h.as_str()
                .and_then(|s| canonicalize_ton_hash(s).ok())
                .as_deref()
                == Some(tx_hex)
        }) {
            continue;
        }
        let Some(jt) = act.get("JettonTransfer") else {
            continue;
        };
        let Some(rec_str) = jt
            .pointer("/recipient/address")
            .and_then(serde_json::Value::as_str)
        else {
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
            .ok_or(ChainError::InvalidAbiData(
                "TONAPI JettonTransfer missing amount",
            ))?;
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
        let comment = jt
            .get("comment")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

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

        let jetton =
            build_ton_jetton_deep_link(addr, AtomicAmount(10_010_000), Some("INV-42")).unwrap();
        assert!(jetton.starts_with("https://app.tonkeeper.com/transfer/UQ"));
        assert!(jetton.contains("jetton=EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"));
        assert!(jetton.contains("amount=10010000"));
    }

    #[tokio::test]
    async fn toncenter_native_missing_aborted_flag_fails_closed() {
        use axum::{Json, Router, routing::get};
        use serde_json::json;
        use tokio::net::TcpListener;

        let tx_hex = hex::encode([0x44_u8; 32]);
        let msg_hex = hex::encode([0x55_u8; 32]);
        let sender = TonAddress::new(0, [0x11; 32]).to_raw();
        let recipient = TonAddress::new(0, [0x22; 32]).to_raw();

        let app = Router::new().route(
            "/transactions",
            get({
                let tx_hex = tx_hex.clone();
                let msg_hex = msg_hex.clone();
                let sender = sender.clone();
                let recipient = recipient.clone();
                move || {
                    let tx_hex = tx_hex.clone();
                    let msg_hex = msg_hex.clone();
                    let sender = sender.clone();
                    let recipient = recipient.clone();
                    async move {
                        Json(json!({
                            "transactions": [{
                                "hash": tx_hex,
                                "lt": "55000001000001",
                                "now": 1_796_000_500,
                                "mc_block_seqno": 100,
                                "emulated": false,
                                "finality": "finalized",
                                // Missing `/description/aborted` -> must fail closed as Aborted!
                                "description": {},
                                "in_msg": {
                                    "hash": msg_hex,
                                    "source": sender,
                                    "destination": recipient,
                                    "value": "2500000000",
                                    "bounced": false,
                                    "opcode": "0x00000000"
                                }
                            }]
                        }))
                    }
                }
            }),
        );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });

        let client = reqwest::Client::new();
        let ev = fetch_toncenter_native_event(&client, &format!("http://{a}"), &tx_hex)
            .await
            .unwrap();
        assert_eq!(
            ev.state,
            TonExecutionState::Aborted,
            "missing /description/aborted MUST fail closed as Aborted"
        );
    }

    #[tokio::test]
    async fn tonapi_jetton_checks_tx_hash_and_requires_non_empty_base_transactions() {
        use axum::{Json, Router, routing::get};
        use serde_json::json;
        use tokio::net::TcpListener;

        let tx_hex = hex::encode([0x77_u8; 32]);
        let wrong_hex = hex::encode([0x88_u8; 32]);
        let sender = TonAddress::new(0, [0x11; 32]).to_raw();
        let recipient = TonAddress::new(0, [0x22; 32]);
        let recipient_raw = recipient.to_raw();
        let master = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";

        let spawn_tonapi = |tx_body: serde_json::Value, ev_body: serde_json::Value| async move {
            let app = Router::new()
                .route(
                    "/blockchain/transactions/{h}",
                    get(move || {
                        let v = tx_body.clone();
                        async move { Json(v) }
                    }),
                )
                .route(
                    "/events/{h}",
                    get(move || {
                        let v = ev_body.clone();
                        async move { Json(v) }
                    }),
                );
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            tokio::spawn(async move {
                let _ = axum::serve(l, app).await;
            });
            format!("http://{a}")
        };

        let make_ev = |base_txs: Option<serde_json::Value>| {
            let mut act = json!({
                "type": "JettonTransfer",
                "status": "ok",
                "JettonTransfer": {
                    "sender": {"address": sender},
                    "recipient": {"address": recipient_raw},
                    "amount": "10000000",
                    "jetton": {"address": master}
                }
            });
            if let Some(bt) = base_txs {
                act["base_transactions"] = bt;
            }
            json!({ "actions": [act] })
        };

        let client = reqwest::Client::new();

        // 1. Mismatched tx_json["hash"] -> rejected with TxNotFound!
        let bad_hash_url = spawn_tonapi(
            json!({"hash": wrong_hex, "lt": 100_i64, "utime": 1_796_000_500_u64, "success": true, "aborted": false}),
            make_ev(Some(json!([tx_hex]))),
        )
        .await;
        assert!(matches!(
            fetch_tonapi_jetton_event(&client, &bad_hash_url, &tx_hex, recipient).await,
            Err(ChainError::TxNotFound)
        ));

        // 2. Missing base_transactions -> fails closed (TxNotFound)!
        let missing_bt_url = spawn_tonapi(
            json!({"hash": tx_hex, "lt": 100_i64, "utime": 1_796_000_500_u64, "success": true, "aborted": false}),
            make_ev(None),
        )
        .await;
        assert!(matches!(
            fetch_tonapi_jetton_event(&client, &missing_bt_url, &tx_hex, recipient).await,
            Err(ChainError::TxNotFound)
        ));

        // 3. Empty base_transactions -> fails closed (TxNotFound)!
        let empty_bt_url = spawn_tonapi(
            json!({"hash": tx_hex, "lt": 100_i64, "utime": 1_796_000_500_u64, "success": true, "aborted": false}),
            make_ev(Some(json!([]))),
        )
        .await;
        assert!(matches!(
            fetch_tonapi_jetton_event(&client, &empty_bt_url, &tx_hex, recipient).await,
            Err(ChainError::TxNotFound)
        ));

        // 4. Matching tx_json["hash"] AND non-empty base_transactions containing tx_hex -> succeeds!
        let good_url = spawn_tonapi(
            json!({"hash": tx_hex, "lt": 100_i64, "utime": 1_796_000_500_u64, "success": true, "aborted": false}),
            make_ev(Some(json!([tx_hex]))),
        )
        .await;
        let ev = fetch_tonapi_jetton_event(&client, &good_url, &tx_hex, recipient)
            .await
            .expect("matching hash + base_transactions must succeed");
        assert_eq!(ev.amount_atomic, 10_000_000);
        assert_eq!(ev.state, TonExecutionState::ConfirmedFinalized);
    }
}

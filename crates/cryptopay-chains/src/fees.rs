//! Live On-Chain Network Fee Probing, Congestion Detection & Checked-Integer USD Estimation.
//!
//! - Zero centralized exchange (CEX) dependencies: queries independent public RPC pools directly
//!   (`eth_gasPrice` on EVM chains, `/wallet/getchainparameters` on TRON) and multiplies by live
//!   decentralized `OracleStore` gas-coin prices (`BNB`, `ETH`, `TRX`, `TON`).
//! - 100% checked integer `u128`/`u64` arithmetic (`#![forbid(unsafe_code)]`, zero floats).
//! - Lock-free hot reads via `ArcSwap<FeeSnapshot>` so `GET /v1/checkout/{id}` never blocks on RPCs.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use cryptopay_types::{Asset, Chain, RailSpec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::error::ChainError;
use crate::oracle::OracleSnapshot;
use crate::quorum::ProviderEndpoint;
use crate::ssrf::{MAX_RPC_RESPONSE_BYTES, read_bounded_json};

/// Maximum acceptable age (seconds) for a live on-chain fee sample before degrading to fallback.
pub const MAX_FEE_SAMPLE_AGE_SECS: u64 = 180;

const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;
const GWEI: u128 = 1_000_000_000;
const SUN_PER_TRX: u128 = 1_000_000;
const NANOTON_PER_TON: u128 = 1_000_000_000;

/// Conservative fallback gas-coin USD prices (USD micros, `$1 = 1_000_000`) used ONLY if an
/// oracle price for a non-payment gas coin (e.g. Polygon `POL`) is absent from `OracleSnapshot`.
const FALLBACK_POL_USD_MICROS: u128 = 500_000;
const FALLBACK_ETH_USD_MICROS: u128 = 3_000_000_000;
const FALLBACK_BNB_USD_MICROS: u128 = 650_000_000;
const FALLBACK_TRX_USD_MICROS: u128 = 250_000;
const FALLBACK_TON_USD_MICROS: u128 = 4_000_000;

/// Real-time blockchain congestion tier derived from live gas/energy price & RPC latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionLevel {
    Low,
    Medium,
    High,
}

impl CongestionLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Origin of a displayed fee estimate (`live_rpc` vs honest `fallback_estimate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeeSource {
    LiveRpc,
    FallbackEstimate,
}

impl FeeSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LiveRpc => "live_rpc",
            Self::FallbackEstimate => "fallback_estimate",
        }
    }
}

/// Live on-chain fee parameters sampled from independent RPCs for one blockchain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainFeeSample {
    pub chain: Chain,
    /// Median `eth_gasPrice` in wei for EVM chains.
    pub gas_price_wei: Option<u128>,
    /// Median TRON `getEnergyFee` in sun per energy unit.
    pub tron_energy_fee_sun: Option<u64>,
    /// Median TRON `getTransactionFee` in sun per bandwidth byte.
    pub tron_tx_fee_sun: Option<u64>,
    pub updated_at_unix: u64,
    pub source: FeeSource,
}

/// Immutable point-in-time map of chain fee samples swapped atomically via `ArcSwap`.
#[derive(Debug, Clone, Default)]
pub struct FeeSnapshot {
    pub samples: HashMap<Chain, ChainFeeSample>,
}

/// Lock-free live fee cache mirroring `OracleStore`.
#[derive(Debug, Default)]
pub struct FeeStore {
    inner: ArcSwap<FeeSnapshot>,
}

impl FeeStore {
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(FeeSnapshot::default()),
        }
    }

    pub fn snapshot(&self) -> Arc<FeeSnapshot> {
        self.inner.load_full()
    }

    pub fn update(&self, snapshot: FeeSnapshot) {
        self.inner.store(Arc::new(snapshot));
    }

    pub fn upsert_sample(&self, sample: ChainFeeSample) {
        let mut next = (*self.inner.load_full()).clone();
        next.samples.insert(sample.chain, sample);
        self.inner.store(Arc::new(next));
    }
}

/// Computed real-time fee, congestion, and effective confirmation ETA for a single `(Chain, Asset)` rail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RailFeeEstimate {
    pub fee_usd_micros: u64,
    pub fee_display: String,
    pub congestion: CongestionLevel,
    pub effective_eta_secs: u16,
    pub fee_source: FeeSource,
    pub fee_updated_at_unix: u64,
}

/// Parses an EVM hex quantity (`"0x2faf080"`) into `u128`.
pub fn parse_evm_hex_u128(raw: &str) -> Result<u128, ChainError> {
    let hex = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    if hex.is_empty() || hex.len() > 32 {
        return Err(ChainError::InvalidAbiData("invalid EVM hex quantity"));
    }
    u128::from_str_radix(hex, 16)
        .map_err(|_| ChainError::InvalidAbiData("malformed EVM hex quantity"))
}

/// Extracts `(getEnergyFee, getTransactionFee)` from TRON `/wallet/getchainparameters` JSON.
/// Fails closed if either parameter is missing so fallback bandwidth prices are never reported as live.
pub fn parse_tron_chain_parameters(body: &Value) -> Result<(u64, u64), ChainError> {
    let params =
        body.get("chainParameter")
            .and_then(Value::as_array)
            .ok_or(ChainError::InvalidAbiData(
                "missing TRON chainParameter array",
            ))?;
    let mut energy_fee: Option<u64> = None;
    let mut tx_fee: Option<u64> = None;
    for entry in params {
        let key = entry.get("key").and_then(Value::as_str).unwrap_or_default();
        let val = entry.get("value").and_then(Value::as_u64);
        match (key, val) {
            ("getEnergyFee", Some(v)) if v > 0 => energy_fee = Some(v),
            ("getTransactionFee", Some(v)) if v > 0 => tx_fee = Some(v),
            _ => {}
        }
    }
    let ef = energy_fee.ok_or(ChainError::InvalidAbiData("missing TRON getEnergyFee"))?;
    let tf = tx_fee.ok_or(ChainError::InvalidAbiData("missing TRON getTransactionFee"))?;
    Ok((ef, tf))
}

/// Queries `eth_gasPrice` across independent EVM providers and returns the median wei value.
pub async fn fetch_evm_gas_price_wei(
    client: &reqwest::Client,
    providers: &[ProviderEndpoint],
) -> Result<u128, ChainError> {
    let mut set = JoinSet::new();
    for p in providers {
        let c = client.clone();
        let pname = p.name.clone();
        let url = p.url.clone();
        set.spawn(async move {
            let resp = c
                .post(&url)
                .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "eth_gasPrice", "params": []}))
                .send()
                .await
                .map_err(|e| ChainError::RpcTransport {
                    provider: pname.clone(),
                    detail: e.to_string(),
                })?;
            let body: Value = read_bounded_json(resp, &pname, MAX_RPC_RESPONSE_BYTES).await?;
            let hex = body
                .get("result")
                .and_then(Value::as_str)
                .ok_or(ChainError::InvalidAbiData("missing eth_gasPrice result"))?;
            parse_evm_hex_u128(hex)
        });
    }

    let mut samples = Vec::with_capacity(providers.len());
    while let Some(res) = set.join_next().await {
        if let Ok(Ok(wei)) = res
            && wei > 0
        {
            samples.push(wei);
        }
    }
    if samples.is_empty() {
        return Err(ChainError::InvalidAbiData(
            "no EVM RPC returned valid eth_gasPrice",
        ));
    }
    samples.sort_unstable();
    Ok(samples[samples.len() / 2])
}

/// Queries TRON `/wallet/getchainparameters` across independent providers and returns median `(energy_fee_sun, tx_fee_sun)`.
pub async fn fetch_tron_chain_parameters(
    client: &reqwest::Client,
    providers: &[ProviderEndpoint],
) -> Result<(u64, u64), ChainError> {
    let mut set = JoinSet::new();
    for p in providers {
        let c = client.clone();
        let pname = p.name.clone();
        let url = format!("{}/wallet/getchainparameters", p.url.trim_end_matches('/'));
        set.spawn(async move {
            let resp = c
                .get(&url)
                .send()
                .await
                .map_err(|e| ChainError::RpcTransport {
                    provider: pname.clone(),
                    detail: e.to_string(),
                })?;
            let body: Value = read_bounded_json(resp, &pname, MAX_RPC_RESPONSE_BYTES).await?;
            parse_tron_chain_parameters(&body)
        });
    }

    let mut energy_samples = Vec::with_capacity(providers.len());
    let mut tx_samples = Vec::with_capacity(providers.len());
    while let Some(res) = set.join_next().await {
        if let Ok(Ok((ef, tf))) = res {
            energy_samples.push(ef);
            tx_samples.push(tf);
        }
    }
    if energy_samples.is_empty() {
        return Err(ChainError::InvalidAbiData(
            "no TRON RPC returned valid chain parameters",
        ));
    }
    energy_samples.sort_unstable();
    tx_samples.sort_unstable();
    Ok((
        energy_samples[energy_samples.len() / 2],
        tx_samples[tx_samples.len() / 2],
    ))
}

/// Polls one chain's live on-chain fee parameters (returns `None` on transient transport failure).
pub async fn poll_chain_fee_sample(
    client: &reqwest::Client,
    chain: Chain,
    providers: &[ProviderEndpoint],
    now_unix: u64,
) -> Option<ChainFeeSample> {
    if chain.is_evm() {
        let wei = fetch_evm_gas_price_wei(client, providers).await.ok()?;
        Some(ChainFeeSample {
            chain,
            gas_price_wei: Some(wei),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now_unix,
            source: FeeSource::LiveRpc,
        })
    } else if chain == Chain::Tron {
        let (ef, tf) = fetch_tron_chain_parameters(client, providers).await.ok()?;
        Some(ChainFeeSample {
            chain,
            gas_price_wei: None,
            tron_energy_fee_sun: Some(ef),
            tron_tx_fee_sun: Some(tf),
            updated_at_unix: now_unix,
            source: FeeSource::LiveRpc,
        })
    } else {
        // TON transfer gas is protocol-governed in nanotons; no live RPC fee query is made here.
        Some(ChainFeeSample {
            chain,
            gas_price_wei: None,
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now_unix,
            source: FeeSource::FallbackEstimate,
        })
    }
}

/// Converts a USD-micros network fee estimate into billable USD cents.
/// Sub-cent fees (`<$0.01`) are waived to `0` cents so displayed `<$0.01` matches billed total.
pub const fn fee_usd_micros_to_billable_cents(micros: u64) -> u64 {
    if micros < 10_000 {
        0
    } else {
        micros.div_ceil(10_000)
    }
}

/// Formats USD micros (`$1.00 = 1_000_000`) into a concise, zero-float display string.
pub fn format_fee_usd_micros(micros: u64) -> String {
    if micros == 0 {
        return "$0.00".to_owned();
    }
    if micros < 10_000 {
        return "<$0.01".to_owned();
    }
    let cents = micros.div_ceil(10_000);
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// Maximum acceptable age (seconds) for gas-coin oracle prices used in live fee USD conversion.
const MAX_GAS_ORACLE_AGE_SECS: u64 = 600;

fn oracle_price_or_fallback(
    oracle_snap: &OracleSnapshot,
    asset: Asset,
    fallback: u128,
    now_unix: u64,
) -> (u128, bool) {
    match oracle_snap.quotes.get(&asset) {
        Some(q)
            if q.price_usd_micros > 0
                && now_unix.saturating_sub(q.updated_at_unix) <= MAX_GAS_ORACLE_AGE_SECS =>
        {
            (q.price_usd_micros, true)
        }
        _ => (fallback, false),
    }
}

const fn fallback_evm_gas_price_wei(chain: Chain) -> u128 {
    match chain {
        Chain::Bsc | Chain::Arbitrum => 50_000_000, // 0.05 Gwei baseline (2026 BSC Maxwell/Fermi & Arbitrum)
        Chain::Base => 20_000_000,                  // 0.02 Gwei baseline
        Chain::Polygon => 50 * GWEI,                // 50 Gwei baseline (Polygon Bhilai/Rio)
        Chain::Ethereum => 2 * GWEI,                // 2 Gwei baseline (post-Pectra/Fusaka L1)
        Chain::Tron | Chain::Ton => 0,
    }
}

const fn evm_transfer_gas_units(spec: &RailSpec) -> u128 {
    if spec.contract.is_none() {
        21_000
    } else {
        match spec.rail.chain {
            // Arbitrum & Base include L1 data/blob component overhead beyond bare 65k L2 execution.
            Chain::Arbitrum | Chain::Base => 120_000,
            _ => 65_000,
        }
    }
}

const fn classify_evm_congestion(chain: Chain, gas_price_wei: u128) -> CongestionLevel {
    let (med, high) = match chain {
        Chain::Bsc => (3 * GWEI, 15 * GWEI),
        Chain::Arbitrum => (100_000_000, GWEI), // 0.1 / 1.0 Gwei
        Chain::Base => (50_000_000, 500_000_000), // 0.05 / 0.5 Gwei
        Chain::Polygon => (120 * GWEI, 400 * GWEI), // 120 / 400 Gwei
        Chain::Ethereum => (15 * GWEI, 50 * GWEI), // 15 / 50 Gwei
        Chain::Tron | Chain::Ton => (u128::MAX, u128::MAX),
    };
    if gas_price_wei >= high {
        CongestionLevel::High
    } else if gas_price_wei >= med {
        CongestionLevel::Medium
    } else {
        CongestionLevel::Low
    }
}

const fn max_congestion(a: CongestionLevel, b: CongestionLevel) -> CongestionLevel {
    match (a, b) {
        (CongestionLevel::High, _) | (_, CongestionLevel::High) => CongestionLevel::High,
        (CongestionLevel::Medium, _) | (_, CongestionLevel::Medium) => CongestionLevel::Medium,
        (CongestionLevel::Low, CongestionLevel::Low) => CongestionLevel::Low,
    }
}

const fn latency_congestion(best_rpc_latency_ms: u64) -> CongestionLevel {
    if best_rpc_latency_ms >= 3_000 {
        CongestionLevel::High
    } else if best_rpc_latency_ms >= 1_500 {
        CongestionLevel::Medium
    } else {
        CongestionLevel::Low
    }
}

fn scale_eta_for_congestion(base_eta_secs: u16, congestion: CongestionLevel) -> u16 {
    let base = u32::from(base_eta_secs);
    let scaled = match congestion {
        CongestionLevel::Low => base,
        CongestionLevel::Medium => base.saturating_mul(3).div_ceil(2),
        CongestionLevel::High => base.saturating_mul(5).div_ceil(2),
    };
    u16::try_from(scaled).unwrap_or(u16::MAX)
}

/// Computes checked-integer USD network fee, congestion tier, and congestion-adjusted ETA
/// for a candidate rail using `FeeSnapshot`, `OracleSnapshot`, and RPC latency.
pub fn estimate_rail_fee(
    spec: &RailSpec,
    fee_snap: &FeeSnapshot,
    oracle_snap: &OracleSnapshot,
    best_rpc_latency_ms: u64,
    now_unix: u64,
    max_fee_age_secs: u64,
) -> RailFeeEstimate {
    estimate_rail_fee_for_recipient(
        spec,
        fee_snap,
        oracle_snap,
        best_rpc_latency_ms,
        now_unix,
        max_fee_age_secs,
        false,
    )
}

/// Variant of `estimate_rail_fee` that accounts for higher TRON TRC-20 energy (`130,000`)
/// when transferring to a fresh unactivated HD recipient address vs `65,000` for an activated pool.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn estimate_rail_fee_for_recipient(
    spec: &RailSpec,
    fee_snap: &FeeSnapshot,
    oracle_snap: &OracleSnapshot,
    best_rpc_latency_ms: u64,
    now_unix: u64,
    max_fee_age_secs: u64,
    fresh_tron_recipient: bool,
) -> RailFeeEstimate {
    let live_sample = fee_snap
        .samples
        .get(&spec.rail.chain)
        .filter(|s| now_unix.saturating_sub(s.updated_at_unix) <= max_fee_age_secs);

    let (fee_micros_u128, chain_cong, fee_source, updated_at) = if spec.rail.chain.is_evm() {
        let (gas_wei, rpc_src, ts) = match live_sample
            .and_then(|s| s.gas_price_wei.map(|w| (w, s.source, s.updated_at_unix)))
        {
            Some(v) => v,
            None => (
                fallback_evm_gas_price_wei(spec.rail.chain),
                FeeSource::FallbackEstimate,
                0,
            ),
        };
        let (gas_coin_price, price_is_live) = match spec.rail.chain {
            Chain::Bsc => {
                oracle_price_or_fallback(oracle_snap, Asset::Bnb, FALLBACK_BNB_USD_MICROS, now_unix)
            }
            Chain::Polygon => (FALLBACK_POL_USD_MICROS, false),
            _ => {
                oracle_price_or_fallback(oracle_snap, Asset::Eth, FALLBACK_ETH_USD_MICROS, now_unix)
            }
        };
        let src = if rpc_src == FeeSource::LiveRpc && price_is_live {
            FeeSource::LiveRpc
        } else {
            FeeSource::FallbackEstimate
        };
        let gas_units = evm_transfer_gas_units(spec);
        let fee_micros = gas_wei
            .saturating_mul(gas_units)
            .saturating_mul(gas_coin_price)
            .div_ceil(WEI_PER_ETH);
        (
            fee_micros,
            classify_evm_congestion(spec.rail.chain, gas_wei),
            src,
            ts,
        )
    } else if spec.rail.chain == Chain::Tron {
        let (energy_sun, tx_sun, rpc_src, ts) = match live_sample.and_then(|s| {
            s.tron_energy_fee_sun
                .zip(s.tron_tx_fee_sun)
                .map(|(ef, tf)| (ef, tf, s.source, s.updated_at_unix))
        }) {
            Some(v) => v,
            // TRON Governance Proposal #104 (active since Aug 2025 / 2026 mainnet): 100 sun/energy.
            None => (100, 1_000, FeeSource::FallbackEstimate, 0),
        };
        let (trx_price, price_is_live) =
            oracle_price_or_fallback(oracle_snap, Asset::Trx, FALLBACK_TRX_USD_MICROS, now_unix);
        let src = if rpc_src == FeeSource::LiveRpc && price_is_live {
            FeeSource::LiveRpc
        } else {
            FeeSource::FallbackEstimate
        };
        let fee_sun: u128 = if spec.contract.is_some() {
            let energy_units: u128 = if fresh_tron_recipient {
                130_000
            } else {
                65_000
            };
            u128::from(energy_sun)
                .saturating_mul(energy_units)
                .saturating_add(u128::from(tx_sun).saturating_mul(345))
        } else {
            u128::from(tx_sun)
                .saturating_mul(270)
                .saturating_add(SUN_PER_TRX)
        };
        let fee_micros = fee_sun.saturating_mul(trx_price).div_ceil(SUN_PER_TRX);
        let cong = if energy_sun >= 250 {
            CongestionLevel::High
        } else if energy_sun >= 150 {
            CongestionLevel::Medium
        } else {
            CongestionLevel::Low
        };
        (fee_micros, cong, src, ts)
    } else {
        // TON protocol-governed nanoton transfer fee * live Dual-DEX TON/USD oracle price.
        let (rpc_src, ts) = match live_sample {
            Some(s) => (s.source, s.updated_at_unix),
            None => (FeeSource::FallbackEstimate, 0),
        };
        let (ton_price, price_is_live) =
            oracle_price_or_fallback(oracle_snap, Asset::Ton, FALLBACK_TON_USD_MICROS, now_unix);
        let src = if rpc_src == FeeSource::LiveRpc && price_is_live {
            FeeSource::LiveRpc
        } else {
            FeeSource::FallbackEstimate
        };
        let nanotons: u128 = if spec.contract.is_some() {
            35_000_000 // ~0.035 TON net Jetton transfer gas
        } else {
            5_500_000 // ~0.0055 TON native transfer gas
        };
        let fee_micros = nanotons.saturating_mul(ton_price).div_ceil(NANOTON_PER_TON);
        let cong = if best_rpc_latency_ms >= 1_200 {
            CongestionLevel::High
        } else if best_rpc_latency_ms >= 450 {
            CongestionLevel::Medium
        } else {
            CongestionLevel::Low
        };
        (fee_micros, cong, src, ts)
    };

    let congestion = max_congestion(chain_cong, latency_congestion(best_rpc_latency_ms));
    let effective_eta_secs = scale_eta_for_congestion(spec.typical_eta_secs, congestion);
    let fee_usd_micros = u64::try_from(fee_micros_u128).unwrap_or(u64::MAX);
    let fee_display = format_fee_usd_micros(fee_usd_micros);

    RailFeeEstimate {
        fee_usd_micros,
        fee_display,
        congestion,
        effective_eta_secs,
        fee_source,
        fee_updated_at_unix: updated_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::OracleQuote;
    use cryptopay_types::PaymentRail;

    fn sample_oracle(now: u64) -> OracleSnapshot {
        let mut quotes = HashMap::new();
        for (asset, price) in [
            (Asset::Usdt, 1_000_000_u128),
            (Asset::Usdc, 1_000_000_u128),
            (Asset::Bnb, 650_000_000_u128),
            (Asset::Eth, 3_000_000_000_u128),
            (Asset::Trx, 250_000_u128),
            (Asset::Ton, 4_000_000_u128),
        ] {
            quotes.insert(
                asset,
                OracleQuote {
                    asset,
                    price_usd_micros: price,
                    updated_at_unix: now,
                    source: "test".to_owned(),
                },
            );
        }
        OracleSnapshot {
            quotes,
            refreshed_at_unix: now,
        }
    }

    #[test]
    fn formats_usd_micros_accurately_without_floats() {
        assert_eq!(format_fee_usd_micros(0), "$0.00");
        assert_eq!(format_fee_usd_micros(2_100), "<$0.01");
        assert_eq!(format_fee_usd_micros(9_999), "<$0.01");
        assert_eq!(format_fee_usd_micros(10_000), "$0.01");
        assert_eq!(format_fee_usd_micros(10_001), "$0.02");
        assert_eq!(format_fee_usd_micros(1_650_000), "$1.65");
    }

    #[test]
    fn parses_live_evm_hex_and_tron_parameters() {
        assert_eq!(parse_evm_hex_u128("0x2faf080").unwrap(), 50_000_000);
        assert!(parse_evm_hex_u128("not_hex").is_err());

        let tron_json = json!({
            "chainParameter": [
                {"key": "getEnergyFee", "value": 100},
                {"key": "getTransactionFee", "value": 1000}
            ]
        });
        assert_eq!(
            parse_tron_chain_parameters(&tron_json).unwrap(),
            (100, 1_000)
        );
    }

    #[test]
    fn bsc_quiet_vs_congested_fee_and_eta_shift_accurately() {
        let now = 1_750_000_000;
        let oracle = sample_oracle(now);
        let bsc_usdt = PaymentRail {
            chain: Chain::Bsc,
            asset: Asset::Usdt,
        }
        .spec()
        .unwrap();

        // Quiet BSC (0.05 Gwei -> ~$0.002 -> "<$0.01", low congestion, 4s ETA)
        let mut quiet_snap = FeeSnapshot::default();
        quiet_snap.samples.insert(
            Chain::Bsc,
            ChainFeeSample {
                chain: Chain::Bsc,
                gas_price_wei: Some(50_000_000),
                tron_energy_fee_sun: None,
                tron_tx_fee_sun: None,
                updated_at_unix: now,
                source: FeeSource::LiveRpc,
            },
        );
        let q = estimate_rail_fee(
            bsc_usdt,
            &quiet_snap,
            &oracle,
            45,
            now,
            MAX_FEE_SAMPLE_AGE_SECS,
        );
        assert_eq!(q.congestion, CongestionLevel::Low);
        assert_eq!(q.fee_source, FeeSource::LiveRpc);
        assert_eq!(q.fee_display, "<$0.01");
        assert_eq!(q.effective_eta_secs, 4);

        // Congested BSC spike (120 Gwei -> ~$5.07, high congestion, 10s ETA)
        let mut busy_snap = FeeSnapshot::default();
        busy_snap.samples.insert(
            Chain::Bsc,
            ChainFeeSample {
                chain: Chain::Bsc,
                gas_price_wei: Some(120 * GWEI),
                tron_energy_fee_sun: None,
                tron_tx_fee_sun: None,
                updated_at_unix: now,
                source: FeeSource::LiveRpc,
            },
        );
        let b = estimate_rail_fee(
            bsc_usdt,
            &busy_snap,
            &oracle,
            45,
            now,
            MAX_FEE_SAMPLE_AGE_SECS,
        );
        assert_eq!(b.congestion, CongestionLevel::High);
        assert!(b.fee_usd_micros > 5_000_000);
        assert_eq!(b.fee_display, "$5.07");
        assert_eq!(b.effective_eta_secs, 10);
    }
}

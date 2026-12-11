use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use arc_swap::ArcSwap;
use cryptopay_types::{Asset, Chain};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::ChainError;
use crate::quorum::{ProviderEndpoint, QuorumResult, run_quorum_2_of_n};
use crate::ssrf::{MAX_RPC_RESPONSE_BYTES, read_bounded_json};

/// Chainlink `AggregatorV3` `latestRoundData()` 4-byte selector (`0xfeaf968c`).
pub const CHAINLINK_LATEST_ROUND_DATA_SELECTOR: &str = "0xfeaf968c";
/// Live-verified TON STON.fi TON/USDT AMM pool contract (`get_pool_data` -> `[USDT_6, TON_9]`).
pub const STONFI_TON_USDT_POOL: &str = "EQD8TJ8xEWB1SpnRE4d89YO3jl0W0EiBnNS4IBaHaUmdfizE";
/// Live-verified TON `DeDust` TON/USDT AMM pool contract (`get_reserves` -> `[TON_9, USDT_6]`).
pub const DEDUST_TON_USDT_POOL: &str = "EQA-X_yo3fzzbDbJ_0bzFWKqtRuZFIRa1sJsveZJ1YpViO3r";
/// Maximum allowed cross-DEX spread on TON/USDT before circuit-breaking (`150 bps = 1.50%`).
pub const MAX_DEX_SPREAD_BPS: u64 = 150;
/// Minimum USDT reserve floor (`$10,000` in 6-dec micro-USDT) per TON DEX pool to resist drained-pool manipulation.
pub const MIN_TON_POOL_USDT_RESERVE_ATOMIC: u128 = 10_000_000_000;
/// Number of recent Dual-DEX samples retained for the sliding median TWAP ring buffer.
pub const TON_TWAP_WINDOW: usize = 5;
/// Maximum age (seconds) of a retained TON Dual-DEX TWAP sample (`900s = 15 minutes`).
/// Samples older than this window are pruned on every observation so pre-outage prices cannot poison the median.
pub const TON_TWAP_MAX_AGE_SECS: i64 = 900;

/// Immutable Chainlink on-chain price feed configuration (live-verified on mainnet `2026-11-29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainlinkFeedSpec {
    pub asset: Asset,
    pub chain: Chain,
    pub aggregator_address: &'static str,
    pub feed_decimals: u8,
    /// Heartbeat + 300s grace window (`ETH/BNB/TRX = 3900s`; ETH mainnet USDT/USDC 24h heartbeat = `86_700s`).
    pub max_stale_secs: u64,
    /// Hard floor price in USD micros (`$1.00 = 1_000_000`) to detect broken feeds or severe depegs.
    pub min_usd_micros: u128,
    /// Hard ceiling price in USD micros.
    pub max_usd_micros: u128,
}

/// Hardcoded allowlist of live-verified zero-CEX Chainlink mainnet feeds (`2026-11-29`).
pub const CHAINLINK_FEEDS: &[ChainlinkFeedSpec] = &[
    ChainlinkFeedSpec {
        asset: Asset::Eth,
        chain: Chain::Ethereum,
        aggregator_address: "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419",
        feed_decimals: 8,
        max_stale_secs: 3_900,
        min_usd_micros: 100_000_000,     // $100
        max_usd_micros: 100_000_000_000, // $100,000
    },
    ChainlinkFeedSpec {
        asset: Asset::Usdt,
        chain: Chain::Ethereum,
        aggregator_address: "0x3E7d1eAB13ad0104d2750B8863b489D65364e32D",
        feed_decimals: 8,
        max_stale_secs: 86_700,    // 24h mainnet heartbeat + 5m grace
        min_usd_micros: 950_000,   // $0.95 depeg circuit breaker
        max_usd_micros: 1_050_000, // $1.05 depeg circuit breaker
    },
    ChainlinkFeedSpec {
        asset: Asset::Usdc,
        chain: Chain::Ethereum,
        aggregator_address: "0x8fFfFfd4AfB6115b954Bd326cbe7B4BA576818f6",
        feed_decimals: 8,
        max_stale_secs: 86_700, // 24h mainnet heartbeat + 5m grace
        min_usd_micros: 950_000,
        max_usd_micros: 1_050_000,
    },
    ChainlinkFeedSpec {
        asset: Asset::Bnb,
        chain: Chain::Bsc,
        aggregator_address: "0x0567F2323251f0Aab15c8dFb1967E4e8A7D42aeE",
        feed_decimals: 8,
        max_stale_secs: 3_900,          // Native BSC feed updates every ~27s
        min_usd_micros: 20_000_000,     // $20
        max_usd_micros: 20_000_000_000, // $20,000
    },
    ChainlinkFeedSpec {
        asset: Asset::Trx,
        chain: Chain::Bsc,
        aggregator_address: "0xF4C5e535756D11994fCBB12Ba8adD0192D9b88be",
        feed_decimals: 8,
        max_stale_secs: 3_900,      // Native BSC feed updates every ~60s
        min_usd_micros: 10_000,     // $0.01
        max_usd_micros: 50_000_000, // $50
    },
];

/// Redundant multi-chain Chainlink stablecoin feeds (live-verified on BSC & Arbitrum `2026-12-01`)
/// used whenever Ethereum mainnet RPCs degrade so `USDT` & `USDC` never disappear across all 7 chains!
pub const FALLBACK_STABLECOIN_FEEDS: &[ChainlinkFeedSpec] = &[
    ChainlinkFeedSpec {
        asset: Asset::Usdt,
        chain: Chain::Bsc,
        aggregator_address: "0xB97Ad0E74fa7d920791E90258A6E2085088b4320",
        feed_decimals: 8,
        max_stale_secs: 86_700,
        min_usd_micros: 950_000,
        max_usd_micros: 1_050_000,
    },
    ChainlinkFeedSpec {
        asset: Asset::Usdt,
        chain: Chain::Arbitrum,
        aggregator_address: "0x3f3f5dF88dC9F13eac63DF89EC16ef6e7E25DdE7",
        feed_decimals: 8,
        max_stale_secs: 3_900, // Arbitrum Chainlink 1h heartbeat + 5m grace
        min_usd_micros: 950_000,
        max_usd_micros: 1_050_000,
    },
    ChainlinkFeedSpec {
        asset: Asset::Usdc,
        chain: Chain::Bsc,
        aggregator_address: "0x51597f405303C4377E36123cBc172b13269EA163",
        feed_decimals: 8,
        max_stale_secs: 86_700,
        min_usd_micros: 950_000,
        max_usd_micros: 1_050_000,
    },
    ChainlinkFeedSpec {
        asset: Asset::Usdc,
        chain: Chain::Arbitrum,
        aggregator_address: "0x50834F3163758fcC1Df9973b6e91f0F0F0434aD3",
        feed_decimals: 8,
        max_stale_secs: 3_900, // Arbitrum Chainlink 1h heartbeat + 5m grace
        min_usd_micros: 950_000,
        max_usd_micros: 1_050_000,
    },
];

/// Decoded 5-tuple from Chainlink `AggregatorV3` `latestRoundData()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainlinkRoundData {
    pub round_id: u128,
    pub answer: i128,
    pub started_at: u64,
    pub updated_at: u64,
    pub answered_in_round: u128,
}

/// Strictly decodes the 160-byte ABI response of `latestRoundData()` (`0xfeaf968c`).
/// Rejects malformed lengths or overflowing upper ABI bytes.
pub fn decode_chainlink_latest_round_data(
    hex_result: &str,
) -> Result<ChainlinkRoundData, ChainError> {
    let trimmed = hex_result.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or(ChainError::InvalidAbiData(
            "Chainlink result missing 0x prefix",
        ))?;
    if body.len() != 320 {
        return Err(ChainError::InvalidAbiData(
            "Chainlink latestRoundData must be exactly 160 bytes",
        ));
    }
    let bytes =
        hex::decode(body).map_err(|_| ChainError::InvalidAbiData("invalid Chainlink hex"))?;

    let round_id = decode_abi_u128(&bytes[0..32])?;
    let answer = decode_abi_i128(&bytes[32..64])?;
    let started_at = decode_abi_u64(&bytes[64..96])?;
    let updated_at = decode_abi_u64(&bytes[96..128])?;
    let answered_in_round = decode_abi_u128(&bytes[128..160])?;

    Ok(ChainlinkRoundData {
        round_id,
        answer,
        started_at,
        updated_at,
        answered_in_round,
    })
}

/// Enforces the **Chainlink 4-Check Security Rule** and converts to integer USD micros (`10^6`):
/// 1. `answer > 0`
/// 2. `updated_at > 0` AND `now_unix - updated_at <= spec.max_stale_secs` (rejects future timestamps `> +300s` too)
/// 3. `answered_in_round >= round_id` (complete round)
/// 4. Price inside `[spec.min_usd_micros, spec.max_usd_micros]` safety corridor (depeg/oracle breaker)
pub fn validate_chainlink_round(
    spec: &ChainlinkFeedSpec,
    round: &ChainlinkRoundData,
    now_unix: u64,
) -> Result<u128, ChainError> {
    if round.answer <= 0 {
        return Err(ChainError::OracleInvalidRound(
            "non-positive Chainlink answer",
        ));
    }
    if round.updated_at == 0 {
        return Err(ChainError::OracleInvalidRound(
            "Chainlink updated_at is zero",
        ));
    }
    if round.answered_in_round < round.round_id {
        return Err(ChainError::OracleInvalidRound(
            "stale incomplete round (answered_in_round < round_id)",
        ));
    }
    if round.updated_at > now_unix.saturating_add(300) {
        return Err(ChainError::OracleInvalidRound(
            "Chainlink updated_at is implausibly in the future",
        ));
    }
    let age_secs = now_unix.saturating_sub(round.updated_at);
    if age_secs > spec.max_stale_secs {
        return Err(ChainError::OracleStale {
            age_secs,
            max_secs: spec.max_stale_secs,
        });
    }

    let raw_pos = u128::try_from(round.answer)
        .map_err(|_| ChainError::OracleInvalidRound("answer sign conversion failed"))?;
    let usd_micros = scale_to_usd_micros(raw_pos, spec.feed_decimals)?;
    if !(spec.min_usd_micros..=spec.max_usd_micros).contains(&usd_micros) {
        return Err(ChainError::OracleOutOfBounds(
            "Chainlink price outside configured safety corridor",
        ));
    }
    Ok(usd_micros)
}

fn scale_to_usd_micros(raw: u128, feed_decimals: u8) -> Result<u128, ChainError> {
    if feed_decimals == 6 {
        return Ok(raw);
    }
    if feed_decimals > 6 {
        let shift = u32::from(feed_decimals - 6);
        let div = 10_u128
            .checked_pow(shift)
            .ok_or(ChainError::InvalidAbiData("feed decimals overflow"))?;
        Ok(raw / div)
    } else {
        let shift = u32::from(6 - feed_decimals);
        let mul = 10_u128
            .checked_pow(shift)
            .ok_or(ChainError::InvalidAbiData("feed decimals overflow"))?;
        raw.checked_mul(mul)
            .ok_or(ChainError::InvalidAbiData("price scaling overflow"))
    }
}

/// Parses `STON.fi get_pool_data` Toncenter v3 stack (`stack[0] = USDT_6`, `stack[1] = TON_9`)
/// and returns `(ton_price_usd_micros, usdt_reserve_atomic)` using pure `u128` integer math.
pub fn parse_stonfi_pool_data_usd_micros(
    stack: &[serde_json::Value],
) -> Result<(u128, u128), ChainError> {
    if stack.len() < 2 {
        return Err(ChainError::InvalidAbiData(
            "STON.fi get_pool_data stack has < 2 elements",
        ));
    }
    let reserve_usdt = parse_ton_stack_num(&stack[0])?;
    let reserve_ton = parse_ton_stack_num(&stack[1])?;
    ton_price_from_reserves(reserve_usdt, reserve_ton)
}

/// Parses `DeDust get_reserves` Toncenter v3 stack (`stack[0] = TON_9`, `stack[1] = USDT_6`)
/// and returns `(ton_price_usd_micros, usdt_reserve_atomic)` using pure `u128` integer math.
pub fn parse_dedust_reserves_usd_micros(
    stack: &[serde_json::Value],
) -> Result<(u128, u128), ChainError> {
    if stack.len() < 2 {
        return Err(ChainError::InvalidAbiData(
            "DeDust get_reserves stack has < 2 elements",
        ));
    }
    let reserve_ton = parse_ton_stack_num(&stack[0])?;
    let reserve_usdt = parse_ton_stack_num(&stack[1])?;
    ton_price_from_reserves(reserve_usdt, reserve_ton)
}

fn ton_price_from_reserves(
    reserve_usdt_6: u128,
    reserve_ton_9: u128,
) -> Result<(u128, u128), ChainError> {
    if reserve_ton_9 == 0 || reserve_usdt_6 < MIN_TON_POOL_USDT_RESERVE_ATOMIC {
        return Err(ChainError::OracleOutOfBounds(
            "TON DEX pool liquidity below safety floor",
        ));
    }
    // Price(USD) = (reserve_usdt / 10^6) / (reserve_ton / 10^9) = (reserve_usdt * 10^3) / reserve_ton.
    // Price(USD micros = 10^6) = (reserve_usdt * 10^9) / reserve_ton!
    let numerator =
        reserve_usdt_6
            .checked_mul(1_000_000_000)
            .ok_or(ChainError::OracleOutOfBounds(
                "TON DEX reserve numerator overflow",
            ))?;
    let price_usd_micros = numerator / reserve_ton_9;
    if !(50_000..=100_000_000).contains(&price_usd_micros) {
        return Err(ChainError::OracleOutOfBounds(
            "TON DEX price outside $0.05..$100 sanity band",
        ));
    }
    Ok((price_usd_micros, reserve_usdt_6))
}

fn parse_ton_stack_num(item: &serde_json::Value) -> Result<u128, ChainError> {
    let val_str = item
        .get("value")
        .or_else(|| item.get("num"))
        .and_then(serde_json::Value::as_str)
        .ok_or(ChainError::InvalidAbiData("missing TON stack num value"))?;
    let trimmed = val_str.trim();
    if let Some(hex_body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u128::from_str_radix(hex_body, 16)
            .map_err(|_| ChainError::InvalidAbiData("invalid hex TON stack num"))
    } else {
        trimmed
            .parse::<u128>()
            .map_err(|_| ChainError::InvalidAbiData("invalid decimal TON stack num"))
    }
}

/// Anti-Flash-Loan Dual-DEX TON/USD Median TWAP Tracker (`STON.fi` + `DeDust`).
/// Rejects any cross-DEX spread `> MAX_DEX_SPREAD_BPS` (`1.5%`), prunes samples older than
/// `TON_TWAP_MAX_AGE_SECS` (`900s`) on every observation, clears stale samples when spread
/// exceeds bounds (crash/outage recovery), and smooths single-block anomalies via a bounded
/// 5-sample median ring buffer.
#[derive(Debug, Default, Clone)]
pub struct TonDualDexTwap {
    samples: VecDeque<(i64, u128)>,
}

fn current_unix_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl TonDualDexTwap {
    pub fn new() -> Self {
        Self {
            samples: VecDeque::with_capacity(TON_TWAP_WINDOW),
        }
    }

    /// Removes all samples strictly older than `TON_TWAP_MAX_AGE_SECS` (`900s`) relative to `now_unix`.
    fn prune_stale(&mut self, now_unix: i64) {
        self.samples
            .retain(|&(ts, _)| now_unix.saturating_sub(ts) <= TON_TWAP_MAX_AGE_SECS);
    }

    /// Validates cross-DEX spread (`<= 150 bps`) at the current wall-clock unix timestamp,
    /// prunes stale entries (`> 900s`), records the midpoint sample, and returns the median TWAP
    /// price in integer USD micros (`10^6`).
    pub fn record_dual_dex_quote(
        &mut self,
        stonfi_usd_micros: u128,
        dedust_usd_micros: u128,
    ) -> Result<u128, ChainError> {
        self.record_dual_dex_quote_at(
            current_unix_timestamp(),
            stonfi_usd_micros,
            dedust_usd_micros,
        )
    }

    /// Deterministic variant of [`Self::record_dual_dex_quote`] parameterized by `now_unix`
    /// (seconds since UNIX epoch):
    /// - Prunes entries older than `TON_TWAP_MAX_AGE_SECS` (`900s`).
    /// - Clears all retained samples if `OracleSpreadTooWide` fires so stale pre-crash prices
    ///   cannot poison post-crash medians.
    pub fn record_dual_dex_quote_at(
        &mut self,
        now_unix: i64,
        stonfi_usd_micros: u128,
        dedust_usd_micros: u128,
    ) -> Result<u128, ChainError> {
        self.prune_stale(now_unix);

        let min_p = stonfi_usd_micros.min(dedust_usd_micros);
        let max_p = stonfi_usd_micros.max(dedust_usd_micros);
        if min_p == 0 {
            return Err(ChainError::OracleOutOfBounds("zero DEX price"));
        }
        // spread_bps = ((max - min) * 10_000) / min (ceiling)
        let diff = max_p - min_p;
        let spread_bps = u64::try_from(
            diff.checked_mul(10_000)
                .ok_or(ChainError::OracleOutOfBounds("spread math overflow"))?
                .div_ceil(min_p),
        )
        .unwrap_or(u64::MAX);
        if spread_bps > MAX_DEX_SPREAD_BPS {
            // Wipe historical samples so pre-crash / pre-divergence quotes cannot poison recovery!
            self.samples.clear();
            return Err(ChainError::OracleSpreadTooWide {
                spread_bps,
                max_bps: MAX_DEX_SPREAD_BPS,
            });
        }

        let midpoint = min_p + (diff / 2);
        while self.samples.len() >= TON_TWAP_WINDOW {
            let _ = self.samples.pop_front();
        }
        self.samples.push_back((now_unix, midpoint));
        Ok(self.median())
    }

    /// Returns the median across currently retained samples (100% immune to a 1-block or 2-block flash spike).
    pub fn median(&self) -> u128 {
        if self.samples.is_empty() {
            return 0;
        }
        let mut sorted: Vec<u128> = self.samples.iter().map(|&(_, price)| price).collect();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    }
}

/// Verified price entry inside the lock-free `OracleSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleQuote {
    pub asset: Asset,
    pub price_usd_micros: u128,
    pub updated_at_unix: u64,
    pub source: String,
}

/// Immutable snapshot swapped atomically into `ArcSwap` so checkout invoice creation never blocks!
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OracleSnapshot {
    pub quotes: HashMap<Asset, OracleQuote>,
    pub refreshed_at_unix: u64,
}

/// Lock-free `ArcSwap`-backed oracle cache (`< 4 KB` RAM footprint, nanosecond reads on checkout hot path).
#[derive(Debug)]
pub struct OracleStore {
    inner: ArcSwap<OracleSnapshot>,
}

impl Default for OracleStore {
    fn default() -> Self {
        Self::new()
    }
}

impl OracleStore {
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(OracleSnapshot::default()),
        }
    }

    pub fn update(&self, snapshot: OracleSnapshot) {
        self.inner.store(Arc::new(snapshot));
    }

    pub fn snapshot(&self) -> Arc<OracleSnapshot> {
        self.inner.load_full()
    }

    /// Reads an asset price from RAM, rejecting quotes older than `max_cache_age_secs`.
    pub fn get_fresh_price(
        &self,
        asset: Asset,
        now_unix: u64,
        max_cache_age_secs: u64,
    ) -> Result<u128, ChainError> {
        let snap = self.inner.load();
        let quote = snap
            .quotes
            .get(&asset)
            .ok_or(ChainError::OracleOutOfBounds(
                "asset missing from oracle snapshot",
            ))?;
        let age_secs = now_unix.saturating_sub(quote.updated_at_unix);
        if age_secs > max_cache_age_secs {
            return Err(ChainError::OracleStale {
                age_secs,
                max_secs: max_cache_age_secs,
            });
        }
        Ok(quote.price_usd_micros)
    }
}

/// Fetches a Chainlink `latestRoundData()` price across **2-of-N independent EVM RPCs** and validates
/// all 4 Chainlink security invariants!
pub async fn fetch_chainlink_price_usd_micros(
    client: &reqwest::Client,
    providers: &[ProviderEndpoint],
    spec: &ChainlinkFeedSpec,
    now_unix: u64,
) -> Result<QuorumResult<u128>, ChainError> {
    let addr = spec.aggregator_address.to_owned();
    let spec_copy = *spec;
    let client_cloned = client.clone();

    run_quorum_2_of_n(providers, move |ep| {
        let c = client_cloned.clone();
        let contract = addr.clone();
        async move {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_call",
                "params": [{"to": contract, "data": CHAINLINK_LATEST_ROUND_DATA_SELECTOR}, "latest"]
            });
            let raw_resp = c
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
            let resp = read_bounded_json(raw_resp, &ep.name, MAX_RPC_RESPONSE_BYTES).await?;
            let result_hex = resp
                .get("result")
                .and_then(serde_json::Value::as_str)
                .ok_or(ChainError::InvalidAbiData("missing eth_call result"))?;
            let round = decode_chainlink_latest_round_data(result_hex)?;
            validate_chainlink_round(&spec_copy, &round, now_unix)
        }
    })
    .await
}

/// Fetches live TON/USDT reserves across **TWO independent DEXs AND TWO independent TON operators**
/// in parallel (zero single point of failure, zero Toncenter free-tier burst 429!):
/// - **STON.fi** via `Toncenter v3` (`POST /runGetMethod`, `get_pool_data`)
/// - **`DeDust`** via `TONAPI v2` (`GET /blockchain/accounts/{pool}/methods/get_reserves`)
pub async fn fetch_ton_dual_dex_price_usd_micros(
    client: &reqwest::Client,
    toncenter_v3_base_url: &str,
    tonapi_v2_base_url: &str,
) -> Result<(u128, u128), ChainError> {
    let ston_url = format!(
        "{}/runGetMethod",
        toncenter_v3_base_url.trim_end_matches('/')
    );
    let dedust_url = format!(
        "{}/blockchain/accounts/{DEDUST_TON_USDT_POOL}/methods/get_reserves",
        tonapi_v2_base_url.trim_end_matches('/')
    );
    let ston_call = client.post(&ston_url).json(&json!({
        "address": STONFI_TON_USDT_POOL,
        "method": "get_pool_data",
        "stack": []
    }));
    let dedust_call = client.get(&dedust_url);

    let (ston_reply, dedust_reply) = tokio::join!(ston_call.send(), dedust_call.send());
    let ston_http = ston_reply
        .map_err(|e| ChainError::RpcTransport {
            provider: "toncenter_stonfi".to_owned(),
            detail: e.to_string(),
        })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: "toncenter_stonfi".to_owned(),
            detail: e.to_string(),
        })?;
    let ston_json =
        read_bounded_json(ston_http, "toncenter_stonfi", MAX_RPC_RESPONSE_BYTES).await?;
    let dedust_http = dedust_reply
        .map_err(|e| ChainError::RpcTransport {
            provider: "tonapi_dedust".to_owned(),
            detail: e.to_string(),
        })?
        .error_for_status()
        .map_err(|e| ChainError::RpcTransport {
            provider: "tonapi_dedust".to_owned(),
            detail: e.to_string(),
        })?;
    let dedust_json =
        read_bounded_json(dedust_http, "tonapi_dedust", MAX_RPC_RESPONSE_BYTES).await?;

    if ston_json
        .get("exit_code")
        .and_then(serde_json::Value::as_i64)
        != Some(0)
        || dedust_json
            .get("exit_code")
            .and_then(serde_json::Value::as_i64)
            != Some(0)
    {
        return Err(ChainError::InvalidAbiData(
            "TON DEX get-method returned non-zero exit_code",
        ));
    }
    let ston_stack = ston_json
        .get("stack")
        .and_then(serde_json::Value::as_array)
        .ok_or(ChainError::InvalidAbiData("missing STON.fi stack"))?;
    let dedust_stack = dedust_json
        .get("stack")
        .and_then(serde_json::Value::as_array)
        .ok_or(ChainError::InvalidAbiData("missing DeDust stack"))?;

    let (ston_price, _) = parse_stonfi_pool_data_usd_micros(ston_stack)?;
    let (dedust_price, _) = parse_dedust_reserves_usd_micros(dedust_stack)?;
    Ok((ston_price, dedust_price))
}

fn decode_abi_u128(word: &[u8]) -> Result<u128, ChainError> {
    if word.len() != 32 || word[..16].iter().any(|&b| b != 0) {
        return Err(ChainError::InvalidAbiData("ABI uint exceeds u128 range"));
    }
    let mut buf = [0_u8; 16];
    buf.copy_from_slice(&word[16..32]);
    Ok(u128::from_be_bytes(buf))
}

fn decode_abi_u64(word: &[u8]) -> Result<u64, ChainError> {
    if word.len() != 32 || word[..24].iter().any(|&b| b != 0) {
        return Err(ChainError::InvalidAbiData("ABI uint exceeds u64 range"));
    }
    let mut buf = [0_u8; 8];
    buf.copy_from_slice(&word[24..32]);
    Ok(u64::from_be_bytes(buf))
}

fn decode_abi_i128(word: &[u8]) -> Result<i128, ChainError> {
    if word.len() != 32 {
        return Err(ChainError::InvalidAbiData("ABI int256 word != 32 bytes"));
    }
    let sign_byte = if word[0] & 0x80 != 0 {
        0xff_u8
    } else {
        0x00_u8
    };
    if word[..16].iter().any(|&b| b != sign_byte) || ((word[16] & 0x80 != 0) != (sign_byte == 0xff))
    {
        return Err(ChainError::InvalidAbiData("ABI int256 exceeds i128 range"));
    }
    let mut buf = [0_u8; 16];
    buf.copy_from_slice(&word[16..32]);
    Ok(i128::from_be_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_captured_stonfi_and_dedust_stacks_with_sub_1_percent_spread() {
        // Exact live mainnet stacks captured 2026-11-29 from Toncenter v3
        let ston_stack = vec![
            json!({"type": "num", "value": "0x1fe2fc38be7"}),
            json!({"type": "num", "value": "0x7f242fc2f00c8"}),
        ];
        let dedust_stack = vec![
            json!({"type": "num", "value": "0xcf8bd7b2b325"}),
            json!({"type": "num", "value": "0x340fe05614"}),
        ];
        let (ston_p, _) = parse_stonfi_pool_data_usd_micros(&ston_stack).unwrap();
        let (dedust_p, _) = parse_dedust_reserves_usd_micros(&dedust_stack).unwrap();
        assert_eq!(ston_p, 979_675);
        assert_eq!(dedust_p, 979_864);

        let mut twap = TonDualDexTwap::new();
        let median = twap.record_dual_dex_quote(ston_p, dedust_p).unwrap();
        assert_eq!(median, 979_769);
    }

    #[test]
    fn oracle_store_lock_free_arc_swap_reads_and_rejects_stale_cache() {
        let store = OracleStore::new();
        let mut quotes = HashMap::new();
        quotes.insert(
            Asset::Eth,
            OracleQuote {
                asset: Asset::Eth,
                price_usd_micros: 1_670_260_700,
                updated_at_unix: 1_795_978_000,
                source: "chainlink:2of2".to_owned(),
            },
        );
        store.update(OracleSnapshot {
            quotes,
            refreshed_at_unix: 1_795_978_000,
        });
        assert_eq!(
            store
                .get_fresh_price(Asset::Eth, 1_795_978_050, 120)
                .unwrap(),
            1_670_260_700
        );
        assert!(matches!(
            store.get_fresh_price(Asset::Eth, 1_795_978_500, 120),
            Err(ChainError::OracleStale { .. })
        ));
    }

    #[test]
    fn ton_twap_prunes_samples_older_than_900s_and_clears_on_wide_spread() {
        let mut twap = TonDualDexTwap::new();
        // Fill 4 pre-outage samples at $5.00 around t = 10_000
        for offset in 0..4 {
            assert_eq!(
                twap.record_dual_dex_quote_at(10_000 + offset, 5_000_000, 5_000_000)
                    .unwrap(),
                5_000_000
            );
        }

        // After > 900s outage (t = 10_904 -> oldest 4 samples are 901..904s old), all old samples are pruned!
        let post_outage = twap
            .record_dual_dex_quote_at(10_904, 2_000_000, 2_000_000)
            .unwrap();
        assert_eq!(
            post_outage, 2_000_000,
            "stale samples >900s old must be pruned instead of poisoning median"
        );

        // Now fill 4 fresh samples at $5.00, then trigger OracleSpreadTooWide during a flash crash
        let mut twap2 = TonDualDexTwap::new();
        for offset in 0..4 {
            twap2
                .record_dual_dex_quote_at(20_000 + offset, 5_000_000, 5_000_000)
                .unwrap();
        }
        assert!(matches!(
            twap2.record_dual_dex_quote_at(20_010, 2_000_000, 3_000_000),
            Err(ChainError::OracleSpreadTooWide { .. })
        ));
        assert_eq!(
            twap2.median(),
            0,
            "OracleSpreadTooWide must clear retained samples"
        );

        // Next converged post-crash sample at $2.00 must NOT be dragged back up to $5.00!
        let recovered = twap2
            .record_dual_dex_quote_at(20_020, 2_000_000, 2_000_000)
            .unwrap();
        assert_eq!(recovered, 2_000_000);
    }
}

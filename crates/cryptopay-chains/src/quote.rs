//! Checkout quote builder and live fee-based rail ranking.

use std::collections::HashMap;

use cryptopay_types::{
    Asset, AtomicAmount, CanonicalAddress, Chain, DEFAULT_TOLERANCE_CENTS, PaymentRail, RailSpec,
    UsdCents, allocate_unique_slot, format_atomic, micro_step_atomic, quantize_atomic_ceil,
    usd_cents_to_atomic, usd_cents_to_tolerance_atomic,
};
use serde::{Deserialize, Serialize};

use crate::error::ChainError;
use crate::evm::build_eip681_uri;
use crate::fees::{
    CongestionLevel, FeeSource, FeeStore, MAX_FEE_SAMPLE_AGE_SECS, estimate_rail_fee,
};
use crate::oracle::OracleStore;
use crate::quorum::ChainCircuitBreaker;
use crate::ton::{build_ton_jetton_deep_link, build_ton_native_deep_link};

/// Complete, UX-hardened, fund-safe checkout quote rendered to the customer browser & signed for Accsell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutQuote {
    pub chain: Chain,
    pub asset: Asset,
    pub base_usd_cents: UsdCents,
    pub quoted_usd_cents: UsdCents,
    pub oracle_price_usd_micros: u128,
    pub expected_atomic: AtomicAmount,
    pub tolerance_atomic: AtomicAmount,
    /// Lossless human-copyable decimal string guaranteed to equal `expected_atomic` exactly (`parse(display) == expected_atomic`).
    pub display_amount: String,
    pub deposit_address: String,
    /// Anti-clipboard-hijacker visual checksum highlight `(first_6, middle, last_6)`.
    pub visual_checksum: (String, String, String),
    /// Anti-phishing official token contract tail (`Ends with ...gjLj6t` / `...Id_sDs` / `...197955`).
    pub token_contract_tail_6: Option<String>,
    /// 1-tap wallet deep-link (`EIP-681`, `ton://transfer/UQ...`, or Tonkeeper Jetton universal link).
    pub wallet_deep_link: Option<String>,
    pub typical_eta_secs: u16,
}

/// Builds a fund-safe, zero-truncation, anti-phishing `CheckoutQuote`:
/// 1. Validates rail allowlist (`PaymentRail::spec()`).
/// 2. Allocates a `$0.05`-spaced non-overlapping USD slot (`allocate_unique_slot`).
/// 3. Converts to atomic units using decentralized integer `price_usd_micros` and ceiling-quantizes
///    to wallet-copyable decimal precision (`2` dec for stablecoins on 1:1 peg, `4`–`6` dec for volatile coins)
///    so `expected_atomic` stored in PostgreSQL ALWAYS equals the exact displayed string!
/// 4. Enforces `RailSpec::min_atomic_on_fresh_subwallet` (`5 TRX`, `0.5 TON`, etc.) so fresh sub-wallets
///    never trap customer funds in activation/gas dust!
/// 5. Generates anti-clipboard visual checksum parts, official token contract tail, and 1-tap deep-link.
#[allow(clippy::too_many_arguments)]
pub fn build_checkout_quote(
    rail: PaymentRail,
    base_usd_cents: UsdCents,
    active_slot_cents: &[u64],
    price_usd_micros: u128,
    deposit_address: CanonicalAddress,
    memo: Option<&str>,
    is_fresh_subwallet: bool,
) -> Result<CheckoutQuote, ChainError> {
    let spec = rail.spec()?;
    let quoted_usd_cents =
        allocate_unique_slot(base_usd_cents, active_slot_cents, DEFAULT_TOLERANCE_CENTS)?;

    // For stablecoins (USDT/USDC) within healthy peg band, 2 decimals is universally CEX-withdrawal compatible;
    // for volatile native coins, quantize UP to 4–6 decimals (clean copy-paste + zero underpay).
    let display_decimals: u8 = if rail.asset.is_stablecoin() || rail.asset == Asset::Trx {
        2
    } else if rail.asset == Asset::Ton {
        4
    } else {
        6
    };

    // Stablecoins inside healthy $0.95..$1.05 Chainlink corridor quote 1:1 with USD slot so CEX 2-dec transfers match cleanly!
    let effective_price = if rail.asset.is_stablecoin() {
        if !(950_000..=1_050_000).contains(&price_usd_micros) {
            return Err(ChainError::OracleOutOfBounds(
                "stablecoin depegged outside $0.95..$1.05",
            ));
        }
        1_000_000_u128
    } else {
        price_usd_micros
    };

    let raw_atomic = usd_cents_to_atomic(quoted_usd_cents, effective_price, spec.decimals)?;
    let expected_atomic = quantize_atomic_ceil(raw_atomic, spec.decimals, display_decimals)?;
    if is_fresh_subwallet && expected_atomic.raw() < spec.min_atomic_on_fresh_subwallet {
        return Err(ChainError::BelowChainMinimum);
    }

    let tolerance_atomic =
        usd_cents_to_tolerance_atomic(DEFAULT_TOLERANCE_CENTS, effective_price, spec.decimals)?;
    let display_amount = format_atomic(expected_atomic, spec.decimals, display_decimals);
    let deposit_display = deposit_address.to_display_string();
    let visual_checksum = deposit_address.visual_checksum_parts();
    let token_contract_tail_6 = spec.contract.map(|c| c.tail_6().to_owned());

    let wallet_deep_link =
        build_safe_wallet_deep_link(rail, deposit_address, expected_atomic, memo)?;

    Ok(CheckoutQuote {
        chain: rail.chain,
        asset: rail.asset,
        base_usd_cents,
        quoted_usd_cents,
        oracle_price_usd_micros: price_usd_micros,
        expected_atomic,
        tolerance_atomic,
        display_amount,
        deposit_address: deposit_display,
        visual_checksum,
        token_contract_tail_6,
        wallet_deep_link,
        typical_eta_secs: spec.typical_eta_secs,
    })
}

/// Builds a sub-cent micro-slot `CheckoutQuote` against active `(expected_atomic, tolerance_atomic)`
/// bands on a shared deposit address. Supports up to 999 concurrent invoices per address with
/// non-overlapping `step / 3` micro-tolerance.
#[allow(clippy::too_many_arguments)]
pub fn build_checkout_quote_micro(
    rail: PaymentRail,
    subtotal_usd_cents: UsdCents,
    active_bands: &[(u128, u128)],
    price_usd_micros: u128,
    deposit_address: CanonicalAddress,
    memo: Option<&str>,
    is_fresh_subwallet: bool,
) -> Result<CheckoutQuote, ChainError> {
    let spec = rail.spec()?;
    let display_decimals: u8 =
        if rail.asset.is_stablecoin() || matches!(rail.asset, Asset::Trx | Asset::Ton) {
            4
        } else {
            6
        };

    let effective_price = if rail.asset.is_stablecoin() {
        if !(950_000..=1_050_000).contains(&price_usd_micros) {
            return Err(ChainError::OracleOutOfBounds(
                "stablecoin depegged outside $0.95..$1.05",
            ));
        }
        1_000_000_u128
    } else {
        price_usd_micros
    };

    let expected_atomic = cryptopay_types::allocate_unique_micro_slot_with_bands(
        subtotal_usd_cents,
        active_bands,
        effective_price,
        spec.decimals,
        display_decimals,
    )?;
    if is_fresh_subwallet && expected_atomic.raw() < spec.min_atomic_on_fresh_subwallet {
        return Err(ChainError::BelowChainMinimum);
    }

    let step = micro_step_atomic(spec.decimals, display_decimals)?;
    let tolerance_atomic = AtomicAmount(step / 3);
    let display_amount = format_atomic(expected_atomic, spec.decimals, display_decimals);
    let deposit_display = deposit_address.to_display_string();
    let visual_checksum = deposit_address.visual_checksum_parts();
    let token_contract_tail_6 = spec.contract.map(|c| c.tail_6().to_owned());
    let wallet_deep_link =
        build_safe_wallet_deep_link(rail, deposit_address, expected_atomic, memo)?;

    let scale = 10_u128.pow(u32::from(spec.decimals));
    let usd_cents_u128 = expected_atomic
        .raw()
        .saturating_mul(effective_price)
        .div_ceil(scale.saturating_mul(10_000));
    let quoted_raw = u64::try_from(usd_cents_u128)
        .unwrap_or(subtotal_usd_cents.raw())
        .max(subtotal_usd_cents.raw());
    let quoted_usd_cents = UsdCents::new(quoted_raw)?;

    Ok(CheckoutQuote {
        chain: rail.chain,
        asset: rail.asset,
        base_usd_cents: subtotal_usd_cents,
        quoted_usd_cents,
        oracle_price_usd_micros: price_usd_micros,
        expected_atomic,
        tolerance_atomic,
        display_amount,
        deposit_address: deposit_display,
        visual_checksum,
        token_contract_tail_6,
        wallet_deep_link,
        typical_eta_secs: spec.typical_eta_secs,
    })
}

/// Generates a 1-tap wallet deep-link ONLY when mobile wallets honor the target network safely:
/// - Native ETH on Ethereum Mainnet (`chain_id = 1`): safe `ethereum:<addr>@1?value=...`
/// - Native TON (`ton://transfer/UQ...`) & TON USDT Jetton (Tonkeeper universal link): safe
/// - Non-Mainnet EVM chains (`BSC`, `Base`, `Arbitrum`, `Polygon`) & ERC-20 tokens: intentionally
///   returns `None` because Trust Wallet and common mobile wallets ignore `@56`/`@8453` in
///   `ethereum:` URIs and open Ethereum Mainnet by mistake!
fn build_safe_wallet_deep_link(
    rail: PaymentRail,
    deposit_address: CanonicalAddress,
    expected_atomic: AtomicAmount,
    memo: Option<&str>,
) -> Result<Option<String>, ChainError> {
    match (rail.chain, rail.asset, deposit_address) {
        (Chain::Ethereum, Asset::Eth, CanonicalAddress::Evm(evm_addr)) => Ok(Some(
            build_eip681_uri(Chain::Ethereum, Asset::Eth, evm_addr, expected_atomic)?,
        )),
        (c, _, CanonicalAddress::Evm(_)) if c.is_evm() => Ok(None),
        (Chain::Ton, Asset::Ton, CanonicalAddress::Ton(ton_addr)) => Ok(Some(
            build_ton_native_deep_link(ton_addr, expected_atomic, memo),
        )),
        (Chain::Ton, Asset::Usdt, CanonicalAddress::Ton(ton_addr)) => Ok(Some(
            build_ton_jetton_deep_link(ton_addr, expected_atomic, memo)?,
        )),
        (Chain::Tron, _, CanonicalAddress::Tron(_)) => Ok(None),
        _ => Err(ChainError::InvalidAbiData(
            "deposit address family does not match selected chain",
        )),
    }
}

/// Smart checkout rail recommendation entry sorted by real-time network fee, congestion, speed, and RPC health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedRail {
    pub spec: &'static RailSpec,
    pub best_rpc_latency_ms: u64,
    pub effective_eta_secs: u16,
    pub estimated_fee_usd_micros: u64,
    pub estimated_fee_display: String,
    pub congestion: CongestionLevel,
    pub fee_source: FeeSource,
    pub score: u64,
    pub recommended: bool,
}

/// Pure checked-integer composite cost score (lower = better for the payer right now):
/// - Real network fee (`$0.01 = 10 pts`, `$1.00 = 1,000 pts`)
/// - Effective confirmation ETA (`2 pts / sec`, scaled up under congestion)
/// - Live congestion penalty (`Low = 0`, `Medium = 150`, `High = 1,000`)
/// - Live RPC latency (`1 pt / 10ms`)
/// - TON Memo UX friction tie-breaker (`+35 pts` reflecting mandatory Memo risk on exchange withdrawals)
const fn compute_rail_score(
    chain: Chain,
    fee_usd_micros: u64,
    effective_eta_secs: u16,
    congestion: CongestionLevel,
    best_rpc_latency_ms: u64,
) -> u64 {
    let fee_pts = fee_usd_micros / 1_000;
    let eta_pts = (effective_eta_secs as u64).saturating_mul(2);
    let cong_pts = match congestion {
        CongestionLevel::Low => 0,
        CongestionLevel::Medium => 150,
        CongestionLevel::High => 1_000,
    };
    let lat_pts = best_rpc_latency_ms / 10;
    let memo_pts = if matches!(chain, Chain::Ton) { 35 } else { 0 };
    fee_pts
        .saturating_add(eta_pts)
        .saturating_add(cong_pts)
        .saturating_add(lat_pts)
        .saturating_add(memo_pts)
}

/// Backward-compatible entry point using baseline fee estimates when no live `FeeStore` is passed.
pub fn rank_healthy_rails<S: std::hash::BuildHasher>(
    candidates: &[&'static RailSpec],
    oracle_store: &OracleStore,
    breakers: &HashMap<Chain, ChainCircuitBreaker, S>,
    now_unix: u64,
    max_oracle_age_secs: u64,
) -> Vec<RankedRail> {
    let empty_fees = FeeStore::new();
    rank_healthy_rails_with_fees(
        candidates,
        oracle_store,
        &empty_fees,
        breakers,
        now_unix,
        max_oracle_age_secs,
        MAX_FEE_SAMPLE_AGE_SECS,
    )
}

/// Filters out degraded chains (`< 2` healthy RPCs) and stale/missing oracle quotes, then ranks
/// healthy rails by real-time on-chain network fee, congestion, effective confirmation time, and
/// RPC latency. Marks the #1 lowest-cost non-congested rail **per asset** as `recommended = true`.
#[allow(clippy::too_many_arguments)]
pub fn rank_healthy_rails_with_fees<S: std::hash::BuildHasher>(
    candidates: &[&'static RailSpec],
    oracle_store: &OracleStore,
    fee_store: &FeeStore,
    breakers: &HashMap<Chain, ChainCircuitBreaker, S>,
    now_unix: u64,
    max_oracle_age_secs: u64,
    max_fee_age_secs: u64,
) -> Vec<RankedRail> {
    let oracle_snap = oracle_store.snapshot();
    let fee_snap = fee_store.snapshot();
    let mut healthy = Vec::new();
    for &spec in candidates {
        let Some(cb) = breakers.get(&spec.rail.chain) else {
            continue;
        };
        if cb.ensure_quorum_available(now_unix).is_err() {
            continue;
        }
        let eff_max_age = if spec.rail.asset.is_stablecoin() {
            max_oracle_age_secs.max(600)
        } else {
            max_oracle_age_secs
        };
        if oracle_store
            .get_fresh_price(spec.rail.asset, now_unix, eff_max_age)
            .is_err()
        {
            continue;
        }
        let latency = cb.best_healthy_latency_ms(now_unix).unwrap_or(500);
        let est = estimate_rail_fee(
            spec,
            &fee_snap,
            &oracle_snap,
            latency,
            now_unix,
            max_fee_age_secs,
        );
        let score = compute_rail_score(
            spec.rail.chain,
            est.fee_usd_micros,
            est.effective_eta_secs,
            est.congestion,
            latency,
        );
        healthy.push(RankedRail {
            spec,
            best_rpc_latency_ms: latency,
            effective_eta_secs: est.effective_eta_secs,
            estimated_fee_usd_micros: est.fee_usd_micros,
            estimated_fee_display: est.fee_display,
            congestion: est.congestion,
            fee_source: est.fee_source,
            score,
            recommended: false,
        });
    }

    healthy.sort_by_key(|r| {
        // Stablecoins first (0) before volatile coins (1), then lowest live cost+congestion+ETA score,
        // breaking ties by exact lowest real USD fee first, then fastest finality ETA and RPC latency!
        let asset_tier = u8::from(!r.spec.rail.asset.is_stablecoin());
        (
            asset_tier,
            r.score,
            r.estimated_fee_usd_micros,
            r.effective_eta_secs,
            r.best_rpc_latency_ms,
        )
    });

    // Recommend the #1 best non-congested rail independently for each asset group (e.g. best USDT, best USDC).
    let mut recommended_assets = std::collections::HashSet::new();
    for rail in &mut healthy {
        if rail.congestion != CongestionLevel::High
            && recommended_assets.insert(rail.spec.rail.asset)
        {
            rail.recommended = true;
        }
    }
    healthy
}

#[cfg(test)]
mod ranking_tests {
    use super::*;
    use crate::fees::{ChainFeeSample, FeeSnapshot};
    use crate::oracle::{OracleQuote, OracleSnapshot};
    use crate::quorum::ProviderEndpoint;
    use cryptopay_types::asset::ALLOWED_RAILS;

    fn test_breakers_and_oracle(now: u64) -> (OracleStore, HashMap<Chain, ChainCircuitBreaker>) {
        let oracle = OracleStore::new();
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
        oracle.update(OracleSnapshot {
            quotes,
            refreshed_at_unix: now,
        });

        let mut breakers = HashMap::new();
        for chain in [
            Chain::Bsc,
            Chain::Arbitrum,
            Chain::Base,
            Chain::Polygon,
            Chain::Tron,
            Chain::Ton,
            Chain::Ethereum,
        ] {
            let p1 = ProviderEndpoint::new_test_loopback("rpc1", "http://127.0.0.1:1");
            let p2 = ProviderEndpoint::new_test_loopback("rpc2", "http://127.0.0.1:2");
            let mut cb = ChainCircuitBreaker::new(chain, &[p1, p2], 3, 60);
            cb.record_success("rpc1");
            cb.record_success("rpc2");
            breakers.insert(chain, cb);
        }
        (oracle, breakers)
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn live_fee_ranker_picks_bep20_normally_and_switches_when_bsc_is_congested() {
        let now = 1_750_000_000;
        let (oracle, breakers) = test_breakers_and_oracle(now);
        let usdt_rails: Vec<_> = ALLOWED_RAILS
            .iter()
            .filter(|r| r.rail.asset == Asset::Usdt)
            .collect();

        // Scenario 1: Real quiet mainnet gas (BSC 0.05 Gwei, Arb 0.02 Gwei, Polygon 280 Gwei, TRON 100 sun)
        let fees = FeeStore::new();
        let mut snap = FeeSnapshot::default();
        snap.samples.insert(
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
        snap.samples.insert(
            Chain::Arbitrum,
            ChainFeeSample {
                chain: Chain::Arbitrum,
                gas_price_wei: Some(20_000_000),
                tron_energy_fee_sun: None,
                tron_tx_fee_sun: None,
                updated_at_unix: now,
                source: FeeSource::LiveRpc,
            },
        );
        snap.samples.insert(
            Chain::Polygon,
            ChainFeeSample {
                chain: Chain::Polygon,
                gas_price_wei: Some(280_000_000_000),
                tron_energy_fee_sun: None,
                tron_tx_fee_sun: None,
                updated_at_unix: now,
                source: FeeSource::LiveRpc,
            },
        );
        snap.samples.insert(
            Chain::Tron,
            ChainFeeSample {
                chain: Chain::Tron,
                gas_price_wei: None,
                tron_energy_fee_sun: Some(100),
                tron_tx_fee_sun: Some(1_000),
                updated_at_unix: now,
                source: FeeSource::LiveRpc,
            },
        );
        snap.samples.insert(
            Chain::Ton,
            ChainFeeSample {
                chain: Chain::Ton,
                gas_price_wei: None,
                tron_energy_fee_sun: None,
                tron_tx_fee_sun: None,
                updated_at_unix: now,
                source: FeeSource::LiveRpc,
            },
        );
        snap.samples.insert(
            Chain::Ethereum,
            ChainFeeSample {
                chain: Chain::Ethereum,
                gas_price_wei: Some(12_000_000_000),
                tron_energy_fee_sun: None,
                tron_tx_fee_sun: None,
                updated_at_unix: now,
                source: FeeSource::LiveRpc,
            },
        );
        fees.update(snap.clone());

        let ranked_quiet = rank_healthy_rails_with_fees(
            &usdt_rails,
            &oracle,
            &fees,
            &breakers,
            now,
            300,
            MAX_FEE_SAMPLE_AGE_SECS,
        );
        assert_eq!(
            ranked_quiet[0].spec.rail.chain,
            Chain::Bsc,
            "Quiet BSC (0.05 Gwei, <$0.01) must rank #1"
        );
        assert!(ranked_quiet[0].recommended);
        assert_eq!(ranked_quiet[0].estimated_fee_display, "<$0.01");
        assert_eq!(ranked_quiet[0].congestion, CongestionLevel::Low);

        // Scenario 2: BSC gets congested (120 Gwei -> $5.07 fee, High congestion, 10s ETA)!
        snap.samples.insert(
            Chain::Bsc,
            ChainFeeSample {
                chain: Chain::Bsc,
                gas_price_wei: Some(120_000_000_000),
                tron_energy_fee_sun: None,
                tron_tx_fee_sun: None,
                updated_at_unix: now,
                source: FeeSource::LiveRpc,
            },
        );
        fees.update(snap);

        let ranked_busy = rank_healthy_rails_with_fees(
            &usdt_rails,
            &oracle,
            &fees,
            &breakers,
            now,
            300,
            MAX_FEE_SAMPLE_AGE_SECS,
        );
        assert_eq!(
            ranked_busy[0].spec.rail.chain,
            Chain::Arbitrum,
            "When BSC spikes, Arbitrum must automatically become #1 recommended"
        );
        assert!(ranked_busy[0].recommended);
        let bsc_row = ranked_busy
            .iter()
            .find(|r| r.spec.rail.chain == Chain::Bsc)
            .unwrap();
        assert!(
            !bsc_row.recommended,
            "Congested BSC must NOT be recommended"
        );
        assert_eq!(bsc_row.congestion, CongestionLevel::High);
        assert_eq!(bsc_row.estimated_fee_display, "$5.07");
        assert_eq!(bsc_row.effective_eta_secs, 10);
    }
}

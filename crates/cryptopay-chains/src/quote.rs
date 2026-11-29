//! End-to-End Checkout Quote Builder & Smart Rail Ranking (bridges Phase 1 `cryptopay-types`
//! + Phase 2 `cryptopay-chains` for BOTH standalone `/l/{id}` checkout AND Accsell `IPaymentGateway`).

use std::collections::HashMap;

use cryptopay_types::{
    Asset, AtomicAmount, CanonicalAddress, Chain, DEFAULT_TOLERANCE_CENTS, PaymentRail, RailSpec,
    UsdCents, allocate_unique_slot, format_atomic, quantize_atomic_ceil, usd_cents_to_atomic,
    usd_cents_to_tolerance_atomic,
};
use serde::{Deserialize, Serialize};

use crate::error::ChainError;
use crate::evm::build_eip681_uri;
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
    let quoted_usd_cents = allocate_unique_slot(base_usd_cents, active_slot_cents, DEFAULT_TOLERANCE_CENTS)?;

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
            return Err(ChainError::OracleOutOfBounds("stablecoin depegged outside $0.95..$1.05"));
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

    let wallet_deep_link = match (rail.chain, rail.asset, deposit_address) {
        (c, a, CanonicalAddress::Evm(evm_addr)) if c.is_evm() => {
            Some(build_eip681_uri(c, a, evm_addr, expected_atomic)?)
        }
        (Chain::Ton, Asset::Ton, CanonicalAddress::Ton(ton_addr)) => {
            Some(build_ton_native_deep_link(ton_addr, expected_atomic, memo))
        }
        (Chain::Ton, Asset::Usdt, CanonicalAddress::Ton(ton_addr)) => {
            Some(build_ton_jetton_deep_link(ton_addr, expected_atomic, memo)?)
        }
        (Chain::Tron, _, CanonicalAddress::Tron(_)) => None,
        _ => return Err(ChainError::InvalidAbiData("deposit address family does not match selected chain")),
    };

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

/// Smart checkout rail recommendation entry sorted by speed, health, and fee efficiency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedRail {
    pub spec: &'static RailSpec,
    pub best_rpc_latency_ms: u64,
    pub recommended: bool,
}

/// Filters out degraded chains (`< 2` healthy RPCs) and assets with stale/missing oracle quotes,
/// then ranks healthy rails fastest-first so customers always see reliable low-fee options on top!
pub fn rank_healthy_rails<S: std::hash::BuildHasher>(
    candidates: &[&'static RailSpec],
    oracle_store: &OracleStore,
    breakers: &HashMap<Chain, ChainCircuitBreaker, S>,
    now_unix: u64,
    max_oracle_age_secs: u64,
) -> Vec<RankedRail> {
    let mut healthy = Vec::new();
    for &spec in candidates {
        let Some(cb) = breakers.get(&spec.rail.chain) else { continue };
        if cb.ensure_quorum_available(now_unix).is_err() {
            continue;
        }
        if oracle_store
            .get_fresh_price(spec.rail.asset, now_unix, max_oracle_age_secs)
            .is_err()
        {
            continue;
        }
        let latency = cb.best_healthy_latency_ms(now_unix).unwrap_or(500);
        healthy.push(RankedRail {
            spec,
            best_rpc_latency_ms: latency,
            recommended: false,
        });
    }

    healthy.sort_by_key(|r| {
        // Stablecoins first (0) before volatile coins (1), then fastest finality ETA, then lowest RPC latency!
        let asset_tier = u8::from(!r.spec.rail.asset.is_stablecoin());
        (asset_tier, r.spec.typical_eta_secs, r.best_rpc_latency_ms)
    });
    if let Some(first) = healthy.first_mut() {
        first.recommended = true;
    }
    healthy
}

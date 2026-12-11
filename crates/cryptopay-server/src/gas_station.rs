//! Pure-integer EVM, TRON (Stake 2.0 Energy + Burn fallback), and TON (`0.065 TON` + `mode=160`
//! rent-reclaiming destroy-sweep) Gas Station planner & live telemetry loader for Mode B Airlock.
//!
//! Strictly `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` (zero floats).

use cryptopay_types::Chain;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

use crate::auto_sweep::AutoSweepConfig;
use crate::error::ServerError;

/// Canonical EVM native transfer gas limit (`21_000` gas).
pub const EVM_NATIVE_TRANSFER_GAS_LIMIT: u64 = 21_000;
/// Minimum EVM ERC-20 `transfer(address,uint256)` gas limit (aligned with `cryptopay-signer`).
pub const MIN_EVM_ERC20_GAS_LIMIT: u64 = 25_000;
/// Default EVM ERC-20 `transfer(address,uint256)` gas limit (`65_000` gas).
pub const EVM_ERC20_TRANSFER_GAS_LIMIT: u64 = 65_000;
/// Default EVM gas top-up safety margin in basis points (`2_000` = `+20%` against baseFee spikes).
pub const DEFAULT_EVM_GAS_SAFETY_MARGIN_BPS: u32 = 2_000;

/// TRON unactivated Airlock account activation budget (`1.2 TRX` = `1_200_000 sun`).
pub const TRON_ACCOUNT_ACTIVATION_SUN: u64 = 1_200_000;
/// TRON TRC-20 USDT transfer Energy when Cold Vault already holds USDT (`65_000` energy).
pub const TRON_TRC20_ENERGY_EXISTING_RECIPIENT: u64 = 65_000;
/// TRON TRC-20 USDT transfer Energy when recipient USDT balance is zero (`131_000` energy).
pub const TRON_TRC20_ENERGY_EMPTY_RECIPIENT: u64 = 131_000;
/// Typical TRON burn price per Energy unit (`420 sun` = `0.00042 TRX/energy`).
pub const TRON_DEFAULT_SUN_PER_ENERGY: u64 = 420;

/// TON Wallet v4R2 subwallet deploy + Jetton transfer gas ceiling (`0.065 TON` = `65_000_000 nanotons`).
pub const TON_SUBWALLET_DEPLOY_AND_JETTON_GAS_NANOTONS: u64 = 65_000_000;
/// TON TVM send mode `3` (`1 + 2`, pay fees separately + ignore errors) required by `cryptopay-signer` for Jetton transfers.
pub const TON_SEND_MODE_JETTON_TRANSFER: u8 = 3;
/// TON TVM send mode `128 + 32 = 160` (carry all remaining balance + destroy empty subwallet to reclaim rent) for native TON sweeps.
pub const TON_SEND_MODE_DESTROY_SWEEP: u8 = 160;

/// Exact pure-integer EVM ERC-20 gas top-up plan (in wei).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmGasTopUpPlan {
    pub gas_limit: u64,
    pub max_fee_per_gas_wei: u128,
    pub required_wei: u128,
    pub topup_needed_wei: u128,
}

/// Exact pure-integer EVM native sweep plan (`sweep_amount_wei + gas_cost_wei == balance_wei`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmNativeSweepPlan {
    pub balance_wei: u128,
    pub gas_cost_wei: u128,
    pub sweep_amount_wei: u128,
}

/// TRON TRC-20 resource funding mode chosen by the Gas Station.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TronEnergyStrategy {
    /// Zero-burn Stake 2.0 `DelegateResourceContract` Energy delegation from the Gas Tank.
    Stake2DelegateResource,
    /// Fallback direct TRX Energy burn when staked Energy is temporarily exhausted.
    BurnTrxFallback,
}

/// Exact pure-integer TRON account activation & TRC-20 Energy plan (in sun / energy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TronGasPlan {
    pub activation_sun: u64,
    pub required_energy: u64,
    pub strategy: TronEnergyStrategy,
    pub delegate_energy: u64,
    pub burn_trx_sun: u64,
    pub total_trx_sun_needed: u64,
}

/// Exact pure-integer TON v4R2 Jetton/Native sweep & rent-reclaiming plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TonGasPlan {
    pub is_jetton: bool,
    pub topup_nanotons: u64,
    pub response_destination: String,
    pub send_mode: u8,
}

/// Computes exact EVM gas top-up needed (in wei) for an ERC-20 sweep with safety margin bps.
pub fn plan_evm_erc20_gas_topup(
    erc20_gas_limit: u64,
    max_fee_per_gas_wei: u128,
    safety_margin_bps: u32,
    current_native_wei: u128,
) -> Result<EvmGasTopUpPlan, ServerError> {
    if erc20_gas_limit < MIN_EVM_ERC20_GAS_LIMIT {
        return Err(ServerError::BadRequest(
            "ERC-20 gas limit below 25_000 minimum",
        ));
    }
    if max_fee_per_gas_wei == 0 {
        return Err(ServerError::BadRequest("max_fee_per_gas_wei must be > 0"));
    }
    let base_cost = u128::from(erc20_gas_limit)
        .checked_mul(max_fee_per_gas_wei)
        .ok_or(ServerError::Conflict("EVM gas cost overflow"))?;
    let factor = 10_000_u128
        .checked_add(u128::from(safety_margin_bps))
        .ok_or(ServerError::Conflict("EVM margin bps overflow"))?;
    let required_wei = base_cost
        .checked_mul(factor)
        .ok_or(ServerError::Conflict("EVM margined gas cost overflow"))?
        .div_ceil(10_000);
    let topup_needed_wei = required_wei.saturating_sub(current_native_wei);
    Ok(EvmGasTopUpPlan {
        gas_limit: erc20_gas_limit,
        max_fee_per_gas_wei,
        required_wei,
        topup_needed_wei,
    })
}

/// Computes an exact dust-free EVM native sweep (`sweep_amount_wei + gas_cost_wei == balance_wei`).
pub fn plan_evm_exact_native_sweep(
    balance_wei: u128,
    max_fee_per_gas_wei: u128,
) -> Result<EvmNativeSweepPlan, ServerError> {
    if max_fee_per_gas_wei == 0 {
        return Err(ServerError::BadRequest("max_fee_per_gas_wei must be > 0"));
    }
    let gas_cost_wei = u128::from(EVM_NATIVE_TRANSFER_GAS_LIMIT)
        .checked_mul(max_fee_per_gas_wei)
        .ok_or(ServerError::Conflict("EVM native gas cost overflow"))?;
    if balance_wei <= gas_cost_wei {
        return Err(ServerError::Conflict(
            "EVM native balance does not exceed 21_000 gas cost",
        ));
    }
    let sweep_amount_wei = balance_wei - gas_cost_wei;
    Ok(EvmNativeSweepPlan {
        balance_wei,
        gas_cost_wei,
        sweep_amount_wei,
    })
}

/// Plans TRON `1.2 TRX` activation + Stake 2.0 Energy delegation (or exact burn fallback).
pub fn plan_tron_trc20_sweep_resources(
    is_source_activated: bool,
    cold_vault_has_usdt: bool,
    tank_available_energy: u64,
    sun_per_energy: u64,
) -> TronGasPlan {
    let activation_sun = if is_source_activated {
        0
    } else {
        TRON_ACCOUNT_ACTIVATION_SUN
    };
    let required_energy = if cold_vault_has_usdt {
        TRON_TRC20_ENERGY_EXISTING_RECIPIENT
    } else {
        TRON_TRC20_ENERGY_EMPTY_RECIPIENT
    };

    if tank_available_energy >= required_energy {
        TronGasPlan {
            activation_sun,
            required_energy,
            strategy: TronEnergyStrategy::Stake2DelegateResource,
            delegate_energy: required_energy,
            burn_trx_sun: 0,
            total_trx_sun_needed: activation_sun,
        }
    } else {
        let burn_trx_sun = required_energy.saturating_mul(sun_per_energy.max(1));
        TronGasPlan {
            activation_sun,
            required_energy,
            strategy: TronEnergyStrategy::BurnTrxFallback,
            delegate_energy: 0,
            burn_trx_sun,
            total_trx_sun_needed: activation_sun.saturating_add(burn_trx_sun),
        }
    }
}

/// Plans TON Wallet v4R2 Jetton/Native sweep aligned with `cryptopay-signer` invariants:
/// - **Jetton transfer:** `0.065 TON` deploy+Jetton cap, bounded `send_mode = 3` (NEVER carry-all
///   `160`), and pinned `response_destination = gas_tank` for excess gas refund.
/// - **Native TON sweep:** `0` top-up, `send_mode = 160` (`128 + 32`) carry-all + destroy empty
///   subwallet to reclaim storage rent.
pub fn plan_ton_sweep(
    is_jetton: bool,
    current_ton_nanotons: u64,
    gas_tank_address: &str,
) -> Result<TonGasPlan, ServerError> {
    let resp = gas_tank_address.trim();
    if is_jetton && resp.is_empty() {
        return Err(ServerError::BadRequest(
            "TON Jetton sweep requires a non-empty response_destination",
        ));
    }
    let (topup_nanotons, send_mode) = if is_jetton {
        (
            TON_SUBWALLET_DEPLOY_AND_JETTON_GAS_NANOTONS.saturating_sub(current_ton_nanotons),
            TON_SEND_MODE_JETTON_TRANSFER,
        )
    } else {
        (0, TON_SEND_MODE_DESTROY_SWEEP)
    };
    Ok(TonGasPlan {
        is_jetton,
        topup_nanotons,
        response_destination: resp.to_owned(),
        send_mode,
    })
}

/// Formats an atomic balance string into a human-readable decimal with up to 4 fractional digits
/// using pure integer arithmetic (zero floats!).
pub fn format_native_gas_balance(chain: &str, atomic_str: &str) -> String {
    let (decimals, symbol) = match chain {
        "ethereum" | "arbitrum" | "base" => (18_u32, "ETH"),
        "bsc" => (18_u32, "BNB"),
        "polygon" => (18_u32, "POL"),
        "tron" => (6_u32, "TRX"),
        "ton" => (9_u32, "TON"),
        _ => (0_u32, "ATOMIC"),
    };
    let Ok(val) = atomic_str.trim().parse::<u128>() else {
        return format!("{atomic_str} {symbol}");
    };
    if decimals == 0 {
        return format!("{val} {symbol}");
    }
    let scale = 10_u128.pow(decimals);
    let whole = val / scale;
    let rem = val % scale;
    // Scale remainder down to 4 visible fractional digits via exact integer division.
    let frac4 = if decimals >= 4 {
        rem / 10_u128.pow(decimals - 4)
    } else {
        rem * 10_u128.pow(4 - decimals)
    };
    format!("{whole}.{frac4:04} {symbol}")
}

/// Single Gas Tank wallet status item returned by `GET /admin/api/gas-station`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasTankSnapshot {
    pub chain: String,
    pub address: String,
    pub balance_atomic: String,
    pub min_balance_atomic: String,
    pub balance_display: String,
    pub status: String,
}

/// Live `sweep_jobs` queue counters returned by `GET /admin/api/gas-station`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SweepQueueCounts {
    pub queued: i64,
    pub active: i64,
    pub confirmed: i64,
    pub aborted_quarantine: i64,
    pub cancelled_reorg: i64,
    pub failed: i64,
}

/// Full JSON snapshot returned by `GET /admin/api/gas-station` (matches `admin.html` contract).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasStationSnapshot {
    pub mode: &'static str,
    pub auto_sweep_enabled: bool,
    pub max_gas_bps: u32,
    pub soak_cooldown_secs: i64,
    pub daily_velocity_cap_usd_cents: i64,
    pub tanks: Vec<GasTankSnapshot>,
    pub queue_counts: SweepQueueCounts,
}

/// Loads live Gas Station tank telemetry & sweep queue counts from PostgreSQL 16.
pub async fn load_gas_station_snapshot(pool: &PgPool) -> Result<GasStationSnapshot, ServerError> {
    let cfg = AutoSweepConfig::from_env();
    let mode = if cfg.enabled {
        "mode_b_presweep_worker"
    } else {
        "mode_a_offline_manifest"
    };

    let tank_rows = sqlx::query(
        "SELECT chain, address, last_balance_atomic::text AS bal, \
                min_balance_atomic::text AS min_bal, status \
         FROM gas_tank_wallets \
         ORDER BY chain ASC",
    )
    .fetch_all(pool)
    .await?;

    let mut tanks = Vec::with_capacity(tank_rows.len());
    for r in tank_rows {
        let chain: String = r.get("chain");
        let bal: String = r.get("bal");
        let balance_display = format_native_gas_balance(&chain, &bal);
        tanks.push(GasTankSnapshot {
            chain,
            address: r.get("address"),
            balance_atomic: bal,
            min_balance_atomic: r.get("min_bal"),
            balance_display,
            status: r.get("status"),
        });
    }

    let count_rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT status, COUNT(*)::bigint FROM sweep_jobs GROUP BY status")
            .fetch_all(pool)
            .await?;
    let mut queue_counts = SweepQueueCounts::default();
    for (st, cnt) in count_rows {
        match st.as_str() {
            "queued" => queue_counts.queued = cnt,
            "prescreening" | "gas_funding" | "signing" | "broadcast" => {
                queue_counts.active += cnt;
            }
            "confirmed" => queue_counts.confirmed = cnt,
            "aborted_quarantine" => queue_counts.aborted_quarantine = cnt,
            "cancelled_reorg" => queue_counts.cancelled_reorg = cnt,
            "failed" => queue_counts.failed = cnt,
            _ => {}
        }
    }

    Ok(GasStationSnapshot {
        mode,
        auto_sweep_enabled: cfg.enabled,
        max_gas_bps: cfg.effective_max_gas_bps(),
        soak_cooldown_secs: cfg.effective_soak_secs(),
        daily_velocity_cap_usd_cents: cfg.daily_velocity_cap_usd_cents,
        tanks,
        queue_counts,
    })
}

/// Returns the default native gas unit symbol for a `Chain`.
pub const fn chain_gas_symbol(chain: Chain) -> &'static str {
    match chain {
        Chain::Ethereum | Chain::Arbitrum | Chain::Base => "ETH",
        Chain::Bsc => "BNB",
        Chain::Polygon => "POL",
        Chain::Tron => "TRX",
        Chain::Ton => "TON",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_evm_native_sweep_leaves_zero_wei_dust(
            max_fee in 1_u128..=500_000_000_000_u128,
            extra_wei in 1_u128..=10_000_000_000_000_000_000_u128,
        ) {
            let gas_cost = u128::from(EVM_NATIVE_TRANSFER_GAS_LIMIT) * max_fee;
            let balance = gas_cost + extra_wei;
            let plan = plan_evm_exact_native_sweep(balance, max_fee).unwrap();
            prop_assert_eq!(plan.gas_cost_wei, gas_cost);
            prop_assert_eq!(plan.sweep_amount_wei, extra_wei);
            prop_assert_eq!(plan.sweep_amount_wei + plan.gas_cost_wei, balance);
        }

        #[test]
        fn prop_evm_erc20_topup_always_covers_margined_requirement(
            gas_limit in MIN_EVM_ERC20_GAS_LIMIT..=200_000_u64,
            max_fee in 1_u128..=200_000_000_000_u128,
            margin_bps in 0_u32..=5_000_u32,
            current_wei in 0_u128..=50_000_000_000_000_000_u128,
        ) {
            let plan = plan_evm_erc20_gas_topup(gas_limit, max_fee, margin_bps, current_wei).unwrap();
            let base = u128::from(gas_limit) * max_fee;
            prop_assert!(plan.required_wei >= base);
            prop_assert!(current_wei.saturating_add(plan.topup_needed_wei) >= plan.required_wei);
        }

        #[test]
        fn prop_tron_prefers_zero_burn_stake2_when_energy_available(
            activated in any::<bool>(),
            has_usdt in any::<bool>(),
            energy in 0_u64..=300_000_u64,
            sun_per_energy in 100_u64..=1_000_u64,
        ) {
            let plan = plan_tron_trc20_sweep_resources(activated, has_usdt, energy, sun_per_energy);
            let expected_energy = if has_usdt {
                TRON_TRC20_ENERGY_EXISTING_RECIPIENT
            } else {
                TRON_TRC20_ENERGY_EMPTY_RECIPIENT
            };
            prop_assert_eq!(plan.required_energy, expected_energy);
            if energy >= expected_energy {
                prop_assert_eq!(plan.strategy, TronEnergyStrategy::Stake2DelegateResource);
                prop_assert_eq!(plan.burn_trx_sun, 0);
                prop_assert_eq!(plan.delegate_energy, expected_energy);
            } else {
                prop_assert_eq!(plan.strategy, TronEnergyStrategy::BurnTrxFallback);
                prop_assert_eq!(plan.delegate_energy, 0);
                prop_assert_eq!(plan.burn_trx_sun, expected_energy * sun_per_energy);
            }
        }

        #[test]
        fn prop_ton_sweep_matches_signer_mode_and_reclaims_rent(
            is_jetton in any::<bool>(),
            cur_nano in 0_u64..=200_000_000_u64,
        ) {
            let tank = "UQATdwiO4NnD_vg2wPKXVfwDubdw8j44SnVrDiYLjpff2I6L";
            let plan = plan_ton_sweep(is_jetton, cur_nano, tank).unwrap();
            prop_assert_eq!(plan.response_destination, tank);
            if is_jetton {
                prop_assert_eq!(plan.send_mode, TON_SEND_MODE_JETTON_TRANSFER);
                prop_assert!(cur_nano.saturating_add(plan.topup_nanotons) >= TON_SUBWALLET_DEPLOY_AND_JETTON_GAS_NANOTONS);
            } else {
                prop_assert_eq!(plan.send_mode, TON_SEND_MODE_DESTROY_SWEEP);
                prop_assert_eq!(plan.topup_nanotons, 0);
            }
        }
    }

    #[test]
    fn formats_native_gas_balances_without_floats() {
        assert_eq!(
            format_native_gas_balance("base", "15000000000000000"),
            "0.0150 ETH"
        );
        assert_eq!(format_native_gas_balance("tron", "12500000"), "12.5000 TRX");
        assert_eq!(format_native_gas_balance("ton", "65000000"), "0.0650 TON");
    }
}

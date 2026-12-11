//! Gateway-Managed Airlock Auto-Sweep Saga & Secondary Pre-Sweep KYT Gate (Mode B opt-in).
//!
//! Security & operational invariants:
//! 1. **Mode A remains default:** `CRYPTOPAY_AUTO_SWEEP_ENABLED` defaults to `false`, preserving
//!    100% air-gapped offline signed sweep manifests (`GET /admin/api/sweep-manifest`).
//! 2. **Zero hot keys in `cryptopay-server`:** Signing is delegated strictly over loopback to the
//!    isolated `cryptopay-signer` daemon, which independently verifies `wallets.toml.sig`.
//! 3. **Pre-Sweep Gate:** Every clean invoice must satisfy:
//!    - Mandatory post-finality soak cooldown (`>= 15m` hard floor, `soak_until <= NOW()`)
//!    - Pure-integer EV gas ratio gate (`gas_usd_micros * 10_000 <= value_usd_micros * effective_max_gas_bps`, hard ceiling `<= 500 bps` = 5.00%)
//!    - Per-chain rolling 24-hour USD velocity cap computed on the **carried sweep amount** (including overpayments)
//!    - **Secondary KYT/OFAC re-screen** right before signing (`evaluate_deposit_risk`):
//!      - `Red`/`Orange` late hit atomically quarantines & burns the invoice, appends `audit_log`,
//!        and aborts the sweep job (`aborted_quarantine`) while preserving any concurrent `reorged_hold`
//!      - `Yellow` verdict holds the job for manual review instead of auto-signing
//!      - Only strictly `Green` (`verdict.band.is_clean_for_sweep()`) advances to `signing`
//! 4. **Crash-safe PG16 Saga:** `FOR UPDATE SKIP LOCKED` claims with expiring microsecond lease
//!    fencing tokens, `pg_advisory_xact_lock` per-sender idempotent nonce allocation, write-ahead
//!    `sweep_attempts` intent persistence BEFORE calling `cryptopay-signer`, idempotent `+15%`
//!    integer RBF replacement intents (only marking prior broadcasts `replaced_rbf` upon confirmed
//!    replacement broadcast), and atomic reorg cancellation.

use std::sync::atomic::{AtomicI64, Ordering};

use cryptopay_chains::{MAX_FEE_SAMPLE_AGE_SECS, estimate_rail_fee, verify_block_still_canonical};
use cryptopay_types::{Asset, Chain, PaymentRail};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use time::OffsetDateTime;

use crate::error::ServerError;
use crate::repo;
use crate::risk_gate::evaluate_deposit_risk;
use crate::state::AppState;

/// Default and minimum hard floor for post-finality soak cooldown before auto-sweep (15 minutes).
pub const DEFAULT_SOAK_COOLDOWN_SECS: i64 = 900;
/// Hard minimum soak cooldown enforced in both env loading and `enqueue_clean_sweep_job`.
pub const MIN_SOAK_COOLDOWN_SECS: i64 = DEFAULT_SOAK_COOLDOWN_SECS;
/// Default and hard upper cap on gas-to-value drag in basis points (`500` = `5.00%`).
pub const DEFAULT_MAX_GAS_BPS: u32 = 500;
/// Hard upper bound on gas-to-value drag (`500 bps` = `5.00%`).
pub const MAX_GAS_BPS_HARD_CAP: u32 = DEFAULT_MAX_GAS_BPS;
/// Expiring claim lease for `prescreening` workers before another worker may reclaim (5 minutes).
pub const PRESCREEN_LEASE_SECS: i64 = 300;
/// Default RBF fee bump increment in basis points (`1_500` = `+15.00%`).
pub const DEFAULT_RBF_BUMP_BPS: u32 = 1_500;
/// Default maximum RBF fee bumps before halting a stuck broadcast.
pub const DEFAULT_MAX_RBF_BUMPS: i16 = 5;
/// Default per-chain 24h auto-sweep velocity cap (`$50,000.00` = `5_000_000` cents).
pub const DEFAULT_DAILY_VELOCITY_CAP_USD_CENTS: i64 = 5_000_000;

/// Supported rails scanned by the Mode B opt-in background worker loop.
pub const AUTO_SWEEP_CHAINS: [Chain; 7] = [
    Chain::Tron,
    Chain::Ton,
    Chain::Bsc,
    Chain::Arbitrum,
    Chain::Base,
    Chain::Polygon,
    Chain::Ethereum,
];

/// Runtime configuration for opt-in Mode B Airlock Auto-Sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoSweepConfig {
    /// Opt-in flag (`CRYPTOPAY_AUTO_SWEEP_ENABLED`). `false` = Mode A offline manifest only.
    pub enabled: bool,
    /// Optional loopback URL for isolated `cryptopay-signer` (`CRYPTOPAY_SIGNER_URL`).
    pub signer_base_url: Option<String>,
    /// Mandatory post-finality soak cooldown in seconds (`>= 900s` enforced on enqueue).
    pub soak_cooldown_secs: i64,
    /// Hard upper bound on gas-to-value drag in basis points (`<= 500` = 5.00% enforced on enqueue).
    pub max_gas_bps: u32,
    /// Maximum number of `+15%` RBF fee bumps per sweep job (`1..=10`).
    pub max_rbf_bumps: i16,
    /// Per-chain rolling 24-hour USD velocity cap in integer cents.
    pub daily_velocity_cap_usd_cents: i64,
}

impl Default for AutoSweepConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            signer_base_url: None,
            soak_cooldown_secs: DEFAULT_SOAK_COOLDOWN_SECS,
            max_gas_bps: DEFAULT_MAX_GAS_BPS,
            max_rbf_bumps: DEFAULT_MAX_RBF_BUMPS,
            daily_velocity_cap_usd_cents: DEFAULT_DAILY_VELOCITY_CAP_USD_CENTS,
        }
    }
}

impl AutoSweepConfig {
    /// Loads opt-in Mode B configuration from environment variables with hard safety clamping.
    pub fn from_env() -> Self {
        let enabled = std::env::var("CRYPTOPAY_AUTO_SWEEP_ENABLED")
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        let signer_base_url = std::env::var("CRYPTOPAY_SIGNER_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty());
        let soak_cooldown_secs = std::env::var("CRYPTOPAY_AUTO_SWEEP_SOAK_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .map_or(DEFAULT_SOAK_COOLDOWN_SECS, |v| {
                v.clamp(MIN_SOAK_COOLDOWN_SECS, 86_400)
            });
        let max_gas_bps = std::env::var("CRYPTOPAY_AUTO_SWEEP_MAX_GAS_BPS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .map_or(DEFAULT_MAX_GAS_BPS, |v| v.clamp(10, MAX_GAS_BPS_HARD_CAP));
        let max_rbf_bumps = std::env::var("CRYPTOPAY_AUTO_SWEEP_MAX_RBF_BUMPS")
            .ok()
            .and_then(|v| v.trim().parse::<i16>().ok())
            .map_or(DEFAULT_MAX_RBF_BUMPS, |v| v.clamp(1, 10));
        let daily_velocity_cap_usd_cents = std::env::var("CRYPTOPAY_AUTO_SWEEP_DAILY_CAP_CENTS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .map_or(DEFAULT_DAILY_VELOCITY_CAP_USD_CENTS, |v| {
                v.clamp(10_000, 1_000_000_000)
            });

        Self {
            enabled,
            signer_base_url,
            soak_cooldown_secs,
            max_gas_bps,
            max_rbf_bumps,
            daily_velocity_cap_usd_cents,
        }
    }

    /// Returns the effective soak cooldown clamped to `[MIN_SOAK_COOLDOWN_SECS, 86_400]`.
    #[must_use]
    pub fn effective_soak_secs(&self) -> i64 {
        self.soak_cooldown_secs
            .clamp(MIN_SOAK_COOLDOWN_SECS, 86_400)
    }

    /// Returns the effective gas-to-value cap clamped to `[1, MAX_GAS_BPS_HARD_CAP]`.
    #[must_use]
    pub fn effective_max_gas_bps(&self) -> u32 {
        self.max_gas_bps.clamp(1, MAX_GAS_BPS_HARD_CAP)
    }
}

/// Persisted `sweep_jobs` row returned by `FOR UPDATE SKIP LOCKED` claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepJobRow {
    pub id: i64,
    pub invoice_id: String,
    pub chain: String,
    pub asset: String,
    pub source_address: String,
    pub destination_address: String,
    pub derivation_index: Option<i32>,
    pub amount_atomic: String,
    pub estimated_gas_atomic: String,
    pub gas_bps: i32,
    pub status: String,
    pub sender_nonce: Option<i64>,
    pub tx_hash: Option<String>,
    pub rbf_bumps: i16,
    /// Microsecond-precision fencing lease token (`next_retry_at::text`) preventing stale
    /// workers from completing a claim that was reclaimed after lease expiration.
    pub claim_lease_token: String,
    /// Whether an operator explicitly approved a Yellow (30..=59, non-hard-veto) manual override.
    pub manual_override_approved: bool,
}

/// Result of attempting to enqueue a clean Airlock invoice into `sweep_jobs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueSweepOutcome {
    /// Job inserted for this invoice.
    Queued { job_id: i64, gas_bps: u32 },
    /// Already queued previously (`ON CONFLICT DO NOTHING`).
    AlreadyQueued,
    /// Deferred because estimated gas exceeds `effective_max_gas_bps` (`<= 500 bps` EV floor).
    DeferredHighGas { gas_bps: u32, max_gas_bps: u32 },
    /// Deferred because the chain's rolling 24h auto-sweep velocity cap would be exceeded.
    DeferredVelocityCap {
        rolling_24h_usd_cents: i64,
        cap_usd_cents: i64,
    },
}

/// Result of running the secondary KYT/OFAC pre-sweep gate right before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreSweepGateDecision {
    /// Secondary screening returned strictly `Green` for every current transfer; job advanced to `signing`.
    ApprovedForSigning { job_id: i64 },
    /// Secondary screening returned `Yellow` (step-up); job held for manual review without burning.
    DeferredManualReview {
        job_id: i64,
        score: u8,
        reasons: Vec<String>,
    },
    /// Late Green deposit increased the sweep amount beyond the chain's rolling 24h USD velocity cap;
    /// job returned to `queued` with retry backoff instead of approving an over-cap sweep.
    DeferredVelocityCap {
        job_id: i64,
        rolling_24h_usd_cents: i64,
        cap_usd_cents: i64,
    },
    /// Late `Orange`/`Red` sanctions/freeze/KYT taint hit detected during soak; invoice quarantined & sweep aborted!
    AbortedQuarantine {
        job_id: i64,
        score: u8,
        reasons: Vec<String>,
    },
    /// Claim expired, was reclaimed by another worker, or the invoice/transfers changed (e.g. reorg hold).
    StaleOrCancelled { job_id: i64, current_status: String },
}

/// Crash-safe write-ahead attempt intent persisted BEFORE calling `cryptopay-signer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepAttemptIntent {
    pub attempt_id: i64,
    pub sweep_job_id: i64,
    pub attempt_no: i16,
    pub nonce: i64,
    pub max_fee_per_gas: u128,
}

/// Computes exact ceiling gas-to-value ratio in basis points (`0..=10_000`), zero floats.
/// Rounds UP (`ceil(gas * 10_000 / value)`) so gas drag is never under-reported.
pub fn compute_gas_ratio_bps(gas_usd_micros: u128, value_usd_micros: u128) -> u32 {
    if value_usd_micros == 0 {
        return 10_000;
    }
    let Some(num) = gas_usd_micros.checked_mul(10_000) else {
        return 10_000;
    };
    let bps = num.div_ceil(value_usd_micros).min(10_000);
    u32::try_from(bps).unwrap_or(10_000)
}

/// Pure-integer EV gas gate: returns `true` iff `gas_usd_micros / value_usd_micros <= max_gas_bps / 10_000`.
pub fn passes_ev_gas_gate(gas_usd_micros: u128, value_usd_micros: u128, max_gas_bps: u32) -> bool {
    if value_usd_micros == 0 {
        return false;
    }
    let Some(lhs) = gas_usd_micros.checked_mul(10_000) else {
        return false;
    };
    let rhs = value_usd_micros.saturating_mul(u128::from(max_gas_bps));
    lhs <= rhs
}

/// Pure-integer RBF fee bump: `ceil(prev_fee * (10_000 + bump_bps) / 10_000)`, guaranteed `>= prev_fee + 1`.
pub fn compute_rbf_bumped_fee(prev_fee: u128, bump_bps: u32) -> u128 {
    let factor = 10_000_u128.saturating_add(u128::from(bump_bps));
    let bumped = prev_fee
        .checked_mul(factor)
        .map_or(u128::MAX, |n| n.div_ceil(10_000));
    bumped.max(prev_fee.saturating_add(1))
}

/// Pure-integer ceiling scaling of carried USD cents for overpaid deposits:
/// `max(quoted_usd_cents, ceil(received_atomic * quoted_usd_cents / expected_atomic))`.
pub fn compute_carried_usd_cents(
    received_atomic: u128,
    expected_atomic: u128,
    quoted_usd_cents: i64,
    value_usd_micros: u128,
) -> i64 {
    let base_cents = quoted_usd_cents.max(0);
    let caller_cents = i64::try_from(value_usd_micros.div_ceil(10_000)).unwrap_or(i64::MAX);
    let scaled_cents = if expected_atomic > 0 && base_cents > 0 {
        let q_u128 = u128::try_from(base_cents).unwrap_or(0);
        received_atomic.checked_mul(q_u128).map_or(i64::MAX, |num| {
            i64::try_from(num.div_ceil(expected_atomic)).unwrap_or(i64::MAX)
        })
    } else {
        base_cents
    };
    base_cents.max(caller_cents).max(scaled_cents)
}

/// Enqueues a clean, settled Airlock invoice into `sweep_jobs` after enforcing:
/// 1. Hard safety bounds (`soak >= 900s`, `max_gas_bps <= 500 bps`) even for manually constructed configs
/// 2. Pure-integer EV gas ratio gate
/// 3. Per-chain rolling 24h USD velocity cap computed on carried sweep amounts (including overpayments)
/// 4. DB-level `trg_forbid_quarantined_sweep_job` (`FOR SHARE` zero-taint + source/rail binding)
#[allow(clippy::too_many_arguments)]
pub async fn enqueue_clean_sweep_job(
    pool: &PgPool,
    invoice_id: &str,
    destination_address: &str,
    estimated_gas_atomic: u128,
    gas_usd_micros: u128,
    value_usd_micros: u128,
    cfg: &AutoSweepConfig,
) -> Result<EnqueueSweepOutcome, ServerError> {
    let effective_max_gas_bps = cfg.effective_max_gas_bps();
    let effective_soak_secs = cfg.effective_soak_secs();
    let gas_bps = compute_gas_ratio_bps(gas_usd_micros, value_usd_micros);
    if !passes_ev_gas_gate(gas_usd_micros, value_usd_micros, effective_max_gas_bps) {
        return Ok(EnqueueSweepOutcome::DeferredHighGas {
            gas_bps,
            max_gas_bps: effective_max_gas_bps,
        });
    }

    let mut tx = pool.begin().await?;
    // Lock target invoice + family + shared canonical (chain, deposit_address) peers in
    // deterministic ascending `id` order BEFORE touching `sweep_jobs`.
    lock_invoice_family_and_shared_addr_share_tx(&mut tx, invoice_id, false).await?;
    let inv_row = sqlx::query(
        "SELECT chain, asset, deposit_address, hd_derivation_index, \
                received_atomic::text AS recv, expected_atomic::text AS exp, quoted_usd_cents \
         FROM invoices WHERE id = $1 FOR SHARE",
    )
    .bind(invoice_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServerError::NotFound)?;

    let chain: String = inv_row
        .get::<Option<String>, _>("chain")
        .ok_or(ServerError::Conflict("invoice has no chain"))?;
    let asset: String = inv_row
        .get::<Option<String>, _>("asset")
        .ok_or(ServerError::Conflict("invoice has no asset"))?;
    let source_address: String = inv_row
        .get::<Option<String>, _>("deposit_address")
        .ok_or(ServerError::Conflict("invoice has no deposit_address"))?;
    let derivation_index: Option<i32> = inv_row.get("hd_derivation_index");
    let amount_atomic: String = inv_row.get("recv");
    let expected_atomic_s: Option<String> = inv_row.get("exp");
    let invoice_usd_cents: i64 = inv_row.get("quoted_usd_cents");

    let recv_u128 = amount_atomic.parse::<u128>().unwrap_or(0);
    let exp_u128 = expected_atomic_s
        .as_deref()
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(0);
    let carried_usd_cents =
        compute_carried_usd_cents(recv_u128, exp_u128, invoice_usd_cents, value_usd_micros);

    // Rolling 24h per-chain USD velocity cap on ACTUAL carried sweep values (locks chain namespace).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('sweep_vel:' || $1, 0))")
        .bind(&chain)
        .execute(&mut *tx)
        .await?;
    let rolling_24h = rolling_24h_velocity_usd_cents_tx(&mut tx, &chain, None).await?;
    if rolling_24h.saturating_add(carried_usd_cents) > cfg.daily_velocity_cap_usd_cents {
        tx.rollback().await?;
        return Ok(EnqueueSweepOutcome::DeferredVelocityCap {
            rolling_24h_usd_cents: rolling_24h,
            cap_usd_cents: cfg.daily_velocity_cap_usd_cents,
        });
    }

    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, derivation_index, \
             amount_atomic, estimated_gas_atomic, gas_bps, status, soak_until, reserved_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7::numeric, $8::numeric, $9, 'queued', \
                 NOW() + ($10::bigint * INTERVAL '1 second'), clock_timestamp()) \
         ON CONFLICT (invoice_id) DO NOTHING \
         RETURNING id",
    )
    .bind(invoice_id)
    .bind(&chain)
    .bind(&asset)
    .bind(&source_address)
    .bind(destination_address)
    .bind(derivation_index)
    .bind(&amount_atomic)
    .bind(estimated_gas_atomic.to_string())
    .bind(i32::try_from(gas_bps).unwrap_or(10_000))
    .bind(effective_soak_secs)
    .fetch_optional(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(match inserted {
        Some(job_id) => EnqueueSweepOutcome::Queued { job_id, gas_bps },
        None => EnqueueSweepOutcome::AlreadyQueued,
    })
}

/// Atomically claims the next soaked, runnable `sweep_jobs` row for `chain` using
/// invoice-first lock ordering (`invoices` `FOR SHARE SKIP LOCKED`, then `sweep_jobs`
/// `FOR UPDATE SKIP LOCKED`) to match `run_secondary_kyt_presweep_gate` and `mark_invoice_reorged_tx`
/// without deadlock cycles, issuing an expiring `PRESCREEN_LEASE_SECS` ownership lease.
///
/// Any candidate whose locked invoice is no longer sweepable (`swept_to_cold`, quarantined/burned,
/// reorged, `pending_screening`, or elevated `risk_score >= 30` without a valid Yellow manual
/// override) is cleanly transitioned to its terminal/held state inside the transaction and skipped
/// so one invalidated row NEVER blocks the chain's queue.
///
/// Reclaims both:
/// - `queued` jobs whose `soak_until <= NOW()` and `next_retry_at <= NOW()`
/// - abandoned `prescreening` jobs whose prior worker crashed and whose lease (`next_retry_at <= NOW()`) expired
static CLAIM_SCAN_CURSORS: [AtomicI64; 7] = [
    AtomicI64::new(0),
    AtomicI64::new(0),
    AtomicI64::new(0),
    AtomicI64::new(0),
    AtomicI64::new(0),
    AtomicI64::new(0),
    AtomicI64::new(0),
];

fn chain_cursor_slot(chain: Chain) -> usize {
    match chain {
        Chain::Tron => 0,
        Chain::Ton => 1,
        Chain::Bsc => 2,
        Chain::Arbitrum => 3,
        Chain::Base => 4,
        Chain::Polygon => 5,
        Chain::Ethereum => 6,
    }
}

#[allow(clippy::too_many_lines)]
pub async fn claim_next_runnable_sweep_job(
    pool: &PgPool,
    chain: Chain,
) -> Result<Option<SweepJobRow>, ServerError> {
    const MAX_SCAN_PAGES: usize = 16;
    const PAGE_SIZE: usize = 64;

    let slot = chain_cursor_slot(chain);
    let initial_cursor = CLAIM_SCAN_CURSORS[slot].load(Ordering::Relaxed).max(0);
    let mut after_id = initial_cursor;
    let mut wrapped = false;

    for _batch in 0..MAX_SCAN_PAGES {
        // Snapshot candidate (job_id, invoice_id) pairs without taking row locks yet so we can
        // strictly acquire `invoices` BEFORE `sweep_jobs` in the claiming transaction.
        let candidates: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, invoice_id \
             FROM sweep_jobs \
             WHERE chain = $1 \
               AND id > $2 \
               AND ( \
                   (status = 'queued' AND soak_until <= NOW() AND next_retry_at <= NOW()) \
                   OR (status = 'prescreening' AND next_retry_at <= NOW()) \
               ) \
             ORDER BY id ASC \
             LIMIT 64",
        )
        .bind(chain.as_str())
        .bind(after_id)
        .fetch_all(pool)
        .await?;

        if candidates.is_empty() {
            CLAIM_SCAN_CURSORS[slot].store(0, Ordering::Relaxed);
            if after_id > 0 && !wrapped {
                after_id = 0;
                wrapped = true;
                continue;
            }
            return Ok(None);
        }

        let page_full = candidates.len() >= PAGE_SIZE;
        let last_scanned_id = candidates.last().map_or(after_id, |(id, _)| *id);

        for (cand_job_id, cand_invoice_id) in candidates {
            let mut tx = pool.begin().await?;
            // Keep invoice-group lock acquisition non-blocking all the way through the
            // `forbid_quarantined_sweep_job()` trigger so newly committed pool peers can never
            // stall or deadlock a claim transaction.
            sqlx::query("SET LOCAL cryptopay.sweep_claim_nowait = 'on'")
                .execute(&mut *tx)
                .await?;
            // 1. Try to lock invoice + family + shared canonical (chain, deposit_address) peers
            //    FIRST in deterministic ascending `id` order (`FOR SHARE NOWAIT`) BEFORE locking
            //    `sweep_jobs`. If any row in the group is held by an active settlement/quarantine,
            //    roll back immediately and skip to the next ready candidate instead of blocking!
            if !try_lock_invoice_family_and_shared_addr_share_nowait_tx(&mut tx, &cand_invoice_id)
                .await?
            {
                tx.rollback().await?;
                continue;
            }
            let locked_inv = match sqlx::query(
                "SELECT status, airlock_mode, airlock_status, risk_score, \
                        parent_invoice_id, chain, deposit_address \
                 FROM invoices WHERE id = $1 FOR SHARE NOWAIT",
            )
            .bind(&cand_invoice_id)
            .fetch_optional(&mut *tx)
            .await
            {
                Ok(row) => row,
                Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("55P03") => {
                    tx.rollback().await?;
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            let Some(inv_row) = locked_inv else {
                tx.rollback().await?;
                continue;
            };

            // 2. Lock & revalidate sweep_job SECOND (`FOR UPDATE SKIP LOCKED`) while holding the invoice lock.
            let maybe_row = sqlx::query(
                "SELECT id, invoice_id, chain, asset, source_address, destination_address, \
                        derivation_index, amount_atomic::text AS amount_atomic, \
                        estimated_gas_atomic::text AS estimated_gas_atomic, gas_bps, status, \
                        sender_nonce, tx_hash, rbf_bumps, manual_override_approved, \
                        manual_override_by, manual_override_note \
                 FROM sweep_jobs \
                 WHERE id = $1 \
                   AND chain = $2 \
                   AND ( \
                       (status = 'queued' AND soak_until <= NOW() AND next_retry_at <= NOW()) \
                       OR (status = 'prescreening' AND next_retry_at <= NOW()) \
                   ) \
                 FOR UPDATE SKIP LOCKED",
            )
            .bind(cand_job_id)
            .bind(chain.as_str())
            .fetch_optional(&mut *tx)
            .await?;

            let Some(r) = maybe_row else {
                tx.rollback().await?;
                continue;
            };

            let job_id: i64 = r.get("id");
            let inv_status: String = inv_row.get("status");
            let inv_airlock_mode: String = inv_row.get("airlock_mode");
            let inv_airlock: String = inv_row.get("airlock_status");
            let inv_risk_score: Option<i16> = inv_row.get("risk_score");
            let inv_parent_id: Option<String> = inv_row.get("parent_invoice_id");
            let inv_chain: Option<String> = inv_row.get("chain");
            let inv_deposit_address: Option<String> = inv_row.get("deposit_address");
            let manual_override_approved: bool = r.get("manual_override_approved");
            let manual_override_by: Option<String> = r.get("manual_override_by");
            let manual_override_note: Option<String> = r.get("manual_override_note");

            // 3. Retire invalidated rows cleanly before attempting `prescreening` so one stale/held
            //    invoice never triggers a DB exception that blocks the rest of the chain queue.
            if inv_status == "quarantined_aml_hold" || inv_airlock == "quarantined_burned" {
                sqlx::query(
                    "UPDATE sweep_jobs \
                     SET status = 'aborted_quarantine', \
                         last_error = COALESCE(last_error, 'invoice_quarantined_before_claim'), \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(job_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }
            if inv_status == "reorged_hold" {
                sqlx::query(
                    "UPDATE sweep_jobs \
                     SET status = 'cancelled_reorg', \
                         last_error = COALESCE(last_error, 'invoice_reorged_before_claim'), \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(job_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }
            if inv_airlock == "swept_to_cold" {
                sqlx::query(
                    "UPDATE sweep_jobs \
                     SET status = 'failed', \
                         last_error = 'already_swept_mode_a', \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(job_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }
            if inv_airlock_mode == "static_pool"
                || !matches!(inv_status.as_str(), "confirmed" | "overpaid")
            {
                sqlx::query(
                    "UPDATE sweep_jobs \
                     SET status = 'failed', \
                         last_error = $2, \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(job_id)
                .bind(format!(
                    "invoice_not_sweepable:{inv_status}/{inv_airlock}/{inv_airlock_mode}"
                ))
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }
            if let Some(high_score) = inv_risk_score.filter(|&s| s >= 60) {
                sqlx::query(
                    "UPDATE sweep_jobs \
                     SET status = 'aborted_quarantine', \
                         last_error = $2, \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(job_id)
                .bind(format!(
                    "persisted_high_risk_before_claim:score={high_score}"
                ))
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }

            let has_valid_yellow_override = manual_override_approved
                && manual_override_by
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                && manual_override_note
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                && inv_airlock == "clean_ready_to_sweep"
                && inv_risk_score.is_some_and(|s| (30..=59).contains(&s));

            if !has_valid_yellow_override {
                if inv_airlock == "pending_screening" || inv_risk_score.is_some_and(|s| s >= 30) {
                    sqlx::query(
                        "UPDATE sweep_jobs \
                         SET status = 'failed', \
                             last_error = 'yellow_manual_review_hold:persisted_score', \
                             updated_at = NOW() \
                         WHERE id = $1",
                    )
                    .bind(job_id)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    continue;
                }
                if inv_airlock != "clean_ready_to_sweep" {
                    sqlx::query(
                        "UPDATE sweep_jobs \
                         SET status = 'failed', \
                             last_error = $2, \
                             updated_at = NOW() \
                         WHERE id = $1",
                    )
                    .bind(job_id)
                    .bind(format!("invoice_not_clean_before_claim:{inv_airlock}"))
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    continue;
                }
            }

            // 3b. Enforce deposit-backed family hard-veto AND tainted parent/child/shared-address
            //     checks for ALL candidates (both Green and Yellow override) so a single poisoned
            //     row retires cleanly and NEVER stalls the chain's queue!
            if invoice_family_has_hard_veto_tx(&mut tx, &cand_invoice_id).await? {
                sqlx::query(
                    "UPDATE sweep_jobs \
                     SET status = 'aborted_quarantine', \
                         last_error = 'hard_veto_before_claim', \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(job_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }
            let (has_tainted_quarantine, has_tainted_reorg) =
                invoice_tainted_family_or_shared_addr_tx(
                    &mut tx,
                    &cand_invoice_id,
                    inv_parent_id.as_deref(),
                    inv_chain.as_deref(),
                    inv_deposit_address.as_deref(),
                )
                .await?;
            if has_tainted_quarantine {
                sqlx::query(
                    "UPDATE sweep_jobs \
                     SET status = 'aborted_quarantine', \
                         last_error = 'tainted_family_or_address_before_claim', \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(job_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }
            if has_tainted_reorg {
                sqlx::query(
                    "UPDATE sweep_jobs \
                     SET status = 'cancelled_reorg', \
                         last_error = 'reorged_family_or_address_before_claim', \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(job_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                continue;
            }

            sqlx::query("SAVEPOINT pre_claim").execute(&mut *tx).await?;
            let claim_res = sqlx::query_scalar::<_, String>(
                "UPDATE sweep_jobs \
                 SET status = 'prescreening', \
                     next_retry_at = clock_timestamp() + ($2::bigint * INTERVAL '1 second'), \
                     updated_at = NOW() \
                 WHERE id = $1 \
                 RETURNING next_retry_at::text",
            )
            .bind(job_id)
            .bind(PRESCREEN_LEASE_SECS)
            .fetch_one(&mut *tx)
            .await;
            let claim_lease_token = match claim_res {
                Ok(token) => {
                    sqlx::query("RELEASE SAVEPOINT pre_claim")
                        .execute(&mut *tx)
                        .await?;
                    token
                }
                Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("55P03") => {
                    tx.rollback().await?;
                    continue;
                }
                Err(sqlx::Error::Database(db_err))
                    if db_err.message().contains("sweep_jobs zero-taint violation")
                        || db_err.message().contains("binding violation") =>
                {
                    let next_status = if db_err.message().contains("zero-taint violation") {
                        "aborted_quarantine"
                    } else {
                        "failed"
                    };
                    let err_msg = format!("claim_trigger_rejected:{}", db_err.message());
                    sqlx::query("ROLLBACK TO SAVEPOINT pre_claim")
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query(
                        "UPDATE sweep_jobs \
                         SET status = $2, \
                             last_error = $3, \
                             updated_at = NOW() \
                         WHERE id = $1",
                    )
                    .bind(job_id)
                    .bind(next_status)
                    .bind(&err_msg)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            tx.commit().await?;
            CLAIM_SCAN_CURSORS[slot].store(0, Ordering::Relaxed);

            return Ok(Some(SweepJobRow {
                id: job_id,
                invoice_id: r.get("invoice_id"),
                chain: r.get("chain"),
                asset: r.get("asset"),
                source_address: r.get("source_address"),
                destination_address: r.get("destination_address"),
                derivation_index: r.get("derivation_index"),
                amount_atomic: r.get("amount_atomic"),
                estimated_gas_atomic: r.get("estimated_gas_atomic"),
                gas_bps: r.get("gas_bps"),
                status: "prescreening".to_owned(),
                sender_nonce: r.get("sender_nonce"),
                tx_hash: r.get("tx_hash"),
                rbf_bumps: r.get("rbf_bumps"),
                claim_lease_token,
                manual_override_approved,
            }));
        }

        if page_full {
            after_id = last_scanned_id;
        } else if initial_cursor > 0 && !wrapped {
            after_id = 0;
            wrapped = true;
        } else {
            CLAIM_SCAN_CURSORS[slot].store(0, Ordering::Relaxed);
            return Ok(None);
        }
    }

    // Scan budget exhausted on busy/retired pages: carry cursor into the next tick so a busy
    // prefix can never starve higher-ID unlocked jobs.
    CLAIM_SCAN_CURSORS[slot].store(after_id, Ordering::Relaxed);
    Ok(None)
}

/// Runs the mandatory **Secondary KYT/OFAC Pre-Sweep Re-Screen** right before signing,
/// using [`AutoSweepConfig::from_env`] for the late-Green rolling 24h velocity cap check.
pub async fn run_secondary_kyt_presweep_gate(
    state: &AppState,
    job: &SweepJobRow,
) -> Result<PreSweepGateDecision, ServerError> {
    let cfg = AutoSweepConfig::from_env();
    run_secondary_kyt_presweep_gate_with_config(state, job, &cfg).await
}

type PresweepTransferRow = (i64, String, Option<String>, String, String, i64, String);

/// Runs the mandatory **Secondary KYT/OFAC Pre-Sweep Re-Screen** right before signing with an
/// explicit [`AutoSweepConfig`].
///
/// Guarantees:
/// - Revalidates the worker's fencing lease token (`claim_lease_token`), the invoice state,
///   and that all screened transfers remain non-reorged inside the write transaction before
///   applying any state transition (preserving any concurrent `reorged_hold` / `cancelled_reorg`!).
/// - `Red`/`Orange`: atomically marks the invoice `quarantined_aml_hold` + `quarantined_burned`,
///   records `risk_assessments`, appends an immutable `audit_log` entry, and sets `aborted_quarantine`.
/// - `Yellow`: records `risk_assessments` + `audit_log` and defers the sweep job for manual review
///   instead of approving signing or burning the invoice.
/// - `Green` (`is_clean_for_sweep()` for ALL current transfers): verifies any late-Green amount
///   increase against the chain's rolling 24h velocity cap under `pg_advisory_xact_lock`, and
///   advances `prescreening` -> `signing` only if the fenced `UPDATE` affects exactly 1 row.
#[allow(clippy::too_many_lines)]
pub async fn run_secondary_kyt_presweep_gate_with_config(
    state: &AppState,
    job: &SweepJobRow,
    cfg: &AutoSweepConfig,
) -> Result<PreSweepGateDecision, ServerError> {
    let inv = repo::get_invoice_by_id(&state.pool, &job.invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let chain = parse_chain(&job.chain)?;
    let asset = parse_asset(&job.asset)?;

    // Fetch ALL non-reorged incoming transfers on this parent invoice AND any Delta Top-Up children
    // contributing to its sweep balance, so a tainted top-up sender can NEVER slip through!
    let senders: Vec<PresweepTransferRow> = sqlx::query_as(
        "SELECT ct.id, ct.invoice_id, ct.from_address, ct.tx_hash, ct.amount_atomic::text, ct.block_number, ct.block_hash \
         FROM chain_txs ct \
         JOIN invoices ci ON ci.id = ct.invoice_id \
         WHERE (ci.id = $1 OR ci.parent_invoice_id = $1) \
           AND ct.reorged = FALSE \
         ORDER BY ct.id ASC",
    )
    .bind(&job.invoice_id)
    .fetch_all(&state.pool)
    .await?;

    let screened_tx_ids: Vec<i64> = senders.iter().map(|(id, _, _, _, _, _, _)| *id).collect();
    let mut worst_quarantine: Option<(cryptopay_risk::RiskVerdict, Vec<String>, Option<String>)> =
        None;
    let mut worst_review: Option<(cryptopay_risk::RiskVerdict, Vec<String>, Option<String>)> = None;

    for (_tx_id, _transfer_inv_id, from_opt, tx_hash, amt_s, _blk_num, _blk_hash) in &senders {
        let amt_u128 = amt_s.parse::<u128>().ok();
        let (verdict, sources) = evaluate_deposit_risk(
            state,
            Some(&inv),
            chain,
            asset,
            from_opt.as_deref(),
            Some(tx_hash.as_str()),
            None,
            amt_u128,
        )
        .await?;
        if verdict.band.requires_quarantine() {
            let replace = worst_quarantine
                .as_ref()
                .is_none_or(|(prev, _, _)| verdict.score > prev.score);
            if replace {
                worst_quarantine = Some((verdict, sources, from_opt.clone()));
            }
        } else if !verdict.band.is_clean_for_sweep() {
            let replace = worst_review
                .as_ref()
                .is_none_or(|(prev, _, _)| verdict.score > prev.score);
            if replace {
                worst_review = Some((verdict, sources, from_opt.clone()));
            }
        }
    }

    // Post-soak on-chain canonicality revalidation when live RPC providers are configured for this chain.
    // Prevents signing an invoice whose block was orphaned after the 15-minute reorg-monitor window closed!
    let allow_override_canonicality = job.manual_override_approved
        && inv.risk_score.is_some_and(|s| (30..=59).contains(&s))
        && worst_review
            .as_ref()
            .is_none_or(|(v, _, _)| !v.hard_veto && v.score < 60);
    if worst_quarantine.is_none()
        && ((worst_review.is_none() && inv.risk_score.is_none_or(|s| s < 30))
            || allow_override_canonicality)
        && let Some(rpc_pool) = state.rpc_pools.get(&chain)
        && !rpc_pool.providers.is_empty()
    {
        for (tx_id, transfer_invoice_id, _from_opt, _tx_hash, amt_s, blk_num, blk_hash) in &senders
        {
            if *blk_num <= 0 || blk_hash.trim().is_empty() {
                continue;
            }
            let Ok(block_u64) = u64::try_from(*blk_num) else {
                continue;
            };
            match verify_block_still_canonical(
                &state.http_client,
                &rpc_pool.providers,
                chain,
                block_u64,
                blk_hash,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => {
                    let target = repo::ReorgWatchTarget {
                        invoice_id: transfer_invoice_id.clone(),
                        chain_tx_id: *tx_id,
                        chain: job.chain.clone(),
                        asset: job.asset.clone(),
                        block_number: *blk_num,
                        block_hash: blk_hash.clone(),
                        amount_atomic: amt_s.clone(),
                    };
                    repo::mark_invoice_reorged_tx(&state.pool, &state.keys, &target).await?;
                    return Ok(PreSweepGateDecision::StaleOrCancelled {
                        job_id: job.id,
                        current_status: "reorged_post_soak".to_owned(),
                    });
                }
                Err(_) => {
                    return Ok(PreSweepGateDecision::StaleOrCancelled {
                        job_id: job.id,
                        current_status: "canonicality_unconfirmed_deferred".to_owned(),
                    });
                }
            }
        }
    }

    let mut tx = state.pool.begin().await?;

    // 1. Lock `invoices` (target + family + shared canonical deposit_address peers) FIRST in
    //    deterministic ascending `id` order BEFORE locking `sweep_jobs`, preventing deadlocks
    //    and shared-address quarantine races!
    lock_invoice_family_and_shared_addr_share_tx(&mut tx, &job.invoice_id, true).await?;
    let inv_lock = sqlx::query(
        "SELECT status, airlock_status, risk_score, \
                parent_invoice_id, chain, deposit_address, \
                received_atomic::text AS received_atomic, \
                expected_atomic::text AS expected_atomic, \
                quoted_usd_cents \
         FROM invoices WHERE id = $1 FOR UPDATE",
    )
    .bind(&job.invoice_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServerError::NotFound)?;
    let inv_status: String = inv_lock.get("status");
    let inv_airlock: String = inv_lock.get("airlock_status");
    let inv_risk_score: Option<i16> = inv_lock.get("risk_score");
    let inv_parent_id: Option<String> = inv_lock.get("parent_invoice_id");
    let inv_chain: Option<String> = inv_lock.get("chain");
    let inv_deposit_address: Option<String> = inv_lock.get("deposit_address");
    let inv_received_atomic: String = inv_lock.get("received_atomic");
    let inv_expected_atomic: Option<String> = inv_lock.get("expected_atomic");
    let inv_quoted_usd_cents: i64 = inv_lock.get("quoted_usd_cents");

    // If Mode A offline sweep already swept this invoice, transition the sweep_job out of
    // `prescreening` (fenced on active lease) so workers never reclaim and loop on it forever!
    if inv_airlock == "swept_to_cold" {
        let _ = sqlx::query(
            "UPDATE sweep_jobs \
             SET status = 'failed', \
                 last_error = 'already_swept_mode_a', \
                 updated_at = NOW() \
             WHERE id = $1 \
               AND status = 'prescreening' \
               AND next_retry_at::text = $2 \
               AND next_retry_at > clock_timestamp()",
        )
        .bind(job.id)
        .bind(&job.claim_lease_token)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(PreSweepGateDecision::StaleOrCancelled {
            job_id: job.id,
            current_status: "already_swept_mode_a".to_owned(),
        });
    }

    let persisted_yellow_hold = inv_risk_score.is_some_and(|s| s >= 30);
    if !matches!(inv_status.as_str(), "confirmed" | "overpaid")
        || (inv_airlock != "clean_ready_to_sweep"
            && !(inv_airlock == "pending_screening"
                && persisted_yellow_hold
                && worst_quarantine.is_none()))
    {
        tx.rollback().await?;
        return Ok(PreSweepGateDecision::StaleOrCancelled {
            job_id: job.id,
            current_status: format!("invoice:{inv_status}/{inv_airlock}"),
        });
    }

    // 2. Lock `sweep_jobs` SECOND and verify BOTH fencing token equality AND active non-expired lease!
    let job_lock = sqlx::query(
        "SELECT status, next_retry_at::text AS lease, (next_retry_at > clock_timestamp()) AS lease_active, \
                amount_atomic::text AS amount_atomic, \
                manual_override_approved, manual_override_by, manual_override_note \
         FROM sweep_jobs WHERE id = $1 FOR UPDATE",
    )
    .bind(job.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServerError::NotFound)?;
    let current_job_status: String = job_lock.get("status");
    let current_lease: String = job_lock.get("lease");
    let lease_active: bool = job_lock.get("lease_active");
    let current_job_amount_s: String = job_lock.get("amount_atomic");
    let manual_override_approved: bool = job_lock.get("manual_override_approved");
    let manual_override_by: Option<String> = job_lock.get("manual_override_by");
    let manual_override_note: Option<String> = job_lock.get("manual_override_note");
    if current_job_status != "prescreening"
        || current_lease != job.claim_lease_token
        || !lease_active
    {
        tx.rollback().await?;
        return Ok(PreSweepGateDecision::StaleOrCancelled {
            job_id: job.id,
            current_status: if !lease_active && current_job_status == "prescreening" {
                "lease_expired".to_owned()
            } else {
                current_job_status
            },
        });
    }

    // 3. Require the COMPLETE active non-reorged transfer set (parent + Delta Top-Up children)
    //    to match `screened_tx_ids` exactly (catches mid-screening reorgs & new top-up transfers!).
    let current_active_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT ct.id \
         FROM chain_txs ct \
         JOIN invoices ci ON ci.id = ct.invoice_id \
         WHERE (ci.id = $1 OR ci.parent_invoice_id = $1) \
           AND ct.reorged = FALSE \
         ORDER BY ct.id ASC",
    )
    .bind(&job.invoice_id)
    .fetch_all(&mut *tx)
    .await?;
    if current_active_ids.is_empty() || current_active_ids != screened_tx_ids {
        tx.rollback().await?;
        return Ok(PreSweepGateDecision::StaleOrCancelled {
            job_id: job.id,
            current_status: "transfer_set_changed_during_prescreen".to_owned(),
        });
    }

    // 4. Orange/Red quarantine verdict -> burn Airlock child, persist risk + audit_log + webhook, abort sweep.
    if let Some((verdict, sources, sender_opt)) = worst_quarantine {
        sqlx::query(
            "UPDATE invoices \
             SET status = 'quarantined_aml_hold', \
                 airlock_status = 'quarantined_burned', \
                 risk_score = GREATEST(COALESCE(risk_score, 0), $2), \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(&job.invoice_id)
        .bind(i16::from(verdict.score))
        .execute(&mut *tx)
        .await?;

        crate::repo_v54::insert_risk_assessment_tx(
            &mut tx,
            Some(&job.invoice_id),
            "post_deposit",
            chain,
            sender_opt.as_deref(),
            &verdict,
            &sources,
        )
        .await?;

        if let Some(target_url) = &state.keys.webhook_target_url {
            repo::enqueue_generic_webhook_tx(
                &mut tx,
                &job.invoice_id,
                "invoice.quarantined_aml",
                target_url,
                json!({
                    "invoice_id": &job.invoice_id,
                    "external_order_id": &inv.external_order_id,
                    "status": "quarantined_aml_hold",
                    "airlock_status": "quarantined_burned",
                    "chain": &job.chain,
                    "asset": &job.asset,
                    "sweep_job_id": job.id,
                    "risk_score": verdict.score,
                    "risk_band": verdict.band.as_str(),
                    "reasons": &verdict.reasons,
                }),
            )
            .await?;
        }

        repo::append_audit_log_tx(
            &mut tx,
            "auto_sweep_kyt_gate",
            "airlock.presweep_quarantine_burn",
            &job.invoice_id,
            &json!({
                "sweep_job_id": job.id,
                "score": verdict.score,
                "band": verdict.band.as_str(),
                "reasons": &verdict.reasons,
                "sources": &sources,
            }),
        )
        .await?;

        sqlx::query(
            "UPDATE sweep_jobs \
             SET status = 'aborted_quarantine', \
                 last_error = $2, \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(job.id)
        .bind(format!(
            "secondary_kyt_presweep_quarantine:score={}",
            verdict.score
        ))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        return Ok(PreSweepGateDecision::AbortedQuarantine {
            job_id: job.id,
            score: verdict.score,
            reasons: verdict.reasons,
        });
    }

    let has_hard_veto = invoice_family_has_hard_veto_tx(&mut tx, &job.invoice_id).await?;
    let yellow_override_honored = manual_override_approved
        && manual_override_by
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && manual_override_note
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && !has_hard_veto
        && inv_airlock == "clean_ready_to_sweep"
        && inv_risk_score.is_some_and(|s| (30..=59).contains(&s));

    // 4b. Persisted Orange/Red (`>= 60`) or `hard_veto` -> NEVER honor manual override; quarantine & abort!
    if inv_risk_score.is_some_and(|s| s >= 60) || has_hard_veto {
        let score_u8 = u8::try_from(inv_risk_score.unwrap_or(60).clamp(0, 100)).unwrap_or(100);
        let reasons = vec![if has_hard_veto {
            "persisted_hard_veto_assessment".to_owned()
        } else {
            format!("persisted_high_risk_score={score_u8}")
        }];
        sqlx::query(
            "UPDATE invoices \
             SET status = 'quarantined_aml_hold', \
                 airlock_status = 'quarantined_burned', \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(&job.invoice_id)
        .execute(&mut *tx)
        .await?;

        repo::append_audit_log_tx(
            &mut tx,
            "auto_sweep_kyt_gate",
            "airlock.presweep_quarantine_burn",
            &job.invoice_id,
            &json!({
                "sweep_job_id": job.id,
                "score": score_u8,
                "has_hard_veto": has_hard_veto,
                "reasons": &reasons,
            }),
        )
        .await?;

        sqlx::query(
            "UPDATE sweep_jobs \
             SET status = 'aborted_quarantine', \
                 last_error = $2, \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(job.id)
        .bind(format!(
            "secondary_kyt_presweep_quarantine:score={score_u8}"
        ))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        return Ok(PreSweepGateDecision::AbortedQuarantine {
            job_id: job.id,
            score: score_u8,
            reasons,
        });
    }

    // 5. Yellow verdict -> hold out of automatic sweep queue (`failed` with `yellow_manual_review_hold:`
    //    marker) until an operator explicitly resolves via `release_manual_review_sweep_job`, keeping
    //    Yellow strictly separate from permanent Airlock burn (`quarantined_burned`).
    //    When a valid audited Yellow manual override is already approved and the re-screen remains
    //    non-hard-veto Yellow (`30..=59`), record the assessment and honor the override.
    if let Some((verdict, sources, sender_opt)) = worst_review {
        crate::repo_v54::insert_risk_assessment_tx(
            &mut tx,
            Some(&job.invoice_id),
            "post_deposit",
            chain,
            sender_opt.as_deref(),
            &verdict,
            &sources,
        )
        .await?;

        if yellow_override_honored && !verdict.hard_veto && (30..=59).contains(&verdict.score) {
            sqlx::query(
                "UPDATE invoices \
                 SET risk_score = GREATEST(COALESCE(risk_score, 0), $2), \
                     updated_at = NOW() \
                 WHERE id = $1",
            )
            .bind(&job.invoice_id)
            .bind(i16::from(verdict.score))
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "UPDATE invoices \
                 SET risk_score = GREATEST(COALESCE(risk_score, 0), $2), \
                     airlock_status = CASE \
                         WHEN airlock_status = 'clean_ready_to_sweep' THEN 'pending_screening' \
                         ELSE airlock_status \
                     END, \
                     updated_at = NOW() \
                 WHERE id = $1",
            )
            .bind(&job.invoice_id)
            .bind(i16::from(verdict.score))
            .execute(&mut *tx)
            .await?;

            repo::append_audit_log_tx(
                &mut tx,
                "auto_sweep_kyt_gate",
                "airlock.presweep_yellow_review_hold",
                &job.invoice_id,
                &json!({
                    "sweep_job_id": job.id,
                    "score": verdict.score,
                    "band": verdict.band.as_str(),
                    "reasons": &verdict.reasons,
                    "sources": &sources,
                }),
            )
            .await?;

            let hold_res = sqlx::query(
                "UPDATE sweep_jobs \
                 SET status = 'failed', \
                     last_error = $2, \
                     updated_at = NOW() \
                 WHERE id = $1 AND status = 'prescreening' AND next_retry_at::text = $3 AND next_retry_at > clock_timestamp()",
            )
            .bind(job.id)
            .bind(format!("yellow_manual_review_hold:score={}", verdict.score))
            .bind(&job.claim_lease_token)
            .execute(&mut *tx)
            .await?;
            if hold_res.rows_affected() != 1 {
                tx.rollback().await?;
                return Ok(PreSweepGateDecision::StaleOrCancelled {
                    job_id: job.id,
                    current_status: "fenced_update_missed".to_owned(),
                });
            }

            tx.commit().await?;
            return Ok(PreSweepGateDecision::DeferredManualReview {
                job_id: job.id,
                score: verdict.score,
                reasons: verdict.reasons,
            });
        }
    }

    // 5b. Persisted invoice risk_score >= 30 -> hold out of automatic sweep queue even if re-screen
    //     returned Green, unless an audited Yellow (`30..=59`, non-hard-veto) manual override is approved.
    if !yellow_override_honored && let Some(persisted_score) = inv_risk_score.filter(|&s| s >= 30) {
        let score_u8 = u8::try_from(persisted_score.clamp(0, 100)).unwrap_or(100);
        let reasons = vec![format!("persisted_invoice_risk_score={persisted_score}")];
        repo::append_audit_log_tx(
            &mut tx,
            "auto_sweep_kyt_gate",
            "airlock.presweep_yellow_review_hold",
            &job.invoice_id,
            &json!({
                "sweep_job_id": job.id,
                "score": score_u8,
                "band": "yellow",
                "reasons": &reasons,
            }),
        )
        .await?;

        let hold_res = sqlx::query(
            "UPDATE sweep_jobs \
             SET status = 'failed', \
                 last_error = $2, \
                 updated_at = NOW() \
             WHERE id = $1 AND status = 'prescreening' AND next_retry_at::text = $3 AND next_retry_at > clock_timestamp()",
        )
        .bind(job.id)
        .bind(format!("yellow_manual_review_hold:score={score_u8}"))
        .bind(&job.claim_lease_token)
        .execute(&mut *tx)
        .await?;
        if hold_res.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(PreSweepGateDecision::StaleOrCancelled {
                job_id: job.id,
                current_status: "fenced_update_missed".to_owned(),
            });
        }

        tx.commit().await?;
        return Ok(PreSweepGateDecision::DeferredManualReview {
            job_id: job.id,
            score: score_u8,
            reasons,
        });
    }

    // 5c. Shared-address / parent-child taint check under held ordered invoice locks so any peer
    //     quarantine or reorg cleanly retires this job instead of failing inside step 6.
    let (has_tainted_quarantine, has_tainted_reorg) = invoice_tainted_family_or_shared_addr_tx(
        &mut tx,
        &job.invoice_id,
        inv_parent_id.as_deref(),
        inv_chain.as_deref(),
        inv_deposit_address.as_deref(),
    )
    .await?;
    if has_tainted_quarantine || has_tainted_reorg {
        let (next_status, reason_str) = if has_tainted_quarantine {
            (
                "aborted_quarantine",
                "tainted_family_or_address_before_sign",
            )
        } else {
            ("cancelled_reorg", "reorged_family_or_address_before_sign")
        };
        let retire_res = sqlx::query(
            "UPDATE sweep_jobs \
             SET status = $2, \
                 last_error = $3, \
                 updated_at = NOW() \
             WHERE id = $1 \
               AND status = 'prescreening' \
               AND next_retry_at::text = $4 \
               AND next_retry_at > clock_timestamp()",
        )
        .bind(job.id)
        .bind(next_status)
        .bind(reason_str)
        .bind(&job.claim_lease_token)
        .execute(&mut *tx)
        .await?;
        if retire_res.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(PreSweepGateDecision::StaleOrCancelled {
                job_id: job.id,
                current_status: "fenced_update_missed".to_owned(),
            });
        }
        tx.commit().await?;
        // Report related/peer taint retirement accurately without misreporting that this clean
        // invoice itself was burned (reserve `AbortedQuarantine` for the invoice-burning branch).
        return Ok(PreSweepGateDecision::StaleOrCancelled {
            job_id: job.id,
            current_status: format!("{next_status}:{reason_str}"),
        });
    }

    // 6. Strictly Green (or validly overridden Yellow) across all transfers -> advance to `signing`
    //    (fenced + active lease + rows_affected == 1), reconciling `amount_atomic` with `invoices.received_atomic`
    //    so any late Green deposit is swept in full rather than stranded on the Airlock address.
    //    If a late Green deposit increased `amount_atomic`, verify the new carried USD amount against
    //    the chain's rolling 24h velocity cap under the exact same advisory lock used by enqueue!
    let current_job_amount = current_job_amount_s.parse::<u128>().unwrap_or(0);
    let inv_received_u128 = inv_received_atomic.parse::<u128>().unwrap_or(0);
    let reconciled_amount = current_job_amount.max(inv_received_u128);
    let amount_increased = reconciled_amount > current_job_amount;

    if amount_increased {
        let exp_u128 = inv_expected_atomic
            .as_deref()
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or(0);
        let new_carried_cents =
            compute_carried_usd_cents(reconciled_amount, exp_u128, inv_quoted_usd_cents, 0);
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('sweep_vel:' || $1, 0))")
            .bind(&job.chain)
            .execute(&mut *tx)
            .await?;
        let rolling_24h_other =
            rolling_24h_velocity_usd_cents_tx(&mut tx, &job.chain, Some(job.id)).await?;
        if rolling_24h_other.saturating_add(new_carried_cents) > cfg.daily_velocity_cap_usd_cents {
            let defer_res = sqlx::query(
                "UPDATE sweep_jobs \
                 SET status = 'queued', \
                     next_retry_at = clock_timestamp() + INTERVAL '5 minutes', \
                     last_error = 'deferred_velocity_cap_late_green', \
                     updated_at = NOW() \
                 WHERE id = $1 \
                   AND status = 'prescreening' \
                   AND next_retry_at::text = $2 \
                   AND next_retry_at > clock_timestamp()",
            )
            .bind(job.id)
            .bind(&job.claim_lease_token)
            .execute(&mut *tx)
            .await?;
            if defer_res.rows_affected() != 1 {
                tx.rollback().await?;
                return Ok(PreSweepGateDecision::StaleOrCancelled {
                    job_id: job.id,
                    current_status: "fenced_update_missed".to_owned(),
                });
            }
            tx.commit().await?;
            return Ok(PreSweepGateDecision::DeferredVelocityCap {
                job_id: job.id,
                rolling_24h_usd_cents: rolling_24h_other,
                cap_usd_cents: cfg.daily_velocity_cap_usd_cents,
            });
        }
    }

    sqlx::query("SAVEPOINT pre_sign").execute(&mut *tx).await?;
    let sign_res = sqlx::query(
        "UPDATE sweep_jobs \
         SET status = 'signing', \
             amount_atomic = GREATEST(amount_atomic, $3::numeric), \
             reserved_at = CASE WHEN $4 THEN clock_timestamp() ELSE reserved_at END, \
             last_error = NULL, \
             updated_at = NOW() \
         WHERE id = $1 \
           AND status = 'prescreening' \
           AND next_retry_at::text = $2 \
           AND next_retry_at > clock_timestamp()",
    )
    .bind(job.id)
    .bind(&job.claim_lease_token)
    .bind(&inv_received_atomic)
    .bind(amount_increased)
    .execute(&mut *tx)
    .await;
    let res = match sign_res {
        Ok(r) => {
            sqlx::query("RELEASE SAVEPOINT pre_sign")
                .execute(&mut *tx)
                .await?;
            r
        }
        Err(sqlx::Error::Database(db_err))
            if db_err.code().as_deref() == Some("P0001")
                && (db_err.message().contains("sweep_jobs zero-taint violation")
                    || db_err.message().contains("binding violation")) =>
        {
            let err_msg = format!("presign_trigger_rejected:{}", db_err.message());
            let is_zero_taint = db_err.message().contains("zero-taint violation");
            sqlx::query("ROLLBACK TO SAVEPOINT pre_sign")
                .execute(&mut *tx)
                .await?;
            let (taint_q, taint_r) = if is_zero_taint {
                invoice_tainted_family_or_shared_addr_tx(
                    &mut tx,
                    &job.invoice_id,
                    inv_parent_id.as_deref(),
                    inv_chain.as_deref(),
                    inv_deposit_address.as_deref(),
                )
                .await?
            } else {
                (false, false)
            };
            let next_status = if !is_zero_taint {
                "failed"
            } else if !taint_q && taint_r {
                "cancelled_reorg"
            } else {
                "aborted_quarantine"
            };
            sqlx::query(
                "UPDATE sweep_jobs \
                 SET status = $2, \
                     last_error = $3, \
                     updated_at = NOW() \
                 WHERE id = $1 \
                   AND status = 'prescreening' \
                   AND next_retry_at::text = $4",
            )
            .bind(job.id)
            .bind(next_status)
            .bind(&err_msg)
            .bind(&job.claim_lease_token)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(PreSweepGateDecision::StaleOrCancelled {
                job_id: job.id,
                current_status: format!("{next_status}:{err_msg}"),
            });
        }
        Err(err) => return Err(err.into()),
    };
    if res.rows_affected() != 1 {
        tx.rollback().await?;
        return Ok(PreSweepGateDecision::StaleOrCancelled {
            job_id: job.id,
            current_status: "fenced_update_missed".to_owned(),
        });
    }
    tx.commit().await?;

    Ok(PreSweepGateDecision::ApprovedForSigning { job_id: job.id })
}

/// Operator resolution helper for a Yellow manual-review held sweep job (`yellow_manual_review_hold:*`):
/// verifies the invoice is non-hard-veto Yellow (`30..=59`), re-acquires the chain's rolling 24h
/// carried-USD velocity reservation under the same advisory lock as enqueue, transitions
/// `invoices.airlock_status` from `pending_screening` to `clean_ready_to_sweep` (without lowering
/// `risk_score`), sets `sweep_jobs.manual_override_approved = TRUE` with operator & note, appends
/// an immutable `audit_log` entry, and requeues the job only if capacity is available.
#[allow(clippy::too_many_lines)]
pub async fn release_manual_review_sweep_job(
    pool: &PgPool,
    sweep_job_id: i64,
    operator: &str,
    note: &str,
    cfg: &AutoSweepConfig,
) -> Result<(), ServerError> {
    let operator_trimmed = operator.trim();
    if operator_trimmed.is_empty() {
        return Err(ServerError::BadRequest("operator identity is required"));
    }
    let note_trimmed = note.trim();
    if note_trimmed.len() < 3 {
        return Err(ServerError::BadRequest(
            "operator audit note must be at least 3 characters",
        ));
    }
    // Peek `invoice_id` outside row locks so we strictly lock `invoices` BEFORE `sweep_jobs`
    // inside the transaction (matching `trg_abort_sweep_jobs_on_invoice_hold` lock order).
    let inv_id_hint: String = sqlx::query_scalar("SELECT invoice_id FROM sweep_jobs WHERE id = $1")
        .bind(sweep_job_id)
        .fetch_optional(pool)
        .await?
        .ok_or(ServerError::Conflict(
            "sweep_job is not in yellow_manual_review_hold state",
        ))?;

    let mut tx = pool.begin().await?;
    // Lock target invoice + family + shared canonical deposit_address peers in deterministic
    // ascending `id` order BEFORE locking `sweep_jobs` (preventing deadlocks and shared-address races).
    lock_invoice_family_and_shared_addr_share_tx(&mut tx, &inv_id_hint, true).await?;
    let inv_info = sqlx::query(
        "SELECT status, airlock_mode, airlock_status, risk_score, \
                expected_atomic::text AS exp, quoted_usd_cents \
         FROM invoices WHERE id = $1 FOR UPDATE",
    )
    .bind(&inv_id_hint)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServerError::NotFound)?;

    let job_info = sqlx::query(
        "SELECT invoice_id, chain, amount_atomic::text AS amt \
         FROM sweep_jobs \
         WHERE id = $1 \
           AND invoice_id = $2 \
           AND status = 'failed' \
           AND last_error LIKE 'yellow_manual_review_hold:%' \
         FOR UPDATE",
    )
    .bind(sweep_job_id)
    .bind(&inv_id_hint)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServerError::Conflict(
        "sweep_job is not in yellow_manual_review_hold state",
    ))?;

    let invoice_id: String = job_info.get("invoice_id");
    let chain: String = job_info.get("chain");
    let inv_status: String = inv_info.get("status");
    let inv_airlock_mode: String = inv_info.get("airlock_mode");
    let inv_airlock: String = inv_info.get("airlock_status");
    let inv_risk_score: Option<i16> = inv_info.get("risk_score");

    if !matches!(inv_status.as_str(), "confirmed" | "overpaid") {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "invoice is not in settled state for manual review release",
        ));
    }
    if inv_airlock_mode == "static_pool" {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "static_pool invoice cannot be released to auto-sweep",
        ));
    }
    if !matches!(
        inv_airlock.as_str(),
        "pending_screening" | "clean_ready_to_sweep"
    ) {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "invoice airlock_status cannot be released for sweep",
        ));
    }
    let risk_score = inv_risk_score.unwrap_or(0);
    if !(30..=59).contains(&risk_score) {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "manual review release is only permitted for Yellow risk_score (30..=59)",
        ));
    }
    if invoice_family_has_hard_veto_tx(&mut tx, &invoice_id).await? {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "hard_veto invoice cannot be released for sweep",
        ));
    }

    let amt_u128: u128 = job_info.get::<String, _>("amt").parse().unwrap_or(0);
    let exp_u128: u128 = inv_info
        .get::<Option<String>, _>("exp")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let quoted_cents: i64 = inv_info.get("quoted_usd_cents");
    let carried_cents = compute_carried_usd_cents(amt_u128, exp_u128, quoted_cents, 0);

    // Re-check per-chain rolling 24h velocity cap under the exact same advisory lock as enqueue!
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('sweep_vel:' || $1, 0))")
        .bind(&chain)
        .execute(&mut *tx)
        .await?;
    let rolling_24h = rolling_24h_velocity_usd_cents_tx(&mut tx, &chain, None).await?;
    if rolling_24h.saturating_add(carried_cents) > cfg.daily_velocity_cap_usd_cents {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "rolling 24h chain velocity cap exceeded; yellow review release deferred",
        ));
    }

    if inv_airlock == "pending_screening" {
        sqlx::query(
            "UPDATE invoices \
             SET airlock_status = 'clean_ready_to_sweep', \
                 updated_at = NOW() \
             WHERE id = $1 AND airlock_status = 'pending_screening'",
        )
        .bind(&invoice_id)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "UPDATE sweep_jobs \
         SET status = 'queued', \
             last_error = NULL, \
             next_retry_at = NOW(), \
             reserved_at = clock_timestamp(), \
             manual_override_approved = TRUE, \
             manual_override_by = $2, \
             manual_override_note = $3, \
             updated_at = NOW() \
         WHERE id = $1",
    )
    .bind(sweep_job_id)
    .bind(operator_trimmed)
    .bind(note_trimmed)
    .execute(&mut *tx)
    .await?;

    repo::append_audit_log_tx(
        &mut tx,
        operator_trimmed,
        "airlock.yellow_review_released",
        &invoice_id,
        &json!({
            "sweep_job_id": sweep_job_id,
            "note": note_trimmed,
            "risk_score": risk_score,
            "carried_usd_cents": carried_cents,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Non-blocking variant of [`lock_invoice_family_and_shared_addr_share_tx`] for candidate claiming:
/// uses `FOR SHARE OF i NOWAIT` and returns `Ok(false)` on PostgreSQL `55P03` (`lock_not_available`)
/// so a busy settlement or quarantine lock on one candidate never stalls unrelated ready jobs.
async fn try_lock_invoice_family_and_shared_addr_share_nowait_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
) -> Result<bool, ServerError> {
    let sql = "WITH target AS ( \
             SELECT id, parent_invoice_id, chain, deposit_address \
             FROM invoices \
             WHERE id = $1 \
         ) \
         SELECT i.id \
         FROM invoices i, target t \
         WHERE i.id = t.id \
            OR (t.parent_invoice_id IS NOT NULL AND i.id = t.parent_invoice_id) \
            OR i.parent_invoice_id = t.id \
            OR ( \
                t.chain IS NOT NULL \
                AND t.deposit_address IS NOT NULL \
                AND i.chain = t.chain \
                AND i.deposit_address IS NOT NULL \
                AND canonical_sweep_address(i.chain, i.deposit_address) \
                    = canonical_sweep_address(t.chain, t.deposit_address) \
            ) \
         ORDER BY i.id ASC \
         FOR SHARE OF i NOWAIT";
    match sqlx::query(sql).bind(invoice_id).fetch_all(&mut **tx).await {
        Ok(_) => Ok(true),
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("55P03") => {
            Ok(false)
        }
        Err(err) => Err(err.into()),
    }
}

/// Locks `invoice_id` together with its parent, Delta Top-Up children, and any peer invoices
/// sharing the same canonical `(chain, deposit_address)` in deterministic ascending `id` order
/// BEFORE locking `sweep_jobs`, preventing shared-address quarantine races and lock-order cycles.
async fn lock_invoice_family_and_shared_addr_share_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    for_update: bool,
) -> Result<(), ServerError> {
    let sql = if for_update {
        "WITH target AS ( \
             SELECT id, parent_invoice_id, chain, deposit_address \
             FROM invoices \
             WHERE id = $1 \
         ) \
         SELECT i.id \
         FROM invoices i, target t \
         WHERE i.id = t.id \
            OR (t.parent_invoice_id IS NOT NULL AND i.id = t.parent_invoice_id) \
            OR i.parent_invoice_id = t.id \
            OR ( \
                t.chain IS NOT NULL \
                AND t.deposit_address IS NOT NULL \
                AND i.chain = t.chain \
                AND i.deposit_address IS NOT NULL \
                AND canonical_sweep_address(i.chain, i.deposit_address) \
                    = canonical_sweep_address(t.chain, t.deposit_address) \
            ) \
         ORDER BY i.id ASC \
         FOR UPDATE OF i"
    } else {
        "WITH target AS ( \
             SELECT id, parent_invoice_id, chain, deposit_address \
             FROM invoices \
             WHERE id = $1 \
         ) \
         SELECT i.id \
         FROM invoices i, target t \
         WHERE i.id = t.id \
            OR (t.parent_invoice_id IS NOT NULL AND i.id = t.parent_invoice_id) \
            OR i.parent_invoice_id = t.id \
            OR ( \
                t.chain IS NOT NULL \
                AND t.deposit_address IS NOT NULL \
                AND i.chain = t.chain \
                AND i.deposit_address IS NOT NULL \
                AND canonical_sweep_address(i.chain, i.deposit_address) \
                    = canonical_sweep_address(t.chain, t.deposit_address) \
            ) \
         ORDER BY i.id ASC \
         FOR SHARE OF i"
    };
    let _ = sqlx::query(sql)
        .bind(invoice_id)
        .fetch_all(&mut **tx)
        .await?;
    Ok(())
}

async fn rolling_24h_velocity_usd_cents_tx(
    tx: &mut Transaction<'_, Postgres>,
    chain: &str,
    exclude_job_id: Option<i64>,
) -> Result<i64, ServerError> {
    let rolling_24h: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM( \
             GREATEST( \
                 i.quoted_usd_cents, \
                 CEIL( \
                     (s.amount_atomic * GREATEST(i.quoted_usd_cents, 0)::numeric) \
                     / GREATEST(COALESCE(i.expected_atomic, s.amount_atomic), 1) \
                 )::bigint \
             ) \
         ), 0)::bigint \
         FROM sweep_jobs s \
         JOIN invoices i ON i.id = s.invoice_id \
         WHERE s.chain = $1 \
           AND COALESCE(s.reserved_at, s.created_at) >= clock_timestamp() - INTERVAL '24 hours' \
           AND s.status NOT IN ('cancelled_reorg', 'aborted_quarantine', 'failed') \
           AND ($2::bigint IS NULL OR s.id <> $2)",
    )
    .bind(chain)
    .bind(exclude_job_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(rolling_24h)
}

/// Checks whether the invoice (or its parent / Delta Top-Up children) has any **deposit-backed**
/// `hard_veto = TRUE` assessment, excluding advisory unauthenticated `pre_screen` rows (CWE-345).
async fn invoice_family_has_hard_veto_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
) -> Result<bool, ServerError> {
    let has_hard_veto: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 \
             FROM risk_assessments ra \
             WHERE ra.invoice_id IN ( \
                 SELECT $1 \
                 UNION ALL \
                 SELECT parent_invoice_id FROM invoices WHERE id = $1 AND parent_invoice_id IS NOT NULL \
                 UNION ALL \
                 SELECT child.id FROM invoices child WHERE child.parent_invoice_id = $1 \
             ) \
             AND ra.phase <> 'pre_screen' \
             AND ra.hard_veto = TRUE \
         )",
    )
    .bind(invoice_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(has_hard_veto)
}

/// Checks whether a candidate invoice's parent, Delta Top-Up children, or any other invoice
/// sharing the same canonical deposit address on the same chain is quarantined/burned or reorged.
async fn invoice_tainted_family_or_shared_addr_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    parent_invoice_id: Option<&str>,
    chain: Option<&str>,
    deposit_address: Option<&str>,
) -> Result<(bool, bool), ServerError> {
    let row = sqlx::query(
        "SELECT \
             COALESCE(BOOL_OR(rel.status = 'quarantined_aml_hold' OR rel.airlock_status = 'quarantined_burned'), FALSE) AS has_quarantine, \
             COALESCE(BOOL_OR(rel.status = 'reorged_hold'), FALSE) AS has_reorg \
         FROM invoices rel \
         WHERE ( \
             ($2::text IS NOT NULL AND rel.id = $2) \
             OR rel.parent_invoice_id = $1 \
             OR ( \
                 rel.id <> $1 \
                 AND $3::text IS NOT NULL \
                 AND $4::text IS NOT NULL \
                 AND rel.chain = $3 \
                 AND rel.deposit_address IS NOT NULL \
                 AND canonical_sweep_address(rel.chain, rel.deposit_address) \
                     = canonical_sweep_address($3, $4) \
             ) \
         ) \
         AND ( \
             rel.status IN ('quarantined_aml_hold', 'reorged_hold') \
             OR rel.airlock_status = 'quarantined_burned' \
         )",
    )
    .bind(invoice_id)
    .bind(parent_invoice_id)
    .bind(chain)
    .bind(deposit_address)
    .fetch_one(&mut **tx)
    .await?;
    Ok((row.get("has_quarantine"), row.get("has_reorg")))
}

/// Allocates a strictly monotonic per-sender nonce under `pg_advisory_xact_lock` and persists
/// a write-ahead `sweep_attempts` (`intent_recorded`) row BEFORE invoking `cryptopay-signer`.
///
/// Safety & idempotency guarantees:
/// - Locks `sweep_jobs` (`FOR UPDATE`) and rejects any job not currently in `signing` state.
/// - If an unbroadcast `intent_recorded` attempt already exists for `sweep_job_id`, returns that
///   exact committed `SweepAttemptIntent` idempotently without burning a new nonce.
#[allow(clippy::too_many_lines)]
pub async fn allocate_nonce_and_record_intent(
    pool: &PgPool,
    sweep_job_id: i64,
    chain: Chain,
    sender_address: &str,
    onchain_next_nonce: u64,
    max_fee_per_gas: u128,
) -> Result<SweepAttemptIntent, ServerError> {
    // Peek `invoice_id` without row locks so we strictly lock `invoices` (`FOR SHARE`) BEFORE
    // `sweep_jobs` (`FOR UPDATE`), preventing lock-inversion deadlocks with invoice quarantine/reorg.
    let inv_id_hint: String = sqlx::query_scalar("SELECT invoice_id FROM sweep_jobs WHERE id = $1")
        .bind(sweep_job_id)
        .fetch_optional(pool)
        .await?
        .ok_or(ServerError::NotFound)?;

    let mut tx = pool.begin().await?;
    let lock_key = format!(
        "{}:{}",
        chain.as_str(),
        sender_address.trim().to_ascii_lowercase()
    );
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&lock_key)
        .execute(&mut *tx)
        .await?;

    let _ = sqlx::query("SELECT id FROM invoices WHERE id = $1 FOR SHARE")
        .bind(&inv_id_hint)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ServerError::NotFound)?;

    let job_row =
        sqlx::query("SELECT status, sender_nonce FROM sweep_jobs WHERE id = $1 FOR UPDATE")
            .bind(sweep_job_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ServerError::NotFound)?;
    let job_status: String = job_row.get("status");
    let existing_job_nonce: Option<i64> = job_row.get("sender_nonce");
    if job_status != "signing" {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "sweep_job is not in signing state; refusing signing intent",
        ));
    }

    // Idempotent retry: reuse an existing initial `intent_recorded` row rather than burning a new nonce!
    let existing_intent = sqlx::query(
        "SELECT id, attempt_no, nonce, max_fee_per_gas::text AS fee \
         FROM sweep_attempts \
         WHERE sweep_job_id = $1 AND status = 'intent_recorded' \
         ORDER BY attempt_no DESC \
         LIMIT 1",
    )
    .bind(sweep_job_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(row) = existing_intent
        && let Some(existing_nonce) = row.get::<Option<i64>, _>("nonce")
    {
        let fee: u128 = row
            .get::<Option<String>, _>("fee")
            .and_then(|s| s.parse().ok())
            .unwrap_or(max_fee_per_gas);
        tx.commit().await?;
        return Ok(SweepAttemptIntent {
            attempt_id: row.get("id"),
            sweep_job_id,
            attempt_no: row.get("attempt_no"),
            nonce: existing_nonce,
            max_fee_per_gas: fee,
        });
    }

    let next_nonce = if let Some(assigned) = existing_job_nonce {
        assigned
    } else {
        let max_recorded: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(sender_nonce) FROM sweep_jobs \
             WHERE chain = $1 \
               AND canonical_sweep_address(chain, source_address) = canonical_sweep_address($1, $2) \
               AND id <> $3 \
               AND sender_nonce IS NOT NULL \
               AND status IN ('signing', 'broadcast', 'confirmed')",
        )
        .bind(chain.as_str())
        .bind(sender_address)
        .bind(sweep_job_id)
        .fetch_one(&mut *tx)
        .await?;

        let base_i64 = i64::try_from(onchain_next_nonce)
            .map_err(|_| ServerError::Conflict("nonce exceeds i64"))?;
        match max_recorded {
            Some(prev) => base_i64.max(prev.saturating_add(1)),
            None => base_i64,
        }
    };

    let next_attempt_no: i16 = sqlx::query_scalar(
        "SELECT (COALESCE(MAX(attempt_no), 0) + 1)::smallint FROM sweep_attempts WHERE sweep_job_id = $1",
    )
    .bind(sweep_job_id)
    .fetch_one(&mut *tx)
    .await?;

    let attempt_id: i64 = sqlx::query_scalar(
        "INSERT INTO sweep_attempts (sweep_job_id, attempt_no, nonce, max_fee_per_gas, status) \
         VALUES ($1, $2, $3, $4::numeric, 'intent_recorded') \
         RETURNING id",
    )
    .bind(sweep_job_id)
    .bind(next_attempt_no)
    .bind(next_nonce)
    .bind(max_fee_per_gas.to_string())
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("UPDATE sweep_jobs SET sender_nonce = $2, updated_at = NOW() WHERE id = $1")
        .bind(sweep_job_id)
        .bind(next_nonce)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(SweepAttemptIntent {
        attempt_id,
        sweep_job_id,
        attempt_no: next_attempt_no,
        nonce: next_nonce,
        max_fee_per_gas,
    })
}

/// Prepares a `+15%` integer RBF replacement attempt intent for a stuck `broadcast` sweep job,
/// preserving the exact same `sender_nonce` and enforcing `rbf_bumps < max_rbf_bumps`.
///
/// Crash-safety guarantees:
/// - If a pending `'intent_recorded'` replacement attempt already exists for `sweep_job_id`,
///   returns that exact pending intent idempotently without consuming another bump!
/// - Keeps the previously broadcast attempt active until [`confirm_rbf_broadcast`] commits the
///   replacement transaction hash, preventing half-bumped states on crash before signing/broadcast.
pub async fn prepare_rbf_bump(
    pool: &PgPool,
    sweep_job_id: i64,
    bump_bps: u32,
    max_rbf_bumps: i16,
) -> Result<Option<SweepAttemptIntent>, ServerError> {
    let mut tx = pool.begin().await?;
    let job_row = sqlx::query(
        "SELECT status, sender_nonce, rbf_bumps FROM sweep_jobs WHERE id = $1 FOR UPDATE",
    )
    .bind(sweep_job_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServerError::NotFound)?;

    let status: String = job_row.get("status");
    let sender_nonce: Option<i64> = job_row.get("sender_nonce");
    let rbf_bumps: i16 = job_row.get("rbf_bumps");
    let Some(nonce) = sender_nonce else {
        tx.commit().await?;
        return Ok(None);
    };
    if status != "broadcast" {
        tx.commit().await?;
        return Ok(None);
    }

    // Resume an existing unbroadcast replacement intent (`intent_recorded` OR `signed`) idempotently without burning a bump!
    let pending_replacement = sqlx::query(
        "SELECT id, attempt_no, max_fee_per_gas::text AS fee \
         FROM sweep_attempts \
         WHERE sweep_job_id = $1 AND status IN ('intent_recorded', 'signed') \
         ORDER BY attempt_no DESC \
         LIMIT 1",
    )
    .bind(sweep_job_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(pending) = pending_replacement {
        let fee: u128 = pending
            .get::<Option<String>, _>("fee")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        tx.commit().await?;
        return Ok(Some(SweepAttemptIntent {
            attempt_id: pending.get("id"),
            sweep_job_id,
            attempt_no: pending.get("attempt_no"),
            nonce,
            max_fee_per_gas: fee,
        }));
    }

    if rbf_bumps >= max_rbf_bumps {
        tx.commit().await?;
        return Ok(None);
    }

    let last_attempt = sqlx::query(
        "SELECT attempt_no, max_fee_per_gas::text AS fee \
         FROM sweep_attempts \
         WHERE sweep_job_id = $1 \
         ORDER BY attempt_no DESC \
         LIMIT 1",
    )
    .bind(sweep_job_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(last) = last_attempt else {
        tx.commit().await?;
        return Ok(None);
    };
    let last_no: i16 = last.get("attempt_no");
    let prev_fee: u128 = last
        .get::<Option<String>, _>("fee")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let bumped_fee = compute_rbf_bumped_fee(prev_fee, bump_bps);
    let next_no = last_no.saturating_add(1);

    let attempt_id: i64 = sqlx::query_scalar(
        "INSERT INTO sweep_attempts (sweep_job_id, attempt_no, nonce, max_fee_per_gas, status) \
         VALUES ($1, $2, $3, $4::numeric, 'intent_recorded') \
         RETURNING id",
    )
    .bind(sweep_job_id)
    .bind(next_no)
    .bind(nonce)
    .bind(bumped_fee.to_string())
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Some(SweepAttemptIntent {
        attempt_id,
        sweep_job_id,
        attempt_no: next_no,
        nonce,
        max_fee_per_gas: bumped_fee,
    }))
}

/// Atomically records that an RBF replacement attempt has been broadcast:
/// marks the new `attempt_id` as `broadcast` with `replacement_tx_hash`, retires prior
/// `broadcast` attempts to `replaced_rbf`, and increments `sweep_jobs.rbf_bumps`.
///
/// Idempotent on exact replay: if `attempt_id` is already `broadcast` with the exact same
/// `replacement_tx_hash`, returns `Ok(())` without incrementing `rbf_bumps` a second time;
/// rejects conflicting hashes.
pub async fn confirm_rbf_broadcast(
    pool: &PgPool,
    sweep_job_id: i64,
    attempt_id: i64,
    replacement_tx_hash: &str,
) -> Result<(), ServerError> {
    let mut tx = pool.begin().await?;
    let att_row = sqlx::query(
        "SELECT status, tx_hash FROM sweep_attempts WHERE id = $1 AND sweep_job_id = $2 FOR UPDATE",
    )
    .bind(attempt_id)
    .bind(sweep_job_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServerError::NotFound)?;
    let att_status: String = att_row.get("status");
    let att_hash: Option<String> = att_row.get("tx_hash");
    if att_status == "broadcast" {
        if att_hash.as_deref() == Some(replacement_tx_hash) {
            tx.commit().await?;
            return Ok(());
        }
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "RBF replacement attempt already broadcast with a different tx_hash",
        ));
    }
    if !matches!(att_status.as_str(), "intent_recorded" | "signed") {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "RBF replacement attempt is not in intent_recorded/signed state",
        ));
    }

    sqlx::query(
        "UPDATE sweep_attempts \
         SET status = 'broadcast', tx_hash = $3 \
         WHERE id = $1 AND sweep_job_id = $2",
    )
    .bind(attempt_id)
    .bind(sweep_job_id)
    .bind(replacement_tx_hash)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE sweep_attempts \
         SET status = 'replaced_rbf' \
         WHERE sweep_job_id = $1 AND id <> $2 AND status = 'broadcast'",
    )
    .bind(sweep_job_id)
    .bind(attempt_id)
    .execute(&mut *tx)
    .await?;

    let updated_job = sqlx::query(
        "UPDATE sweep_jobs \
         SET tx_hash = $2, rbf_bumps = rbf_bumps + 1, updated_at = NOW() \
         WHERE id = $1 AND status = 'broadcast'",
    )
    .bind(sweep_job_id)
    .bind(replacement_tx_hash)
    .execute(&mut *tx)
    .await?;
    if updated_job.rows_affected() != 1 {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "sweep_job is not in broadcast state during RBF confirmation",
        ));
    }

    tx.commit().await?;
    Ok(())
}

/// Enabled-only Mode B prescreen-queue producer: discovers settled, clean parent invoices
/// (`clean_ready_to_sweep`, `parent_invoice_id IS NULL` so Delta Top-Up children are never
/// double-queued) that do not yet have a `sweep_jobs` entry, using bounded keyset cursor
/// pagination (`<= 512` scanned per tick) so gas-deferred old invoices never starve newer ones.
#[allow(clippy::too_many_lines)]
pub async fn enqueue_eligible_clean_invoices_once(
    state: &AppState,
    cfg: &AutoSweepConfig,
) -> Result<usize, ServerError> {
    const PAGE_SIZE: i64 = 32;
    const MAX_SCAN_PER_TICK: usize = 512;

    if !cfg.enabled {
        return Ok(0);
    }

    let wallets = state.wallets.load();
    let fee_snap = state.fees.snapshot();
    let oracle_snap = state.oracle.snapshot();
    let now_unix = u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    let mut queued_count = 0usize;
    let mut scanned = 0usize;
    let mut cursor: Option<(OffsetDateTime, String)> = None;

    while scanned < MAX_SCAN_PER_TICK {
        let page: Vec<(String, String, String, i64, OffsetDateTime)> =
            if let Some((ref cur_ts, ref cur_id)) = cursor {
                sqlx::query_as(
                    "SELECT i.id, i.chain, i.asset, i.quoted_usd_cents, i.updated_at \
                     FROM invoices i \
                     WHERE i.status IN ('confirmed', 'overpaid') \
                       AND i.airlock_status = 'clean_ready_to_sweep' \
                       AND i.airlock_mode IN ('hd_per_invoice', 'airlock_pool') \
                       AND COALESCE(i.risk_score, 0) < 30 \
                       AND i.parent_invoice_id IS NULL \
                       AND i.chain IS NOT NULL \
                       AND i.asset IS NOT NULL \
                       AND i.deposit_address IS NOT NULL \
                       AND NOT EXISTS (SELECT 1 FROM sweep_jobs s WHERE s.invoice_id = i.id) \
                       AND (i.updated_at, i.id) > ($1, $2) \
                     ORDER BY i.updated_at ASC, i.id ASC \
                     LIMIT $3",
                )
                .bind(cur_ts)
                .bind(cur_id)
                .bind(PAGE_SIZE)
                .fetch_all(&state.pool)
                .await?
            } else {
                sqlx::query_as(
                    "SELECT i.id, i.chain, i.asset, i.quoted_usd_cents, i.updated_at \
                     FROM invoices i \
                     WHERE i.status IN ('confirmed', 'overpaid') \
                       AND i.airlock_status = 'clean_ready_to_sweep' \
                       AND i.airlock_mode IN ('hd_per_invoice', 'airlock_pool') \
                       AND COALESCE(i.risk_score, 0) < 30 \
                       AND i.parent_invoice_id IS NULL \
                       AND i.chain IS NOT NULL \
                       AND i.asset IS NOT NULL \
                       AND i.deposit_address IS NOT NULL \
                       AND NOT EXISTS (SELECT 1 FROM sweep_jobs s WHERE s.invoice_id = i.id) \
                     ORDER BY i.updated_at ASC, i.id ASC \
                     LIMIT $1",
                )
                .bind(PAGE_SIZE)
                .fetch_all(&state.pool)
                .await?
            };

        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for (inv_id, chain_s, asset_s, quoted_cents, updated_at) in page {
            cursor = Some((updated_at, inv_id.clone()));
            scanned = scanned.saturating_add(1);
            let (Ok(chain), Ok(asset)) = (parse_chain(&chain_s), parse_asset(&asset_s)) else {
                continue;
            };
            let dest_opt = match chain {
                Chain::Ethereum | Chain::Bsc | Chain::Arbitrum | Chain::Base | Chain::Polygon => {
                    wallets
                        .active_evm
                        .first()
                        .map(cryptopay_types::EvmAddress::to_eip55)
                }
                Chain::Tron => wallets
                    .active_tron
                    .first()
                    .map(cryptopay_types::TronAddress::to_base58),
                Chain::Ton => wallets
                    .active_ton
                    .first()
                    .map(cryptopay_types::TonAddress::to_non_bounceable_uq),
            };
            let Some(destination_address) = dest_opt else {
                continue;
            };
            let Ok(spec) = (PaymentRail { chain, asset }).spec() else {
                continue;
            };
            let fee_est = estimate_rail_fee(
                spec,
                &fee_snap,
                &oracle_snap,
                100,
                now_unix,
                MAX_FEE_SAMPLE_AGE_SECS,
            );
            let gas_usd_micros = u128::from(fee_est.fee_usd_micros);
            let value_usd_micros = u128::try_from(quoted_cents.max(0))
                .unwrap_or(0)
                .saturating_mul(10_000);
            match enqueue_clean_sweep_job(
                &state.pool,
                &inv_id,
                &destination_address,
                0,
                gas_usd_micros,
                value_usd_micros,
                cfg,
            )
            .await
            {
                Ok(EnqueueSweepOutcome::Queued { .. }) => {
                    queued_count = queued_count.saturating_add(1);
                }
                Ok(
                    EnqueueSweepOutcome::AlreadyQueued
                    | EnqueueSweepOutcome::DeferredHighGas { .. }
                    | EnqueueSweepOutcome::DeferredVelocityCap { .. },
                ) => {}
                Err(err) => {
                    eprintln!("auto_sweep: enqueue candidate invoice_id={inv_id} failed: {err:?}");
                }
            }
        }
        if i64::try_from(page_len).unwrap_or(0) < PAGE_SIZE {
            break;
        }
    }
    Ok(queued_count)
}

/// Executes one opt-in Mode B **pre-sweep screening & queue worker** tick across all configured rails:
/// 1. Discovers & enqueues eligible `clean_ready_to_sweep` parent invoices via [`enqueue_eligible_clean_invoices_once`].
/// 2. Claims runnable soaked jobs (invoice-first `SKIP LOCKED`) and runs the mandatory Secondary
///    KYT + Canonicality Pre-Sweep Gate, advancing approved jobs to `signing` (ready for isolated
///    `cryptopay-signer` handoff; `cryptopay-server` itself NEVER holds hot keys or signs sweeps).
///    Per-job screening errors are logged and isolated so remaining rails continue in the same tick.
pub async fn run_auto_sweep_tick_once(
    state: &AppState,
    cfg: &AutoSweepConfig,
) -> Result<usize, ServerError> {
    if !cfg.enabled {
        return Ok(0);
    }
    if let Err(err) = enqueue_eligible_clean_invoices_once(state, cfg).await {
        eprintln!("auto_sweep: producer enqueue pass error: {err:?}");
    }
    let mut processed = 0usize;
    for chain in AUTO_SWEEP_CHAINS {
        while let Some(job) = match claim_next_runnable_sweep_job(&state.pool, chain).await {
            Ok(opt) => opt,
            Err(err) => {
                eprintln!(
                    "auto_sweep: claim error on chain={}: {err:?}",
                    chain.as_str()
                );
                None
            }
        } {
            match run_secondary_kyt_presweep_gate_with_config(state, &job, cfg).await {
                Ok(PreSweepGateDecision::ApprovedForSigning { job_id }) => {
                    eprintln!(
                        "auto_sweep: approved sweep_job_id={job_id} chain={} signer_configured={}",
                        job.chain,
                        cfg.signer_base_url.is_some()
                    );
                    processed = processed.saturating_add(1);
                }
                Ok(PreSweepGateDecision::DeferredManualReview { job_id, score, .. }) => {
                    eprintln!(
                        "auto_sweep: held Yellow sweep_job_id={job_id} score={score} for manual review"
                    );
                    processed = processed.saturating_add(1);
                }
                Ok(PreSweepGateDecision::DeferredVelocityCap {
                    job_id,
                    rolling_24h_usd_cents,
                    cap_usd_cents,
                }) => {
                    eprintln!(
                        "auto_sweep: deferred late-Green sweep_job_id={job_id} velocity_cap ({rolling_24h_usd_cents}/{cap_usd_cents} cents)"
                    );
                    processed = processed.saturating_add(1);
                }
                Ok(PreSweepGateDecision::AbortedQuarantine { job_id, score, .. }) => {
                    eprintln!(
                        "auto_sweep: quarantined & burned late-tainted sweep_job_id={job_id} score={score}"
                    );
                    processed = processed.saturating_add(1);
                }
                Ok(PreSweepGateDecision::StaleOrCancelled {
                    job_id,
                    current_status,
                }) => {
                    eprintln!(
                        "auto_sweep: skipped stale/cancelled sweep_job_id={job_id} status={current_status}"
                    );
                }
                Err(err) => {
                    eprintln!(
                        "auto_sweep: presweep screening error sweep_job_id={} chain={}: {err:?}",
                        job.id, job.chain
                    );
                    break;
                }
            }
        }
    }
    Ok(processed)
}

/// Atomically cancels any pre-broadcast `sweep_jobs` for `invoice_id` inside an existing
/// PostgreSQL transaction (called explicitly inside `mark_invoice_reorged_tx` as defense-in-depth
/// alongside `trg_abort_sweep_jobs_on_invoice_hold`).
pub async fn cancel_in_flight_sweep_jobs_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    reason: &str,
) -> Result<u64, ServerError> {
    let res = sqlx::query(
        "UPDATE sweep_jobs \
         SET status = 'cancelled_reorg', last_error = $2, updated_at = NOW() \
         WHERE invoice_id = $1 \
           AND status IN ('queued', 'prescreening', 'gas_funding', 'signing')",
    )
    .bind(invoice_id)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected())
}

fn parse_chain(raw: &str) -> Result<Chain, ServerError> {
    match raw {
        "tron" => Ok(Chain::Tron),
        "ton" => Ok(Chain::Ton),
        "bsc" => Ok(Chain::Bsc),
        "arbitrum" => Ok(Chain::Arbitrum),
        "base" => Ok(Chain::Base),
        "polygon" => Ok(Chain::Polygon),
        "ethereum" => Ok(Chain::Ethereum),
        _ => Err(ServerError::Conflict("invalid chain on sweep_job")),
    }
}

fn parse_asset(raw: &str) -> Result<Asset, ServerError> {
    match raw {
        "USDT" => Ok(Asset::Usdt),
        "USDC" => Ok(Asset::Usdc),
        "ETH" => Ok(Asset::Eth),
        "BNB" => Ok(Asset::Bnb),
        "TRX" => Ok(Asset::Trx),
        "TON" => Ok(Asset::Ton),
        _ => Err(ServerError::Conflict("invalid asset on sweep_job")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ev_gas_ratio_gate_uses_exact_ceiling_integer_math() {
        // Exactly 5.00% ($0.50 gas on $10.00 deposit) -> 500 bps -> PASS
        assert_eq!(compute_gas_ratio_bps(500_000, 10_000_000), 500);
        assert!(passes_ev_gas_gate(500_000, 10_000_000, 500));

        // 1 micro-dollar above 5.00% -> ceiling rounds to 501 bps -> REJECT
        assert_eq!(compute_gas_ratio_bps(500_001, 10_000_000), 501);
        assert!(!passes_ev_gas_gate(500_001, 10_000_000, 500));

        // Zero value or overflow -> always fails closed (10_000 bps)
        assert_eq!(compute_gas_ratio_bps(1, 0), 10_000);
        assert!(!passes_ev_gas_gate(1, 0, 500));
        assert!(!passes_ev_gas_gate(u128::MAX, 1_000_000, 500));
    }

    #[test]
    fn rbf_bump_math_is_strictly_monotonic_and_overflow_safe() {
        // +15% of 100 gwei = 115 gwei
        assert_eq!(compute_rbf_bumped_fee(100, DEFAULT_RBF_BUMP_BPS), 115);
        // +15% of 1 wei rounds UP to 2 wei (strictly > prev_fee)
        assert_eq!(compute_rbf_bumped_fee(1, DEFAULT_RBF_BUMP_BPS), 2);
        // Ceiling on fractional wei: 101 * 11500 / 10000 = 116.15 -> 117
        assert_eq!(compute_rbf_bumped_fee(101, DEFAULT_RBF_BUMP_BPS), 117);
        // Overflow saturates safely to u128::MAX
        assert_eq!(
            compute_rbf_bumped_fee(u128::MAX, DEFAULT_RBF_BUMP_BPS),
            u128::MAX
        );
    }

    #[test]
    fn safety_limits_enforce_hard_soak_floor_and_gas_ceiling() {
        let unsafe_cfg = AutoSweepConfig {
            enabled: true,
            signer_base_url: None,
            soak_cooldown_secs: 60,
            max_gas_bps: 2_000,
            max_rbf_bumps: 3,
            daily_velocity_cap_usd_cents: 5_000_000,
        };
        assert_eq!(unsafe_cfg.effective_soak_secs(), MIN_SOAK_COOLDOWN_SECS);
        assert_eq!(unsafe_cfg.effective_max_gas_bps(), MAX_GAS_BPS_HARD_CAP);

        let default_cfg = AutoSweepConfig::default();
        assert!(!default_cfg.enabled);
        assert_eq!(default_cfg.soak_cooldown_secs, 900);
        assert_eq!(default_cfg.max_gas_bps, 500);
    }

    #[test]
    fn carried_usd_cents_counts_overpayments_conservatively() {
        // $40,000 quoted invoice receiving 120% ($48,000) -> must count $48,000 (4_800_000 cents)!
        let cents =
            compute_carried_usd_cents(48_000_000_000, 40_000_000_000, 4_000_000, 40_000_000_000);
        assert_eq!(cents, 4_800_000);
        // Caller-reported higher USD micros also respected
        let higher =
            compute_carried_usd_cents(40_000_000_000, 40_000_000_000, 4_000_000, 49_000_000_001);
        assert_eq!(higher, 4_900_001);
    }
}

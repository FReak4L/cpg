//! Gateway-Managed Airlock Auto-Sweep Saga & Secondary Pre-Sweep KYT Gate (Mode B opt-in).
//!
//! Security & operational invariants:
//! 1. **Mode A remains default:** `CRYPTOPAY_AUTO_SWEEP_ENABLED` defaults to `false`, preserving
//!    100% air-gapped offline signed sweep manifests (`GET /admin/api/sweep-manifest`).
//! 2. **Zero hot keys in `cryptopay-server`:** Signing is delegated strictly over loopback to the
//!    isolated `cryptopay-signer` daemon, which independently verifies `wallets.toml.sig`.
//! 3. **Pre-Sweep Gate:** Every clean invoice must satisfy:
//!    - Finality + soak cooldown (`>= 15m` default, `soak_until <= NOW()`)
//!    - Pure-integer EV gas ratio gate (`gas_usd_micros * 10_000 <= value_usd_micros * max_gas_bps`, default `500 bps` = 5.00%)
//!    - Per-chain 24-hour USD velocity cap
//!    - **Secondary KYT/OFAC re-screen** right before signing (`evaluate_deposit_risk`): a late
//!      sanctions/freeze hit during soak atomically quarantines & burns the invoice and aborts
//!      the sweep job (`aborted_quarantine`).
//! 4. **Crash-safe PG16 Saga:** `FOR UPDATE SKIP LOCKED` job claims, `pg_advisory_xact_lock`
//!    per-sender nonce allocation, write-ahead `sweep_attempts` intent persistence BEFORE calling
//!    `cryptopay-signer`, `+15%` integer RBF fee-bump watchdog, and atomic reorg cancellation.

use cryptopay_types::{Asset, Chain};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::error::ServerError;
use crate::repo;
use crate::risk_gate::evaluate_deposit_risk;
use crate::state::AppState;

/// Default soak cooldown before an Airlock deposit may be auto-swept (15 minutes).
pub const DEFAULT_SOAK_COOLDOWN_SECS: i64 = 900;
/// Default maximum gas-to-value drag in basis points (`500` = `5.00%`).
pub const DEFAULT_MAX_GAS_BPS: u32 = 500;
/// Default RBF fee bump increment in basis points (`1_500` = `+15.00%`).
pub const DEFAULT_RBF_BUMP_BPS: u32 = 1_500;
/// Default maximum RBF fee bumps before halting a stuck broadcast.
pub const DEFAULT_MAX_RBF_BUMPS: i16 = 5;
/// Default per-chain 24h auto-sweep velocity cap (`$50,000.00` = `5_000_000` cents).
pub const DEFAULT_DAILY_VELOCITY_CAP_USD_CENTS: i64 = 5_000_000;

/// Runtime configuration for opt-in Mode B Airlock Auto-Sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoSweepConfig {
    /// Opt-in flag (`CRYPTOPAY_AUTO_SWEEP_ENABLED`). `false` = Mode A offline manifest only.
    pub enabled: bool,
    /// Optional loopback URL for isolated `cryptopay-signer` (`CRYPTOPAY_SIGNER_URL`).
    pub signer_base_url: Option<String>,
    /// Mandatory post-finality soak cooldown in seconds before claiming a sweep job.
    pub soak_cooldown_secs: i64,
    /// Hard upper bound on gas-to-value drag in basis points (`<= 500` = 5.00%).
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
    /// Loads opt-in Mode B configuration from environment variables with safe clamping.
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
            .map_or(DEFAULT_SOAK_COOLDOWN_SECS, |v| v.clamp(60, 86_400));
        let max_gas_bps = std::env::var("CRYPTOPAY_AUTO_SWEEP_MAX_GAS_BPS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .map_or(DEFAULT_MAX_GAS_BPS, |v| v.clamp(10, 2_000));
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
}

/// Result of attempting to enqueue a clean Airlock invoice into `sweep_jobs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueSweepOutcome {
    /// Job inserted (or already existed for this invoice).
    Queued { job_id: i64, gas_bps: u32 },
    /// Already queued previously (`ON CONFLICT DO NOTHING`).
    AlreadyQueued,
    /// Deferred because estimated gas exceeds `max_gas_bps` (`<= 500 bps` EV floor).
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
    /// Secondary screening passed cleanly; job advanced to `signing`.
    ApprovedForSigning { job_id: i64 },
    /// Late sanctions/freeze/KYT taint hit detected during soak; invoice quarantined & sweep aborted!
    AbortedQuarantine {
        job_id: i64,
        score: u8,
        reasons: Vec<String>,
    },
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

/// Enqueues a clean, settled Airlock invoice into `sweep_jobs` after enforcing:
/// 1. Pure-integer EV gas ratio gate (`<= cfg.max_gas_bps`, default `500 bps`)
/// 2. Per-chain rolling 24h USD velocity cap
/// 3. DB-level `trg_forbid_quarantined_sweep_job` (`FOR KEY SHARE` zero-taint + source/rail binding)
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
    let gas_bps = compute_gas_ratio_bps(gas_usd_micros, value_usd_micros);
    if !passes_ev_gas_gate(gas_usd_micros, value_usd_micros, cfg.max_gas_bps) {
        return Ok(EnqueueSweepOutcome::DeferredHighGas {
            gas_bps,
            max_gas_bps: cfg.max_gas_bps,
        });
    }

    let mut tx = pool.begin().await?;
    let inv_row = sqlx::query(
        "SELECT chain, asset, deposit_address, hd_derivation_index, received_atomic::text AS recv, quoted_usd_cents \
         FROM invoices WHERE id = $1 FOR KEY SHARE",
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
    let invoice_usd_cents: i64 = inv_row.get("quoted_usd_cents");

    // Rolling 24h per-chain USD velocity cap (locks chain cap namespace via advisory lock).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('sweep_vel:' || $1, 0))")
        .bind(&chain)
        .execute(&mut *tx)
        .await?;
    let rolling_24h: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(i.quoted_usd_cents), 0)::bigint \
         FROM sweep_jobs s \
         JOIN invoices i ON i.id = s.invoice_id \
         WHERE s.chain = $1 \
           AND s.created_at >= NOW() - INTERVAL '24 hours' \
           AND s.status NOT IN ('cancelled_reorg', 'aborted_quarantine', 'failed')",
    )
    .bind(&chain)
    .fetch_one(&mut *tx)
    .await?;
    if rolling_24h.saturating_add(invoice_usd_cents) > cfg.daily_velocity_cap_usd_cents {
        tx.rollback().await?;
        return Ok(EnqueueSweepOutcome::DeferredVelocityCap {
            rolling_24h_usd_cents: rolling_24h,
            cap_usd_cents: cfg.daily_velocity_cap_usd_cents,
        });
    }

    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, derivation_index, \
             amount_atomic, estimated_gas_atomic, gas_bps, status, soak_until) \
         VALUES ($1, $2, $3, $4, $5, $6, $7::numeric, $8::numeric, $9, 'queued', \
                 NOW() + make_interval(secs => $10::double precision)) \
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
    .bind(cfg.soak_cooldown_secs.max(0))
    .fetch_optional(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(match inserted {
        Some(job_id) => EnqueueSweepOutcome::Queued { job_id, gas_bps },
        None => EnqueueSweepOutcome::AlreadyQueued,
    })
}

/// Atomically claims the next soaked, runnable `sweep_jobs` row for `chain` using
/// `FOR UPDATE SKIP LOCKED` and transitions it from `queued` -> `prescreening`.
pub async fn claim_next_runnable_sweep_job(
    pool: &PgPool,
    chain: Chain,
) -> Result<Option<SweepJobRow>, ServerError> {
    let mut tx = pool.begin().await?;
    let maybe_row = sqlx::query(
        "SELECT id, invoice_id, chain, asset, source_address, destination_address, \
                derivation_index, amount_atomic::text AS amount_atomic, \
                estimated_gas_atomic::text AS estimated_gas_atomic, gas_bps, status, \
                sender_nonce, tx_hash, rbf_bumps \
         FROM sweep_jobs \
         WHERE chain = $1 \
           AND status = 'queued' \
           AND soak_until <= NOW() \
           AND next_retry_at <= NOW() \
         ORDER BY id ASC \
         FOR UPDATE SKIP LOCKED \
         LIMIT 1",
    )
    .bind(chain.as_str())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(r) = maybe_row else {
        tx.commit().await?;
        return Ok(None);
    };

    let job_id: i64 = r.get("id");
    sqlx::query("UPDATE sweep_jobs SET status = 'prescreening', updated_at = NOW() WHERE id = $1")
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok(Some(SweepJobRow {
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
    }))
}

/// Runs the mandatory **Secondary KYT/OFAC Pre-Sweep Re-Screen** right before signing.
///
/// If a depositor was sanctioned, frozen, or blacklisted DURING the 15-minute soak window:
/// - Atomically marks the invoice `quarantined_aml_hold` + `quarantined_burned`
/// - Records an immutable `risk_assessments` row + `audit_log` entry
/// - Transitions the `sweep_jobs` row to `aborted_quarantine`
/// - Guarantees ZERO tainted funds are ever signed or swept to Cold Vault!
pub async fn run_secondary_kyt_presweep_gate(
    state: &AppState,
    job: &SweepJobRow,
) -> Result<PreSweepGateDecision, ServerError> {
    let inv = repo::get_invoice_by_id(&state.pool, &job.invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let chain = parse_chain(&job.chain)?;
    let asset = parse_asset(&job.asset)?;

    // Fetch all non-reorged incoming transfers on this invoice to re-screen every sender.
    let senders: Vec<(Option<String>, String, String)> = sqlx::query_as(
        "SELECT from_address, tx_hash, amount_atomic::text \
         FROM chain_txs \
         WHERE invoice_id = $1 AND reorged = FALSE \
         ORDER BY id ASC",
    )
    .bind(&job.invoice_id)
    .fetch_all(&state.pool)
    .await?;

    let mut worst_quarantine: Option<(cryptopay_risk::RiskVerdict, Vec<String>, Option<String>)> =
        None;
    for (from_opt, tx_hash, amt_s) in &senders {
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
            worst_quarantine = Some((verdict, sources, from_opt.clone()));
            break;
        }
    }

    let mut tx = state.pool.begin().await?;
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

    // Secondary screening clean: advance to `signing` (re-verifies DB trigger with FOR KEY SHARE!).
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'signing', updated_at = NOW() \
         WHERE id = $1 AND status = 'prescreening'",
    )
    .bind(job.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(PreSweepGateDecision::ApprovedForSigning { job_id: job.id })
}

/// Allocates a strictly monotonic per-sender nonce under `pg_advisory_xact_lock` and persists
/// a write-ahead `sweep_attempts` (`intent_recorded`) row BEFORE invoking `cryptopay-signer`.
pub async fn allocate_nonce_and_record_intent(
    pool: &PgPool,
    sweep_job_id: i64,
    chain: Chain,
    sender_address: &str,
    onchain_next_nonce: u64,
    max_fee_per_gas: u128,
) -> Result<SweepAttemptIntent, ServerError> {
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

    let max_recorded: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(sender_nonce) FROM sweep_jobs \
         WHERE chain = $1 \
           AND canonical_sweep_address(chain, source_address) = canonical_sweep_address($1, $2) \
           AND sender_nonce IS NOT NULL \
           AND status IN ('signing', 'broadcast', 'confirmed')",
    )
    .bind(chain.as_str())
    .bind(sender_address)
    .fetch_one(&mut *tx)
    .await?;

    let base_i64 = i64::try_from(onchain_next_nonce)
        .map_err(|_| ServerError::Conflict("nonce exceeds i64"))?;
    let next_nonce = match max_recorded {
        Some(prev) => base_i64.max(prev.saturating_add(1)),
        None => base_i64,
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

/// Prepares a `+15%` integer RBF replacement attempt for a stuck `broadcast` sweep job,
/// preserving the exact same `sender_nonce` and enforcing `rbf_bumps < max_rbf_bumps`.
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
    if status != "broadcast" || rbf_bumps >= max_rbf_bumps {
        tx.commit().await?;
        return Ok(None);
    }
    let Some(nonce) = sender_nonce else {
        tx.commit().await?;
        return Ok(None);
    };

    let last_attempt = sqlx::query(
        "SELECT id, attempt_no, max_fee_per_gas::text AS fee \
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
    let last_id: i64 = last.get("id");
    let last_no: i16 = last.get("attempt_no");
    let prev_fee: u128 = last
        .get::<Option<String>, _>("fee")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let bumped_fee = compute_rbf_bumped_fee(prev_fee, bump_bps);
    let next_no = last_no.saturating_add(1);

    sqlx::query("UPDATE sweep_attempts SET status = 'replaced_rbf' WHERE id = $1")
        .bind(last_id)
        .execute(&mut *tx)
        .await?;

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

    sqlx::query(
        "UPDATE sweep_jobs SET rbf_bumps = rbf_bumps + 1, updated_at = NOW() WHERE id = $1",
    )
    .bind(sweep_job_id)
    .execute(&mut *tx)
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
    fn auto_sweep_defaults_to_mode_a_disabled() {
        let cfg = AutoSweepConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.soak_cooldown_secs, 900);
        assert_eq!(cfg.max_gas_bps, 500);
    }
}

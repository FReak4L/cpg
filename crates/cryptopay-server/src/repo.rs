use std::fmt::Write as _;

use cryptopay_chains::{CheckoutQuote, build_checkout_quote, build_checkout_quote_micro};
use cryptopay_crypto::{
    CustomerMetadataEnvelope, PaymentReceiptClaims, generate_opaque_id, issue_signed_receipt,
};
use cryptopay_risk::{RiskBand, RiskVerdict};
use cryptopay_types::{
    Asset, AtomicAmount, AtomicPaymentMatch, Chain, DEFAULT_TOLERANCE_CENTS, InvoiceState,
    MAX_INVOICE_RENEWS, PaymentRail, UsdCents, evaluate_atomic_payment, micro_step_atomic,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::config::{RuntimeKeys, WalletRegistry};
use crate::error::ServerError;
pub use crate::repo_v54::*;

macro_rules! invoice_cols {
    () => {
        "id, merchant_id, external_order_id, payment_link_id, parent_invoice_id, \
         status, base_usd_cents, quoted_usd_cents, network_fee_usd_cents, \
         network_fee_atomic::text AS network_fee_atomic, fee_source, tolerance_cents, \
         chain, asset, deposit_address, ton_memo, hd_derivation_index, \
         expected_atomic::text AS expected_atomic, \
         received_atomic::text AS received_atomic, oracle_price_usd_micros, rail_switch_count, \
         signed_receipt_paseto, return_url, airlock_mode, airlock_status, risk_score, \
         order_context_title, order_context_image_url, masked_buyer_hint, creator_ip_hash, sweep_tx_hash, \
         expires_at, late_grace_until, confirmed_at, created_at"
    };
}
pub(crate) use invoice_cols;

macro_rules! link_cols {
    () => {
        "id, merchant_id, title, description, fixed_usd_cents, \
         require_customer_note, customer_note_label, active, max_uses, used_count, \
         min_usd_cents, max_usd_cents, paid_uses, max_active_unpaid, allowed_rails, \
         require_pre_screen, expires_at, revoked_at"
    };
}

/// Embedded initial PostgreSQL 16 schema (`migrations/0001_init.sql`).
pub const INIT_SQL: &str = include_str!("../../../migrations/0001_init.sql");
/// Embedded v5.4 additive Airlock, Risk, Threat-Intel & Hardened Link migration (`migrations/0002_v54_airlock_risk_antiphishing.sql`).
pub const V54_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0002_v54_airlock_risk_antiphishing.sql");
/// Embedded additive Order Context Image URL migration (`migrations/0003_order_context_image.sql`).
pub const ORDER_IMAGE_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0003_order_context_image.sql");
/// Embedded additive zero-PII Email Receipt delivery marker (`migrations/0004_email_receipt_sent_marker.sql`).
pub const EMAIL_RECEIPT_MARKER_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0004_email_receipt_sent_marker.sql");
/// Embedded v0.1.4 micro-slots, renew cap & 7-chain scan cursor migration (`migrations/0005_v014_micro_slots_and_cursors.sql`).
pub const V014_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0005_v014_micro_slots_and_cursors.sql");
/// Embedded Wave 4 Airlock Auto-Sweep & Gas Station migration (`migrations/0006_auto_sweep_and_gas_station.sql`).
pub const AUTO_SWEEP_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0006_auto_sweep_and_gas_station.sql");
/// Embedded Airlock Zero-Taint Concurrency Hardening & FK Indexes migration (`migrations/0007_airlock_zero_taint_hardening.sql`).
pub const AIRLOCK_ZERO_TAINT_HARDENING_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0007_airlock_zero_taint_hardening.sql");

/// Applies migrations `0001` through `0007` idempotently via `schema_migrations`.
pub async fn ensure_schema(pool: &PgPool) -> Result<(), ServerError> {
    let has_invoices: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'invoices')",
    )
    .fetch_one(pool)
    .await?;
    if !has_invoices {
        sqlx::raw_sql(INIT_SQL).execute(pool).await?;
    }
    let has_migrations_table: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'schema_migrations')",
    )
    .fetch_one(pool)
    .await?;
    let v54_applied: bool = if has_migrations_table {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0002_v54_airlock_risk_antiphishing')",
        )
        .fetch_one(pool)
        .await?
    } else {
        false
    };
    if !v54_applied {
        sqlx::raw_sql(V54_MIGRATION_SQL).execute(pool).await?;
    }
    let img_applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0003_order_context_image')",
    )
    .fetch_one(pool)
    .await?;
    if !img_applied {
        sqlx::raw_sql(ORDER_IMAGE_MIGRATION_SQL)
            .execute(pool)
            .await?;
    }
    let em_applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0004_email_receipt_sent_marker')",
    )
    .fetch_one(pool)
    .await?;
    if !em_applied {
        sqlx::raw_sql(EMAIL_RECEIPT_MARKER_MIGRATION_SQL)
            .execute(pool)
            .await?;
    }
    let v014_applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0005_v014_micro_slots_and_cursors')",
    )
    .fetch_one(pool)
    .await?;
    if !v014_applied {
        sqlx::raw_sql(V014_MIGRATION_SQL).execute(pool).await?;
    }
    let auto_sweep_applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0006_auto_sweep_and_gas_station')",
    )
    .fetch_one(pool)
    .await?;
    if !auto_sweep_applied {
        sqlx::raw_sql(AUTO_SWEEP_MIGRATION_SQL)
            .execute(pool)
            .await?;
    }
    let zero_taint_applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0007_airlock_zero_taint_hardening')",
    )
    .fetch_one(pool)
    .await?;
    if !zero_taint_applied {
        sqlx::raw_sql(AIRLOCK_ZERO_TAINT_HARDENING_MIGRATION_SQL)
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// Outcome of attempting to acquire a recoverable 120s lease for email receipt dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailReceiptClaim {
    /// Caller acquired the 120s in-progress lease and may contact the relay.
    Claimed,
    /// Receipt was already durably delivered for this invoice.
    AlreadySent,
    /// Another worker holds an active (<120s) dispatch lease for this invoice.
    InProgress,
    /// Invoice is not currently in a settled paid state (e.g., pending, expired, or reorged).
    NotPaid,
}

/// Atomically acquires a recoverable 120s lease for email receipt dispatch on a paid invoice.
pub async fn try_claim_email_receipt_lease(
    pool: &PgPool,
    invoice_id: &str,
) -> Result<EmailReceiptClaim, ServerError> {
    let claimed: Option<String> = sqlx::query_scalar(
        "UPDATE invoices
         SET email_receipt_claimed_at = NOW()
         WHERE id = $1
           AND status IN ('confirmed', 'overpaid')
           AND email_receipt_sent_at IS NULL
           AND (email_receipt_claimed_at IS NULL OR email_receipt_claimed_at < NOW() - INTERVAL '120 seconds')
         RETURNING id",
    )
    .bind(invoice_id)
    .fetch_optional(pool)
    .await?;
    if claimed.is_some() {
        return Ok(EmailReceiptClaim::Claimed);
    }

    let state: Option<(String, bool, bool)> = sqlx::query_as(
        "SELECT status,
                email_receipt_sent_at IS NOT NULL,
                email_receipt_claimed_at IS NOT NULL AND email_receipt_claimed_at >= NOW() - INTERVAL '120 seconds'
         FROM invoices WHERE id = $1",
    )
    .bind(invoice_id)
    .fetch_optional(pool)
    .await?;

    Ok(match state {
        Some((_, true, _)) => EmailReceiptClaim::AlreadySent,
        Some((st, false, _)) if matches!(st.as_str(), "confirmed" | "overpaid") => {
            EmailReceiptClaim::InProgress
        }
        _ => EmailReceiptClaim::NotPaid,
    })
}

/// Returns `true` if the durable zero-PII email receipt marker is already finalized on `invoice_id`.
pub async fn is_email_receipt_sent(pool: &PgPool, invoice_id: &str) -> Result<bool, ServerError> {
    let sent: Option<bool> =
        sqlx::query_scalar("SELECT email_receipt_sent_at IS NOT NULL FROM invoices WHERE id = $1")
            .bind(invoice_id)
            .fetch_optional(pool)
            .await?;
    Ok(sent.unwrap_or(false))
}

/// Finalizes the durable once-per-invoice email receipt marker AFTER relay acceptance.
pub async fn mark_email_receipt_sent(pool: &PgPool, invoice_id: &str) -> Result<(), ServerError> {
    sqlx::query(
        "UPDATE invoices
         SET email_receipt_sent_at = COALESCE(email_receipt_sent_at, NOW()),
             email_receipt_claimed_at = NULL
         WHERE id = $1",
    )
    .bind(invoice_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Releases an active in-progress lease on clean pre-delivery rejection (never clears a finalized sent marker).
pub async fn release_email_receipt_lease(
    pool: &PgPool,
    invoice_id: &str,
) -> Result<(), ServerError> {
    sqlx::query(
        "UPDATE invoices
         SET email_receipt_claimed_at = NULL
         WHERE id = $1 AND email_receipt_sent_at IS NULL",
    )
    .bind(invoice_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// If `child_invoice_id` is a delta top-up whose parent invoice also settled, returns that parent row.
pub async fn get_settled_parent_invoice(
    pool: &PgPool,
    child_invoice_id: &str,
) -> Result<Option<InvoiceRow>, ServerError> {
    let parent_id: Option<String> = sqlx::query_scalar(
        "SELECT parent_invoice_id FROM invoices WHERE id = $1 AND parent_invoice_id IS NOT NULL",
    )
    .bind(child_invoice_id)
    .fetch_optional(pool)
    .await?
    .flatten();
    let Some(pid) = parent_id else {
        return Ok(None);
    };
    let Some(parent) = get_invoice_by_id(pool, &pid).await? else {
        return Ok(None);
    };
    if matches!(parent.status.as_str(), "confirmed" | "overpaid") {
        Ok(Some(parent))
    } else {
        Ok(None)
    }
}

/// Persisted invoice row returned to API, SSE, Accsell bridge, and checkout UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvoiceRow {
    pub id: String,
    pub merchant_id: String,
    pub external_order_id: Option<String>,
    pub payment_link_id: Option<String>,
    pub parent_invoice_id: Option<String>,
    pub status: String,
    pub base_usd_cents: i64,
    pub quoted_usd_cents: i64,
    pub network_fee_usd_cents: i64,
    pub network_fee_atomic: String,
    pub fee_source: Option<String>,
    pub tolerance_cents: i64,
    pub chain: Option<String>,
    pub asset: Option<String>,
    pub deposit_address: Option<String>,
    pub ton_memo: Option<String>,
    pub hd_derivation_index: Option<i32>,
    pub expected_atomic: Option<String>,
    pub received_atomic: String,
    pub oracle_price_usd_micros: Option<i64>,
    pub rail_switch_count: i16,
    pub signed_receipt_paseto: Option<String>,
    pub return_url: Option<String>,
    pub airlock_mode: String,
    pub airlock_status: String,
    pub risk_score: Option<i16>,
    pub order_context_title: Option<String>,
    pub order_context_image_url: Option<String>,
    pub masked_buyer_hint: Option<String>,
    pub creator_ip_hash: Option<String>,
    pub sweep_tx_hash: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub late_grace_until: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub confirmed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl InvoiceRow {
    pub fn parsed_state(&self) -> Result<InvoiceState, ServerError> {
        let quoted = format!("\"{}\"", self.status);
        serde_json::from_str(&quoted).map_err(|_| ServerError::Conflict("unknown invoice status"))
    }
}

/// Shareable payment link (`/l/{id}`) persisted in `payment_links`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentLinkRow {
    pub id: String,
    pub merchant_id: String,
    pub title: String,
    pub description: Option<String>,
    pub fixed_usd_cents: Option<i64>,
    pub require_customer_note: bool,
    pub customer_note_label: Option<String>,
    pub active: bool,
    pub max_uses: Option<i32>,
    pub used_count: i32,
    pub min_usd_cents: i64,
    pub max_usd_cents: i64,
    pub paid_uses: i32,
    pub max_active_unpaid: i32,
    pub allowed_rails: Option<Vec<String>>,
    pub require_pre_screen: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

/// Live network fee passed from `FeeStore` when quoting an invoice on a specific rail.
#[derive(Debug, Clone, Copy, Default)]
pub struct QuotedNetworkFee {
    pub fee_usd_cents: u64,
    pub fee_source: Option<&'static str>,
}

/// Input to create an idempotent invoice with optional immediate rail allocation.
#[derive(Debug, Clone)]
pub struct CreateInvoiceParams {
    pub merchant_id: String,
    pub external_order_id: Option<String>,
    pub payment_link_id: Option<String>,
    pub base_usd_cents: UsdCents,
    pub initial_rail: Option<(PaymentRail, u128)>,
    pub network_fee: QuotedNetworkFee,
    pub return_url: Option<String>,
    pub order_context_title: Option<String>,
    pub order_context_image_url: Option<String>,
    pub masked_buyer_hint: Option<String>,
    pub creator_ip_hash: Option<String>,
}

/// Verified on-chain transfer payload handed to atomic PostgreSQL settlement.
#[derive(Debug, Clone)]
pub struct IncomingSettlement {
    pub chain: Chain,
    pub asset: Asset,
    pub tx_hash: String,
    pub log_index: u32,
    pub ton_lt: Option<i64>,
    pub ton_msg_hash: Option<String>,
    pub block_number: u64,
    pub block_hash: String,
    pub block_timestamp: OffsetDateTime,
    pub from_address: Option<String>,
    pub to_address: String,
    pub contract_address: Option<String>,
    pub amount_atomic: AtomicAmount,
    pub quorum_providers: Vec<String>,
}

/// Outcome of an atomic settlement transaction.
#[derive(Debug, Clone, Serialize)]
pub struct SettlementOutcome {
    pub invoice: InvoiceRow,
    pub delta_topup_invoice_id: Option<String>,
    pub duplicate_tx_ignored: bool,
}

/// Idempotently creates an invoice (returning existing active invoice if `external_order_id` matches!).
/// If `initial_rail` is provided, atomically allocates either a never-reused watch-only HD Airlock child
/// (`hd_per_invoice`) OR a `$0.05`-spaced non-overlapping slot on `airlock_pool`/`static_pool`!
#[allow(clippy::too_many_lines)]
pub async fn create_invoice_tx(
    pool: &PgPool,
    wallets: &WalletRegistry,
    params: CreateInvoiceParams,
) -> Result<(InvoiceRow, Option<CheckoutQuote>), ServerError> {
    let invoice_id = generate_opaque_id("inv")?;
    let ton_memo = Some(format!("CP-{}", invoice_id[4..12].to_ascii_uppercase()));
    let now = OffsetDateTime::now_utc();
    let expires_at = now + Duration::minutes(15);
    let late_grace_until = now + Duration::hours(24);

    let mut tx = pool.begin().await?;
    let mut built_quote: Option<CheckoutQuote> = None;
    let mut airlock_mode = "static_pool";
    let mut hd_idx: Option<i32> = None;
    let mut fee_cents_i64 = 0_i64;
    let mut fee_atomic_s = "0".to_owned();
    let mut fee_source_s: Option<&'static str> = None;

    let (status_str, quoted_cents, chain_s, asset_s, addr_s, exp_atomic_s, price_i64) =
        if let Some((rail, price_micros)) = params.initial_rail {
            let alloc = allocate_deposit_slot_tx(
                &mut tx,
                wallets,
                rail,
                params.base_usd_cents,
                params.network_fee,
                price_micros,
                ton_memo.as_deref(),
                None,
            )
            .await?;
            airlock_mode = alloc.airlock_mode;
            hd_idx = alloc.hd_derivation_index;
            fee_cents_i64 = i64::try_from(alloc.network_fee_usd_cents).unwrap_or(i64::MAX);
            fee_atomic_s = alloc.network_fee_atomic.to_string();
            fee_source_s = alloc.fee_source;
            let q = alloc.quote;
            let out = (
                "awaiting_payment",
                i64::try_from(q.quoted_usd_cents.raw()).unwrap_or(i64::MAX),
                Some(q.chain.as_str().to_owned()),
                Some(q.asset.as_str().to_owned()),
                Some(q.deposit_address.clone()),
                Some(q.expected_atomic.raw().to_string()),
                Some(i64::try_from(price_micros).unwrap_or(i64::MAX)),
            );
            built_quote = Some(q);
            out
        } else {
            (
                "created",
                i64::try_from(params.base_usd_cents.raw()).unwrap_or(i64::MAX),
                None,
                None,
                None,
                None,
                None,
            )
        };

    let base_i64 = i64::try_from(params.base_usd_cents.raw()).unwrap_or(i64::MAX);
    let tol_i64 = if params.initial_rail.is_some() && airlock_mode != "hd_per_invoice" {
        0_i64
    } else {
        i64::try_from(DEFAULT_TOLERANCE_CENTS).unwrap_or(2)
    };
    let insert_res = sqlx::query(concat!(
        "INSERT INTO invoices (id, merchant_id, external_order_id, payment_link_id, status, \
         base_usd_cents, quoted_usd_cents, network_fee_usd_cents, network_fee_atomic, fee_source, \
         tolerance_cents, chain, asset, deposit_address, \
         ton_memo, hd_derivation_index, expected_atomic, oracle_price_usd_micros, return_url, \
         airlock_mode, airlock_status, order_context_title, order_context_image_url, masked_buyer_hint, creator_ip_hash, \
         expires_at, late_grace_until) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::numeric,$10,$11,$12,$13,$14,$15,$16,$17::numeric,$18,$19,$20,'pending_screening',$21,$22,$23,$24,$25,$26) \
         RETURNING ",
        invoice_cols!()
    ))
        .bind(&invoice_id)
        .bind(&params.merchant_id)
        .bind(&params.external_order_id)
        .bind(&params.payment_link_id)
        .bind(status_str)
        .bind(base_i64)
        .bind(quoted_cents)
        .bind(fee_cents_i64)
        .bind(&fee_atomic_s)
        .bind(fee_source_s)
        .bind(tol_i64)
        .bind(&chain_s)
        .bind(&asset_s)
        .bind(&addr_s)
        .bind(&ton_memo)
        .bind(hd_idx)
        .bind(&exp_atomic_s)
        .bind(price_i64)
        .bind(&params.return_url)
        .bind(airlock_mode)
        .bind(&params.order_context_title)
        .bind(&params.order_context_image_url)
        .bind(&params.masked_buyer_hint)
        .bind(&params.creator_ip_hash)
        .bind(expires_at)
        .bind(late_grace_until)
        .fetch_one(&mut *tx)
        .await;

    let row = match insert_res {
        Ok(pg_row) => map_invoice_row(&pg_row),
        Err(err) => {
            if let Some(ext_id) = &params.external_order_id
                && is_pg_unique_violation(&err)
            {
                let _ = tx.rollback().await;
                if let Some(existing) =
                    find_invoice_by_external_order(pool, &params.merchant_id, ext_id).await?
                {
                    return Ok((existing, None));
                }
            }
            return Err(ServerError::Db(err));
        }
    };

    append_audit_log_tx(
        &mut tx,
        "system",
        "invoice.created",
        &invoice_id,
        &serde_json::json!({
            "base_usd_cents": base_i64,
            "quoted_usd_cents": quoted_cents,
            "chain": chain_s,
            "asset": asset_s,
            "airlock_mode": airlock_mode,
            "hd_derivation_index": hd_idx
        }),
    )
    .await?;

    tx.commit().await?;
    Ok((row, built_quote))
}

/// Pre-payment coin/network switching (up to `MAX_RAIL_SWITCHES`).
/// Enforces FSM state unconditionally before checking same-rail idempotency so settled,
/// expired, or quarantined invoices can never be reset back to `awaiting_payment`.
pub async fn select_rail_tx(
    pool: &PgPool,
    wallets: &WalletRegistry,
    invoice_id: &str,
    rail: PaymentRail,
    network_fee: QuotedNetworkFee,
    price_micros: u128,
) -> Result<(InvoiceRow, Option<CheckoutQuote>), ServerError> {
    let mut tx = pool.begin().await?;
    let current = fetch_invoice_for_update(&mut tx, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    let state = current.parsed_state()?;
    if !state.allows_rail_switch() {
        return Err(ServerError::Types(
            cryptopay_types::TypesError::InvalidTransition {
                from: state,
                to: InvoiceState::AwaitingPayment,
            },
        ));
    }

    let same_rail_already = current.chain.as_deref() == Some(rail.chain.as_str())
        && current.asset.as_deref() == Some(rail.asset.as_str());
    if same_rail_already && state == InvoiceState::AwaitingPayment {
        tx.commit().await?;
        return Ok((current, None));
    }

    let cur_switches = u8::try_from(current.rail_switch_count.max(0)).unwrap_or(u8::MAX);
    let next_switches = if state == InvoiceState::Created {
        cur_switches
    } else {
        state.check_rail_switch(cur_switches)?
    };
    let base_cents = UsdCents::new(u64::try_from(current.base_usd_cents).unwrap_or(0))?;

    let alloc = allocate_deposit_slot_tx(
        &mut tx,
        wallets,
        rail,
        base_cents,
        network_fee,
        price_micros,
        current.ton_memo.as_deref(),
        Some(invoice_id),
    )
    .await?;
    let quote = alloc.quote;

    let tol_i64 = if alloc.airlock_mode == "hd_per_invoice" {
        i64::try_from(DEFAULT_TOLERANCE_CENTS).unwrap_or(2)
    } else {
        0_i64
    };
    sqlx::query(
        r"
        UPDATE invoices
        SET status = 'awaiting_payment',
            chain = $2,
            asset = $3,
            deposit_address = $4,
            hd_derivation_index = $5,
            airlock_mode = $6,
            quoted_usd_cents = $7,
            network_fee_usd_cents = $8,
            network_fee_atomic = $9::numeric,
            fee_source = $10,
            expected_atomic = $11::numeric,
            oracle_price_usd_micros = $12,
            rail_switch_count = $13,
            tolerance_cents = $14,
            updated_at = NOW()
        WHERE id = $1
        ",
    )
    .bind(invoice_id)
    .bind(quote.chain.as_str())
    .bind(quote.asset.as_str())
    .bind(&quote.deposit_address)
    .bind(alloc.hd_derivation_index)
    .bind(alloc.airlock_mode)
    .bind(i64::try_from(quote.quoted_usd_cents.raw()).unwrap_or(i64::MAX))
    .bind(i64::try_from(alloc.network_fee_usd_cents).unwrap_or(i64::MAX))
    .bind(alloc.network_fee_atomic.to_string())
    .bind(alloc.fee_source)
    .bind(quote.expected_atomic.raw().to_string())
    .bind(i64::try_from(price_micros).unwrap_or(i64::MAX))
    .bind(i16::from(next_switches))
    .bind(tol_i64)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    let updated = get_invoice_by_id(pool, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    Ok((updated, Some(quote)))
}

/// Renews an unpaid expired invoice with a fresh 15-minute window and current quote
/// (permitted only when `status == 'expired'`, `received_atomic == '0'`, and `renew_count < 3`).
pub async fn renew_expired_invoice_tx(
    pool: &PgPool,
    wallets: &WalletRegistry,
    invoice_id: &str,
    network_fee: QuotedNetworkFee,
    price_micros: Option<u128>,
) -> Result<InvoiceRow, ServerError> {
    let mut tx = pool.begin().await?;
    let cur = fetch_invoice_for_update(&mut tx, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    if cur.parsed_state()? != InvoiceState::Expired || cur.received_atomic != "0" {
        return Err(ServerError::Conflict(
            "only unpaid expired invoices can be renewed",
        ));
    }
    let renew_count: i16 = sqlx::query_scalar("SELECT renew_count FROM invoices WHERE id = $1")
        .bind(invoice_id)
        .fetch_one(&mut *tx)
        .await?;
    if renew_count >= i16::from(MAX_INVOICE_RENEWS) {
        return Err(ServerError::Conflict("invoice renewal limit reached"));
    }
    let now = OffsetDateTime::now_utc();
    let new_exp = now + Duration::minutes(15);
    let new_grace = now + Duration::hours(24);
    let base_cents = UsdCents::new(u64::try_from(cur.base_usd_cents).unwrap_or(0))?;

    if let (Some(cs), Some(as_s), Some(pm)) =
        (cur.chain.as_deref(), cur.asset.as_deref(), price_micros)
        && let (Ok(chain), Ok(asset)) = (
            serde_json::from_str::<Chain>(&format!("\"{cs}\"")),
            serde_json::from_str::<Asset>(&format!("\"{as_s}\"")),
        )
    {
        let rail = PaymentRail { chain, asset };
        let alloc =
            reallocate_for_renewal_tx(&mut tx, wallets, &cur, rail, base_cents, network_fee, pm)
                .await?;
        let q = alloc.quote;
        let tol_i64 = if alloc.airlock_mode == "hd_per_invoice" {
            i64::try_from(DEFAULT_TOLERANCE_CENTS).unwrap_or(2)
        } else {
            0_i64
        };
        sqlx::query(
            "UPDATE invoices SET status = 'awaiting_payment', deposit_address = $2, \
             hd_derivation_index = $3, airlock_mode = $4, quoted_usd_cents = $5, \
             network_fee_usd_cents = $6, network_fee_atomic = $7::numeric, fee_source = $8, \
             expected_atomic = $9::numeric, oracle_price_usd_micros = $10, tolerance_cents = $11, \
             renew_count = renew_count + 1, expires_at = $12, late_grace_until = $13, updated_at = NOW() WHERE id = $1",
        )
        .bind(invoice_id)
        .bind(&q.deposit_address)
        .bind(alloc.hd_derivation_index)
        .bind(alloc.airlock_mode)
        .bind(i64::try_from(q.quoted_usd_cents.raw()).unwrap_or(i64::MAX))
        .bind(i64::try_from(alloc.network_fee_usd_cents).unwrap_or(i64::MAX))
        .bind(alloc.network_fee_atomic.to_string())
        .bind(alloc.fee_source)
        .bind(q.expected_atomic.raw().to_string())
        .bind(i64::try_from(pm).unwrap_or(i64::MAX))
        .bind(tol_i64)
        .bind(new_exp)
        .bind(new_grace)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            "UPDATE invoices SET status = 'created', renew_count = renew_count + 1, \
             expires_at = $2, late_grace_until = $3, updated_at = NOW() WHERE id = $1",
        )
        .bind(invoice_id)
        .bind(new_exp)
        .bind(new_grace)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    get_invoice_by_id(pool, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)
}

async fn reallocate_for_renewal_tx(
    tx: &mut Transaction<'_, Postgres>,
    wallets: &WalletRegistry,
    cur: &InvoiceRow,
    rail: PaymentRail,
    base_cents: UsdCents,
    network_fee: QuotedNetworkFee,
    pm: u128,
) -> Result<AllocatedDeposit, ServerError> {
    if cur.airlock_mode == "hd_per_invoice"
        && let (Some(existing_addr), Some(existing_idx)) =
            (cur.deposit_address.as_deref(), cur.hd_derivation_index)
        && let Ok(parsed_addr) = parse_canonical_addr_for_chain(rail.chain, existing_addr)
    {
        let (subtotal_cents, fee_atomic) =
            compute_subtotal_and_fee_atomic(rail, base_cents, network_fee, pm)?;
        let q = build_checkout_quote(
            rail,
            subtotal_cents,
            &[],
            pm,
            parsed_addr,
            cur.ton_memo.as_deref(),
            false,
        )?;
        return Ok(AllocatedDeposit {
            quote: q,
            airlock_mode: "hd_per_invoice",
            hd_derivation_index: Some(existing_idx),
            network_fee_usd_cents: network_fee.fee_usd_cents,
            network_fee_atomic: fee_atomic,
            fee_source: network_fee.fee_source,
        });
    }
    allocate_deposit_slot_tx(
        tx,
        wallets,
        rail,
        base_cents,
        network_fee,
        pm,
        cur.ton_memo.as_deref(),
        Some(&cur.id),
    )
    .await
}

/// Backward-compatible wrapper calling [`settle_transfer_with_risk_tx`] with a clean `Green/0` verdict.
pub async fn settle_transfer_tx(
    pool: &PgPool,
    keys: &RuntimeKeys,
    invoice_id: &str,
    transfer: &IncomingSettlement,
) -> Result<SettlementOutcome, ServerError> {
    let clean = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: Vec::new(),
    };
    settle_transfer_with_risk_tx(pool, keys, invoice_id, transfer, &clean, &[], None).await
}

/// Atomically settles a 2-of-N Quorum-verified on-chain transfer with full v5.4 AML Risk Gate,
/// Airlock Quarantine isolation, Deadlock-Free Delta Top-Up Parent Auto-Settlement (`ORDER BY id ASC`),
/// Volatile-Coin Late-Payment FX Slippage Guard (`> 2%` adverse drop), and `paid_uses` tracking!
#[allow(clippy::too_many_lines)]
pub async fn settle_transfer_with_risk_tx(
    pool: &PgPool,
    keys: &RuntimeKeys,
    invoice_id: &str,
    transfer: &IncomingSettlement,
    verdict: &RiskVerdict,
    risk_sources: &[String],
    current_oracle_price_micros: Option<u128>,
) -> Result<SettlementOutcome, ServerError> {
    // Peek parent_invoice_id BEFORE locking so (parent, child) are ALWAYS locked in ascending ID order (zero deadlocks!)
    let parent_id_opt: Option<String> =
        sqlx::query_scalar("SELECT parent_invoice_id FROM invoices WHERE id = $1")
            .bind(invoice_id)
            .fetch_optional(pool)
            .await?
            .flatten();

    let mut tx = pool.begin().await?;
    let (inv, parent_opt) = if let Some(ref pid) = parent_id_opt {
        let rows = sqlx::query(concat!(
            "SELECT ",
            invoice_cols!(),
            " FROM invoices WHERE id IN ($1, $2) ORDER BY id ASC FOR UPDATE"
        ))
        .bind(invoice_id)
        .bind(pid)
        .fetch_all(&mut *tx)
        .await?;
        let mut child_row = None;
        let mut parent_row = None;
        for r in &rows {
            let mapped = map_invoice_row(r);
            if mapped.id == invoice_id {
                child_row = Some(mapped);
            } else if mapped.id == *pid {
                parent_row = Some(mapped);
            }
        }
        (child_row.ok_or(ServerError::NotFound)?, parent_row)
    } else {
        (
            fetch_invoice_for_update(&mut tx, invoice_id)
                .await?
                .ok_or(ServerError::NotFound)?,
            None,
        )
    };

    let cur_state = inv.parsed_state()?;

    // Cross-rail decimal race guard: immediately after acquiring `FOR UPDATE` on `inv`, verify
    // chain, asset, and canonicalized deposit_address still match the incoming transfer so a
    // concurrent `select_rail_tx` can NEVER settle an invoice across mismatched rails/decimals.
    if inv.chain.as_deref() != Some(transfer.chain.as_str())
        || inv.asset.as_deref() != Some(transfer.asset.as_str())
    {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "invoice rail (chain/asset) does not match transfer",
        ));
    }
    let inv_deposit_addr = inv
        .deposit_address
        .as_deref()
        .ok_or(ServerError::Conflict("invoice has no deposit address"))?;
    let inv_canon = parse_canonical_addr_for_chain(transfer.chain, inv_deposit_addr)
        .map_err(|_| ServerError::Conflict("invoice deposit address failed canonical parse"))?;
    let tx_canon =
        parse_canonical_addr_for_chain(transfer.chain, &transfer.to_address).map_err(|_| {
            ServerError::Conflict("transfer destination address failed canonical parse")
        })?;
    if inv_canon != tx_canon {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "invoice deposit address does not match transfer destination",
        ));
    }

    let expected_atomic: u128 = inv
        .expected_atomic
        .as_deref()
        .and_then(|s| s.parse().ok())
        .ok_or(ServerError::Conflict("invoice has no selected rail"))?;
    let prev_received: u128 = inv.received_atomic.parse().unwrap_or(0);
    let locked_price: u128 =
        u128::try_from(inv.oracle_price_usd_micros.unwrap_or(1_000_000).max(1))
            .unwrap_or(1_000_000);

    let Some(chain_tx_id) = insert_chain_tx_replay_safe(&mut tx, invoice_id, transfer).await?
    else {
        tx.commit().await?;
        return Ok(SettlementOutcome {
            invoice: inv,
            delta_topup_invoice_id: None,
            duplicate_tx_ignored: true,
        });
    };

    // Always persist immutable forensic AML verdict in `risk_assessments`!
    insert_risk_assessment_tx(
        &mut tx,
        Some(invoice_id),
        "post_deposit",
        transfer.chain,
        transfer.from_address.as_deref(),
        verdict,
        risk_sources,
    )
    .await?;

    let new_total = prev_received.saturating_add(transfer.amount_atomic.raw());

    // --- BRANCH A: AML QUARANTINE HOLD (`Orange` >= 60 or `Red` >= 80 / hard veto) ---
    // NEVER delivers goods, NEVER credits `merchant_cold_treasury`, NEVER marks `clean_ready_to_sweep`!
    if verdict.band.requires_quarantine() {
        let next_state = if cur_state == InvoiceState::Expired {
            cur_state
                .transition_to(InvoiceState::LatePaymentDetected)?
                .transition_to(InvoiceState::QuarantinedAmlHold)?
        } else if cur_state == InvoiceState::QuarantinedAmlHold {
            InvoiceState::QuarantinedAmlHold
        } else {
            cur_state.transition_to(InvoiceState::QuarantinedAmlHold)?
        };
        let _ = next_state;
        sqlx::query(
            "UPDATE invoices SET status = 'quarantined_aml_hold', airlock_status = 'quarantined_burned', \
             risk_score = GREATEST(COALESCE(risk_score, 0), $2), received_atomic = $3::numeric, updated_at = NOW() WHERE id = $1",
        )
        .bind(invoice_id)
        .bind(i16::from(verdict.score))
        .bind(new_total.to_string())
        .execute(&mut *tx)
        .await?;

        // Reclassify any prior clean `merchant_cold_treasury` balance on this invoice (e.g., post-settlement
        // late taint injection on an unswept Airlock address) into `aml_quarantine_escrow` so tainted
        // funds NEVER remain credited in clean treasury!
        reclassify_treasury_to_quarantine_tx(
            &mut tx,
            invoice_id,
            chain_tx_id,
            transfer.asset.as_str(),
            "post-settlement taint reclassification",
        )
        .await?;

        // Zero-Contamination Taint Propagation: if this quarantined deposit arrived on a Delta Top-Up
        // child sharing its parent's Airlock address, atomically burn & quarantine the parent too,
        // moving the parent's prior clean treasury balance into `aml_quarantine_escrow`!
        if let Some(ref parent) = parent_opt {
            sqlx::query(
                "UPDATE invoices SET status = 'quarantined_aml_hold', airlock_status = 'quarantined_burned', \
                 risk_score = GREATEST(COALESCE(risk_score, 0), $2), updated_at = NOW() WHERE id = $1",
            )
            .bind(&parent.id)
            .bind(i16::from(verdict.score))
            .execute(&mut *tx)
            .await?;
            reclassify_treasury_to_quarantine_tx(
                &mut tx,
                &parent.id,
                chain_tx_id,
                transfer.asset.as_str(),
                "delta child taint propagation to parent",
            )
            .await?;
            insert_risk_assessment_tx(
                &mut tx,
                Some(&parent.id),
                "post_deposit",
                transfer.chain,
                transfer.from_address.as_deref(),
                verdict,
                risk_sources,
            )
            .await?;
        }

        // Isolated escrow accounting: NEVER touches merchant_cold_treasury!
        let grp = Uuid::new_v4();
        let amt_s = transfer.amount_atomic.raw().to_string();
        insert_ledger_row(
            &mut tx,
            grp,
            invoice_id,
            chain_tx_id,
            "customer_receivable",
            "debit",
            transfer.asset.as_str(),
            &amt_s,
            "quarantined on-chain deposit",
        )
        .await?;
        insert_ledger_row(
            &mut tx,
            grp,
            invoice_id,
            chain_tx_id,
            "aml_quarantine_escrow",
            "credit",
            transfer.asset.as_str(),
            &amt_s,
            "isolated airlock aml quarantine",
        )
        .await?;

        if let Some(target_url) = &keys.webhook_target_url {
            enqueue_settlement_webhook_tx(
                &mut tx,
                &inv,
                transfer,
                "invoice.quarantined_aml",
                "quarantined_aml_hold",
                new_total,
                None,
                target_url,
            )
            .await?;
        }
        append_audit_log_tx(
            &mut tx,
            "aml_risk_gate",
            "invoice.quarantined_aml",
            invoice_id,
            &serde_json::json!({
                "tx_hash": transfer.tx_hash,
                "from": transfer.from_address,
                "score": verdict.score,
                "band": verdict.band.as_str(),
                "hard_veto": verdict.hard_veto,
                "reasons": verdict.reasons,
            }),
        )
        .await?;
        tx.commit().await?;
        let updated = get_invoice_by_id(pool, invoice_id)
            .await?
            .ok_or(ServerError::NotFound)?;
        return Ok(SettlementOutcome {
            invoice: updated,
            delta_topup_invoice_id: None,
            duplicate_tx_ignored: false,
        });
    }

    // --- BRANCH B: CLEAN / STEP-UP SETTLEMENT ---
    // NEVER allow Branch B to launder an already quarantined or burned invoice back into a settled/clean state!
    if cur_state == InvoiceState::QuarantinedAmlHold || inv.airlock_status == "quarantined_burned" {
        tx.rollback().await?;
        return Err(ServerError::Conflict(
            "quarantined or burned invoice cannot be settled by subsequent transfers",
        ));
    }

    let rail_spec = PaymentRail {
        chain: transfer.chain,
        asset: transfer.asset,
    }
    .spec()?;
    let tol_cents = u64::try_from(inv.tolerance_cents.max(0)).unwrap_or(DEFAULT_TOLERANCE_CENTS);
    let mut eff_price = if transfer.asset.is_stablecoin() {
        1_000_000
    } else {
        locked_price
    };
    let mut eff_expected_atomic = expected_atomic;

    // Late-payment volatile-coin FX slippage guard (> 2% adverse drop reprices base + network fee)
    if cur_state == InvoiceState::Expired
        && !transfer.asset.is_stablecoin()
        && let Some(cur_price) = current_oracle_price_micros
        && let Ok(base_u64) = u64::try_from(inv.base_usd_cents.max(1))
        && let Ok(fee_u64) = u64::try_from(inv.network_fee_usd_cents.max(0))
        && let Some(subtotal_u64) = base_u64.checked_add(fee_u64)
        && let Some(repriced) = compute_late_volatile_reprice_atomic(
            subtotal_u64,
            rail_spec.decimals,
            locked_price,
            cur_price,
        )
        && repriced.raw() > expected_atomic
    {
        eff_expected_atomic = repriced.raw();
        eff_price = cur_price;
    }

    let tol_atomic =
        compute_invoice_tolerance_atomic(transfer.asset, rail_spec.decimals, tol_cents, eff_price)?;
    let eval = evaluate_atomic_payment(
        AtomicAmount(eff_expected_atomic),
        AtomicAmount(new_total),
        tol_atomic,
    );

    let prev_overpaid = if prev_received > eff_expected_atomic.saturating_add(tol_atomic.raw()) {
        prev_received.saturating_sub(eff_expected_atomic)
    } else {
        0_u128
    };
    let (target_state, event_type, incremental_overpaid) = match eval {
        AtomicPaymentMatch::Exact | AtomicPaymentMatch::WithinTolerance { .. } => {
            (InvoiceState::Confirmed, "invoice.confirmed", 0_u128)
        }
        AtomicPaymentMatch::Overpaid { excess_atomic } => (
            InvoiceState::Overpaid,
            "invoice.overpaid",
            excess_atomic.saturating_sub(prev_overpaid),
        ),
        AtomicPaymentMatch::Underpaid { .. } => {
            (InvoiceState::Underpaid, "invoice.underpaid", 0_u128)
        }
    };

    let next_state = if cur_state == InvoiceState::Expired {
        cur_state
            .transition_to(InvoiceState::LatePaymentDetected)?
            .transition_to(target_state)?
    } else if cur_state.is_settled() {
        cur_state
    } else {
        cur_state.transition_to(target_state)?
    };
    let next_status_str = serde_json::to_value(next_state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "confirmed".to_owned());

    // ONLY Green (`0..=29`) scores clear automatically into `clean_ready_to_sweep`.
    // Yellow (`30..=59`) step-up deposits stay in `pending_screening` and NEVER sweep silently!
    // Never overwrite `quarantined_burned`, never lower existing `risk_score`, and when already
    // settled, NEVER promote `pending_screening` or `swept_to_cold` back to `clean_ready_to_sweep`.
    let effective_risk_score = inv.risk_score.unwrap_or(0).max(i16::from(verdict.score));
    let next_airlock_status = if inv.airlock_status == "quarantined_burned" {
        "quarantined_burned"
    } else if cur_state.is_settled() {
        match inv.airlock_status.as_str() {
            "swept_to_cold" => "swept_to_cold",
            "pending_screening" => "pending_screening",
            "clean_ready_to_sweep" => {
                if verdict.band.is_clean_for_sweep() && effective_risk_score < 30 {
                    "clean_ready_to_sweep"
                } else {
                    "pending_screening"
                }
            }
            other => other,
        }
    } else if next_state.is_settled() {
        if verdict.band.is_clean_for_sweep() && effective_risk_score < 30 {
            "clean_ready_to_sweep"
        } else {
            "pending_screening"
        }
    } else {
        inv.airlock_status.as_str()
    };

    let receipt_token =
        maybe_issue_receipt(keys, &inv, invoice_id, transfer, next_state, new_total)?;
    sqlx::query(
        "UPDATE invoices SET status = $2, received_atomic = $3::numeric, \
         airlock_status = $4, risk_score = GREATEST(COALESCE(risk_score, 0), $5), \
         signed_receipt_paseto = COALESCE($6, signed_receipt_paseto), \
         confirmed_at = CASE WHEN $7 AND confirmed_at IS NULL THEN NOW() ELSE confirmed_at END, \
         updated_at = NOW() WHERE id = $1",
    )
    .bind(invoice_id)
    .bind(&next_status_str)
    .bind(new_total.to_string())
    .bind(next_airlock_status)
    .bind(effective_risk_score)
    .bind(&receipt_token)
    .bind(next_state.is_settled())
    .execute(&mut *tx)
    .await?;

    // Increment payment_links.paid_uses once on initial settlement.
    if next_state.is_settled()
        && !cur_state.is_settled()
        && let Some(ref link_id) = inv.payment_link_id
    {
        sqlx::query(
            "UPDATE payment_links SET paid_uses = paid_uses + 1, updated_at = NOW() \
             WHERE id = $1 AND (max_uses IS NULL OR paid_uses < max_uses)",
        )
        .bind(link_id)
        .execute(&mut *tx)
        .await?;
    }

    let fee_reserve_alloc = if next_state.is_settled() && !cur_state.is_settled() {
        let inv_fee = inv.network_fee_atomic.parse::<u128>().unwrap_or(0);
        let settled_net = new_total.saturating_sub(new_total.saturating_sub(eff_expected_atomic));
        inv_fee.min(settled_net)
    } else {
        0_u128
    };
    record_double_entry_ledger(
        &mut tx,
        invoice_id,
        chain_tx_id,
        transfer,
        incremental_overpaid,
        fee_reserve_alloc,
    )
    .await?;
    let delta_id = if let AtomicPaymentMatch::Underpaid { shortfall_atomic } = eval {
        spawn_delta_topup_tx(
            &mut tx,
            &inv,
            transfer,
            shortfall_atomic,
            eff_price,
            rail_spec.decimals,
        )
        .await?
    } else {
        None
    };

    if let Some(target_url) = &keys.webhook_target_url {
        enqueue_settlement_webhook_tx(
            &mut tx,
            &inv,
            transfer,
            event_type,
            &next_status_str,
            new_total,
            delta_id.as_deref(),
            target_url,
        )
        .await?;
    }

    // Settle parent invoice atomically when a delta top-up child completes it.
    if next_state.is_settled()
        && let Some(parent) = parent_opt
        && parent.parsed_state()? == InvoiceState::Underpaid
    {
        let effective_child_score = inv.risk_score.unwrap_or(0).max(i16::from(verdict.score));
        let effective_child_clean = verdict.band.is_clean_for_sweep() && effective_child_score < 30;
        auto_settle_delta_parent_tx(
            &mut tx,
            keys,
            &parent,
            chain_tx_id,
            transfer,
            effective_child_score,
            effective_child_clean,
            new_total,
            incremental_overpaid,
            eff_price,
            rail_spec.decimals,
        )
        .await?;
    }

    append_audit_log_tx(
        &mut tx,
        "watcher_quorum",
        event_type,
        invoice_id,
        &serde_json::json!({
            "tx_hash": transfer.tx_hash,
            "log_index": transfer.log_index,
            "amount_atomic": transfer.amount_atomic.raw().to_string(),
            "quorum": transfer.quorum_providers,
            "risk_score": verdict.score,
            "risk_band": verdict.band.as_str(),
        }),
    )
    .await?;

    tx.commit().await?;
    let updated = get_invoice_by_id(pool, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    Ok(SettlementOutcome {
        invoice: updated,
        delta_topup_invoice_id: delta_id,
        duplicate_tx_ignored: false,
    })
}

#[allow(clippy::too_many_arguments)]
async fn auto_settle_delta_parent_tx(
    tx: &mut Transaction<'_, Postgres>,
    keys: &RuntimeKeys,
    parent: &InvoiceRow,
    child_chain_tx_id: i64,
    child_transfer: &IncomingSettlement,
    effective_child_score: i16,
    effective_child_clean: bool,
    child_received: u128,
    child_overpaid_already_booked: u128,
    eff_price: u128,
    decimals: u8,
) -> Result<(), ServerError> {
    let parent_expected: u128 = parent
        .expected_atomic
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let parent_prev: u128 = parent.received_atomic.parse().unwrap_or(0);
    let combined = parent_prev.saturating_add(child_received);
    let tol_cents = u64::try_from(parent.tolerance_cents.max(0)).unwrap_or(DEFAULT_TOLERANCE_CENTS);
    let tol_atomic =
        compute_invoice_tolerance_atomic(child_transfer.asset, decimals, tol_cents, eff_price)?;
    let p_eval = evaluate_atomic_payment(
        AtomicAmount(parent_expected),
        AtomicAmount(combined),
        tol_atomic,
    );
    let (p_state, p_event, parent_overpaid) = match p_eval {
        AtomicPaymentMatch::Exact | AtomicPaymentMatch::WithinTolerance { .. } => {
            (InvoiceState::Confirmed, "invoice.confirmed", 0_u128)
        }
        AtomicPaymentMatch::Overpaid { excess_atomic } => {
            (InvoiceState::Overpaid, "invoice.overpaid", excess_atomic)
        }
        AtomicPaymentMatch::Underpaid { .. } => return Ok(()),
    };
    let p_status_str = if p_state == InvoiceState::Overpaid {
        "overpaid"
    } else {
        "confirmed"
    };
    let p_receipt =
        maybe_issue_receipt(keys, parent, &parent.id, child_transfer, p_state, combined)?;
    let p_airlock = if parent.airlock_status == "quarantined_burned" {
        "quarantined_burned"
    } else if effective_child_clean && parent.risk_score.unwrap_or(0) < 30 {
        "clean_ready_to_sweep"
    } else {
        "pending_screening"
    };

    sqlx::query(
        "UPDATE invoices SET status = $2, received_atomic = $3::numeric, airlock_status = $4, \
         risk_score = GREATEST(COALESCE(risk_score, 0), $6), \
         signed_receipt_paseto = COALESCE($5, signed_receipt_paseto), \
         confirmed_at = COALESCE(confirmed_at, NOW()), updated_at = NOW() WHERE id = $1",
    )
    .bind(&parent.id)
    .bind(p_status_str)
    .bind(combined.to_string())
    .bind(p_airlock)
    .bind(&p_receipt)
    .bind(effective_child_score)
    .execute(&mut **tx)
    .await?;

    // Parent transitions from `underpaid` to settled for the first time here: allocate its quoted
    // live network fee reserve and only the incremental overpay excess not already booked on child.
    let parent_overpaid_delta = parent_overpaid.saturating_sub(child_overpaid_already_booked);
    let parent_fee = parent.network_fee_atomic.parse::<u128>().unwrap_or(0);
    let parent_fee_alloc = parent_fee.min(combined.saturating_sub(parent_overpaid));
    book_settlement_subaccounts_tx(
        tx,
        &parent.id,
        child_chain_tx_id,
        child_transfer.asset.as_str(),
        parent_overpaid_delta,
        parent_fee_alloc,
    )
    .await?;

    if let Some(ref link_id) = parent.payment_link_id {
        sqlx::query(
            "UPDATE payment_links SET paid_uses = paid_uses + 1, updated_at = NOW() \
             WHERE id = $1 AND (max_uses IS NULL OR paid_uses < max_uses)",
        )
        .bind(link_id)
        .execute(&mut **tx)
        .await?;
    }
    if let Some(target_url) = &keys.webhook_target_url {
        enqueue_settlement_webhook_tx(
            tx,
            parent,
            child_transfer,
            p_event,
            p_status_str,
            combined,
            None,
            target_url,
        )
        .await?;
    }
    append_audit_log_tx(
        tx,
        "delta_topup_settlement",
        p_event,
        &parent.id,
        &serde_json::json!({ "combined_received_atomic": combined.to_string(), "child_tx_hash": child_transfer.tx_hash }),
    )
    .await?;
    Ok(())
}

async fn insert_chain_tx_replay_safe(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    transfer: &IncomingSettlement,
) -> Result<Option<i64>, ServerError> {
    let row_id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO chain_txs (invoice_id, chain, asset, tx_hash, log_index, ton_lt, ton_msg_hash, \
         block_number, block_hash, block_timestamp, from_address, to_address, contract_address, \
         amount_atomic, quorum_providers, finalized, finalized_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::numeric,$15,TRUE,NOW()) \
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(invoice_id)
    .bind(transfer.chain.as_str())
    .bind(transfer.asset.as_str())
    .bind(&transfer.tx_hash)
    .bind(i32::try_from(transfer.log_index).unwrap_or(0))
    .bind(transfer.ton_lt)
    .bind(&transfer.ton_msg_hash)
    .bind(i64::try_from(transfer.block_number).unwrap_or(0))
    .bind(&transfer.block_hash)
    .bind(transfer.block_timestamp)
    .bind(&transfer.from_address)
    .bind(&transfer.to_address)
    .bind(&transfer.contract_address)
    .bind(transfer.amount_atomic.raw().to_string())
    .bind(&transfer.quorum_providers)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row_id)
}

fn maybe_issue_receipt(
    keys: &RuntimeKeys,
    inv: &InvoiceRow,
    invoice_id: &str,
    transfer: &IncomingSettlement,
    next_state: InvoiceState,
    new_total: u128,
) -> Result<Option<String>, ServerError> {
    if !next_state.is_settled() || inv.signed_receipt_paseto.is_some() {
        return Ok(inv.signed_receipt_paseto.clone());
    }
    let claims = PaymentReceiptClaims {
        invoice_id: invoice_id.to_owned(),
        chain: transfer.chain.as_str().to_owned(),
        asset: transfer.asset.as_str().to_owned(),
        deposit_address: transfer.to_address.clone(),
        atomic_amount: new_total.to_string(),
        tx_hash: transfer.tx_hash.clone(),
        log_index: transfer.log_index,
        confirmed_at_unix: OffsetDateTime::now_utc().unix_timestamp(),
    };
    Ok(Some(issue_signed_receipt(
        &keys.server_ed25519_seed,
        &keys.server_ed25519_pubkey,
        &claims,
    )?))
}

pub(crate) async fn book_settlement_subaccounts_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    chain_tx_id: i64,
    asset: &str,
    overpaid_excess: u128,
    network_fee_reserve: u128,
) -> Result<(), ServerError> {
    if overpaid_excess > 0 {
        let ex_group = Uuid::new_v4();
        let ex_str = overpaid_excess.to_string();
        insert_ledger_row(
            tx,
            ex_group,
            invoice_id,
            chain_tx_id,
            "merchant_cold_treasury",
            "debit",
            asset,
            &ex_str,
            "overpaid excess allocation",
        )
        .await?;
        insert_ledger_row(
            tx,
            ex_group,
            invoice_id,
            chain_tx_id,
            "overpaid_credit_due",
            "credit",
            asset,
            &ex_str,
            "customer overpay credit due",
        )
        .await?;
    }
    if network_fee_reserve > 0 {
        let fee_group = Uuid::new_v4();
        let fee_str = network_fee_reserve.to_string();
        insert_ledger_row(
            tx,
            fee_group,
            invoice_id,
            chain_tx_id,
            "merchant_cold_treasury",
            "debit",
            asset,
            &fee_str,
            "network fee reserve allocation",
        )
        .await?;
        insert_ledger_row(
            tx,
            fee_group,
            invoice_id,
            chain_tx_id,
            "network_fee_reserve",
            "credit",
            asset,
            &fee_str,
            "live network fee reserve",
        )
        .await?;
    }
    Ok(())
}

async fn record_double_entry_ledger(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    chain_tx_id: i64,
    transfer: &IncomingSettlement,
    overpaid_excess: u128,
    network_fee_reserve: u128,
) -> Result<(), ServerError> {
    let group_id = Uuid::new_v4();
    let amt_str = transfer.amount_atomic.raw().to_string();
    insert_ledger_row(
        tx,
        group_id,
        invoice_id,
        chain_tx_id,
        "customer_receivable",
        "debit",
        transfer.asset.as_str(),
        &amt_str,
        "on-chain deposit",
    )
    .await?;
    insert_ledger_row(
        tx,
        group_id,
        invoice_id,
        chain_tx_id,
        "merchant_cold_treasury",
        "credit",
        transfer.asset.as_str(),
        &amt_str,
        "cold treasury settlement",
    )
    .await?;
    book_settlement_subaccounts_tx(
        tx,
        invoice_id,
        chain_tx_id,
        transfer.asset.as_str(),
        overpaid_excess,
        network_fee_reserve,
    )
    .await
}

async fn spawn_delta_topup_tx(
    tx: &mut Transaction<'_, Postgres>,
    inv: &InvoiceRow,
    transfer: &IncomingSettlement,
    shortfall_atomic: u128,
    eff_price: u128,
    decimals: u8,
) -> Result<Option<String>, ServerError> {
    let sub_id = generate_opaque_id("inv")?;
    let scale = 10_u128.pow(u32::from(decimals));
    let is_hd = inv.airlock_mode == "hd_per_invoice";
    let child_tol_cents: u64 = if is_hd { DEFAULT_TOLERANCE_CENTS } else { 0 };
    let display_dec: u8 =
        if transfer.asset.is_stablecoin() || matches!(transfer.asset, Asset::Trx | Asset::Ton) {
            4
        } else {
            6
        };
    let bump_step = if is_hd {
        scale
            .saturating_mul(10_000)
            .div_ceil(eff_price.max(1))
            .max(1)
    } else {
        micro_step_atomic(decimals, display_dec)?
    };
    let child_tol =
        compute_invoice_tolerance_atomic(transfer.asset, decimals, child_tol_cents, eff_price)?
            .raw();

    let lock_key = format!(
        "slot:{}:{}:{}",
        transfer.chain.as_str(),
        transfer.asset.as_str(),
        transfer.to_address
    );
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(&lock_key)
        .execute(&mut **tx)
        .await?;

    let active_bands = load_active_slot_bands_tx(
        tx,
        PaymentRail {
            chain: transfer.chain,
            asset: transfer.asset,
        },
        &transfer.to_address,
        None,
    )
    .await?;

    // Always quantize to display_dec (ceiling) on BOTH HD and shared-pool delta top-ups so
    // `expected_atomic` matches the human-displayed decimal string and never triggers checkout anti-phishing alerts!
    let mut candidate_atomic = cryptopay_types::quantize_atomic_ceil(
        AtomicAmount(shortfall_atomic.max(1)),
        decimals,
        display_dec,
    )?
    .raw();
    let mut found_free = false;
    for _ in 0..200_u16 {
        let collides = active_bands.iter().any(|&(existing, existing_tol)| {
            existing.abs_diff(candidate_atomic) <= existing_tol.saturating_add(child_tol)
        });
        if !collides {
            found_free = true;
            break;
        }
        candidate_atomic = candidate_atomic.saturating_add(bump_step);
    }
    if !found_free {
        // Preserve the verified partial payment without inserting an ambiguous colliding child slot.
        return Ok(None);
    }

    let shortfall_cents = candidate_atomic
        .saturating_mul(eff_price)
        .div_ceil(scale.saturating_mul(10_000))
        .max(1);
    let sub_cents = i64::try_from(shortfall_cents).unwrap_or(1);
    let exp_at = OffsetDateTime::now_utc() + Duration::minutes(20);
    let grace_at = OffsetDateTime::now_utc() + Duration::hours(24);
    // Delta Top-Up children intentionally share the parent's deposit address; keep
    // `airlock_mode` distinct from `'hd_per_invoice'` so `idx_invoices_airlock_hd_address_unique`
    // continues to enforce 1:1 HD child ownership on primary invoices.
    let child_airlock_mode = if is_hd {
        "airlock_pool"
    } else {
        inv.airlock_mode.as_str()
    };
    sqlx::query(
        "INSERT INTO invoices (id, merchant_id, parent_invoice_id, status, base_usd_cents, quoted_usd_cents, \
         network_fee_usd_cents, network_fee_atomic, tolerance_cents, airlock_mode, \
         chain, asset, deposit_address, expected_atomic, oracle_price_usd_micros, expires_at, late_grace_until) \
         VALUES ($1,$2,$3,'awaiting_payment',$4,$4,0,0,$5,$6,$7,$8,$9,$10::numeric,$11,$12,$13)",
    )
    .bind(&sub_id)
    .bind(&inv.merchant_id)
    .bind(&inv.id)
    .bind(sub_cents)
    .bind(i64::try_from(child_tol_cents).unwrap_or(0))
    .bind(child_airlock_mode)
    .bind(transfer.chain.as_str())
    .bind(transfer.asset.as_str())
    .bind(&transfer.to_address)
    .bind(candidate_atomic.to_string())
    .bind(i64::try_from(eff_price).unwrap_or(1_000_000))
    .bind(exp_at)
    .bind(grace_at)
    .execute(&mut **tx)
    .await?;
    Ok(Some(sub_id))
}

pub(crate) async fn enqueue_generic_webhook_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    event_type: &str,
    target_url: &str,
    mut payload: serde_json::Value,
) -> Result<(), ServerError> {
    let ev_id = generate_opaque_id("evt")?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("event_id".to_owned(), serde_json::json!(ev_id));
        obj.insert("event_type".to_owned(), serde_json::json!(event_type));
    }
    sqlx::query(
        "INSERT INTO webhook_outbox (event_id, invoice_id, event_type, target_url, payload_json) VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(&ev_id)
    .bind(invoice_id)
    .bind(event_type)
    .bind(target_url)
    .bind(payload)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn enqueue_settlement_webhook_tx(
    tx: &mut Transaction<'_, Postgres>,
    inv: &InvoiceRow,
    transfer: &IncomingSettlement,
    event_type: &str,
    next_status_str: &str,
    new_total: u128,
    delta_id: Option<&str>,
    target_url: &str,
) -> Result<(), ServerError> {
    let ev_id = generate_opaque_id("evt")?;
    let payload = serde_json::json!({
        "event_id": ev_id,
        "event_type": event_type,
        "invoice_id": inv.id,
        "external_order_id": inv.external_order_id,
        "status": next_status_str,
        "chain": transfer.chain.as_str(),
        "asset": transfer.asset.as_str(),
        "tx_hash": transfer.tx_hash,
        "log_index": transfer.log_index,
        "received_atomic": new_total.to_string(),
        "delta_topup_invoice_id": delta_id,
    });
    sqlx::query(
        "INSERT INTO webhook_outbox (event_id, invoice_id, event_type, target_url, payload_json) VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(&ev_id)
    .bind(&inv.id)
    .bind(event_type)
    .bind(target_url)
    .bind(payload)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Persists customer browser E2E-encrypted metadata envelope on unpaid invoices only.
pub async fn save_customer_metadata(
    pool: &PgPool,
    invoice_id: &str,
    envelope: &CustomerMetadataEnvelope,
) -> Result<(), ServerError> {
    let val =
        serde_json::to_value(envelope).map_err(|_| ServerError::BadRequest("bad envelope"))?;
    let res = sqlx::query(
        "UPDATE invoices SET customer_metadata_envelope = $2, updated_at = NOW() \
         WHERE id = $1 AND status IN ('created', 'awaiting_payment', 'underpaid') \
           AND customer_metadata_envelope IS NULL",
    )
    .bind(invoice_id)
    .bind(val)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ServerError::Conflict(
            "invoice not found or already finalized",
        ));
    }
    Ok(())
}

/// Creates a standalone shareable payment link (`/l/{id}`).
pub async fn create_payment_link(
    pool: &PgPool,
    merchant_id: &str,
    title: &str,
    description: Option<&str>,
    fixed_usd_cents: Option<i64>,
    max_uses: Option<i32>,
) -> Result<PaymentLinkRow, ServerError> {
    let id = generate_opaque_id("lnk")?;
    sqlx::query(
        r"
        INSERT INTO payment_links (id, merchant_id, title, description, fixed_usd_cents, max_uses)
        VALUES ($1, $2, $3, $4, $5, $6)
        ",
    )
    .bind(&id)
    .bind(merchant_id)
    .bind(title)
    .bind(description)
    .bind(fixed_usd_cents)
    .bind(max_uses)
    .execute(pool)
    .await?;
    get_payment_link(pool, &id)
        .await?
        .ok_or(ServerError::NotFound)
}

pub async fn get_payment_link(
    pool: &PgPool,
    id: &str,
) -> Result<Option<PaymentLinkRow>, ServerError> {
    let row = sqlx::query(concat!(
        "SELECT ",
        link_cols!(),
        " FROM payment_links WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(map_payment_link_row))
}

pub(crate) fn map_payment_link_row(r: &sqlx::postgres::PgRow) -> PaymentLinkRow {
    PaymentLinkRow {
        id: r.get("id"),
        merchant_id: r.get("merchant_id"),
        title: r.get("title"),
        description: r.get("description"),
        fixed_usd_cents: r.get("fixed_usd_cents"),
        require_customer_note: r.get("require_customer_note"),
        customer_note_label: r.get("customer_note_label"),
        active: r.get("active"),
        max_uses: r.get("max_uses"),
        used_count: r.get("used_count"),
        min_usd_cents: r.get("min_usd_cents"),
        max_usd_cents: r.get("max_usd_cents"),
        paid_uses: r.get("paid_uses"),
        max_active_unpaid: r.get("max_active_unpaid"),
        allowed_rails: r.get("allowed_rails"),
        require_pre_screen: r.get("require_pre_screen"),
        expires_at: r.get("expires_at"),
        revoked_at: r.get("revoked_at"),
    }
}

/// Atomically increments `used_count` on `payment_links` (enforces `CHECK (max_uses IS NULL OR used_count <= max_uses)`!).
pub async fn consume_payment_link_use(
    pool: &PgPool,
    link_id: &str,
) -> Result<PaymentLinkRow, ServerError> {
    let res = sqlx::query(
        "UPDATE payment_links SET used_count = used_count + 1, updated_at = NOW() WHERE id = $1 AND active = TRUE AND (max_uses IS NULL OR used_count < max_uses)",
    )
    .bind(link_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ServerError::Conflict(
            "payment link inactive or usage cap reached",
        ));
    }
    get_payment_link(pool, link_id)
        .await?
        .ok_or(ServerError::NotFound)
}

/// Persisted bridge replay nonce check (survives daemon restarts!).
pub async fn record_persisted_replay_nonce(
    pool: &PgPool,
    nonce_hex: &str,
) -> Result<bool, ServerError> {
    let res = sqlx::query(
        "INSERT INTO replay_nonces (nonce_hex, expires_at) VALUES ($1, NOW() + INTERVAL '15 minutes') ON CONFLICT DO NOTHING",
    )
    .bind(nonce_hex)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Lists settled invoice IDs from the last 48h for Accsell `IPaymentGateway.RecoverAsync`.
pub async fn list_recent_settled_for_recovery(pool: &PgPool) -> Result<Vec<String>, ServerError> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM invoices WHERE status IN ('confirmed', 'overpaid') AND confirmed_at >= NOW() - INTERVAL '48 hours' ORDER BY confirmed_at DESC LIMIT 200",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_invoice_by_id(pool: &PgPool, id: &str) -> Result<Option<InvoiceRow>, ServerError> {
    let row = sqlx::query(concat!(
        "SELECT ",
        invoice_cols!(),
        " FROM invoices WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(map_invoice_row))
}

pub async fn find_invoice_by_external_order(
    pool: &PgPool,
    merchant_id: &str,
    external_order_id: &str,
) -> Result<Option<InvoiceRow>, ServerError> {
    let row = sqlx::query(concat!(
        "SELECT ",
        invoice_cols!(),
        " FROM invoices WHERE merchant_id = $1 AND external_order_id = $2"
    ))
    .bind(merchant_id)
    .bind(external_order_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(map_invoice_row))
}

/// Persisted admin account row (`admin_users` table).
#[derive(Debug, Clone)]
pub struct AdminUserRow {
    pub id: i64,
    pub username: String,
    pub password_argon2_phc: String,
    pub totp_secret_encrypted: Vec<u8>,
    pub totp_enabled: bool,
}

/// Summary dashboard metrics returned by `GET /admin/api/overview`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminOverview {
    pub total_invoices: i64,
    pub confirmed_invoices: i64,
    pub active_links: i64,
    pub pending_webhooks: i64,
    pub dead_letter_webhooks: i64,
    pub audit_log_entries: i64,
}

/// Inserts a new admin account with Argon2id password PHC and `SplitMasterKek`-encrypted TOTP secret.
pub async fn create_admin_user(
    pool: &PgPool,
    username: &str,
    password_argon2_phc: &str,
    totp_secret_encrypted: &[u8],
) -> Result<(), ServerError> {
    sqlx::query(
        r"
        INSERT INTO admin_users (username, password_argon2_phc, totp_secret_encrypted, totp_enabled)
        VALUES ($1, $2, $3, TRUE)
        ON CONFLICT (username) DO UPDATE
        SET password_argon2_phc = EXCLUDED.password_argon2_phc,
            totp_secret_encrypted = EXCLUDED.totp_secret_encrypted,
            totp_enabled = TRUE,
            updated_at = NOW()
        ",
    )
    .bind(username)
    .bind(password_argon2_phc)
    .bind(totp_secret_encrypted)
    .execute(pool)
    .await?;
    Ok(())
}

/// Looks up an admin user by exact username.
pub async fn find_admin_user(
    pool: &PgPool,
    username: &str,
) -> Result<Option<AdminUserRow>, ServerError> {
    let row = sqlx::query(
        "SELECT id, username, password_argon2_phc, totp_secret_encrypted, totp_enabled FROM admin_users WHERE username = $1",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| AdminUserRow {
        id: r.get("id"),
        username: r.get("username"),
        password_argon2_phc: r.get("password_argon2_phc"),
        totp_secret_encrypted: r.get("totp_secret_encrypted"),
        totp_enabled: r.get("totp_enabled"),
    }))
}

/// Fetches aggregate counts for the Admin Console overview card.
pub async fn get_admin_overview(pool: &PgPool) -> Result<AdminOverview, ServerError> {
    let total_invoices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM invoices")
        .fetch_one(pool)
        .await?;
    let confirmed_invoices: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM invoices WHERE status IN ('confirmed', 'overpaid')",
    )
    .fetch_one(pool)
    .await?;
    let active_links: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM payment_links WHERE active = TRUE")
            .fetch_one(pool)
            .await?;
    let pending_webhooks: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_outbox WHERE status = 'pending'")
            .fetch_one(pool)
            .await?;
    let dead_letter_webhooks: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_outbox WHERE status = 'dead_letter'")
            .fetch_one(pool)
            .await?;
    let audit_log_entries: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(pool)
        .await?;
    Ok(AdminOverview {
        total_invoices,
        confirmed_invoices,
        active_links,
        pending_webhooks,
        dead_letter_webhooks,
        audit_log_entries,
    })
}

/// Returns the latest finalized on-chain `tx_hash` for an invoice (Accsell `VerifyAsync`/`InquireAsync` `Reference`).
pub async fn get_latest_tx_hash_for_invoice(
    pool: &PgPool,
    invoice_id: &str,
) -> Result<Option<String>, ServerError> {
    let tx_hash: Option<String> = sqlx::query_scalar(
        "SELECT tx_hash FROM chain_txs WHERE invoice_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(invoice_id)
    .fetch_optional(pool)
    .await?;
    Ok(tx_hash)
}

/// Returns the child Delta Top-Up invoice ID if an underpaid invoice spawned a shortfall sub-slot.
pub async fn get_delta_topup_child_id(
    pool: &PgPool,
    parent_invoice_id: &str,
) -> Result<Option<String>, ServerError> {
    let child_id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM invoices WHERE parent_invoice_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(parent_invoice_id)
    .fetch_optional(pool)
    .await?;
    Ok(child_id)
}

/// Exports the append-only double-entry ledger as RFC 4180 CSV for Admin accounting.
pub async fn export_ledger_csv(pool: &PgPool) -> Result<String, ServerError> {
    let rows = sqlx::query(
        "SELECT id, tx_group_id::text, invoice_id, account, direction, asset, amount_atomic::text, COALESCE(memo, '') AS memo, created_at FROM ledger_entries ORDER BY id ASC LIMIT 5000",
    )
    .fetch_all(pool)
    .await?;
    let mut csv = String::from(
        "id,tx_group_id,invoice_id,account,direction,asset,amount_atomic,memo,created_at\n",
    );
    for r in rows {
        let id: i64 = r.get("id");
        let grp: String = r.get("tx_group_id");
        let inv: String = r.get("invoice_id");
        let acc: String = r.get("account");
        let dir: String = r.get("direction");
        let ast: String = r.get("asset");
        let amt: String = r.get("amount_atomic");
        let memo: String = r.get("memo");
        let ts: OffsetDateTime = r.get("created_at");
        // Neutralize OWASP CSV spreadsheet formula injection (=, +, -, @, \t, \r)
        let safe_memo = if memo.starts_with(['=', '+', '-', '@', '\t', '\r']) {
            format!("'{memo}")
        } else {
            memo
        };
        let escaped = safe_memo.replace('"', "\"\"");
        let ts_rfc3339 = ts.format(&Rfc3339).unwrap_or_default();
        let _ = writeln!(
            csv,
            "{id},{grp},{inv},{acc},{dir},{ast},{amt},\"{escaped}\",{ts_rfc3339}"
        );
    }
    Ok(csv)
}

struct AllocatedDeposit {
    quote: CheckoutQuote,
    airlock_mode: &'static str,
    hd_derivation_index: Option<i32>,
    network_fee_usd_cents: u64,
    network_fee_atomic: u128,
    fee_source: Option<&'static str>,
}

fn compute_subtotal_and_fee_atomic(
    rail: PaymentRail,
    base_usd_cents: UsdCents,
    network_fee: QuotedNetworkFee,
    price_micros: u128,
) -> Result<(UsdCents, u128), ServerError> {
    let spec = rail.spec()?;
    let subtotal_raw = base_usd_cents
        .raw()
        .checked_add(network_fee.fee_usd_cents)
        .ok_or(ServerError::Types(
            cryptopay_types::TypesError::ArithmeticOverflow,
        ))?;
    let subtotal = UsdCents::new(subtotal_raw)?;
    let fee_atomic = if network_fee.fee_usd_cents == 0 {
        0_u128
    } else {
        let eff_price = if rail.asset.is_stablecoin() {
            1_000_000_u128
        } else {
            price_micros
        };
        let fee_cents = UsdCents::new_delta_topup(network_fee.fee_usd_cents)?;
        cryptopay_types::usd_cents_to_atomic(fee_cents, eff_price, spec.decimals)?.raw()
    };
    Ok((subtotal, fee_atomic))
}

async fn load_active_slot_bands_tx(
    tx: &mut Transaction<'_, Postgres>,
    rail: PaymentRail,
    deposit_address: &str,
    exclude_invoice_id: Option<&str>,
) -> Result<Vec<(u128, u128)>, ServerError> {
    let spec = rail.spec()?;
    let rows = sqlx::query(
        r"
        SELECT expected_atomic::text AS expected_atomic, tolerance_cents, oracle_price_usd_micros
        FROM invoices
        WHERE chain = $1 AND asset = $2 AND deposit_address = $3
          AND expected_atomic IS NOT NULL
          AND (status IN ('awaiting_payment', 'detected_unconfirmed', 'confirming', 'underpaid')
               OR (status = 'expired' AND late_grace_until > NOW()))
          AND ($4::text IS NULL OR id <> $4)
        ",
    )
    .bind(rail.chain.as_str())
    .bind(rail.asset.as_str())
    .bind(deposit_address)
    .bind(exclude_invoice_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut bands = Vec::with_capacity(rows.len());
    for r in rows {
        let exp_s: String = r.get("expected_atomic");
        let Ok(exp) = exp_s.parse::<u128>() else {
            continue;
        };
        let tol_c = u64::try_from(r.get::<i64, _>("tolerance_cents").max(0)).unwrap_or(0);
        let price = if rail.asset.is_stablecoin() {
            1_000_000_u128
        } else {
            u128::try_from(
                r.get::<Option<i64>, _>("oracle_price_usd_micros")
                    .unwrap_or(1_000_000)
                    .max(1),
            )
            .unwrap_or(1_000_000)
        };
        let tol = compute_invoice_tolerance_atomic(rail.asset, spec.decimals, tol_c, price)
            .map_or(0, AtomicAmount::raw);
        bands.push((exp, tol));
    }
    Ok(bands)
}

#[allow(clippy::too_many_arguments)]
async fn allocate_deposit_slot_tx(
    tx: &mut Transaction<'_, Postgres>,
    wallets: &WalletRegistry,
    rail: PaymentRail,
    base_usd_cents: UsdCents,
    network_fee: QuotedNetworkFee,
    price_micros: u128,
    memo: Option<&str>,
    exclude_invoice_id: Option<&str>,
) -> Result<AllocatedDeposit, ServerError> {
    let (subtotal_cents, fee_atomic) =
        compute_subtotal_and_fee_atomic(rail, base_usd_cents, network_fee, price_micros)?;

    // Prefer isolated per-invoice watch-only HD child address when configured
    if let Some((hd_addr, hd_idx)) = allocate_airlock_hd_address_tx(tx, wallets, rail.chain).await?
    {
        // Enforce `RailSpec::min_atomic_on_fresh_subwallet` (M2) so fresh HD Airlock children
        // never accept negative-EV dust invoices (e.g., < 5 TRX / < $10 ETH L1 / < 0.5 TON).
        let quote =
            build_checkout_quote(rail, subtotal_cents, &[], price_micros, hd_addr, memo, true)?;
        return Ok(AllocatedDeposit {
            quote,
            airlock_mode: "hd_per_invoice",
            hd_derivation_index: Some(hd_idx),
            network_fee_usd_cents: network_fee.fee_usd_cents,
            network_fee_atomic: fee_atomic,
            fee_source: network_fee.fee_source,
        });
    }

    // Shared pool: sub-cent 0.0001 micro-slots spaced clear of all active tolerance bands
    let (candidates, pool_mode) = wallets.deposit_pool_for_chain(rail.chain);
    if candidates.is_empty() {
        return Err(ServerError::BadRequest(
            "no active merchant address configured for chain",
        ));
    }
    for addr in candidates {
        let addr_str = addr.to_display_string();
        // Zero-Contamination Shared-Pool Guard (C5): retire/skip any shared pool address that
        // received a quarantined/burned AML deposit so future clean payers are NEVER mixed with it!
        let addr_burned: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM invoices \
             WHERE chain = $1 AND deposit_address = $2 \
               AND (status = 'quarantined_aml_hold' OR airlock_status = 'quarantined_burned'))",
        )
        .bind(rail.chain.as_str())
        .bind(&addr_str)
        .fetch_one(&mut **tx)
        .await?;
        if addr_burned {
            continue;
        }
        let lock_key = format!(
            "slot:{}:{}:{addr_str}",
            rail.chain.as_str(),
            rail.asset.as_str()
        );
        // Acquire advisory lock in its own statement so READ COMMITTED takes a fresh snapshot afterward.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(&lock_key)
            .execute(&mut **tx)
            .await?;
        let active_bands =
            load_active_slot_bands_tx(tx, rail, &addr_str, exclude_invoice_id).await?;
        match build_checkout_quote_micro(
            rail,
            subtotal_cents,
            &active_bands,
            price_micros,
            addr,
            memo,
            false,
        ) {
            Ok(quote) => {
                return Ok(AllocatedDeposit {
                    quote,
                    airlock_mode: pool_mode,
                    hd_derivation_index: None,
                    network_fee_usd_cents: network_fee.fee_usd_cents,
                    network_fee_atomic: fee_atomic,
                    fee_source: network_fee.fee_source,
                });
            }
            Err(cryptopay_chains::ChainError::Types(
                cryptopay_types::TypesError::SlotExhausted,
            )) => {}
            Err(e) => return Err(ServerError::Chain(e)),
        }
    }
    Err(ServerError::Types(
        cryptopay_types::TypesError::SlotExhausted,
    ))
}

/// Exact transfer-level existence check so CEX batch sibling logs (`log_index = 1`) are never
/// skipped when `log_index = 0` is already settled, while already-settled logs skip KYT cleanly.
pub async fn chain_tx_transfer_exists(
    pool: &PgPool,
    chain: Chain,
    tx_hash: &str,
    log_index: u32,
    ton_lt: Option<i64>,
    ton_msg_hash: Option<&str>,
) -> Result<bool, ServerError> {
    let exists: bool = if chain == Chain::Ton {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chain_txs \
             WHERE chain = $1 AND tx_hash = $2 AND ton_lt = $3 AND ton_msg_hash = $4)",
        )
        .bind(chain.as_str())
        .bind(tx_hash)
        .bind(ton_lt)
        .bind(ton_msg_hash)
        .fetch_one(pool)
        .await?
    } else {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chain_txs \
             WHERE chain = $1 AND tx_hash = $2 AND log_index = $3)",
        )
        .bind(chain.as_str())
        .bind(tx_hash)
        .bind(i32::try_from(log_index).unwrap_or(0))
        .fetch_one(pool)
        .await?
    };
    Ok(exists)
}

/// Returns `true` if any active/underpaid/grace invoice on `(chain, deposit_addr)` was either
/// created or renewed (`updated_at >= tick_started_at`) after the watcher tick's initial snapshot.
pub async fn has_unseen_active_invoices_for_address(
    pool: &PgPool,
    chain: Chain,
    deposit_addr: &str,
    seen_ids: &[String],
    tick_started_at: OffsetDateTime,
) -> Result<bool, ServerError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM invoices \
         WHERE chain = $1 AND deposit_address = $2 \
           AND (NOT (id = ANY($3)) OR updated_at >= $4) \
           AND (status IN ('awaiting_payment','detected_unconfirmed','confirming','underpaid') \
                OR (status = 'expired' AND late_grace_until > NOW())))",
    )
    .bind(chain.as_str())
    .bind(deposit_addr)
    .bind(seen_ids)
    .bind(tick_started_at)
    .fetch_one(pool)
    .await?;
    Ok(exists)
}

/// Computes exact atomic tolerance for an invoice:
/// - `tolerance_cents == 0` (shared sub-cent micro-slot pool): strictly `micro_step / 3` (`< 0.00004`),
///   guaranteeing ZERO overlap between adjacent `0.0001` concurrent slots.
/// - `tolerance_cents > 0` (exclusive per-invoice HD address): `±tolerance_cents` USD band.
pub fn compute_invoice_tolerance_atomic(
    asset: Asset,
    decimals: u8,
    tolerance_cents: u64,
    price_micros: u128,
) -> Result<AtomicAmount, ServerError> {
    if tolerance_cents == 0 {
        let display_dec: u8 = if asset.is_stablecoin() || matches!(asset, Asset::Trx | Asset::Ton) {
            4
        } else {
            6
        };
        let step = micro_step_atomic(decimals, display_dec)?;
        Ok(AtomicAmount(step / 3))
    } else {
        Ok(cryptopay_types::usd_cents_to_tolerance_atomic(
            tolerance_cents,
            price_micros,
            decimals,
        )?)
    }
}

fn parse_canonical_addr_for_chain(
    chain: Chain,
    raw: &str,
) -> Result<cryptopay_types::CanonicalAddress, ServerError> {
    if chain.is_evm() {
        Ok(cryptopay_types::CanonicalAddress::Evm(
            cryptopay_types::EvmAddress::parse(raw)?,
        ))
    } else if chain == Chain::Tron {
        Ok(cryptopay_types::CanonicalAddress::Tron(
            cryptopay_types::TronAddress::parse_base58(raw)?,
        ))
    } else {
        Ok(cryptopay_types::CanonicalAddress::Ton(
            cryptopay_types::TonAddress::parse(raw)?,
        ))
    }
}

/// Computes exact net positive credit balance (`SUM(credit) - SUM(debit)`) for `(invoice_id, account, asset)`.
pub(crate) async fn net_account_credit_balance_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    account: &str,
    asset: &str,
) -> Result<u128, ServerError> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT GREATEST(SUM(CASE WHEN direction = 'credit' THEN amount_atomic ELSE -amount_atomic END), 0)::text \
         FROM ledger_entries \
         WHERE invoice_id = $1 AND account = $2 AND asset = $3",
    )
    .bind(invoice_id)
    .bind(account)
    .bind(asset)
    .fetch_one(&mut **tx)
    .await?;
    Ok(raw
        .as_deref()
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(0))
}

/// Atomically moves any net positive `merchant_cold_treasury` balance for `invoice_id` into
/// `aml_quarantine_escrow` (used on post-settlement taint injection and delta-child taint propagation).
async fn reclassify_treasury_to_quarantine_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    chain_tx_id: i64,
    asset: &str,
    memo: &str,
) -> Result<u128, ServerError> {
    let net_clean =
        net_account_credit_balance_tx(tx, invoice_id, "merchant_cold_treasury", asset).await?;
    if net_clean == 0 {
        return Ok(0);
    }
    let grp = Uuid::new_v4();
    let amt_s = net_clean.to_string();
    insert_ledger_row(
        tx,
        grp,
        invoice_id,
        chain_tx_id,
        "merchant_cold_treasury",
        "debit",
        asset,
        &amt_s,
        memo,
    )
    .await?;
    insert_ledger_row(
        tx,
        grp,
        invoice_id,
        chain_tx_id,
        "aml_quarantine_escrow",
        "credit",
        asset,
        &amt_s,
        memo,
    )
    .await?;
    Ok(net_clean)
}

/// Returns `true` if `received_atomic` matches another active/grace invoice's expected slot
/// on the same `(chain, asset, deposit_address)`. When `ton_memo` is present on TON, excludes
/// invoices whose explicit `ton_memo` differs.
pub async fn is_tx_amount_claimed_by_other_active_invoice(
    pool: &PgPool,
    current_invoice_id: &str,
    chain: Chain,
    asset: Asset,
    deposit_address: &str,
    received_atomic: u128,
    ton_memo: Option<&str>,
) -> Result<bool, ServerError> {
    let spec = (PaymentRail { chain, asset }).spec()?;
    let rows = sqlx::query(
        "SELECT expected_atomic::text AS expected_atomic, tolerance_cents, oracle_price_usd_micros, ton_memo \
         FROM invoices \
         WHERE id <> $1 AND chain = $2 AND asset = $3 AND deposit_address = $4 \
           AND expected_atomic IS NOT NULL \
           AND (status IN ('awaiting_payment','detected_unconfirmed','confirming','underpaid') \
                OR (status = 'expired' AND late_grace_until > NOW()))",
    )
    .bind(current_invoice_id)
    .bind(chain.as_str())
    .bind(asset.as_str())
    .bind(deposit_address)
    .fetch_all(pool)
    .await?;

    let clean_memo = ton_memo.map(str::trim).filter(|m| !m.is_empty());
    for r in rows {
        if chain == Chain::Ton
            && let Some(actual_m) = clean_memo
            && let Some(other_m) = r.get::<Option<String>, _>("ton_memo")
            && !other_m.trim().is_empty()
            && !other_m.trim().eq_ignore_ascii_case(actual_m)
        {
            continue;
        }
        let exp_s: String = r.get("expected_atomic");
        let Ok(exp) = exp_s.parse::<u128>() else {
            continue;
        };
        let tol_c = u64::try_from(r.get::<i64, _>("tolerance_cents").max(0)).unwrap_or(0);
        let price = if asset.is_stablecoin() {
            1_000_000_u128
        } else {
            u128::try_from(
                r.get::<Option<i64>, _>("oracle_price_usd_micros")
                    .unwrap_or(1_000_000)
                    .max(1),
            )
            .unwrap_or(1_000_000)
        };
        let Ok(tol) = compute_invoice_tolerance_atomic(asset, spec.decimals, tol_c, price) else {
            continue;
        };
        if received_atomic.abs_diff(exp) <= tol.raw() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) async fn fetch_invoice_for_update(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
) -> Result<Option<InvoiceRow>, ServerError> {
    let row = sqlx::query(concat!(
        "SELECT ",
        invoice_cols!(),
        " FROM invoices WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(map_invoice_row))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_ledger_row(
    tx: &mut Transaction<'_, Postgres>,
    group_id: Uuid,
    invoice_id: &str,
    chain_tx_id: i64,
    account: &str,
    direction: &str,
    asset: &str,
    amount_atomic: &str,
    memo: &str,
) -> Result<(), ServerError> {
    sqlx::query(
        r"
        INSERT INTO ledger_entries (tx_group_id, invoice_id, chain_tx_id, account, direction, asset, amount_atomic, memo)
        VALUES ($1, $2, $3, $4, $5, $6, $7::numeric, $8)
        ",
    )
    .bind(group_id)
    .bind(invoice_id)
    .bind(chain_tx_id)
    .bind(account)
    .bind(direction)
    .bind(asset)
    .bind(amount_atomic)
    .bind(memo)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) async fn append_audit_log_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    action: &str,
    target: &str,
    detail: &serde_json::Value,
) -> Result<(), ServerError> {
    // Serialize hash-chain appends across concurrent transactions so prev_hash_hex NEVER forks!
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('cryptopay:audit_log_chain'))")
        .execute(&mut **tx)
        .await?;
    let prev_hash: String =
        sqlx::query_scalar("SELECT entry_hash_hex FROM audit_log ORDER BY id DESC LIMIT 1")
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or_else(|| "0".repeat(64));

    let nonce = Uuid::new_v4();
    let detail_str = detail.to_string();
    let mut h = Sha256::new();
    h.update(prev_hash.as_bytes());
    h.update(b"|");
    h.update(actor.as_bytes());
    h.update(b"|");
    h.update(action.as_bytes());
    h.update(b"|");
    h.update(target.as_bytes());
    h.update(b"|");
    h.update(detail_str.as_bytes());
    h.update(b"|");
    h.update(nonce.as_bytes());
    let entry_hash = hex::encode(h.finalize());

    sqlx::query(
        r"
        INSERT INTO audit_log (actor, action, target, detail_json, prev_hash_hex, entry_hash_hex)
        VALUES ($1, $2, $3, $4, $5, $6)
        ",
    )
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(detail)
    .bind(&prev_hash)
    .bind(&entry_hash)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn is_pg_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => db_err.code().as_deref() == Some("23505"),
        _ => false,
    }
}

pub(crate) fn map_invoice_row(r: &sqlx::postgres::PgRow) -> InvoiceRow {
    InvoiceRow {
        id: r.get("id"),
        merchant_id: r.get("merchant_id"),
        external_order_id: r.get("external_order_id"),
        payment_link_id: r.get("payment_link_id"),
        parent_invoice_id: r.get("parent_invoice_id"),
        status: r.get("status"),
        base_usd_cents: r.get("base_usd_cents"),
        quoted_usd_cents: r.get("quoted_usd_cents"),
        network_fee_usd_cents: r.get("network_fee_usd_cents"),
        network_fee_atomic: r.get("network_fee_atomic"),
        fee_source: r.get("fee_source"),
        tolerance_cents: r.get("tolerance_cents"),
        chain: r.get("chain"),
        asset: r.get("asset"),
        deposit_address: r.get("deposit_address"),
        ton_memo: r.get("ton_memo"),
        hd_derivation_index: r.get("hd_derivation_index"),
        expected_atomic: r.get("expected_atomic"),
        received_atomic: r.get("received_atomic"),
        oracle_price_usd_micros: r.get("oracle_price_usd_micros"),
        rail_switch_count: r.get("rail_switch_count"),
        signed_receipt_paseto: r.get("signed_receipt_paseto"),
        return_url: r.get("return_url"),
        airlock_mode: r.get("airlock_mode"),
        airlock_status: r.get("airlock_status"),
        risk_score: r.get("risk_score"),
        order_context_title: r.get("order_context_title"),
        order_context_image_url: r.get("order_context_image_url"),
        masked_buyer_hint: r.get("masked_buyer_hint"),
        creator_ip_hash: r.get("creator_ip_hash"),
        sweep_tx_hash: r.get("sweep_tx_hash"),
        expires_at: r.get("expires_at"),
        late_grace_until: r.get("late_grace_until"),
        confirmed_at: r.get("confirmed_at"),
        created_at: r.get("created_at"),
    }
}

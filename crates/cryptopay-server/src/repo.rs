use std::fmt::Write as _;

use chrono::{DateTime, Duration, Utc};
use cryptopay_chains::{CheckoutQuote, build_checkout_quote};
use cryptopay_crypto::{
    CustomerMetadataEnvelope, PaymentReceiptClaims, generate_opaque_id, issue_signed_receipt,
};
use cryptopay_types::{
    Asset, AtomicAmount, AtomicPaymentMatch, CanonicalAddress, Chain, DEFAULT_TOLERANCE_CENTS,
    InvoiceState, PaymentRail, UsdCents, evaluate_atomic_payment,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::config::{RuntimeKeys, WalletRegistry};
use crate::error::ServerError;

/// Embedded initial PostgreSQL 16 schema (`migrations/0001_init.sql`).
pub const INIT_SQL: &str = include_str!("../../../migrations/0001_init.sql");
/// Embedded v5.4 additive Airlock, Risk, Threat-Intel & Hardened Link migration (`migrations/0002_v54_airlock_risk_antiphishing.sql`).
pub const V54_MIGRATION_SQL: &str =
    include_str!("../../../migrations/0002_v54_airlock_risk_antiphishing.sql");

/// Applies `0001_init.sql` and `0002_v54_airlock_risk_antiphishing.sql` idempotently via `schema_migrations`.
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
    Ok(())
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
    pub tolerance_cents: i64,
    pub chain: Option<String>,
    pub asset: Option<String>,
    pub deposit_address: Option<String>,
    pub ton_memo: Option<String>,
    pub expected_atomic: Option<String>,
    pub received_atomic: String,
    pub oracle_price_usd_micros: Option<i64>,
    pub rail_switch_count: i16,
    pub signed_receipt_paseto: Option<String>,
    pub return_url: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub late_grace_until: DateTime<Utc>,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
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
}

/// Input to create an idempotent invoice with optional immediate rail + slot locking.
#[derive(Debug, Clone)]
pub struct CreateInvoiceParams {
    pub merchant_id: String,
    pub external_order_id: Option<String>,
    pub payment_link_id: Option<String>,
    pub base_usd_cents: UsdCents,
    pub initial_rail: Option<(PaymentRail, u128)>,
    pub return_url: Option<String>,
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
    pub block_timestamp: DateTime<Utc>,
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
/// If `initial_rail` is provided, atomically allocates a `$0.05`-spaced non-overlapping slot,
/// auto-overflowing across multiple cold addresses in `wallets` if address #1 is saturated!
pub async fn create_invoice_tx(
    pool: &PgPool,
    wallets: &WalletRegistry,
    params: CreateInvoiceParams,
) -> Result<(InvoiceRow, Option<CheckoutQuote>), ServerError> {
    let invoice_id = generate_opaque_id("inv")?;
    let ton_memo = Some(format!("CP-{}", invoice_id[4..12].to_ascii_uppercase()));
    let now = Utc::now();
    let expires_at = now + Duration::minutes(15);
    let late_grace_until = now + Duration::hours(24);

    let mut tx = pool.begin().await?;
    let mut built_quote: Option<CheckoutQuote> = None;
    let (status_str, quoted_cents, chain_s, asset_s, addr_s, exp_atomic_s, price_i64) =
        if let Some((rail, price_micros)) = params.initial_rail {
            let q = allocate_slot_across_cold_addresses(
                &mut tx,
                wallets,
                rail,
                params.base_usd_cents,
                price_micros,
                ton_memo.as_deref(),
                None,
            )
            .await?;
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
            ("created", i64::try_from(params.base_usd_cents.raw()).unwrap_or(i64::MAX), None, None, None, None, None)
        };

    let base_i64 = i64::try_from(params.base_usd_cents.raw()).unwrap_or(i64::MAX);
    let tol_i64 = i64::try_from(DEFAULT_TOLERANCE_CENTS).unwrap_or(2);
    let insert_res = sqlx::query(
        "INSERT INTO invoices (id, merchant_id, external_order_id, payment_link_id, status, \
         base_usd_cents, quoted_usd_cents, tolerance_cents, chain, asset, deposit_address, \
         ton_memo, expected_atomic, oracle_price_usd_micros, return_url, expires_at, late_grace_until) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::numeric,$14,$15,$16,$17) \
         RETURNING id, merchant_id, external_order_id, payment_link_id, parent_invoice_id, \
         status, base_usd_cents, quoted_usd_cents, tolerance_cents, chain, asset, deposit_address, \
         ton_memo, expected_atomic::text AS expected_atomic, received_atomic::text AS received_atomic, \
         oracle_price_usd_micros, rail_switch_count, signed_receipt_paseto, return_url, \
         expires_at, late_grace_until, confirmed_at, created_at",
    )
    .bind(&invoice_id)
    .bind(&params.merchant_id)
    .bind(&params.external_order_id)
    .bind(&params.payment_link_id)
    .bind(status_str)
    .bind(base_i64)
    .bind(quoted_cents)
    .bind(tol_i64)
    .bind(&chain_s)
    .bind(&asset_s)
    .bind(&addr_s)
    .bind(&ton_memo)
    .bind(&exp_atomic_s)
    .bind(price_i64)
    .bind(&params.return_url)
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
                if let Some(existing) = find_invoice_by_external_order(pool, &params.merchant_id, ext_id).await? {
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
        &serde_json::json!({ "base_usd_cents": base_i64, "quoted_usd_cents": quoted_cents, "chain": chain_s, "asset": asset_s }),
    )
    .await?;

    tx.commit().await?;
    Ok((row, built_quote))
}

/// Safe pre-payment coin/network switching (max 5 switches per invoice, atomic slot swap!).
pub async fn select_rail_tx(
    pool: &PgPool,
    wallets: &WalletRegistry,
    invoice_id: &str,
    rail: PaymentRail,
    price_micros: u128,
) -> Result<(InvoiceRow, CheckoutQuote), ServerError> {
    let mut tx = pool.begin().await?;
    let current = fetch_invoice_for_update(&mut tx, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    let state = current.parsed_state()?;
    let same_rail_already = current.chain.as_deref() == Some(rail.chain.as_str())
        && current.asset.as_deref() == Some(rail.asset.as_str());
    let cur_switches = u8::try_from(current.rail_switch_count.max(0)).unwrap_or(u8::MAX);
    let next_switches = if state == InvoiceState::Created || same_rail_already {
        cur_switches
    } else {
        state.check_rail_switch(cur_switches)?
    };
    let base_cents = UsdCents::new(u64::try_from(current.base_usd_cents).unwrap_or(0))?;

    // Exclude this invoice's own active slot inside the transaction before allocating the new one
    let quote = allocate_slot_across_cold_addresses(
        &mut tx,
        wallets,
        rail,
        base_cents,
        price_micros,
        current.ton_memo.as_deref(),
        Some(invoice_id),
    )
    .await?;

    sqlx::query(
        r"
        UPDATE invoices
        SET status = 'awaiting_payment',
            chain = $2,
            asset = $3,
            deposit_address = $4,
            quoted_usd_cents = $5,
            expected_atomic = $6::numeric,
            oracle_price_usd_micros = $7,
            rail_switch_count = $8,
            updated_at = NOW()
        WHERE id = $1
        ",
    )
    .bind(invoice_id)
    .bind(quote.chain.as_str())
    .bind(quote.asset.as_str())
    .bind(&quote.deposit_address)
    .bind(i64::try_from(quote.quoted_usd_cents.raw()).unwrap_or(i64::MAX))
    .bind(quote.expected_atomic.raw().to_string())
    .bind(i64::try_from(price_micros).unwrap_or(i64::MAX))
    .bind(i16::from(next_switches))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    let updated = get_invoice_by_id(pool, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    Ok((updated, quote))
}

/// Atomically settles a 2-of-N Quorum-verified on-chain transfer in ONE PostgreSQL transaction:
/// `chain_txs` replay insert -> `invoices` FSM update -> balanced double-entry `ledger_entries` ->
/// `PASETO v4` signed receipt -> `webhook_outbox` -> hash-chained `audit_log` (plus Delta Top-Up sub-slot on underpay!).
pub async fn settle_transfer_tx(
    pool: &PgPool,
    keys: &RuntimeKeys,
    invoice_id: &str,
    transfer: &IncomingSettlement,
) -> Result<SettlementOutcome, ServerError> {
    let mut tx = pool.begin().await?;
    let inv = fetch_invoice_for_update(&mut tx, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    let cur_state = inv.parsed_state()?;
    let expected_atomic: u128 = inv
        .expected_atomic
        .as_deref()
        .and_then(|s| s.parse().ok())
        .ok_or(ServerError::Conflict("invoice has no selected rail"))?;
    let prev_received: u128 = inv.received_atomic.parse().unwrap_or(0);
    let price_micros: u128 = u128::try_from(inv.oracle_price_usd_micros.unwrap_or(1_000_000).max(1)).unwrap_or(1_000_000);

    let Some(chain_tx_id) = insert_chain_tx_replay_safe(&mut tx, invoice_id, transfer).await? else {
        tx.commit().await?;
        return Ok(SettlementOutcome { invoice: inv, delta_topup_invoice_id: None, duplicate_tx_ignored: true });
    };

    // 2. Evaluate cumulative atomic payment against tolerance band (±$0.02)
    let rail_spec = PaymentRail { chain: transfer.chain, asset: transfer.asset }.spec()?;
    let tol_cents = u64::try_from(inv.tolerance_cents.max(0)).unwrap_or(DEFAULT_TOLERANCE_CENTS);
    let eff_price = if transfer.asset.is_stablecoin() { 1_000_000 } else { price_micros };
    let tol_atomic = cryptopay_types::usd_cents_to_tolerance_atomic(tol_cents, eff_price, rail_spec.decimals)?;
    let new_total = prev_received.saturating_add(transfer.amount_atomic.raw());
    let eval = evaluate_atomic_payment(AtomicAmount(expected_atomic), AtomicAmount(new_total), tol_atomic);

    let (target_state, event_type, overpaid_excess) = match eval {
        AtomicPaymentMatch::Exact | AtomicPaymentMatch::WithinTolerance { .. } => {
            (InvoiceState::Confirmed, "invoice.confirmed", 0_u128)
        }
        AtomicPaymentMatch::Overpaid { excess_atomic } => (InvoiceState::Overpaid, "invoice.overpaid", excess_atomic),
        AtomicPaymentMatch::Underpaid { .. } => (InvoiceState::Underpaid, "invoice.underpaid", 0_u128),
    };

    let next_state = if cur_state == InvoiceState::Expired {
        cur_state.transition_to(InvoiceState::LatePaymentDetected)?.transition_to(target_state)?
    } else if cur_state.is_settled() {
        cur_state
    } else {
        cur_state.transition_to(target_state)?
    };
    let next_status_str = serde_json::to_value(next_state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "confirmed".to_owned());

    let receipt_token = maybe_issue_receipt(keys, &inv, invoice_id, transfer, next_state, new_total)?;
    sqlx::query(
        "UPDATE invoices SET status = $2, received_atomic = $3::numeric, \
         signed_receipt_paseto = COALESCE($4, signed_receipt_paseto), \
         confirmed_at = CASE WHEN $5 AND confirmed_at IS NULL THEN NOW() ELSE confirmed_at END, \
         updated_at = NOW() WHERE id = $1",
    )
    .bind(invoice_id)
    .bind(&next_status_str)
    .bind(new_total.to_string())
    .bind(&receipt_token)
    .bind(next_state.is_settled())
    .execute(&mut *tx)
    .await?;

    record_double_entry_ledger(&mut tx, invoice_id, chain_tx_id, transfer, overpaid_excess).await?;
    let delta_id = if let AtomicPaymentMatch::Underpaid { shortfall_atomic } = eval {
        Some(spawn_delta_topup_tx(&mut tx, &inv, transfer, shortfall_atomic, eff_price, rail_spec.decimals).await?)
    } else {
        None
    };

    if let Some(target_url) = &keys.webhook_target_url {
        enqueue_settlement_webhook_tx(&mut tx, &inv, transfer, event_type, &next_status_str, new_total, delta_id.as_deref(), target_url).await?;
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
        }),
    )
    .await?;

    tx.commit().await?;
    let updated = get_invoice_by_id(pool, invoice_id).await?.ok_or(ServerError::NotFound)?;
    Ok(SettlementOutcome { invoice: updated, delta_topup_invoice_id: delta_id, duplicate_tx_ignored: false })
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
        confirmed_at_unix: Utc::now().timestamp(),
    };
    Ok(Some(issue_signed_receipt(&keys.server_ed25519_seed, &keys.server_ed25519_pubkey, &claims)?))
}

async fn record_double_entry_ledger(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: &str,
    chain_tx_id: i64,
    transfer: &IncomingSettlement,
    overpaid_excess: u128,
) -> Result<(), ServerError> {
    let group_id = Uuid::new_v4();
    let amt_str = transfer.amount_atomic.raw().to_string();
    insert_ledger_row(tx, group_id, invoice_id, chain_tx_id, "customer_receivable", "debit", transfer.asset.as_str(), &amt_str, "on-chain deposit").await?;
    insert_ledger_row(tx, group_id, invoice_id, chain_tx_id, "merchant_cold_treasury", "credit", transfer.asset.as_str(), &amt_str, "cold treasury settlement").await?;
    if overpaid_excess > 0 {
        let ex_group = Uuid::new_v4();
        let ex_str = overpaid_excess.to_string();
        insert_ledger_row(tx, ex_group, invoice_id, chain_tx_id, "merchant_cold_treasury", "debit", transfer.asset.as_str(), &ex_str, "overpaid excess allocation").await?;
        insert_ledger_row(tx, ex_group, invoice_id, chain_tx_id, "overpaid_credit_due", "credit", transfer.asset.as_str(), &ex_str, "customer overpay credit due").await?;
    }
    Ok(())
}

async fn spawn_delta_topup_tx(
    tx: &mut Transaction<'_, Postgres>,
    inv: &InvoiceRow,
    transfer: &IncomingSettlement,
    shortfall_atomic: u128,
    eff_price: u128,
    decimals: u8,
) -> Result<String, ServerError> {
    let sub_id = generate_opaque_id("inv")?;
    let scale = 10_u128.pow(u32::from(decimals));
    let one_cent_atomic = scale.saturating_mul(10_000).div_ceil(eff_price.max(1)).max(1);
    let lock_key = format!("slot:{}:{}:{}", transfer.chain.as_str(), transfer.asset.as_str(), transfer.to_address);
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(&lock_key)
        .execute(&mut **tx)
        .await?;

    let mut candidate_atomic = shortfall_atomic.max(1);
    for _ in 0..32_u8 {
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM invoices WHERE chain = $1 AND asset = $2 AND deposit_address = $3 \
             AND expected_atomic = $4::numeric AND status IN ('awaiting_payment','detected_unconfirmed','confirming'))",
        )
        .bind(transfer.chain.as_str())
        .bind(transfer.asset.as_str())
        .bind(&transfer.to_address)
        .bind(candidate_atomic.to_string())
        .fetch_one(&mut **tx)
        .await?;
        if !taken {
            break;
        }
        candidate_atomic = candidate_atomic.saturating_add(one_cent_atomic);
    }

    let shortfall_cents = candidate_atomic.saturating_mul(eff_price).div_ceil(scale.saturating_mul(10_000)).max(1);
    let sub_cents = i64::try_from(shortfall_cents).unwrap_or(1);
    let exp_at = Utc::now() + Duration::minutes(20);
    let grace_at = Utc::now() + Duration::hours(24);
    sqlx::query(
        "INSERT INTO invoices (id, merchant_id, parent_invoice_id, status, base_usd_cents, quoted_usd_cents, \
         tolerance_cents, chain, asset, deposit_address, expected_atomic, oracle_price_usd_micros, expires_at, late_grace_until) \
         VALUES ($1,$2,$3,'awaiting_payment',$4,$4,2,$5,$6,$7,$8::numeric,$9,$10,$11)",
    )
    .bind(&sub_id)
    .bind(&inv.merchant_id)
    .bind(&inv.id)
    .bind(sub_cents)
    .bind(transfer.chain.as_str())
    .bind(transfer.asset.as_str())
    .bind(&transfer.to_address)
    .bind(candidate_atomic.to_string())
    .bind(i64::try_from(eff_price).unwrap_or(1_000_000))
    .bind(exp_at)
    .bind(grace_at)
    .execute(&mut **tx)
    .await?;
    Ok(sub_id)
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

/// Persists customer browser E2E-encrypted metadata envelope (opaque to server & DB!).
pub async fn save_customer_metadata(
    pool: &PgPool,
    invoice_id: &str,
    envelope: &CustomerMetadataEnvelope,
) -> Result<(), ServerError> {
    let val = serde_json::to_value(envelope).map_err(|_| ServerError::BadRequest("bad envelope"))?;
    let res = sqlx::query("UPDATE invoices SET customer_metadata_envelope = $2, updated_at = NOW() WHERE id = $1")
        .bind(invoice_id)
        .bind(val)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ServerError::NotFound);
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
    get_payment_link(pool, &id).await?.ok_or(ServerError::NotFound)
}

pub async fn get_payment_link(pool: &PgPool, id: &str) -> Result<Option<PaymentLinkRow>, ServerError> {
    let row = sqlx::query(
        "SELECT id, merchant_id, title, description, fixed_usd_cents, require_customer_note, customer_note_label, active, max_uses, used_count FROM payment_links WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| PaymentLinkRow {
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
    }))
}

/// Atomically increments `used_count` on `payment_links` (enforces `CHECK (max_uses IS NULL OR used_count <= max_uses)`!).
pub async fn consume_payment_link_use(pool: &PgPool, link_id: &str) -> Result<PaymentLinkRow, ServerError> {
    let res = sqlx::query(
        "UPDATE payment_links SET used_count = used_count + 1, updated_at = NOW() WHERE id = $1 AND active = TRUE AND (max_uses IS NULL OR used_count < max_uses)",
    )
    .bind(link_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ServerError::Conflict("payment link inactive or usage cap reached"));
    }
    get_payment_link(pool, link_id).await?.ok_or(ServerError::NotFound)
}

/// Persisted bridge replay nonce check (survives daemon restarts!).
pub async fn record_persisted_replay_nonce(pool: &PgPool, nonce_hex: &str) -> Result<bool, ServerError> {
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
    let row = sqlx::query(
        r"
        SELECT id, merchant_id, external_order_id, payment_link_id, parent_invoice_id,
               status, base_usd_cents, quoted_usd_cents, tolerance_cents,
               chain, asset, deposit_address, ton_memo,
               expected_atomic::text AS expected_atomic,
               received_atomic::text AS received_atomic,
               oracle_price_usd_micros, rail_switch_count, signed_receipt_paseto,
               return_url, expires_at, late_grace_until, confirmed_at, created_at
        FROM invoices WHERE id = $1
        ",
    )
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
    let row = sqlx::query(
        r"
        SELECT id, merchant_id, external_order_id, payment_link_id, parent_invoice_id,
               status, base_usd_cents, quoted_usd_cents, tolerance_cents,
               chain, asset, deposit_address, ton_memo,
               expected_atomic::text AS expected_atomic,
               received_atomic::text AS received_atomic,
               oracle_price_usd_micros, rail_switch_count, signed_receipt_paseto,
               return_url, expires_at, late_grace_until, confirmed_at, created_at
        FROM invoices WHERE merchant_id = $1 AND external_order_id = $2
        ",
    )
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
pub async fn find_admin_user(pool: &PgPool, username: &str) -> Result<Option<AdminUserRow>, ServerError> {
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
    let active_links: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_links WHERE active = TRUE")
        .fetch_one(pool)
        .await?;
    let pending_webhooks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM webhook_outbox WHERE status = 'pending'",
    )
    .fetch_one(pool)
    .await?;
    let dead_letter_webhooks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM webhook_outbox WHERE status = 'dead_letter'",
    )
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
    let mut csv = String::from("id,tx_group_id,invoice_id,account,direction,asset,amount_atomic,memo,created_at\n");
    for r in rows {
        let id: i64 = r.get("id");
        let grp: String = r.get("tx_group_id");
        let inv: String = r.get("invoice_id");
        let acc: String = r.get("account");
        let dir: String = r.get("direction");
        let ast: String = r.get("asset");
        let amt: String = r.get("amount_atomic");
        let memo: String = r.get("memo");
        let ts: DateTime<Utc> = r.get("created_at");
        // Neutralize OWASP CSV spreadsheet formula injection (=, +, -, @, \t, \r)
        let safe_memo = if memo.starts_with(['=', '+', '-', '@', '\t', '\r']) {
            format!("'{memo}")
        } else {
            memo
        };
        let escaped = safe_memo.replace('"', "\"\"");
        let _ = writeln!(csv, "{id},{grp},{inv},{acc},{dir},{ast},{amt},\"{escaped}\",{}", ts.to_rfc3339());
    }
    Ok(csv)
}

async fn allocate_slot_across_cold_addresses(
    tx: &mut Transaction<'_, Postgres>,
    wallets: &WalletRegistry,
    rail: PaymentRail,
    base_usd_cents: UsdCents,
    price_micros: u128,
    memo: Option<&str>,
    exclude_invoice_id: Option<&str>,
) -> Result<CheckoutQuote, ServerError> {
    let candidates: Vec<CanonicalAddress> = wallets.active_addresses_for_chain(rail.chain);
    if candidates.is_empty() {
        return Err(ServerError::BadRequest("no active merchant cold address configured for chain"));
    }
    for addr in candidates {
        let addr_str = addr.to_display_string();
        // 1-RTT CTE: atomically acquires PG16 advisory lock AND reads active slots in a single round-trip!
        let lock_key = format!("slot:{}:{}:{addr_str}", rail.chain.as_str(), rail.asset.as_str());
        let active_cents: Vec<i64> = sqlx::query_scalar(
            r"
            WITH _lock AS MATERIALIZED (SELECT pg_advisory_xact_lock(hashtext($5)))
            SELECT quoted_usd_cents
            FROM invoices, _lock
            WHERE chain = $1 AND asset = $2 AND deposit_address = $3
              AND status IN ('awaiting_payment', 'detected_unconfirmed', 'confirming')
              AND ($4::text IS NULL OR id <> $4)
            ",
        )
        .bind(rail.chain.as_str())
        .bind(rail.asset.as_str())
        .bind(&addr_str)
        .bind(exclude_invoice_id)
        .bind(&lock_key)
        .fetch_all(&mut **tx)
        .await?;
        let active_u64: Vec<u64> = active_cents
            .into_iter()
            .filter_map(|v| u64::try_from(v).ok())
            .collect();
        match build_checkout_quote(rail, base_usd_cents, &active_u64, price_micros, addr, memo, false) {
            Ok(q) => return Ok(q),
            Err(cryptopay_chains::ChainError::Types(cryptopay_types::TypesError::SlotExhausted)) => {
                // Overflow cleanly to next configured cold address!
            }
            Err(e) => return Err(ServerError::Chain(e)),
        }
    }
    Err(ServerError::Types(cryptopay_types::TypesError::SlotExhausted))
}

async fn fetch_invoice_for_update(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
) -> Result<Option<InvoiceRow>, ServerError> {
    let row = sqlx::query(
        r"
        SELECT id, merchant_id, external_order_id, payment_link_id, parent_invoice_id,
               status, base_usd_cents, quoted_usd_cents, tolerance_cents,
               chain, asset, deposit_address, ton_memo,
               expected_atomic::text AS expected_atomic,
               received_atomic::text AS received_atomic,
               oracle_price_usd_micros, rail_switch_count, signed_receipt_paseto,
               return_url, expires_at, late_grace_until, confirmed_at, created_at
        FROM invoices WHERE id = $1 FOR UPDATE
        ",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(map_invoice_row))
}

#[allow(clippy::too_many_arguments)]
async fn insert_ledger_row(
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

async fn append_audit_log_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    action: &str,
    target: &str,
    detail: &serde_json::Value,
) -> Result<(), ServerError> {
    let prev_hash: String = sqlx::query_scalar(
        "SELECT entry_hash_hex FROM audit_log ORDER BY id DESC LIMIT 1",
    )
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

fn map_invoice_row(r: &sqlx::postgres::PgRow) -> InvoiceRow {
    InvoiceRow {
        id: r.get("id"),
        merchant_id: r.get("merchant_id"),
        external_order_id: r.get("external_order_id"),
        payment_link_id: r.get("payment_link_id"),
        parent_invoice_id: r.get("parent_invoice_id"),
        status: r.get("status"),
        base_usd_cents: r.get("base_usd_cents"),
        quoted_usd_cents: r.get("quoted_usd_cents"),
        tolerance_cents: r.get("tolerance_cents"),
        chain: r.get("chain"),
        asset: r.get("asset"),
        deposit_address: r.get("deposit_address"),
        ton_memo: r.get("ton_memo"),
        expected_atomic: r.get("expected_atomic"),
        received_atomic: r.get("received_atomic"),
        oracle_price_usd_micros: r.get("oracle_price_usd_micros"),
        rail_switch_count: r.get("rail_switch_count"),
        signed_receipt_paseto: r.get("signed_receipt_paseto"),
        return_url: r.get("return_url"),
        expires_at: r.get("expires_at"),
        late_grace_until: r.get("late_grace_until"),
        confirmed_at: r.get("confirmed_at"),
        created_at: r.get("created_at"),
    }
}

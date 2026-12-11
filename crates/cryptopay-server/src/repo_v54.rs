//! v5.4 PostgreSQL 16 repository extensions:
//! - Watch-only Airlock HD atomic derivation counters (`hd_derivation_counters`)
//! - Immutable `risk_assessments` audit trail & local Threat-Intel / CEX Allowlist queries
//! - Quarantine Admin Review, Signed Clean-Sweep Manifest export (`WHERE airlock_status = 'clean_ready_to_sweep'`)
//! - Hardened Payment Links (`paid_uses`, `max_active_unpaid`, `expires_at`, instant Kill-Switch)
//! - Background Expiry Sweeper (`15s`), Post-Confirmation Reorg Reversal (`reorg_suspense`), & Feed Upserts

use cryptopay_crypto::{derive_evm_child, derive_tron_child, generate_opaque_id};
use cryptopay_risk::{
    ParsedThreatRecords, PermissiveFeedSpec, RiskVerdict, ThreatBloom, normalize_addr, normalize_ip,
};
use cryptopay_types::{AtomicAmount, CanonicalAddress, Chain, InvoiceState};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::config::{RuntimeKeys, WalletRegistry};
use crate::error::ServerError;
use crate::repo::{
    self, InvoiceRow, PaymentLinkRow, append_audit_log_tx, enqueue_generic_webhook_tx,
    fetch_invoice_for_update, insert_ledger_row, map_invoice_row,
};

/// Atomically allocates the next never-reused watch-only HD Airlock address for `chain`
/// (`m/44'/60'/0'/0/{i}` for EVM, `m/44'/195'/0'/0/{i}` for TRON).
pub async fn allocate_airlock_hd_address_tx(
    tx: &mut Transaction<'_, Postgres>,
    wallets: &WalletRegistry,
    chain: Chain,
) -> Result<Option<(CanonicalAddress, i32)>, ServerError> {
    let Some(xpub) = wallets.airlock_hd_xpub(chain) else {
        return Ok(None);
    };
    let family = if chain.is_evm() {
        "evm"
    } else if chain == Chain::Tron {
        "tron"
    } else {
        return Ok(None);
    };
    let idx: i32 = sqlx::query_scalar(
        "UPDATE hd_derivation_counters SET next_index = next_index + 1, updated_at = NOW() \
         WHERE chain_family = $1 RETURNING next_index - 1",
    )
    .bind(family)
    .fetch_one(&mut **tx)
    .await?;
    let idx_u32 = u32::try_from(idx).map_err(|_| ServerError::Conflict("HD index overflow"))?;
    let addr = if chain.is_evm() {
        CanonicalAddress::Evm(derive_evm_child(xpub, idx_u32)?)
    } else {
        CanonicalAddress::Tron(derive_tron_child(xpub, idx_u32)?)
    };
    Ok(Some((addr, idx)))
}

/// Persists an append-only immutable forensic record in `risk_assessments`.
pub async fn insert_risk_assessment_tx(
    tx: &mut Transaction<'_, Postgres>,
    invoice_id: Option<&str>,
    phase: &str,
    chain: Chain,
    sender_address: Option<&str>,
    verdict: &RiskVerdict,
    sources: &[String],
) -> Result<(), ServerError> {
    let reasons_json =
        serde_json::to_value(&verdict.reasons).unwrap_or_else(|_| serde_json::json!([]));
    let sources_json = serde_json::to_value(sources).unwrap_or_else(|_| serde_json::json!([]));
    sqlx::query(
        "INSERT INTO risk_assessments (invoice_id, phase, chain, sender_address, score, band, hard_veto, reasons_json, sources_json) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(invoice_id)
    .bind(phase)
    .bind(chain.as_str())
    .bind(sender_address)
    .bind(i16::from(verdict.score))
    .bind(verdict.band.as_str())
    .bind(verdict.hard_veto)
    .bind(reasons_json)
    .bind(sources_json)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Persists an immutable `pre_screen` risk assessment outside a settlement tx.
pub async fn record_prescreen_assessment(
    pool: &PgPool,
    invoice_id: Option<&str>,
    chain: Chain,
    sender_address: &str,
    verdict: &RiskVerdict,
    sources: &[String],
) -> Result<(), ServerError> {
    let mut tx = pool.begin().await?;
    insert_risk_assessment_tx(
        &mut tx,
        invoice_id,
        "pre_screen",
        chain,
        Some(sender_address),
        verdict,
        sources,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Looks up whether `(chain_family, addr)` exists in PG16 `threat_addresses`, returning `(category, source)`.
pub async fn lookup_threat_address(
    pool: &PgPool,
    chain_family: &str,
    raw_addr: &str,
) -> Result<Option<(String, String)>, ServerError> {
    let norm = normalize_addr(chain_family, raw_addr);
    let row = sqlx::query(
        "SELECT category, source FROM threat_addresses WHERE chain_family = $1 AND address_norm = $2 ORDER BY confidence DESC LIMIT 1",
    )
    .bind(chain_family)
    .bind(&norm)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| (r.get("category"), r.get("source"))))
}

/// Checks whether `(chain_family, addr)` is on our verified CEX hot-wallet allowlist (`cex_allowlist`).
pub async fn is_verified_cex_address(
    pool: &PgPool,
    chain_family: &str,
    raw_addr: &str,
) -> Result<bool, ServerError> {
    let norm = normalize_addr(chain_family, raw_addr);
    let hit: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cex_allowlist WHERE chain_family = $1 AND address_norm = $2 AND verified = TRUE)",
    )
    .bind(chain_family)
    .bind(&norm)
    .fetch_one(pool)
    .await?;
    Ok(hit)
}

/// Checks whether a normalized lowercase ASCII domain is present in PG16 `threat_domains`.
pub async fn is_threat_domain(pool: &PgPool, domain_norm: &str) -> Result<bool, ServerError> {
    let hit: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM threat_domains WHERE domain_norm = $1)")
            .bind(domain_norm)
            .fetch_one(pool)
            .await?;
    Ok(hit)
}

/// Checks whether an IP matches any exact IP or CIDR in PG16 `threat_ip_cidrs` (uses `INET` `GiST` index!).
/// Returns `(is_malicious_or_drop, is_tor_or_proxy)`.
pub async fn lookup_threat_ip(pool: &PgPool, raw_ip: &str) -> Result<(bool, bool), ServerError> {
    let norm = normalize_ip(raw_ip);
    let cats: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT category FROM threat_ip_cidrs WHERE cidr >>= $1::inet")
            .bind(&norm)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
    let bad = cats
        .iter()
        .any(|c| c == "malicious" || c == "spamhaus_drop");
    let tor = cats.iter().any(|c| c == "tor_exit" || c == "proxy");
    Ok((bad, tor))
}

/// Counts recent abandoned/unpaid invoices created by `creator_ip_hash` in the last 10 minutes.
pub async fn count_recent_unpaid_by_ip(pool: &PgPool, ip_hash: &str) -> Result<u8, ServerError> {
    let cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM invoices WHERE creator_ip_hash = $1 \
         AND status IN ('created','awaiting_payment','expired') \
         AND created_at >= NOW() - INTERVAL '10 minutes'",
    )
    .bind(ip_hash)
    .fetch_one(pool)
    .await?;
    Ok(u8::try_from(cnt.max(0)).unwrap_or(u8::MAX))
}

/// Hardened Payment Link creation with min/max bounds, expiration, active-unpaid cap & optional pre-screen.
#[allow(clippy::too_many_arguments)]
pub async fn create_hardened_payment_link(
    pool: &PgPool,
    merchant_id: &str,
    title: &str,
    description: Option<&str>,
    fixed_usd_cents: Option<i64>,
    min_usd_cents: Option<i64>,
    max_usd_cents: Option<i64>,
    max_uses: Option<i32>,
    max_active_unpaid: Option<i32>,
    expires_at: Option<OffsetDateTime>,
    require_pre_screen: bool,
) -> Result<PaymentLinkRow, ServerError> {
    let id = generate_opaque_id("lnk")?;
    let min_c = min_usd_cents.unwrap_or(100).clamp(100, 100_000_000);
    let max_c = max_usd_cents
        .unwrap_or(10_000_000)
        .clamp(min_c, 100_000_000);
    let max_unpaid = max_active_unpaid.unwrap_or(3).clamp(1, 50);
    sqlx::query(
        "INSERT INTO payment_links (id, merchant_id, title, description, fixed_usd_cents, \
         min_usd_cents, max_usd_cents, max_uses, max_active_unpaid, expires_at, require_pre_screen) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(&id)
    .bind(merchant_id)
    .bind(title)
    .bind(description)
    .bind(fixed_usd_cents)
    .bind(min_c)
    .bind(max_c)
    .bind(max_uses)
    .bind(max_unpaid)
    .bind(expires_at)
    .bind(require_pre_screen)
    .execute(pool)
    .await?;
    repo::get_payment_link(pool, &id)
        .await?
        .ok_or(ServerError::NotFound)
}

/// Validates a hardened payment link BEFORE spawning an invoice (does NOT exhaust `paid_uses` on unpaid opens!):
/// - Enforces `active = TRUE`, `revoked_at IS NULL`, `expires_at > NOW()`, and `paid_uses < max_uses`.
/// - Enforces global `max_active_unpaid` on this link AND `<= 2` active unpaid invoices per `creator_ip_hash`!
/// - Enforces open-amount `min_usd_cents..=max_usd_cents`.
/// - Increments telemetry `used_count` cleanly without ever burning `max_uses`!
pub async fn validate_and_track_link_start(
    pool: &PgPool,
    link_id: &str,
    requested_usd_cents: Option<u64>,
    creator_ip_hash: &str,
) -> Result<(PaymentLinkRow, u64), ServerError> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query(
        "SELECT id, merchant_id, title, description, fixed_usd_cents, require_customer_note, \
         customer_note_label, active, max_uses, used_count, min_usd_cents, max_usd_cents, \
         paid_uses, max_active_unpaid, allowed_rails, require_pre_screen, expires_at, revoked_at \
         FROM payment_links WHERE id = $1 FOR UPDATE",
    )
    .bind(link_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ServerError::NotFound)?;

    let link = repo::map_payment_link_row(&row);
    let now = OffsetDateTime::now_utc();
    if !link.active
        || link.revoked_at.is_some()
        || link.expires_at.is_some_and(|exp| exp <= now)
        || link.max_uses.is_some_and(|cap| link.paid_uses >= cap)
    {
        return Err(ServerError::LinkUnavailable);
    }

    // Enforce global active-unpaid cap on this link AND per-IP cap (<= 2) to defeat slot-exhaustion bots!
    let active_on_link: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM invoices WHERE payment_link_id = $1 \
         AND status IN ('created','awaiting_payment','detected_unconfirmed','confirming') \
         AND expires_at > NOW()",
    )
    .bind(link_id)
    .fetch_one(&mut *tx)
    .await?;
    if active_on_link >= i64::from(link.max_active_unpaid) {
        return Err(ServerError::RateLimited {
            retry_after_secs: 30,
        });
    }
    let active_for_ip: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM invoices WHERE payment_link_id = $1 AND creator_ip_hash = $2 \
         AND status IN ('created','awaiting_payment','detected_unconfirmed','confirming') \
         AND expires_at > NOW()",
    )
    .bind(link_id)
    .bind(creator_ip_hash)
    .fetch_one(&mut *tx)
    .await?;
    if active_for_ip >= 2 {
        return Err(ServerError::RateLimited {
            retry_after_secs: 30,
        });
    }

    let cents = if let Some(fixed) = link.fixed_usd_cents {
        u64::try_from(fixed).map_err(|_| ServerError::BadRequest("invalid fixed amount"))?
    } else {
        let raw = requested_usd_cents
            .ok_or(ServerError::BadRequest("usd_cents required for open link"))?;
        let min_u = u64::try_from(link.min_usd_cents.max(100)).unwrap_or(100);
        let max_u = u64::try_from(link.max_usd_cents.max(100)).unwrap_or(10_000_000);
        if raw < min_u || raw > max_u {
            return Err(ServerError::BadRequest(
                "requested amount outside payment link min/max bounds",
            ));
        }
        raw
    };

    sqlx::query(
        "UPDATE payment_links SET used_count = used_count + 1, updated_at = NOW() WHERE id = $1",
    )
    .bind(link_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((link, cents))
}

/// Instant Admin Kill-Switch: revokes a payment link immediately and records immutable `audit_log`.
pub async fn revoke_payment_link(
    pool: &PgPool,
    link_id: &str,
    actor: &str,
) -> Result<(), ServerError> {
    let mut tx = pool.begin().await?;
    let res = sqlx::query(
        "UPDATE payment_links SET active = FALSE, revoked_at = NOW(), updated_at = NOW() WHERE id = $1",
    )
    .bind(link_id)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ServerError::NotFound);
    }
    append_audit_log_tx(
        &mut tx,
        actor,
        "link.revoked",
        link_id,
        &serde_json::json!({ "revoked": true }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Quarantine review record exposed to authenticated Admin Console (`GET /admin/api/quarantine`).
#[derive(Debug, Clone, Serialize)]
pub struct QuarantinedInvoiceItem {
    pub invoice: InvoiceRow,
    pub latest_assessment: Option<serde_json::Value>,
}

pub async fn list_quarantined_invoices(
    pool: &PgPool,
) -> Result<Vec<QuarantinedInvoiceItem>, ServerError> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        crate::repo::invoice_cols!(),
        " FROM invoices WHERE status = 'quarantined_aml_hold' ORDER BY created_at DESC LIMIT 100"
    ))
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let inv = map_invoice_row(r);
        let assess = sqlx::query(
            "SELECT phase, sender_address, score, band, hard_veto, reasons_json, sources_json, created_at \
             FROM risk_assessments WHERE invoice_id = $1 ORDER BY id DESC LIMIT 1",
        )
        .bind(&inv.id)
        .fetch_optional(pool)
        .await?
        .map(|ar| {
            serde_json::json!({
                "phase": ar.get::<String, _>("phase"),
                "sender_address": ar.get::<Option<String>, _>("sender_address"),
                "score": ar.get::<i16, _>("score"),
                "band": ar.get::<String, _>("band"),
                "hard_veto": ar.get::<bool, _>("hard_veto"),
                "reasons": ar.get::<serde_json::Value, _>("reasons_json"),
                "sources": ar.get::<serde_json::Value, _>("sources_json"),
                "created_at": ar.get::<OffsetDateTime, _>("created_at").format(&Rfc3339).unwrap_or_default(),
            })
        });
        out.push(QuarantinedInvoiceItem {
            invoice: inv,
            latest_assessment: assess,
        });
    }
    Ok(out)
}

/// Admin manual review decision on a `quarantined_aml_hold` invoice:
/// - `"approve_clean"`: clears to `confirmed` + `clean_ready_to_sweep`, reclassifies balanced ledger
///   `aml_quarantine_escrow -> merchant_cold_treasury`, issues `PASETO v4` receipt & webhook!
/// - `"confirm_burned"`: keeps `quarantined_aml_hold` + `quarantined_burned` permanently (NEVER sweepable!).
#[allow(clippy::too_many_lines)]
pub async fn decide_quarantined_invoice_tx(
    pool: &PgPool,
    keys: &RuntimeKeys,
    invoice_id: &str,
    decision: &str,
    note: &str,
    actor: &str,
) -> Result<InvoiceRow, ServerError> {
    let mut tx = pool.begin().await?;
    // Acquire invoice locks for `{invoice_id, parent_invoice_id}` in deterministic ascending `id`
    // order BEFORE updating either invoice so concurrent presweep gates (which also lock invoice
    // families in ascending `id` order) can never deadlock with child-invoice approval.
    let parent_hint: Option<String> =
        sqlx::query_scalar("SELECT parent_invoice_id FROM invoices WHERE id = $1")
            .bind(invoice_id)
            .fetch_optional(&mut *tx)
            .await?
            .flatten();
    if let Some(ref pid) = parent_hint {
        let _ = sqlx::query(
            "SELECT id FROM invoices WHERE id = $1 OR id = $2 ORDER BY id ASC FOR UPDATE",
        )
        .bind(invoice_id)
        .bind(pid)
        .fetch_all(&mut *tx)
        .await?;
    }
    let inv = fetch_invoice_for_update(&mut tx, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    if inv.parsed_state()? != InvoiceState::QuarantinedAmlHold {
        return Err(ServerError::Conflict(
            "invoice is not in quarantined_aml_hold",
        ));
    }

    match decision {
        "approve_clean" => {
            // Deposit-backed hard-veto AML hits (OFAC sanctions / stablecoin freeze) MUST NEVER
            // be cleared into Clean Cold Vault! Exclude advisory unauthenticated `pre_screen` rows.
            let has_hard_veto: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM risk_assessments WHERE invoice_id = $1 AND phase <> 'pre_screen' AND hard_veto = TRUE)",
            )
            .bind(invoice_id)
            .fetch_one(&mut *tx)
            .await?;
            if has_hard_veto {
                return Err(ServerError::Conflict(
                    "hard-veto OFAC/frozen deposit cannot be approved for Clean Cold Vault sweep",
                ));
            }
            let received: u128 = inv.received_atomic.parse().unwrap_or(0);
            let expected: u128 = inv
                .expected_atomic
                .as_deref()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let (target_status, target_event, overpaid_excess) = if let (Some(cs), Some(as_s)) =
                (inv.chain.as_deref(), inv.asset.as_deref())
                && let (Ok(chain), Ok(asset)) = (
                    serde_json::from_str::<Chain>(&format!("\"{cs}\"")),
                    serde_json::from_str::<cryptopay_types::Asset>(&format!("\"{as_s}\"")),
                )
                && let Ok(spec) = (cryptopay_types::PaymentRail { chain, asset }).spec()
            {
                let eff_price = if asset.is_stablecoin() {
                    1_000_000_u128
                } else {
                    u128::try_from(inv.oracle_price_usd_micros.unwrap_or(1_000_000).max(1))
                        .unwrap_or(1_000_000)
                };
                let tol_c = u64::try_from(inv.tolerance_cents.max(0)).unwrap_or(0);
                let tol = crate::repo::compute_invoice_tolerance_atomic(
                    asset,
                    spec.decimals,
                    tol_c,
                    eff_price,
                )?;
                match cryptopay_types::evaluate_atomic_payment(
                    cryptopay_types::AtomicAmount(expected),
                    cryptopay_types::AtomicAmount(received),
                    tol,
                ) {
                    cryptopay_types::AtomicPaymentMatch::Exact
                    | cryptopay_types::AtomicPaymentMatch::WithinTolerance { .. } => {
                        ("confirmed", "invoice.confirmed", 0_u128)
                    }
                    cryptopay_types::AtomicPaymentMatch::Overpaid { excess_atomic } => {
                        ("overpaid", "invoice.overpaid", excess_atomic)
                    }
                    cryptopay_types::AtomicPaymentMatch::Underpaid { .. } => {
                        ("underpaid", "invoice.underpaid", 0_u128)
                    }
                }
            } else {
                ("confirmed", "invoice.confirmed", 0_u128)
            };
            let is_settled = matches!(target_status, "confirmed" | "overpaid");

            let tx_row = sqlx::query(
                "SELECT id, tx_hash, log_index, chain, asset, to_address FROM chain_txs WHERE invoice_id = $1 ORDER BY id DESC LIMIT 1",
            )
            .bind(invoice_id)
            .fetch_optional(&mut *tx)
            .await?;

            let receipt_token = if is_settled && let Some(ref tr) = tx_row {
                let claims = cryptopay_crypto::PaymentReceiptClaims {
                    invoice_id: invoice_id.to_owned(),
                    chain: tr.get("chain"),
                    asset: tr.get("asset"),
                    deposit_address: tr.get("to_address"),
                    atomic_amount: received.to_string(),
                    tx_hash: tr.get("tx_hash"),
                    log_index: u32::try_from(tr.get::<i32, _>("log_index").max(0)).unwrap_or(0),
                    confirmed_at_unix: OffsetDateTime::now_utc().unix_timestamp(),
                };
                Some(cryptopay_crypto::issue_signed_receipt(
                    &keys.server_ed25519_seed,
                    &keys.server_ed25519_pubkey,
                    &claims,
                )?)
            } else {
                None
            };

            let next_airlock = if is_settled {
                "clean_ready_to_sweep"
            } else {
                "pending_screening"
            };
            sqlx::query(
                "UPDATE invoices SET status = $2, airlock_status = $3, \
                 risk_score = 0, \
                 signed_receipt_paseto = COALESCE($4, signed_receipt_paseto), \
                 confirmed_at = CASE WHEN $5 AND confirmed_at IS NULL THEN NOW() ELSE confirmed_at END, \
                 updated_at = NOW() WHERE id = $1",
            )
            .bind(invoice_id)
            .bind(target_status)
            .bind(next_airlock)
            .bind(&receipt_token)
            .bind(is_settled)
            .execute(&mut *tx)
            .await?;

            // Record an immutable forensic `manual_review` clearance row in `risk_assessments`
            // (original post_deposit risk assessment remains permanently immutable in the table!).
            if let Some(cs) = inv.chain.as_deref()
                && let Ok(chain_parsed) = serde_json::from_str::<Chain>(&format!("\"{cs}\""))
            {
                let manual_verdict = cryptopay_risk::RiskVerdict {
                    score: 0,
                    band: cryptopay_risk::RiskBand::Green,
                    hard_veto: false,
                    reasons: vec![format!("admin_manual_clearance:{note}")],
                };
                let manual_sources = vec![format!("admin_manual_review:{actor}")];
                insert_risk_assessment_tx(
                    &mut tx,
                    Some(invoice_id),
                    "manual_review",
                    chain_parsed,
                    None,
                    &manual_verdict,
                    &manual_sources,
                )
                .await?;
            }

            if let Some(tr) = tx_row
                && received > 0
            {
                let chain_tx_id: i64 = tr.get("id");
                let asset_s: String = tr.get("asset");
                // Reclassify ONLY the exact net positive `aml_quarantine_escrow` balance to prevent
                // double-crediting `merchant_cold_treasury` on delta-parent or post-settlement holds!
                let net_escrow = crate::repo::net_account_credit_balance_tx(
                    &mut tx,
                    invoice_id,
                    "aml_quarantine_escrow",
                    &asset_s,
                )
                .await?;
                if net_escrow > 0 {
                    let grp = Uuid::new_v4();
                    let amt_s = net_escrow.to_string();
                    insert_ledger_row(
                        &mut tx,
                        grp,
                        invoice_id,
                        chain_tx_id,
                        "aml_quarantine_escrow",
                        "debit",
                        &asset_s,
                        &amt_s,
                        "admin aml clearance",
                    )
                    .await?;
                    insert_ledger_row(
                        &mut tx,
                        grp,
                        invoice_id,
                        chain_tx_id,
                        "merchant_cold_treasury",
                        "credit",
                        &asset_s,
                        &amt_s,
                        "cleared to clean treasury",
                    )
                    .await?;
                }
                let already_overpaid = crate::repo::net_account_credit_balance_tx(
                    &mut tx,
                    invoice_id,
                    "overpaid_credit_due",
                    &asset_s,
                )
                .await?;
                let incremental_overpaid = overpaid_excess.saturating_sub(already_overpaid);
                let already_fee = crate::repo::net_account_credit_balance_tx(
                    &mut tx,
                    invoice_id,
                    "network_fee_reserve",
                    &asset_s,
                )
                .await?;
                let fee_alloc = if is_settled {
                    let inv_fee = inv.network_fee_atomic.parse::<u128>().unwrap_or(0);
                    inv_fee
                        .min(received.saturating_sub(overpaid_excess))
                        .saturating_sub(already_fee)
                } else {
                    0_u128
                };
                crate::repo::book_settlement_subaccounts_tx(
                    &mut tx,
                    invoice_id,
                    chain_tx_id,
                    &asset_s,
                    incremental_overpaid,
                    fee_alloc,
                )
                .await?;

                // If approving a delta top-up child whose parent was quarantine-propagated (without hard veto),
                // reconcile the parent's escrow balance and settle/clear it so the parent is never stranded!
                if is_settled && let Some(ref parent_id) = inv.parent_invoice_id {
                    let parent_hard_veto: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM risk_assessments WHERE invoice_id = $1 AND phase <> 'pre_screen' AND hard_veto = TRUE)",
                    )
                    .bind(parent_id)
                    .fetch_one(&mut *tx)
                    .await?;
                    if !parent_hard_veto
                        && let Some(parent_row) =
                            fetch_invoice_for_update(&mut tx, parent_id).await?
                        && parent_row.status == "quarantined_aml_hold"
                    {
                        let parent_escrow = crate::repo::net_account_credit_balance_tx(
                            &mut tx,
                            parent_id,
                            "aml_quarantine_escrow",
                            &asset_s,
                        )
                        .await?;
                        if parent_escrow > 0 {
                            let pgrp = Uuid::new_v4();
                            let pamt = parent_escrow.to_string();
                            insert_ledger_row(
                                &mut tx,
                                pgrp,
                                parent_id,
                                chain_tx_id,
                                "aml_quarantine_escrow",
                                "debit",
                                &asset_s,
                                &pamt,
                                "parent cleared via delta child approval",
                            )
                            .await?;
                            insert_ledger_row(
                                &mut tx,
                                pgrp,
                                parent_id,
                                chain_tx_id,
                                "merchant_cold_treasury",
                                "credit",
                                &asset_s,
                                &pamt,
                                "parent cleared to clean treasury",
                            )
                            .await?;
                        }
                        let parent_prev: u128 = parent_row.received_atomic.parse().unwrap_or(0);
                        let parent_combined = parent_prev.saturating_add(received);
                        sqlx::query(
                            "UPDATE invoices SET status = 'confirmed', airlock_status = 'clean_ready_to_sweep', \
                             risk_score = 0, received_atomic = $2::numeric, \
                             confirmed_at = COALESCE(confirmed_at, NOW()), updated_at = NOW() WHERE id = $1",
                        )
                        .bind(parent_id)
                        .bind(parent_combined.to_string())
                        .execute(&mut *tx)
                        .await?;
                    }
                }
            }

            if is_settled && let Some(link_id) = &inv.payment_link_id {
                sqlx::query(
                    "UPDATE payment_links SET paid_uses = paid_uses + 1, updated_at = NOW() \
                     WHERE id = $1 AND (max_uses IS NULL OR paid_uses < max_uses)",
                )
                .bind(link_id)
                .execute(&mut *tx)
                .await?;
            }
            if let Some(target_url) = &keys.webhook_target_url {
                enqueue_generic_webhook_tx(
                    &mut tx,
                    invoice_id,
                    target_event,
                    target_url,
                    serde_json::json!({
                        "invoice_id": invoice_id,
                        "external_order_id": inv.external_order_id,
                        "status": target_status,
                        "cleared_by": actor,
                    }),
                )
                .await?;
            }
        }
        "confirm_burned" => {
            sqlx::query(
                "UPDATE invoices SET airlock_status = 'quarantined_burned', updated_at = NOW() WHERE id = $1",
            )
            .bind(invoice_id)
            .execute(&mut *tx)
            .await?;
        }
        _ => {
            return Err(ServerError::BadRequest(
                "decision must be approve_clean or confirm_burned",
            ));
        }
    }

    append_audit_log_tx(
        &mut tx,
        actor,
        "quarantine.decision",
        invoice_id,
        &serde_json::json!({ "decision": decision, "note": note }),
    )
    .await?;
    tx.commit().await?;
    repo::get_invoice_by_id(pool, invoice_id)
        .await?
        .ok_or(ServerError::NotFound)
}

/// One clean, AML-verified Airlock deposit entry ready for offline sweep to the Clean Cold Vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanSweepItem {
    pub invoice_id: String,
    pub chain: String,
    pub asset: String,
    pub deposit_address: String,
    pub airlock_mode: String,
    pub airlock_status: String,
    pub hd_derivation_index: Option<i32>,
    pub derivation_path: Option<String>,
    pub received_atomic: String,
    pub risk_score: Option<i16>,
}

/// STRICT SQL-ENFORCED Clean-Sweep exporter: returns **ONLY** `airlock_status = 'clean_ready_to_sweep'`,
/// `status IN ('confirmed', 'overpaid')`, and strictly Green `COALESCE(risk_score, 0) < 30`.
/// A `quarantined_burned`, `quarantined_aml_hold`, or Mode B Yellow manual-override (`risk_score >= 30`)
/// address can NEVER appear in the Mode A offline manifest!
pub async fn list_clean_sweep_candidates(
    pool: &PgPool,
) -> Result<Vec<CleanSweepItem>, ServerError> {
    let rows = sqlx::query(
        "SELECT id, chain, asset, deposit_address, airlock_mode, airlock_status, \
         hd_derivation_index, received_atomic::text AS received_atomic, risk_score \
         FROM invoices \
         WHERE airlock_status = 'clean_ready_to_sweep' \
           AND status IN ('confirmed', 'overpaid') \
           AND COALESCE(risk_score, 0) < 30 \
           AND parent_invoice_id IS NULL \
           AND deposit_address IS NOT NULL \
           AND chain IS NOT NULL \
           AND asset IS NOT NULL \
         ORDER BY id ASC LIMIT 500",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| {
            let chain: String = r.get("chain");
            let idx: Option<i32> = r.get("hd_derivation_index");
            let derivation_path = idx.map(|i| {
                if chain == "tron" {
                    format!("m/44'/195'/0'/0/{i}")
                } else {
                    format!("m/44'/60'/0'/0/{i}")
                }
            });
            CleanSweepItem {
                invoice_id: r.get("id"),
                chain,
                asset: r.get("asset"),
                deposit_address: r.get("deposit_address"),
                airlock_mode: r.get("airlock_mode"),
                airlock_status: r.get("airlock_status"),
                hd_derivation_index: idx,
                derivation_path,
                received_atomic: r.get("received_atomic"),
                risk_score: r.get("risk_score"),
            }
        })
        .collect())
}

/// Marks swept `clean_ready_to_sweep` invoices as `swept_to_cold` with mandatory `sweep_tx_hash`.
pub async fn mark_invoices_swept_tx(
    pool: &PgPool,
    invoice_ids: &[String],
    sweep_tx_hash: &str,
    actor: &str,
) -> Result<u64, ServerError> {
    if sweep_tx_hash.trim().len() < 16 || invoice_ids.is_empty() {
        return Err(ServerError::BadRequest(
            "valid sweep_tx_hash (>=16 chars) and invoice_ids required",
        ));
    }
    let mut tx = pool.begin().await?;
    let res = sqlx::query(
        "UPDATE invoices SET airlock_status = 'swept_to_cold', sweep_tx_hash = $2, updated_at = NOW() \
         WHERE id = ANY($1) AND airlock_status = 'clean_ready_to_sweep' AND status IN ('confirmed', 'overpaid')",
    )
    .bind(invoice_ids)
    .bind(sweep_tx_hash.trim())
    .execute(&mut *tx)
    .await?;
    let updated = res.rows_affected();
    append_audit_log_tx(
        &mut tx,
        actor,
        "airlock.swept_to_cold",
        sweep_tx_hash.trim(),
        &serde_json::json!({ "invoice_ids": invoice_ids, "updated": updated }),
    )
    .await?;
    tx.commit().await?;
    Ok(updated)
}

/// Background 15s Expiry Sweeper: expires stale `created`/`awaiting_payment` invoices so active amount slots release immediately!
pub async fn expire_stale_invoices_tx(pool: &PgPool) -> Result<u64, ServerError> {
    let res = sqlx::query(
        "UPDATE invoices SET status = 'expired', updated_at = NOW() \
         WHERE status IN ('created', 'awaiting_payment') AND expires_at <= NOW()",
    )
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

/// Candidate confirmed invoice requiring post-confirmation reorg monitoring (`< 15m` old & `>= $500`).
#[derive(Debug, Clone)]
pub struct ReorgWatchTarget {
    pub invoice_id: String,
    pub chain_tx_id: i64,
    pub chain: String,
    pub asset: String,
    pub block_number: i64,
    pub block_hash: String,
    pub amount_atomic: String,
}

pub async fn list_recent_high_value_confirmed_for_reorg(
    pool: &PgPool,
    min_usd_cents: i64,
) -> Result<Vec<ReorgWatchTarget>, ServerError> {
    let rows = sqlx::query(
        "SELECT i.id AS invoice_id, t.id AS chain_tx_id, t.chain, t.asset, t.block_number, \
         t.block_hash, t.amount_atomic::text AS amount_atomic \
         FROM invoices i \
         LEFT JOIN invoices p ON p.id = i.parent_invoice_id \
         JOIN chain_txs t ON t.invoice_id = i.id \
         WHERE i.status IN ('confirmed', 'overpaid', 'reorged_hold') \
           AND GREATEST(i.quoted_usd_cents, COALESCE(p.quoted_usd_cents, 0)) >= $1 \
           AND i.confirmed_at >= NOW() - INTERVAL '15 minutes' \
           AND t.reorged = FALSE AND t.chain <> 'ton' AND t.block_number > 0 \
         ORDER BY i.confirmed_at DESC LIMIT 50",
    )
    .bind(min_usd_cents)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| ReorgWatchTarget {
            invoice_id: r.get("invoice_id"),
            chain_tx_id: r.get("chain_tx_id"),
            chain: r.get("chain"),
            asset: r.get("asset"),
            block_number: r.get("block_number"),
            block_hash: r.get("block_hash"),
            amount_atomic: r.get("amount_atomic"),
        })
        .collect())
}

async fn hold_related_parent_invoice_tx(
    tx: &mut Transaction<'_, Postgres>,
    keys: &RuntimeKeys,
    parent_invoice_id: &str,
    target: &ReorgWatchTarget,
) -> Result<(), ServerError> {
    let held_parent: Option<(Option<String>,)> = sqlx::query_as(
        "UPDATE invoices SET status = 'reorged_hold', airlock_status = 'pending_screening', updated_at = NOW() \
         WHERE id = $1 AND status IN ('confirmed', 'overpaid') \
         RETURNING external_order_id",
    )
    .bind(parent_invoice_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((parent_ext_id,)) = held_parent {
        if let Some(url) = &keys.webhook_target_url {
            enqueue_generic_webhook_tx(
                tx,
                parent_invoice_id,
                "invoice.reorged_hold",
                url,
                serde_json::json!({
                    "invoice_id": parent_invoice_id,
                    "external_order_id": parent_ext_id,
                    "status": "reorged_hold",
                    "block_number": target.block_number,
                    "block_hash": target.block_hash,
                    "reorged_child_invoice_id": target.invoice_id,
                }),
            )
            .await?;
        }
        append_audit_log_tx(
            tx,
            "reorg_monitor",
            "invoice.reorged_hold",
            parent_invoice_id,
            &serde_json::json!({
                "chain_tx_id": target.chain_tx_id,
                "reorged_child_invoice_id": target.invoice_id,
                "block_number": target.block_number,
            }),
        )
        .await?;
    }
    Ok(())
}

/// Atomically transitions a reorged invoice to `reorged_hold`, flags `chain_txs.reorged = TRUE`,
/// writes balanced double-entry reversal (`merchant_cold_treasury debit` -> `reorg_suspense credit`),
/// and enqueues `invoice.reorged_hold` webhook!
#[allow(clippy::too_many_lines)]
pub async fn mark_invoice_reorged_tx(
    pool: &PgPool,
    keys: &RuntimeKeys,
    target: &ReorgWatchTarget,
) -> Result<(), ServerError> {
    let parent_hint: Option<String> =
        sqlx::query_scalar("SELECT parent_invoice_id FROM invoices WHERE id = $1")
            .bind(&target.invoice_id)
            .fetch_optional(pool)
            .await?
            .flatten();
    let mut tx = pool.begin().await?;
    if let Some(ref parent_id) = parent_hint {
        // Lock parent and child in ascending ID order (matching settlement) to prevent deadlocks.
        let _ =
            sqlx::query("SELECT id FROM invoices WHERE id IN ($1, $2) ORDER BY id ASC FOR UPDATE")
                .bind(&target.invoice_id)
                .bind(parent_id)
                .fetch_all(&mut *tx)
                .await?;
    }
    let inv = fetch_invoice_for_update(&mut tx, &target.invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let already_reorged: Option<bool> = sqlx::query_scalar(
        "SELECT reorged FROM chain_txs WHERE id = $1 AND invoice_id = $2 FOR UPDATE",
    )
    .bind(target.chain_tx_id)
    .bind(&target.invoice_id)
    .fetch_optional(&mut *tx)
    .await?;
    if already_reorged != Some(false) {
        return Ok(());
    }
    let state = inv.parsed_state()?;
    let was_settled = state.is_settled();
    if !was_settled && state != InvoiceState::ReorgedHold {
        return Ok(());
    }
    if was_settled {
        let _ = state.transition_to(InvoiceState::ReorgedHold)?;
    }

    sqlx::query("UPDATE chain_txs SET finalized = FALSE, reorged = TRUE WHERE id = $1")
        .bind(target.chain_tx_id)
        .execute(&mut *tx)
        .await?;
    if was_settled {
        sqlx::query(
            "UPDATE invoices SET status = 'reorged_hold', airlock_status = 'pending_screening', updated_at = NOW() WHERE id = $1",
        )
        .bind(&target.invoice_id)
        .execute(&mut *tx)
        .await?;
        let _ = crate::auto_sweep::cancel_in_flight_sweep_jobs_tx(
            &mut tx,
            &target.invoice_id,
            "reorg_detected_in_mark_invoice_reorged_tx",
        )
        .await?;
    }

    // Unwind net outstanding overpaid_credit_due / network_fee_reserve credits linked to either
    // this reorged transfer OR the invalidated invoice (including reserves posted when a delta
    // top-up child settled a parent), capping reorg_suspense at the orphaned transfer amount.
    let sub_credits: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT invoice_id, account, \
                SUM(CASE WHEN direction = 'credit' THEN amount_atomic ELSE -amount_atomic END)::text \
         FROM ledger_entries \
         WHERE (chain_tx_id = $1 OR invoice_id = $2) \
           AND account IN ('overpaid_credit_due', 'network_fee_reserve') \
         GROUP BY invoice_id, account \
         HAVING SUM(CASE WHEN direction = 'credit' THEN amount_atomic ELSE -amount_atomic END) > 0",
    )
    .bind(target.chain_tx_id)
    .bind(&target.invoice_id)
    .fetch_all(&mut *tx)
    .await?;
    let total_amt = target.amount_atomic.parse::<u128>().unwrap_or(0);
    let mut suspense_remaining = total_amt;
    let mut held_other_invoices: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for (entry_inv_id, acct, amt_s) in sub_credits {
        let amt = amt_s.parse::<u128>().unwrap_or(0);
        if amt == 0 {
            continue;
        }
        if entry_inv_id == target.invoice_id {
            let to_suspense = amt.min(suspense_remaining);
            let to_treasury = amt.saturating_sub(to_suspense);
            if to_suspense > 0 {
                suspense_remaining = suspense_remaining.saturating_sub(to_suspense);
                let sg = Uuid::new_v4();
                let s_str = to_suspense.to_string();
                insert_ledger_row(
                    &mut tx,
                    sg,
                    &entry_inv_id,
                    target.chain_tx_id,
                    &acct,
                    "debit",
                    &target.asset,
                    &s_str,
                    "reorg sub-account reversal",
                )
                .await?;
                insert_ledger_row(
                    &mut tx,
                    sg,
                    &entry_inv_id,
                    target.chain_tx_id,
                    "reorg_suspense",
                    "credit",
                    &target.asset,
                    &s_str,
                    "reorg suspense hold",
                )
                .await?;
            }
            if to_treasury > 0 {
                let tg = Uuid::new_v4();
                let t_str = to_treasury.to_string();
                insert_ledger_row(
                    &mut tx,
                    tg,
                    &entry_inv_id,
                    target.chain_tx_id,
                    &acct,
                    "debit",
                    &target.asset,
                    &t_str,
                    "reorg reserve return to treasury",
                )
                .await?;
                insert_ledger_row(
                    &mut tx,
                    tg,
                    &entry_inv_id,
                    target.chain_tx_id,
                    "merchant_cold_treasury",
                    "credit",
                    &target.asset,
                    &t_str,
                    "reorg reserve return to treasury",
                )
                .await?;
            }
        } else {
            // Reserve belonged to a delta-topup parent invoice: unwind under the parent invoice ID,
            // move the parent into `reorged_hold`, and notify the merchant webhook for the parent too.
            let pg = Uuid::new_v4();
            insert_ledger_row(
                &mut tx,
                pg,
                &entry_inv_id,
                target.chain_tx_id,
                &acct,
                "debit",
                &target.asset,
                &amt_s,
                "parent reorg reserve reversal",
            )
            .await?;
            insert_ledger_row(
                &mut tx,
                pg,
                &entry_inv_id,
                target.chain_tx_id,
                "merchant_cold_treasury",
                "credit",
                &target.asset,
                &amt_s,
                "parent reorg reserve return",
            )
            .await?;
            if held_other_invoices.insert(entry_inv_id.clone()) {
                hold_related_parent_invoice_tx(&mut tx, keys, &entry_inv_id, target).await?;
            }
        }
    }
    // Always propagate `reorged_hold` to a delta-topup parent even when the child carried zero
    // sub-account reserves (e.g., exact-amount zero-fee delta settlement).
    if let Some(ref parent_id) = inv.parent_invoice_id
        && held_other_invoices.insert(parent_id.clone())
    {
        hold_related_parent_invoice_tx(&mut tx, keys, parent_id, target).await?;
    }
    if suspense_remaining > 0 {
        let grp = Uuid::new_v4();
        let rev_s = suspense_remaining.to_string();
        insert_ledger_row(
            &mut tx,
            grp,
            &target.invoice_id,
            target.chain_tx_id,
            "merchant_cold_treasury",
            "debit",
            &target.asset,
            &rev_s,
            "confirmed block reorg reversal",
        )
        .await?;
        insert_ledger_row(
            &mut tx,
            grp,
            &target.invoice_id,
            target.chain_tx_id,
            "reorg_suspense",
            "credit",
            &target.asset,
            &rev_s,
            "reorg suspense hold",
        )
        .await?;
    }

    if was_settled && let Some(url) = &keys.webhook_target_url {
        enqueue_generic_webhook_tx(
            &mut tx,
            &target.invoice_id,
            "invoice.reorged_hold",
            url,
            serde_json::json!({
                "invoice_id": target.invoice_id,
                "external_order_id": inv.external_order_id,
                "status": "reorged_hold",
                "block_number": target.block_number,
                "block_hash": target.block_hash,
            }),
        )
        .await?;
    }
    append_audit_log_tx(
        &mut tx,
        "reorg_monitor",
        "invoice.reorged_hold",
        &target.invoice_id,
        &serde_json::json!({
            "chain_tx_id": target.chain_tx_id,
            "block_number": target.block_number,
            "block_hash": target.block_hash,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Bulk-upserts deduplicated records from a permissive feed into PG16 threat-intel tables
/// and records sync metadata in `threat_feed_sync_state`.
/// Fetches the last stored `ETag` for `feed_name` so 15m syncs can use `If-None-Match`.
pub async fn get_threat_feed_etag(
    pool: &PgPool,
    feed_name: &str,
) -> Result<Option<String>, ServerError> {
    let etag: Option<Option<String>> =
        sqlx::query_scalar("SELECT last_etag FROM threat_feed_sync_state WHERE feed_name = $1")
            .bind(feed_name)
            .fetch_optional(pool)
            .await?;
    Ok(etag.flatten())
}

pub async fn upsert_threat_feed_tx(
    pool: &PgPool,
    spec: &PermissiveFeedSpec,
    records: &ParsedThreatRecords,
) -> Result<usize, ServerError> {
    upsert_threat_feed_with_etag_tx(pool, spec, records, None).await
}

pub async fn upsert_threat_feed_with_etag_tx(
    pool: &PgPool,
    spec: &PermissiveFeedSpec,
    records: &ParsedThreatRecords,
    etag: Option<&str>,
) -> Result<usize, ServerError> {
    let mut tx = pool.begin().await?;
    for (fam, addr) in &records.addresses {
        sqlx::query(
            "INSERT INTO threat_addresses (chain_family, address_norm, category, source, confidence) \
             VALUES ($1,$2,$3,$4,100) \
             ON CONFLICT (chain_family, address_norm, source) DO UPDATE SET updated_at = NOW()",
        )
        .bind(fam)
        .bind(addr)
        .bind(spec.category)
        .bind(spec.name)
        .execute(&mut *tx)
        .await?;
    }
    for dom in &records.domains {
        sqlx::query(
            "INSERT INTO threat_domains (domain_norm, category, source) VALUES ($1,$2,$3) \
             ON CONFLICT (domain_norm, source) DO UPDATE SET updated_at = NOW()",
        )
        .bind(dom)
        .bind(spec.category)
        .bind(spec.name)
        .execute(&mut *tx)
        .await?;
    }
    for cidr in &records.ip_cidrs {
        sqlx::query(
            "INSERT INTO threat_ip_cidrs (cidr, category, source) VALUES ($1::inet,$2,$3) \
             ON CONFLICT (cidr, source) DO UPDATE SET updated_at = NOW()",
        )
        .bind(cidr)
        .bind(spec.category)
        .bind(spec.name)
        .execute(&mut *tx)
        .await?;
    }
    let total = records.addresses.len() + records.domains.len() + records.ip_cidrs.len();
    let total_i32 = i32::try_from(total).unwrap_or(i32::MAX);
    sqlx::query(
        "INSERT INTO threat_feed_sync_state (feed_name, source_url, license_tag, record_count, last_etag, last_synced_at, last_error) \
         VALUES ($1,$2,$3,$4,$5,NOW(),NULL) \
         ON CONFLICT (feed_name) DO UPDATE SET record_count = EXCLUDED.record_count, \
             last_etag = COALESCE(EXCLUDED.last_etag, threat_feed_sync_state.last_etag), \
             last_synced_at = NOW(), last_error = NULL",
    )
    .bind(spec.name)
    .bind(spec.url)
    .bind(spec.license_tag)
    .bind(total_i32)
    .bind(etag)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(total)
}

/// Rebuilds the `256 KiB` in-RAM [`ThreatBloom`] cleanly from PG16 `threat_addresses`, `threat_domains`,
/// and single-host `threat_ip_cidrs` (`masklen = 32` or `128`). If any table exceeds `100_000` rows,
/// marks the Bloom filter `overflowed` so callers fall back to indexed PG16 lookups with ZERO false negatives!
pub async fn rebuild_bloom_from_pg(pool: &PgPool) -> Result<ThreatBloom, ServerError> {
    const BLOOM_LOAD_CAP: usize = 100_000;
    let mut bloom = ThreatBloom::new();
    let addrs = sqlx::query(
        "SELECT chain_family, address_norm FROM threat_addresses ORDER BY updated_at DESC LIMIT 100001",
    )
    .fetch_all(pool)
    .await?;
    if addrs.len() > BLOOM_LOAD_CAP {
        bloom.mark_overflowed();
    }
    for r in addrs.into_iter().take(BLOOM_LOAD_CAP) {
        let fam: String = r.get("chain_family");
        let addr: String = r.get("address_norm");
        bloom.insert_address(&fam, &addr);
    }
    let doms: Vec<String> = sqlx::query_scalar(
        "SELECT domain_norm FROM threat_domains ORDER BY updated_at DESC LIMIT 100001",
    )
    .fetch_all(pool)
    .await?;
    if doms.len() > BLOOM_LOAD_CAP {
        bloom.mark_overflowed();
    }
    for d in doms.into_iter().take(BLOOM_LOAD_CAP) {
        bloom.insert_domain(&d);
    }
    let ips: Vec<String> = sqlx::query_scalar(
        "SELECT host(cidr) FROM threat_ip_cidrs WHERE masklen(cidr) IN (32, 128) ORDER BY updated_at DESC LIMIT 100001",
    )
    .fetch_all(pool)
    .await?;
    if ips.len() > BLOOM_LOAD_CAP {
        bloom.mark_overflowed();
    }
    for ip in ips.into_iter().take(BLOOM_LOAD_CAP) {
        bloom.insert_ip(&ip);
    }
    Ok(bloom)
}

/// Lists active unpaid, underpaid, late-grace, AND unswept HD Airlock (`clean_ready_to_sweep`) invoices.
/// Watching unswept `hd_per_invoice` Airlock addresses until `swept_to_cold` ensures a late tainted
/// deposit arriving after settlement immediately quarantines and burns the address before sweep!
/// Queries up to `1001` rows so the watcher can detect truncation and avoid advancing cursors past omitted rows.
pub async fn list_active_watch_invoices(pool: &PgPool) -> Result<Vec<InvoiceRow>, ServerError> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        crate::repo::invoice_cols!(),
        " FROM invoices \
         WHERE deposit_address IS NOT NULL AND chain IS NOT NULL AND asset IS NOT NULL \
           AND (status IN ('awaiting_payment','detected_unconfirmed','confirming','underpaid') \
                OR (status = 'expired' AND late_grace_until > NOW()) \
                OR (airlock_mode = 'hd_per_invoice' AND status IN ('confirmed','overpaid') \
                    AND airlock_status = 'clean_ready_to_sweep' AND sweep_tx_hash IS NULL)) \
         ORDER BY created_at ASC LIMIT 1001"
    ))
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(map_invoice_row).collect())
}

/// Persisted per-address blockchain scan cursor (`chain_scan_cursors`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ChainScanCursor {
    pub last_block: u64,
    pub last_ton_lt: i64,
    pub last_tron_ts_ms: i64,
}

/// Reads the persisted scan cursor for `(chain, deposit_address)`.
pub async fn get_chain_scan_cursor(
    pool: &PgPool,
    chain: Chain,
    deposit_address: &str,
) -> Result<Option<ChainScanCursor>, ServerError> {
    let row = sqlx::query(
        "SELECT last_block, last_ton_lt, last_tron_ts_ms \
         FROM chain_scan_cursors WHERE chain = $1 AND deposit_address = $2",
    )
    .bind(chain.as_str())
    .bind(deposit_address)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| ChainScanCursor {
        last_block: u64::try_from(r.get::<i64, _>("last_block").max(0)).unwrap_or(0),
        last_ton_lt: r.get::<i64, _>("last_ton_lt").max(0),
        last_tron_ts_ms: r.get::<i64, _>("last_tron_ts_ms").max(0),
    }))
}

/// Monotonically advances the persisted scan cursor for `(chain, deposit_address)`.
pub async fn advance_chain_scan_cursor(
    pool: &PgPool,
    chain: Chain,
    deposit_address: &str,
    cursor: ChainScanCursor,
) -> Result<(), ServerError> {
    let blk = i64::try_from(cursor.last_block).unwrap_or(i64::MAX);
    sqlx::query(
        "INSERT INTO chain_scan_cursors (chain, deposit_address, last_block, last_ton_lt, last_tron_ts_ms, updated_at) \
         VALUES ($1, $2, $3, $4, $5, NOW()) \
         ON CONFLICT (chain, deposit_address) DO UPDATE SET \
             last_block = GREATEST(chain_scan_cursors.last_block, EXCLUDED.last_block), \
             last_ton_lt = GREATEST(chain_scan_cursors.last_ton_lt, EXCLUDED.last_ton_lt), \
             last_tron_ts_ms = GREATEST(chain_scan_cursors.last_tron_ts_ms, EXCLUDED.last_tron_ts_ms), \
             updated_at = NOW()",
    )
    .bind(chain.as_str())
    .bind(deposit_address)
    .bind(blk)
    .bind(cursor.last_ton_lt.max(0))
    .bind(cursor.last_tron_ts_ms.max(0))
    .execute(pool)
    .await?;
    Ok(())
}

/// Pure integer volatile-asset late-payment FX slippage check (`> 2%` adverse price drop!).
/// Returns `Some(recomputed_expected_atomic)` if a late payment on a volatile asset experienced `> 2%`
/// USD drop since invoice quote time (`current_price * 100 < locked_price * 98`), else `None`.
pub fn compute_late_volatile_reprice_atomic(
    base_usd_cents: u64,
    decimals: u8,
    locked_price_micros: u128,
    current_price_micros: u128,
) -> Option<AtomicAmount> {
    if locked_price_micros == 0 || current_price_micros == 0 {
        return None;
    }
    // Check strictly: current_price < 98% of locked_price using checked integer cross-multiplication!
    if current_price_micros.saturating_mul(100) >= locked_price_micros.saturating_mul(98) {
        return None;
    }
    let scale = 10_u128.pow(u32::from(decimals));
    let numerator = u128::from(base_usd_cents)
        .checked_mul(scale)?
        .checked_mul(10_000)?;
    Some(AtomicAmount(numerator.div_ceil(current_price_micros)))
}

/// Paginated Admin invoice ledger list (`GET /admin/api/invoices`).
pub async fn list_admin_invoices(
    pool: &PgPool,
    status_filter: Option<&str>,
    query: Option<&str>,
    limit: i64,
) -> Result<Vec<InvoiceRow>, ServerError> {
    let cap = limit.clamp(1, 200);
    let q_like = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", s.replace('%', "\\%").replace('_', "\\_")));
    let st = status_filter
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");
    let rows = sqlx::query(concat!(
        "SELECT ",
        crate::repo::invoice_cols!(),
        " FROM invoices \
         WHERE ($1::text IS NULL OR status = $1) \
           AND ($2::text IS NULL OR id ILIKE $2 ESCAPE '\\' OR COALESCE(deposit_address,'') ILIKE $2 ESCAPE '\\' OR COALESCE(external_order_id,'') ILIKE $2 ESCAPE '\\') \
         ORDER BY created_at DESC LIMIT $3"
    ))
    .bind(st)
    .bind(q_like)
    .bind(cap)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(map_invoice_row).collect())
}

/// Outbox delivery row exposed to authenticated Admin Console (`GET /admin/api/webhooks`).
#[derive(Debug, Clone, Serialize)]
pub struct AdminWebhookItem {
    pub id: i64,
    pub event_id: String,
    pub invoice_id: String,
    pub event_type: String,
    pub target_url: String,
    pub status: String,
    pub attempts: i32,
    pub last_http_status: Option<i32>,
    pub last_error: Option<String>,
    pub payload_json: serde_json::Value,
    pub created_at: String,
    pub delivered_at: Option<String>,
}

/// Lists recent webhook outbox deliveries plus summary counters (`delivered`, `pending`, `dead_letter`).
pub async fn list_admin_webhooks(
    pool: &PgPool,
    limit: i64,
) -> Result<(Vec<AdminWebhookItem>, i64, i64, i64), ServerError> {
    let cap = limit.clamp(1, 200);
    let counts = sqlx::query(
        "SELECT \
            COUNT(*) FILTER (WHERE status = 'delivered') AS delivered, \
            COUNT(*) FILTER (WHERE status = 'pending') AS pending, \
            COUNT(*) FILTER (WHERE status = 'dead_letter') AS dead_letter \
         FROM webhook_outbox",
    )
    .fetch_one(pool)
    .await?;
    let rows = sqlx::query(
        "SELECT id, event_id, invoice_id, event_type, target_url, status, attempts, \
                last_http_status, last_error, payload_json, created_at, delivered_at \
         FROM webhook_outbox ORDER BY id DESC LIMIT $1",
    )
    .bind(cap)
    .fetch_all(pool)
    .await?;
    let items = rows
        .into_iter()
        .map(|r| AdminWebhookItem {
            id: r.get("id"),
            event_id: r.get("event_id"),
            invoice_id: r.get("invoice_id"),
            event_type: r.get("event_type"),
            target_url: r.get("target_url"),
            status: r.get("status"),
            attempts: r.get("attempts"),
            last_http_status: r.get("last_http_status"),
            last_error: r.get("last_error"),
            payload_json: r.get("payload_json"),
            created_at: r
                .get::<OffsetDateTime, _>("created_at")
                .format(&Rfc3339)
                .unwrap_or_default(),
            delivered_at: r
                .get::<Option<OffsetDateTime>, _>("delivered_at")
                .and_then(|t| t.format(&Rfc3339).ok()),
        })
        .collect();
    Ok((
        items,
        counts.get("delivered"),
        counts.get("pending"),
        counts.get("dead_letter"),
    ))
}

/// Re-queues a `dead_letter` (or failed/pending) webhook for immediate delivery with an audit log entry.
pub async fn replay_webhook_outbox_tx(
    pool: &PgPool,
    webhook_id: i64,
    actor: &str,
) -> Result<(), ServerError> {
    let mut tx = pool.begin().await?;
    let res = sqlx::query(
        "UPDATE webhook_outbox \
         SET status = 'pending', attempts = 0, next_attempt_at = NOW(), last_error = NULL \
         WHERE id = $1 AND status IN ('dead_letter', 'pending')",
    )
    .bind(webhook_id)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ServerError::NotFound);
    }
    append_audit_log_tx(
        &mut tx,
        actor,
        "webhook.replay",
        &webhook_id.to_string(),
        &serde_json::json!({ "replayed": true }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Prunes expired replay nonces older than 2 hours so `replay_nonces` stays bounded forever.
pub async fn prune_expired_replay_nonces(pool: &PgPool) -> Result<u64, ServerError> {
    let res =
        sqlx::query("DELETE FROM replay_nonces WHERE created_at < NOW() - INTERVAL '2 hours'")
            .execute(pool)
            .await?;
    Ok(res.rows_affected())
}

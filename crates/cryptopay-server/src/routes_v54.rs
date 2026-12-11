//! v5.4 HTTP route handlers:
//! - Host-Lock `421 Misdirected Request` Anti-Phishing Middleware
//! - Self-Hosted MIT `ALTCHA` `PoW` Challenge (`GET /v1/pow/challenge`)
//! - Pre-Deposit Sender AML Prescreen (`POST /v1/checkout/{id}/prescreen`)
//! - Expired Invoice Renew (`POST /v1/checkout/{id}/renew`)
//! - Admin Link Kill-Switch, Quarantine Review & Ed25519-Signed Clean-Sweep Manifest Export

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{self, HeaderMap};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use cryptopay_risk::{
    AltchaChallenge, RiskBand, issue_altcha_challenge_scoped, sanitize_merchant_text,
    validate_allowed_host,
};
use cryptopay_types::{Asset, Chain, PaymentRail};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::ServerError;
use crate::repo;
use crate::risk_gate::{evaluate_deposit_risk, sign_sweep_manifest};
use crate::routes::{
    CheckoutSnapshotDto, ClientIp, broadcast_snapshot, build_checkout_snapshot, now_unix_u64,
    parse_asset_str, parse_chain_str, require_admin_session,
};
use crate::state::AppState;

/// Strict canonical `Host` header enforcement middleware (`421 Misdirected Request` on foreign/mirror hosts!).
pub async fn host_lock_middleware(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if !state.risk_config.allowed_hosts.is_empty() {
        let host_hdr = request
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if validate_allowed_host(host_hdr, &state.risk_config.allowed_hosts).is_err() {
            return ServerError::OriginMismatch.into_response();
        }
    }
    next.run(request).await
}

#[derive(Debug, Deserialize)]
pub struct PowChallengeQuery {
    pub scope: Option<String>,
}

/// `GET /v1/pow/challenge?scope=<link_id>` — issues a stateless self-hosted MIT `ALTCHA` SHA-256 `PoW` challenge.
pub async fn get_pow_challenge(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Query(q): Query<PowChallengeQuery>,
) -> Result<Json<AltchaChallenge>, ServerError> {
    state.public_limiter.check(&format!("pow:{ip}")).await?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let ch = issue_altcha_challenge_scoped(
        &state.risk_config.pow_hmac_secret,
        state.risk_config.pow_difficulty,
        180,
        now,
        q.scope.as_deref(),
    )?;
    Ok(Json(ch))
}

#[derive(Debug, Deserialize)]
pub struct PrescreenRequest {
    pub from_address: String,
    pub chain: Option<Chain>,
    pub asset: Option<Asset>,
}

#[derive(Debug, Serialize)]
pub struct PrescreenResponse {
    pub allowed: bool,
    pub score: u8,
    pub band: RiskBand,
    pub hard_veto: bool,
    pub reasons: Vec<String>,
}

/// `POST /v1/checkout/{id}/prescreen` — screens a customer's declared sender address BEFORE
/// revealing the deposit address on high-risk orders (`403 AmlQuarantined` on `Red` band!).
pub async fn prescreen_checkout_sender(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(invoice_id): Path<String>,
    Json(payload): Json<PrescreenRequest>,
) -> Result<Json<PrescreenResponse>, ServerError> {
    state.public_limiter.check(&format!("pre:{ip}")).await?;
    let inv = repo::get_invoice_by_id(&state.pool, &invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;

    let chain = match payload.chain {
        Some(c) => c,
        None => parse_chain_str(inv.chain.as_deref().unwrap_or("ethereum"))?,
    };
    let asset = match payload.asset {
        Some(a) => a,
        None => parse_asset_str(inv.asset.as_deref().unwrap_or("USDT"))?,
    };
    let sender = payload.from_address.trim();
    if sender.is_empty() || sender.len() > 128 {
        return Err(ServerError::BadRequest("invalid from_address"));
    }

    let (verdict, sources) = evaluate_deposit_risk(
        &state,
        Some(&inv),
        chain,
        asset,
        Some(sender),
        None,
        Some(ip),
        None,
    )
    .await?;

    repo::record_prescreen_assessment(
        &state.pool,
        Some(&invoice_id),
        chain,
        sender,
        &verdict,
        &sources,
    )
    .await?;

    if verdict.band.requires_quarantine() {
        return Err(ServerError::AmlQuarantined);
    }
    Ok(Json(PrescreenResponse {
        allowed: true,
        score: verdict.score,
        band: verdict.band,
        hard_veto: verdict.hard_veto,
        reasons: verdict.reasons,
    }))
}

/// `POST /v1/checkout/{id}/renew` — safely renews an unpaid expired invoice with a fresh 15-minute window & quote.
pub async fn renew_checkout_invoice(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(invoice_id): Path<String>,
) -> Result<Json<CheckoutSnapshotDto>, ServerError> {
    state.public_limiter.check(&format!("ren:{ip}")).await?;
    let inv = repo::get_invoice_by_id(&state.pool, &invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let now_unix = now_unix_u64();
    let wallets = state.wallets.load();
    let (price_micros, network_fee) = if let (Some(cs), Some(as_s)) =
        (inv.chain.as_deref(), inv.asset.as_deref())
    {
        let chain = parse_chain_str(cs)?;
        let asset = parse_asset_str(as_s)?;
        let rail = PaymentRail { chain, asset };
        let _ = rail.spec()?;
        let pm = state.oracle.get_fresh_price(
            asset,
            now_unix,
            crate::routes::oracle_max_age_secs(asset),
        )?;
        // Unpaid expired HD TRON addresses remain unactivated on-chain, so price with the same fresh-recipient check.
        let nf = crate::routes::compute_quoted_network_fee(&state, &wallets, rail, now_unix).await;
        (Some(pm), nf)
    } else {
        (None, repo::QuotedNetworkFee::default())
    };
    let renewed = repo::renew_expired_invoice_tx(
        &state.pool,
        &wallets,
        &invoice_id,
        network_fee,
        price_micros,
    )
    .await?;
    let snap = build_checkout_snapshot(&state, renewed).await?;
    broadcast_snapshot(&state, &snap, false);
    Ok(Json(snap))
}

/// `POST /admin/api/links/{id}/revoke` — instant Kill-Switch disabling a compromised payment link.
pub async fn admin_revoke_link(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(link_id): Path<String>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let admin = require_admin_session(&state, &headers)?;
    repo::revoke_payment_link(&state.pool, &link_id, &admin).await?;
    Ok(Json(
        serde_json::json!({ "ok": true, "link_id": link_id, "revoked": true }),
    ))
}

/// `GET /admin/api/quarantine` — lists all `quarantined_aml_hold` invoices + latest immutable risk assessments.
pub async fn admin_list_quarantine(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _admin = require_admin_session(&state, &headers)?;
    let items = repo::list_quarantined_invoices(&state.pool).await?;
    Ok(Json(serde_json::json!({ "quarantined": items })))
}

#[derive(Debug, Deserialize)]
pub struct QuarantineDecisionRequest {
    pub decision: String,
    pub note: Option<String>,
}

/// `POST /admin/api/quarantine/{id}/decision` — Admin manual AML disposition (`approve_clean` or `confirm_burned`).
pub async fn admin_decide_quarantine(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(invoice_id): Path<String>,
    Json(payload): Json<QuarantineDecisionRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let admin = require_admin_session(&state, &headers)?;
    let note = match payload.note.as_deref() {
        Some(raw) if !raw.trim().is_empty() => sanitize_merchant_text(raw, 200)?,
        _ => "admin_review".to_owned(),
    };
    let updated = repo::decide_quarantined_invoice_tx(
        &state.pool,
        &state.keys,
        &invoice_id,
        payload.decision.trim(),
        &note,
        &admin,
    )
    .await?;
    let snap = build_checkout_snapshot(&state, updated.clone()).await?;
    broadcast_snapshot(&state, &snap, true);
    Ok(Json(serde_json::json!({
        "ok": true,
        "invoice_id": updated.id,
        "status": updated.status,
        "airlock_status": updated.airlock_status
    })))
}

/// Canonical unsigned body of the Clean-Sweep Manifest (signed by `server_ed25519_seed` and verified offline!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepManifestPayload {
    pub version: u32,
    pub merchant_id: String,
    pub generated_at_unix: i64,
    pub items: Vec<repo::CleanSweepItem>,
}

/// Signed envelope returned by `GET /admin/api/sweep-manifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedSweepManifest {
    pub payload_json: String,
    pub server_pubkey_hex: String,
    pub signature_hex: String,
    pub item_count: usize,
}

/// `GET /admin/api/sweep-manifest` — exports an Ed25519-signed JSON manifest containing **STRICTLY**
/// `airlock_status = 'clean_ready_to_sweep'` invoices + BIP-44 derivation paths (ZERO quarantined items!).
pub async fn admin_get_sweep_manifest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<SignedSweepManifest>, ServerError> {
    let _admin = require_admin_session(&state, &headers)?;
    let items = repo::list_clean_sweep_candidates(&state.pool).await?;
    let wallets = state.wallets.load();
    let item_count = items.len();
    let payload = SweepManifestPayload {
        version: 1,
        merchant_id: wallets.merchant_id.clone(),
        generated_at_unix: OffsetDateTime::now_utc().unix_timestamp(),
        items,
    };
    let payload_json = serde_json::to_string(&payload)
        .map_err(|_| ServerError::Conflict("failed to serialize manifest"))?;
    let signature_hex =
        sign_sweep_manifest(&state.keys.server_ed25519_seed, payload_json.as_bytes());
    Ok(Json(SignedSweepManifest {
        payload_json,
        server_pubkey_hex: hex::encode(state.keys.server_ed25519_pubkey),
        signature_hex,
        item_count,
    }))
}

#[derive(Debug, Deserialize)]
pub struct ConfirmSweepRequest {
    pub invoice_ids: Vec<String>,
    pub sweep_tx_hash: String,
}

/// `POST /admin/api/sweep-manifest/confirm` — records on-chain sweep tx hash and marks clean invoices `swept_to_cold`.
pub async fn admin_confirm_sweep(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<ConfirmSweepRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let admin = require_admin_session(&state, &headers)?;
    let tx_hash = payload.sweep_tx_hash.trim();
    if !is_valid_sweep_tx_hash(tx_hash) {
        return Err(ServerError::BadRequest(
            "sweep_tx_hash must be a valid 64-hex EVM/TRON or 44-char base64 TON transaction hash",
        ));
    }
    let updated =
        repo::mark_invoices_swept_tx(&state.pool, &payload.invoice_ids, tx_hash, &admin).await?;
    Ok(Json(serde_json::json!({ "ok": true, "updated": updated })))
}

/// `GET /admin/api/gas-station` — returns live Mode A/B status, per-chain Gas Tank telemetry,
/// and `sweep_jobs` queue counts (strictly protected by Argon2id + TOTP admin PASETO session).
pub async fn admin_get_gas_station(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<crate::gas_station::GasStationSnapshot>, ServerError> {
    let _admin = require_admin_session(&state, &headers)?;
    let snap = crate::gas_station::load_gas_station_snapshot(&state.pool).await?;
    Ok(Json(snap))
}

fn is_valid_sweep_tx_hash(raw: &str) -> bool {
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let hex_body = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if hex_body.len() == 64 && hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // Base64 / URL-safe base64 TON 32-byte tx hash (43-44 chars)
    (43..=44).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
}

#[derive(Debug, Deserialize)]
pub struct AdminInvoicesQuery {
    pub status: Option<String>,
    pub q: Option<String>,
    pub limit: Option<i64>,
}

/// `GET /admin/api/invoices` — lists recent invoices for the Admin Console Ledger & Inspector.
pub async fn admin_list_invoices(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AdminInvoicesQuery>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _admin = require_admin_session(&state, &headers)?;
    let invoices = repo::list_admin_invoices(
        &state.pool,
        q.status.as_deref(),
        q.q.as_deref(),
        q.limit.unwrap_or(100),
    )
    .await?;
    Ok(Json(serde_json::json!({ "invoices": invoices })))
}

/// `GET /admin/api/webhooks` — lists recent webhook deliveries and status counts (`delivered`/`pending`/`dead_letter`).
pub async fn admin_list_webhooks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _admin = require_admin_session(&state, &headers)?;
    let (items, delivered, pending, dead_letter) =
        repo::list_admin_webhooks(&state.pool, 100).await?;
    Ok(Json(serde_json::json!({
        "counts": {
            "delivered": delivered,
            "pending": pending,
            "dead_letter": dead_letter,
        },
        "webhooks": items,
    })))
}

/// `POST /admin/api/webhooks/{id}/replay` — re-queues a DLQ/pending webhook for immediate retry.
pub async fn admin_replay_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(webhook_id): Path<i64>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let admin = require_admin_session(&state, &headers)?;
    repo::replay_webhook_outbox_tx(&state.pool, webhook_id, &admin).await?;
    Ok(Json(
        serde_json::json!({ "ok": true, "replayed_id": webhook_id }),
    ))
}

/// `POST /admin/logout` — clears the `__Host-cp_admin` `HttpOnly` session cookie immediately.
pub async fn admin_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ServerError> {
    let _ = require_admin_session(&state, &headers);
    let mut resp = (
        axum::http::StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "logged_out": true })),
    )
        .into_response();
    if let Ok(hv) = header::HeaderValue::from_str(
        "__Host-cp_admin=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
    ) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

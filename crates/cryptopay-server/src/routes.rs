use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
#[cfg(test)]
use axum::response::Html;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use cryptopay_chains::{
    ChainError, EvmInvoiceTarget, FeeSource, FeeStore, MAX_FEE_SAMPLE_AGE_SECS, build_eip681_uri,
    build_ton_jetton_deep_link, build_ton_native_deep_link, canonicalize_ton_hash,
    estimate_rail_fee_for_recipient, fee_usd_micros_to_billable_cents, fetch_and_verify_evm_tx,
    fetch_and_verify_ton_jetton_tx, fetch_and_verify_ton_native_tx, fetch_and_verify_tron_tx,
    format_fee_usd_micros, probe_wrong_evm_network_hint, rank_healthy_rails_with_fees,
    validate_evm_tx_hash, validate_tron_tx_hash,
};
use cryptopay_crypto::{
    BridgeHeaders, CustomerMetadataEnvelope, decrypt_record, issue_admin_session,
    verify_admin_session, verify_bridge_request, verify_totp_code_with_step,
};
use cryptopay_risk::{
    AltchaSolution, extract_ascii_domain, sanitize_merchant_text,
    validate_safe_return_url as risk_validate_return_url, verify_altcha_solution_scoped,
};
use cryptopay_types::asset::ALLOWED_RAILS;
use cryptopay_types::{
    AccsellGatewayOutcome, Asset, AtomicAmount, CanonicalAddress, Chain, EvmAddress, PaymentRail,
    TonAddress, TronAddress, UsdCents, format_atomic, rials_to_usd_cents_ceil,
};
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::error::ServerError;
use crate::guards::SseGuard;
use crate::repo::{
    self, CreateInvoiceParams, IncomingSettlement, InvoiceRow, PaymentLinkRow, QuotedNetworkFee,
};
use crate::risk_gate::{
    hash_client_ip, screen_and_settle_transfer, sign_checkout_envelope, sign_create_attestation,
};
use crate::routes_v54;
use crate::state::{AppState, InvoiceBroadcast, render_qr_svg};

/// Hard HTTP request body ceiling (`16 KiB` — prevents RAM exhaustion attacks).
pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// Maximum allowed oracle quote age for volatile coins before new checkouts fail closed (`180s`).
pub const MAX_ORACLE_AGE_SECS: u64 = 180;
/// Maximum allowed oracle quote age for USD-pegged stablecoins (`600s` — prevents transient RPC outages from hiding USDT/USDC).
pub const MAX_STABLECOIN_ORACLE_AGE_SECS: u64 = 600;
/// NTP clock-skew grace window (`30s`) applied when verifying on-chain block timestamps against `invoice.created_at`.
pub const CLOCK_SKEW_GRACE_SECS: u64 = 30;
/// Admin session cookie lifetime (`1 hour`).
pub const ADMIN_SESSION_TTL_SECS: u64 = 3_600;

pub(crate) const fn oracle_max_age_secs(asset: Asset) -> u64 {
    if asset.is_stablecoin() {
        MAX_STABLECOIN_ORACLE_AGE_SECS
    } else {
        MAX_ORACLE_AGE_SECS
    }
}

/// Computes the live billable network fee (USD cents + source) for quoting an invoice on `rail`.
pub(crate) async fn compute_quoted_network_fee(
    state: &AppState,
    wallets: &crate::config::WalletRegistry,
    rail: PaymentRail,
    now_unix: u64,
) -> QuotedNetworkFee {
    let Ok(spec) = rail.spec() else {
        return QuotedNetworkFee::default();
    };
    let fee_snap = state.fees.snapshot();
    let oracle_snap = state.oracle.snapshot();
    let latency = {
        let breakers = state.breakers.read().await;
        breakers
            .get(&rail.chain)
            .and_then(|cb| cb.best_healthy_latency_ms(now_unix))
            .unwrap_or(500)
    };
    let fresh_tron_recipient =
        rail.chain == Chain::Tron && wallets.airlock_hd_xpub(Chain::Tron).is_some();
    let est = estimate_rail_fee_for_recipient(
        spec,
        &fee_snap,
        &oracle_snap,
        latency,
        now_unix,
        MAX_FEE_SAMPLE_AGE_SECS,
        fresh_tron_recipient,
    );
    QuotedNetworkFee {
        fee_usd_cents: fee_usd_micros_to_billable_cents(est.fee_usd_micros),
        fee_source: Some(est.fee_source.as_str()),
    }
}
/// Embedded zero-CDN Persian/English Checkout SPA HTML.
pub const CHECKOUT_HTML: &str = include_str!("../webui/checkout.html");
/// Embedded zero-CDN Shareable Payment Link SPA HTML.
pub const LINK_HTML: &str = include_str!("../webui/link.html");
/// Embedded zero-CDN Argon2id + TOTP 2FA Admin Console SPA HTML.
pub const ADMIN_HTML: &str = include_str!("../webui/admin.html");
/// Embedded self-hosted `IRANYekanX` variable font (`woff2`, zero external CDN).
pub const WEBUI_FONT_WOFF2: &[u8] = include_bytes!("../webui/IRANYekanXVF.woff2");

/// Builds the complete hardened Axum router (public checkout, SSE, shareable links,
/// Ed25519-signed `Accsell` bridge API, and Argon2id + TOTP 2FA admin console).
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        // Operational endpoints
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        // Embedded zero-CDN WebUI pages, modular i18n packs & self-hosted variable font
        .route("/assets/font.woff2", get(serve_webui_font))
        .route("/v1/i18n/{lang}", get(serve_i18n_bundle))
        .route("/pay/{id}", get(serve_checkout_html))
        .route("/l/{id}", get(serve_link_html))
        .route("/admin", get(serve_admin_html))
        // Public Checkout & SSE API
        .route("/v1/pow/challenge", get(routes_v54::get_pow_challenge))
        .route("/v1/checkout/{id}", get(get_checkout_snapshot))
        .route(
            "/v1/checkout/{id}/prescreen",
            post(routes_v54::prescreen_checkout_sender),
        )
        .route(
            "/v1/checkout/{id}/renew",
            post(routes_v54::renew_checkout_invoice),
        )
        .route("/v1/checkout/{id}/select-rail", post(select_checkout_rail))
        .route("/v1/checkout/{id}/metadata", post(upload_checkout_metadata))
        .route(
            "/v1/checkout/{id}/email-receipt",
            post(crate::email_receipt::register_or_send_email_receipt),
        )
        .route("/v1/checkout/{id}/txid", post(submit_checkout_txid))
        .route("/v1/sse/{id}", get(stream_invoice_sse))
        // Public Shareable Payment Links API
        .route("/v1/links/{id}", get(get_public_link))
        .route("/v1/links/{id}/start", post(start_link_checkout))
        // Ed25519-Signed Accsell Bridge API
        .route("/v1/bridge/info", get(bridge_info))
        .route("/v1/invoices", post(bridge_create_invoice))
        .route("/v1/invoices/recover", get(bridge_recover_invoices))
        .route("/v1/invoices/{id}/status", get(bridge_invoice_status))
        .route("/v1/links", post(bridge_create_link))
        // Standalone Admin Console API (Argon2id + RFC 6238 TOTP 2FA + PASETO v4 HttpOnly Cookie)
        .route("/admin/login", post(admin_login))
        .route("/admin/logout", post(routes_v54::admin_logout))
        .route("/admin/api/overview", get(admin_overview))
        .route("/admin/api/invoices", get(routes_v54::admin_list_invoices))
        .route("/admin/api/webhooks", get(routes_v54::admin_list_webhooks))
        .route(
            "/admin/api/webhooks/{id}/replay",
            post(routes_v54::admin_replay_webhook),
        )
        .route("/admin/api/links", post(admin_create_link))
        .route(
            "/admin/api/links/{id}/revoke",
            post(routes_v54::admin_revoke_link),
        )
        .route(
            "/admin/api/quarantine",
            get(routes_v54::admin_list_quarantine),
        )
        .route(
            "/admin/api/quarantine/{id}/decision",
            post(routes_v54::admin_decide_quarantine),
        )
        .route(
            "/admin/api/sweep-manifest",
            get(routes_v54::admin_get_sweep_manifest),
        )
        .route(
            "/admin/api/sweep-manifest/confirm",
            post(routes_v54::admin_confirm_sweep),
        )
        .route(
            "/admin/api/gas-station",
            get(routes_v54::admin_get_gas_station),
        )
        .route("/admin/api/ledger.csv", get(admin_export_ledger_csv))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            routes_v54::host_lock_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn security_headers_middleware(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
        );
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

fn sha256_csp_tag(html: &str, open_tag: &str, close_tag: &str) -> Option<String> {
    let start = html.find(open_tag)? + open_tag.len();
    let end = html[start..].find(close_tag)? + start;
    let digest = Sha256::digest(&html.as_bytes()[start..end]);
    Some(format!("'sha256-{}'", B64_STD.encode(digest)))
}

fn build_strict_csp_header(html: &'static str) -> Option<HeaderValue> {
    let script_src =
        sha256_csp_tag(html, "<script>", "</script>").unwrap_or_else(|| "'none'".to_owned());
    let style_src =
        sha256_csp_tag(html, "<style>", "</style>").unwrap_or_else(|| "'none'".to_owned());
    let csp = format!(
        "default-src 'none'; script-src {script_src}; style-src {style_src}; img-src 'self' data: https:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    HeaderValue::from_str(&csp).ok()
}

#[cfg(test)]
fn html_with_strict_csp(html: &'static str) -> Response {
    let mut resp = Html(html).into_response();
    if let Some(hv) = build_strict_csp_header(html) {
        resp.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, hv);
    }
    resp
}

mod precompressed {
    include!(concat!(env!("OUT_DIR"), "/precompressed.rs"));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireEncoding {
    Brotli,
    Gzip,
    Identity,
}

/// Parses an RFC 9110 §12.4.2 quality value (`0`..=`1` with up to 3 decimal digits) into `0..=1000`
/// without floating-point arithmetic.
fn parse_qvalue(raw: &str) -> Option<u16> {
    let s = raw.trim();
    if s == "1" {
        return Some(1000);
    }
    if let Some(frac) = s.strip_prefix("1.") {
        return (frac.len() <= 3 && frac.bytes().all(|b| b == b'0')).then_some(1000);
    }
    if s == "0" {
        return Some(0);
    }
    if let Some(frac) = s.strip_prefix("0.") {
        if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut q = 0u16;
        let mut mult = 100u16;
        for b in frac.bytes() {
            q += u16::from(b - b'0') * mult;
            mult /= 10;
        }
        return Some(q);
    }
    None
}

fn record_q(slot: &mut Option<u16>, q: u16) {
    *slot = Some(match *slot {
        None => q,
        Some(0) => 0,
        Some(_) if q == 0 => 0,
        Some(prev) => prev.max(q),
    });
}

/// Negotiates RFC 9110 §12.5.3 `Accept-Encoding` values without floating-point math.
///
/// Honors explicit `q` weights, `*` wildcards, `x-gzip`, and `identity;q=0` / `*;q=0` exclusions.
/// Returns `None` when the client excludes every available representation (`406 Not Acceptable`).
pub fn negotiate_encoding_values<'a, I>(values: I) -> Option<WireEncoding>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut q_br: Option<u16> = None;
    let mut q_gz: Option<u16> = None;
    let mut q_id: Option<u16> = None;
    let mut q_star: Option<u16> = None;

    for raw in values {
        for part in raw.split(',') {
            let mut segs = part.split(';');
            let coding = segs.next().unwrap_or("").trim().to_ascii_lowercase();
            if coding.is_empty() {
                continue;
            }
            let mut quality = Some(1000u16);
            for param in segs {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    quality = parse_qvalue(v);
                }
            }
            let Some(q) = quality else {
                continue;
            };
            match coding.as_str() {
                "br" => record_q(&mut q_br, q),
                "gzip" | "x-gzip" => record_q(&mut q_gz, q),
                "identity" => record_q(&mut q_id, q),
                "*" => record_q(&mut q_star, q),
                _ => {}
            }
        }
    }

    let eff_br = q_br.or(q_star).unwrap_or(0);
    let eff_gz = q_gz.or(q_star).unwrap_or(0);
    let eff_id = q_id.or(q_star).unwrap_or(0);
    let id_allowed = q_id.or(q_star).is_none_or(|q| q > 0);

    let best = [
        (eff_br, 3u8, WireEncoding::Brotli),
        (eff_gz, 2u8, WireEncoding::Gzip),
        (eff_id, 1u8, WireEncoding::Identity),
    ]
    .into_iter()
    .filter(|(q, _, _)| *q > 0)
    .max_by_key(|(q, prio, _)| (*q, *prio))
    .map(|(_, _, enc)| enc);

    best.or_else(|| id_allowed.then_some(WireEncoding::Identity))
}

/// Parses RFC 9110 `Accept-Encoding` request headers, preferring highest quality then `br` > `gzip` > `identity`.
pub fn negotiate_encoding(headers: &HeaderMap) -> Option<WireEncoding> {
    negotiate_encoding_values(
        headers
            .get_all(header::ACCEPT_ENCODING)
            .iter()
            .filter_map(|v| v.to_str().ok()),
    )
}

fn not_acceptable_response() -> Response {
    (
        StatusCode::NOT_ACCEPTABLE,
        [(header::VARY, "Accept-Encoding")],
    )
        .into_response()
}

fn html_with_cached_csp(
    headers: &HeaderMap,
    raw: &'static str,
    br: &'static [u8],
    gz: &'static [u8],
    csp: &'static std::sync::LazyLock<Option<HeaderValue>>,
) -> Response {
    let Some(chosen) = negotiate_encoding(headers) else {
        return not_acceptable_response();
    };
    let (body, encoding): (&'static [u8], Option<&'static str>) = match chosen {
        WireEncoding::Brotli => (br, Some("br")),
        WireEncoding::Gzip => (gz, Some("gzip")),
        WireEncoding::Identity => (raw.as_bytes(), None),
    };
    let mut resp = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::VARY, "Accept-Encoding"),
        ],
        body,
    )
        .into_response();
    if let Some(enc) = encoding {
        resp.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
    }
    if let Some(hv) = csp.as_ref() {
        resp.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, hv.clone());
    }
    resp
}

static CHECKOUT_CSP: std::sync::LazyLock<Option<HeaderValue>> =
    std::sync::LazyLock::new(|| build_strict_csp_header(CHECKOUT_HTML));
static LINK_CSP: std::sync::LazyLock<Option<HeaderValue>> =
    std::sync::LazyLock::new(|| build_strict_csp_header(LINK_HTML));
static ADMIN_CSP: std::sync::LazyLock<Option<HeaderValue>> =
    std::sync::LazyLock::new(|| build_strict_csp_header(ADMIN_HTML));

async fn serve_webui_font() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        WEBUI_FONT_WOFF2,
    )
        .into_response()
}

async fn serve_i18n_bundle(
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(lang): Path<String>,
) -> Result<Response, ServerError> {
    crate::i18n::check_i18n_rate_limit(ip).await?;
    let locale = crate::i18n::Locale::from_code(&lang).ok_or(ServerError::NotFound)?;
    let code = locale.meta().code;
    let Some(chosen) = negotiate_encoding(&headers) else {
        return Ok(not_acceptable_response());
    };
    let (body, encoding): (&'static [u8], Option<&'static str>) = match chosen {
        WireEncoding::Brotli => (
            precompressed::locale_br(code).unwrap_or_else(|| locale.minified_json().as_bytes()),
            precompressed::locale_br(code).map(|_| "br"),
        ),
        WireEncoding::Gzip => (
            precompressed::locale_gz(code).unwrap_or_else(|| locale.minified_json().as_bytes()),
            precompressed::locale_gz(code).map(|_| "gzip"),
        ),
        WireEncoding::Identity => (locale.minified_json().as_bytes(), None),
    };
    let mut resp = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400, immutable"),
            (header::VARY, "Accept-Encoding"),
        ],
        body,
    )
        .into_response();
    if let Some(enc) = encoding {
        resp.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
    }
    Ok(resp)
}

async fn serve_checkout_html(headers: HeaderMap) -> Response {
    html_with_cached_csp(
        &headers,
        CHECKOUT_HTML,
        precompressed::CHECKOUT_HTML_BR,
        precompressed::CHECKOUT_HTML_GZ,
        &CHECKOUT_CSP,
    )
}

async fn serve_link_html(headers: HeaderMap) -> Response {
    html_with_cached_csp(
        &headers,
        LINK_HTML,
        precompressed::LINK_HTML_BR,
        precompressed::LINK_HTML_GZ,
        &LINK_CSP,
    )
}

async fn serve_admin_html(headers: HeaderMap) -> Response {
    html_with_cached_csp(
        &headers,
        ADMIN_HTML,
        precompressed::ADMIN_HTML_BR,
        precompressed::ADMIN_HTML_GZ,
        &ADMIN_CSP,
    )
}

async fn healthz(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let db_ok: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&state.pool)
        .await?;
    let oracle_snap = state.oracle.snapshot();
    Ok(Json(serde_json::json!({
        "status": "ok",
        "db": db_ok == 1,
        "oracle_assets": oracle_snap.quotes.len(),
        "sse_connections": state.sse_tracker.global_open(),
    })))
}

async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    let now_unix = now_unix_u64();
    let oracle_snap = state.oracle.snapshot();
    let breakers = state.breakers.read().await;
    let mut body = String::with_capacity(512);
    body.push_str("# TYPE cryptopay_sse_open_connections gauge\n");
    let _ = writeln!(
        body,
        "cryptopay_sse_open_connections {}",
        state.sse_tracker.global_open()
    );
    body.push_str("# TYPE cryptopay_oracle_assets_loaded gauge\n");
    let _ = writeln!(
        body,
        "cryptopay_oracle_assets_loaded {}",
        oracle_snap.quotes.len()
    );
    body.push_str("# TYPE cryptopay_chain_healthy_rpcs gauge\n");
    for (chain, cb) in breakers.iter() {
        let _ = writeln!(
            body,
            "cryptopay_chain_healthy_rpcs{{chain=\"{}\"}} {}",
            chain.as_str(),
            cb.healthy_provider_count(now_unix)
        );
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

// ============================================================================
// Public Checkout & Real-Time SSE Endpoints
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct AvailableRailDto {
    pub chain: &'static str,
    pub asset: &'static str,
    pub standard: Option<&'static str>,
    pub typical_eta_secs: u16,
    pub best_rpc_latency_ms: u64,
    pub estimated_fee_usd_micros: u64,
    pub estimated_fee_display: String,
    pub congestion: &'static str,
    pub fee_source: &'static str,
    pub recommended: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MerchantTrustDto {
    pub display_name: String,
    pub domain: Option<String>,
    pub logo_url: Option<String>,
    pub verified: bool,
    pub registered_since: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MerchantAdminDto {
    pub display_name: String,
    pub domain: Option<String>,
    pub logo_url: Option<String>,
    pub verified: bool,
    pub registered_since: Option<String>,
    pub allowed_return_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckoutSnapshotDto {
    pub id: String,
    pub status: String,
    pub base_usd_cents: i64,
    pub quoted_usd_cents: i64,
    pub network_fee_usd_cents: i64,
    pub network_fee_display: Option<String>,
    pub fee_source: Option<String>,
    pub chain: Option<String>,
    pub asset: Option<String>,
    pub deposit_address: Option<String>,
    pub ton_memo: Option<String>,
    pub display_amount: Option<String>,
    pub expected_atomic: Option<String>,
    pub received_atomic: String,
    pub qr_svg: Option<String>,
    pub visual_checksum: Option<(String, String, String)>,
    pub visual_checksum_3zone: Option<(String, String, String, String, String)>,
    pub token_contract_tail_6: Option<String>,
    pub wallet_deep_link: Option<String>,
    pub signed_receipt_paseto: Option<String>,
    pub delta_topup_invoice_id: Option<String>,
    pub metadata_x25519_pubkey_hex: String,
    pub return_url: Option<String>,
    pub return_host: Option<String>,
    pub merchant: MerchantTrustDto,
    pub airlock_mode: String,
    pub airlock_status: String,
    pub risk_score: Option<i16>,
    pub order_context_title: Option<String>,
    pub order_context_image_url: Option<String>,
    pub masked_buyer_hint: Option<String>,
    pub canonical_origin: String,
    pub server_pubkey_hex: String,
    pub checkout_sig_hex: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub confirmed_at: Option<OffsetDateTime>,
    pub server_now_unix: u64,
    pub fees_updated_at_unix: Option<u64>,
    pub available_rails: Vec<AvailableRailDto>,
}

async fn get_checkout_snapshot(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(invoice_id): Path<String>,
) -> Result<Json<CheckoutSnapshotDto>, ServerError> {
    state.public_limiter.check(&format!("chk:{ip}")).await?;
    let inv = repo::get_invoice_by_id(&state.pool, &invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let snap = build_checkout_snapshot(&state, inv).await?;
    Ok(Json(snap))
}

#[derive(Debug, Deserialize)]
struct SelectRailRequest {
    chain: Chain,
    asset: Asset,
}

async fn select_checkout_rail(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(invoice_id): Path<String>,
    Json(payload): Json<SelectRailRequest>,
) -> Result<Json<CheckoutSnapshotDto>, ServerError> {
    state.public_limiter.check(&format!("rail:{ip}")).await?;

    let rail = PaymentRail {
        chain: payload.chain,
        asset: payload.asset,
    };
    let _ = rail.spec()?;
    // Enforce payment_links.allowed_rails when this invoice was opened from a restricted link (M3).
    if let Some(inv_existing) = repo::get_invoice_by_id(&state.pool, &invoice_id).await?
        && let Some(ref link_id) = inv_existing.payment_link_id
        && let Some(link) = repo::get_payment_link(&state.pool, link_id).await?
        && let Some(ref allowed) = link.allowed_rails
        && !allowed.is_empty()
    {
        let rail_tag = format!("{}:{}", rail.chain.as_str(), rail.asset.as_str());
        if !allowed.iter().any(|r| r.eq_ignore_ascii_case(&rail_tag)) {
            return Err(ServerError::BadRequest(
                "selected chain/asset rail is not allowed by this payment link",
            ));
        }
    }
    let now_unix = now_unix_u64();
    {
        let breakers = state.breakers.read().await;
        if let Some(cb) = breakers.get(&rail.chain) {
            cb.ensure_quorum_available(now_unix)?;
        }
    }
    let price_micros =
        state
            .oracle
            .get_fresh_price(rail.asset, now_unix, oracle_max_age_secs(rail.asset))?;
    let wallets = state.wallets.load();
    let network_fee = compute_quoted_network_fee(&state, &wallets, rail, now_unix).await;
    let (updated, _) = repo::select_rail_tx(
        &state.pool,
        &wallets,
        &invoice_id,
        rail,
        network_fee,
        price_micros,
    )
    .await?;
    let snap = build_checkout_snapshot(&state, updated).await?;
    broadcast_snapshot(&state, &snap, false);
    Ok(Json(snap))
}

async fn upload_checkout_metadata(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(invoice_id): Path<String>,
    Json(envelope): Json<CustomerMetadataEnvelope>,
) -> Result<StatusCode, ServerError> {
    state.public_limiter.check(&format!("meta:{ip}")).await?;
    if envelope.version != 1
        || envelope.ephemeral_pubkey_hex.len() != 64
        || envelope.nonce_hex.len() != 24
        || envelope.ciphertext_hex.len() > 8_192
    {
        return Err(ServerError::BadRequest(
            "invalid E2E customer metadata envelope",
        ));
    }
    repo::save_customer_metadata(&state.pool, &invoice_id, &envelope).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct SubmitTxidRequest {
    tx_hash: String,
}

#[allow(clippy::too_many_lines)]
async fn submit_checkout_txid(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(invoice_id): Path<String>,
    Json(payload): Json<SubmitTxidRequest>,
) -> Result<Json<CheckoutSnapshotDto>, ServerError> {
    state.txid_limiter.check(&format!("txid:{ip}")).await?;

    let inv = repo::get_invoice_by_id(&state.pool, &invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    if matches!(inv.status.as_str(), "quarantined_aml_hold" | "reorged_hold")
        || inv.airlock_status == "quarantined_burned"
    {
        return Err(ServerError::Conflict(
            "invoice is held for AML quarantine or reorg review",
        ));
    }
    let (chain, asset, deposit_addr) = extract_invoice_rail(&inv)?;

    let canonical_hash = canonicalize_tx_hash(chain, &payload.tx_hash)?;
    let cache_key = format!("{invoice_id}:{}:{canonical_hash}", chain.as_str());
    let now_unix = now_unix_u64();

    if state
        .negative_txid_cache
        .is_cached_negative(&cache_key, now_unix)
        .await
    {
        return Err(ServerError::Chain(ChainError::TxNotFound));
    }

    let permit = match state.txid_singleflight.acquire_or_wait(&cache_key).await {
        Ok(leader) => leader,
        Err(mut done_rx) => {
            let _ =
                tokio::time::timeout(Duration::from_secs(12), done_rx.wait_for(|&done| done)).await;
            let reloaded = repo::get_invoice_by_id(&state.pool, &invoice_id)
                .await?
                .ok_or(ServerError::NotFound)?;
            if matches!(
                reloaded.status.as_str(),
                "quarantined_aml_hold" | "reorged_hold"
            ) || reloaded.airlock_status == "quarantined_burned"
            {
                return Err(ServerError::Conflict(
                    "invoice is held for AML quarantine or reorg review",
                ));
            }
            if reloaded.parsed_state()?.is_settled() || reloaded.status == "underpaid" {
                return Ok(Json(build_checkout_snapshot(&state, reloaded).await?));
            }
            return Err(ServerError::Chain(ChainError::TxNotFound));
        }
    };

    let verify_result =
        verify_tx_on_quorum(&state, &inv, chain, asset, &deposit_addr, &canonical_hash).await;
    let transfers = match verify_result {
        Ok(list) => list,
        Err(err) => {
            let is_genuine_not_found = matches!(err, ServerError::Chain(ChainError::TxNotFound));
            let wrong_chain_probe = matches!(
                err,
                ServerError::Chain(
                    ChainError::TxNotFound | ChainError::QuorumNotReached { agreed: 0, .. }
                )
            );
            if is_genuine_not_found {
                state
                    .negative_txid_cache
                    .record_not_found(&cache_key, now_unix)
                    .await;
            }
            if wrong_chain_probe
                && chain.is_evm()
                && let Some(other) = probe_wrong_evm_network_hint(
                    &state.http_client,
                    &state.rpc_pools,
                    chain,
                    &canonical_hash,
                )
                .await
            {
                permit.release().await;
                return Err(ServerError::WrongChainDetected(other.as_str()));
            }
            permit.release().await;
            return Err(err);
        }
    };

    let eligible =
        match filter_transfers_for_invoice(&state, &inv, chain, asset, &deposit_addr, transfers)
            .await
        {
            Ok(list) => list,
            Err(err) => {
                permit.release().await;
                return Err(err);
            }
        };

    let mut final_row = inv;
    for transfer in &eligible {
        let outcome = screen_and_settle_transfer(&state, &final_row, transfer, Some(ip)).await?;
        final_row = outcome.invoice;
        if final_row.status == "quarantined_aml_hold"
            || final_row.airlock_status == "quarantined_burned"
        {
            break;
        }
    }
    permit.release().await;

    let final_state = final_row.parsed_state()?;
    let is_terminal = final_state.is_settled()
        || final_state == cryptopay_types::InvoiceState::QuarantinedAmlHold;
    let snap = build_checkout_snapshot(&state, final_row).await?;
    broadcast_snapshot(&state, &snap, is_terminal);
    if final_state.is_settled() {
        broadcast_settled_parent_if_any(&state, &snap.id).await;
    }
    Ok(Json(snap))
}

async fn filter_transfers_for_invoice(
    state: &AppState,
    inv: &InvoiceRow,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
    transfers: Vec<(IncomingSettlement, Option<String>)>,
) -> Result<Vec<IncomingSettlement>, ServerError> {
    if inv.airlock_mode == "hd_per_invoice" {
        return Ok(transfers.into_iter().map(|(t, _)| t).collect());
    }

    // 1. Exclude TON transfers explicitly addressed to another invoice's memo.
    let mut memo_ok = Vec::with_capacity(transfers.len());
    let mut saw_wrong_memo = false;
    for (transfer, ton_memo_opt) in transfers {
        if chain == Chain::Ton
            && let Some(expected_memo) = inv.ton_memo.as_deref()
            && let Some(actual_memo) = ton_memo_opt
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
            && !actual_memo.eq_ignore_ascii_case(expected_memo)
        {
            saw_wrong_memo = true;
            continue;
        }
        memo_ok.push((transfer, ton_memo_opt));
    }
    if memo_ok.is_empty() && saw_wrong_memo {
        return Err(ServerError::Conflict(
            "TON memo belongs to a different invoice",
        ));
    }

    // 2. If a CEX batch tx carries logs for multiple invoices, pick only the log(s) matching this invoice,
    //    still guarding against overlap with another active/underpaid/grace invoice on the shared pool.
    let exact_matches: Vec<(IncomingSettlement, Option<String>)> = memo_ok
        .iter()
        .filter(|(t, memo)| {
            crate::watcher::matches_shared_pool_invoice(
                inv,
                chain,
                asset,
                t.amount_atomic.raw(),
                memo.as_deref(),
            )
        })
        .cloned()
        .collect();
    if !exact_matches.is_empty() {
        let mut safe_exact = Vec::with_capacity(exact_matches.len());
        let mut saw_competing_claim = false;
        for (transfer, memo_opt) in exact_matches {
            if repo::is_tx_amount_claimed_by_other_active_invoice(
                &state.pool,
                &inv.id,
                chain,
                asset,
                deposit_addr,
                transfer.amount_atomic.raw(),
                memo_opt.as_deref(),
            )
            .await?
            {
                saw_competing_claim = true;
                continue;
            }
            safe_exact.push(transfer);
        }
        if safe_exact.is_empty() && saw_competing_claim {
            return Err(ServerError::Conflict(
                "transaction amount matches another active invoice on this shared address",
            ));
        }
        if !safe_exact.is_empty() {
            return Ok(safe_exact);
        }
    }

    // 3. No exact slot match: allow only legitimate unclaimed underpayments (blocks front-running and
    //    unmatched deposit theft via overpay on shared pool addresses).
    let expected_atomic = inv
        .expected_atomic
        .as_deref()
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(0);
    let mut underpay_ok = Vec::new();
    for (transfer, memo_opt) in memo_ok {
        if repo::is_tx_amount_claimed_by_other_active_invoice(
            &state.pool,
            &inv.id,
            chain,
            asset,
            deposit_addr,
            transfer.amount_atomic.raw(),
            memo_opt.as_deref(),
        )
        .await?
        {
            return Err(ServerError::Conflict(
                "transaction amount matches another active invoice on this shared address",
            ));
        }
        if transfer.amount_atomic.raw() > expected_atomic {
            return Err(ServerError::Conflict(
                "transaction amount exceeds this shared-pool invoice slot",
            ));
        }
        underpay_ok.push(transfer);
    }
    Ok(underpay_ok)
}

struct SseLoopState {
    _guard: SseGuard,
    state: Arc<AppState>,
    invoice_id: String,
    rx: tokio::sync::broadcast::Receiver<InvoiceBroadcast>,
    initial_payload: Option<String>,
    last_revision_nanos: i128,
    done: bool,
}

async fn stream_invoice_sse(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(invoice_id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ServerError> {
    let sse_guard = state.sse_tracker.acquire(ip).await?;
    let rx = state.sse_tx.subscribe();
    let reload_started = OffsetDateTime::now_utc().unix_timestamp_nanos();
    let inv = repo::get_invoice_by_id(&state.pool, &invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let initial_terminal = inv.parsed_state()?.is_settled();
    let initial_snap = build_checkout_snapshot(&state, inv).await?;
    let initial_json = serde_json::to_string(&initial_snap).unwrap_or_else(|_| "{}".to_owned());

    let loop_state = SseLoopState {
        _guard: sse_guard,
        state,
        invoice_id,
        rx,
        initial_payload: Some(initial_json),
        last_revision_nanos: reload_started,
        done: initial_terminal,
    };

    let event_stream = stream::unfold(loop_state, |mut st| async move {
        if let Some(first) = st.initial_payload.take() {
            return Some((Ok(Event::default().data(first)), st));
        }
        if st.done {
            return None;
        }
        loop {
            match st.rx.recv().await {
                Ok(msg) if msg.invoice_id == st.invoice_id => {
                    if msg.emitted_unix_nanos < st.last_revision_nanos {
                        continue;
                    }
                    st.last_revision_nanos = msg.emitted_unix_nanos;
                    st.done = msg.is_terminal;
                    return Some((Ok(Event::default().data(msg.payload_json)), st));
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // Resubscribe BEFORE reloading from PostgreSQL and advance `last_revision_nanos`
                    // so stale pre-reload events can never regress a fresher checkout snapshot.
                    let reload_ts = OffsetDateTime::now_utc().unix_timestamp_nanos();
                    st.rx = st.state.sse_tx.subscribe();
                    if let Ok(Some(fresh)) =
                        repo::get_invoice_by_id(&st.state.pool, &st.invoice_id).await
                        && let Ok(snap) = build_checkout_snapshot(&st.state, fresh).await
                        && let Ok(json) = serde_json::to_string(&snap)
                    {
                        st.last_revision_nanos = st.last_revision_nanos.max(reload_ts);
                        st.done = matches!(
                            snap.status.as_str(),
                            "confirmed" | "overpaid" | "quarantined_aml_hold"
                        );
                        return Some((Ok(Event::default().data(json)), st));
                    }
                    return None;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Ok(Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    ))
}

// ============================================================================
// Public Shareable Payment Links (`/l/{id}`)
// ============================================================================

async fn get_public_link(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(link_id): Path<String>,
) -> Result<Json<PaymentLinkRow>, ServerError> {
    state.public_limiter.check(&format!("lnk:{ip}")).await?;
    let link = repo::get_payment_link(&state.pool, &link_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let now = OffsetDateTime::now_utc();
    if !link.active
        || link.revoked_at.is_some()
        || link.expires_at.is_some_and(|e| e <= now)
        || link.max_uses.is_some_and(|cap| link.paid_uses >= cap)
    {
        return Err(ServerError::LinkUnavailable);
    }
    Ok(Json(link))
}

#[derive(Debug, Deserialize)]
struct StartLinkRequest {
    usd_cents: Option<u64>,
    pow: Option<AltchaSolution>,
}

#[derive(Debug, Serialize)]
struct StartLinkResponse {
    invoice_id: String,
    checkout_url: String,
}

async fn start_link_checkout(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Path(link_id): Path<String>,
    Json(payload): Json<StartLinkRequest>,
) -> Result<(StatusCode, Json<StartLinkResponse>), ServerError> {
    state.public_limiter.check(&format!("lstart:{ip}")).await?;

    // 1. Self-Hosted MIT ALTCHA PoW + Single-Use Replay Nonce Guard (blocks bot link-spam!)
    if state.risk_config.require_pow_on_links {
        let sol = payload.pow.as_ref().ok_or(ServerError::PowRequired)?;
        let challenge_hash = verify_altcha_solution_scoped(
            &state.risk_config.pow_hmac_secret,
            sol,
            OffsetDateTime::now_utc().unix_timestamp(),
            Some(&link_id),
        )?;
        let fresh =
            repo::record_persisted_replay_nonce(&state.pool, &format!("pow:{challenge_hash}"))
                .await?;
        if !fresh {
            return Err(ServerError::PowRequired);
        }
    }

    // 2. Hardened Link Validation (`paid_uses < max_uses`, active-unpaid caps, expiry, kill-switch)
    let creator_ip_hash = hash_client_ip(&state.keys.server_ed25519_pubkey, ip);
    let (link, cents_raw) = repo::validate_and_track_link_start(
        &state.pool,
        &link_id,
        payload.usd_cents,
        &creator_ip_hash,
    )
    .await?;
    let base_usd_cents = UsdCents::new(cents_raw)?;
    let wallets = state.wallets.load();
    let (inv, _) = repo::create_invoice_tx(
        &state.pool,
        &wallets,
        CreateInvoiceParams {
            merchant_id: link.merchant_id,
            external_order_id: None,
            payment_link_id: Some(link.id),
            base_usd_cents,
            initial_rail: None,
            network_fee: QuotedNetworkFee::default(),
            return_url: None,
            order_context_title: Some(link.title),
            order_context_image_url: None,
            masked_buyer_hint: None,
            creator_ip_hash: Some(creator_ip_hash),
        },
    )
    .await?;

    let checkout_url = format!(
        "{}/pay/{}",
        state.keys.public_base_url.trim_end_matches('/'),
        inv.id
    );
    Ok((
        StatusCode::CREATED,
        Json(StartLinkResponse {
            invoice_id: inv.id,
            checkout_url,
        }),
    ))
}

// ============================================================================
// Ed25519-Signed Accsell Bridge API (`/v1/invoices*`, `/v1/links`)
// ============================================================================

#[derive(Debug, Deserialize)]
struct BridgeCreateInvoiceRequest {
    external_order_id: Option<String>,
    usd_cents: Option<u64>,
    amount_rials: Option<u64>,
    rial_per_usd: Option<u64>,
    chain: Option<Chain>,
    asset: Option<Asset>,
    return_url: Option<String>,
    order_context_title: Option<String>,
    order_context_image_url: Option<String>,
    masked_buyer_hint: Option<String>,
    creator_ip: Option<String>,
}

#[derive(Debug, Serialize)]
struct BridgeCreateInvoiceResponse {
    id: String,
    checkout_url: String,
    status: String,
    accsell_outcome: AccsellGatewayOutcome,
    base_usd_cents: i64,
    quoted_usd_cents: i64,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
    merchant_root_pubkey_hex: String,
    attestation_sig_hex: String,
}

#[allow(clippy::too_many_lines)]
async fn bridge_create_invoice(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<BridgeCreateInvoiceResponse>), ServerError> {
    let payload: BridgeCreateInvoiceRequest = verify_and_parse_bridge_json(
        &state,
        &Method::POST,
        "/v1/invoices",
        &headers,
        &body,
        "invalid create invoice JSON",
    )
    .await?;

    let base_usd_cents = if let Some(cents) = payload.usd_cents {
        UsdCents::new(cents)?
    } else if let (Some(rials), Some(rate)) = (payload.amount_rials, payload.rial_per_usd) {
        rials_to_usd_cents_ceil(rials, rate)?
    } else {
        return Err(ServerError::BadRequest(
            "usd_cents or (amount_rials, rial_per_usd) required",
        ));
    };

    let wallets = state.wallets.load();
    let (initial_rail, network_fee) = match (payload.chain, payload.asset) {
        (Some(chain), Some(asset)) => {
            let rail = PaymentRail { chain, asset };
            let _ = rail.spec()?;
            let now_unix = now_unix_u64();
            let price =
                state
                    .oracle
                    .get_fresh_price(asset, now_unix, oracle_max_age_secs(asset))?;
            let nf = compute_quoted_network_fee(&state, &wallets, rail, now_unix).await;
            (Some((rail, price)), nf)
        }
        (None, None) => (None, QuotedNetworkFee::default()),
        _ => {
            return Err(ServerError::BadRequest(
                "chain and asset must both be provided or both omitted",
            ));
        }
    };

    let safe_return_url = match payload.return_url {
        Some(u) => Some(validate_safe_return_url(&state, &u).await?),
        None => None,
    };
    let safe_order_title = match payload.order_context_title {
        Some(t) if !t.trim().is_empty() => Some(sanitize_merchant_text(&t, 160)?),
        _ => None,
    };
    let safe_order_image_url = match payload.order_context_image_url {
        Some(u) if !u.trim().is_empty() => {
            Some(validate_safe_image_url(&state, &u, safe_return_url.as_deref()).await?)
        }
        _ => None,
    };
    let safe_buyer_hint = match payload.masked_buyer_hint {
        Some(h) if !h.trim().is_empty() => Some(sanitize_merchant_text(&h, 64)?),
        _ => None,
    };
    let creator_ip_hash = payload
        .creator_ip
        .as_deref()
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map(|ip| hash_client_ip(&state.keys.server_ed25519_pubkey, ip));

    let (inv, _) = repo::create_invoice_tx(
        &state.pool,
        &wallets,
        CreateInvoiceParams {
            merchant_id: wallets.merchant_id.clone(),
            external_order_id: payload.external_order_id,
            payment_link_id: None,
            base_usd_cents,
            initial_rail,
            network_fee,
            return_url: safe_return_url,
            order_context_title: safe_order_title,
            order_context_image_url: safe_order_image_url,
            masked_buyer_hint: safe_buyer_hint,
            creator_ip_hash,
        },
    )
    .await?;

    let accsell_outcome = compute_accsell_outcome(&inv)?;
    let checkout_url = format!(
        "{}/pay/{}",
        state.keys.public_base_url.trim_end_matches('/'),
        inv.id
    );
    let root_hex = hex::encode(state.keys.merchant_root_ed25519_pubkey);
    let attestation_sig_hex = sign_create_attestation(
        &state.keys.server_ed25519_seed,
        inv.external_order_id.as_deref().unwrap_or(""),
        &inv.id,
        &checkout_url,
        inv.base_usd_cents,
        &root_hex,
    );
    Ok((
        StatusCode::CREATED,
        Json(BridgeCreateInvoiceResponse {
            id: inv.id,
            checkout_url,
            status: inv.status,
            accsell_outcome,
            base_usd_cents: inv.base_usd_cents,
            quoted_usd_cents: inv.quoted_usd_cents,
            expires_at: inv.expires_at,
            merchant_root_pubkey_hex: root_hex,
            attestation_sig_hex,
        }),
    ))
}

#[derive(Debug, Serialize)]
struct BridgeInvoiceStatusResponse {
    id: String,
    external_order_id: Option<String>,
    status: String,
    accsell_outcome: AccsellGatewayOutcome,
    base_usd_cents: i64,
    quoted_usd_cents: i64,
    chain: Option<String>,
    asset: Option<String>,
    expected_atomic: Option<String>,
    received_atomic: String,
    tx_hash: Option<String>,
    signed_receipt_paseto: Option<String>,
    delta_topup_invoice_id: Option<String>,
    merchant_root_pubkey_hex: String,
    server_receipt_pubkey_hex: String,
    #[serde(with = "time::serde::rfc3339::option")]
    confirmed_at: Option<OffsetDateTime>,
}

async fn bridge_invoice_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(invoice_id): Path<String>,
) -> Result<Json<BridgeInvoiceStatusResponse>, ServerError> {
    let path = format!("/v1/invoices/{invoice_id}/status");
    verify_bridge_auth(&state, &Method::GET, &path, &[], &headers).await?;

    let inv = repo::get_invoice_by_id(&state.pool, &invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let accsell_outcome = compute_accsell_outcome(&inv)?;
    let tx_hash = repo::get_latest_tx_hash_for_invoice(&state.pool, &invoice_id).await?;
    let delta_topup = repo::get_delta_topup_child_id(&state.pool, &invoice_id).await?;

    Ok(Json(BridgeInvoiceStatusResponse {
        id: inv.id,
        external_order_id: inv.external_order_id,
        status: inv.status,
        accsell_outcome,
        base_usd_cents: inv.base_usd_cents,
        quoted_usd_cents: inv.quoted_usd_cents,
        chain: inv.chain,
        asset: inv.asset,
        expected_atomic: inv.expected_atomic,
        received_atomic: inv.received_atomic,
        tx_hash,
        signed_receipt_paseto: inv.signed_receipt_paseto,
        delta_topup_invoice_id: delta_topup,
        merchant_root_pubkey_hex: hex::encode(state.keys.merchant_root_ed25519_pubkey),
        server_receipt_pubkey_hex: hex::encode(state.keys.server_ed25519_pubkey),
        confirmed_at: inv.confirmed_at,
    }))
}

#[derive(Debug, Serialize)]
struct BridgeInfoResponse {
    merchant_id: String,
    public_base_url: String,
    server_now_unix: u64,
    fees_updated_at_unix: Option<u64>,
    merchant: MerchantAdminDto,
    oracle_assets_count: usize,
    available_rails: Vec<AvailableRailDto>,
}

async fn bridge_info(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<BridgeInfoResponse>, ServerError> {
    verify_bridge_auth(&state, &Method::GET, "/v1/bridge/info", &[], &headers).await?;
    let now_unix = now_unix_u64();
    let wallets = state.wallets.load();
    let oracle_snap = state.oracle.snapshot();
    let available_rails = build_available_rails_dto(&state, &wallets, now_unix).await;
    let fees_updated_at_unix = latest_live_fee_updated_at_unix(&state.fees, now_unix);
    Ok(Json(BridgeInfoResponse {
        merchant_id: wallets.merchant_id.clone(),
        public_base_url: state.keys.public_base_url.trim_end_matches('/').to_owned(),
        server_now_unix: now_unix,
        fees_updated_at_unix,
        merchant: merchant_admin_dto(&wallets.merchant),
        oracle_assets_count: oracle_snap.quotes.len(),
        available_rails,
    }))
}

#[derive(Debug, Serialize)]
struct BridgeRecoverResponse {
    settled_invoice_ids: Vec<String>,
}

async fn bridge_recover_invoices(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<BridgeRecoverResponse>, ServerError> {
    verify_bridge_auth(&state, &Method::GET, "/v1/invoices/recover", &[], &headers).await?;
    let ids = repo::list_recent_settled_for_recovery(&state.pool).await?;
    Ok(Json(BridgeRecoverResponse {
        settled_invoice_ids: ids,
    }))
}

#[derive(Debug, Deserialize)]
struct CreateLinkRequest {
    title: String,
    description: Option<String>,
    fixed_usd_cents: Option<i64>,
    min_usd_cents: Option<i64>,
    max_usd_cents: Option<i64>,
    max_uses: Option<i32>,
    max_active_unpaid: Option<i32>,
    expires_in_secs: Option<i64>,
    #[serde(default)]
    require_pre_screen: bool,
}

async fn bridge_create_link(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<PaymentLinkRow>), ServerError> {
    let payload: CreateLinkRequest = verify_and_parse_bridge_json(
        &state,
        &Method::POST,
        "/v1/links",
        &headers,
        &body,
        "invalid create link JSON",
    )
    .await?;
    let link = create_sanitized_link(&state, payload).await?;
    Ok((StatusCode::CREATED, Json(link)))
}

async fn create_sanitized_link(
    state: &AppState,
    payload: CreateLinkRequest,
) -> Result<PaymentLinkRow, ServerError> {
    let title = sanitize_merchant_text(&payload.title, 140)?;
    let desc = match payload.description {
        Some(d) if !d.trim().is_empty() => Some(sanitize_merchant_text(&d, 400)?),
        _ => None,
    };
    let expires_at = payload
        .expires_in_secs
        .filter(|&s| s > 0)
        .map(|s| OffsetDateTime::now_utc() + time::Duration::seconds(s.min(365 * 86_400)));
    let wallets = state.wallets.load();
    repo::create_hardened_payment_link(
        &state.pool,
        &wallets.merchant_id,
        &title,
        desc.as_deref(),
        payload.fixed_usd_cents,
        payload.min_usd_cents,
        payload.max_usd_cents,
        payload.max_uses,
        payload.max_active_unpaid.or(Some(25)),
        expires_at,
        payload.require_pre_screen,
    )
    .await
}

// ============================================================================
// Standalone Admin Console API (Argon2id + RFC 6238 TOTP 2FA + PASETO Cookie)
// ============================================================================

#[derive(Debug, Deserialize)]
struct AdminLoginRequest {
    username: String,
    password: String,
    totp_code: String,
}

async fn admin_login(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Json(payload): Json<AdminLoginRequest>,
) -> Result<Response, ServerError> {
    state.txid_limiter.check(&format!("adm:{ip}")).await?;

    let Some(user) = repo::find_admin_user(&state.pool, payload.username.trim()).await? else {
        // Constant-time Timing-Oracle Defense: ALWAYS run dummy Argon2id work on unknown usernames!
        let _ = state
            .argon2_gate
            .verify_password(&payload.password, &state.risk_config.dummy_argon2_phc)
            .await;
        return Err(ServerError::Unauthorized);
    };
    if !user.totp_enabled {
        let _ = state
            .argon2_gate
            .verify_password(&payload.password, &state.risk_config.dummy_argon2_phc)
            .await;
        return Err(ServerError::Unauthorized);
    }

    let pw_ok = state
        .argon2_gate
        .verify_password(&payload.password, &user.password_argon2_phc)
        .await?;
    if !pw_ok {
        return Err(ServerError::Unauthorized);
    }

    let aad = format!("admin_totp:{}", user.username);
    let totp_secret = decrypt_record(
        &state.keys.split_kek,
        aad.as_bytes(),
        &user.totp_secret_encrypted,
    )
    .map_err(|_| ServerError::Unauthorized)?;
    let now_unix = now_unix_u64();

    let mut steps = state.admin_last_totp_step.lock().await;
    let prev_step = steps.get(&user.username).copied();
    let Some(matched_step) =
        verify_totp_code_with_step(&totp_secret, payload.totp_code.trim(), now_unix, prev_step)?
    else {
        return Err(ServerError::Unauthorized);
    };
    steps.insert(user.username.clone(), matched_step);
    drop(steps);

    let session_token = issue_admin_session(
        &state.keys.server_ed25519_seed,
        &state.keys.server_ed25519_pubkey,
        &user.username,
        ADMIN_SESSION_TTL_SECS,
    )?;

    let cookie = format!(
        "__Host-cp_admin={session_token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={ADMIN_SESSION_TTL_SECS}"
    );
    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "username": user.username })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn admin_overview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let username = require_admin_session(&state, &headers)?;
    let overview = repo::get_admin_overview(&state.pool).await?;
    let oracle_snap = state.oracle.snapshot();
    let wallets = state.wallets.load();
    let now_unix = now_unix_u64();
    let available_rails = build_available_rails_dto(&state, &wallets, now_unix).await;
    let fees_updated_at_unix = latest_live_fee_updated_at_unix(&state.fees, now_unix);
    Ok(Json(serde_json::json!({
        "admin_user": username,
        "merchant_id": wallets.merchant_id,
        "merchant": merchant_admin_dto(&wallets.merchant),
        "server_now_unix": now_unix,
        "fees_updated_at_unix": fees_updated_at_unix,
        "available_rails": available_rails,
        "overview": overview,
        "oracle_quotes": oracle_snap.quotes,
    })))
}

async fn admin_create_link(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateLinkRequest>,
) -> Result<(StatusCode, Json<PaymentLinkRow>), ServerError> {
    let _username = require_admin_session(&state, &headers)?;
    let link = create_sanitized_link(&state, payload).await?;
    Ok((StatusCode::CREATED, Json(link)))
}

async fn admin_export_ledger_csv(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, ServerError> {
    let _username = require_admin_session(&state, &headers)?;
    let csv = repo::export_ledger_csv(&state.pool).await?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"cryptopay-ledger.csv\"",
            ),
        ],
        csv,
    )
        .into_response())
}

// ============================================================================
// Internal Helpers
// ============================================================================

async fn verify_and_parse_bridge_json<T: serde::de::DeserializeOwned>(
    state: &AppState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: &Bytes,
    invalid_msg: &'static str,
) -> Result<T, ServerError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(ServerError::BadRequest("request payload too large"));
    }
    verify_bridge_auth(state, method, path, body, headers).await?;
    Json::<T>::from_bytes(body)
        .map(|Json(v)| v)
        .map_err(|_| ServerError::BadRequest(invalid_msg))
}

async fn verify_bridge_auth(
    state: &AppState,
    method: &Method,
    path: &str,
    body: &[u8],
    headers: &HeaderMap,
) -> Result<(), ServerError> {
    let ts_raw = headers
        .get("x-cryptopay-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::Unauthorized)?;
    let timestamp_unix: i64 = ts_raw.parse().map_err(|_| ServerError::Unauthorized)?;
    let nonce_hex = headers
        .get("x-cryptopay-nonce")
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::Unauthorized)?
        .to_owned();
    let signature_hex = headers
        .get("x-cryptopay-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::Unauthorized)?
        .to_owned();

    let bridge_hdrs = BridgeHeaders {
        timestamp_unix,
        nonce_hex: nonce_hex.clone(),
        signature_hex,
    };
    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    {
        let mut cache = state.bridge_replay_cache.lock().await;
        verify_bridge_request(
            &state.keys.bridge_ed25519_verifying_pubkey,
            method.as_str(),
            path,
            body,
            &bridge_hdrs,
            now_unix,
            &mut cache,
        )?;
    }
    let fresh = repo::record_persisted_replay_nonce(&state.pool, &nonce_hex).await?;
    if !fresh {
        return Err(ServerError::Crypto(
            cryptopay_crypto::CryptoError::ReplayDetected,
        ));
    }
    Ok(())
}

pub(crate) fn require_admin_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, ServerError> {
    let cookie_hdr = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::Unauthorized)?;
    for part in cookie_hdr.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == "__Host-cp_admin"
        {
            return verify_admin_session(&state.keys.server_ed25519_pubkey, v.trim())
                .map_err(|_| ServerError::Unauthorized);
        }
    }
    Err(ServerError::Unauthorized)
}

async fn build_available_rails_dto(
    state: &AppState,
    wallets: &crate::config::WalletRegistry,
    now_unix: u64,
) -> Vec<AvailableRailDto> {
    let breakers = state.breakers.read().await;
    let candidates: Vec<_> = ALLOWED_RAILS
        .iter()
        .filter(|spec| wallets.supports_chain(spec.rail.chain))
        .collect();
    rank_healthy_rails_with_fees(
        &candidates,
        &state.oracle,
        &state.fees,
        &breakers,
        now_unix,
        MAX_ORACLE_AGE_SECS,
        MAX_FEE_SAMPLE_AGE_SECS,
    )
    .into_iter()
    .map(|r| AvailableRailDto {
        chain: r.spec.rail.chain.as_str(),
        asset: r.spec.rail.asset.as_str(),
        standard: r.spec.contract.map(|c| c.standard),
        typical_eta_secs: r.effective_eta_secs,
        best_rpc_latency_ms: r.best_rpc_latency_ms,
        estimated_fee_usd_micros: r.estimated_fee_usd_micros,
        estimated_fee_display: r.estimated_fee_display,
        congestion: r.congestion.as_str(),
        fee_source: r.fee_source.as_str(),
        recommended: r.recommended,
    })
    .collect()
}

fn merchant_admin_dto(m: &crate::config::MerchantProfile) -> MerchantAdminDto {
    MerchantAdminDto {
        display_name: m.display_name.clone(),
        domain: m.domain.clone(),
        logo_url: m.logo_url.clone(),
        verified: m.verified,
        registered_since: m.registered_since.clone(),
        allowed_return_hosts: m.allowed_return_hosts.clone(),
    }
}

/// Returns the newest live RPC fee sample Unix timestamp within `MAX_FEE_SAMPLE_AGE_SECS`.
/// Returns `None` when only fallback estimates exist (never fabricates a live timestamp).
fn latest_live_fee_updated_at_unix(fees: &FeeStore, now_unix: u64) -> Option<u64> {
    let snap = fees.snapshot();
    snap.samples
        .values()
        .filter(|s| {
            s.source == FeeSource::LiveRpc
                && s.updated_at_unix > 0
                && now_unix.saturating_sub(s.updated_at_unix) <= MAX_FEE_SAMPLE_AGE_SECS
        })
        .map(|s| s.updated_at_unix)
        .max()
}

pub(crate) async fn build_checkout_snapshot(
    state: &AppState,
    inv: InvoiceRow,
) -> Result<CheckoutSnapshotDto, ServerError> {
    let now_unix = now_unix_u64();
    let wallets = state.wallets.load();
    let available_rails = build_available_rails_dto(state, &wallets, now_unix).await;
    let fees_updated_at_unix = latest_live_fee_updated_at_unix(&state.fees, now_unix);

    let (display_amount, qr_svg, visual_checksum, visual_checksum_3zone, contract_tail, deep_link) =
        compute_invoice_display_fields(&inv);
    let delta_topup = if inv.status == "underpaid" {
        repo::get_delta_topup_child_id(&state.pool, &inv.id).await?
    } else {
        None
    };

    let canonical_origin = state.keys.public_base_url.trim_end_matches('/').to_owned();
    let checkout_sig_hex = match (
        inv.deposit_address.as_deref(),
        inv.chain.as_deref(),
        inv.asset.as_deref(),
        inv.expected_atomic.as_deref(),
    ) {
        (Some(addr), Some(ch), Some(ast), Some(exp)) => Some(sign_checkout_envelope(
            &state.keys.server_ed25519_seed,
            &inv.id,
            &canonical_origin,
            addr,
            ch,
            ast,
            exp,
        )),
        _ => None,
    };

    let (return_url, return_host) = inv
        .return_url
        .as_deref()
        .and_then(|raw| sanitize_checkout_return_url(raw, &inv.id, &wallets))
        .map_or((None, None), |(u, h)| (Some(u), Some(h)));

    let merchant = MerchantTrustDto {
        display_name: wallets.merchant.display_name.clone(),
        domain: wallets.merchant.domain.clone(),
        logo_url: wallets.merchant.logo_url.clone(),
        verified: wallets.merchant.verified,
        registered_since: wallets.merchant.registered_since.clone(),
    };

    let network_fee_display = if inv.chain.is_some() {
        let cents_u64 = u64::try_from(inv.network_fee_usd_cents.max(0)).unwrap_or(0);
        if cents_u64 > 0 {
            Some(format_fee_usd_micros(cents_u64.saturating_mul(10_000)))
        } else if inv.fee_source.is_some() {
            Some("<$0.01".to_owned())
        } else {
            None
        }
    } else {
        None
    };

    Ok(CheckoutSnapshotDto {
        id: inv.id,
        status: inv.status,
        base_usd_cents: inv.base_usd_cents,
        quoted_usd_cents: inv.quoted_usd_cents,
        network_fee_usd_cents: inv.network_fee_usd_cents,
        network_fee_display,
        fee_source: inv.fee_source,
        chain: inv.chain,
        asset: inv.asset,
        deposit_address: inv.deposit_address,
        ton_memo: inv.ton_memo,
        display_amount,
        expected_atomic: inv.expected_atomic,
        received_atomic: inv.received_atomic,
        qr_svg,
        visual_checksum,
        visual_checksum_3zone,
        token_contract_tail_6: contract_tail,
        wallet_deep_link: deep_link,
        signed_receipt_paseto: inv.signed_receipt_paseto,
        delta_topup_invoice_id: delta_topup,
        metadata_x25519_pubkey_hex: wallets.metadata_x25519_pubkey_hex.clone(),
        return_url,
        return_host,
        merchant,
        airlock_mode: inv.airlock_mode,
        airlock_status: inv.airlock_status,
        risk_score: inv.risk_score,
        order_context_title: inv.order_context_title,
        order_context_image_url: inv.order_context_image_url,
        masked_buyer_hint: inv.masked_buyer_hint,
        canonical_origin,
        server_pubkey_hex: hex::encode(state.keys.server_ed25519_pubkey),
        checkout_sig_hex,
        expires_at: inv.expires_at,
        confirmed_at: inv.confirmed_at,
        server_now_unix: now_unix,
        fees_updated_at_unix,
        available_rails,
    })
}

type DisplayTuple = (
    Option<String>,
    Option<String>,
    Option<(String, String, String)>,
    Option<(String, String, String, String, String)>,
    Option<String>,
    Option<String>,
);

fn compute_invoice_display_fields(inv: &InvoiceRow) -> DisplayTuple {
    let (Some(chain_s), Some(asset_s), Some(addr_s), Some(exp_s)) = (
        inv.chain.as_deref(),
        inv.asset.as_deref(),
        inv.deposit_address.as_deref(),
        inv.expected_atomic.as_deref(),
    ) else {
        return (None, None, None, None, None, None);
    };
    let (Ok(chain), Ok(asset), Ok(exp_u128)) = (
        parse_chain_str(chain_s),
        parse_asset_str(asset_s),
        exp_s.parse::<u128>(),
    ) else {
        return (None, None, None, None, None, None);
    };
    let Ok(spec) = (PaymentRail { chain, asset }).spec() else {
        return (None, None, None, None, None, None);
    };
    let display_dec: u8 = if asset.is_stablecoin() || asset == Asset::Trx {
        let cent_unit = 10_u128.pow(u32::from(spec.decimals.saturating_sub(2)));
        if inv.tolerance_cents == 0 || (cent_unit > 0 && exp_u128 % cent_unit != 0) {
            4
        } else {
            2
        }
    } else if asset == Asset::Ton {
        4
    } else {
        6
    };
    let display_amount = format_atomic(AtomicAmount(exp_u128), spec.decimals, display_dec);
    let qr_svg = render_qr_svg(addr_s);
    let contract_tail = spec.contract.map(|c| c.tail_6().to_owned());

    let (visual_chk, visual_chk_3z, deep_link) = if chain.is_evm() {
        EvmAddress::parse(addr_s)
            .ok()
            .map_or((None, None, None), |evm| {
                let ca = CanonicalAddress::Evm(evm);
                // ONLY emit `ethereum:` deep link for native ETH on Ethereum Mainnet. Non-Mainnet EVM
                // chains & ERC-20 tokens intentionally return `None` because Trust Wallet / mobile wallets
                // ignore `@56`/`@8453` chain IDs and open Ethereum Mainnet by mistake!
                let dl = if chain == Chain::Ethereum && asset == Asset::Eth {
                    build_eip681_uri(Chain::Ethereum, Asset::Eth, evm, AtomicAmount(exp_u128)).ok()
                } else {
                    None
                };
                (
                    Some(ca.visual_checksum_parts()),
                    Some(ca.visual_checksum_3zone()),
                    dl,
                )
            })
    } else if chain == Chain::Tron {
        TronAddress::parse_base58(addr_s)
            .ok()
            .map_or((None, None, None), |tron_a| {
                let ca = CanonicalAddress::Tron(tron_a);
                (
                    Some(ca.visual_checksum_parts()),
                    Some(ca.visual_checksum_3zone()),
                    None,
                )
            })
    } else {
        TonAddress::parse(addr_s)
            .ok()
            .map_or((None, None, None), |ton_a| {
                let ca = CanonicalAddress::Ton(ton_a);
                let dl = if asset == Asset::Usdt {
                    build_ton_jetton_deep_link(
                        ton_a,
                        AtomicAmount(exp_u128),
                        inv.ton_memo.as_deref(),
                    )
                    .ok()
                } else {
                    Some(build_ton_native_deep_link(
                        ton_a,
                        AtomicAmount(exp_u128),
                        inv.ton_memo.as_deref(),
                    ))
                };
                (
                    Some(ca.visual_checksum_parts()),
                    Some(ca.visual_checksum_3zone()),
                    dl,
                )
            })
    };

    (
        Some(display_amount),
        Some(qr_svg),
        visual_chk,
        visual_chk_3z,
        contract_tail,
        deep_link,
    )
}

async fn verify_tx_on_quorum(
    state: &AppState,
    inv: &InvoiceRow,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
    canonical_hash: &str,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let pool = state
        .rpc_pools
        .get(&chain)
        .ok_or(ServerError::Overloaded("chain RPC pool not configured"))?;
    let created_unix = u64::try_from(inv.created_at.unix_timestamp().max(0))
        .unwrap_or(0)
        .saturating_sub(CLOCK_SKEW_GRACE_SECS);

    if chain.is_evm() {
        return verify_evm_quorum(
            state,
            inv,
            pool,
            chain,
            asset,
            deposit_addr,
            canonical_hash,
            created_unix,
        )
        .await;
    }
    if chain == Chain::Tron {
        return verify_tron_quorum(
            state,
            pool,
            asset,
            deposit_addr,
            canonical_hash,
            created_unix,
        )
        .await;
    }
    verify_ton_quorum(
        state,
        pool,
        asset,
        deposit_addr,
        canonical_hash,
        created_unix,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn verify_evm_quorum(
    state: &AppState,
    inv: &InvoiceRow,
    pool: &cryptopay_chains::ChainRpcPool,
    chain: Chain,
    asset: Asset,
    deposit_addr: &str,
    canonical_hash: &str,
    created_unix: u64,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let recipient = EvmAddress::parse(deposit_addr)?;
    let target = EvmInvoiceTarget {
        chain,
        asset,
        recipient,
        invoice_usd_cents: u64::try_from(inv.quoted_usd_cents.max(0)).unwrap_or(0),
        invoice_created_unix: created_unix,
    };
    let quorum =
        fetch_and_verify_evm_tx(&state.http_client, &pool.providers, target, canonical_hash)
            .await?;
    let providers = quorum.agreed_providers;
    Ok(quorum
        .value
        .into_iter()
        .map(|t| {
            (
                IncomingSettlement {
                    chain: t.chain,
                    asset: t.asset,
                    tx_hash: t.tx_hash,
                    log_index: t.log_index,
                    ton_lt: None,
                    ton_msg_hash: None,
                    block_number: t.block_number,
                    block_hash: t.block_hash,
                    block_timestamp: OffsetDateTime::from_unix_timestamp(
                        i64::try_from(t.block_timestamp_unix).unwrap_or(0),
                    )
                    .unwrap_or_else(|_| OffsetDateTime::now_utc()),
                    from_address: Some(t.from.to_eip55()),
                    to_address: t.to.to_eip55(),
                    contract_address: t.contract.as_ref().map(EvmAddress::to_eip55),
                    amount_atomic: t.amount,
                    quorum_providers: providers.clone(),
                },
                None,
            )
        })
        .collect())
}

async fn verify_tron_quorum(
    state: &AppState,
    pool: &cryptopay_chains::ChainRpcPool,
    asset: Asset,
    deposit_addr: &str,
    canonical_hash: &str,
    created_unix: u64,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let recipient = TronAddress::parse_base58(deposit_addr)?;
    let quorum = fetch_and_verify_tron_tx(
        &state.http_client,
        &pool.providers,
        asset,
        canonical_hash,
        recipient,
        created_unix,
    )
    .await?;
    let providers = quorum.agreed_providers;
    Ok(quorum
        .value
        .into_iter()
        .map(|t| {
            (
                IncomingSettlement {
                    chain: Chain::Tron,
                    asset: t.asset,
                    tx_hash: t.tx_hash,
                    log_index: t.log_index,
                    ton_lt: None,
                    ton_msg_hash: None,
                    block_number: t.block_number,
                    block_hash: t.block_hash,
                    block_timestamp: OffsetDateTime::from_unix_timestamp(
                        i64::try_from(t.block_timestamp_unix).unwrap_or(0),
                    )
                    .unwrap_or_else(|_| OffsetDateTime::now_utc()),
                    from_address: Some(t.from.to_base58()),
                    to_address: t.to.to_base58(),
                    contract_address: t.contract.as_ref().map(TronAddress::to_base58),
                    amount_atomic: t.amount,
                    quorum_providers: providers.clone(),
                },
                None,
            )
        })
        .collect())
}

async fn verify_ton_quorum(
    state: &AppState,
    pool: &cryptopay_chains::ChainRpcPool,
    asset: Asset,
    deposit_addr: &str,
    canonical_hash: &str,
    created_unix: u64,
) -> Result<Vec<(IncomingSettlement, Option<String>)>, ServerError> {
    let recipient = TonAddress::parse(deposit_addr)?;
    let toncenter_ep = pool
        .providers
        .iter()
        .find(|p| p.name.contains("toncenter"))
        .or_else(|| pool.providers.first())
        .ok_or(ServerError::Overloaded("missing toncenter endpoint"))?;
    let tonapi_ep = pool
        .providers
        .iter()
        .find(|p| p.name.contains("tonapi"))
        .or_else(|| pool.providers.get(1))
        .ok_or(ServerError::Overloaded("missing tonapi endpoint"))?;
    let quorum = if asset == Asset::Usdt {
        fetch_and_verify_ton_jetton_tx(
            &state.http_client,
            &toncenter_ep.url,
            &tonapi_ep.url,
            canonical_hash,
            recipient,
            created_unix,
        )
        .await?
    } else if asset == Asset::Ton {
        fetch_and_verify_ton_native_tx(
            &state.http_client,
            &toncenter_ep.url,
            &tonapi_ep.url,
            canonical_hash,
            recipient,
            created_unix,
        )
        .await?
    } else {
        return Err(ServerError::BadRequest("unsupported asset on TON"));
    };
    let t = quorum.value;
    Ok(vec![(
        IncomingSettlement {
            chain: Chain::Ton,
            asset: t.asset,
            tx_hash: t.tx_hash,
            log_index: 0,
            ton_lt: Some(t.ton_lt),
            ton_msg_hash: Some(t.ton_msg_hash),
            block_number: 0,
            block_hash: String::new(),
            block_timestamp: OffsetDateTime::from_unix_timestamp(
                i64::try_from(t.block_timestamp_unix).unwrap_or(0),
            )
            .unwrap_or_else(|_| OffsetDateTime::now_utc()),
            from_address: Some(t.from.to_non_bounceable_uq()),
            to_address: t.to.to_non_bounceable_uq(),
            contract_address: t
                .jetton_master
                .as_ref()
                .map(TonAddress::to_non_bounceable_uq),
            amount_atomic: t.amount,
            quorum_providers: quorum.agreed_providers,
        },
        t.memo,
    )])
}

pub(crate) fn broadcast_snapshot(state: &AppState, snap: &CheckoutSnapshotDto, is_terminal: bool) {
    crate::email_receipt::trigger_armed_receipt_if_present(state.pool.clone(), snap);
    if let Ok(payload_json) = serde_json::to_string(snap) {
        let _ = state.sse_tx.send(InvoiceBroadcast {
            invoice_id: snap.id.clone(),
            payload_json,
            is_terminal,
            emitted_unix_nanos: OffsetDateTime::now_utc().unix_timestamp_nanos(),
        });
    }
}

/// Broadcasts & triggers armed email receipts for a parent invoice that auto-settled via a delta top-up child.
pub(crate) async fn broadcast_settled_parent_if_any(state: &AppState, child_invoice_id: &str) {
    if let Ok(Some(parent)) = repo::get_settled_parent_invoice(&state.pool, child_invoice_id).await
        && let Ok(parent_snap) = build_checkout_snapshot(state, parent).await
    {
        broadcast_snapshot(state, &parent_snap, true);
    }
}

fn extract_invoice_rail(inv: &InvoiceRow) -> Result<(Chain, Asset, String), ServerError> {
    let chain_s = inv
        .chain
        .as_deref()
        .ok_or(ServerError::Conflict("select a payment rail first"))?;
    let asset_s = inv
        .asset
        .as_deref()
        .ok_or(ServerError::Conflict("select a payment rail first"))?;
    let addr_s = inv
        .deposit_address
        .clone()
        .ok_or(ServerError::Conflict("missing deposit address"))?;
    Ok((parse_chain_str(chain_s)?, parse_asset_str(asset_s)?, addr_s))
}

fn canonicalize_tx_hash(chain: Chain, raw: &str) -> Result<String, ServerError> {
    if chain.is_evm() {
        Ok(validate_evm_tx_hash(raw)?)
    } else if chain == Chain::Tron {
        Ok(validate_tron_tx_hash(raw)?)
    } else {
        Ok(canonicalize_ton_hash(raw)?)
    }
}

pub(crate) fn parse_chain_str(s: &str) -> Result<Chain, ServerError> {
    serde_json::from_str(&format!("\"{s}\"")).map_err(|_| ServerError::BadRequest("invalid chain"))
}

pub(crate) fn parse_asset_str(s: &str) -> Result<Asset, ServerError> {
    serde_json::from_str(&format!("\"{s}\"")).map_err(|_| ServerError::BadRequest("invalid asset"))
}

async fn validate_safe_return_url(state: &AppState, raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(ServerError::BadRequest("invalid return_url length"));
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|_| ServerError::BadRequest("invalid return_url"))?;
    let is_local_http = parsed.scheme() == "http"
        && matches!(
            parsed.host_str().unwrap_or_default(),
            "127.0.0.1" | "localhost" | "[::1]"
        )
        && parsed.username().is_empty()
        && parsed.password().is_none();

    let domain = if is_local_http {
        extract_ascii_domain(trimmed)?
    } else {
        risk_validate_return_url(trimmed)?
    };
    if !is_local_http && !state.wallets.load().is_return_host_allowed(&domain) {
        return Err(ServerError::BadRequest(
            "return_url host is not in signed merchant allowlist",
        ));
    }
    if repo::is_threat_domain(&state.pool, &domain).await? {
        return Err(ServerError::BadRequest(
            "return_url domain blocked by threat intelligence",
        ));
    }
    Ok(parsed.into())
}

/// Read-path defense-in-depth validator for `return_url` before exposing it to the browser:
/// re-checks scheme, userinfo, ASCII/homograph host, and signed merchant host allowlist,
/// and appends `?invoice=<id>` cleanly without mutating invalid URLs.
fn sanitize_checkout_return_url(
    raw: &str,
    invoice_id: &str,
    wallets: &crate::config::WalletRegistry,
) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    let mut parsed = url::Url::parse(trimmed).ok()?;
    let is_local_http = parsed.scheme() == "http"
        && matches!(
            parsed.host_str().unwrap_or_default(),
            "127.0.0.1" | "localhost" | "[::1]"
        )
        && parsed.username().is_empty()
        && parsed.password().is_none();
    let domain = if is_local_http {
        extract_ascii_domain(trimmed).ok()?
    } else {
        risk_validate_return_url(trimmed).ok()?
    };
    if !is_local_http && !wallets.is_return_host_allowed(&domain) {
        return None;
    }
    if !parsed.query_pairs().any(|(k, _)| k == "invoice") {
        parsed.query_pairs_mut().append_pair("invoice", invoice_id);
    }
    Some((parsed.into(), domain))
}

fn host_matches_anchor(host: &str, anchor: &str) -> bool {
    let a = anchor.trim().trim_end_matches('.').to_ascii_lowercase();
    if a.is_empty() {
        return false;
    }
    let same_or_sub = host == a || host.ends_with(&format!(".{a}"));
    let direct_parent = a
        .strip_suffix(&format!(".{host}"))
        .is_some_and(|sub| !sub.is_empty() && !sub.contains('.'))
        && host.contains('.')
        && !matches!(
            host,
            "co.uk" | "org.uk" | "com.au" | "co.ir" | "ac.ir" | "gov.ir" | "net.ir"
        );
    same_or_sub || direct_parent
}

#[cfg(test)]
fn validate_safe_image_url_syntax(
    raw: &str,
    return_url: Option<&str>,
) -> Result<(String, Option<String>), ServerError> {
    validate_safe_image_url_syntax_with_anchors(raw, return_url, &[])
}

fn validate_safe_image_url_syntax_with_anchors(
    raw: &str,
    return_url: Option<&str>,
    extra_allowed_hosts: &[String],
) -> Result<(String, Option<String>), ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(ServerError::BadRequest(
            "invalid order_context_image_url length",
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ServerError::BadRequest(
            "invalid characters in order_context_image_url",
        ));
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.contains('\\') || trimmed.contains("..") {
            return Err(ServerError::BadRequest(
                "unsafe relative order_context_image_url",
            ));
        }
        return Ok((trimmed.to_owned(), None));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| ServerError::BadRequest("invalid order_context_image_url"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ServerError::BadRequest(
            "credentials not allowed in order_context_image_url",
        ));
    }
    let host = parsed
        .host_str()
        .map(str::to_ascii_lowercase)
        .ok_or(ServerError::BadRequest(
            "missing host in order_context_image_url",
        ))?;
    let is_local_http =
        parsed.scheme() == "http" && matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if parsed.scheme() != "https" && !is_local_http {
        return Err(ServerError::BadRequest(
            "order_context_image_url must use https",
        ));
    }
    let mut anchors: Vec<String> = extra_allowed_hosts.to_vec();
    if let Some(ret) = return_url
        && let Ok(ret_parsed) = url::Url::parse(ret)
        && let Some(ret_host) = ret_parsed.host_str().map(str::to_ascii_lowercase)
    {
        anchors.push(ret_host);
    }
    if !anchors.is_empty() && !anchors.iter().any(|a| host_matches_anchor(&host, a)) {
        return Err(ServerError::BadRequest(
            "order_context_image_url host must match return_url or signed merchant domain",
        ));
    }
    let domain = if is_local_http {
        extract_ascii_domain(trimmed)?
    } else {
        risk_validate_return_url(trimmed)?
    };
    Ok((parsed.into(), Some(domain)))
}

async fn validate_safe_image_url(
    state: &AppState,
    raw: &str,
    return_url: Option<&str>,
) -> Result<String, ServerError> {
    let wallets = state.wallets.load();
    let mut anchors = wallets.merchant.allowed_return_hosts.clone();
    if let Some(ref d) = wallets.merchant.domain {
        anchors.push(d.clone());
    }
    let (normalized, domain) =
        validate_safe_image_url_syntax_with_anchors(raw, return_url, &anchors)?;
    if let Some(d) = domain
        && repo::is_threat_domain(&state.pool, &d).await?
    {
        return Err(ServerError::BadRequest(
            "order_context_image_url domain blocked by threat intelligence",
        ));
    }
    Ok(normalized)
}

#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

#[derive(Debug, Clone, Copy)]
struct TrustedCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl TrustedCidr {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
            let network: IpAddr = ip_s.trim().parse().ok()?;
            let max_bits: u8 = match network {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            let prefix_len: u8 = pfx_s.trim().parse().ok()?;
            (prefix_len <= max_bits).then_some(Self {
                network,
                prefix_len,
            })
        } else {
            let network: IpAddr = trimmed.parse().ok()?;
            let prefix_len = match network {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Some(Self {
                network,
                prefix_len,
            })
        }
    }

    const fn contains(self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from_be_bytes(net.octets()) & mask)
                    == (u32::from_be_bytes(cand.octets()) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from_be_bytes(net.octets()) & mask)
                    == (u128::from_be_bytes(cand.octets()) & mask)
            }
            _ => false,
        }
    }
}

fn extra_trusted_proxy_cidrs() -> &'static [TrustedCidr] {
    static EXTRA: std::sync::OnceLock<Vec<TrustedCidr>> = std::sync::OnceLock::new();
    EXTRA.get_or_init(|| {
        std::env::var("CRYPTOPAY_TRUSTED_PROXY_CIDRS")
            .ok()
            .map(|raw| raw.split(',').filter_map(TrustedCidr::parse).collect())
            .unwrap_or_default()
    })
}

fn is_trusted_proxy_ip(ip: IpAddr, extra: &[TrustedCidr]) -> bool {
    // Only loopback is implicitly trusted; RFC1918/Docker/LAN reverse proxies MUST be explicitly
    // allowlisted via `CRYPTOPAY_TRUSTED_PROXY_CIDRS` to prevent CWE-348 X-Forwarded-For spoofing.
    let builtin = match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback()
            } else {
                v6.is_loopback()
            }
        }
    };
    builtin || extra.iter().any(|c| c.contains(ip))
}

fn trust_cf_connecting_ip_header() -> bool {
    static TRUST_CF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRUST_CF.get_or_init(|| {
        std::env::var("CRYPTOPAY_TRUST_CF_HEADER")
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    })
}

fn resolve_client_ip(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    extra_trusted: &[TrustedCidr],
    trust_cf: bool,
) -> IpAddr {
    if !is_trusted_proxy_ip(peer_ip, extra_trusted) {
        return peer_ip;
    }
    // Trust CF-Connecting-IP only when explicitly enabled (prevents spoofing behind Nginx/Docker).
    if trust_cf
        && let Some(cf) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return cf;
    }
    // Rightmost non-proxy hop in X-Forwarded-For prevents client-prepended spoofing.
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let hops: Vec<IpAddr> = xff
            .split(',')
            .filter_map(|part| part.trim().parse::<IpAddr>().ok())
            .collect();
        if let Some(&client) = hops
            .iter()
            .rev()
            .find(|&&h| !is_trusted_proxy_ip(h, extra_trusted))
        {
            return client;
        }
        if let Some(&first) = hops.first() {
            return first;
        }
    }
    if let Some(real) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return real;
    }
    peer_ip
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |ci| ci.0.ip());
        let resolved = resolve_client_ip(
            peer_ip,
            &parts.headers,
            extra_trusted_proxy_cidrs(),
            trust_cf_connecting_ip_header(),
        );
        std::future::ready(Ok(Self(resolved)))
    }
}

fn compute_accsell_outcome(inv: &InvoiceRow) -> Result<AccsellGatewayOutcome, ServerError> {
    let grace_unix = u64::try_from(inv.late_grace_until.unix_timestamp().max(0)).unwrap_or(0);
    Ok(inv
        .parsed_state()?
        .to_accsell_outcome(now_unix_u64(), grace_unix))
}

pub(crate) fn now_unix_u64() -> u64 {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0)
}

#[cfg(test)]
mod webui_csp_tests {
    use super::*;

    #[test]
    fn embedded_webui_enforces_strict_csp_zero_cdn_and_budget() {
        let total_raw = CHECKOUT_HTML.len() + LINK_HTML.len() + ADMIN_HTML.len();
        assert!(
            total_raw < 96 * 1024,
            "total raw UI {total_raw}B must stay < 96KB"
        );
        assert!(
            WEBUI_FONT_WOFF2.starts_with(b"wOF2"),
            "embedded font must be valid WOFF2"
        );

        for (name, html) in [
            ("checkout.html", CHECKOUT_HTML),
            ("link.html", LINK_HTML),
            ("admin.html", ADMIN_HTML),
        ] {
            assert!(
                !html.contains("http://") && !html.contains("https://"),
                "{name} must have zero external URLs"
            );
            assert_eq!(
                html.matches("<style>").count(),
                1,
                "{name} must have exactly one <style>"
            );
            assert_eq!(
                html.matches("<script>").count(),
                1,
                "{name} must have exactly one <script>"
            );
            assert!(
                !html.contains(" style="),
                "{name} must not use inline style="
            );
            assert!(
                !html.contains(" onclick="),
                "{name} must not use inline onclick="
            );

            let resp = html_with_strict_csp(html);
            let csp = resp
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                csp.contains("default-src 'none'"),
                "{name} missing default-src 'none'"
            );
            assert!(
                csp.contains("script-src 'sha256-"),
                "{name} missing sha256 script-src"
            );
            assert!(
                csp.contains("style-src 'sha256-"),
                "{name} missing sha256 style-src"
            );
            assert!(
                csp.contains("img-src 'self' data: https:"),
                "{name} missing safe img-src"
            );
            assert!(
                !csp.contains("unsafe-inline"),
                "{name} must not allow unsafe-inline"
            );
        }
    }

    #[test]
    fn safe_image_url_validator_blocks_untrusted_schemes_and_hosts() {
        let ret = Some("https://accsell.ir/api/payments/crypto/callback");
        assert!(validate_safe_image_url_syntax("/assets/product.png", ret).is_ok());
        assert!(
            validate_safe_image_url_syntax("https://accsell.ir/images/chatgpt.webp", ret).is_ok()
        );
        assert!(
            validate_safe_image_url_syntax("https://cdn.accsell.ir/images/chatgpt.webp", ret)
                .is_ok()
        );
        assert!(
            validate_safe_image_url_syntax(
                "https://accsell.ir/images/chatgpt.webp",
                Some("https://api.accsell.ir/api/payments/crypto/callback")
            )
            .is_ok()
        );
        assert!(validate_safe_image_url_syntax("http://127.0.0.1:8080/p.png", None).is_ok());

        for bad in [
            "javascript:alert(1)",
            "data:image/svg+xml,<svg/>",
            "//evil.example/p.png",
            "/assets/../etc/passwd",
            "http://accsell.ir/images/p.png",
            "https://evil.example/images/p.png",
            "https://accsell.ir.evil.example/images/p.png",
            "https://user:pass@accsell.ir/images/p.png",
            "https://accsell.ir/images/p.png\nX-Inject: 1",
        ] {
            assert!(
                validate_safe_image_url_syntax(bad, ret).is_err(),
                "must reject unsafe image url: {bad}"
            );
        }
        let too_long = format!("https://accsell.ir/{}", "a".repeat(500));
        assert!(validate_safe_image_url_syntax(&too_long, ret).is_err());
    }

    #[test]
    fn client_ip_trusts_proxy_headers_only_from_trusted_peers() {
        let cf_ip: IpAddr = "203.0.113.42".parse().unwrap();
        let xff_client: IpAddr = "203.0.113.99".parse().unwrap();
        let real_ip: IpAddr = "203.0.113.55".parse().unwrap();
        let public_peer: IpAddr = "198.51.100.10".parse().unwrap();
        let docker_proxy: IpAddr = "172.18.0.2".parse().unwrap();

        // 1. Loopback + CF header trusted ONLY when trust_cf=true; ignored when trust_cf=false (anti-spoofing behind Nginx/Docker)
        let mut h_cf = HeaderMap::new();
        h_cf.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.42"));
        h_cf.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.99"));
        assert_eq!(
            resolve_client_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), &h_cf, &[], true),
            cf_ip
        );
        assert_eq!(
            resolve_client_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), &h_cf, &[], false),
            xff_client
        );

        // 2. Unconfigured RFC1918/Docker peer CANNOT spoof XFF (CWE-348 fail-closed),
        //    while explicitly allowlisted proxy CIDRs pick the rightmost non-proxy hop.
        let mut h_xff = HeaderMap::new();
        h_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 203.0.113.99, 10.0.0.5"),
        );
        assert_eq!(
            resolve_client_ip(docker_proxy, &h_xff, &[], false),
            docker_proxy
        );
        let docker_trusted = [
            TrustedCidr::parse("172.16.0.0/12").unwrap(),
            TrustedCidr::parse("10.0.0.0/8").unwrap(),
        ];
        assert_eq!(
            resolve_client_ip(docker_proxy, &h_xff, &docker_trusted, false),
            xff_client
        );

        // 3. Loopback + X-Real-IP fallback
        let mut h_real = HeaderMap::new();
        h_real.insert("x-real-ip", HeaderValue::from_static("203.0.113.55"));
        assert_eq!(
            resolve_client_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), &h_real, &[], false),
            real_ip
        );

        // 4. Direct untrusted public peer attempting to spoof headers is ignored
        assert_eq!(
            resolve_client_ip(public_peer, &h_cf, &[], true),
            public_peer
        );
        assert_eq!(
            resolve_client_ip(public_peer, &h_xff, &[], false),
            public_peer
        );

        // 5. Explicit CRYPTOPAY_TRUSTED_PROXY_CIDRS entry allows custom edge proxy CIDR
        let extra = [TrustedCidr::parse("198.51.100.0/24").unwrap()];
        assert_eq!(resolve_client_ip(public_peer, &h_cf, &extra, true), cf_ip);
    }

    #[test]
    fn checkout_return_url_sanitizer_blocks_open_redirects_and_phishing() {
        use crate::config::{MerchantProfile, WalletRegistry};
        let wallets = WalletRegistry {
            version: 1,
            merchant_id: "accsell".to_owned(),
            metadata_x25519_pubkey_hex: "00".repeat(32),
            active_evm: vec![],
            active_tron: vec![],
            active_ton: vec![],
            active_evm_xpub: None,
            active_tron_xpub: None,
            airlock_evm: vec![],
            airlock_tron: vec![],
            airlock_ton: vec![],
            airlock_evm_xpub: None,
            airlock_tron_xpub: None,
            retired_evm: vec![],
            retired_tron: vec![],
            retired_ton: vec![],
            merchant: MerchantProfile {
                display_name: "Accsell".to_owned(),
                domain: Some("merchant.example".to_owned()),
                logo_url: Some("https://merchant.example/logo.png".to_owned()),
                verified: true,
                registered_since: Some("2024-03".to_owned()),
                allowed_return_hosts: vec!["merchant.example".to_owned()],
            },
        };

        let (u, h) = sanitize_checkout_return_url(
            "https://merchant.example/pay/callback?payment=42",
            "inv_123",
            &wallets,
        )
        .expect("allowed HTTPS return_url must pass");
        assert_eq!(h, "merchant.example");
        assert!(u.contains("payment=42") && u.contains("invoice=inv_123"));

        // Preserves existing invoice= without duplication
        let (u2, _) = sanitize_checkout_return_url(
            "https://shop.merchant.example/done?invoice=inv_123",
            "inv_123",
            &wallets,
        )
        .expect("subdomain return_url must pass");
        assert_eq!(u2.matches("invoice=").count(), 1);

        // Localhost dev HTTP allowed
        assert!(
            sanitize_checkout_return_url("http://127.0.0.1:3000/done", "inv_1", &wallets).is_some()
        );

        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "http://merchant.example/pay/callback",
            "https://evil.example/phish",
            "https://merchant.example.evil.example/phish",
            "https://merchant.example@evil.example/phish",
            "https://xn--merchant-abc.example/phish",
            "//evil.example/phish",
            "",
        ] {
            assert!(
                sanitize_checkout_return_url(bad, "inv_123", &wallets).is_none(),
                "must reject unsafe return_url: {bad}"
            );
        }
    }

    #[test]
    fn latest_live_fee_timestamp_is_honest_for_live_stale_and_fallback_samples() {
        use cryptopay_chains::ChainFeeSample;
        let fees = FeeStore::new();
        let now = 1_770_000_100_u64;
        assert_eq!(latest_live_fee_updated_at_unix(&fees, now), None);

        // Fallback sample must NEVER pretend to be live
        fees.upsert_sample(ChainFeeSample {
            chain: Chain::Bsc,
            gas_price_wei: Some(1_000_000_000),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now - 5,
            source: FeeSource::FallbackEstimate,
        });
        assert_eq!(latest_live_fee_updated_at_unix(&fees, now), None);

        // Stale live sample (> MAX_FEE_SAMPLE_AGE_SECS) must return None
        fees.upsert_sample(ChainFeeSample {
            chain: Chain::Polygon,
            gas_price_wei: Some(30_000_000_000),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now - MAX_FEE_SAMPLE_AGE_SECS - 10,
            source: FeeSource::LiveRpc,
        });
        assert_eq!(latest_live_fee_updated_at_unix(&fees, now), None);

        // Fresh live samples return the newest live timestamp
        fees.upsert_sample(ChainFeeSample {
            chain: Chain::Bsc,
            gas_price_wei: Some(1_000_000_000),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now - 22,
            source: FeeSource::LiveRpc,
        });
        fees.upsert_sample(ChainFeeSample {
            chain: Chain::Tron,
            gas_price_wei: None,
            tron_energy_fee_sun: Some(420),
            tron_tx_fee_sun: Some(1000),
            updated_at_unix: now - 9,
            source: FeeSource::LiveRpc,
        });
        assert_eq!(latest_live_fee_updated_at_unix(&fees, now), Some(now - 9));
    }

    #[test]
    fn cross_domain_image_url_allows_signed_merchant_domain_and_blocks_evil_host() {
        let anchors = vec!["merchant.example".to_owned()];
        let ret = Some("https://api.accsell.ir/payments/crypto/callback");
        assert!(
            validate_safe_image_url_syntax_with_anchors(
                "https://merchant.example/images/chatgpt.webp",
                ret,
                &anchors,
            )
            .is_ok()
        );
        assert!(
            validate_safe_image_url_syntax_with_anchors(
                "https://cdn.merchant.example/images/chatgpt.webp",
                ret,
                &anchors,
            )
            .is_ok()
        );
        assert!(
            validate_safe_image_url_syntax_with_anchors(
                "https://evil.example/images/chatgpt.webp",
                ret,
                &anchors,
            )
            .is_err()
        );
    }

    #[test]
    fn checkout_flag_sprites_stay_compact_and_cover_all_locales_in_priority_order() {
        let mut total_flag_bytes = 0usize;
        let mut prev_pos = 0usize;
        for locale in crate::i18n::SUPPORTED_LOCALES {
            let meta = locale.meta();
            let id = meta.flag_id.trim_start_matches('#');
            let open = format!("<symbol id=\"{id}\"");
            let start = CHECKOUT_HTML
                .find(&open)
                .unwrap_or_else(|| panic!("missing SVG flag symbol {open}"));
            let end = CHECKOUT_HTML[start..]
                .find("</symbol>")
                .map(|off| start + off + "</symbol>".len())
                .expect("unclosed flag symbol");
            total_flag_bytes += end - start;
            let autonym_pos = CHECKOUT_HTML
                .find(&format!("{}:{}", meta.code, meta.native_name))
                .unwrap_or_else(|| panic!("checkout menu missing ordered locale {}", meta.code));
            assert!(
                autonym_pos >= prev_pos,
                "checkout menu order mismatch at locale {}",
                meta.code
            );
            prev_pos = autonym_pos;
        }
        assert!(
            total_flag_bytes < 2300,
            "13 colored SVG flag symbols exceeded compact budget: {total_flag_bytes}B >= 2300B"
        );
        // Verify PR #15 + email-receipt + real Ed25519 trust status hardening (zero fake @keyframes qa loop!)
        assert!(
            CHECKOUT_HTML.contains("!Array.isArray("),
            "checkout i18n loader must reject arrays/null"
        );
        assert!(
            CHECKOUT_HTML.contains("id=\"emF\""),
            "checkout security card must include email receipt form"
        );
        assert!(
            CHECKOUT_HTML.contains("/email-receipt"),
            "checkout must wire /email-receipt endpoint"
        );
        assert!(
            CHECKOUT_HTML.contains("/v1/pow/challenge?scope=email:"),
            "checkout email receipt must require scoped ALTCHA PoW"
        );
        assert!(
            !CHECKOUT_HTML.contains("@keyframes qa"),
            "checkout trust status must NEVER use fake alternating CSS animation"
        );
        assert!(
            CHECKOUT_HTML.contains("cryptopay:checkout:v1") && CHECKOUT_HTML.contains("Ed25519"),
            "checkout trust status must cryptographically verify Ed25519 checkout envelope"
        );
        assert!(
            CHECKOUT_HTML.contains("TON · Gram") && CHECKOUT_HTML.contains("id=\"tg\""),
            "checkout must render Gram/TON hybrid icon and clear TON · Gram discoverability"
        );
        assert!(
            CHECKOUT_HTML.contains(".d{fill:currentColor;fill-opacity:.15}"),
            "checkout must preserve icon fill styling"
        );
        for (name, html) in [
            ("checkout.html", CHECKOUT_HTML),
            ("link.html", LINK_HTML),
            ("admin.html", ADMIN_HTML),
        ] {
            assert!(
                html.contains("unicode-range:"),
                "{name} must gate Persian font via unicode-range"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn precompressed_webui_and_i18n_enforce_tight_wire_budgets_and_encoding_negotiation() {
        // Verify compile-time Brotli-11 & Gzip-9 wire size budgets
        assert!(
            precompressed::CHECKOUT_HTML_BR.len() < 16 * 1024,
            "checkout.html br too large: {}B",
            precompressed::CHECKOUT_HTML_BR.len()
        );
        assert!(
            precompressed::LINK_HTML_BR.len() < 2750,
            "link.html br too large: {}B",
            precompressed::LINK_HTML_BR.len()
        );
        assert!(
            precompressed::ADMIN_HTML_BR.len() < 12_000,
            "admin.html br too large: {}B",
            precompressed::ADMIN_HTML_BR.len()
        );
        assert!(precompressed::CHECKOUT_HTML_BR.len() < precompressed::CHECKOUT_HTML_GZ.len());

        for locale in crate::i18n::SUPPORTED_LOCALES {
            let code = locale.meta().code;
            let br = precompressed::locale_br(code).expect("missing br locale");
            let gz = precompressed::locale_gz(code).expect("missing gz locale");
            assert!(
                br.len() < 1600,
                "locale {code} br exceeded 1.6KB: {}B",
                br.len()
            );
            assert!(br.len() <= gz.len(), "locale {code} br larger than gz");
        }

        // Verify full RFC 9110 §12.5.3 Accept-Encoding negotiation (*, q-weights, identity;q=0, 406)
        let mut h = HeaderMap::new();
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Identity));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, br"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Brotli));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=0, gzip;q=1"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Gzip));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=0.5, gzip;q=0.9"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Gzip));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("x-gzip;q=0.8"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Gzip));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=0.0, gzip;q=0"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Identity));
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("*"));
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Brotli));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("*;q=1, identity;q=0"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Brotli));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=0, *"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Gzip));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=0, gzip;q=0, *"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Identity));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0.5, identity;q=0.9"),
        );
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Identity));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity;q=0"),
        );
        assert_eq!(negotiate_encoding(&h), None);
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=0, gzip;q=0, identity;q=0"),
        );
        assert_eq!(negotiate_encoding(&h), None);
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("deflate, *;q=0"),
        );
        assert_eq!(negotiate_encoding(&h), None);
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("deflate"));
        assert_eq!(negotiate_encoding(&h), Some(WireEncoding::Identity));

        // Verify 406 Not Acceptable response when client excludes all available representations
        let mut na = HeaderMap::new();
        na.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity;q=0"),
        );
        let na_resp = html_with_cached_csp(
            &na,
            CHECKOUT_HTML,
            precompressed::CHECKOUT_HTML_BR,
            precompressed::CHECKOUT_HTML_GZ,
            &CHECKOUT_CSP,
        );
        assert_eq!(na_resp.status(), StatusCode::NOT_ACCEPTABLE);
        assert_eq!(
            na_resp
                .headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );

        // Verify cached SHA-256 CSP + Content-Encoding + Vary headers stay intact
        let mut bh = HeaderMap::new();
        bh.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip"),
        );
        let resp = html_with_cached_csp(
            &bh,
            CHECKOUT_HTML,
            precompressed::CHECKOUT_HTML_BR,
            precompressed::CHECKOUT_HTML_GZ,
            &CHECKOUT_CSP,
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("br")
        );
        assert_eq!(
            resp.headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        assert!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .is_some()
        );
    }

    #[test]
    fn bridge_timestamp_serializes_as_rfc3339_utc_string() {
        let ts = OffsetDateTime::from_unix_timestamp(1_796_000_000).unwrap();
        let resp = BridgeCreateInvoiceResponse {
            id: "inv_test".to_owned(),
            checkout_url: "https://pay.example/pay/inv_test".to_owned(),
            status: "awaiting_rail".to_owned(),
            accsell_outcome: AccsellGatewayOutcome::CurrentlyUnpaid,
            base_usd_cents: 1000,
            quoted_usd_cents: 1000,
            expires_at: ts,
            merchant_root_pubkey_hex: "00".repeat(32),
            attestation_sig_hex: "11".repeat(64),
        };
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v["expires_at"], serde_json::json!("2026-11-30T00:53:20Z"));
    }
}

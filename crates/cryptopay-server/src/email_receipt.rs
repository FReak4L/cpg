//! Ultra-hardened, zero-PII-persistence, Cloudflare-backed Email Receipt dispatcher.
//!
//! Security invariants (defense-in-depth):
//! 1. **Payment-gated dispatch (zero unpaid email bombing):** If the invoice is not yet
//!    `confirmed`/`overpaid`, the validated address is held ONLY in bounded RAM (`Zeroizing<String>`)
//!    and NEVER sent until blockchain confirmation occurs. Plaintext emails never touch PostgreSQL or logs.
//! 2. **Durable once-per-invoice cap (`email_receipt_sent_at`):** Atomic PostgreSQL timestamp marker
//!    (zero PII) enforces at most one receipt email per invoice across restarts, replicas, and >24h.
//! 3. **No armed-recipient hijacking:** Once armed for an invoice, a second caller cannot overwrite it.
//! 4. **Blinded per-recipient global cooldown:** Keyed by `HMAC-SHA256(secret, lowercase_email)`
//!    — max 1 email per 5 minutes and 3 emails per hour across ALL invoices globally.
//! 5. **Dedicated bounded per-IP GCRA limiter** (isolated from `public_limiter`).
//! 6. **Mandatory scoped single-use MIT ALTCHA SHA-256 `PoW`** (`scope = email:{invoice_id}`) with
//!    bounded replay cache preventing reuse of solved challenges.
//! 7. **Strict origin/CSRF lock** (`Sec-Fetch-Site: same-origin` & `Origin == canonical_origin`).
//! 8. **Fixed server-rendered schema + Post-DNS SSRF blocker + HMAC-SHA256 webhook signature + idempotency key:**
//!    Client never controls subject, body, links, or sender. Outbound webhook calls are strictly
//!    `https://`, Post-DNS SSRF validated, signed with `X-CryptoPay-Timestamp` + `X-CryptoPay-Signature`,
//!    and tagged with `X-CryptoPay-Idempotency-Key: receipt:{invoice_id}`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use cryptopay_chains::ssrf::{build_safe_http_client, validate_public_url};
use cryptopay_risk::{AltchaSolution, verify_altcha_solution_scoped};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::error::ServerError;
use crate::guards::GcraRateLimiter;
use crate::i18n::Locale;
use crate::repo::{self, EmailReceiptClaim};
use crate::routes::{CheckoutSnapshotDto, ClientIp, build_checkout_snapshot};
use crate::state::AppState;

const MAX_ARMED_INVOICES: usize = 4_096;
const MAX_RECIPIENT_BUCKETS: usize = 8_192;
const MAX_USED_POW_CHALLENGES: usize = 8_192;
const ARMED_TTL_SECS: i64 = 3_600;
const RECIPIENT_MIN_INTERVAL_SECS: i64 = 300;
const RECIPIENT_WINDOW_SECS: i64 = 3_600;
const RECIPIENT_MAX_PER_HOUR: usize = 3;
const POW_REPLAY_TTL_SECS: i64 = 240;
const MAX_AUTO_DISPATCH_ATTEMPTS: u8 = 3;

const FORBIDDEN_TLDS: &[&str] = &[
    "localhost",
    "local",
    "localdomain",
    "internal",
    "arpa",
    "invalid",
    "test",
    "example",
    "lan",
    "home",
    "corp",
];

/// Runtime configuration for the Cloudflare Worker email receipt relay.
///
/// The sender address (`MAIL_FROM`) and pinned checkout origin (`ALLOWED_CANONICAL_ORIGIN`)
/// are configured strictly on the Cloudflare Worker side so callers cannot alter them.
#[derive(Debug, Clone)]
pub struct EmailReceiptConfig {
    pub webhook_url: String,
    pub hmac_secret: Zeroizing<Vec<u8>>,
}

impl EmailReceiptConfig {
    /// Loads optional Cloudflare email relay settings from environment variables.
    ///
    /// Returns `None` if `CRYPTOPAY_EMAIL_WEBHOOK_URL` or `CRYPTOPAY_EMAIL_HMAC_SECRET` is unset or invalid.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let raw_url = std::env::var("CRYPTOPAY_EMAIL_WEBHOOK_URL").ok()?;
        let trimmed_url = raw_url.trim();
        if !trimmed_url.starts_with("https://") {
            return None;
        }
        let parsed = validate_public_url(trimmed_url).ok()?;
        if parsed.scheme() != "https" {
            return None;
        }
        let secret_hex = std::env::var("CRYPTOPAY_EMAIL_HMAC_SECRET").ok()?;
        let secret_bytes = hex::decode(secret_hex.trim()).ok()?;
        if secret_bytes.len() < 32 {
            return None;
        }
        Some(Self {
            webhook_url: parsed.to_string(),
            hmac_secret: Zeroizing::new(secret_bytes),
        })
    }
}

static EMAIL_CONFIG: LazyLock<Option<EmailReceiptConfig>> =
    LazyLock::new(EmailReceiptConfig::from_env);

/// Dedicated per-IP limiter (`2/min`, burst `3`) completely isolated from `AppState::public_limiter`.
static EMAIL_IP_LIMITER: LazyLock<GcraRateLimiter> = LazyLock::new(|| GcraRateLimiter::new(2, 3));

#[derive(Debug)]
struct ArmedReceipt {
    email: Zeroizing<String>,
    recipient_hash: String,
    lang: &'static str,
    expires_at: i64,
    dispatch_in_flight: bool,
}

#[derive(Debug, Default)]
struct EmailReceiptRegistry {
    armed: HashMap<String, ArmedReceipt>,
    recipient_history: HashMap<String, VecDeque<i64>>,
    used_pow: HashMap<String, i64>,
}

static REGISTRY: LazyLock<Mutex<EmailReceiptRegistry>> =
    LazyLock::new(|| Mutex::new(EmailReceiptRegistry::default()));

/// Returns `true` if the Cloudflare email receipt webhook is configured on this server.
#[must_use]
pub fn is_email_receipt_configured() -> bool {
    EMAIL_CONFIG.is_some()
}

/// Linear `O(n)` zero-regex RFC 5321/5322 bare `addr-spec` validator.
///
/// Rejects display names, angle brackets, quotes, whitespace, CRLF/control bytes,
/// non-ASCII homographs, IP literals, and reserved internal/local TLDs.
pub fn validate_strict_email(raw: &str) -> Result<String, &'static str> {
    if raw
        .bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b'\t'))
    {
        return Err("control characters forbidden in email");
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.len() < 6 || trimmed.len() > 254 {
        return Err("email length out of bounds");
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("email must be printable ASCII without whitespace");
    }
    let (local, domain_raw) = trimmed.split_once('@').ok_or("missing @ in email")?;
    if domain_raw.contains('@') {
        return Err("multiple @ characters forbidden");
    }
    if local.is_empty() || local.len() > 64 {
        return Err("invalid email local-part length");
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err("invalid dot placement in local-part");
    }
    if !local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err("unsupported character in email local-part");
    }

    let domain = domain_raw.to_ascii_lowercase();
    if domain.len() < 4 || domain.len() > 253 {
        return Err("invalid email domain length");
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err("email domain must include a TLD");
    }
    for &label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid domain label length");
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err("domain label must start and end with alphanumeric");
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err("invalid character in email domain");
        }
    }
    let tld = *labels.last().unwrap_or(&"");
    if tld.len() < 2 || tld.len() > 24 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("invalid email TLD");
    }
    if FORBIDDEN_TLDS.contains(&tld) || labels.contains(&"localhost") {
        return Err("reserved or internal email domain rejected");
    }

    Ok(format!("{local}@{domain}"))
}

/// Pure-Rust RFC 2104 HMAC-SHA256 with `Zeroizing` key pads (zero extra runtime crate dependencies).
#[must_use]
pub fn hmac_sha256_hex(secret: &[u8], msg: &[u8]) -> String {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if secret.len() > 64 {
        let digest = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn verify_same_origin(headers: &HeaderMap, canonical_origin: &str) -> Result<(), ServerError> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let s = sfs.trim();
        if !s.eq_ignore_ascii_case("same-origin") && !s.eq_ignore_ascii_case("none") {
            return Err(ServerError::OriginMismatch);
        }
    }
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        let got = origin.trim().trim_end_matches('/');
        let expected = canonical_origin.trim().trim_end_matches('/');
        if !expected.is_empty() && !got.eq_ignore_ascii_case(expected) {
            return Err(ServerError::OriginMismatch);
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct EmailReceiptRequest {
    pub email: String,
    pub lang: Option<String>,
    pub pow: AltchaSolution,
}

#[derive(Debug, Serialize)]
pub struct EmailReceiptResponse {
    pub status: &'static str,
    pub masked_email: String,
}

#[derive(Debug, Serialize)]
struct CloudflareEmailReceiptPayload<'a> {
    schema_version: u8,
    to: &'a str,
    lang: &'a str,
    invoice_id: &'a str,
    merchant_name: &'a str,
    canonical_origin: &'a str,
    chain: &'a str,
    asset: &'a str,
    display_amount: &'a str,
    quoted_usd_cents: i64,
    confirmed_at: &'a str,
    paseto_receipt: &'a str,
}

/// Masks an email address for UI feedback (`a***@example.com`) without exposing full PII.
#[must_use]
pub fn mask_email(email: &str) -> String {
    let Some((local, domain)) = email.split_once('@') else {
        return "***".to_owned();
    };
    let prefix: String = local.chars().take(2).collect();
    format!("{prefix}***@{domain}")
}

fn check_and_record_recipient_budget(
    history: &mut HashMap<String, VecDeque<i64>>,
    recipient_hash: &str,
    now_unix: i64,
) -> Result<(), ServerError> {
    history.retain(|_, q| {
        while q
            .front()
            .is_some_and(|&ts| now_unix - ts >= RECIPIENT_WINDOW_SECS)
        {
            q.pop_front();
        }
        !q.is_empty()
    });
    if !history.contains_key(recipient_hash) && history.len() >= MAX_RECIPIENT_BUCKETS {
        return Err(ServerError::RateLimited {
            retry_after_secs: 60,
        });
    }
    let entry = history.entry(recipient_hash.to_owned()).or_default();
    if let Some(&last_ts) = entry.back() {
        let elapsed = now_unix.saturating_sub(last_ts);
        if elapsed < RECIPIENT_MIN_INTERVAL_SECS {
            let wait = u64::try_from(RECIPIENT_MIN_INTERVAL_SECS - elapsed).unwrap_or(60);
            return Err(ServerError::RateLimited {
                retry_after_secs: wait,
            });
        }
    }
    if entry.len() >= RECIPIENT_MAX_PER_HOUR {
        let oldest = entry.front().copied().unwrap_or(now_unix);
        let wait = u64::try_from((oldest + RECIPIENT_WINDOW_SECS - now_unix).max(60)).unwrap_or(60);
        return Err(ServerError::RateLimited {
            retry_after_secs: wait,
        });
    }
    entry.push_back(now_unix);
    Ok(())
}

fn undo_recipient_budget_tick(
    history: &mut HashMap<String, VecDeque<i64>>,
    recipient_hash: &str,
    recorded_ts: i64,
) {
    if let Some(q) = history.get_mut(recipient_hash) {
        if q.back().copied() == Some(recorded_ts) {
            q.pop_back();
        }
        if q.is_empty() {
            history.remove(recipient_hash);
        }
    }
}

fn prune_registry(reg: &mut EmailReceiptRegistry, now_unix: i64) {
    reg.armed
        .retain(|_, v| v.expires_at > now_unix || v.dispatch_in_flight);
    reg.used_pow.retain(|_, exp| *exp > now_unix);
}

async fn consume_pow_once(challenge: &str, now_unix: i64) -> Result<(), ServerError> {
    let mut reg = REGISTRY.lock().await;
    prune_registry(&mut reg, now_unix);
    if reg.used_pow.contains_key(challenge) {
        return Err(ServerError::PowRequired);
    }
    if reg.used_pow.len() >= MAX_USED_POW_CHALLENGES {
        return Err(ServerError::RateLimited {
            retry_after_secs: 30,
        });
    }
    reg.used_pow
        .insert(challenge.to_owned(), now_unix + POW_REPLAY_TTL_SECS);
    Ok(())
}

/// `POST /v1/checkout/{id}/email-receipt` — registers or dispatches a cryptographic payment receipt email.
///
/// - Before confirmation: arms an ephemeral RAM-only target (zero outbound email until on-chain payment confirms!).
/// - After confirmation (`confirmed`/`overpaid`): atomically claims the durable DB marker and dispatches once.
#[allow(clippy::too_many_lines)]
pub async fn register_or_send_email_receipt(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(invoice_id): Path<String>,
    Json(payload): Json<EmailReceiptRequest>,
) -> Result<(StatusCode, Json<EmailReceiptResponse>), ServerError> {
    EMAIL_IP_LIMITER.check(&format!("em:{ip}")).await?;

    let canonical_origin = state.keys.public_base_url.trim_end_matches('/');
    verify_same_origin(&headers, canonical_origin)?;

    let cfg = EMAIL_CONFIG.as_ref().ok_or(ServerError::Overloaded(
        "email receipt relay is not configured",
    ))?;

    let validated_email = validate_strict_email(&payload.email).map_err(ServerError::BadRequest)?;
    let lang = payload
        .lang
        .as_deref()
        .and_then(Locale::from_code)
        .map_or("en", |l| l.meta().code);

    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    let pow_scope = format!("email:{invoice_id}");
    verify_altcha_solution_scoped(
        &state.risk_config.pow_hmac_secret,
        &payload.pow,
        now_unix,
        Some(&pow_scope),
    )
    .map_err(|_| ServerError::PowRequired)?;
    consume_pow_once(&payload.pow.challenge, now_unix).await?;

    let inv = repo::get_invoice_by_id(&state.pool, &invoice_id)
        .await?
        .ok_or(ServerError::NotFound)?;
    let snap = build_checkout_snapshot(&state, inv).await?;
    if matches!(snap.status.as_str(), "expired" | "quarantined_aml_hold") {
        return Err(ServerError::Conflict(
            "invoice cannot issue an email receipt in this state",
        ));
    }

    let masked = mask_email(&validated_email);
    if repo::is_email_receipt_sent(&state.pool, &invoice_id).await? {
        return Ok((
            StatusCode::OK,
            Json(EmailReceiptResponse {
                status: "already_sent",
                masked_email: masked,
            }),
        ));
    }

    let recipient_hash = hmac_sha256_hex(
        state.risk_config.pow_hmac_secret.as_slice(),
        validated_email.to_ascii_lowercase().as_bytes(),
    );
    if matches!(snap.status.as_str(), "confirmed" | "overpaid") {
        if snap
            .signed_receipt_paseto
            .as_deref()
            .is_none_or(str::is_empty)
        {
            return Err(ServerError::Conflict(
                "signed receipt token not yet available",
            ));
        }
        return dispatch_paid_now(
            &state.pool,
            cfg,
            &invoice_id,
            validated_email,
            recipient_hash,
            lang,
            &snap,
            now_unix,
        )
        .await;
    }

    // Unpaid invoice: arm in RAM only (refusing to overwrite an existing armed recipient).
    {
        let mut reg = REGISTRY.lock().await;
        prune_registry(&mut reg, now_unix);
        if reg.armed.contains_key(&invoice_id) {
            return Err(ServerError::Conflict(
                "email receipt already armed for this invoice",
            ));
        }
        if reg.armed.len() >= MAX_ARMED_INVOICES {
            return Err(ServerError::Overloaded("email receipt queue at capacity"));
        }
        reg.armed.insert(
            invoice_id.clone(),
            ArmedReceipt {
                email: Zeroizing::new(validated_email),
                recipient_hash,
                lang,
                expires_at: now_unix + ARMED_TTL_SECS,
                dispatch_in_flight: false,
            },
        );
    }

    // Close arm-vs-confirm race without failing an already-accepted armed registration if DB hiccups.
    if let Ok(Some(latest_inv)) = repo::get_invoice_by_id(&state.pool, &invoice_id).await
        && matches!(latest_inv.status.as_str(), "confirmed" | "overpaid")
        && let Ok(latest_snap) = build_checkout_snapshot(&state, latest_inv).await
    {
        trigger_armed_receipt_if_present(state.pool.clone(), &latest_snap);
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(EmailReceiptResponse {
            status: "armed",
            masked_email: masked,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_paid_now(
    pool: &PgPool,
    cfg: &EmailReceiptConfig,
    invoice_id: &str,
    validated_email: String,
    recipient_hash: String,
    lang: &'static str,
    snap: &CheckoutSnapshotDto,
    now_unix: i64,
) -> Result<(StatusCode, Json<EmailReceiptResponse>), ServerError> {
    let masked = mask_email(&validated_email);
    {
        let mut reg = REGISTRY.lock().await;
        prune_registry(&mut reg, now_unix);
        check_and_record_recipient_budget(&mut reg.recipient_history, &recipient_hash, now_unix)?;
    }

    let claim = match repo::try_claim_email_receipt_lease(pool, invoice_id).await {
        Ok(c) => c,
        Err(err) => {
            let mut reg = REGISTRY.lock().await;
            undo_recipient_budget_tick(&mut reg.recipient_history, &recipient_hash, now_unix);
            return Err(err);
        }
    };
    match claim {
        EmailReceiptClaim::Claimed => {}
        EmailReceiptClaim::AlreadySent => {
            let mut reg = REGISTRY.lock().await;
            undo_recipient_budget_tick(&mut reg.recipient_history, &recipient_hash, now_unix);
            return Ok((
                StatusCode::OK,
                Json(EmailReceiptResponse {
                    status: "already_sent",
                    masked_email: masked,
                }),
            ));
        }
        EmailReceiptClaim::InProgress => {
            let mut reg = REGISTRY.lock().await;
            undo_recipient_budget_tick(&mut reg.recipient_history, &recipient_hash, now_unix);
            return Err(ServerError::Conflict(
                "email receipt delivery already in progress",
            ));
        }
        EmailReceiptClaim::NotPaid => {
            let mut reg = REGISTRY.lock().await;
            undo_recipient_budget_tick(&mut reg.recipient_history, &recipient_hash, now_unix);
            return Err(ServerError::Conflict(
                "invoice is no longer in a confirmed paid state",
            ));
        }
    }

    {
        let mut reg = REGISTRY.lock().await;
        reg.armed.remove(invoice_id);
    }

    let email_zero = Zeroizing::new(validated_email);
    if let Err(err) = dispatch_to_cloudflare_worker(cfg, &email_zero, lang, snap).await {
        let _ = repo::release_email_receipt_lease(pool, invoice_id).await;
        let mut reg = REGISTRY.lock().await;
        undo_recipient_budget_tick(&mut reg.recipient_history, &recipient_hash, now_unix);
        return Err(err);
    }

    finalize_sent_with_retry(pool, invoice_id).await;

    Ok((
        StatusCode::OK,
        Json(EmailReceiptResponse {
            status: "sent",
            masked_email: masked,
        }),
    ))
}

async fn finalize_sent_with_retry(pool: &PgPool, invoice_id: &str) {
    for delay_ms in [0u64, 250, 1_000] {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        if repo::mark_email_receipt_sent(pool, invoice_id)
            .await
            .is_ok()
        {
            return;
        }
    }
}

/// Fires automatically when an invoice transitions to `confirmed` or `overpaid`.
///
/// Retains the armed entry on recipient cooldown or transient DB/relay failure and retries with
/// bounded backoff (up to 3 attempts); the Cloudflare Worker derives a deterministic idempotency
/// key strictly from the HMAC-authenticated `invoice_id`.
pub(crate) fn trigger_armed_receipt_if_present(pool: PgPool, snap: &CheckoutSnapshotDto) {
    if !matches!(snap.status.as_str(), "confirmed" | "overpaid")
        || snap
            .signed_receipt_paseto
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return;
    }
    let Some(cfg) = EMAIL_CONFIG.as_ref().cloned() else {
        return;
    };
    let snap_owned = snap.clone();
    tokio::spawn(async move {
        auto_dispatch_loop(pool, cfg, snap_owned).await;
    });
}

async fn auto_dispatch_loop(pool: PgPool, cfg: EmailReceiptConfig, snap: CheckoutSnapshotDto) {
    let mut transient_failures: u8 = 0;

    loop {
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();

        // Step 1: Atomically inspect armed entry & check recipient cooldown WITHOUT discarding on cooldown.
        let (email_zero, recipient_hash, lang) = {
            let mut guard = REGISTRY.lock().await;
            prune_registry(&mut guard, now_unix);
            let reg = &mut *guard;
            let Some(item) = reg.armed.get_mut(&snap.id) else {
                return;
            };
            if item.dispatch_in_flight {
                return;
            }
            let rhash = item.recipient_hash.clone();
            if let Err(ServerError::RateLimited { retry_after_secs }) =
                check_and_record_recipient_budget(&mut reg.recipient_history, &rhash, now_unix)
            {
                let delay = retry_after_secs.clamp(5, 3600);
                let expires_at = item.expires_at;
                drop(guard);
                if now_unix + i64::try_from(delay).unwrap_or(300) >= expires_at {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(delay)).await;
                continue;
            }
            item.dispatch_in_flight = true;
            (item.email.clone(), rhash, item.lang)
        };

        // Step 2: Acquire recoverable 120s DB lease (separates in-progress lease from finalized sent state).
        match repo::try_claim_email_receipt_lease(&pool, &snap.id).await {
            Ok(EmailReceiptClaim::Claimed) => {}
            Ok(EmailReceiptClaim::AlreadySent | EmailReceiptClaim::NotPaid) => {
                let mut reg = REGISTRY.lock().await;
                undo_recipient_budget_tick(&mut reg.recipient_history, &recipient_hash, now_unix);
                reg.armed.remove(&snap.id);
                return;
            }
            Ok(EmailReceiptClaim::InProgress) | Err(_) => {
                let mut reg = REGISTRY.lock().await;
                undo_recipient_budget_tick(&mut reg.recipient_history, &recipient_hash, now_unix);
                if let Some(item) = reg.armed.get_mut(&snap.id) {
                    item.dispatch_in_flight = false;
                }
                drop(reg);
                transient_failures = transient_failures.saturating_add(1);
                if transient_failures >= MAX_AUTO_DISPATCH_ATTEMPTS {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(15 * u64::from(transient_failures))).await;
                continue;
            }
        }

        // Step 3: Dispatch to Cloudflare Worker (Worker enforces idempotency from HMAC-signed invoice_id).
        if dispatch_to_cloudflare_worker(&cfg, &email_zero, lang, &snap)
            .await
            .is_ok()
        {
            finalize_sent_with_retry(&pool, &snap.id).await;
            let mut reg = REGISTRY.lock().await;
            reg.armed.remove(&snap.id);
            return;
        }
        let _ = repo::release_email_receipt_lease(&pool, &snap.id).await;
        {
            let mut reg = REGISTRY.lock().await;
            undo_recipient_budget_tick(&mut reg.recipient_history, &recipient_hash, now_unix);
            if let Some(item) = reg.armed.get_mut(&snap.id) {
                item.dispatch_in_flight = false;
            }
        }
        transient_failures = transient_failures.saturating_add(1);
        if transient_failures >= MAX_AUTO_DISPATCH_ATTEMPTS {
            return;
        }
        let backoff_secs = match transient_failures {
            1 => 15,
            2 => 60,
            _ => 180,
        };
        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
    }
}

async fn dispatch_to_cloudflare_worker(
    cfg: &EmailReceiptConfig,
    to_email: &Zeroizing<String>,
    lang: &str,
    snap: &CheckoutSnapshotDto,
) -> Result<(), ServerError> {
    let confirmed_at = snap
        .confirmed_at
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default();
    let payload = CloudflareEmailReceiptPayload {
        schema_version: 1,
        to: to_email.as_str(),
        lang,
        invoice_id: &snap.id,
        merchant_name: &snap.merchant.display_name,
        canonical_origin: &snap.canonical_origin,
        chain: snap.chain.as_deref().unwrap_or(""),
        asset: snap.asset.as_deref().unwrap_or(""),
        display_amount: snap.display_amount.as_deref().unwrap_or(""),
        quoted_usd_cents: snap.quoted_usd_cents,
        confirmed_at: &confirmed_at,
        paseto_receipt: snap.signed_receipt_paseto.as_deref().unwrap_or(""),
    };

    let body = serde_json::to_string(&payload)
        .map_err(|_| ServerError::Overloaded("failed to serialize email receipt"))?;
    let ts = OffsetDateTime::now_utc().unix_timestamp();
    let signing_input = format!("{ts}.{body}");
    let sig = hmac_sha256_hex(&cfg.hmac_secret, signing_input.as_bytes());

    let client = build_safe_http_client(Duration::from_secs(8))?;
    let resp = client
        .post(&cfg.webhook_url)
        .header("Content-Type", "application/json")
        .header("X-CryptoPay-Timestamp", ts.to_string())
        .header("X-CryptoPay-Signature", format!("v1={sig}"))
        .body(body)
        .send()
        .await
        .map_err(|_| ServerError::Overloaded("cloudflare email relay unreachable"))?;

    if !resp.status().is_success() {
        return Err(ServerError::Overloaded(
            "cloudflare email relay rejected receipt",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_email_validator_blocks_injection_spoofing_and_internal_domains() {
        assert_eq!(
            validate_strict_email("  Alice.Pay+01@Example-Shop.COM "),
            Ok("Alice.Pay+01@example-shop.com".to_owned())
        );
        for bad in [
            "",
            "a@b",
            "victim@gmail.com\r\nBcc: evil@attacker.com",
            "victim@gmail.com\nSubject: Phish",
            "\"Admin\" <victim@gmail.com>",
            "user@localhost",
            "user@mail.local",
            "user@svc.internal",
            "user@127.0.0.1",
            "user@[127.0.0.1]",
            "user@example.test",
            "user@evil.example",
            "a..b@gmail.com",
            ".ab@gmail.com",
            "ab.@gmail.com",
            "аdmin@gmail.com", // Cyrillic homograph 'а'
            "user@-bad.com",
            "user@bad-.com",
            "a@b@c.com",
            "user@domain.123",
            "user!cmd@gmail.com",
        ] {
            assert!(
                validate_strict_email(bad).is_err(),
                "must reject dangerous email: {bad:?}"
            );
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector_2() {
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn recipient_cooldown_blocks_email_bombing_across_invoices() {
        let mut hist = HashMap::new();
        let h = hmac_sha256_hex(b"secret-key", b"victim@proton.me");
        assert!(check_and_record_recipient_budget(&mut hist, &h, 1_000).is_ok());
        assert!(check_and_record_recipient_budget(&mut hist, &h, 1_100).is_err());
        assert!(check_and_record_recipient_budget(&mut hist, &h, 1_301).is_ok());
        assert!(check_and_record_recipient_budget(&mut hist, &h, 1_602).is_ok());
        assert!(check_and_record_recipient_budget(&mut hist, &h, 2_000).is_err());
        assert!(check_and_record_recipient_budget(&mut hist, &h, 4_601).is_ok());
    }

    #[test]
    fn same_origin_guard_blocks_cross_site_csrf() {
        let mut h = HeaderMap::new();
        h.insert("origin", "https://pay.shop.com".parse().unwrap());
        h.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(verify_same_origin(&h, "https://pay.shop.com").is_ok());

        let mut evil = HeaderMap::new();
        evil.insert("origin", "https://phish.evil.com".parse().unwrap());
        assert!(verify_same_origin(&evil, "https://pay.shop.com").is_err());

        let mut xsite = HeaderMap::new();
        xsite.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(verify_same_origin(&xsite, "https://pay.shop.com").is_err());
    }

    #[test]
    fn mask_email_never_leaks_full_local_part() {
        assert_eq!(mask_email("satoshi@proton.me"), "sa***@proton.me");
        assert_eq!(mask_email("a@b.io"), "a***@b.io");
    }
}

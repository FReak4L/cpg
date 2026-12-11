use std::time::Duration as StdDuration;

use arc_swap::ArcSwap;
use cryptopay_crypto::{generate_opaque_id, sign_bridge_request};
use cryptopay_risk::{ThreatBloom, extract_ascii_domain};
use ed25519_dalek::SigningKey;
use sqlx::{PgPool, Row};
use time::{Duration, OffsetDateTime};

use crate::error::ServerError;
use crate::repo;

/// Maximum webhook delivery retry attempts over 24h before transitioning to `dead_letter`.
pub const MAX_WEBHOOK_ATTEMPTS: i32 = 8;
const WEBHOOK_HTTP_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// Claims up to `batch_limit` due rows from `webhook_outbox` (`FOR UPDATE SKIP LOCKED`),
/// verifies the target host is not in `threat_domains` (when `bloom` is supplied), signs each
/// payload with Ed25519, delivers with a bounded `10s` timeout, and records sanitized status!
pub async fn process_due_webhooks(
    pool: &PgPool,
    client: &reqwest::Client,
    server_ed25519_seed: &[u8; 32],
    batch_limit: i64,
) -> Result<usize, ServerError> {
    process_due_webhooks_guarded(pool, client, server_ed25519_seed, batch_limit, None).await
}

/// Guarded webhook delivery worker checking `ThreatBloom` + PG16 `threat_domains` before egress.
pub async fn process_due_webhooks_guarded(
    pool: &PgPool,
    client: &reqwest::Client,
    server_ed25519_seed: &[u8; 32],
    batch_limit: i64,
    threat_bloom: Option<&ArcSwap<ThreatBloom>>,
) -> Result<usize, ServerError> {
    let rows = sqlx::query(
        r"
        UPDATE webhook_outbox
        SET next_attempt_at = NOW() + INTERVAL '60 seconds'
        WHERE id IN (
            SELECT id
            FROM webhook_outbox
            WHERE status = 'pending' AND next_attempt_at <= NOW()
            ORDER BY next_attempt_at ASC
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        )
        RETURNING id, target_url, payload_json::text AS payload_text, attempts
        ",
    )
    .bind(batch_limit)
    .fetch_all(pool)
    .await?;

    let signing_key = SigningKey::from_bytes(server_ed25519_seed);
    let mut delivered_count = 0_usize;

    for row in rows {
        let id: i64 = row.get("id");
        let target_url: String = row.get("target_url");
        let payload_text: String = row.get("payload_text");
        let attempts: i32 = row.get("attempts");

        // Anti-Phishing Egress Guard: NEVER send signed webhooks to a blacklisted phishing/drainer domain!
        if let Ok(dom) = extract_ascii_domain(&target_url) {
            let bloom_hit = threat_bloom.is_none_or(|b| {
                let guard = b.load();
                guard.inserted_count() == 0
                    || guard.is_overflowed()
                    || guard.might_contain_domain(&dom)
            });
            if bloom_hit && repo::is_threat_domain(pool, &dom).await? {
                mark_dead_letter(pool, id, attempts + 1, "blocked: threat_domain").await?;
                continue;
            }
        } else {
            mark_dead_letter(pool, id, attempts + 1, "blocked: unsafe_or_homograph_url").await?;
            continue;
        }

        let parsed_path = url::Url::parse(&target_url)
            .map_or_else(|_| "/webhook".to_owned(), |u| u.path().to_owned());
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let nonce_raw = generate_opaque_id("whk")?;
        let nonce_hex = hex::encode(nonce_raw.as_bytes());
        let hdrs = sign_bridge_request(
            &signing_key,
            "POST",
            &parsed_path,
            payload_text.as_bytes(),
            now_unix,
            &nonce_hex,
        );

        let send_res = client
            .post(&target_url)
            .timeout(WEBHOOK_HTTP_TIMEOUT)
            .header("Content-Type", "application/json")
            .header("X-CryptoPay-Timestamp", hdrs.timestamp_unix.to_string())
            .header("X-CryptoPay-Nonce", &hdrs.nonce_hex)
            .header("X-CryptoPay-Signature", &hdrs.signature_hex)
            .body(payload_text)
            .send()
            .await;

        match send_res {
            Ok(resp) if resp.status().is_success() => {
                let code = i32::from(resp.status().as_u16());
                sqlx::query(
                    "UPDATE webhook_outbox SET status = 'delivered', attempts = attempts + 1, last_http_status = $2, delivered_at = NOW() WHERE id = $1",
                )
                .bind(id)
                .bind(code)
                .execute(pool)
                .await?;
                delivered_count += 1;
            }
            Ok(resp) => {
                let code = i32::from(resp.status().as_u16());
                schedule_retry(pool, id, attempts + 1, Some(code), &format!("HTTP {code}")).await?;
            }
            Err(e) => {
                let safe_err = if e.is_timeout() {
                    "timeout"
                } else {
                    "transport_or_ssrf_blocked"
                };
                schedule_retry(pool, id, attempts + 1, None, safe_err).await?;
            }
        }
    }
    Ok(delivered_count)
}

async fn mark_dead_letter(
    pool: &PgPool,
    id: i64,
    attempts: i32,
    reason: &str,
) -> Result<(), ServerError> {
    sqlx::query(
        "UPDATE webhook_outbox SET status = 'dead_letter', attempts = $2, last_error = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(attempts)
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(())
}

async fn schedule_retry(
    pool: &PgPool,
    id: i64,
    next_attempt_num: i32,
    http_status: Option<i32>,
    err_msg: &str,
) -> Result<(), ServerError> {
    let truncated: String = err_msg.chars().take(240).collect();
    if next_attempt_num >= MAX_WEBHOOK_ATTEMPTS {
        sqlx::query(
            "UPDATE webhook_outbox SET status = 'dead_letter', attempts = $2, last_http_status = $3, last_error = $4 WHERE id = $1",
        )
        .bind(id)
        .bind(next_attempt_num)
        .bind(http_status)
        .bind(&truncated)
        .execute(pool)
        .await?;
    } else {
        // Exponential backoff: 30s, 60s, 120s, 240s, 480s, 960s, 1920s
        let shift = u32::try_from(next_attempt_num.saturating_sub(1).max(0))
            .unwrap_or(0)
            .min(6);
        let delay_secs = 30_i64.saturating_mul(1_i64 << shift);
        let next_at = OffsetDateTime::now_utc() + Duration::seconds(delay_secs);
        sqlx::query(
            "UPDATE webhook_outbox SET attempts = $2, next_attempt_at = $3, last_http_status = $4, last_error = $5 WHERE id = $1",
        )
        .bind(id)
        .bind(next_attempt_num)
        .bind(next_at)
        .bind(http_status)
        .bind(&truncated)
        .execute(pool)
        .await?;
    }
    Ok(())
}

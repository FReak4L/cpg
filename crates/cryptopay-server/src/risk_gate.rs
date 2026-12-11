//! Unified v5.4 Clean-Funds AML Risk Gate, Signed Anti-Phishing Checkout Envelope,
//! Signed Clean-Sweep Manifest, and Keyed Client-IP Hashing.

use std::net::IpAddr;

use cryptopay_risk::{
    BehavioralRiskSignals, OnChainRiskSignals, RiskVerdict, evaluate_risk, normalize_ip,
    query_commercial_kyt, query_goplus_address_security, screen_sender_onchain,
    should_invoke_commercial_kyt,
};
use cryptopay_types::{Asset, Chain};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::ServerError;
use crate::repo::{self, IncomingSettlement, InvoiceRow, SettlementOutcome};
use crate::state::AppState;

const CHECKOUT_DOMAIN: &[u8] = b"cryptopay:checkout:v1";
const CREATE_ATTEST_DOMAIN: &[u8] = b"cryptopay:create_attest:v1";
const SWEEP_MANIFEST_DOMAIN: &[u8] = b"cryptopay:sweep_manifest:v1";

/// Computes a keyed, non-reversible SHA-256 hash of a normalized client IP (zero raw PII in PG16,
/// while enabling exact Creator-vs-Payer Triangle-Scam IP mismatch detection!).
pub fn hash_client_ip(server_pubkey: &[u8; 32], ip: IpAddr) -> String {
    let norm = normalize_ip(&ip.to_string());
    let mut h = Sha256::new();
    h.update(b"cryptopay:ip_hash:v1:");
    h.update(server_pubkey);
    h.update(b":");
    h.update(norm.as_bytes());
    hex::encode(h.finalize())
}

/// Signs the canonical checkout payment parameters with the server's Ed25519 key so the browser
/// (and any auditing client) can verify the exact `(origin, invoice_id, deposit_address, chain, asset, expected_atomic)`.
pub fn sign_checkout_envelope(
    server_ed25519_seed: &[u8; 32],
    invoice_id: &str,
    canonical_origin: &str,
    deposit_address: &str,
    chain: &str,
    asset: &str,
    expected_atomic: &str,
) -> String {
    let digest = checkout_envelope_digest(
        invoice_id,
        canonical_origin,
        deposit_address,
        chain,
        asset,
        expected_atomic,
    );
    let sk = SigningKey::from_bytes(server_ed25519_seed);
    hex::encode(sk.sign(&digest).to_bytes())
}

/// Verifies a `checkout_sig_hex` produced by [`sign_checkout_envelope`].
#[allow(clippy::too_many_arguments)]
pub fn verify_checkout_envelope(
    server_ed25519_pubkey: &[u8; 32],
    invoice_id: &str,
    canonical_origin: &str,
    deposit_address: &str,
    chain: &str,
    asset: &str,
    expected_atomic: &str,
    sig_hex: &str,
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(server_ed25519_pubkey) else {
        return false;
    };
    let mut sig_bytes = [0_u8; 64];
    if hex::decode_to_slice(sig_hex.trim(), &mut sig_bytes).is_err() {
        return false;
    }
    let sig = Signature::from_bytes(&sig_bytes);
    let digest = checkout_envelope_digest(
        invoice_id,
        canonical_origin,
        deposit_address,
        chain,
        asset,
        expected_atomic,
    );
    vk.verify(&digest, &sig).is_ok()
}

fn checkout_envelope_digest(
    invoice_id: &str,
    canonical_origin: &str,
    deposit_address: &str,
    chain: &str,
    asset: &str,
    expected_atomic: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHECKOUT_DOMAIN);
    for field in [
        invoice_id,
        canonical_origin,
        deposit_address,
        chain,
        asset,
        expected_atomic,
    ] {
        let len_u32 = u32::try_from(field.len()).unwrap_or(u32::MAX);
        h.update(len_u32.to_be_bytes());
        h.update(field.as_bytes());
    }
    h.finalize().into()
}

/// Signs the canonical `POST /v1/invoices` bridge response so `Accsell.Api` can cryptographically
/// verify `(external_order_id, id, checkout_url, base_usd_cents, merchant_root_pubkey_hex)` BEFORE
/// storing `GatewayRedirectUrl` or redirecting any customer (blocks MITM/proxy invoice substitution!).
pub fn sign_create_attestation(
    server_ed25519_seed: &[u8; 32],
    external_order_id: &str,
    invoice_id: &str,
    checkout_url: &str,
    base_usd_cents: i64,
    merchant_root_pubkey_hex: &str,
) -> String {
    let cents_str = base_usd_cents.to_string();
    let mut h = Sha256::new();
    h.update(CREATE_ATTEST_DOMAIN);
    for field in [
        external_order_id,
        invoice_id,
        checkout_url,
        cents_str.as_str(),
        merchant_root_pubkey_hex,
    ] {
        let len_u32 = u32::try_from(field.len()).unwrap_or(u32::MAX);
        h.update(len_u32.to_be_bytes());
        h.update(field.as_bytes());
    }
    let digest: [u8; 32] = h.finalize().into();
    let sk = SigningKey::from_bytes(server_ed25519_seed);
    hex::encode(sk.sign(&digest).to_bytes())
}

/// Signs the canonical Clean-Sweep manifest JSON payload with the server's Ed25519 key
/// (verified offline by `cryptopay-offline-keygen verify-sweep-manifest` before sweeping to Clean Cold Vault!).
pub fn sign_sweep_manifest(
    server_ed25519_seed: &[u8; 32],
    canonical_payload_json: &[u8],
) -> String {
    let digest = sweep_manifest_digest(canonical_payload_json);
    let sk = SigningKey::from_bytes(server_ed25519_seed);
    hex::encode(sk.sign(&digest).to_bytes())
}

/// Verifies a signed Clean-Sweep manifest signature.
pub fn verify_sweep_manifest(
    server_ed25519_pubkey: &[u8; 32],
    canonical_payload_json: &[u8],
    sig_hex: &str,
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(server_ed25519_pubkey) else {
        return false;
    };
    let mut sig_bytes = [0_u8; 64];
    if hex::decode_to_slice(sig_hex.trim(), &mut sig_bytes).is_err() {
        return false;
    }
    let sig = Signature::from_bytes(&sig_bytes);
    let digest = sweep_manifest_digest(canonical_payload_json);
    vk.verify(&digest, &sig).is_ok()
}

fn sweep_manifest_digest(canonical_payload_json: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SWEEP_MANIFEST_DOMAIN);
    let len_u64 = u64::try_from(canonical_payload_json.len()).unwrap_or(u64::MAX);
    h.update(len_u64.to_be_bytes());
    h.update(canonical_payload_json);
    h.finalize().into()
}

/// Runs the complete multi-layer v5.4 Clean-Funds AML/KYT Risk Engine:
/// 1. `256 KiB` `ThreatBloom` -> PG16 `threat_addresses` confirmation
/// 2. PG16 `cex_allowlist` verified CEX hot-wallet check
/// 3. Zero-key live on-chain sanctions & freeze probers (`Chainalysis`, `USDT`, `USDC`, `TRON`, `TON`)
/// 4. Free `GoPlus` 20-flag security API (graceful degrade)
/// 5. Optional operator-configured commercial KYT (`AMLBot`/`MistTrack`, `$0` by default)
/// 6. Behavioral, IP-threat & Triangle-Scam creator-vs-payer IP mismatch signals
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn evaluate_deposit_risk(
    state: &AppState,
    inv: Option<&InvoiceRow>,
    chain: Chain,
    asset: Asset,
    sender_addr: Option<&str>,
    tx_hash: Option<&str>,
    payer_ip: Option<IpAddr>,
    received_atomic: Option<u128>,
) -> Result<(RiskVerdict, Vec<String>), ServerError> {
    let mut onchain = OnChainRiskSignals::default();
    let mut behavioral = BehavioralRiskSignals::default();
    let mut sources: Vec<String> = Vec::new();
    let chain_family = if chain.is_evm() {
        "evm"
    } else if chain == Chain::Tron {
        "tron"
    } else {
        "ton"
    };
    let usd_cents = inv.map_or(0_u64, |i| {
        u64::try_from(i.quoted_usd_cents.max(0)).unwrap_or(0)
    });

    if let Some(sender) = sender_addr.map(str::trim).filter(|s| !s.is_empty()) {
        // 1. Local 256 KiB Bloom + PG16 `threat_addresses` confirmation
        let bloom_hit = state
            .threat_bloom
            .load()
            .might_contain_address(chain_family, sender);
        if let Some((cat, src)) = if bloom_hit {
            repo::lookup_threat_address(&state.pool, chain_family, sender).await?
        } else {
            // Also verify directly if Bloom is still empty (e.g., fresh DB seeded directly in tests)
            if state.threat_bloom.load().inserted_count() == 0 {
                repo::lookup_threat_address(&state.pool, chain_family, sender).await?
            } else {
                None
            }
        } {
            sources.push(format!("local_threat:{src}:{cat}"));
            match cat.as_str() {
                "ofac" => onchain.sanctioned = true,
                "frozen" => onchain.stablecoin_frozen = true,
                _ => onchain.local_threat_hit = true,
            }
        }

        // 2. Verified CEX hot-wallet allowlist
        if repo::is_verified_cex_address(&state.pool, chain_family, sender).await? {
            onchain.verified_cex_sender = true;
            sources.push("cex_allowlist".to_owned());
        }

        // 3. Live zero-key on-chain Chainalysis / USDT / USDC / TRON / TON probers
        if state.risk_config.enable_live_onchain_screening {
            let res =
                screen_sender_onchain(&state.http_client, &state.rpc_pools, chain, asset, sender)
                    .await;
            sources.extend(res.checked_sources.clone());
            if res.is_sanctioned {
                onchain.sanctioned = true;
            }
            if res.is_token_frozen {
                onchain.stablecoin_frozen = true;
            }
            if res.is_ton_scam {
                onchain.ton_scam_flag = true;
            }
            if let Some(nonce) = res.sender_tx_count
                && nonce <= 3
                && usd_cents >= 15_000
            {
                onchain.fresh_bridge_funded_high_value = true;
            }
            if res.all_critical_checks_failed() && state.risk_config.fail_closed_on_screening_outage
            {
                onchain.onchain_screening_degraded = true;
            }
        }

        // 4. Free GoPlus 20-flag API (graceful degrade on timeout/429)
        if let Some(ref gp_base) = state.risk_config.goplus_base_url
            && let Ok(gp) =
                query_goplus_address_security(&state.http_client, gp_base, chain, sender).await
        {
            sources.push("goplus_address_security".to_owned());
            onchain.goplus_severe_flags = gp.severe_count;
            onchain.goplus_medium_flags = gp.medium_count;
        }

        // 5. Optional Commercial KYT Plugin (ONLY when enabled + above floor + not allowlisted CEX).
        //    Fails CLOSED into degraded quarantine if enabled KYT errors/times out!
        if should_invoke_commercial_kyt(
            &state.risk_config.kyt_policy,
            usd_cents,
            onchain.verified_cex_sender,
        ) && let Some(ref creds) = *state.kyt_credentials.read().await
        {
            match query_commercial_kyt(&state.http_client, creds, chain, sender, tx_hash).await {
                Ok(rep) => {
                    sources.push(format!("commercial_kyt:{}", rep.provider));
                    onchain.commercial_kyt_score = Some(rep.risk_score_0_100);
                }
                Err(_) if state.risk_config.fail_closed_on_screening_outage => {
                    sources.push(format!(
                        "commercial_kyt_unavailable:{}",
                        creds.kind.as_str()
                    ));
                    onchain.onchain_screening_degraded = true;
                }
                Err(_) => {}
            }
        }
    }

    // 6. Behavioral, Network & Anti-Triangle-Scam signals
    if let Some(ip) = payer_ip {
        let ip_str = ip.to_string();
        let (bad_ip, tor_ip) = repo::lookup_threat_ip(&state.pool, &ip_str).await?;
        behavioral.ip_malicious_list = bad_ip;
        behavioral.ip_tor_or_proxy = tor_ip;

        let payer_hash = hash_client_ip(&state.keys.server_ed25519_pubkey, ip);
        if let Some(invoice) = inv
            && let Some(ref creator_hash) = invoice.creator_ip_hash
            && creator_hash != &payer_hash
        {
            behavioral.creator_payer_ip_mismatch = true;
        }
        behavioral.rapid_abandoned_invoices =
            repo::count_recent_unpaid_by_ip(&state.pool, &payer_hash).await?;
    }

    if let (Some(invoice), Some(rec)) = (inv, received_atomic)
        && let Some(exp) = invoice
            .expected_atomic
            .as_deref()
            .and_then(|s| s.parse::<u128>().ok())
        && exp > 0
        && rec.saturating_mul(100) > exp.saturating_mul(120)
    {
        behavioral.overpay_gt_120_pct = true;
    }

    let verdict = evaluate_risk(&onchain, &behavioral);
    Ok((verdict, sources))
}

/// Unbypassable shared Post-Deposit AML Gate + Atomic Settlement pipeline
/// used identically by BOTH `POST /v1/checkout/{id}/txid` AND background `watcher.rs`!
pub async fn screen_and_settle_transfer(
    state: &AppState,
    inv: &InvoiceRow,
    transfer: &IncomingSettlement,
    payer_ip: Option<IpAddr>,
) -> Result<SettlementOutcome, ServerError> {
    let (verdict, sources) = evaluate_deposit_risk(
        state,
        Some(inv),
        transfer.chain,
        transfer.asset,
        transfer.from_address.as_deref(),
        Some(&transfer.tx_hash),
        payer_ip,
        Some(transfer.amount_atomic.raw()),
    )
    .await?;

    let now_unix =
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    let current_oracle_price = state
        .oracle
        .get_fresh_price(transfer.asset, now_unix, 3600)
        .ok();

    repo::settle_transfer_with_risk_tx(
        &state.pool,
        &state.keys,
        &inv.id,
        transfer,
        &verdict,
        &sources,
        current_oracle_price,
    )
    .await
}

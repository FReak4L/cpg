//! Live PostgreSQL 16 Adversarial Airlock Zero-Taint & Concurrency Stress Suite.
//!
//! Skips gracefully when `DATABASE_URL` is unset. Run live against PostgreSQL 16:
//! `DATABASE_URL=postgres://... cargo test -p cryptopay-server --test airlock_stress_e2e -- --nocapture`

#![allow(clippy::too_many_lines)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::{Json, Router, routing::post};
use cryptopay_chains::{
    ChainRpcPool, FeeStore, OracleQuote, OracleSnapshot, OracleStore, ProviderEndpoint,
};
use cryptopay_crypto::{
    Argon2Gate, NonceReplayCache, SplitMasterKek, generate_random_secret_hex, sign_wallet_manifest,
};
use cryptopay_risk::{RiskBand, RiskVerdict, ThreatBloom};
use cryptopay_server::auto_sweep::{
    AutoSweepConfig, EnqueueSweepOutcome, PreSweepGateDecision, claim_next_runnable_sweep_job,
    enqueue_clean_sweep_job, enqueue_eligible_clean_invoices_once, release_manual_review_sweep_job,
    run_secondary_kyt_presweep_gate, run_secondary_kyt_presweep_gate_with_config,
};
use cryptopay_server::guards::{
    GcraRateLimiter, NegativeTxidCache, SseConnectionTracker, TxidSingleflight,
};
use cryptopay_server::repo::{self, CreateInvoiceParams, IncomingSettlement, QuotedNetworkFee};
use cryptopay_server::{AppState, RiskRuntimeConfig, RuntimeKeys, ServerError, WalletRegistry};
use cryptopay_types::{Asset, AtomicAmount, Chain, PaymentRail, TonAddress, UsdCents};
use ed25519_dalek::SigningKey;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use tokio::sync::{Barrier, Mutex, RwLock, broadcast};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

const COLD_VAULT_EVM: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const COLD_VAULT_TRON: &str = "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH";
// Official BIP-32 public watch-only xpub test vector (non-secret!)
const AIRLOCK_EVM_XPUB: &str = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
const BASE_USDC_CONTRACT: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SANCTIONED_SENDER: &str = "0x0330070FD38Ec3bB94F58FA55D40368271E9e54A";
const CLEAN_SENDER: &str = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
const OTHER_EVM_ADDR: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const CANONICAL_BLOCK_HASH: &str =
    "0x1111111111111111111111111111111111111111111111111111111111111111";

fn suite_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn rand_32() -> [u8; 32] {
    let mut b = [0_u8; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

fn rand_tx_hash() -> String {
    format!("0x{}", hex::encode(rand_32()))
}

async fn connect_db_or_skip() -> Option<PgPool> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("skipping airlock_stress_e2e test: DATABASE_URL is unset");
        return None;
    };
    let trimmed = url.trim();
    if trimmed.is_empty() {
        eprintln!("skipping airlock_stress_e2e test: DATABASE_URL is empty");
        return None;
    }
    let pool = PgPoolOptions::new()
        .max_connections(56)
        .acquire_timeout(Duration::from_secs(30))
        .connect(trimmed)
        .await
        .expect("failed to connect to PostgreSQL 16 DATABASE_URL");
    repo::ensure_schema(&pool)
        .await
        .expect("ensure_schema (0001..0007) failed");
    Some(pool)
}

async fn build_stress_state(pool: PgPool) -> Arc<AppState> {
    let root_signing_key = SigningKey::from_bytes(&rand_32());
    let root_verifying_bytes = root_signing_key.verifying_key().to_bytes();
    let bridge_signing_key = SigningKey::from_bytes(&rand_32());
    let bridge_verifying_bytes = bridge_signing_key.verifying_key().to_bytes();
    let server_seed = Zeroizing::new(rand_32());
    let server_pk = SigningKey::from_bytes(&server_seed)
        .verifying_key()
        .to_bytes();
    let x_pub = X25519PublicKey::from(&X25519StaticSecret::from(rand_32()));
    let ton_cold = TonAddress::new(0, [0x42_u8; 32]).to_non_bounceable_uq();
    let ton_air = TonAddress::new(0, [0x55_u8; 32]).to_non_bounceable_uq();

    let manifest = format!(
        r#"
version = 2
merchant_id = "accsell_airlock_stress"
metadata_x25519_pubkey_hex = "{}"

[active]
evm_addresses = ["{COLD_VAULT_EVM}"]
tron_addresses = ["{COLD_VAULT_TRON}"]
ton_addresses = ["{ton_cold}"]

[airlock]
evm_xpub = "{AIRLOCK_EVM_XPUB}"
ton_addresses = ["{ton_air}"]
"#,
        hex::encode(x_pub.as_bytes())
    );
    let sig = sign_wallet_manifest(&root_signing_key, manifest.as_bytes());
    let wallets =
        WalletRegistry::load_verified(&root_verifying_bytes, manifest.as_bytes(), &sig).unwrap();

    let now_u64 = u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    let mut quotes = HashMap::new();
    for (asset, price) in [
        (Asset::Usdt, 1_000_000_u128),
        (Asset::Usdc, 1_000_000_u128),
        (Asset::Eth, 3_400_000_000_u128),
    ] {
        quotes.insert(
            asset,
            OracleQuote {
                asset,
                price_usd_micros: price,
                updated_at_unix: now_u64,
                source: "stress_mock".to_owned(),
            },
        );
    }
    let oracle = OracleStore::new();
    oracle.update(OracleSnapshot {
        quotes,
        refreshed_at_unix: now_u64,
    });

    let split_kek = SplitMasterKek::combine(
        b"share_a_airlock_stress_2026!!",
        b"share_b_airlock_stress_2026!!",
    )
    .unwrap();
    let argon2_gate = Argon2Gate::new();
    let dummy_secret = generate_random_secret_hex().unwrap();
    let dummy_phc = argon2_gate.hash_password(&dummy_secret).await.unwrap();
    let mut risk_config =
        RiskRuntimeConfig::production_default(vec![], Zeroizing::new(rand_32()), dummy_phc);
    risk_config.enable_live_onchain_screening = false;
    risk_config.goplus_base_url = None;

    let (sse_tx, _) = broadcast::channel(64);
    Arc::new(AppState {
        pool,
        wallets: ArcSwap::from_pointee(wallets),
        oracle,
        fees: FeeStore::new(),
        threat_bloom: ArcSwap::from_pointee(ThreatBloom::new()),
        risk_config,
        kyt_credentials: RwLock::new(None),
        rpc_pools: HashMap::new(),
        breakers: RwLock::new(HashMap::new()),
        http_client: reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap(),
        keys: RuntimeKeys {
            merchant_root_ed25519_pubkey: root_verifying_bytes,
            bridge_ed25519_verifying_pubkey: bridge_verifying_bytes,
            server_ed25519_seed: server_seed,
            server_ed25519_pubkey: server_pk,
            split_kek,
            public_base_url: "http://127.0.0.1:0".to_owned(),
            webhook_target_url: None,
        },
        argon2_gate,
        public_limiter: GcraRateLimiter::new(10_000, 1_000),
        txid_limiter: GcraRateLimiter::new(10_000, 1_000),
        negative_txid_cache: NegativeTxidCache::new(),
        txid_singleflight: TxidSingleflight::new(),
        sse_tracker: Arc::new(SseConnectionTracker::new()),
        bridge_replay_cache: Mutex::new(NonceReplayCache::new()),
        admin_last_totp_step: Mutex::new(HashMap::new()),
        sse_tx,
    })
}

async fn create_hd_invoice(
    state: &AppState,
    chain: Chain,
    asset: Asset,
    usd_cents: u64,
    tag: &str,
) -> (String, String, u128, Option<i32>) {
    let wallets = state.wallets.load();
    let ext_id = format!("stress-{tag}-{}", hex::encode(&rand_32()[..8]));
    let (inv, _quote) = repo::create_invoice_tx(
        &state.pool,
        &wallets,
        CreateInvoiceParams {
            merchant_id: "accsell_airlock_stress".to_owned(),
            external_order_id: Some(ext_id),
            payment_link_id: None,
            base_usd_cents: UsdCents::new(usd_cents).expect("valid usd_cents"),
            initial_rail: Some((PaymentRail { chain, asset }, 1_000_000)),
            network_fee: QuotedNetworkFee::default(),
            return_url: None,
            order_context_title: None,
            order_context_image_url: None,
            masked_buyer_hint: None,
            creator_ip_hash: None,
        },
    )
    .await
    .expect("create_invoice_tx failed");

    assert_eq!(inv.airlock_mode, "hd_per_invoice");
    let addr = inv.deposit_address.expect("missing deposit_address");
    let expected: u128 = inv
        .expected_atomic
        .as_deref()
        .and_then(|s| s.parse().ok())
        .expect("missing expected_atomic");
    (inv.id, addr, expected, inv.hd_derivation_index)
}

fn make_transfer(
    chain: Chain,
    asset: Asset,
    from: &str,
    to: &str,
    amount_atomic: u128,
) -> IncomingSettlement {
    let (ton_lt, ton_msg_hash) = if chain == Chain::Ton {
        (Some(55_000_000_000_001_i64), Some(rand_tx_hash()))
    } else {
        (None, None)
    };
    let contract_address = if asset.is_stablecoin() {
        Some(
            cryptopay_types::asset::ALLOWED_RAILS
                .iter()
                .find(|r| r.rail.chain == chain && r.rail.asset == asset)
                .and_then(|r| r.contract)
                .map_or(BASE_USDC_CONTRACT, |c| c.address)
                .to_owned(),
        )
    } else {
        None
    };
    IncomingSettlement {
        chain,
        asset,
        tx_hash: rand_tx_hash(),
        log_index: 0,
        ton_lt,
        ton_msg_hash,
        block_number: 42_000_000,
        block_hash: CANONICAL_BLOCK_HASH.to_owned(),
        block_timestamp: OffsetDateTime::now_utc(),
        from_address: Some(from.to_owned()),
        to_address: to.to_owned(),
        contract_address,
        amount_atomic: AtomicAmount(amount_atomic),
        quorum_providers: vec!["stress_rpc_1".to_owned(), "stress_rpc_2".to_owned()],
    }
}

fn is_pg_deadlock(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        return db_err.code().as_deref() == Some("40P01");
    }
    err.to_string().contains("40P01") || err.to_string().contains("deadlock detected")
}

#[tokio::test]
async fn stress_01_for_share_blocks_concurrent_quarantine_vs_sweep_insert() {
    const PAIRS: usize = 24;
    let _guard = suite_lock().lock().await;
    let Some(pool) = connect_db_or_skip().await else {
        return;
    };
    let state = build_stress_state(pool.clone()).await;

    let mut fixtures = Vec::with_capacity(PAIRS);
    let clean_verdict = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };

    for i in 0..PAIRS {
        let (inv_id, addr, exp, hd_idx) =
            create_hd_invoice(&state, Chain::Base, Asset::Usdc, 5_000, &format!("s01-{i}")).await;
        let t = make_transfer(Chain::Base, Asset::Usdc, CLEAN_SENDER, &addr, exp);
        let out = repo::settle_transfer_with_risk_tx(
            &pool,
            &state.keys,
            &inv_id,
            &t,
            &clean_verdict,
            &[],
            None,
        )
        .await
        .expect("green settlement failed");
        assert_eq!(out.invoice.status, "confirmed");
        assert_eq!(out.invoice.airlock_status, "clean_ready_to_sweep");
        fixtures.push((inv_id, addr, exp, hd_idx));
    }

    let barrier = Arc::new(Barrier::new(PAIRS * 2));
    let mut handles = Vec::with_capacity(PAIRS * 2);

    for (inv_id, addr, exp, hd_idx) in &fixtures {
        let pool_q = pool.clone();
        let inv_q = inv_id.clone();
        let bar_q = barrier.clone();
        handles.push(tokio::spawn(async move {
            bar_q.wait().await;
            let res = sqlx::query(
                "UPDATE invoices \
                 SET status = 'quarantined_aml_hold', \
                     airlock_status = 'quarantined_burned', \
                     risk_score = 95, \
                     updated_at = NOW() \
                 WHERE id = $1",
            )
            .bind(&inv_q)
            .execute(&pool_q)
            .await;
            ("quarantine", inv_q, res.map(|_| ()))
        }));

        let pool_s = pool.clone();
        let inv_s = inv_id.clone();
        let addr_s = addr.clone();
        let exp_s = exp.to_string();
        let hd_s = *hd_idx;
        let bar_s = barrier.clone();
        handles.push(tokio::spawn(async move {
            bar_s.wait().await;
            let res = sqlx::query(
                "INSERT INTO sweep_jobs \
                    (invoice_id, chain, asset, source_address, destination_address, \
                     derivation_index, amount_atomic, gas_bps, status) \
                 VALUES ($1, 'base', 'USDC', $2, $3, $4, $5::numeric, 50, 'queued')",
            )
            .bind(&inv_s)
            .bind(&addr_s)
            .bind(COLD_VAULT_EVM)
            .bind(hd_s)
            .bind(&exp_s)
            .execute(&pool_s)
            .await;
            ("sweep_insert", inv_s, res.map(|_| ()))
        }));
    }

    for h in handles {
        let (role, inv_id, res) = h.await.expect("task panicked");
        match (role, res) {
            ("quarantine" | "sweep_insert", Ok(())) => {
                // Quarantine succeeded, or sweep_insert committed BEFORE quarantine UPDATE
                // (in which case trg_abort_sweep_jobs_on_invoice_hold disarms it to aborted_quarantine).
            }
            ("quarantine", Err(err)) => {
                assert!(
                    !is_pg_deadlock(&err),
                    "deadlock (40P01) on quarantine for {inv_id}: {err}"
                );
                panic!("quarantine UPDATE unexpectedly failed for {inv_id}: {err}");
            }
            ("sweep_insert", Err(err)) => {
                assert!(
                    !is_pg_deadlock(&err),
                    "deadlock (40P01) on sweep_jobs INSERT for {inv_id}: {err}"
                );
                assert!(
                    err.to_string().contains("zero-taint violation"),
                    "expected zero-taint trigger rejection for {inv_id}, got: {err}"
                );
            }
            _ => unreachable!(),
        }
    }

    // Strict post-race Zero-Taint invariant: ZERO quarantined invoices have an active sweep_jobs row!
    let ids: Vec<String> = fixtures.iter().map(|(id, _, _, _)| id.clone()).collect();
    let quarantined_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM invoices \
         WHERE id = ANY($1) \
           AND status = 'quarantined_aml_hold' \
           AND airlock_status = 'quarantined_burned'",
    )
    .bind(&ids)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(quarantined_count, i64::try_from(PAIRS).unwrap());

    let active_tainted_jobs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sweep_jobs \
         WHERE invoice_id = ANY($1) \
           AND status NOT IN ('aborted_quarantine', 'cancelled_reorg', 'failed')",
    )
    .bind(&ids)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        active_tainted_jobs, 0,
        "ZERO quarantined/burned invoices may EVER have an active sweep_jobs row!"
    );

    // Deterministic PG16 lock-wait proof (`FOR SHARE` blocks on `FOR NO KEY UPDATE`):
    // TX1 opens a transaction, executes `UPDATE invoices SET status = 'quarantined_aml_hold',
    // airlock_status = 'quarantined_burned'`, and signals TX2 via a channel; TX2 starts
    // `INSERT INTO sweep_jobs(..., status='queued')` and MUST remain blocked for >150ms until
    // TX1 commits, then IMMEDIATELY fail with the DB trigger error!
    let (det_inv_id, det_addr, det_exp, det_hd_idx) =
        create_hd_invoice(&state, Chain::Base, Asset::Usdc, 5_000, "s01-det-lock").await;
    let det_t = make_transfer(Chain::Base, Asset::Usdc, CLEAN_SENDER, &det_addr, det_exp);
    let det_out = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &det_inv_id,
        &det_t,
        &clean_verdict,
        &[],
        None,
    )
    .await
    .expect("deterministic lock fixture settlement failed");
    assert_eq!(det_out.invoice.status, "confirmed");
    assert_eq!(det_out.invoice.airlock_status, "clean_ready_to_sweep");

    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel::<()>();
    let (commit_tx, commit_rx) = tokio::sync::oneshot::channel::<()>();

    let pool_tx1 = pool.clone();
    let inv_tx1 = det_inv_id.clone();
    let tx1_handle = tokio::spawn(async move {
        let mut tx1 = pool_tx1.begin().await.expect("TX1 begin failed");
        sqlx::query(
            "UPDATE invoices \
             SET status = 'quarantined_aml_hold', \
                 airlock_status = 'quarantined_burned', \
                 risk_score = 95, \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(&inv_tx1)
        .execute(&mut *tx1)
        .await
        .expect("TX1 quarantine UPDATE failed");
        locked_tx.send(()).expect("TX1 failed to signal TX2");
        commit_rx.await.expect("TX1 commit signal dropped");
        tx1.commit().await.expect("TX1 commit failed");
    });

    locked_rx.await.expect("failed waiting for TX1 lock");

    let pool_tx2 = pool.clone();
    let inv_tx2 = det_inv_id.clone();
    let addr_tx2 = det_addr.clone();
    let exp_tx2 = det_exp.to_string();
    let mut tx2_handle = tokio::spawn(async move {
        sqlx::query(
            "INSERT INTO sweep_jobs \
                (invoice_id, chain, asset, source_address, destination_address, \
                 derivation_index, amount_atomic, gas_bps, status) \
             VALUES ($1, 'base', 'USDC', $2, $3, $4, $5::numeric, 50, 'queued')",
        )
        .bind(&inv_tx2)
        .bind(&addr_tx2)
        .bind(COLD_VAULT_EVM)
        .bind(det_hd_idx)
        .bind(&exp_tx2)
        .execute(&pool_tx2)
        .await
    });

    let early = tokio::time::timeout(Duration::from_millis(150), &mut tx2_handle).await;
    assert!(
        early.is_err(),
        "TX2 sweep_jobs INSERT MUST block on TX1 FOR NO KEY UPDATE (proving FOR SHARE lock wait), completed early: {early:?}"
    );

    commit_tx.send(()).expect("failed to signal TX1 commit");
    tx1_handle.await.expect("TX1 panicked");

    let tx2_res = tokio::time::timeout(Duration::from_secs(3), tx2_handle)
        .await
        .expect("TX2 did not complete promptly after TX1 commit")
        .expect("TX2 panicked");
    let tx2_err = tx2_res
        .expect_err("TX2 sweep_jobs INSERT MUST fail with DB trigger error after TX1 commit");
    assert!(
        !is_pg_deadlock(&tx2_err),
        "TX2 must fail with zero-taint trigger error, not deadlock: {tx2_err}"
    );
    assert!(
        tx2_err.to_string().contains("zero-taint violation"),
        "expected zero-taint trigger rejection for TX2, got: {tx2_err}"
    );
}

#[tokio::test]
async fn stress_02_second_green_transfer_cannot_launder_quarantined_invoice() {
    let _guard = suite_lock().lock().await;
    let Some(pool) = connect_db_or_skip().await else {
        return;
    };
    let state = build_stress_state(pool.clone()).await;

    let (inv_id, addr, exp, hd_idx) =
        create_hd_invoice(&state, Chain::Base, Asset::Usdc, 5_000, "s02-launder").await;

    // 1. Red/OFAC deposit quarantines and burns the Airlock invoice.
    let red_transfer = make_transfer(Chain::Base, Asset::Usdc, SANCTIONED_SENDER, &addr, exp);
    let red_verdict = RiskVerdict {
        score: 95,
        band: RiskBand::Red,
        hard_veto: true,
        reasons: vec!["ofac_sanctioned_sender".to_owned()],
    };
    let red_out = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &inv_id,
        &red_transfer,
        &red_verdict,
        &["ofac_local".to_owned()],
        None,
    )
    .await
    .expect("red quarantine settlement failed");
    assert_eq!(red_out.invoice.status, "quarantined_aml_hold");
    assert_eq!(red_out.invoice.airlock_status, "quarantined_burned");
    assert_eq!(red_out.invoice.risk_score, Some(95));

    // 2. Subsequent Green transfer attempts to launder the quarantined invoice back to confirmed/clean!
    let green_transfer = make_transfer(Chain::Base, Asset::Usdc, CLEAN_SENDER, &addr, exp);
    let green_verdict = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };
    let launder_res = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &inv_id,
        &green_transfer,
        &green_verdict,
        &[],
        None,
    )
    .await;
    assert!(
        matches!(launder_res, Err(ServerError::Conflict(_))),
        "second Green transfer MUST be rejected with Conflict on quarantined invoice, got: {launder_res:?}"
    );

    // 3. Invoice remains permanently quarantined_aml_hold + quarantined_burned with risk_score = 95!
    let reloaded = repo::get_invoice_by_id(&pool, &inv_id)
        .await
        .unwrap()
        .expect("invoice disappeared");
    assert_eq!(reloaded.status, "quarantined_aml_hold");
    assert_eq!(reloaded.airlock_status, "quarantined_burned");
    assert_eq!(reloaded.risk_score, Some(95));
    assert!(reloaded.signed_receipt_paseto.is_none());

    let treasury_credits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ledger_entries \
         WHERE invoice_id = $1 AND account = 'merchant_cold_treasury' AND direction = 'credit'",
    )
    .bind(&inv_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        treasury_credits, 0,
        "laundered Green transfer must NEVER credit merchant_cold_treasury"
    );

    // 4. Direct sweep_jobs INSERT is rejected by DB trigger.
    let sweep_err = sqlx::query(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, \
             derivation_index, amount_atomic, gas_bps, status) \
         VALUES ($1, 'base', 'USDC', $2, $3, $4, $5::numeric, 50, 'queued')",
    )
    .bind(&inv_id)
    .bind(&addr)
    .bind(COLD_VAULT_EVM)
    .bind(hd_idx)
    .bind(exp.to_string())
    .execute(&pool)
    .await
    .expect_err("sweep_jobs INSERT on quarantined invoice MUST fail");
    assert!(
        sweep_err.to_string().contains("zero-taint violation"),
        "expected zero-taint trigger rejection, got: {sweep_err}"
    );
}

#[tokio::test]
async fn stress_03_cross_rail_decimal_race_rejected() {
    let _guard = suite_lock().lock().await;
    let Some(pool) = connect_db_or_skip().await else {
        return;
    };
    let state = build_stress_state(pool.clone()).await;

    let (inv_id, addr, exp, _hd_idx) =
        create_hd_invoice(&state, Chain::Polygon, Asset::Usdc, 5_000, "s03-rail-race").await;
    let clean_verdict = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };

    // 1. Mismatched chain (Base instead of Polygon) -> Conflict!
    let wrong_chain = make_transfer(Chain::Base, Asset::Usdc, CLEAN_SENDER, &addr, exp);
    let err_chain = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &inv_id,
        &wrong_chain,
        &clean_verdict,
        &[],
        None,
    )
    .await;
    assert!(
        matches!(err_chain, Err(ServerError::Conflict(_))),
        "mismatched chain must return Conflict, got: {err_chain:?}"
    );

    // 2. Mismatched asset/decimals (USDT instead of USDC, or 18-dec ETH on Polygon/Base) -> Conflict!
    let wrong_asset = make_transfer(Chain::Polygon, Asset::Usdt, CLEAN_SENDER, &addr, exp);
    let err_asset = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &inv_id,
        &wrong_asset,
        &clean_verdict,
        &[],
        None,
    )
    .await;
    assert!(
        matches!(err_asset, Err(ServerError::Conflict(_))),
        "mismatched asset must return Conflict, got: {err_asset:?}"
    );

    // 3. Mismatched destination address -> Conflict!
    let wrong_addr = make_transfer(
        Chain::Polygon,
        Asset::Usdc,
        CLEAN_SENDER,
        OTHER_EVM_ADDR,
        exp,
    );
    let err_addr = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &inv_id,
        &wrong_addr,
        &clean_verdict,
        &[],
        None,
    )
    .await;
    assert!(
        matches!(err_addr, Err(ServerError::Conflict(_))),
        "mismatched deposit_address must return Conflict, got: {err_addr:?}"
    );

    // Invoice must remain completely untouched (`awaiting_payment`, 0 received, 0 chain_txs).
    let untouched = repo::get_invoice_by_id(&pool, &inv_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(untouched.status, "awaiting_payment");
    assert_eq!(untouched.received_atomic, "0");

    // 4. Positive control: matching rail + canonical (lowercased) address settles cleanly!
    let valid_lower = make_transfer(
        Chain::Polygon,
        Asset::Usdc,
        CLEAN_SENDER,
        &addr.to_ascii_lowercase(),
        exp,
    );
    let settled = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &inv_id,
        &valid_lower,
        &clean_verdict,
        &[],
        None,
    )
    .await
    .expect("canonical matching transfer must succeed");
    assert_eq!(settled.invoice.status, "confirmed");

    // Retire fixture so repeated runs don't leave active unswept rows.
    sqlx::query(
        "UPDATE invoices SET airlock_status = 'swept_to_cold', sweep_tx_hash = $2 WHERE id = $1",
    )
    .bind(&inv_id)
    .bind(rand_tx_hash())
    .execute(&pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn stress_04_yellow_delta_parent_never_sweeps() {
    let _guard = suite_lock().lock().await;
    let Some(pool) = connect_db_or_skip().await else {
        return;
    };
    let state = build_stress_state(pool.clone()).await;

    // 1. Create $100.00 HD Airlock parent invoice on Ethereum/USDC and underpay 60% with Green deposit.
    let (parent_id, parent_addr, parent_exp, parent_hd_idx) = create_hd_invoice(
        &state,
        Chain::Ethereum,
        Asset::Usdc,
        10_000,
        "s04-yellow-delta",
    )
    .await;
    let partial_amt = (parent_exp * 60) / 100;
    let partial_tx = make_transfer(
        Chain::Ethereum,
        Asset::Usdc,
        CLEAN_SENDER,
        &parent_addr,
        partial_amt,
    );
    let green_verdict = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };
    let underpaid_out = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &parent_id,
        &partial_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .expect("underpayment settlement failed");
    assert_eq!(underpaid_out.invoice.status, "underpaid");
    let child_id = underpaid_out
        .delta_topup_invoice_id
        .expect("underpayment must spawn delta top-up child");

    // 2. Settle Delta Top-Up child with a Yellow (step-up, score=45) deposit.
    let child = repo::get_invoice_by_id(&pool, &child_id)
        .await
        .unwrap()
        .expect("missing delta child");
    let child_addr = child.deposit_address.expect("child deposit_address");
    let child_exp: u128 = child
        .expected_atomic
        .as_deref()
        .and_then(|s| s.parse().ok())
        .expect("child expected_atomic");
    let yellow_tx = make_transfer(
        Chain::Ethereum,
        Asset::Usdc,
        CLEAN_SENDER,
        &child_addr,
        child_exp,
    );
    let yellow_verdict = RiskVerdict {
        score: 45,
        band: RiskBand::Yellow,
        hard_veto: false,
        reasons: vec!["fresh_unverified_wallet_step_up".to_owned()],
    };
    let child_out = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &child_id,
        &yellow_tx,
        &yellow_verdict,
        &["heuristic_fresh_nonce".to_owned()],
        None,
    )
    .await
    .expect("yellow delta child settlement failed");
    assert_eq!(child_out.invoice.status, "confirmed");
    assert_eq!(child_out.invoice.airlock_status, "pending_screening");
    assert_eq!(child_out.invoice.risk_score, Some(45));

    // 3. Parent MUST auto-settle to `confirmed` while staying `pending_screening` with `risk_score = 45`!
    let parent_after = repo::get_invoice_by_id(&pool, &parent_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parent_after.status, "confirmed");
    assert_eq!(
        parent_after.airlock_status, "pending_screening",
        "Yellow delta child MUST keep parent in pending_screening (NEVER clean_ready_to_sweep!)"
    );
    assert_eq!(parent_after.risk_score, Some(45));

    // 4. `enqueue_eligible_clean_invoices_once` MUST skip the Yellow-tainted parent!
    let cfg = AutoSweepConfig {
        enabled: true,
        daily_velocity_cap_usd_cents: 100_000_000,
        ..AutoSweepConfig::default()
    };
    let _ = enqueue_eligible_clean_invoices_once(&state, &cfg)
        .await
        .expect("enqueue_eligible_clean_invoices_once failed");
    let parent_jobs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sweep_jobs WHERE invoice_id = $1")
            .bind(&parent_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        parent_jobs, 0,
        "auto-sweep producer MUST NOT enqueue Yellow delta parent"
    );

    // 5. Direct `sweep_jobs` INSERT MUST be rejected by DB trigger (`pending_screening` + `risk_score >= 30`).
    let direct_err = sqlx::query(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, \
             derivation_index, amount_atomic, gas_bps, status) \
         VALUES ($1, 'ethereum', 'USDC', $2, $3, $4, $5::numeric, 50, 'queued')",
    )
    .bind(&parent_id)
    .bind(&parent_addr)
    .bind(COLD_VAULT_EVM)
    .bind(parent_hd_idx)
    .bind(parent_exp.to_string())
    .execute(&pool)
    .await
    .expect_err("direct sweep_jobs INSERT on Yellow parent MUST fail");
    assert!(
        direct_err.to_string().contains("zero-taint violation"),
        "expected zero-taint trigger rejection, got: {direct_err}"
    );
}

#[tokio::test]
async fn stress_05_32_concurrent_workers_skip_locked_zero_double_claim() {
    const INVOICES: usize = 24;
    const WORKERS: usize = 32;
    let _guard = suite_lock().lock().await;
    let Some(pool) = connect_db_or_skip().await else {
        return;
    };
    let state = build_stress_state(pool.clone()).await;

    let clean_verdict = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };
    let mut invoice_ids = Vec::with_capacity(INVOICES);
    for i in 0..INVOICES {
        let (inv_id, addr, exp, _hd_idx) = create_hd_invoice(
            &state,
            Chain::Arbitrum,
            Asset::Usdc,
            5_000,
            &format!("s05-{i}"),
        )
        .await;
        let t = make_transfer(Chain::Arbitrum, Asset::Usdc, CLEAN_SENDER, &addr, exp);
        let out = repo::settle_transfer_with_risk_tx(
            &pool,
            &state.keys,
            &inv_id,
            &t,
            &clean_verdict,
            &[],
            None,
        )
        .await
        .expect("green settlement failed");
        assert_eq!(out.invoice.status, "confirmed");
        assert_eq!(out.invoice.airlock_status, "clean_ready_to_sweep");
        invoice_ids.push(inv_id);
    }

    let cfg = Arc::new(AutoSweepConfig {
        enabled: true,
        daily_velocity_cap_usd_cents: 100_000_000,
        ..AutoSweepConfig::default()
    });

    // Phase A: 32 concurrent Tokio tasks hammering `enqueue_eligible_clean_invoices_once`!
    let enqueue_barrier = Arc::new(Barrier::new(WORKERS));
    let mut enqueue_handles = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let st = state.clone();
        let c = cfg.clone();
        let bar = enqueue_barrier.clone();
        enqueue_handles.push(tokio::spawn(async move {
            bar.wait().await;
            enqueue_eligible_clean_invoices_once(&st, &c).await
        }));
    }
    for h in enqueue_handles {
        let res = h.await.expect("enqueue worker panicked");
        assert!(
            res.is_ok(),
            "concurrent enqueue_eligible_clean_invoices_once failed: {res:?}"
        );
    }

    // Verify exact 1-to-1 job creation for all 24 invoices.
    let job_ids: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM sweep_jobs WHERE invoice_id = ANY($1) ORDER BY id ASC")
            .bind(&invoice_ids)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        job_ids.len(),
        INVOICES,
        "must create exact 1-to-1 sweep_jobs rows for all 24 Green HD invoices"
    );

    // Expire soak cooldown on all 24 newly queued jobs so all 32 workers can race to claim them.
    sqlx::query(
        "UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id = ANY($1)",
    )
    .bind(&job_ids)
    .execute(&pool)
    .await
    .unwrap();

    // Phase B: 32 concurrent Tokio tasks hammering `enqueue_eligible_clean_invoices_once` +
    // `claim_next_runnable_sweep_job` simultaneously until drained!
    let claim_barrier = Arc::new(Barrier::new(WORKERS));
    let claimed_all: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::with_capacity(INVOICES)));
    let mut claim_handles = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let st = state.clone();
        let c = cfg.clone();
        let bar = claim_barrier.clone();
        let claimed = claimed_all.clone();
        claim_handles.push(tokio::spawn(async move {
            bar.wait().await;
            enqueue_eligible_clean_invoices_once(&st, &c)
                .await
                .expect("concurrent enqueue during claim phase failed");
            loop {
                match claim_next_runnable_sweep_job(&st.pool, Chain::Arbitrum).await {
                    Ok(Some(job)) => {
                        claimed.lock().await.push(job.id);
                    }
                    Ok(None) => break,
                    Err(err) => {
                        panic!("claim_next_runnable_sweep_job error (deadlock/failure): {err:?}");
                    }
                }
            }
        }));
    }
    for h in claim_handles {
        h.await.expect("claim worker panicked");
    }

    // Verify ZERO double-claims globally and exact 1-to-1 coverage of all 24 jobs created by this test!
    let claimed_vec = claimed_all.lock().await.clone();
    let expected_set: HashSet<i64> = job_ids.iter().copied().collect();
    let mut seen_set = HashSet::with_capacity(claimed_vec.len());
    for id in &claimed_vec {
        assert!(
            seen_set.insert(*id),
            "DOUBLE CLAIM DETECTED on sweep_job_id={id}!"
        );
    }
    let claimed_for_test: HashSet<i64> = seen_set
        .iter()
        .copied()
        .filter(|id| expected_set.contains(id))
        .collect();
    assert_eq!(
        claimed_for_test, expected_set,
        "all 24 jobs must be claimed exactly once across 32 concurrent workers"
    );

    let prescreening_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sweep_jobs WHERE id = ANY($1) AND status = 'prescreening'",
    )
    .bind(&job_ids)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(prescreening_count, i64::try_from(INVOICES).unwrap());

    // Retire fixture rows cleanly so repeated runs against a shared DB stay clean.
    sqlx::query(
        "UPDATE invoices SET airlock_status = 'swept_to_cold', sweep_tx_hash = $2 WHERE id = ANY($1)",
    )
    .bind(&invoice_ids)
    .bind(rand_tx_hash())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'failed', last_error = 'stress_05_cleanup' WHERE id = ANY($1)",
    )
    .bind(&job_ids)
    .execute(&pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn stress_06_manual_override_queue_recovery_delta_taint_and_amount_reconcile() {
    let _guard = suite_lock().lock().await;
    let Some(pool) = connect_db_or_skip().await else {
        return;
    };
    let state = build_stress_state(pool.clone()).await;
    let cfg = AutoSweepConfig {
        enabled: true,
        daily_velocity_cap_usd_cents: 100_000_000,
        ..AutoSweepConfig::default()
    };
    let green_verdict = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };

    // --- Part A: Yellow (30..=59, non-hard-veto) manual override + Orange/hard_veto denial ---
    let (yel_inv_id, yel_addr, yel_exp, _yel_hd) =
        create_hd_invoice(&state, Chain::Bsc, Asset::Usdc, 5_000, "s06-yellow-ovr").await;
    let yel_tx = make_transfer(Chain::Bsc, Asset::Usdc, CLEAN_SENDER, &yel_addr, yel_exp);
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &yel_inv_id,
        &yel_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .expect("green settle for yellow override fixture failed");
    let EnqueueSweepOutcome::Queued {
        job_id: yel_job_id, ..
    } = enqueue_clean_sweep_job(
        &pool,
        &yel_inv_id,
        COLD_VAULT_EVM,
        0,
        100_000,
        50_000_000,
        &cfg,
    )
    .await
    .expect("enqueue yellow override fixture failed")
    else {
        panic!("expected Queued");
    };

    // Elevate invoice to Yellow (45) + pending_screening and hold sweep_job via claim_next_runnable_sweep_job!
    sqlx::query(
        "UPDATE invoices SET risk_score = 45, airlock_status = 'pending_screening' WHERE id = $1",
    )
    .bind(&yel_inv_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(yel_job_id)
        .execute(&pool)
        .await
        .unwrap();

    // Claiming MUST cleanly transition the Yellow/pending_screening job to failed (`yellow_manual_review_hold:persisted_score`)!
    let claimed_none = claim_next_runnable_sweep_job(&pool, Chain::Bsc)
        .await
        .expect("claim on yellow held job must not error");
    assert!(
        claimed_none.is_none() || claimed_none.as_ref().is_some_and(|j| j.id != yel_job_id),
        "unapproved Yellow job must not be claimed"
    );
    let (held_status, held_err): (String, Option<String>) =
        sqlx::query_as("SELECT status, last_error FROM sweep_jobs WHERE id = $1")
            .bind(yel_job_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(held_status, "failed");
    assert_eq!(
        held_err.as_deref(),
        Some("yellow_manual_review_hold:persisted_score")
    );

    // Operator releases the Yellow hold via `release_manual_review_sweep_job`!
    release_manual_review_sweep_job(
        &pool,
        yel_job_id,
        "compliance_alice",
        "verified source of funds with buyer KYC",
        &cfg,
    )
    .await
    .expect("release_manual_review_sweep_job must succeed for non-hard-veto Yellow invoice");

    // Invoice keeps risk_score=45 (never lowered!) while airlock_status becomes clean_ready_to_sweep.
    let yel_inv_after = repo::get_invoice_by_id(&pool, &yel_inv_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(yel_inv_after.risk_score, Some(45));
    assert_eq!(yel_inv_after.airlock_status, "clean_ready_to_sweep");

    // Mode A offline sweep manifest exporter MUST strictly exclude released Yellow manual-override
    // invoices (`COALESCE(risk_score, 0) < 30`) so 1 Mode B override never breaks Mode A verification!
    let mode_a_items = repo::list_clean_sweep_candidates(&pool)
        .await
        .expect("list_clean_sweep_candidates failed");
    assert!(
        !mode_a_items
            .iter()
            .any(|item| item.invoice_id == yel_inv_id),
        "Mode B released Yellow invoice (risk_score=45) MUST NEVER appear in Mode A sweep manifest"
    );

    // Claiming & presweep gate MUST honor the audited Yellow override and advance to `signing`!
    let claimed_yel = claim_next_runnable_sweep_job(&pool, Chain::Bsc)
        .await
        .unwrap()
        .expect("released Yellow override job must be claimable");
    assert_eq!(claimed_yel.id, yel_job_id);
    assert!(claimed_yel.manual_override_approved);
    let gate_yel = run_secondary_kyt_presweep_gate(&state, &claimed_yel)
        .await
        .expect("presweep gate failed for overridden Yellow job");
    assert_eq!(
        gate_yel,
        PreSweepGateDecision::ApprovedForSigning { job_id: yel_job_id }
    );

    // Deterministic FRESH Yellow verdict re-screen proof (>120% overpayment -> score 30 Yellow):
    // 1) Without `manual_override_approved`, the fresh Yellow verdict MUST hold (`DeferredManualReview`).
    // 2) After `release_manual_review_sweep_job`, the exact same fresh Yellow re-screen MUST advance to `signing`!
    let (fy_inv_id, fy_addr, fy_exp, _) =
        create_hd_invoice(&state, Chain::Bsc, Asset::Usdc, 5_000, "s06-fresh-yellow").await;
    let fy_overpay_amt = (fy_exp * 130) / 100; // 130% > 120% -> deterministic score=30 Yellow in evaluate_deposit_risk
    let fy_tx = make_transfer(
        Chain::Bsc,
        Asset::Usdc,
        CLEAN_SENDER,
        &fy_addr,
        fy_overpay_amt,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &fy_inv_id,
        &fy_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .expect("settle fresh-yellow fixture failed");
    let EnqueueSweepOutcome::Queued {
        job_id: fy_job_id, ..
    } = enqueue_clean_sweep_job(
        &pool,
        &fy_inv_id,
        COLD_VAULT_EVM,
        0,
        100_000,
        65_000_000,
        &cfg,
    )
    .await
    .expect("enqueue fresh-yellow fixture failed")
    else {
        panic!("expected fresh-yellow job queued");
    };
    sqlx::query("UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(fy_job_id)
        .execute(&pool)
        .await
        .unwrap();
    let claimed_fy_unapproved = claim_next_runnable_sweep_job(&pool, Chain::Bsc)
        .await
        .unwrap()
        .expect("unapproved fresh-yellow job must be claimable before re-screen");
    assert_eq!(claimed_fy_unapproved.id, fy_job_id);
    assert!(!claimed_fy_unapproved.manual_override_approved);
    let gate_fy_unapproved = run_secondary_kyt_presweep_gate(&state, &claimed_fy_unapproved)
        .await
        .expect("fresh-yellow presweep gate without override failed");
    assert!(
        matches!(
            &gate_fy_unapproved,
            PreSweepGateDecision::DeferredManualReview { job_id, score, reasons }
                if *job_id == fy_job_id
                    && *score == 30
                    && reasons.iter().any(|r| r == "overpayment_anomaly_gt_120pct")
        ),
        "fresh Yellow verdict WITHOUT manual_override_approved MUST defer, got: {gate_fy_unapproved:?}"
    );
    release_manual_review_sweep_job(
        &pool,
        fy_job_id,
        "compliance_bob",
        "verified 130% overpayment refund with customer",
        &cfg,
    )
    .await
    .expect("release_manual_review_sweep_job must succeed for fresh-yellow job");
    let mode_a_after_fy = repo::list_clean_sweep_candidates(&pool).await.unwrap();
    assert!(
        !mode_a_after_fy
            .iter()
            .any(|item| item.invoice_id == fy_inv_id),
        "released fresh-yellow invoice (risk_score=30) must stay excluded from Mode A manifest"
    );
    let claimed_fy_approved = claim_next_runnable_sweep_job(&pool, Chain::Bsc)
        .await
        .unwrap()
        .expect("released fresh-yellow override job must be claimable");
    assert_eq!(claimed_fy_approved.id, fy_job_id);
    assert!(claimed_fy_approved.manual_override_approved);
    let gate_fy_approved = run_secondary_kyt_presweep_gate(&state, &claimed_fy_approved)
        .await
        .expect("fresh-yellow presweep gate with override failed");
    assert_eq!(
        gate_fy_approved,
        PreSweepGateDecision::ApprovedForSigning { job_id: fy_job_id },
        "approved Yellow override MUST advance to signing even when fresh secondary KYT re-screen returns Yellow"
    );

    // Negative control: Even with `manual_override_approved = TRUE`, a newly-elevated late OFAC hit
    // (`>= 60` / hard_veto) during secondary KYT screening MUST STILL quarantine & abort!
    let late_sanctioned_sender = format!("0x{}", hex::encode(&rand_32()[..20]));
    let (ovr_late_inv, ovr_late_addr, ovr_late_exp, _) =
        create_hd_invoice(&state, Chain::Bsc, Asset::Usdc, 5_000, "s06-ovr-late-ofac").await;
    let ovr_late_tx = make_transfer(
        Chain::Bsc,
        Asset::Usdc,
        &late_sanctioned_sender,
        &ovr_late_addr,
        ovr_late_exp,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &ovr_late_inv,
        &ovr_late_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    let EnqueueSweepOutcome::Queued {
        job_id: ovr_late_job,
        ..
    } = enqueue_clean_sweep_job(
        &pool,
        &ovr_late_inv,
        COLD_VAULT_EVM,
        0,
        100_000,
        50_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected ovr_late_job queued");
    };
    sqlx::query(
        "UPDATE invoices SET risk_score = 45, airlock_status = 'pending_screening' WHERE id = $1",
    )
    .bind(&ovr_late_inv)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE sweep_jobs SET status = 'failed', last_error = 'yellow_manual_review_hold:score=45', soak_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(ovr_late_job)
        .execute(&pool)
        .await
        .unwrap();
    release_manual_review_sweep_job(
        &pool,
        ovr_late_job,
        "compliance_alice",
        "approved before late sanctions hit",
        &cfg,
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO threat_addresses (chain_family, address_norm, category, source) \
         VALUES ('evm', $1, 'ofac', 'stress_06_late_hit')",
    )
    .bind(late_sanctioned_sender.to_ascii_lowercase())
    .execute(&pool)
    .await
    .unwrap();
    let claimed_ovr_late = claim_next_runnable_sweep_job(&pool, Chain::Bsc)
        .await
        .unwrap()
        .expect("should claim released job before late screening");
    assert_eq!(claimed_ovr_late.id, ovr_late_job);
    let gate_ovr_late = run_secondary_kyt_presweep_gate(&state, &claimed_ovr_late)
        .await
        .unwrap();
    assert!(
        matches!(
            gate_ovr_late,
            PreSweepGateDecision::AbortedQuarantine { job_id, score, .. }
                if job_id == ovr_late_job && score >= 80
        ),
        "late >=60/OFAC hit MUST still abort even when manual_override_approved = TRUE, got: {gate_ovr_late:?}"
    );

    // Negative control: Orange (`score = 65`) CANNOT pass DB trigger even with `manual_override_approved = TRUE`!
    let (ora_inv_id, ora_addr, ora_exp, ora_hd) =
        create_hd_invoice(&state, Chain::Bsc, Asset::Usdc, 5_000, "s06-orange-deny").await;
    let ora_tx = make_transfer(Chain::Bsc, Asset::Usdc, CLEAN_SENDER, &ora_addr, ora_exp);
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &ora_inv_id,
        &ora_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE invoices SET risk_score = 65 WHERE id = $1")
        .bind(&ora_inv_id)
        .execute(&pool)
        .await
        .unwrap();
    let ora_err = sqlx::query(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, derivation_index, \
             amount_atomic, gas_bps, status, manual_override_approved, manual_override_by, manual_override_note) \
         VALUES ($1, 'bsc', 'USDC', $2, $3, $4, $5::numeric, 50, 'queued', TRUE, 'admin', 'force attempt')",
    )
    .bind(&ora_inv_id)
    .bind(&ora_addr)
    .bind(COLD_VAULT_EVM)
    .bind(ora_hd)
    .bind(ora_exp.to_string())
    .execute(&pool)
    .await
    .expect_err("risk_score >= 60 MUST be rejected even with manual_override_approved = TRUE");
    assert!(ora_err.to_string().contains("zero-taint violation"));

    // Negative control: Yellow (`score = 45`) with a `hard_veto = TRUE` risk assessment CANNOT pass even with override!
    let (hv_inv_id, hv_addr, hv_exp, hv_hd) =
        create_hd_invoice(&state, Chain::Bsc, Asset::Usdc, 5_000, "s06-hardveto-deny").await;
    let hv_tx = make_transfer(Chain::Bsc, Asset::Usdc, CLEAN_SENDER, &hv_addr, hv_exp);
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &hv_inv_id,
        &hv_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE invoices SET risk_score = 45 WHERE id = $1")
        .bind(&hv_inv_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO risk_assessments (invoice_id, phase, chain, sender_address, score, band, hard_veto, reasons_json, sources_json) \
         VALUES ($1, 'post_deposit', 'bsc', $2, 45, 'yellow', TRUE, '[\"sanctioned_veto\"]'::jsonb, '[\"test\"]'::jsonb)",
    )
    .bind(&hv_inv_id)
    .bind(CLEAN_SENDER)
    .execute(&pool)
    .await
    .unwrap();
    let hv_err = sqlx::query(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, derivation_index, \
             amount_atomic, gas_bps, status, manual_override_approved, manual_override_by, manual_override_note) \
         VALUES ($1, 'bsc', 'USDC', $2, $3, $4, $5::numeric, 50, 'queued', TRUE, 'admin', 'force veto')",
    )
    .bind(&hv_inv_id)
    .bind(&hv_addr)
    .bind(COLD_VAULT_EVM)
    .bind(hv_hd)
    .bind(hv_exp.to_string())
    .execute(&pool)
    .await
    .expect_err("hard_veto invoice MUST be rejected even with manual_override_approved = TRUE");
    assert!(hv_err.to_string().contains("zero-taint violation"));

    // --- Part B: Invalidated row (`swept_to_cold`) retires cleanly and NEVER blocks next runnable job ---
    let (stale_inv, stale_addr, stale_exp, _) =
        create_hd_invoice(&state, Chain::Bsc, Asset::Usdc, 5_000, "s06-stale-a").await;
    let (live_inv, live_addr, live_exp, _) =
        create_hd_invoice(&state, Chain::Bsc, Asset::Usdc, 5_000, "s06-live-b").await;
    for (id, addr, exp) in [
        (&stale_inv, &stale_addr, stale_exp),
        (&live_inv, &live_addr, live_exp),
    ] {
        let tx = make_transfer(Chain::Bsc, Asset::Usdc, CLEAN_SENDER, addr, exp);
        repo::settle_transfer_with_risk_tx(&pool, &state.keys, id, &tx, &green_verdict, &[], None)
            .await
            .unwrap();
    }
    let EnqueueSweepOutcome::Queued {
        job_id: stale_job_id,
        ..
    } = enqueue_clean_sweep_job(
        &pool,
        &stale_inv,
        COLD_VAULT_EVM,
        0,
        100_000,
        50_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected stale job queued");
    };
    let EnqueueSweepOutcome::Queued {
        job_id: live_job_id,
        ..
    } = enqueue_clean_sweep_job(
        &pool,
        &live_inv,
        COLD_VAULT_EVM,
        0,
        100_000,
        50_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected live job queued");
    };
    sqlx::query(
        "UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id IN ($1, $2)",
    )
    .bind(stale_job_id)
    .bind(live_job_id)
    .execute(&pool)
    .await
    .unwrap();
    // Simulate Mode A offline sweep completing invoice A before worker claims!
    sqlx::query(
        "UPDATE invoices SET airlock_status = 'swept_to_cold', sweep_tx_hash = $2 WHERE id = $1",
    )
    .bind(&stale_inv)
    .bind(rand_tx_hash())
    .execute(&pool)
    .await
    .unwrap();

    // --- Part D (combined with live_inv): Late Green deposit increases `received_atomic` before presweep ---
    let late_extra = live_exp / 2;
    let late_green_tx = make_transfer(
        Chain::Bsc,
        Asset::Usdc,
        CLEAN_SENDER,
        &live_addr,
        late_extra,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &live_inv,
        &late_green_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .expect("late green overpayment failed");

    // Single claim call MUST retire `stale_job_id` as `already_swept_mode_a` AND claim `live_job_id`!
    let claimed_live = claim_next_runnable_sweep_job(&pool, Chain::Bsc)
        .await
        .expect("claim must skip/retire Mode-A swept job cleanly without error")
        .expect("claim must immediately return live_job_id");
    assert_eq!(claimed_live.id, live_job_id);
    let (stale_st, stale_err): (String, Option<String>) =
        sqlx::query_as("SELECT status, last_error FROM sweep_jobs WHERE id = $1")
            .bind(stale_job_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stale_st, "failed");
    assert_eq!(stale_err.as_deref(), Some("already_swept_mode_a"));

    // Presweep gate MUST reconcile `sweep_jobs.amount_atomic` with updated `invoices.received_atomic`!
    let gate_live = run_secondary_kyt_presweep_gate(&state, &claimed_live)
        .await
        .expect("presweep gate failed for late-overpaid green job");
    assert_eq!(
        gate_live,
        PreSweepGateDecision::ApprovedForSigning {
            job_id: live_job_id
        }
    );
    let reconciled_amt: String =
        sqlx::query_scalar("SELECT amount_atomic::text FROM sweep_jobs WHERE id = $1")
            .bind(live_job_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        reconciled_amt,
        (live_exp + late_extra).to_string(),
        "presweep gate MUST reconcile sweep_jobs.amount_atomic to full received_atomic"
    );

    // --- Part C: Yellow partial + Green completion on Delta Top-Up child NEVER promotes parent to clean ---
    let (p_id, p_addr, p_exp, _) =
        create_hd_invoice(&state, Chain::Ethereum, Asset::Usdc, 10_000, "s06-delta-yg").await;
    let p_partial = make_transfer(
        Chain::Ethereum,
        Asset::Usdc,
        CLEAN_SENDER,
        &p_addr,
        (p_exp * 50) / 100,
    );
    let p_under = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &p_id,
        &p_partial,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    let c_id = p_under
        .delta_topup_invoice_id
        .expect("must spawn delta child");
    let c_row = repo::get_invoice_by_id(&pool, &c_id)
        .await
        .unwrap()
        .unwrap();
    let c_addr = c_row.deposit_address.unwrap();
    let c_exp: u128 = c_row.expected_atomic.unwrap().parse().unwrap();

    // Child receives 50% Yellow partial (stays underpaid, risk_score = 45)
    let yellow_verdict = RiskVerdict {
        score: 45,
        band: RiskBand::Yellow,
        hard_veto: false,
        reasons: vec!["yellow_partial_on_delta_child".to_owned()],
    };
    let c_part1 = make_transfer(
        Chain::Ethereum,
        Asset::Usdc,
        CLEAN_SENDER,
        &c_addr,
        c_exp / 2,
    );
    let c_out1 = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &c_id,
        &c_part1,
        &yellow_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(c_out1.invoice.status, "underpaid");
    assert_eq!(c_out1.invoice.risk_score, Some(45));

    // Child receives remaining 50% Green completion (score = 0)
    let c_part2 = make_transfer(
        Chain::Ethereum,
        Asset::Usdc,
        CLEAN_SENDER,
        &c_addr,
        c_exp - (c_exp / 2),
    );
    let c_out2 = repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &c_id,
        &c_part2,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(c_out2.invoice.status, "confirmed");
    assert_eq!(c_out2.invoice.risk_score, Some(45));

    // Parent MUST auto-settle while preserving worst-case risk_score = 45 and `pending_screening`!
    let p_final = repo::get_invoice_by_id(&pool, &p_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p_final.status, "confirmed");
    assert_eq!(
        p_final.airlock_status, "pending_screening",
        "Yellow partial + Green completion on delta child MUST NEVER promote parent to clean_ready_to_sweep"
    );
    assert_eq!(
        p_final.risk_score,
        Some(45),
        "parent MUST inherit child's persisted worst-case risk_score=45"
    );

    // Strictly scoped cleanup of this test's fixtures.
    let cleanup_jobs = vec![yel_job_id, fy_job_id, stale_job_id, live_job_id];
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'failed', last_error = 'stress_06_cleanup' WHERE id = ANY($1)",
    )
    .bind(&cleanup_jobs)
    .execute(&pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn stress_07_prescreen_dos_green_queue_recovery_and_velocity_hardening() {
    let _guard = suite_lock().lock().await;
    let Some(pool) = connect_db_or_skip().await else {
        return;
    };
    let state = build_stress_state(pool.clone()).await;
    let cfg = AutoSweepConfig {
        enabled: true,
        daily_velocity_cap_usd_cents: 100_000_000,
        ..AutoSweepConfig::default()
    };
    let green_verdict = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };
    let red_hard_veto = RiskVerdict {
        score: 100,
        band: RiskBand::Red,
        hard_veto: true,
        reasons: vec!["sanctioned_ofac_or_oracle".to_owned()],
    };

    // --- Part A (CWE-345): Advisory `pre_screen` hard_veto MUST NOT DoS a cleanly funded invoice,
    //     while a deposit-backed `post_deposit` hard_veto MUST STILL block sweeping! ---
    let (pre_inv_id, pre_addr, pre_exp, _) = create_hd_invoice(
        &state,
        Chain::Polygon,
        Asset::Usdc,
        5_000,
        "s07-prescreen-dos",
    )
    .await;
    // Unauthenticated attacker calls public prescreen with an OFAC address -> writes `phase = 'pre_screen', hard_veto = TRUE`.
    repo::record_prescreen_assessment(
        &pool,
        Some(&pre_inv_id),
        Chain::Polygon,
        SANCTIONED_SENDER,
        &red_hard_veto,
        &["local_threat:ofac".to_owned()],
    )
    .await
    .expect("recording advisory prescreen hard_veto failed");
    // Legitimate buyer funds the invoice cleanly.
    let pre_tx = make_transfer(
        Chain::Polygon,
        Asset::Usdc,
        CLEAN_SENDER,
        &pre_addr,
        pre_exp,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &pre_inv_id,
        &pre_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .expect("clean settle after advisory prescreen failed");
    let EnqueueSweepOutcome::Queued {
        job_id: pre_job_id, ..
    } = enqueue_clean_sweep_job(
        &pool,
        &pre_inv_id,
        COLD_VAULT_EVM,
        0,
        100_000,
        50_000_000,
        &cfg,
    )
    .await
    .expect("advisory prescreen hard_veto MUST NOT block enqueue of cleanly funded invoice")
    else {
        panic!("expected Queued despite advisory prescreen hard_veto");
    };
    sqlx::query("UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(pre_job_id)
        .execute(&pool)
        .await
        .unwrap();
    let claimed_pre = claim_next_runnable_sweep_job(&pool, Chain::Polygon)
        .await
        .expect("advisory prescreen hard_veto MUST NOT block claim")
        .expect("expected pre_job_id claimed");
    assert_eq!(claimed_pre.id, pre_job_id);
    let gate_pre = run_secondary_kyt_presweep_gate_with_config(&state, &claimed_pre, &cfg)
        .await
        .expect("advisory prescreen hard_veto MUST NOT block presweep gate");
    assert_eq!(
        gate_pre,
        PreSweepGateDecision::ApprovedForSigning { job_id: pre_job_id }
    );
    // Advisory prescreen row MUST remain intact in immutable audit table.
    let prescreen_audit_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM risk_assessments \
         WHERE invoice_id = $1 AND phase = 'pre_screen' AND hard_veto = TRUE",
    )
    .bind(&pre_inv_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(prescreen_audit_rows, 1);

    // Contrast: a deposit-backed `post_deposit` hard_veto STILL blocks Mode B sweep!
    let (dep_hv_inv, dep_hv_addr, dep_hv_exp, dep_hv_hd) = create_hd_invoice(
        &state,
        Chain::Polygon,
        Asset::Usdc,
        5_000,
        "s07-dep-hardveto",
    )
    .await;
    let dep_hv_tx = make_transfer(
        Chain::Polygon,
        Asset::Usdc,
        CLEAN_SENDER,
        &dep_hv_addr,
        dep_hv_exp,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &dep_hv_inv,
        &dep_hv_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO risk_assessments (invoice_id, phase, chain, sender_address, score, band, hard_veto, reasons_json, sources_json) \
         VALUES ($1, 'post_deposit', 'polygon', $2, 100, 'red', TRUE, '[\"sanctioned_ofac_or_oracle\"]'::jsonb, '[\"test\"]'::jsonb)",
    )
    .bind(&dep_hv_inv)
    .bind(SANCTIONED_SENDER)
    .execute(&pool)
    .await
    .unwrap();
    let dep_hv_err = sqlx::query(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, derivation_index, \
             amount_atomic, gas_bps, status) \
         VALUES ($1, 'polygon', 'USDC', $2, $3, $4, $5::numeric, 50, 'queued')",
    )
    .bind(&dep_hv_inv)
    .bind(&dep_hv_addr)
    .bind(COLD_VAULT_EVM)
    .bind(dep_hv_hd)
    .bind(dep_hv_exp.to_string())
    .execute(&pool)
    .await
    .expect_err("deposit-backed post_deposit hard_veto MUST still be rejected by DB trigger");
    assert!(dep_hv_err.to_string().contains("zero-taint violation"));

    // --- Part B: Poisoned Green job (deposit-backed hard_veto arriving after enqueue) MUST retire
    //     to `aborted_quarantine` inside `claim_next_runnable_sweep_job` and NEVER stall the queue! ---
    let (poison_inv, poison_addr, poison_exp, _) = create_hd_invoice(
        &state,
        Chain::Polygon,
        Asset::Usdc,
        5_000,
        "s07-poison-green",
    )
    .await;
    let (healthy_inv, healthy_addr, healthy_exp, _) = create_hd_invoice(
        &state,
        Chain::Polygon,
        Asset::Usdc,
        5_000,
        "s07-healthy-next",
    )
    .await;
    for (id, addr, exp) in [
        (&poison_inv, &poison_addr, poison_exp),
        (&healthy_inv, &healthy_addr, healthy_exp),
    ] {
        let tx = make_transfer(Chain::Polygon, Asset::Usdc, CLEAN_SENDER, addr, exp);
        repo::settle_transfer_with_risk_tx(&pool, &state.keys, id, &tx, &green_verdict, &[], None)
            .await
            .unwrap();
    }
    let EnqueueSweepOutcome::Queued {
        job_id: poison_job_id,
        ..
    } = enqueue_clean_sweep_job(
        &pool,
        &poison_inv,
        COLD_VAULT_EVM,
        0,
        100_000,
        50_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected poison_job_id queued");
    };
    let EnqueueSweepOutcome::Queued {
        job_id: healthy_job_id,
        ..
    } = enqueue_clean_sweep_job(
        &pool,
        &healthy_inv,
        COLD_VAULT_EVM,
        0,
        100_000,
        50_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected healthy_job_id queued");
    };
    sqlx::query(
        "UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id IN ($1, $2)",
    )
    .bind(poison_job_id)
    .bind(healthy_job_id)
    .execute(&pool)
    .await
    .unwrap();
    // Inject a deposit-backed hard_veto onto the queued Green job (manual_override_approved = FALSE).
    sqlx::query(
        "INSERT INTO risk_assessments (invoice_id, phase, chain, sender_address, score, band, hard_veto, reasons_json, sources_json) \
         VALUES ($1, 'post_deposit', 'polygon', $2, 100, 'red', TRUE, '[\"late_deposit_veto\"]'::jsonb, '[\"test\"]'::jsonb)",
    )
    .bind(&poison_inv)
    .bind(SANCTIONED_SENDER)
    .execute(&pool)
    .await
    .unwrap();
    // Single claim call MUST retire `poison_job_id` to `aborted_quarantine` and claim `healthy_job_id`!
    let claimed_healthy = claim_next_runnable_sweep_job(&pool, Chain::Polygon)
        .await
        .expect("poisoned Green job MUST NOT error or stall claim_next_runnable_sweep_job")
        .expect("claim MUST continue and return healthy_job_id");
    assert_eq!(claimed_healthy.id, healthy_job_id);
    let (poison_st, poison_err): (String, Option<String>) =
        sqlx::query_as("SELECT status, last_error FROM sweep_jobs WHERE id = $1")
            .bind(poison_job_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(poison_st, "aborted_quarantine");
    assert_eq!(poison_err.as_deref(), Some("hard_veto_before_claim"));

    // --- Part C: Late Green deposit velocity cap check during `prescreening -> signing` ---
    // Retire earlier Polygon fixture jobs so rolling 24h velocity starts at 0 on Chain::Polygon.
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'failed', last_error = 's07_velocity_reset' WHERE id IN ($1, $2)",
    )
    .bind(pre_job_id)
    .bind(healthy_job_id)
    .execute(&pool)
    .await
    .unwrap();

    let tight_cap_cfg = AutoSweepConfig {
        enabled: true,
        daily_velocity_cap_usd_cents: 10_000, // $100.00 rolling 24h cap
        ..AutoSweepConfig::default()
    };
    let (vel_inv, vel_addr, vel_exp, _) = create_hd_invoice(
        &state,
        Chain::Polygon,
        Asset::Usdc,
        6_000,
        "s07-late-vel-cap",
    )
    .await;
    let vel_tx1 = make_transfer(
        Chain::Polygon,
        Asset::Usdc,
        CLEAN_SENDER,
        &vel_addr,
        vel_exp,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &vel_inv,
        &vel_tx1,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    let EnqueueSweepOutcome::Queued {
        job_id: vel_job_id, ..
    } = enqueue_clean_sweep_job(
        &pool,
        &vel_inv,
        COLD_VAULT_EVM,
        0,
        100_000,
        60_000_000,
        &tight_cap_cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected $60 job to fit within $100 cap");
    };
    // Late Green deposit adds another $60 (carried total = $120 > $100 cap)!
    let vel_tx2 = make_transfer(
        Chain::Polygon,
        Asset::Usdc,
        CLEAN_SENDER,
        &vel_addr,
        vel_exp,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &vel_inv,
        &vel_tx2,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(vel_job_id)
        .execute(&pool)
        .await
        .unwrap();
    let claimed_vel = claim_next_runnable_sweep_job(&pool, Chain::Polygon)
        .await
        .unwrap()
        .expect("should claim vel_job_id");
    assert_eq!(claimed_vel.id, vel_job_id);
    let gate_vel_deferred =
        run_secondary_kyt_presweep_gate_with_config(&state, &claimed_vel, &tight_cap_cfg)
            .await
            .expect("late-Green velocity deferral must not error");
    assert_eq!(
        gate_vel_deferred,
        PreSweepGateDecision::DeferredVelocityCap {
            job_id: vel_job_id,
            rolling_24h_usd_cents: 0,
            cap_usd_cents: 10_000,
        },
        "late Green deposit pushing carried sweep to $120 MUST defer under $100 cap"
    );
    let (def_st, def_err, def_amt, retry_in_future): (String, Option<String>, String, bool) =
        sqlx::query_as(
            "SELECT status, last_error, amount_atomic::text, (next_retry_at > NOW()) \
             FROM sweep_jobs WHERE id = $1",
        )
        .bind(vel_job_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(def_st, "queued");
    assert_eq!(def_err.as_deref(), Some("deferred_velocity_cap_late_green"));
    assert_eq!(def_amt, vel_exp.to_string());
    assert!(retry_in_future);

    // Once cap accommodates $120 and backoff elapses, job approves and updates `amount_atomic` to full $120!
    let wider_cap_cfg = AutoSweepConfig {
        enabled: true,
        daily_velocity_cap_usd_cents: 15_000, // $150.00
        ..AutoSweepConfig::default()
    };
    sqlx::query("UPDATE sweep_jobs SET next_retry_at = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(vel_job_id)
        .execute(&pool)
        .await
        .unwrap();
    let reclaimed_vel = claim_next_runnable_sweep_job(&pool, Chain::Polygon)
        .await
        .unwrap()
        .expect("should reclaim deferred vel_job_id");
    assert_eq!(reclaimed_vel.id, vel_job_id);
    let gate_vel_ok =
        run_secondary_kyt_presweep_gate_with_config(&state, &reclaimed_vel, &wider_cap_cfg)
            .await
            .expect("late-Green approval under wider cap failed");
    assert_eq!(
        gate_vel_ok,
        PreSweepGateDecision::ApprovedForSigning { job_id: vel_job_id }
    );
    let (ok_amt, ok_err): (String, Option<String>) =
        sqlx::query_as("SELECT amount_atomic::text, last_error FROM sweep_jobs WHERE id = $1")
            .bind(vel_job_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(ok_amt, (vel_exp * 2).to_string());
    assert!(ok_err.is_none());

    // --- Part D: `reserved_at` guarantees >24h-old failed Yellow job released today counts against
    //     today's rolling 24h velocity cap! ---
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'failed', last_error = 's07_velocity_reset_2' WHERE id = $1",
    )
    .bind(vel_job_id)
    .execute(&pool)
    .await
    .unwrap();

    let (old_yel_inv, old_yel_addr, old_yel_exp, _) = create_hd_invoice(
        &state,
        Chain::Polygon,
        Asset::Usdc,
        8_000,
        "s07-old-yel-rel",
    )
    .await;
    let old_yel_tx = make_transfer(
        Chain::Polygon,
        Asset::Usdc,
        CLEAN_SENDER,
        &old_yel_addr,
        old_yel_exp,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &old_yel_inv,
        &old_yel_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    let EnqueueSweepOutcome::Queued {
        job_id: old_yel_job,
        ..
    } = enqueue_clean_sweep_job(
        &pool,
        &old_yel_inv,
        COLD_VAULT_EVM,
        0,
        100_000,
        80_000_000,
        &tight_cap_cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected $80 job queued");
    };
    // Backdate created_at to 48 hours ago, clear reserved_at, and place in yellow_manual_review_hold!
    sqlx::query(
        "UPDATE invoices SET risk_score = 45, airlock_status = 'pending_screening' WHERE id = $1",
    )
    .bind(&old_yel_inv)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE sweep_jobs \
         SET status = 'failed', \
             last_error = 'yellow_manual_review_hold:score=45', \
             created_at = NOW() - INTERVAL '48 hours', \
             reserved_at = NULL \
         WHERE id = $1",
    )
    .bind(old_yel_job)
    .execute(&pool)
    .await
    .unwrap();
    release_manual_review_sweep_job(
        &pool,
        old_yel_job,
        "compliance_carol",
        "released 48h-old yellow job today",
        &tight_cap_cfg,
    )
    .await
    .expect("releasing 48h-old $80 yellow job under $100 cap must succeed");

    // Next $30 enqueue on Polygon MUST be deferred because the $80 released job has `reserved_at = NOW()`!
    let (next_inv, next_addr, next_exp, _) = create_hd_invoice(
        &state,
        Chain::Polygon,
        Asset::Usdc,
        3_000,
        "s07-after-rel-cap",
    )
    .await;
    let next_tx = make_transfer(
        Chain::Polygon,
        Asset::Usdc,
        CLEAN_SENDER,
        &next_addr,
        next_exp,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &next_inv,
        &next_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    let old_yel_quoted_cents: i64 =
        sqlx::query_scalar("SELECT quoted_usd_cents FROM invoices WHERE id = $1")
            .bind(&old_yel_inv)
            .fetch_one(&pool)
            .await
            .unwrap();
    let next_outcome = enqueue_clean_sweep_job(
        &pool,
        &next_inv,
        COLD_VAULT_EVM,
        0,
        50_000,
        30_000_000,
        &tight_cap_cfg,
    )
    .await
    .expect("enqueue check after release must not error");
    assert_eq!(
        next_outcome,
        EnqueueSweepOutcome::DeferredVelocityCap {
            rolling_24h_usd_cents: old_yel_quoted_cents,
            cap_usd_cents: 10_000,
        },
        "48h-old Yellow job released today MUST count against today's rolling 24h velocity cap via reserved_at"
    );

    // Strictly scoped cleanup of this test's fixtures (including deferred `next_inv` which has no sweep_job).
    let cleanup_jobs = vec![
        pre_job_id,
        poison_job_id,
        healthy_job_id,
        vel_job_id,
        old_yel_job,
    ];
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'failed', last_error = 'stress_07_cleanup' WHERE id = ANY($1)",
    )
    .bind(&cleanup_jobs)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE invoices SET airlock_status = 'swept_to_cold', sweep_tx_hash = $2 WHERE id = $1",
    )
    .bind(&next_inv)
    .bind(rand_tx_hash())
    .execute(&pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn stress_08_shared_address_quarantine_race_delta_reorg_and_airlock_pool_producer() {
    let _guard = suite_lock().lock().await;
    let Some(pool) = connect_db_or_skip().await else {
        return;
    };
    let state = build_stress_state(pool.clone()).await;
    let cfg = AutoSweepConfig {
        enabled: true,
        daily_velocity_cap_usd_cents: 100_000_000,
        ..AutoSweepConfig::default()
    };
    let green_verdict = RiskVerdict {
        score: 0,
        band: RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };

    // --- Part A (Finding 1): 12 concurrent races between presweep gate approval on `inv_a` and
    //     peer quarantine on `inv_b` sharing the same canonical `airlock_pool` deposit address.
    //     Must NEVER deadlock and NEVER leave `job_a` in `signing` once peer quarantine commits! ---
    let mut part_a_cleanup_jobs: Vec<i64> = Vec::new();
    for iter in 0..12_usize {
        let shared_addr = format!("0x{}", hex::encode(&rand_32()[..20]));
        let (raw1, _, exp1, _) = create_hd_invoice(
            &state,
            Chain::Arbitrum,
            Asset::Usdc,
            4_000,
            &format!("s08-race-a-{iter}"),
        )
        .await;
        let (raw2, _, exp2, _) = create_hd_invoice(
            &state,
            Chain::Arbitrum,
            Asset::Usdc,
            4_100,
            &format!("s08-race-b-{iter}"),
        )
        .await;
        // Alternate `inv_a < inv_b` and `inv_a > inv_b` to exercise both ID orderings!
        let ((inv_a, exp_a), (inv_b, exp_b)) = if (iter % 2 == 0) == (raw1 < raw2) {
            ((raw1, exp1), (raw2, exp2))
        } else {
            ((raw2, exp2), (raw1, exp1))
        };
        // Place both invoices in `airlock_pool` sharing the same canonical deposit_address (mixed case on peer).
        let peer_addr = if iter % 2 == 0 {
            shared_addr.to_ascii_uppercase().replacen("0X", "0x", 1)
        } else {
            shared_addr.clone()
        };
        sqlx::query(
            "UPDATE invoices \
             SET airlock_mode = 'airlock_pool', deposit_address = $2, hd_derivation_index = NULL \
             WHERE id = $1",
        )
        .bind(&inv_a)
        .bind(&shared_addr)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE invoices \
             SET airlock_mode = 'airlock_pool', deposit_address = $2, hd_derivation_index = NULL \
             WHERE id = $1",
        )
        .bind(&inv_b)
        .bind(&peer_addr)
        .execute(&pool)
        .await
        .unwrap();

        let tx_a = make_transfer(
            Chain::Arbitrum,
            Asset::Usdc,
            CLEAN_SENDER,
            &shared_addr,
            exp_a,
        );
        let tx_b = make_transfer(
            Chain::Arbitrum,
            Asset::Usdc,
            CLEAN_SENDER,
            &peer_addr,
            exp_b,
        );
        repo::settle_transfer_with_risk_tx(
            &pool,
            &state.keys,
            &inv_a,
            &tx_a,
            &green_verdict,
            &[],
            None,
        )
        .await
        .unwrap();
        repo::settle_transfer_with_risk_tx(
            &pool,
            &state.keys,
            &inv_b,
            &tx_b,
            &green_verdict,
            &[],
            None,
        )
        .await
        .unwrap();

        let EnqueueSweepOutcome::Queued { job_id: job_a, .. } =
            enqueue_clean_sweep_job(&pool, &inv_a, COLD_VAULT_EVM, 0, 100_000, 40_000_000, &cfg)
                .await
                .unwrap()
        else {
            panic!("expected job_a queued in shared-address race iter={iter}");
        };
        part_a_cleanup_jobs.push(job_a);
        sqlx::query("UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id = $1")
            .bind(job_a)
            .execute(&pool)
            .await
            .unwrap();
        let claimed_a = claim_next_runnable_sweep_job(&pool, Chain::Arbitrum)
            .await
            .unwrap()
            .expect("expected job_a claimed");
        assert_eq!(claimed_a.id, job_a);

        // Explicit gate-first control on iter 0: prove that even when the presweep gate commits
        // `ApprovedForSigning` (`signing`) strictly BEFORE the peer quarantine commits, the
        // upgraded `abort_sweep_jobs_on_invoice_hold()` trigger atomically revokes `job_a` to
        // `aborted_quarantine`. Subsequent iterations exercise the concurrent Barrier(2) race.
        if iter == 0 {
            let dec = run_secondary_kyt_presweep_gate_with_config(&state, &claimed_a, &cfg)
                .await
                .expect("gate-first control should succeed");
            assert!(
                matches!(dec, PreSweepGateDecision::ApprovedForSigning { job_id } if job_id == job_a),
                "gate-first control must reach ApprovedForSigning before peer quarantine, got {dec:?}"
            );
            let pre_q_status: String =
                sqlx::query_scalar("SELECT status FROM sweep_jobs WHERE id = $1")
                    .bind(job_a)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(pre_q_status, "signing");

            sqlx::query(
                "UPDATE invoices \
                 SET status = 'quarantined_aml_hold', \
                     airlock_status = 'quarantined_burned', \
                     risk_score = 100, \
                     updated_at = NOW() \
                 WHERE id = $1",
            )
            .bind(&inv_b)
            .execute(&pool)
            .await
            .unwrap();
        } else if iter == 1 {
            // Deterministic lock-order overlap proof: hold `inv_b` with `FOR UPDATE`, spawn the
            // presweep gate for `claimed_a`, wait until the gate backend is visibly blocked on a
            // Lock in `pg_stat_activity`, and prove `job_a` is STILL unlocked (`FOR UPDATE NOWAIT`
            // succeeds) — confirming strict `invoices -> sweep_jobs` lock ordering!
            let mut holder_tx = pool.begin().await.unwrap();
            let _ = sqlx::query("SELECT id FROM invoices WHERE id = $1 FOR UPDATE")
                .bind(&inv_b)
                .fetch_one(&mut *holder_tx)
                .await
                .unwrap();

            let st1 = state.clone();
            let cfg1 = cfg.clone();
            let t_gate = tokio::spawn(async move {
                run_secondary_kyt_presweep_gate_with_config(&st1, &claimed_a, &cfg1).await
            });

            let mut observed_lock_wait = false;
            for _ in 0..200 {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) \
                     FROM pg_stat_activity \
                     WHERE datname = current_database() \
                       AND pid <> pg_backend_pid() \
                       AND wait_event_type = 'Lock'",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                if waiting > 0 {
                    observed_lock_wait = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            }
            assert!(
                observed_lock_wait,
                "deterministic lock-order control expected gate backend to wait on peer invoice lock"
            );

            // Prove `job_a` has NOT been locked before the invoice-family lock!
            let mut probe_tx = pool.begin().await.unwrap();
            let unlocked_job_id: i64 =
                sqlx::query_scalar("SELECT id FROM sweep_jobs WHERE id = $1 FOR UPDATE NOWAIT")
                    .bind(job_a)
                    .fetch_one(&mut *probe_tx)
                    .await
                    .expect("job_a must remain unlocked while gate waits on invoice-family lock!");
            assert_eq!(unlocked_job_id, job_a);
            probe_tx.rollback().await.unwrap();

            // Commit holder, join gate, then quarantine peer `inv_b` and verify `aborted_quarantine`.
            holder_tx.commit().await.unwrap();
            let dec = t_gate
                .await
                .expect("deterministic lock-order gate task panicked")
                .expect("deterministic lock-order gate should succeed");
            assert!(
                matches!(dec, PreSweepGateDecision::ApprovedForSigning { job_id } if job_id == job_a),
                "expected ApprovedForSigning after holder commit, got {dec:?}"
            );
            sqlx::query(
                "UPDATE invoices \
                 SET status = 'quarantined_aml_hold', \
                     airlock_status = 'quarantined_burned', \
                     risk_score = 100, \
                     updated_at = NOW() \
                 WHERE id = $1",
            )
            .bind(&inv_b)
            .execute(&pool)
            .await
            .unwrap();
        } else {
            let barrier = Arc::new(Barrier::new(2));
            let st1 = state.clone();
            let cfg1 = cfg.clone();
            let bar1 = barrier.clone();
            let t_gate = tokio::spawn(async move {
                bar1.wait().await;
                run_secondary_kyt_presweep_gate_with_config(&st1, &claimed_a, &cfg1).await
            });
            let pool2 = pool.clone();
            let inv_b_q = inv_b.clone();
            let bar2 = barrier.clone();
            let t_quar = tokio::spawn(async move {
                bar2.wait().await;
                sqlx::query(
                    "UPDATE invoices \
                     SET status = 'quarantined_aml_hold', \
                         airlock_status = 'quarantined_burned', \
                         risk_score = 100, \
                         updated_at = NOW() \
                     WHERE id = $1",
                )
                .bind(&inv_b_q)
                .execute(&pool2)
                .await
            });

            let gate_res = t_gate.await.expect("gate task panicked");
            let quar_res = t_quar.await.expect("quarantine task panicked");

            if let Err(ref err) = quar_res {
                assert!(
                    !is_pg_deadlock(err),
                    "DEADLOCK detected on peer quarantine iter={iter}: {err:?}"
                );
                panic!("peer quarantine failed iter={iter}: {err:?}");
            }
            if let Err(ref err) = gate_res {
                assert!(
                    !err.to_string().contains("40P01") && !err.to_string().contains("deadlock"),
                    "DEADLOCK detected on presweep gate iter={iter}: {err:?}"
                );
                panic!("presweep gate returned unexpected error iter={iter}: {err:?}");
            }
        }

        // Regardless of commit ordering, once peer `inv_b` is quarantined, `job_a` MUST NEVER be `signing`!
        let final_status: String =
            sqlx::query_scalar("SELECT status FROM sweep_jobs WHERE id = $1")
                .bind(job_a)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            final_status, "aborted_quarantine",
            "iter={iter}: peer shared-address quarantine MUST leave job_a in aborted_quarantine, never signing!"
        );
    }

    // --- Part B (Finding 3): Mode B producer MUST discover & enqueue clean TON `airlock_pool` invoices ---
    let wallets = state.wallets.load();
    let (ton_inv, _ton_quote) = repo::create_invoice_tx(
        &pool,
        &wallets,
        CreateInvoiceParams {
            merchant_id: "accsell_airlock_stress".to_owned(),
            external_order_id: Some(format!("s08-ton-pool-{}", hex::encode(&rand_32()[..8]))),
            payment_link_id: None,
            base_usd_cents: UsdCents::new(5_000).unwrap(),
            initial_rail: Some((
                PaymentRail {
                    chain: Chain::Ton,
                    asset: Asset::Usdt,
                },
                1_000_000,
            )),
            network_fee: QuotedNetworkFee::default(),
            return_url: None,
            order_context_title: None,
            order_context_image_url: None,
            masked_buyer_hint: None,
            creator_ip_hash: None,
        },
    )
    .await
    .expect("create TON airlock_pool invoice failed");
    assert_eq!(ton_inv.airlock_mode, "airlock_pool");
    let ton_addr = ton_inv.deposit_address.clone().expect("missing TON addr");
    let ton_exp: u128 = ton_inv.expected_atomic.as_deref().unwrap().parse().unwrap();
    let ton_tx = make_transfer(
        Chain::Ton,
        Asset::Usdt,
        &TonAddress::new(0, [0x77_u8; 32]).to_non_bounceable_uq(),
        &ton_addr,
        ton_exp,
    );
    repo::settle_transfer_with_risk_tx(
        &pool,
        &state.keys,
        &ton_inv.id,
        &ton_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .expect("settle TON airlock_pool invoice failed");
    let produced = enqueue_eligible_clean_invoices_once(&state, &cfg)
        .await
        .expect("producer pass for TON airlock_pool failed");
    assert!(
        produced >= 1,
        "Mode B producer must discover and enqueue clean TON airlock_pool invoices"
    );
    let ton_job_id: i64 = sqlx::query_scalar("SELECT id FROM sweep_jobs WHERE invoice_id = $1")
        .bind(&ton_inv.id)
        .fetch_one(&pool)
        .await
        .expect("TON airlock_pool invoice must have a queued sweep_job");
    // Retire TON fixture cleanly so it never lingers.
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'failed', last_error = 'stress_08_ton_cleanup' WHERE id = $1",
    )
    .bind(ton_job_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE invoices SET airlock_status = 'swept_to_cold', sweep_tx_hash = $2 WHERE id = $1",
    )
    .bind(&ton_inv.id)
    .bind(rand_tx_hash())
    .execute(&pool)
    .await
    .unwrap();

    // --- Part C (Finding 2): Post-soak Delta Top-Up child reorg MUST pass child `ct.invoice_id` to
    //     `mark_invoice_reorged_tx` so child tx is marked reorged and parent enters `reorged_hold`! ---
    let child_block_num: u64 = 42_000_001;
    let orphaned_hash = "0x9999999999999999999999999999999999999999999999999999999999999999";
    let child_block_hex = format!("0x{child_block_num:x}");

    let spawn_mock_rpc = |child_hex: String| async move {
        let app = Router::new().route(
            "/",
            post(move |Json(req): Json<serde_json::Value>| {
                let c_hex = child_hex.clone();
                async move {
                    let param_blk = req
                        .get("params")
                        .and_then(|p| p.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let hash = if param_blk.eq_ignore_ascii_case(&c_hex) {
                        orphaned_hash
                    } else {
                        CANONICAL_BLOCK_HASH
                    };
                    Json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": { "hash": hash }
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    };

    let (rpc_url_1, rpc_h1) = spawn_mock_rpc(child_block_hex.clone()).await;
    let (rpc_url_2, rpc_h2) = spawn_mock_rpc(child_block_hex).await;

    let mut rpc_state_inner = Arc::try_unwrap(build_stress_state(pool.clone()).await)
        .expect("fresh stress state must have single owner");
    rpc_state_inner.rpc_pools.insert(
        Chain::Base,
        ChainRpcPool {
            chain: Chain::Base,
            providers: vec![
                ProviderEndpoint {
                    name: "mock_reorg_1".to_owned(),
                    url: rpc_url_1,
                },
                ProviderEndpoint {
                    name: "mock_reorg_2".to_owned(),
                    url: rpc_url_2,
                },
            ],
        },
    );
    let rpc_state = Arc::new(rpc_state_inner);

    let (parent_inv_id, parent_addr, parent_exp, _) = create_hd_invoice(
        &rpc_state,
        Chain::Base,
        Asset::Usdc,
        8_000,
        "s08-delta-reorg",
    )
    .await;
    // Parent receives 50% at canonical block 42_000_000 -> spawns Delta Top-Up child.
    let dp_tx1 = make_transfer(
        Chain::Base,
        Asset::Usdc,
        CLEAN_SENDER,
        &parent_addr,
        parent_exp / 2,
    );
    let dp_under = repo::settle_transfer_with_risk_tx(
        &pool,
        &rpc_state.keys,
        &parent_inv_id,
        &dp_tx1,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();
    let child_inv_id = dp_under
        .delta_topup_invoice_id
        .expect("must spawn delta top-up child");
    let child_row = repo::get_invoice_by_id(&pool, &child_inv_id)
        .await
        .unwrap()
        .unwrap();
    let child_addr = child_row.deposit_address.unwrap();
    let child_exp: u128 = child_row.expected_atomic.unwrap().parse().unwrap();

    // Child receives remaining 50% at block 42_000_001 (which the 2-of-2 RPC quorum now reports orphaned!).
    let mut child_tx = make_transfer(
        Chain::Base,
        Asset::Usdc,
        CLEAN_SENDER,
        &child_addr,
        child_exp,
    );
    child_tx.block_number = child_block_num;
    repo::settle_transfer_with_risk_tx(
        &pool,
        &rpc_state.keys,
        &child_inv_id,
        &child_tx,
        &green_verdict,
        &[],
        None,
    )
    .await
    .unwrap();

    // Enqueue parent, elevate to Yellow manual override (also exercises the Yellow override canonicality path!),
    // release override, claim, and run secondary KYT presweep gate!
    let EnqueueSweepOutcome::Queued {
        job_id: dp_job_id, ..
    } = enqueue_clean_sweep_job(
        &pool,
        &parent_inv_id,
        COLD_VAULT_EVM,
        0,
        100_000,
        80_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected delta parent sweep job queued");
    };
    sqlx::query(
        "UPDATE invoices SET risk_score = 45, airlock_status = 'pending_screening' WHERE id = $1",
    )
    .bind(&parent_inv_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE sweep_jobs \
         SET status = 'failed', \
             last_error = 'yellow_manual_review_hold:score=45', \
             soak_until = NOW() - INTERVAL '1 second' \
         WHERE id = $1",
    )
    .bind(dp_job_id)
    .execute(&pool)
    .await
    .unwrap();
    release_manual_review_sweep_job(
        &pool,
        dp_job_id,
        "compliance_reorg",
        "override before child block reorg check",
        &cfg,
    )
    .await
    .unwrap();

    let claimed_dp = claim_next_runnable_sweep_job(&pool, Chain::Base)
        .await
        .unwrap()
        .expect("should claim delta parent job");
    assert_eq!(claimed_dp.id, dp_job_id);
    assert!(claimed_dp.manual_override_approved);

    let reorg_decision = run_secondary_kyt_presweep_gate_with_config(&rpc_state, &claimed_dp, &cfg)
        .await
        .expect("canonicality reorg path must not error");
    assert_eq!(
        reorg_decision,
        PreSweepGateDecision::StaleOrCancelled {
            job_id: dp_job_id,
            current_status: "reorged_post_soak".to_owned(),
        }
    );

    // Child transfer MUST be marked reorged, BOTH child & parent MUST be `reorged_hold`,
    // and parent sweep job MUST be `cancelled_reorg`!
    let child_tx_reorged: bool =
        sqlx::query_scalar("SELECT reorged FROM chain_txs WHERE invoice_id = $1")
            .bind(&child_inv_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        child_tx_reorged,
        "orphaned Delta Top-Up child transfer MUST be marked reorged=TRUE"
    );
    let child_status: String = sqlx::query_scalar("SELECT status FROM invoices WHERE id = $1")
        .bind(&child_inv_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(child_status, "reorged_hold");
    let parent_status: String = sqlx::query_scalar("SELECT status FROM invoices WHERE id = $1")
        .bind(&parent_inv_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        parent_status, "reorged_hold",
        "child reorg MUST propagate reorged_hold to parent invoice"
    );
    let parent_job_status: String =
        sqlx::query_scalar("SELECT status FROM sweep_jobs WHERE id = $1")
            .bind(dp_job_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(parent_job_status, "cancelled_reorg");

    rpc_h1.abort();
    rpc_h2.abort();
    let _ = part_a_cleanup_jobs;
}

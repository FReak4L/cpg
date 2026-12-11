//! Live PostgreSQL 16 Adversarial Airlock Zero-Taint & Concurrency Stress Suite.
//!
//! Skips gracefully when `DATABASE_URL` is unset. Run live against PostgreSQL 16:
//! `DATABASE_URL=postgres://... cargo test -p cryptopay-server --test airlock_stress_e2e -- --nocapture`

#![allow(clippy::too_many_lines)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use cryptopay_chains::{FeeStore, OracleQuote, OracleSnapshot, OracleStore};
use cryptopay_crypto::{
    Argon2Gate, NonceReplayCache, SplitMasterKek, generate_random_secret_hex, sign_wallet_manifest,
};
use cryptopay_risk::{RiskBand, RiskVerdict, ThreatBloom};
use cryptopay_server::auto_sweep::{
    AutoSweepConfig, claim_next_runnable_sweep_job, enqueue_eligible_clean_invoices_once,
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
    IncomingSettlement {
        chain,
        asset,
        tx_hash: rand_tx_hash(),
        log_index: 0,
        ton_lt: None,
        ton_msg_hash: None,
        block_number: 42_000_000,
        block_hash: CANONICAL_BLOCK_HASH.to_owned(),
        block_timestamp: OffsetDateTime::now_utc(),
        from_address: Some(from.to_owned()),
        to_address: to.to_owned(),
        contract_address: if asset.is_stablecoin() {
            Some(BASE_USDC_CONTRACT.to_owned())
        } else {
            None
        },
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

    // Retire any stale prior-run Arbitrum fixtures so assertions are strictly scoped to this run.
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'failed', last_error = 'prior_stress_cleanup' \
         WHERE chain = 'arbitrum' AND status IN ('queued', 'prescreening')",
    )
    .execute(&pool)
    .await
    .unwrap();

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

    // Verify ZERO double-claims and exact 1-to-1 coverage of all 24 jobs!
    let claimed_vec = claimed_all.lock().await.clone();
    let expected_set: HashSet<i64> = job_ids.iter().copied().collect();
    let mut seen_set = HashSet::with_capacity(claimed_vec.len());
    for id in &claimed_vec {
        assert!(
            seen_set.insert(*id),
            "DOUBLE CLAIM DETECTED on sweep_job_id={id}!"
        );
    }
    assert_eq!(
        seen_set, expected_set,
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

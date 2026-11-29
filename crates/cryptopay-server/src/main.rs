use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use chrono::Utc;
use cryptopay_chains::{
    CHAINLINK_FEEDS, ChainCircuitBreaker, OracleQuote, OracleSnapshot, OracleStore, TonDualDexTwap,
    build_safe_http_client, default_mainnet_pools, fetch_chainlink_price_usd_micros,
    fetch_ton_dual_dex_price_usd_micros,
};
use cryptopay_crypto::{Argon2Gate, NonceReplayCache, SplitMasterKek};
use cryptopay_risk::ThreatBloom;
use cryptopay_server::guards::{
    GcraRateLimiter, NegativeTxidCache, SseConnectionTracker, TxidSingleflight,
};
use cryptopay_server::{
    AppState, RiskRuntimeConfig, RuntimeKeys, WalletRegistry, build_router, outbox, repo, watcher,
};
use cryptopay_types::{Asset, Chain};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{Mutex, RwLock, broadcast};
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Low-RAM Tokio runtime pinned to 2 workers & 4 blocking threads (`MemoryMax=96M` VPS profile)
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr: SocketAddr = std::env::var("CRYPTOPAY_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8090".to_owned())
        .parse()?;
    let database_url = std::env::var("DATABASE_URL")?;
    let wallets_path = PathBuf::from(
        std::env::var("CRYPTOPAY_WALLETS_TOML").unwrap_or_else(|_| "wallets.toml".to_owned()),
    );
    let wallets_sig_path = PathBuf::from(
        std::env::var("CRYPTOPAY_WALLETS_SIG").unwrap_or_else(|_| "wallets.toml.sig".to_owned()),
    );

    let keys = load_runtime_keys_from_env()?;
    let wallets = WalletRegistry::load_from_files(
        &keys.merchant_root_ed25519_pubkey,
        &wallets_path,
        &wallets_sig_path,
    )?;

    let pool = PgPoolOptions::new()
        .max_connections(8)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url)
        .await?;
    repo::ensure_schema(&pool).await?;

    let rpc_pools = default_mainnet_pools();
    let mut breakers = HashMap::with_capacity(rpc_pools.len());
    for (&chain, rpc_pool) in &rpc_pools {
        breakers.insert(chain, ChainCircuitBreaker::new(chain, &rpc_pool.providers, 3, 60));
    }

    let http_client = build_safe_http_client(Duration::from_secs(6))?;
    let argon2_gate = Argon2Gate::new();
    let dummy_argon2_phc = argon2_gate
        .hash_password("cryptopay_constant_time_dummy_guard_v54")
        .await?;
    let allowed_hosts: Vec<String> = std::env::var("CRYPTOPAY_ALLOWED_HOSTS")
        .ok()
        .map(|s| s.split(',').map(|x| x.trim().to_owned()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let pow_hmac_secret = load_or_derive_pow_secret(&keys.server_ed25519_seed);
    let risk_config = RiskRuntimeConfig::production_default(allowed_hosts, pow_hmac_secret, dummy_argon2_phc);
    let initial_bloom = repo::rebuild_bloom_from_pg(&pool).await.unwrap_or_else(|_| ThreatBloom::new());

    let (sse_tx, _) = broadcast::channel(128);
    let state = Arc::new(AppState {
        pool,
        wallets: ArcSwap::from_pointee(wallets),
        oracle: OracleStore::new(),
        threat_bloom: ArcSwap::from_pointee(initial_bloom),
        risk_config,
        kyt_credentials: RwLock::new(None),
        rpc_pools,
        breakers: RwLock::new(breakers),
        http_client,
        keys,
        argon2_gate,
        public_limiter: GcraRateLimiter::new(120, 30),
        txid_limiter: GcraRateLimiter::new(20, 5),
        negative_txid_cache: NegativeTxidCache::new(),
        txid_singleflight: TxidSingleflight::new(),
        sse_tracker: Arc::new(SseConnectionTracker::new()),
        bridge_replay_cache: Mutex::new(NonceReplayCache::new()),
        admin_last_totp_step: Mutex::new(HashMap::new()),
        sse_tx,
    });

    spawn_background_loops(state.clone());

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    eprintln!("cryptopay-server listening on http://{bind_addr}");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn load_or_derive_pow_secret(server_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    if let Ok(arr) = decode_hex_32("CRYPTOPAY_POW_HMAC_SECRET_HEX") {
        return Zeroizing::new(arr);
    }
    let mut h = Sha256::new();
    h.update(b"cryptopay:pow_hmac_secret:v1:");
    h.update(server_seed);
    Zeroizing::new(h.finalize().into())
}

fn spawn_background_loops(state: Arc<AppState>) {
    // 1. Decentralized Zero-CEX Oracle Refresh Loop (every 45s)
    let oracle_state = state.clone();
    tokio::spawn(async move {
        let mut ton_twap = TonDualDexTwap::new();
        loop {
            refresh_zero_cex_oracles(&oracle_state, &mut ton_twap).await;
            tokio::time::sleep(Duration::from_secs(45)).await;
        }
    });

    // 2. Transactional Ed25519 Webhook Outbox Worker with Threat-Domain Egress Guard (every 5s)
    let outbox_state = state.clone();
    tokio::spawn(async move {
        loop {
            let _ = outbox::process_due_webhooks_guarded(
                &outbox_state.pool,
                &outbox_state.http_client,
                &outbox_state.keys.server_ed25519_seed,
                16,
                Some(&outbox_state.threat_bloom),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    // 3. Stale Invoice Expiry Sweeper (every 15s — frees active unique-amount slots immediately!)
    let exp_state = state.clone();
    tokio::spawn(async move {
        loop {
            let _ = watcher::run_expiry_sweeper_once(&exp_state).await;
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });

    // 4. Demand-Only On-Chain Poller (every 12s — 0 RPC calls when idle!)
    let poll_state = state.clone();
    tokio::spawn(async move {
        loop {
            let _ = watcher::run_demand_poller_once(&poll_state).await;
            tokio::time::sleep(Duration::from_secs(12)).await;
        }
    });

    // 5. Post-Confirmation High-Value Reorg Monitor (every 60s for >= $500 confirmed < 15m!)
    let reorg_state = state.clone();
    tokio::spawn(async move {
        loop {
            let _ = watcher::run_reorg_monitor_once(&reorg_state).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });

    // 6. Permissive Threat-Intel Feed Syncer (every 6h — streaming 5 MiB cap + 256 KiB Bloom swap!)
    let feed_state = state;
    tokio::spawn(async move {
        loop {
            let _ = watcher::run_threat_feed_sync_once(&feed_state).await;
            tokio::time::sleep(Duration::from_hours(6)).await;
        }
    });
}

async fn refresh_zero_cex_oracles(state: &AppState, ton_twap: &mut TonDualDexTwap) {
    let now_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
    let mut quotes = state.oracle.snapshot().quotes.clone();

    for spec in CHAINLINK_FEEDS {
        let Some(pool) = state.rpc_pools.get(&spec.chain) else { continue };
        if let Ok(q) = fetch_chainlink_price_usd_micros(&state.http_client, &pool.providers, spec, now_unix).await {
            quotes.insert(
                spec.asset,
                OracleQuote {
                    asset: spec.asset,
                    price_usd_micros: q.value,
                    updated_at_unix: now_unix,
                    source: format!("chainlink:{}", q.agreed_providers.join("+")),
                },
            );
        }
    }

    if let Some(ton_pool) = state.rpc_pools.get(&Chain::Ton)
        && let (Some(tc), Some(ta)) = (
            ton_pool.providers.iter().find(|p| p.name.contains("toncenter")),
            ton_pool.providers.iter().find(|p| p.name.contains("tonapi")),
        )
        && let Ok((ston_p, dedust_p)) =
            fetch_ton_dual_dex_price_usd_micros(&state.http_client, &tc.url, &ta.url).await
        && let Ok(median_p) = ton_twap.record_dual_dex_quote(ston_p, dedust_p)
    {
        quotes.insert(
            Asset::Ton,
            OracleQuote {
                asset: Asset::Ton,
                price_usd_micros: median_p,
                updated_at_unix: now_unix,
                source: "ton_dual_dex:stonfi+dedust".to_owned(),
            },
        );
    }

    state.oracle.update(OracleSnapshot { quotes, refreshed_at_unix: now_unix });
}

fn load_runtime_keys_from_env() -> Result<RuntimeKeys, Box<dyn std::error::Error>> {
    let merchant_root_ed25519_pubkey = decode_hex_32("CRYPTOPAY_MERCHANT_ROOT_PUBKEY_HEX")?;
    let bridge_ed25519_verifying_pubkey = decode_hex_32("CRYPTOPAY_BRIDGE_VERIFYING_PUBKEY_HEX")?;
    let server_ed25519_seed = Zeroizing::new(decode_hex_32("CRYPTOPAY_SERVER_ED25519_SEED_HEX")?);
    let server_ed25519_pubkey = SigningKey::from_bytes(&server_ed25519_seed).verifying_key().to_bytes();

    let share_a = Zeroizing::new(std::env::var("CRYPTOPAY_KEK_SHARE_A")?);
    let share_b = Zeroizing::new(std::env::var("CRYPTOPAY_KEK_SHARE_B")?);
    let split_kek = SplitMasterKek::combine(share_a.as_bytes(), share_b.as_bytes())?;

    let public_base_url = std::env::var("CRYPTOPAY_PUBLIC_BASE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8090".to_owned());
    let webhook_target_url = std::env::var("CRYPTOPAY_WEBHOOK_URL").ok().filter(|s| !s.is_empty());

    Ok(RuntimeKeys {
        merchant_root_ed25519_pubkey,
        bridge_ed25519_verifying_pubkey,
        server_ed25519_seed,
        server_ed25519_pubkey,
        split_kek,
        public_base_url,
        webhook_target_url,
    })
}

fn decode_hex_32(var_name: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let raw = Zeroizing::new(std::env::var(var_name)?);
    let mut arr = [0_u8; 32];
    hex::decode_to_slice(raw.trim(), &mut arr)?;
    Ok(arr)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

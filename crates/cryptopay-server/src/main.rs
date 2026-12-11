use std::collections::HashMap;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use cryptopay_chains::{
    CHAINLINK_FEEDS, ChainCircuitBreaker, FALLBACK_STABLECOIN_FEEDS, FeeStore, OracleQuote,
    OracleSnapshot, OracleStore, TonDualDexTwap, build_safe_http_client, default_mainnet_pools,
    fetch_chainlink_price_usd_micros, fetch_ton_dual_dex_price_usd_micros, poll_chain_fee_sample,
    validate_public_url,
};
use cryptopay_crypto::{
    Argon2Gate, NonceReplayCache, SplitMasterKek, encrypt_record, format_totp_otpauth_uri,
    generate_random_secret_hex, generate_totp_secret, totp_secret_to_base32,
};
use cryptopay_risk::{KytCredentials, KytProviderKind, ThreatBloom};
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
use time::OffsetDateTime;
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("seed-admin") {
        return run_seed_admin(&args[1..]).await;
    }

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
        .max_connections(16)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url)
        .await?;
    repo::ensure_schema(&pool).await?;

    let rpc_pools = default_mainnet_pools();
    let mut breakers = HashMap::with_capacity(rpc_pools.len());
    for (&chain, rpc_pool) in &rpc_pools {
        breakers.insert(
            chain,
            ChainCircuitBreaker::new(chain, &rpc_pool.providers, 3, 60),
        );
    }

    let http_client = build_safe_http_client(Duration::from_secs(6))?;
    let argon2_gate = Argon2Gate::new();
    let dummy_secret = generate_random_secret_hex()?;
    let dummy_argon2_phc = argon2_gate.hash_password(&dummy_secret).await?;
    let allowed_hosts: Vec<String> = std::env::var("CRYPTOPAY_ALLOWED_HOSTS")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_owned())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let pow_hmac_secret = load_or_derive_pow_secret(&keys.server_ed25519_seed);
    let mut risk_config =
        RiskRuntimeConfig::production_default(allowed_hosts, pow_hmac_secret, dummy_argon2_phc);
    let kyt_creds = load_optional_kyt_from_env(&mut risk_config)?;
    let initial_bloom = repo::rebuild_bloom_from_pg(&pool)
        .await
        .unwrap_or_else(|_| ThreatBloom::new());

    let (sse_tx, _) = broadcast::channel(128);
    let state = Arc::new(AppState {
        pool,
        wallets: ArcSwap::from_pointee(wallets),
        oracle: OracleStore::new(),
        fees: FeeStore::new(),
        threat_bloom: ArcSwap::from_pointee(initial_bloom),
        risk_config,
        kyt_credentials: RwLock::new(kyt_creds),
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

    let fees_primed =
        tokio::time::timeout(Duration::from_secs(3), refresh_live_network_fees(&state))
            .await
            .is_ok();
    spawn_background_loops(state.clone(), fees_primed);

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    eprintln!("cryptopay-server listening on http://{bind_addr}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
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

fn spawn_background_loops(state: Arc<AppState>, fees_primed: bool) {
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

    // 6. Permissive Threat-Intel Feed Syncer (every 15m with ETag conditional caching + 256 KiB Bloom swap!)
    let feed_state = state.clone();
    tokio::spawn(async move {
        loop {
            let _ = watcher::run_threat_feed_sync_once(&feed_state).await;
            tokio::time::sleep(Duration::from_mins(15)).await;
        }
    });

    // 7. Live On-Chain Network Fee & Congestion Poller (every 30s — lock-free ArcSwap updates!)
    let gas_state = state.clone();
    tokio::spawn(async move {
        if fees_primed {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        loop {
            refresh_live_network_fees(&gas_state).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    // 8. Opt-in Mode B Airlock Pre-Sweep Queue & Secondary KYT Worker (disabled by default; Mode A stays default)
    let auto_sweep_cfg = cryptopay_server::auto_sweep::AutoSweepConfig::from_env();
    if auto_sweep_cfg.enabled {
        eprintln!(
            "Airlock Mode B pre-sweep screening & queue worker enabled (soak_secs={} max_gas_bps={} daily_cap_usd_cents={} signer_configured={}; signing/broadcast delegated to isolated cryptopay-signer)",
            auto_sweep_cfg.effective_soak_secs(),
            auto_sweep_cfg.effective_max_gas_bps(),
            auto_sweep_cfg.daily_velocity_cap_usd_cents,
            auto_sweep_cfg.signer_base_url.is_some(),
        );
        let sweep_state = state;
        tokio::spawn(async move {
            loop {
                if let Err(err) = cryptopay_server::auto_sweep::run_auto_sweep_tick_once(
                    &sweep_state,
                    &auto_sweep_cfg,
                )
                .await
                {
                    eprintln!("auto_sweep tick error: {err:?}");
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
    } else {
        eprintln!(
            "Airlock sweep mode: Mode A (air-gapped offline manifest; CRYPTOPAY_AUTO_SWEEP_ENABLED=false)"
        );
    }
}

async fn refresh_live_network_fees(state: &AppState) {
    let now_unix = u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    let mut set = tokio::task::JoinSet::new();
    for (&chain, pool) in &state.rpc_pools {
        let client = state.http_client.clone();
        let providers = pool.providers.clone();
        let names: Vec<String> = providers.iter().map(|p| p.name.clone()).collect();
        set.spawn(async move {
            let started = std::time::Instant::now();
            let sample = poll_chain_fee_sample(&client, chain, &providers, now_unix).await;
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            (chain, names, sample, elapsed_ms)
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok((chain, names, sample_opt, elapsed_ms)) = res {
            let mut breakers = state.breakers.write().await;
            if let Some(sample) = sample_opt {
                if let Some(br) = breakers.get_mut(&chain) {
                    for name in &names {
                        br.record_success_with_latency(name, elapsed_ms);
                    }
                }
                state.fees.upsert_sample(sample);
            } else if let Some(br) = breakers.get_mut(&chain) {
                for name in &names {
                    br.record_failure(name, now_unix);
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn refresh_zero_cex_oracles(state: &AppState, ton_twap: &mut TonDualDexTwap) {
    let now_unix = u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    let mut quotes = state.oracle.snapshot().quotes.clone();

    let mut refreshed_assets = std::collections::HashSet::new();
    let mut depegged_assets = std::collections::HashSet::new();
    for spec in CHAINLINK_FEEDS {
        let Some(pool) = state.rpc_pools.get(&spec.chain) else {
            continue;
        };
        match fetch_chainlink_price_usd_micros(&state.http_client, &pool.providers, spec, now_unix)
            .await
        {
            Ok(q) => {
                if let Some(br) = state.breakers.write().await.get_mut(&spec.chain) {
                    for name in &q.agreed_providers {
                        br.record_success(name);
                    }
                }
                refreshed_assets.insert(spec.asset);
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
            Err(cryptopay_chains::ChainError::OracleOutOfBounds(_)) => {
                // Immediately evict depegged/out-of-corridor quotes so stale pre-depeg quotes
                // cannot stay active for up to 600s!
                quotes.remove(&spec.asset);
                depegged_assets.insert(spec.asset);
            }
            Err(_) => {}
        }
    }

    // Multi-chain Chainlink fallback for USDT/USDC (BSC & Arbitrum feeds) so an Ethereum RPC outage
    // NEVER causes USDT or USDC rails to vanish from the checkout page (skipped if primary proved depeg!).
    for spec in FALLBACK_STABLECOIN_FEEDS {
        if refreshed_assets.contains(&spec.asset) || depegged_assets.contains(&spec.asset) {
            continue;
        }
        let Some(pool) = state.rpc_pools.get(&spec.chain) else {
            continue;
        };
        match fetch_chainlink_price_usd_micros(&state.http_client, &pool.providers, spec, now_unix)
            .await
        {
            Ok(q) => {
                refreshed_assets.insert(spec.asset);
                quotes.insert(
                    spec.asset,
                    OracleQuote {
                        asset: spec.asset,
                        price_usd_micros: q.value,
                        updated_at_unix: now_unix,
                        source: format!(
                            "chainlink_fb:{}:{}",
                            spec.chain.as_str(),
                            q.agreed_providers.join("+")
                        ),
                    },
                );
            }
            Err(cryptopay_chains::ChainError::OracleOutOfBounds(_)) => {
                quotes.remove(&spec.asset);
                depegged_assets.insert(spec.asset);
            }
            Err(_) => {}
        }
    }

    if let Some(ton_pool) = state.rpc_pools.get(&Chain::Ton)
        && let (Some(tc), Some(ta)) = (
            ton_pool
                .providers
                .iter()
                .find(|p| p.name.contains("toncenter")),
            ton_pool
                .providers
                .iter()
                .find(|p| p.name.contains("tonapi")),
        )
        && let Ok((ston_p, dedust_p)) =
            fetch_ton_dual_dex_price_usd_micros(&state.http_client, &tc.url, &ta.url).await
    {
        match ton_twap.record_dual_dex_quote(ston_p, dedust_p) {
            Ok(median_p) => {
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
            Err(
                cryptopay_chains::ChainError::OracleSpreadTooWide { .. }
                | cryptopay_chains::ChainError::OracleOutOfBounds(_),
            ) => {
                quotes.remove(&Asset::Ton);
            }
            Err(_) => {}
        }
    }

    state.oracle.update(OracleSnapshot {
        quotes,
        refreshed_at_unix: now_unix,
    });
}

fn load_runtime_keys_from_env() -> Result<RuntimeKeys, Box<dyn std::error::Error>> {
    let merchant_root_ed25519_pubkey = decode_hex_32("CRYPTOPAY_MERCHANT_ROOT_PUBKEY_HEX")?;
    let bridge_ed25519_verifying_pubkey = decode_hex_32("CRYPTOPAY_BRIDGE_VERIFYING_PUBKEY_HEX")?;
    let server_ed25519_seed = Zeroizing::new(decode_hex_32("CRYPTOPAY_SERVER_ED25519_SEED_HEX")?);
    let server_ed25519_pubkey = SigningKey::from_bytes(&server_ed25519_seed)
        .verifying_key()
        .to_bytes();

    let share_a = Zeroizing::new(std::env::var("CRYPTOPAY_KEK_SHARE_A")?);
    let share_b = Zeroizing::new(std::env::var("CRYPTOPAY_KEK_SHARE_B")?);
    let split_kek = SplitMasterKek::combine(share_a.as_bytes(), share_b.as_bytes())?;

    let public_base_url = std::env::var("CRYPTOPAY_PUBLIC_BASE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8090".to_owned());
    let webhook_target_url = std::env::var("CRYPTOPAY_WEBHOOK_URL")
        .ok()
        .filter(|s| !s.is_empty());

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

/// Optional commercial KYT loader (disabled `$0/month` by default when `CRYPTOPAY_KYT_PROVIDER` is unset).
fn load_optional_kyt_from_env(
    risk_config: &mut RiskRuntimeConfig,
) -> Result<Option<KytCredentials>, Box<dyn std::error::Error>> {
    let Ok(provider_raw) = std::env::var("CRYPTOPAY_KYT_PROVIDER") else {
        return Ok(None);
    };
    let trimmed = provider_raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let kind = match trimmed.as_str() {
        "amlbot" => KytProviderKind::AmlBot,
        "misttrack" => KytProviderKind::MistTrack,
        other => {
            return Err(format!(
                "unsupported CRYPTOPAY_KYT_PROVIDER '{other}' (expected amlbot|misttrack)"
            )
            .into());
        }
    };
    let endpoint_url = std::env::var("CRYPTOPAY_KYT_ENDPOINT_URL")?;
    validate_public_url(&endpoint_url)?;
    let api_key = Zeroizing::new(std::env::var("CRYPTOPAY_KYT_API_KEY")?);
    if api_key.trim().is_empty() {
        return Err(
            "CRYPTOPAY_KYT_API_KEY cannot be empty when CRYPTOPAY_KYT_PROVIDER is set".into(),
        );
    }
    risk_config.kyt_policy.enabled = true;
    if let Ok(min_raw) = std::env::var("CRYPTOPAY_KYT_MIN_USD_CENTS")
        && let Ok(min_cents) = min_raw.trim().parse::<u64>()
    {
        risk_config.kyt_policy.min_usd_cents = min_cents;
    }
    if let Ok(skip_raw) = std::env::var("CRYPTOPAY_KYT_SKIP_VERIFIED_CEX") {
        risk_config.kyt_policy.skip_verified_cex = !matches!(
            skip_raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no"
        );
    }
    Ok(Some(KytCredentials {
        kind,
        endpoint_url: endpoint_url.trim().to_owned(),
        api_key,
    }))
}

/// Bootstraps or rotates an Admin Console user (`cryptopay-server seed-admin --username <user>`).
/// Reads password from `CRYPTOPAY_ADMIN_PASSWORD` or stdin (never CLI flags), stores Argon2id PHC +
/// `SplitMasterKek`-encrypted 160-bit TOTP secret, and prints Base32 + `otpauth://` URI for 2FA apps.
async fn run_seed_admin(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut username = String::from("admin");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--username" && i + 1 < args.len() {
            username = args[i + 1].trim().to_owned();
            i += 2;
        } else {
            return Err(format!(
                "unknown argument '{}' (usage: cryptopay-server seed-admin [--username <name>])",
                args[i]
            )
            .into());
        }
    }
    if username.is_empty()
        || username.len() > 64
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("username must be 1..=64 ASCII alphanumeric/._- characters".into());
    }

    let password = if let Ok(p) = std::env::var("CRYPTOPAY_ADMIN_PASSWORD") {
        Zeroizing::new(p.trim_end_matches(['\r', '\n']).to_owned())
    } else {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut buf)?;
        Zeroizing::new(buf.lines().next().unwrap_or("").to_owned())
    };
    if password.len() < 12 || password.len() > 128 {
        return Err("admin password must be 12..=128 characters".into());
    }

    let database_url = std::env::var("DATABASE_URL")?;
    let share_a = Zeroizing::new(std::env::var("CRYPTOPAY_KEK_SHARE_A")?);
    let share_b = Zeroizing::new(std::env::var("CRYPTOPAY_KEK_SHARE_B")?);
    let split_kek = SplitMasterKek::combine(share_a.as_bytes(), share_b.as_bytes())?;

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await?;
    repo::ensure_schema(&pool).await?;

    let phc = Argon2Gate::new().hash_password(&password).await?;
    let totp_secret = Zeroizing::new(generate_totp_secret()?);
    let aad = format!("admin_totp:{username}");
    let totp_encrypted = encrypt_record(&split_kek, aad.as_bytes(), &totp_secret)?;

    repo::create_admin_user(&pool, &username, &phc, &totp_encrypted).await?;

    let b32 = Zeroizing::new(totp_secret_to_base32(&totp_secret));
    let uri = Zeroizing::new(format_totp_otpauth_uri(&username, &totp_secret));
    println!("ADMIN_SEEDED status=ok");
    println!("TOTP_SECRET_BASE32={}", b32.as_str());
    println!("TOTP_OTPAUTH_URI={}", uri.as_str());
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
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

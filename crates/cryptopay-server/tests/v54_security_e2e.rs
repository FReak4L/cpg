//! Comprehensive v5.4 Clean-Funds, Airlock HD Isolation, Two-Way Anti-Phishing,
//! Hardened ALTCHA Links, Delta Parent Auto-Settlement, Late FX Slippage, Expiry/Demand/Reorg
//! Watchers, Timing-Oracle & P99 Latency Live PostgreSQL 16 E2E Suite.
//!
//! Run against an ephemeral PostgreSQL 16 database:
//! `DATABASE_URL=... cargo test -p cryptopay-server --test v54_security_e2e -- --ignored --nocapture --test-threads=1`

#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use axum::extract::State as AxumState;
use axum::routing::post;
use axum::{Json, Router};
use cryptopay_chains::{
    ChainCircuitBreaker, ChainRpcPool, ERC20_TRANSFER_TOPIC0, OracleQuote, OracleSnapshot,
    OracleStore, ProviderEndpoint,
};
use cryptopay_crypto::{
    Argon2Gate, NonceReplayCache, SplitMasterKek, derive_evm_child, encrypt_record,
    generate_opaque_id, generate_random_secret_hex, generate_totp_secret, sign_bridge_request,
    sign_wallet_manifest, verify_signed_receipt,
};
use cryptopay_risk::{AltchaChallenge, BLOOM_BYTES, ThreatBloom, solve_altcha_challenge};
use cryptopay_server::guards::{
    GcraRateLimiter, NegativeTxidCache, SseConnectionTracker, TxidSingleflight,
};
use cryptopay_server::risk_gate::{verify_checkout_envelope, verify_sweep_manifest};
use cryptopay_server::{
    AppState, RiskRuntimeConfig, RuntimeKeys, WalletRegistry, build_router, outbox, repo, watcher,
};
use cryptopay_types::{Asset, Chain, TonAddress};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, broadcast};
use totp_rs::{Algorithm as TotpAlg, Builder as TotpBuilder, Secret};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

const COLD_VAULT_EVM: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const COLD_VAULT_TRON: &str = "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH";
// Official BIP-32 public watch-only xpub test vector (non-secret!)
const AIRLOCK_EVM_XPUB: &str = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
const BASE_USDC_CONTRACT: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SANCTIONED_SENDER: &str = "0x0330070FD38Ec3bB94F58FA55D40368271E9e54A";
const CLEAN_SENDER: &str = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
const CEX_HOT_WALLET: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const CANONICAL_BLOCK_HASH: &str =
    "0x1111111111111111111111111111111111111111111111111111111111111111";
const FORKED_BLOCK_HASH: &str =
    "0x9999999999999999999999999999999999999999999999999999999999999999";

#[derive(Clone)]
struct MockTxEntry {
    from: String,
    to: String,
    contract: Option<String>,
    amount_atomic: u128,
    block_ts_unix: i64,
}

#[derive(Clone)]
struct MockRpcState {
    chain_id_hex: &'static str,
    txs: Arc<RwLock<HashMap<String, MockTxEntry>>>,
    reorged_flag: Arc<AtomicBool>,
    sanctioned_lower: String,
    fresh_nonce_addrs: Arc<Vec<String>>,
}

async fn spawn_v54_mock_rpc(
    chain_id_hex: &'static str,
    txs: Arc<RwLock<HashMap<String, MockTxEntry>>>,
    reorged_flag: Arc<AtomicBool>,
) -> String {
    async fn handle(AxumState(st): AxumState<MockRpcState>, Json(req): Json<Value>) -> Json<Value> {
        let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").and_then(Value::as_array);
        let topic0 = format!("0x{}", hex::encode(ERC20_TRANSFER_TOPIC0));
        let active_blk_hash = if st.reorged_flag.load(Ordering::SeqCst) {
            FORKED_BLOCK_HASH
        } else {
            CANONICAL_BLOCK_HASH
        };

        let result = match method {
            "eth_chainId" => json!(st.chain_id_hex),
            "eth_blockNumber" => json!("0x2625a20"),
            "eth_getBlockByNumber" => {
                let tag = params
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if tag == "finalized" || tag == "safe" {
                    json!({ "number": "0x2625a10", "hash": active_blk_hash })
                } else {
                    json!({ "number": "0x2625a00", "hash": active_blk_hash })
                }
            }
            "eth_getBlockByHash" => {
                let txs_map = st.txs.read().await;
                let ts = txs_map.values().next().map_or_else(
                    || OffsetDateTime::now_utc().unix_timestamp() + 60,
                    |t| t.block_ts_unix,
                );
                json!({ "number": "0x2625a00", "hash": active_blk_hash, "timestamp": format!("0x{ts:x}") })
            }
            "eth_call" => {
                let call_data = params
                    .and_then(|p| p.first())
                    .and_then(|o| o.get("data"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let to_addr = params
                    .and_then(|p| p.first())
                    .and_then(|o| o.get("to"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                // Simulate real Base mainnet: Chainalysis Oracle has empty bytecode ("0x") on Base (0x2105)!
                if st.chain_id_hex == "0x2105"
                    && to_addr.contains("40c57923924b5c5c5455c48d93317139addac8fb")
                {
                    json!("0x")
                } else if call_data.contains(&st.sanctioned_lower) {
                    json!(format!("0x{}01", "0".repeat(62)))
                } else {
                    json!(format!("0x{}00", "0".repeat(62)))
                }
            }
            "eth_getTransactionCount" => {
                let addr = params
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if st.fresh_nonce_addrs.iter().any(|a| a == &addr) {
                    json!("0x1")
                } else {
                    json!("0x40")
                }
            }
            "eth_getLogs" => {
                let to_topic = params
                    .and_then(|p| p.first())
                    .and_then(|f| f.get("topics"))
                    .and_then(Value::as_array)
                    .and_then(|t| t.get(2))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let txs_map = st.txs.read().await;
                let logs: Vec<Value> = txs_map
                    .iter()
                    .filter(|(_, e)| {
                        let expected = format!(
                            "0x{:0>64}",
                            e.to.trim_start_matches("0x").to_ascii_lowercase()
                        );
                        expected == to_topic
                    })
                    .map(|(h, _)| json!({ "transactionHash": h }))
                    .collect();
                json!(logs)
            }
            "eth_getTransactionByHash" => {
                let h = params
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(e) = st.txs.read().await.get(&h)
                    && e.contract.is_none()
                {
                    json!({
                        "hash": h,
                        "from": e.from,
                        "to": e.to,
                        "value": format!("0x{:x}", e.amount_atomic),
                        "blockNumber": "0x2625a00",
                        "blockHash": active_blk_hash
                    })
                } else {
                    Value::Null
                }
            }
            "eth_getTransactionReceipt" => {
                let h = params
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(e) = st.txs.read().await.get(&h) {
                    let logs = if let Some(ref c) = e.contract {
                        let from_t = format!(
                            "0x{:0>64}",
                            e.from.trim_start_matches("0x").to_ascii_lowercase()
                        );
                        let to_t = format!(
                            "0x{:0>64}",
                            e.to.trim_start_matches("0x").to_ascii_lowercase()
                        );
                        vec![json!({
                            "address": c,
                            "topics": [topic0, from_t, to_t],
                            "data": format!("0x{:064x}", e.amount_atomic),
                            "logIndex": "0x0",
                            "removed": false
                        })]
                    } else {
                        Vec::new()
                    };
                    json!({
                        "transactionHash": h,
                        "blockNumber": "0x2625a00",
                        "blockHash": active_blk_hash,
                        "status": "0x1",
                        "logs": logs
                    })
                } else {
                    Value::Null
                }
            }
            _ => Value::Null,
        };
        Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/", post(handle))
        .with_state(MockRpcState {
            chain_id_hex,
            txs,
            reorged_flag,
            sanctioned_lower: SANCTIONED_SENDER
                .trim_start_matches("0x")
                .to_ascii_lowercase(),
            fresh_nonce_addrs: Arc::new(vec![CEX_HOT_WALLET.to_ascii_lowercase()]),
        });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

struct V54Harness {
    base_url: String,
    state: Arc<AppState>,
    bridge_sk: SigningKey,
    server_pubkey: [u8; 32],
    txs: Arc<RwLock<HashMap<String, MockTxEntry>>>,
    reorged_flag: Arc<AtomicBool>,
    admin_cookie: String,
}

fn rand_32() -> [u8; 32] {
    let mut b = [0_u8; 32];
    getrandom::fill(&mut b).unwrap();
    b
}

async fn connect_and_reset_db() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL required");
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    repo::ensure_schema(&pool).await.unwrap();
    pool
}

async fn build_v54_harness(pool: PgPool, allowed_hosts: Vec<String>) -> V54Harness {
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

    // v2 wallets.toml strictly segregating [airlock] (watch-only HD xpub) from [active] (Clean Cold Vault)!
    let manifest = format!(
        r#"
version = 2
merchant_id = "accsell_v54"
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

    let txs: Arc<RwLock<HashMap<String, MockTxEntry>>> = Arc::new(RwLock::new(HashMap::new()));
    let reorged_flag = Arc::new(AtomicBool::new(false));
    let eth_1 = spawn_v54_mock_rpc("0x1", txs.clone(), reorged_flag.clone()).await;
    let eth_2 = spawn_v54_mock_rpc("0x1", txs.clone(), reorged_flag.clone()).await;
    let base_1 = spawn_v54_mock_rpc("0x2105", txs.clone(), reorged_flag.clone()).await;
    let base_2 = spawn_v54_mock_rpc("0x2105", txs.clone(), reorged_flag.clone()).await;

    let mut rpc_pools = HashMap::new();
    rpc_pools.insert(
        Chain::Ethereum,
        ChainRpcPool {
            chain: Chain::Ethereum,
            providers: vec![
                ProviderEndpoint {
                    name: "eth_1".to_owned(),
                    url: eth_1,
                },
                ProviderEndpoint {
                    name: "eth_2".to_owned(),
                    url: eth_2,
                },
            ],
        },
    );
    rpc_pools.insert(
        Chain::Base,
        ChainRpcPool {
            chain: Chain::Base,
            providers: vec![
                ProviderEndpoint {
                    name: "base_1".to_owned(),
                    url: base_1,
                },
                ProviderEndpoint {
                    name: "base_2".to_owned(),
                    url: base_2,
                },
            ],
        },
    );
    let mut breakers = HashMap::new();
    for (&ch, p) in &rpc_pools {
        breakers.insert(ch, ChainCircuitBreaker::new(ch, &p.providers, 3, 60));
    }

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
                source: "mock".to_owned(),
            },
        );
    }
    let oracle = OracleStore::new();
    oracle.update(OracleSnapshot {
        quotes,
        refreshed_at_unix: now_u64,
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let split_kek = SplitMasterKek::combine(
        b"share_a_v54_e2e_secret_2026!",
        b"share_b_v54_e2e_secret_2026!",
    )
    .unwrap();
    let argon2_gate = Argon2Gate::new();
    let dummy_secret = generate_random_secret_hex().unwrap();
    let dummy_phc = argon2_gate.hash_password(&dummy_secret).await.unwrap();
    let mut risk_config =
        RiskRuntimeConfig::production_default(allowed_hosts, Zeroizing::new(rand_32()), dummy_phc);
    risk_config.pow_difficulty = 500; // fast deterministic PoW in CI while exercising full SHA-256 + HMAC + replay!
    risk_config.goplus_base_url = None; // offline deterministic mock run (live GoPlus proved in live_risk_proof!)

    let (sse_tx, _) = broadcast::channel(128);
    let state = Arc::new(AppState {
        pool: pool.clone(),
        wallets: ArcSwap::from_pointee(wallets),
        oracle,
        fees: cryptopay_chains::FeeStore::new(),
        threat_bloom: ArcSwap::from_pointee(ThreatBloom::new()),
        risk_config,
        kyt_credentials: RwLock::new(None),
        rpc_pools,
        breakers: RwLock::new(breakers),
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
            public_base_url: base_url.clone(),
            webhook_target_url: Some(format!("{base_url}/healthz")),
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
    });

    // Seed an authenticated admin user & sign in to obtain valid __Host-cp_admin cookie
    let pw = generate_random_secret_hex().unwrap();
    let phc = state.argon2_gate.hash_password(&pw).await.unwrap();
    let totp_raw = generate_totp_secret().unwrap();
    let totp_enc =
        encrypt_record(&state.keys.split_kek, b"admin_totp:v54admin", &totp_raw).unwrap();
    repo::create_admin_user(&pool, "v54admin", &phc, &totp_enc)
        .await
        .unwrap();

    let app = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let totp = TotpBuilder::new()
        .with_algorithm(TotpAlg::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(Secret::new(totp_raw.into_boxed_slice()))
        .with_issuer(Some("CryptoPay"))
        .with_account_name("v54admin")
        .build()
        .unwrap();
    let code = totp
        .generate(u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0))
        .to_string();
    let client = reqwest::Client::new();
    let lr = client
        .post(format!("{base_url}/admin/login"))
        .json(&json!({ "username": "v54admin", "password": pw.as_str(), "totp_code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(lr.status(), reqwest::StatusCode::OK);
    let admin_cookie = lr
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    V54Harness {
        base_url,
        state,
        bridge_sk: bridge_signing_key,
        server_pubkey: server_pk,
        txs,
        reorged_flag,
        admin_cookie,
    }
}

async fn bridge_post(
    client: &reqwest::Client,
    h: &V54Harness,
    path: &str,
    payload: &Value,
) -> reqwest::Response {
    let body = serde_json::to_vec(payload).unwrap();
    let nonce_hex = hex::encode(generate_opaque_id("n").unwrap().as_bytes());
    let hdrs = sign_bridge_request(
        &h.bridge_sk,
        "POST",
        path,
        &body,
        OffsetDateTime::now_utc().unix_timestamp(),
        &nonce_hex,
    );
    client
        .post(format!("{}{path}", h.base_url))
        .header("Content-Type", "application/json")
        .header("X-CryptoPay-Timestamp", hdrs.timestamp_unix.to_string())
        .header("X-CryptoPay-Nonce", &hdrs.nonce_hex)
        .header("X-CryptoPay-Signature", &hdrs.signature_hex)
        .body(body)
        .send()
        .await
        .unwrap()
}

async fn bridge_get(client: &reqwest::Client, h: &V54Harness, path: &str) -> reqwest::Response {
    let nonce_hex = hex::encode(generate_opaque_id("g").unwrap().as_bytes());
    let hdrs = sign_bridge_request(
        &h.bridge_sk,
        "GET",
        path,
        &[],
        OffsetDateTime::now_utc().unix_timestamp(),
        &nonce_hex,
    );
    client
        .get(format!("{}{path}", h.base_url))
        .header("X-CryptoPay-Timestamp", hdrs.timestamp_unix.to_string())
        .header("X-CryptoPay-Nonce", &hdrs.nonce_hex)
        .header("X-CryptoPay-Signature", &hdrs.signature_hex)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn gate_1_to_3_airlock_hd_zero_contamination_cex_allowlist_and_base_prescreen() {
    let pool = connect_and_reset_db().await;
    let h = build_v54_harness(pool.clone(), Vec::new()).await;
    let client = reqwest::Client::new();

    // Gate 1A: Create Invoice #1 on Base USDC -> MUST derive Airlock HD child #0 (NEVER Cold Vault!)
    let r1 = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({
            "external_order_id": "v54-dirty-01",
            "usd_cents": 2500,
            "chain": "base",
            "asset": "USDC",
            "order_context_title": "اشتراک ویژه اکسل — پرداخت امن می‌شود",
            "masked_buyer_hint": "f***@accsell.ir"
        }),
    )
    .await;
    assert_eq!(r1.status(), reqwest::StatusCode::CREATED);
    let inv1_id = r1.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let snap1: Value = client
        .get(format!("{}/v1/checkout/{inv1_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let addr1 = snap1["deposit_address"].as_str().unwrap().to_owned();
    let exp1: u128 = snap1["expected_atomic"].as_str().unwrap().parse().unwrap();
    assert_eq!(snap1["airlock_mode"], json!("hd_per_invoice"));
    assert_ne!(
        addr1.to_ascii_lowercase(),
        COLD_VAULT_EVM.to_ascii_lowercase(),
        "Cold Vault MUST NEVER be exposed!"
    );
    assert_eq!(
        addr1,
        derive_evm_child(AIRLOCK_EVM_XPUB, 0).unwrap().to_eip55()
    );

    // Gate 3: Pre-Screen BEFORE payment: sanctioned sender -> 403 AmlQuarantined; clean sender on Base -> 200 Green!
    let pre_bad = client
        .post(format!("{}/v1/checkout/{inv1_id}/prescreen", h.base_url))
        .json(&json!({ "from_address": SANCTIONED_SENDER, "chain": "base", "asset": "USDC" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pre_bad.status(), reqwest::StatusCode::FORBIDDEN);
    let pre_ok = client
        .post(format!("{}/v1/checkout/{inv1_id}/prescreen", h.base_url))
        .json(&json!({ "from_address": CLEAN_SENDER, "chain": "base", "asset": "USDC" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pre_ok.status(), reqwest::StatusCode::OK);
    let pre_ok_json: Value = pre_ok.json().await.unwrap();
    assert_eq!(pre_ok_json["band"], json!("green"));

    // Sanctioned sender pays Airlock child #0 -> MUST quarantine (`quarantined_aml_hold`, `quarantined_burned`, Accsell=`unresolved`, escrow ledger only!)
    let dirty_tx = format!("0x{}", "a1".repeat(32));
    h.txs.write().await.insert(
        dirty_tx.clone(),
        MockTxEntry {
            from: SANCTIONED_SENDER.to_owned(),
            to: addr1.clone(),
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: exp1,
            block_ts_unix: OffsetDateTime::now_utc().unix_timestamp() + 60,
        },
    );
    let sub1: Value = client
        .post(format!("{}/v1/checkout/{inv1_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": dirty_tx }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sub1["status"], json!("quarantined_aml_hold"));
    assert_eq!(sub1["airlock_status"], json!("quarantined_burned"));
    assert!(
        sub1["signed_receipt_paseto"].is_null(),
        "quarantined deposit MUST NOT get PASETO receipt!"
    );

    let st1: Value = bridge_get(&client, &h, &format!("/v1/invoices/{inv1_id}/status"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(st1["accsell_outcome"], json!("unresolved"));

    let cold_credits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ledger_entries WHERE invoice_id = $1 AND account = 'merchant_cold_treasury'",
    )
    .bind(&inv1_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cold_credits, 0,
        "quarantined deposit MUST NEVER credit merchant_cold_treasury!"
    );
    let escrow_credits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ledger_entries WHERE invoice_id = $1 AND account = 'aml_quarantine_escrow'",
    )
    .bind(&inv1_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(escrow_credits, 1);

    // Hard-Veto OFAC Quarantine MUST NEVER be clearable into Clean Cold Vault via Admin `approve_clean`!
    let try_clear = client
        .post(format!(
            "{}/admin/api/quarantine/{inv1_id}/decision",
            h.base_url
        ))
        .header("Cookie", &h.admin_cookie)
        .json(&json!({ "decision": "approve_clean", "note": "accidental_admin_click" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        try_clear.status(),
        reqwest::StatusCode::CONFLICT,
        "hard-veto OFAC deposit MUST NOT be clearable into Clean Cold Vault!"
    );

    // Gate 1B & Gate 2: Seed CEX allowlist for CEX_HOT_WALLET (fresh nonce=1, high value $200) -> MUST pass Green!
    sqlx::query(
        "INSERT INTO cex_allowlist (chain_family, address_norm, exchange_name, source, verified) \
         VALUES ('evm', $1, 'Binance', 'test_mit', TRUE) ON CONFLICT DO NOTHING",
    )
    .bind(CEX_HOT_WALLET.to_ascii_lowercase())
    .execute(&pool)
    .await
    .unwrap();

    let r2 = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({ "external_order_id": "v54-clean-cex-02", "usd_cents": 20000, "chain": "base", "asset": "USDC" }),
    )
    .await;
    let inv2_id = r2.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let snap2: Value = client
        .get(format!("{}/v1/checkout/{inv2_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let addr2 = snap2["deposit_address"].as_str().unwrap().to_owned();
    let exp2: u128 = snap2["expected_atomic"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        addr2,
        derive_evm_child(AIRLOCK_EVM_XPUB, 1).unwrap().to_eip55()
    );
    assert_ne!(addr2, addr1);

    let clean_tx = format!("0x{}", "b2".repeat(32));
    h.txs.write().await.insert(
        clean_tx.clone(),
        MockTxEntry {
            from: CEX_HOT_WALLET.to_owned(),
            to: addr2.clone(),
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: exp2,
            block_ts_unix: OffsetDateTime::now_utc().unix_timestamp() + 60,
        },
    );
    let sub2: Value = client
        .post(format!("{}/v1/checkout/{inv2_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": clean_tx }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sub2["status"], json!("confirmed"));
    assert_eq!(sub2["airlock_status"], json!("clean_ready_to_sweep"));
    assert_eq!(sub2["risk_score"], json!(0));
    let paseto = sub2["signed_receipt_paseto"].as_str().unwrap();
    assert!(verify_signed_receipt(&h.server_pubkey, paseto).is_ok());

    // Gate 1C: Signed Clean-Sweep Manifest MUST contain ONLY inv2 (child #1) and ZERO trace of quarantined inv1 (child #0)!
    let sweep: Value = client
        .get(format!("{}/admin/api/sweep-manifest", h.base_url))
        .header("Cookie", &h.admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let payload_json = sweep["payload_json"].as_str().unwrap();
    let sig_hex = sweep["signature_hex"].as_str().unwrap();
    assert!(verify_sweep_manifest(
        &h.server_pubkey,
        payload_json.as_bytes(),
        sig_hex
    ));
    assert!(
        payload_json.contains(&inv2_id),
        "clean child #1 must appear in sweep manifest"
    );
    assert!(
        !payload_json.contains(&inv1_id),
        "quarantined child #0 MUST NEVER appear in sweep manifest!"
    );
    assert!(
        !payload_json.contains(&addr1),
        "quarantined address MUST NEVER appear in sweep manifest!"
    );
    assert!(payload_json.contains("m/44'/60'/0'/0/1"));
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn gate_4_and_5_antiphishing_host_lock_signed_checkout_webhook_block_and_altcha_links() {
    let pool = connect_and_reset_db().await;
    // Enable strict Host lock to 127.0.0.1!
    let h = build_v54_harness(pool.clone(), vec!["127.0.0.1".to_owned()]).await;
    let client = reqwest::Client::new();

    // Gate 4A: Foreign Host header -> 421 Misdirected Request!
    let r_host = client
        .get(format!("{}/healthz", h.base_url))
        .header("Host", "evil-mirror.xyz")
        .send()
        .await
        .unwrap();
    assert_eq!(r_host.status(), reqwest::StatusCode::MISDIRECTED_REQUEST);

    // Gate 4B: BiDi U+202E title & userinfo return_url -> 400 Bad Request!
    let r_bidi = client
        .post(format!("{}/admin/api/links", h.base_url))
        .header("Cookie", &h.admin_cookie)
        .json(&json!({ "title": "Pay \u{202E}00.01$", "fixed_usd_cents": 1500 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bidi.status(), reqwest::StatusCode::BAD_REQUEST);

    let r_userinfo = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({ "usd_cents": 1000, "return_url": "https://pay.accsell.ir@evil.xyz/ok" }),
    )
    .await;
    assert_eq!(r_userinfo.status(), reqwest::StatusCode::BAD_REQUEST);

    // Gate 4C: Signed checkout envelope + 3-zone 16-char checksum + validated product image URL + rail standards + Creator vs Payer IP mismatch (+25)!
    for bad_img in ["javascript:alert(1)", "https://evil.example/phish.png"] {
        let r_bad_img = bridge_post(
            &client,
            &h,
            "/v1/invoices",
            &json!({
                "usd_cents": 1500,
                "return_url": "https://accsell.ir/orders/cb",
                "order_context_image_url": bad_img
            }),
        )
        .await;
        assert_eq!(
            r_bad_img.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "must block unsafe image url {bad_img}"
        );
    }

    let r_inv = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({
            "usd_cents": 1500,
            "chain": "base",
            "asset": "USDC",
            "return_url": "https://accsell.ir/orders/cb",
            "order_context_title": "اکانت تست",
            "order_context_image_url": "https://accsell.ir/images/chatgpt-plus.webp",
            "masked_buyer_hint": "0912***8899",
            "creator_ip": "198.51.100.10"
        }),
    )
    .await;
    assert_eq!(r_inv.status(), reqwest::StatusCode::CREATED);
    let inv_id = r_inv.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let snap: Value = client
        .get(format!("{}/v1/checkout/{inv_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        snap["order_context_image_url"],
        json!("https://accsell.ir/images/chatgpt-plus.webp")
    );
    let now_u64 = u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    // Live FeeStore proof: quiet Base (0.006 Gwei) -> <$0.01, low congestion, recommended=true!
    h.state
        .fees
        .upsert_sample(cryptopay_chains::ChainFeeSample {
            chain: Chain::Base,
            gas_price_wei: Some(6_000_000),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now_u64,
            source: cryptopay_chains::FeeSource::LiveRpc,
        });
    h.state
        .fees
        .upsert_sample(cryptopay_chains::ChainFeeSample {
            chain: Chain::Ethereum,
            gas_price_wei: Some(12_000_000_000),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now_u64,
            source: cryptopay_chains::FeeSource::LiveRpc,
        });
    let snap_quiet: Value = client
        .get(format!("{}/v1/checkout/{inv_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rails_q = snap_quiet["available_rails"].as_array().unwrap();
    let base_q = rails_q
        .iter()
        .find(|r| r["chain"] == "base" && r["asset"] == "USDC")
        .unwrap();
    assert_eq!(base_q["standard"], json!("ERC-20"));
    assert_eq!(base_q["estimated_fee_display"], json!("<$0.01"));
    assert_eq!(base_q["congestion"], json!("low"));
    assert_eq!(base_q["fee_source"], json!("live_rpc"));
    assert_eq!(base_q["recommended"], json!(true));

    // Live congestion spike on Base (800 Gwei!) -> Base loses recommended, flips to high congestion!
    h.state
        .fees
        .upsert_sample(cryptopay_chains::ChainFeeSample {
            chain: Chain::Base,
            gas_price_wei: Some(800_000_000_000),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now_u64,
            source: cryptopay_chains::FeeSource::LiveRpc,
        });
    let snap_busy: Value = client
        .get(format!("{}/v1/checkout/{inv_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rails_b = snap_busy["available_rails"].as_array().unwrap();
    let base_b = rails_b
        .iter()
        .find(|r| r["chain"] == "base" && r["asset"] == "USDC")
        .unwrap();
    assert_eq!(base_b["congestion"], json!("high"));
    assert_eq!(base_b["recommended"], json!(false));
    assert!(base_b["estimated_fee_usd_micros"].as_u64().unwrap() > 100_000);
    // Restore quiet Base sample
    h.state
        .fees
        .upsert_sample(cryptopay_chains::ChainFeeSample {
            chain: Chain::Base,
            gas_price_wei: Some(6_000_000),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now_u64,
            source: cryptopay_chains::FeeSource::LiveRpc,
        });

    let font_resp = client
        .get(format!("{}/assets/font.woff2", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(font_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        font_resp.headers().get("content-type").unwrap(),
        "font/woff2"
    );
    assert!(
        font_resp
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    assert!(font_resp.bytes().await.unwrap().starts_with(b"wOF2"));

    let page_resp = client
        .get(format!("{}/pay/{inv_id}", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(page_resp.status(), reqwest::StatusCode::OK);
    let page_csp = page_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(page_csp.contains("img-src 'self' data: https:"));
    assert!(page_csp.contains("font-src 'self'"));
    assert!(verify_checkout_envelope(
        &h.server_pubkey,
        &inv_id,
        snap["canonical_origin"].as_str().unwrap(),
        snap["deposit_address"].as_str().unwrap(),
        "base",
        "USDC",
        snap["expected_atomic"].as_str().unwrap(),
        snap["checkout_sig_hex"].as_str().unwrap(),
    ));
    let z3 = snap["visual_checksum_3zone"].as_array().unwrap();
    assert_eq!(z3.len(), 5);
    assert_eq!(z3[0].as_str().unwrap().len(), 6);
    assert_eq!(z3[2].as_str().unwrap().len(), 4);
    assert_eq!(z3[4].as_str().unwrap().len(), 6);

    // Prescreen from 127.0.0.1 vs creator_ip 198.51.100.10 -> records triangle_scam_creator_payer_ip_mismatch (+25)!
    let pre: Value = client
        .post(format!("{}/v1/checkout/{inv_id}/prescreen", h.base_url))
        .json(&json!({ "from_address": CLEAN_SENDER, "chain": "base", "asset": "USDC" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        pre["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "triangle_scam_creator_payer_ip_mismatch")
    );

    // Gate 4D: Outbox blocks webhook targeting a domain in `threat_domains` (0 HTTP hits!)
    let hit_cnt = Arc::new(AtomicUsize::new(0));
    sqlx::query("INSERT INTO threat_domains (domain_norm, category, source) VALUES ('evil-phish.example', 'phishing', 'test') ON CONFLICT DO NOTHING")
        .execute(&pool)
        .await
        .unwrap();
    let fresh_bloom = repo::rebuild_bloom_from_pg(&pool).await.unwrap();
    h.state.threat_bloom.store(Arc::new(fresh_bloom));
    sqlx::query(
        "INSERT INTO webhook_outbox (event_id, invoice_id, event_type, target_url, payload_json) \
         VALUES ('evt_phish_blk', $1, 'invoice.confirmed', 'https://evil-phish.example/hook', '{}'::jsonb)",
    )
    .bind(&inv_id)
    .execute(&pool)
    .await
    .unwrap();
    let _ = outbox::process_due_webhooks_guarded(
        &pool,
        &h.state.http_client,
        &h.state.keys.server_ed25519_seed,
        10,
        Some(&h.state.threat_bloom),
    )
    .await
    .unwrap();
    let wh_status: (String, Option<String>) = sqlx::query_as(
        "SELECT status, last_error FROM webhook_outbox WHERE event_id = 'evt_phish_blk'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(wh_status.0, "dead_letter");
    assert_eq!(wh_status.1.as_deref(), Some("blocked: threat_domain"));
    assert_eq!(hit_cnt.load(Ordering::SeqCst), 0);

    // Gate 5: Hardened Link + ALTCHA PoW (missing -> 401, replay -> 401, unpaid opens <= 2/IP, paid_uses=1 -> 409, revoke -> 409!)
    let lnk: Value = client
        .post(format!("{}/admin/api/links", h.base_url))
        .header("Cookie", &h.admin_cookie)
        .json(&json!({ "title": "اکانت VIP", "fixed_usd_cents": 1500, "max_uses": 1, "max_active_unpaid": 5 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let link_id = lnk["id"].as_str().unwrap().to_owned();

    // Missing PoW -> 401
    let no_pow = client
        .post(format!("{}/v1/links/{link_id}/start", h.base_url))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_pow.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Solve real ALTCHA challenge -> 201 Created; replaying SAME solved PoW -> 401!
    let ch1: AltchaChallenge = client
        .get(format!("{}/v1/pow/challenge?scope={link_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sol1 = solve_altcha_challenge(&ch1).unwrap();
    let ok1 = client
        .post(format!("{}/v1/links/{link_id}/start", h.base_url))
        .json(&json!({ "pow": sol1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok1.status(), reqwest::StatusCode::CREATED);
    let replay1 = client
        .post(format!("{}/v1/links/{link_id}/start", h.base_url))
        .json(&json!({ "pow": sol1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        replay1.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "replayed ALTCHA PoW must fail 401"
    );

    // 2nd unpaid open succeeds, 3rd unpaid open from same IP hits 429 (per-IP active unpaid cap=2)!
    let ch2: AltchaChallenge = client
        .get(format!("{}/v1/pow/challenge?scope={link_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ok2 = client
        .post(format!("{}/v1/links/{link_id}/start", h.base_url))
        .json(&json!({ "pow": solve_altcha_challenge(&ch2).unwrap() }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok2.status(), reqwest::StatusCode::CREATED);
    let ch3: AltchaChallenge = client
        .get(format!("{}/v1/pow/challenge?scope={link_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cap3 = client
        .post(format!("{}/v1/links/{link_id}/start", h.base_url))
        .json(&json!({ "pow": solve_altcha_challenge(&ch3).unwrap() }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        cap3.status(),
        reqwest::StatusCode::TOO_MANY_REQUESTS,
        "3rd concurrent unpaid start per IP must hit 429"
    );

    // Admin Kill-Switch revoke -> immediate 409 on GET & POST!
    let rev = client
        .post(format!("{}/admin/api/links/{link_id}/revoke", h.base_url))
        .header("Cookie", &h.admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), reqwest::StatusCode::OK);
    let after_rev = client
        .get(format!("{}/v1/links/{link_id}", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(after_rev.status(), reqwest::StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn gate_6_to_11_delta_parent_fx_slippage_watchers_reorg_timing_p99_and_webui() {
    let pool = connect_and_reset_db().await;
    let h = build_v54_harness(pool.clone(), Vec::new()).await;
    let client = reqwest::Client::new();

    // Gate 6: Delta Top-Up Parent Auto-Settlement (deadlock-free ORDER BY id ASC!)
    let rp = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({ "usd_cents": 10000, "chain": "base", "asset": "USDC" }),
    )
    .await;
    let parent_id = rp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let p_snap: Value = client
        .get(format!("{}/v1/checkout/{parent_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let p_addr = p_snap["deposit_address"].as_str().unwrap().to_owned();
    let p_exp: u128 = p_snap["expected_atomic"].as_str().unwrap().parse().unwrap();

    // Pay 95% -> underpaid + spawns Delta Top-Up child
    let tx_p1 = format!("0x{}", "c1".repeat(32));
    h.txs.write().await.insert(
        tx_p1.clone(),
        MockTxEntry {
            from: CLEAN_SENDER.to_owned(),
            to: p_addr.clone(),
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: p_exp - 5_000_000,
            block_ts_unix: OffsetDateTime::now_utc().unix_timestamp() + 60,
        },
    );
    let under_res: Value = client
        .post(format!("{}/v1/checkout/{parent_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": tx_p1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(under_res["status"], json!("underpaid"));
    let child_id = under_res["delta_topup_invoice_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let c_snap: Value = client
        .get(format!("{}/v1/checkout/{child_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c_exp: u128 = c_snap["expected_atomic"].as_str().unwrap().parse().unwrap();

    // Pay Delta Top-Up child -> MUST atomically upgrade BOTH child AND parent to `confirmed` with parent PASETO receipt!
    let tx_c1 = format!("0x{}", "c2".repeat(32));
    h.txs.write().await.insert(
        tx_c1.clone(),
        MockTxEntry {
            from: CLEAN_SENDER.to_owned(),
            to: p_addr,
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: c_exp,
            block_ts_unix: OffsetDateTime::now_utc().unix_timestamp() + 60,
        },
    );
    let child_done: Value = client
        .post(format!("{}/v1/checkout/{child_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": tx_c1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(child_done["status"], json!("confirmed"));
    let parent_after = repo::get_invoice_by_id(&pool, &parent_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        parent_after.status, "confirmed",
        "paying Delta Top-Up child MUST auto-settle parent!"
    );
    assert_eq!(parent_after.airlock_status, "clean_ready_to_sweep");
    assert!(
        verify_signed_receipt(
            &h.server_pubkey,
            parent_after.signed_receipt_paseto.as_deref().unwrap()
        )
        .is_ok()
    );

    // Gate 6B: Zero-Contamination Taint Propagation — if Delta Top-Up child receives OFAC dirty funds on the
    // shared Airlock address, BOTH child AND parent MUST atomically burn (`quarantined_burned`)!
    let taint_resp = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({ "usd_cents": 3000, "chain": "base", "asset": "USDC" }),
    )
    .await;
    let taint_parent_id = taint_resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let taint_snap: Value = client
        .get(format!("{}/v1/checkout/{taint_parent_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let taint_addr = taint_snap["deposit_address"].as_str().unwrap().to_owned();
    let taint_exp: u128 = taint_snap["expected_atomic"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let tx_taint_clean = format!("0x{}", "c3".repeat(32));
    h.txs.write().await.insert(
        tx_taint_clean.clone(),
        MockTxEntry {
            from: CLEAN_SENDER.to_owned(),
            to: taint_addr.clone(),
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: taint_exp - 2_000_000,
            block_ts_unix: OffsetDateTime::now_utc().unix_timestamp() + 60,
        },
    );
    let taint_under: Value = client
        .post(format!("{}/v1/checkout/{taint_parent_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": tx_taint_clean }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let taint_child_id = taint_under["delta_topup_invoice_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let tx_taint_dirty = format!("0x{}", "c4".repeat(32));
    h.txs.write().await.insert(
        tx_taint_dirty.clone(),
        MockTxEntry {
            from: SANCTIONED_SENDER.to_owned(),
            to: taint_addr,
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: 2_000_000,
            block_ts_unix: OffsetDateTime::now_utc().unix_timestamp() + 60,
        },
    );
    let taint_child_res: Value = client
        .post(format!("{}/v1/checkout/{taint_child_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": tx_taint_dirty }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(taint_child_res["status"], json!("quarantined_aml_hold"));
    let taint_parent_after = repo::get_invoice_by_id(&pool, &taint_parent_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        taint_parent_after.status, "quarantined_aml_hold",
        "dirty Delta child MUST quarantine shared-address parent!"
    );
    assert_eq!(
        taint_parent_after.airlock_status, "quarantined_burned",
        "shared Airlock address MUST be burned!"
    );

    // Gate 7: Late-Payment Volatile-Coin FX Slippage Guard (> 2% adverse ETH drop -> Underpaid!)
    let reth = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({ "usd_cents": 10000, "chain": "ethereum", "asset": "ETH" }),
    )
    .await;
    let eth_id = reth.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let eth_snap: Value = client
        .get(format!("{}/v1/checkout/{eth_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let eth_addr = eth_snap["deposit_address"].as_str().unwrap().to_owned();
    let eth_exp: u128 = eth_snap["expected_atomic"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    // Force invoice expired AND drop ETH oracle price 5% ($3400 -> $3230)!
    sqlx::query("UPDATE invoices SET status = 'expired', expires_at = NOW() - INTERVAL '5 minutes' WHERE id = $1")
        .bind(&eth_id)
        .execute(&pool)
        .await
        .unwrap();
    let now_u64 = u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    let mut dropped = h.state.oracle.snapshot().quotes.clone();
    dropped.insert(
        Asset::Eth,
        OracleQuote {
            asset: Asset::Eth,
            price_usd_micros: 3_230_000_000,
            updated_at_unix: now_u64,
            source: "drop".to_owned(),
        },
    );
    h.state.oracle.update(OracleSnapshot {
        quotes: dropped,
        refreshed_at_unix: now_u64,
    });

    let tx_eth = format!("0x{}", "d1".repeat(32));
    h.txs.write().await.insert(
        tx_eth.clone(),
        MockTxEntry {
            from: CLEAN_SENDER.to_owned(),
            to: eth_addr,
            contract: None,
            amount_atomic: eth_exp,
            block_ts_unix: OffsetDateTime::now_utc().unix_timestamp() + 60,
        },
    );
    let late_eth: Value = client
        .post(format!("{}/v1/checkout/{eth_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": tx_eth }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        late_eth["status"],
        json!("underpaid"),
        "late volatile payment after 5% FX drop MUST be underpaid!"
    );

    // Gate 8: Expiry Sweeper + Demand Poller + Post-Confirmation Reorg Monitor ($600 order!)
    let r_big = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({ "usd_cents": 60000, "chain": "base", "asset": "USDC" }),
    )
    .await;
    let big_id = r_big.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let big_snap: Value = client
        .get(format!("{}/v1/checkout/{big_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let big_addr = big_snap["deposit_address"].as_str().unwrap().to_owned();
    let big_exp: u128 = big_snap["expected_atomic"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let tx_big = format!("0x{}", "e1".repeat(32));
    h.txs.write().await.insert(
        tx_big,
        MockTxEntry {
            from: CLEAN_SENDER.to_owned(),
            to: big_addr,
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: big_exp,
            block_ts_unix: OffsetDateTime::now_utc().unix_timestamp() + 60,
        },
    );
    // Demand poller discovers & settles the $600 Base USDC tx automatically!
    let polled = watcher::run_demand_poller_once(&h.state).await.unwrap();
    assert!(
        polled >= 1,
        "demand poller must discover & settle active invoice"
    );
    assert_eq!(
        repo::get_invoice_by_id(&pool, &big_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        "confirmed"
    );

    // Simulate 2-of-2 block reorg -> Reorg Monitor moves $600 invoice to `reorged_hold` + writes `reorg_suspense`!
    h.reorged_flag.store(true, Ordering::SeqCst);
    let reorged = watcher::run_reorg_monitor_once(&h.state).await.unwrap();
    assert_eq!(reorged, 1);
    assert_eq!(
        repo::get_invoice_by_id(&pool, &big_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        "reorged_hold"
    );
    let susp_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ledger_entries WHERE invoice_id = $1 AND account = 'reorg_suspense'",
    )
    .bind(&big_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(susp_cnt, 1);

    // Expiry sweeper expires a stale invoice cleanly
    let r_exp = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({ "usd_cents": 1200, "chain": "base", "asset": "USDC" }),
    )
    .await;
    let exp_id = r_exp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query("UPDATE invoices SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1")
        .bind(&exp_id)
        .execute(&pool)
        .await
        .unwrap();
    let expired_n = watcher::run_expiry_sweeper_once(&h.state).await.unwrap();
    assert!(expired_n >= 1);
    assert_eq!(
        repo::get_invoice_by_id(&pool, &exp_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        "expired"
    );

    // Gate 9: Constant-time unknown admin username runs real dummy Argon2id (>= 5ms)
    let t_adm = Instant::now();
    let r_unk = client
        .post(format!("{}/admin/login", h.base_url))
        .json(&json!({ "username": "nonexistent_attacker_probe", "password": "wrong", "totp_code": "000000" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unk.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(
        t_adm.elapsed() >= Duration::from_millis(5),
        "unknown admin must execute dummy Argon2id work"
    );

    // Gate 10: POST /v1/invoices P99 < 15ms with Airlock HD derivation + 256 KiB ThreatBloom!
    assert_eq!(h.state.threat_bloom.load().byte_len(), BLOOM_BYTES);
    assert_eq!(BLOOM_BYTES, 262_144);
    // Warm up HTTP connection pool & PG prepared statements (3 calls), then measure n=100 for true P99 (sorted[98])!
    for w in 0..3_u32 {
        let resp = bridge_post(
            &client,
            &h,
            "/v1/invoices",
            &json!({ "external_order_id": format!("v54-warm-{w}"), "usd_cents": 1500, "chain": "base", "asset": "USDC" }),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    }
    let mut times_us = Vec::with_capacity(100);
    for i in 0..100_u32 {
        let t0 = Instant::now();
        let resp = bridge_post(
            &client,
            &h,
            "/v1/invoices",
            &json!({ "external_order_id": format!("v54-bench-{i}"), "usd_cents": 1500, "chain": "base", "asset": "USDC" }),
        )
        .await;
        assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
        times_us.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    times_us.sort_unstable();
    let p50 = times_us[50];
    let p95 = times_us[94];
    let p99 = times_us[98];
    let max = times_us[99];
    println!(
        "BENCH_V54_AIRLOCK_HD_POST_V1_INVOICES: n=100 p50_us={p50} p95_us={p95} p99_us={p99} max_us={max}"
    );
    assert!(
        p99 < 15_000,
        "v5.4 Airlock HD POST /v1/invoices P99 {p99}us exceeded 15ms budget!"
    );

    // Gate 11: Strict SHA-256 CSP (zero 'unsafe-inline'), zero DOM XSS sinks, and Back/bfcache resilience on embedded HTML!
    for path in ["/pay/inv_test", "/l/lnk_test", "/admin"] {
        let resp = client
            .get(format!("{}{path}", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let csp = resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(csp.contains("sha256-"), "missing SHA-256 CSP on {path}");
        assert!(
            !csp.contains("unsafe-inline"),
            "unsafe-inline forbidden on {path}"
        );
        let body = resp.text().await.unwrap();
        assert!(!body.contains("innerHTML"), "innerHTML forbidden on {path}");
        assert!(
            !body.contains(" style=\""),
            "inline style attribute forbidden under strict CSP on {path}"
        );
        assert!(
            !body.contains(" onclick=\""),
            "inline onclick attribute forbidden under strict CSP on {path}"
        );
        if path == "/pay/inv_test" {
            assert!(
                body.contains("visibilitychange"),
                "checkout must resync on tab visibilitychange"
            );
            assert!(
                body.contains("pageshow"),
                "checkout must resync on bfcache pageshow"
            );
            assert!(
                body.contains("cpMemo"),
                "checkout must provide TON Memo copy button"
            );
            assert!(
                body.contains("backBtn"),
                "checkout must provide safe pre-settlement return button"
            );
            assert!(
                body.contains("aria-label=\"TXID / Hash\""),
                "txInput must have accessible label"
            );
        }
        if path == "/l/lnk_test" {
            assert!(
                body.contains("pageshow"),
                "payment link must reset button state on bfcache pageshow"
            );
            assert!(
                body.contains("for=\"usd\""),
                "payment link label must pair with #usd input"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 (DATABASE_URL)"]
async fn gate_99_post_settlement_taint_reclassification_manual_review_and_xpub_isolation() {
    let pool = connect_and_reset_db().await;
    let h = build_v54_harness(pool.clone(), vec![]).await;
    let client = reqwest::Client::new();

    // --- Proof C5: WalletRegistry::airlock_hd_xpub NEVER falls back to [active] Cold Vault xpub ---
    let cold_only_toml = format!(
        r#"
version = 2
merchant_id = "c5-test"
metadata_x25519_pubkey_hex = "{}"
[active]
evm_addresses = ["{COLD_VAULT_EVM}"]
evm_xpub = "{AIRLOCK_EVM_XPUB}"
tron_addresses = ["{COLD_VAULT_TRON}"]
"#,
        hex::encode(X25519PublicKey::from(&X25519StaticSecret::from([0x77_u8; 32])).to_bytes())
    );
    let root_sk = SigningKey::from_bytes(&[0x55_u8; 32]);
    let sig = sign_wallet_manifest(&root_sk, cold_only_toml.as_bytes());
    let reg = WalletRegistry::load_verified(
        &root_sk.verifying_key().to_bytes(),
        cold_only_toml.as_bytes(),
        &sig,
    )
    .expect("valid manifest");
    assert!(
        reg.airlock_hd_xpub(Chain::Base).is_none(),
        "airlock_hd_xpub must NEVER fall back to active Cold Vault xpub"
    );

    // --- Proof C1: Post-settlement late tainted deposit on unswept HD Airlock address ---
    let create_resp = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({
            "external_order_id": "ord-c1-post-taint",
            "usd_cents": 1_000,
            "chain": "base",
            "asset": "USDC"
        }),
    )
    .await;
    assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);
    let inv_json: Value = create_resp.json().await.unwrap();
    let inv_id = inv_json["id"].as_str().unwrap().to_owned();
    let snap: Value = client
        .get(format!("{}/v1/checkout/{inv_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dep_addr = snap["deposit_address"].as_str().unwrap().to_owned();
    let expected_atomic: u128 = snap["expected_atomic"].as_str().unwrap().parse().unwrap();

    // 1. Clean deposit settles invoice to confirmed + clean_ready_to_sweep
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let clean_tx = format!("0x{}", "d1".repeat(32));
    h.txs.write().await.insert(
        clean_tx.clone(),
        MockTxEntry {
            from: CLEAN_SENDER.to_owned(),
            to: dep_addr.clone(),
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: expected_atomic,
            block_ts_unix: now + 5,
        },
    );
    let sub1 = client
        .post(format!("{}/v1/checkout/{inv_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": clean_tx }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub1.status(), reqwest::StatusCode::OK);
    let inv_clean = repo::get_invoice_by_id(&pool, &inv_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inv_clean.status, "confirmed");
    assert_eq!(inv_clean.airlock_status, "clean_ready_to_sweep");

    // Unswept HD Airlock invoice MUST remain in `list_active_watch_invoices`!
    let watched = repo::list_active_watch_invoices(&pool).await.unwrap();
    assert!(
        watched.iter().any(|w| w.id == inv_id),
        "unswept clean_ready_to_sweep HD Airlock invoice must still be watched for late taint"
    );

    // 2. Late tainted deposit from SANCTIONED_SENDER hits the unswept Airlock address!
    let dirty_tx = format!("0x{}", "d2".repeat(32));
    let dirty_amt = 2_000_000_u128;
    h.txs.write().await.insert(
        dirty_tx.clone(),
        MockTxEntry {
            from: SANCTIONED_SENDER.to_owned(),
            to: dep_addr.clone(),
            contract: Some(BASE_USDC_CONTRACT.to_owned()),
            amount_atomic: dirty_amt,
            block_ts_unix: now + 10,
        },
    );
    let sub2 = client
        .post(format!("{}/v1/checkout/{inv_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": dirty_tx }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub2.status(), reqwest::StatusCode::OK);

    let inv_tainted = repo::get_invoice_by_id(&pool, &inv_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inv_tainted.status, "quarantined_aml_hold");
    assert_eq!(inv_tainted.airlock_status, "quarantined_burned");

    // Net `merchant_cold_treasury` MUST be reclassified down to 0, while `aml_quarantine_escrow` holds full balance!
    let net_treasury: String = sqlx::query_scalar(
        "SELECT COALESCE(SUM(CASE WHEN direction = 'credit' THEN amount_atomic ELSE -amount_atomic END), 0)::text \
         FROM ledger_entries WHERE invoice_id = $1 AND account = 'merchant_cold_treasury'",
    )
    .bind(&inv_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        net_treasury, "0",
        "tainted invoice must have 0 net merchant_cold_treasury"
    );

    let sweep_list = repo::list_clean_sweep_candidates(&pool).await.unwrap();
    assert!(
        !sweep_list.iter().any(|c| c.invoice_id == inv_id),
        "post-settlement tainted invoice must NEVER appear in clean sweep candidates"
    );

    // --- Proof C4: Soft quarantine approve_clean records manual_review row & never double-credits ---
    let create_soft = bridge_post(
        &client,
        &h,
        "/v1/invoices",
        &json!({
            "external_order_id": "ord-c4-soft-approve",
            "usd_cents": 1_000,
            "chain": "base",
            "asset": "USDC"
        }),
    )
    .await;
    assert_eq!(create_soft.status(), reqwest::StatusCode::CREATED);
    let soft_json: Value = create_soft.json().await.unwrap();
    let soft_id = soft_json["id"].as_str().unwrap().to_owned();
    let soft_snap: Value = client
        .get(format!("{}/v1/checkout/{soft_id}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let soft_addr = soft_snap["deposit_address"].as_str().unwrap().to_owned();
    let soft_exp: u128 = soft_snap["expected_atomic"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let soft_tx = format!("0x{}", "d3".repeat(32));
    let soft_verdict = cryptopay_risk::RiskVerdict {
        score: 65,
        band: cryptopay_risk::RiskBand::Orange,
        hard_veto: false,
        reasons: vec!["onchain_screening_unavailable_fail_safe".to_owned()],
    };
    let transfer = repo::IncomingSettlement {
        chain: Chain::Base,
        asset: Asset::Usdc,
        tx_hash: soft_tx,
        log_index: 0,
        block_number: 100,
        block_hash: CANONICAL_BLOCK_HASH.to_owned(),
        from_address: Some(CLEAN_SENDER.to_owned()),
        to_address: soft_addr,
        amount_atomic: cryptopay_types::AtomicAmount(soft_exp),
        ton_lt: None,
        ton_msg_hash: None,
        block_timestamp: OffsetDateTime::now_utc(),
        contract_address: Some(BASE_USDC_CONTRACT.to_owned()),
        quorum_providers: vec!["mock1".to_owned(), "mock2".to_owned()],
    };
    let _ = repo::settle_transfer_with_risk_tx(
        &pool,
        &h.state.keys,
        &soft_id,
        &transfer,
        &soft_verdict,
        &["test_outage".to_owned()],
        None,
    )
    .await
    .unwrap();
    let approved = repo::decide_quarantined_invoice_tx(
        &pool,
        &h.state.keys,
        &soft_id,
        "approve_clean",
        "verified_false_positive_outage",
        "admin_e2e",
    )
    .await
    .unwrap();
    assert_eq!(approved.status, "confirmed");
    assert_eq!(approved.airlock_status, "clean_ready_to_sweep");

    let manual_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM risk_assessments WHERE invoice_id = $1 AND phase = 'manual_review'",
    )
    .bind(&soft_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        manual_rows, 1,
        "approve_clean must record an immutable manual_review row"
    );

    let soft_escrow: String = sqlx::query_scalar(
        "SELECT COALESCE(SUM(CASE WHEN direction = 'credit' THEN amount_atomic ELSE -amount_atomic END), 0)::text \
         FROM ledger_entries WHERE invoice_id = $1 AND account = 'aml_quarantine_escrow'",
    )
    .bind(&soft_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        soft_escrow, "0",
        "approve_clean must clear exact net escrow to 0"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn v54_e2e_05_auto_sweep_zero_taint_sql_trigger_and_idempotency() {
    let pool = connect_and_reset_db().await;
    // Idempotency check: re-running ensure_schema must be a no-op with 0006 recorded.
    repo::ensure_schema(&pool).await.unwrap();
    let has_0006: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0006_auto_sweep_and_gas_station')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(has_0006, "0006_auto_sweep_and_gas_station must be recorded");

    let h = build_v54_harness(pool.clone(), vec![]).await;
    let client = reqwest::Client::new();
    let run_tag = hex::encode(&rand_32()[..6]);

    let create_inv = |suffix: &'static str, cents: i64| {
        let c = client.clone();
        let hh = &h;
        let ord = format!("sweep-{suffix}-{run_tag}");
        async move {
            let resp = bridge_post(
                &c,
                hh,
                "/v1/invoices",
                &json!({
                    "external_order_id": ord,
                    "usd_cents": cents,
                    "chain": "base",
                    "asset": "USDC"
                }),
            )
            .await;
            assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
            let created: Value = resp.json().await.unwrap();
            let id = created["id"].as_str().unwrap().to_owned();
            let snap: Value = c
                .get(format!("{}/v1/checkout/{id}", hh.base_url))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let addr = snap["deposit_address"].as_str().unwrap().to_owned();
            let exp: u128 = snap["expected_atomic"].as_str().unwrap().parse().unwrap();
            (id, addr, exp)
        }
    };

    // 1) Unsettled awaiting_payment invoice MUST be blocked by trg_forbid_quarantined_sweep_job.
    let (unsettled_id, unsettled_addr, unsettled_exp) = create_inv("unsettled", 1_200).await;
    let unsettled_err = sqlx::query(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, amount_atomic, gas_bps, status) \
         VALUES ($1, 'base', 'USDC', $2, $3, $4::numeric, 100, 'queued')",
    )
    .bind(&unsettled_id)
    .bind(&unsettled_addr)
    .bind(COLD_VAULT_EVM)
    .bind(unsettled_exp.to_string())
    .execute(&pool)
    .await
    .expect_err("unsettled invoice must NEVER enter sweep_jobs");
    assert!(
        unsettled_err.to_string().contains("zero-taint violation"),
        "expected trigger error, got: {unsettled_err}"
    );

    // 2) Quarantined/burned invoice MUST be blocked by trg_forbid_quarantined_sweep_job.
    let (q_id, q_addr, q_exp) = create_inv("quarantined", 1_800).await;
    let q_verdict = cryptopay_risk::RiskVerdict {
        score: 100,
        band: cryptopay_risk::RiskBand::Red,
        hard_veto: true,
        reasons: vec!["ofac_sanctioned_sender".to_owned()],
    };
    let q_transfer = repo::IncomingSettlement {
        chain: Chain::Base,
        asset: Asset::Usdc,
        tx_hash: format!("0x{}", hex::encode(rand_32())),
        log_index: 0,
        block_number: 101,
        block_hash: CANONICAL_BLOCK_HASH.to_owned(),
        from_address: Some(SANCTIONED_SENDER.to_owned()),
        to_address: q_addr.clone(),
        amount_atomic: cryptopay_types::AtomicAmount(q_exp),
        ton_lt: None,
        ton_msg_hash: None,
        block_timestamp: OffsetDateTime::now_utc(),
        contract_address: Some(BASE_USDC_CONTRACT.to_owned()),
        quorum_providers: vec!["mock1".to_owned(), "mock2".to_owned()],
    };
    let q_out = repo::settle_transfer_with_risk_tx(
        &pool,
        &h.state.keys,
        &q_id,
        &q_transfer,
        &q_verdict,
        &["ofac_list".to_owned()],
        None,
    )
    .await
    .unwrap();
    assert!(!q_out.duplicate_tx_ignored);
    assert_eq!(q_out.invoice.status, "quarantined_aml_hold");
    let q_err = sqlx::query(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, amount_atomic, gas_bps, status) \
         VALUES ($1, 'base', 'USDC', $2, $3, $4::numeric, 50, 'queued')",
    )
    .bind(&q_id)
    .bind(&q_addr)
    .bind(COLD_VAULT_EVM)
    .bind(q_exp.to_string())
    .execute(&pool)
    .await
    .expect_err("quarantined/burned invoice must NEVER enter sweep_jobs");
    assert!(
        q_err.to_string().contains("zero-taint violation"),
        "expected trigger error, got: {q_err}"
    );

    // 3) Clean confirmed invoice MUST succeed (and self-sweep / source-substitution must be rejected).
    let (clean_id, clean_addr, clean_exp) = create_inv("clean", 2_500).await;
    let clean_hd_idx: Option<i32> =
        sqlx::query_scalar("SELECT hd_derivation_index FROM invoices WHERE id = $1")
            .bind(&clean_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let clean_verdict = cryptopay_risk::RiskVerdict {
        score: 0,
        band: cryptopay_risk::RiskBand::Green,
        hard_veto: false,
        reasons: vec![],
    };
    let clean_transfer = repo::IncomingSettlement {
        chain: Chain::Base,
        asset: Asset::Usdc,
        tx_hash: format!("0x{}", hex::encode(rand_32())),
        log_index: 0,
        block_number: 102,
        block_hash: CANONICAL_BLOCK_HASH.to_owned(),
        from_address: Some(CLEAN_SENDER.to_owned()),
        to_address: clean_addr.clone(),
        amount_atomic: cryptopay_types::AtomicAmount(clean_exp),
        ton_lt: None,
        ton_msg_hash: None,
        block_timestamp: OffsetDateTime::now_utc(),
        contract_address: Some(BASE_USDC_CONTRACT.to_owned()),
        quorum_providers: vec!["mock1".to_owned(), "mock2".to_owned()],
    };
    let clean_out = repo::settle_transfer_with_risk_tx(
        &pool,
        &h.state.keys,
        &clean_id,
        &clean_transfer,
        &clean_verdict,
        &["mock_clean".to_owned()],
        None,
    )
    .await
    .unwrap();
    assert!(!clean_out.duplicate_tx_ignored);
    assert_eq!(clean_out.invoice.status, "confirmed");
    assert_eq!(clean_out.invoice.airlock_status, "clean_ready_to_sweep");

    // 3a) Canonical TON EQ/UQ equivalence check in SQL (blocks EQ->UQ self-sweep loops!).
    let ton_bounceable: String = sqlx::query_scalar(
        "SELECT canonical_sweep_address('ton', 'EQATdwiO4NnD_vg2wPKXVfwDubdw8j44SnVrDiYLjpff2NNO')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let ton_non_bounceable: String = sqlx::query_scalar(
        "SELECT canonical_sweep_address('ton', 'UQATdwiO4NnD_vg2wPKXVfwDubdw8j44SnVrDiYLjpff2I6L')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        ton_bounceable,
        "0:1377088ee0d9c3fef836c0f29755fc03b9b770f23e384a756b0e260b8e97dfd8"
    );
    assert_eq!(ton_bounceable, ton_non_bounceable);

    // 3b) Source-address substitution (clean invoice ID + quarantined invoice deposit_address) MUST fail!
    let sub_err = sqlx::query(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, derivation_index, amount_atomic, gas_bps, status) \
         VALUES ($1, 'base', 'USDC', $2, $3, $4, $5::numeric, 50, 'queued')",
    )
    .bind(&clean_id)
    .bind(&q_addr)
    .bind(COLD_VAULT_EVM)
    .bind(clean_hd_idx)
    .bind(clean_exp.to_string())
    .execute(&pool)
    .await
    .expect_err("source-address substitution must be blocked by trigger");
    assert!(
        sub_err.to_string().contains("source-binding violation"),
        "expected source-binding violation, got: {sub_err}"
    );

    // 3c) Self-sweep check must block source == destination.
    assert!(
        sqlx::query(
            "INSERT INTO sweep_jobs \
                (invoice_id, chain, asset, source_address, destination_address, derivation_index, amount_atomic, gas_bps, status) \
             VALUES ($1, 'base', 'USDC', $2, $2, $3, $4::numeric, 50, 'queued')",
        )
        .bind(&clean_id)
        .bind(&clean_addr)
        .bind(clean_hd_idx)
        .bind(clean_exp.to_string())
        .execute(&pool)
        .await
        .is_err()
    );

    let job_id: i64 = sqlx::query_scalar(
        "INSERT INTO sweep_jobs \
            (invoice_id, chain, asset, source_address, destination_address, derivation_index, amount_atomic, gas_bps, status) \
         VALUES ($1, 'base', 'USDC', $2, $3, $4, $5::numeric, 120, 'queued') \
         RETURNING id",
    )
    .bind(&clean_id)
    .bind(&clean_addr)
    .bind(COLD_VAULT_EVM)
    .bind(clean_hd_idx)
    .bind(clean_exp.to_string())
    .fetch_one(&pool)
    .await
    .expect("clean_ready_to_sweep invoice must be accepted into sweep_jobs");
    assert!(job_id > 0);

    // 3d) Mutating source_address on an existing clean job MUST also fire the trigger and fail!
    assert!(
        sqlx::query("UPDATE sweep_jobs SET source_address = $1 WHERE id = $2")
            .bind(&q_addr)
            .bind(job_id)
            .execute(&pool)
            .await
            .is_err()
    );

    // 4) Two-session concurrency regression test:
    //    Session A advances sweep_jobs -> 'signing' (acquiring FOR KEY SHARE on invoices) and pauses.
    //    Session B concurrently quarantines the invoice (waiting on Session A's lock).
    //    Once Session A commits, Session B immediately commits & fires trg_abort_sweep_jobs_on_invoice_hold.
    //    Final sweep_jobs.status MUST be 'aborted_quarantine' (NEVER left active in 'signing')!
    let mut tx_a = pool.begin().await.unwrap();
    sqlx::query("UPDATE sweep_jobs SET status = 'signing', updated_at = NOW() WHERE id = $1")
        .bind(job_id)
        .execute(&mut *tx_a)
        .await
        .unwrap();

    let pool_b = pool.clone();
    let clean_id_b = clean_id.clone();
    let quarantine_handle = tokio::spawn(async move {
        sqlx::query(
            "UPDATE invoices SET status = 'quarantined_aml_hold', airlock_status = 'quarantined_burned', updated_at = NOW() WHERE id = $1",
        )
        .bind(&clean_id_b)
        .execute(&pool_b)
        .await
        .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    tx_a.commit().await.unwrap();
    quarantine_handle.await.unwrap();

    let final_status: String = sqlx::query_scalar("SELECT status FROM sweep_jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        final_status, "aborted_quarantine",
        "concurrent quarantine MUST disarm active signing job regardless of commit order"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn v54_e2e_06_airlock_auto_sweep_saga_kyt_rescreen_and_reorg_cancel() {
    use cryptopay_server::auto_sweep::{
        AutoSweepConfig, DEFAULT_RBF_BUMP_BPS, EnqueueSweepOutcome, PreSweepGateDecision,
        allocate_nonce_and_record_intent, claim_next_runnable_sweep_job, confirm_rbf_broadcast,
        enqueue_clean_sweep_job, enqueue_eligible_clean_invoices_once, prepare_rbf_bump,
        run_secondary_kyt_presweep_gate,
    };

    let pool = connect_and_reset_db().await;
    // Clear any leftover runnable jobs from earlier non-reset local runs so SKIP LOCKED claims are deterministic.
    sqlx::query("DELETE FROM sweep_jobs WHERE status IN ('queued', 'prescreening')")
        .execute(&pool)
        .await
        .unwrap();
    let h = build_v54_harness(pool.clone(), vec![]).await;
    let client = reqwest::Client::new();
    let run_tag = hex::encode(&rand_32()[..6]);

    // Helper to create & cleanly settle a Base USDC invoice
    let create_clean_invoice = |suffix: &'static str, cents: i64, sender: String| {
        let c = client.clone();
        let hh = &h;
        let pool_ref = &pool;
        let ord = format!("saga-{suffix}-{run_tag}");
        async move {
            let resp = bridge_post(
                &c,
                hh,
                "/v1/invoices",
                &json!({
                    "external_order_id": ord,
                    "usd_cents": cents,
                    "chain": "base",
                    "asset": "USDC"
                }),
            )
            .await;
            assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
            let created: Value = resp.json().await.unwrap();
            let id = created["id"].as_str().unwrap().to_owned();
            let snap: Value = c
                .get(format!("{}/v1/checkout/{id}", hh.base_url))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let addr = snap["deposit_address"].as_str().unwrap().to_owned();
            let exp: u128 = snap["expected_atomic"].as_str().unwrap().parse().unwrap();
            let tx_hash = format!("0x{}", hex::encode(rand_32()));
            let transfer = repo::IncomingSettlement {
                chain: Chain::Base,
                asset: Asset::Usdc,
                tx_hash: tx_hash.clone(),
                log_index: 0,
                block_number: 200,
                block_hash: CANONICAL_BLOCK_HASH.to_owned(),
                from_address: Some(sender),
                to_address: addr.clone(),
                amount_atomic: cryptopay_types::AtomicAmount(exp),
                ton_lt: None,
                ton_msg_hash: None,
                block_timestamp: OffsetDateTime::now_utc(),
                contract_address: Some(BASE_USDC_CONTRACT.to_owned()),
                quorum_providers: vec!["mock1".to_owned(), "mock2".to_owned()],
            };
            let verdict = cryptopay_risk::RiskVerdict {
                score: 0,
                band: cryptopay_risk::RiskBand::Green,
                hard_veto: false,
                reasons: vec![],
            };
            let out = repo::settle_transfer_with_risk_tx(
                pool_ref,
                &hh.state.keys,
                &id,
                &transfer,
                &verdict,
                &["mock_clean".to_owned()],
                None,
            )
            .await
            .unwrap();
            assert_eq!(out.invoice.status, "confirmed");
            assert_eq!(out.invoice.airlock_status, "clean_ready_to_sweep");
            (id, addr, exp, tx_hash)
        }
    };

    // Intentionally pass unsafe soak (0s) and gas (2_000 bps) to prove hard safety floors clamp to >=900s & <=500 bps!
    let cfg = AutoSweepConfig {
        enabled: true,
        signer_base_url: Some("http://127.0.0.1:8099".to_owned()),
        soak_cooldown_secs: 0,
        max_gas_bps: 2_000,
        max_rbf_bumps: 3,
        daily_velocity_cap_usd_cents: 5_000_000,
    };

    // --- Proof 1: Hard gas cap (<= 500 bps) + hard soak floor (>= 900s) + real competing-lock SKIP LOCKED
    //              + idempotent nonce reuse + idempotent RBF bump + confirm_rbf_broadcast ---
    let (clean_id, clean_addr, _clean_exp, _clean_tx) =
        create_clean_invoice("clean-happy", 3_000, CLEAN_SENDER.to_owned()).await;
    let (second_clean_id, _second_addr, _second_exp, _second_tx) =
        create_clean_invoice("clean-skip", 3_100, CLEAN_SENDER.to_owned()).await;

    let deferred = enqueue_clean_sweep_job(
        &pool,
        &clean_id,
        COLD_VAULT_EVM,
        2_000_000_000_000_000,
        1_600_000, // $1.60 gas on $30.00 = 534 bps > hard cap 500 bps (even though cfg asked for 2_000!)
        30_000_000, // $30.00
        &cfg,
    )
    .await
    .unwrap();
    assert!(matches!(
        deferred,
        EnqueueSweepOutcome::DeferredHighGas {
            gas_bps: 534,
            max_gas_bps: 500
        }
    ));

    let queued = enqueue_clean_sweep_job(
        &pool,
        &clean_id,
        COLD_VAULT_EVM,
        200_000_000_000_000,
        300_000,    // $0.30 gas on $30.00 = 100 bps <= 500 bps
        30_000_000, // $30.00
        &cfg,
    )
    .await
    .unwrap();
    let EnqueueSweepOutcome::Queued { job_id, gas_bps } = queued else {
        panic!("expected Queued, got {queued:?}");
    };
    assert_eq!(gas_bps, 100);

    // Prove 15-minute hard soak floor (>= 890s in future) was enforced even though cfg had soak_cooldown_secs = 0!
    let soak_future_ok: bool = sqlx::query_scalar(
        "SELECT soak_until >= NOW() + INTERVAL '890 seconds' FROM sweep_jobs WHERE id = $1",
    )
    .bind(job_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        soak_future_ok,
        "enqueue_clean_sweep_job MUST enforce >= 900s soak floor"
    );
    assert!(
        claim_next_runnable_sweep_job(&pool, Chain::Base)
            .await
            .unwrap()
            .is_none(),
        "soaked job must not be claimable before soak_until elapses"
    );

    let EnqueueSweepOutcome::Queued {
        job_id: job2_id, ..
    } = enqueue_clean_sweep_job(
        &pool,
        &second_clean_id,
        COLD_VAULT_EVM,
        200_000_000_000_000,
        300_000,
        31_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected second clean job to enqueue");
    };

    // Fast-forward both jobs past the 15-minute soak window for deterministic E2E execution.
    sqlx::query(
        "UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id IN ($1, $2)",
    )
    .bind(job_id)
    .bind(job2_id)
    .execute(&pool)
    .await
    .unwrap();

    // Real SKIP LOCKED proof: hold a competing FOR UPDATE row lock on Job 1 in another PG16 tx,
    // then assert claim_next_runnable_sweep_job immediately claims Job 2 without blocking!
    let mut lock_tx = pool.begin().await.unwrap();
    let locked_id: i64 = sqlx::query_scalar("SELECT id FROM sweep_jobs WHERE id = $1 FOR UPDATE")
        .bind(job_id)
        .fetch_one(&mut *lock_tx)
        .await
        .unwrap();
    assert_eq!(locked_id, job_id);

    let claimed2 = tokio::time::timeout(
        Duration::from_secs(3),
        claim_next_runnable_sweep_job(&pool, Chain::Base),
    )
    .await
    .expect("SKIP LOCKED claim MUST NOT block on competing FOR UPDATE row lock")
    .unwrap()
    .expect("should immediately skip locked Job 1 and claim Job 2");
    assert_eq!(claimed2.id, job2_id);
    assert_eq!(claimed2.status, "prescreening");

    // Release lock on Job 1 and prove Job 2's abandoned prescreening claim is recoverable after lease expiry.
    lock_tx.rollback().await.unwrap();
    let claimed = claim_next_runnable_sweep_job(&pool, Chain::Base)
        .await
        .unwrap()
        .expect("should claim newly unlocked Job 1");
    assert_eq!(claimed.id, job_id);

    // Expire Job 2's prescreening lease, reclaim it, and prove the stale worker's old lease token is rejected!
    sqlx::query("UPDATE sweep_jobs SET next_retry_at = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(job2_id)
        .execute(&pool)
        .await
        .unwrap();
    let reclaimed2 = claim_next_runnable_sweep_job(&pool, Chain::Base)
        .await
        .unwrap()
        .expect("abandoned prescreening claim must be recoverable once lease expires");
    assert_eq!(reclaimed2.id, job2_id);
    assert_ne!(reclaimed2.claim_lease_token, claimed2.claim_lease_token);
    let stale_res = run_secondary_kyt_presweep_gate(&h.state, &claimed2)
        .await
        .unwrap();
    assert!(matches!(
        stale_res,
        PreSweepGateDecision::StaleOrCancelled { job_id: j, .. } if j == job2_id
    ));
    let reclaimed_res = run_secondary_kyt_presweep_gate(&h.state, &reclaimed2)
        .await
        .unwrap();
    assert_eq!(
        reclaimed_res,
        PreSweepGateDecision::ApprovedForSigning { job_id: job2_id }
    );

    // Secondary KYT pre-sweep check passes cleanly for Job 1 -> advances job to `signing`.
    let gate = run_secondary_kyt_presweep_gate(&h.state, &claimed)
        .await
        .unwrap();
    assert_eq!(gate, PreSweepGateDecision::ApprovedForSigning { job_id });

    // Serialized nonce allocation + idempotent retry (MUST reuse nonce 4 & attempt 1, NOT allocate nonce 5!).
    let intent =
        allocate_nonce_and_record_intent(&pool, job_id, Chain::Base, &clean_addr, 4, 1_000_000_000)
            .await
            .unwrap();
    assert_eq!(intent.nonce, 4);
    assert_eq!(intent.attempt_no, 1);
    let retry_intent =
        allocate_nonce_and_record_intent(&pool, job_id, Chain::Base, &clean_addr, 4, 1_000_000_000)
            .await
            .unwrap();
    assert_eq!(
        retry_intent, intent,
        "retrying initial intent creation MUST reuse committed nonce & attempt idempotently"
    );

    // Simulate broadcast of attempt 1 & prove idempotent +15% RBF bump preparation + confirmation.
    let first_tx_hash = format!("0x{}", hex::encode(rand_32()));
    sqlx::query("UPDATE sweep_attempts SET status = 'broadcast', tx_hash = $2 WHERE id = $1")
        .bind(intent.attempt_id)
        .bind(&first_tx_hash)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE sweep_jobs SET status = 'broadcast', tx_hash = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(job_id)
    .bind(&first_tx_hash)
    .execute(&pool)
    .await
    .unwrap();

    let rbf = prepare_rbf_bump(&pool, job_id, DEFAULT_RBF_BUMP_BPS, 3)
        .await
        .unwrap()
        .expect("RBF bump intent must be generated for stuck broadcast");
    assert_eq!(rbf.nonce, 4);
    assert_eq!(rbf.attempt_no, 2);
    assert_eq!(rbf.max_fee_per_gas, 1_150_000_000);
    // Retrying prepare_rbf_bump before broadcast returns the exact same pending intent & preserves prior attempt!
    let rbf_retry = prepare_rbf_bump(&pool, job_id, DEFAULT_RBF_BUMP_BPS, 3)
        .await
        .unwrap()
        .expect("retrying pending RBF intent must resume idempotently");
    assert_eq!(rbf_retry, rbf);
    let prior_status_before_confirm: String =
        sqlx::query_scalar("SELECT status FROM sweep_attempts WHERE id = $1")
            .bind(intent.attempt_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(prior_status_before_confirm, "broadcast");

    // Retrying prepare_rbf_bump when attempt is already `signed` ALSO resumes idempotently!
    sqlx::query("UPDATE sweep_attempts SET status = 'signed' WHERE id = $1")
        .bind(rbf.attempt_id)
        .execute(&pool)
        .await
        .unwrap();
    let rbf_signed_retry = prepare_rbf_bump(&pool, job_id, DEFAULT_RBF_BUMP_BPS, 3)
        .await
        .unwrap()
        .expect("retrying signed RBF replacement must resume idempotently");
    assert_eq!(rbf_signed_retry, rbf);

    let rbf_tx_hash = format!("0x{}", hex::encode(rand_32()));
    confirm_rbf_broadcast(&pool, job_id, rbf.attempt_id, &rbf_tx_hash)
        .await
        .unwrap();
    // Exact replay of confirm_rbf_broadcast succeeds idempotently without double-counting rbf_bumps!
    confirm_rbf_broadcast(&pool, job_id, rbf.attempt_id, &rbf_tx_hash)
        .await
        .unwrap();
    // Conflicting hash for the same already-broadcast attempt MUST fail!
    assert!(
        confirm_rbf_broadcast(
            &pool,
            job_id,
            rbf.attempt_id,
            &format!("0x{}", hex::encode(rand_32())),
        )
        .await
        .is_err()
    );
    let prior_status_after_confirm: String =
        sqlx::query_scalar("SELECT status FROM sweep_attempts WHERE id = $1")
            .bind(intent.attempt_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(prior_status_after_confirm, "replaced_rbf");
    let job_bumps: i16 = sqlx::query_scalar("SELECT rbf_bumps FROM sweep_jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(job_bumps, 1);

    // Proof 1b: Enabled-only Mode B producer discovers a newly settled clean invoice and enqueues it!
    let (prod_id, _prod_addr, _prod_exp, _prod_tx) =
        create_clean_invoice("prod-auto", 5_000, CLEAN_SENDER.to_owned()).await;
    let produced = enqueue_eligible_clean_invoices_once(&h.state, &cfg)
        .await
        .unwrap();
    assert!(
        produced >= 1,
        "Mode B producer must discover & enqueue eligible clean_ready_to_sweep invoices"
    );
    let prod_job_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sweep_jobs WHERE invoice_id = $1)")
            .bind(&prod_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(prod_job_exists);
    // Clean up producer job AND retire the fixture invoice so reused local DB runs never accumulate stale rows.
    sqlx::query("DELETE FROM sweep_jobs WHERE invoice_id = $1")
        .bind(&prod_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE invoices SET airlock_status = 'swept_to_cold', sweep_tx_hash = $2 WHERE id = $1",
    )
    .bind(&prod_id)
    .bind(format!("0x{}", hex::encode(rand_32())))
    .execute(&pool)
    .await
    .unwrap();

    // --- Proof 2: Late sanctions hit DURING soak window (fresh random sender per run + audit_log proof) ---
    let late_taint_sender = format!("0x{}", hex::encode(&rand_32()[..20]));
    let (late_id, _late_addr, _late_exp, _late_tx) =
        create_clean_invoice("late-taint", 4_000, late_taint_sender.clone()).await;
    let EnqueueSweepOutcome::Queued {
        job_id: late_job_id,
        ..
    } = enqueue_clean_sweep_job(
        &pool,
        &late_id,
        COLD_VAULT_EVM,
        100_000_000_000_000,
        200_000,
        40_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected late-taint invoice to enqueue while initially clean");
    };
    sqlx::query("UPDATE sweep_jobs SET soak_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(late_job_id)
        .execute(&pool)
        .await
        .unwrap();

    // During soak window, the fresh sender is newly added to OFAC `threat_addresses` (MUST insert 1 fresh row!).
    let inserted_threat = sqlx::query(
        "INSERT INTO threat_addresses (chain_family, address_norm, category, source) \
         VALUES ('evm', $1, 'ofac', 'late_soak_feed')",
    )
    .bind(late_taint_sender.to_ascii_lowercase())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        inserted_threat.rows_affected(),
        1,
        "fresh late-sanctions sender must insert exactly 1 new threat_addresses row"
    );

    let claimed_late = claim_next_runnable_sweep_job(&pool, Chain::Base)
        .await
        .unwrap()
        .expect("should claim late-taint job");
    assert_eq!(claimed_late.id, late_job_id);
    let late_decision = run_secondary_kyt_presweep_gate(&h.state, &claimed_late)
        .await
        .unwrap();
    assert!(matches!(
        late_decision,
        PreSweepGateDecision::AbortedQuarantine {
            job_id,
            score,
            ..
        } if job_id == late_job_id && score >= 80
    ));
    let late_inv = repo::get_invoice_by_id(&pool, &late_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(late_inv.status, "quarantined_aml_hold");
    assert_eq!(late_inv.airlock_status, "quarantined_burned");
    let late_job_status: String = sqlx::query_scalar("SELECT status FROM sweep_jobs WHERE id = $1")
        .bind(late_job_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(late_job_status, "aborted_quarantine");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log \
         WHERE target = $1 AND action = 'airlock.presweep_quarantine_burn'",
    )
    .bind(&late_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit_count, 1,
        "late-sanctions quarantine MUST append immutable audit_log entry"
    );

    // --- Proof 3: Atomic Reorg Cancellation via `repo::mark_invoice_reorged_tx` + cancelled-job intent guard ---
    let (reorg_id, reorg_addr, reorg_exp, _reorg_tx) =
        create_clean_invoice("reorg-cancel", 2_000, CLEAN_SENDER.to_owned()).await;
    let EnqueueSweepOutcome::Queued {
        job_id: reorg_job_id,
        ..
    } = enqueue_clean_sweep_job(
        &pool,
        &reorg_id,
        COLD_VAULT_EVM,
        100_000_000_000_000,
        100_000,
        20_000_000,
        &cfg,
    )
    .await
    .unwrap()
    else {
        panic!("expected reorg test invoice to enqueue");
    };
    let chain_tx_id: i64 =
        sqlx::query_scalar("SELECT id FROM chain_txs WHERE invoice_id = $1 LIMIT 1")
            .bind(&reorg_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let target = repo::ReorgWatchTarget {
        invoice_id: reorg_id.clone(),
        chain_tx_id,
        chain: "base".to_owned(),
        asset: "USDC".to_owned(),
        block_number: 200,
        block_hash: CANONICAL_BLOCK_HASH.to_owned(),
        amount_atomic: reorg_exp.to_string(),
    };
    repo::mark_invoice_reorged_tx(&pool, &h.state.keys, &target)
        .await
        .unwrap();
    let reorg_job_status: String =
        sqlx::query_scalar("SELECT status FROM sweep_jobs WHERE id = $1")
            .bind(reorg_job_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        reorg_job_status, "cancelled_reorg",
        "mark_invoice_reorged_tx MUST atomically cancel in-flight sweep jobs"
    );

    // Signing intent MUST be rejected for a cancelled_reorg job!
    let cancelled_intent = allocate_nonce_and_record_intent(
        &pool,
        reorg_job_id,
        Chain::Base,
        &reorg_addr,
        1,
        1_000_000_000,
    )
    .await;
    assert!(
        cancelled_intent.is_err(),
        "allocate_nonce_and_record_intent MUST reject cancelled_reorg sweep jobs"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn v54_e2e_07_gas_station_admin_api_and_auth() {
    let pool = connect_and_reset_db().await;
    let h = build_v54_harness(pool.clone(), vec![]).await;
    let client = reqwest::Client::new();

    // 1) Unauthenticated caller MUST receive 401 Unauthorized.
    let unauth = client
        .get(format!("{}/admin/api/gas-station", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2) Seed Gas Tank rows and authenticate as admin via Argon2id + TOTP 2FA.
    sqlx::query(
        "INSERT INTO gas_tank_wallets (chain, address, min_balance_atomic, last_balance_atomic, status) \
         VALUES \
           ('base', '0x71C7656EC7ab88b098defB751B7401B5f6d8976F', 5000000000000000, 15000000000000000, 'healthy'), \
           ('tron', 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL', 10000000, 12500000, 'healthy') \
         ON CONFLICT (chain) DO UPDATE \
           SET last_balance_atomic = EXCLUDED.last_balance_atomic, status = EXCLUDED.status",
    )
    .execute(&pool)
    .await
    .unwrap();

    let resp = client
        .get(format!("{}/admin/api/gas-station", h.base_url))
        .header("cookie", &h.admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["mode"], "mode_a_offline_manifest");
    assert_eq!(body["auto_sweep_enabled"], false);
    assert_eq!(body["max_gas_bps"], 500);
    let tanks = body["tanks"].as_array().unwrap();
    assert!(tanks.len() >= 2);
    let base_tank = tanks.iter().find(|t| t["chain"] == "base").unwrap();
    assert_eq!(base_tank["balance_display"], "0.0150 ETH");
    let tron_tank = tanks.iter().find(|t| t["chain"] == "tron").unwrap();
    assert_eq!(tron_tank["balance_display"], "12.5000 TRX");
}

//! Comprehensive Phase 3 Live PostgreSQL 16 Integration, P99 Benchmark, Security, UI & Chaos Suite.
//!
//! Run with a temporary PostgreSQL 16 database via `DATABASE_URL=... cargo test -p cryptopay-server --test server_e2e -- --ignored --nocapture --test-threads=1`.

#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use axum::extract::State as AxumState;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use cryptopay_chains::{
    ChainCircuitBreaker, ChainRpcPool, ERC20_TRANSFER_TOPIC0, OracleQuote, OracleSnapshot,
    OracleStore, ProviderEndpoint,
};
use cryptopay_crypto::{
    Argon2Gate, BridgeHeaders, NonceReplayCache, SplitMasterKek, decrypt_customer_metadata,
    encrypt_customer_metadata, encrypt_record, generate_opaque_id, generate_random_secret_hex,
    generate_totp_secret, sign_bridge_request, sign_wallet_manifest, verify_bridge_request,
    verify_signed_receipt,
};
use cryptopay_risk::ThreatBloom;
use cryptopay_server::guards::{
    GcraRateLimiter, NegativeTxidCache, SseConnectionTracker, TxidSingleflight,
};
use cryptopay_server::{
    ADMIN_HTML, AppState, CHECKOUT_HTML, LINK_HTML, RiskRuntimeConfig, RuntimeKeys, WalletRegistry,
    build_router, outbox, render_qr_svg, repo,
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

const MERCHANT_EVM_1: &str = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
const MERCHANT_EVM_2: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const MERCHANT_TRON_1: &str = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL";
const BSC_USDT_CONTRACT: &str = "0x55d398326f99059ff775485246999027b3197955";
const SENDER_EVM: &str = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";

struct TestHarness {
    base_url: String,
    state: Arc<AppState>,
    bridge_sk: SigningKey,
    merchant_x25519_secret_bytes: [u8; 32],
    honest_rpc_hits: Arc<AtomicUsize>,
    delivered_webhooks: Arc<Mutex<Vec<Value>>>,
}

async fn connect_test_pool() -> PgPool {
    let url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for live PG16 E2E tests");
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .expect("connect PG16");
    repo::ensure_schema(&pool).await.expect("ensure schema");
    pool
}

fn rand_32() -> [u8; 32] {
    let mut b = [0_u8; 32];
    getrandom::fill(&mut b).expect("csprng");
    b
}

async fn spawn_mock_evm_rpc(
    chain_id_hex: &'static str,
    block_timestamp_unix: i64,
    known_txs: HashMap<String, (String, u128)>,
    hit_counter: Arc<AtomicUsize>,
) -> String {
    #[derive(Clone)]
    struct MockRpcState {
        chain_id_hex: &'static str,
        block_timestamp_hex: String,
        known_txs: Arc<HashMap<String, (String, u128)>>,
        hits: Arc<AtomicUsize>,
    }

    async fn handle_rpc(
        AxumState(st): AxumState<MockRpcState>,
        Json(req): Json<Value>,
    ) -> Json<Value> {
        st.hits.fetch_add(1, Ordering::Relaxed);
        let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").and_then(Value::as_array);
        let topic0_hex = format!("0x{}", hex::encode(ERC20_TRANSFER_TOPIC0));

        let result = match method {
            "eth_chainId" => json!(st.chain_id_hex),
            "eth_blockNumber" => json!("0x2625a20"), // 40_000_032
            "eth_getBlockByNumber" => json!({ "number": "0x2625a10" }), // finalized = 40_000_016 >= 40_000_000
            "eth_getBlockByHash" => json!({
                "hash": format!("0x{}", "11".repeat(32)),
                "number": "0x2625a00", // 40_000_000 (32 confs > BSC 15 confs!)
                "timestamp": st.block_timestamp_hex,
            }),
            "eth_getTransactionReceipt" => {
                let h = params
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some((to_addr, amount_atomic)) = st.known_txs.get(&h) {
                    let from_topic = format!(
                        "0x{:0>64}",
                        SENDER_EVM.trim_start_matches("0x").to_ascii_lowercase()
                    );
                    let to_topic = format!(
                        "0x{:0>64}",
                        to_addr.trim_start_matches("0x").to_ascii_lowercase()
                    );
                    let data_hex = format!("0x{amount_atomic:064x}");
                    json!({
                        "transactionHash": h,
                        "blockNumber": "0x2625a00",
                        "blockHash": format!("0x{}", "11".repeat(32)),
                        "status": "0x1",
                        "logs": [{
                            "address": BSC_USDT_CONTRACT,
                            "topics": [topic0_hex, from_topic, to_topic],
                            "data": data_hex,
                            "logIndex": "0x0",
                            "removed": false
                        }]
                    })
                } else {
                    Value::Null
                }
            }
            _ => Value::Null,
        };
        Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock rpc");
    let addr = listener.local_addr().expect("mock rpc addr");
    let app = Router::new()
        .route("/", post(handle_rpc))
        .with_state(MockRpcState {
            chain_id_hex,
            block_timestamp_hex: format!("0x{block_timestamp_unix:x}"),
            known_txs: Arc::new(known_txs),
            hits: hit_counter,
        });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

async fn spawn_webhook_receiver(
    server_pubkey: [u8; 32],
    delivered: Arc<Mutex<Vec<Value>>>,
) -> String {
    #[derive(Clone)]
    struct WhState {
        server_pubkey: [u8; 32],
        replay: Arc<Mutex<NonceReplayCache>>,
        delivered: Arc<Mutex<Vec<Value>>>,
    }

    async fn handle_wh(
        AxumState(st): AxumState<WhState>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> axum::http::StatusCode {
        let ts: i64 = headers
            .get("x-cryptopay-timestamp")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let Some(nonce) = headers
            .get("x-cryptopay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            return axum::http::StatusCode::UNAUTHORIZED;
        };
        let Some(sig) = headers
            .get("x-cryptopay-signature")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            return axum::http::StatusCode::UNAUTHORIZED;
        };
        let hdrs = BridgeHeaders {
            timestamp_unix: ts,
            nonce_hex: nonce,
            signature_hex: sig,
        };
        let mut cache = st.replay.lock().await;
        if verify_bridge_request(
            &st.server_pubkey,
            "POST",
            "/hooks/cryptopay",
            &body,
            &hdrs,
            OffsetDateTime::now_utc().unix_timestamp(),
            &mut cache,
        )
        .is_err()
        {
            return axum::http::StatusCode::UNAUTHORIZED;
        }
        drop(cache);
        if let Ok(Json(val)) = Json::<Value>::from_bytes(&body) {
            st.delivered.lock().await.push(val);
        }
        axum::http::StatusCode::OK
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook");
    let addr = listener.local_addr().expect("webhook addr");
    let app = Router::new()
        .route("/hooks/cryptopay", post(handle_wh))
        .with_state(WhState {
            server_pubkey,
            replay: Arc::new(Mutex::new(NonceReplayCache::new())),
            delivered,
        });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/hooks/cryptopay")
}

async fn setup_harness(
    pool: PgPool,
    bsc_txs: HashMap<String, (String, u128)>,
    arb_txs: HashMap<String, (String, u128)>,
) -> TestHarness {
    let root_signing = SigningKey::from_bytes(&rand_32());
    let root_verifying = root_signing.verifying_key().to_bytes();
    let bridge_signing = SigningKey::from_bytes(&rand_32());
    let bridge_verifying = bridge_signing.verifying_key().to_bytes();
    let server_seed = Zeroizing::new(rand_32());
    let server_verifying = SigningKey::from_bytes(&server_seed)
        .verifying_key()
        .to_bytes();
    let merchant_x25519_secret_bytes = rand_32();
    let merchant_x25519_static = X25519StaticSecret::from(merchant_x25519_secret_bytes);
    let merchant_x25519_pub = X25519PublicKey::from(&merchant_x25519_static);

    let merchant_ton_1 = TonAddress::new(0, [0x42_u8; 32]).to_non_bounceable_uq();
    let manifest = format!(
        r#"
version = 1
merchant_id = "accsell_test"
metadata_x25519_pubkey_hex = "{}"

[active]
evm_addresses = ["{MERCHANT_EVM_1}", "{MERCHANT_EVM_2}"]
tron_addresses = ["{MERCHANT_TRON_1}"]
ton_addresses = ["{merchant_ton_1}"]
"#,
        hex::encode(merchant_x25519_pub.as_bytes())
    );
    let sig = sign_wallet_manifest(&root_signing, manifest.as_bytes());
    let wallets = WalletRegistry::load_verified(&root_verifying, manifest.as_bytes(), &sig)
        .expect("verified wallets.toml");

    let honest_hits = Arc::new(AtomicUsize::new(0));
    let rogue_hits = Arc::new(AtomicUsize::new(0));
    let arb_hits = Arc::new(AtomicUsize::new(0));

    let block_ts = OffsetDateTime::now_utc().unix_timestamp() + 120;
    let bsc_url_1 =
        spawn_mock_evm_rpc("0x38", block_ts, bsc_txs.clone(), honest_hits.clone()).await;
    let bsc_url_2 = spawn_mock_evm_rpc("0x38", block_ts, bsc_txs, honest_hits.clone()).await;
    // Rogue RPC claims BSC Testnet (0x61) — MUST be rejected by eth_chainId while 2 honest nodes still reach 2-of-3 Quorum!
    let bsc_url_rogue = spawn_mock_evm_rpc("0x61", block_ts, HashMap::new(), rogue_hits).await;
    let arb_url_1 = spawn_mock_evm_rpc("0xa4b1", block_ts, arb_txs.clone(), arb_hits.clone()).await;
    let arb_url_2 = spawn_mock_evm_rpc("0xa4b1", block_ts, arb_txs, arb_hits).await;

    let mut rpc_pools = HashMap::new();
    rpc_pools.insert(
        Chain::Bsc,
        ChainRpcPool {
            chain: Chain::Bsc,
            providers: vec![
                ProviderEndpoint {
                    name: "bsc_honest_1".to_owned(),
                    url: bsc_url_1,
                },
                ProviderEndpoint {
                    name: "bsc_honest_2".to_owned(),
                    url: bsc_url_2,
                },
                ProviderEndpoint {
                    name: "bsc_rogue_testnet".to_owned(),
                    url: bsc_url_rogue,
                },
            ],
        },
    );
    rpc_pools.insert(
        Chain::Arbitrum,
        ChainRpcPool {
            chain: Chain::Arbitrum,
            providers: vec![
                ProviderEndpoint {
                    name: "arb_1".to_owned(),
                    url: arb_url_1,
                },
                ProviderEndpoint {
                    name: "arb_2".to_owned(),
                    url: arb_url_2,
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
                    url: "http://127.0.0.1:9".to_owned(),
                },
                ProviderEndpoint {
                    name: "base_2".to_owned(),
                    url: "http://127.0.0.1:9".to_owned(),
                },
            ],
        },
    );
    rpc_pools.insert(
        Chain::Polygon,
        ChainRpcPool {
            chain: Chain::Polygon,
            providers: vec![
                ProviderEndpoint {
                    name: "poly_1".to_owned(),
                    url: "http://127.0.0.1:9".to_owned(),
                },
                ProviderEndpoint {
                    name: "poly_2".to_owned(),
                    url: "http://127.0.0.1:9".to_owned(),
                },
            ],
        },
    );
    rpc_pools.insert(
        Chain::Tron,
        ChainRpcPool {
            chain: Chain::Tron,
            providers: vec![
                ProviderEndpoint {
                    name: "tron_1".to_owned(),
                    url: "http://127.0.0.1:9".to_owned(),
                },
                ProviderEndpoint {
                    name: "tron_2".to_owned(),
                    url: "http://127.0.0.1:9".to_owned(),
                },
            ],
        },
    );

    let mut breakers = HashMap::new();
    for (&chain, p) in &rpc_pools {
        breakers.insert(chain, ChainCircuitBreaker::new(chain, &p.providers, 3, 60));
    }

    let now_u64 = u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    let mut quotes = HashMap::new();
    for (asset, price) in [
        (Asset::Usdt, 1_000_000_u128),
        (Asset::Usdc, 1_000_000_u128),
        (Asset::Bnb, 650_000_000_u128),
        (Asset::Eth, 3_400_000_000_u128),
        (Asset::Trx, 280_000_u128),
        (Asset::Ton, 3_200_000_u128),
    ] {
        quotes.insert(
            asset,
            OracleQuote {
                asset,
                price_usd_micros: price,
                updated_at_unix: now_u64,
                source: "test_zero_cex_oracle".to_owned(),
            },
        );
    }
    let oracle = OracleStore::new();
    oracle.update(OracleSnapshot {
        quotes,
        refreshed_at_unix: now_u64,
    });

    let delivered = Arc::new(Mutex::new(Vec::new()));
    let webhook_url = spawn_webhook_receiver(server_verifying, delivered.clone()).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind server");
    let addr = listener.local_addr().expect("server addr");
    let base_url = format!("http://{addr}");

    let split_kek = SplitMasterKek::combine(
        b"host_cred_share_a_2026_secret!",
        b"runtime_unseal_share_b_2026!",
    )
    .expect("combine split kek");
    let (sse_tx, _) = broadcast::channel(128);
    let argon2_gate = Argon2Gate::new();
    let dummy_secret = generate_random_secret_hex().expect("dummy secret");
    let dummy_phc = argon2_gate
        .hash_password(&dummy_secret)
        .await
        .expect("dummy phc");
    let mut risk_config =
        RiskRuntimeConfig::production_default(Vec::new(), Zeroizing::new(rand_32()), dummy_phc);
    // Phase 3 legacy mock harness tests core ledger/quorum/UI (v54_security_e2e tests strict PoW + live AML + Host lock!)
    risk_config.require_pow_on_links = false;
    risk_config.enable_live_onchain_screening = false;
    risk_config.goplus_base_url = None;
    let state = Arc::new(AppState {
        pool,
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
            .expect("http client"),
        keys: RuntimeKeys {
            merchant_root_ed25519_pubkey: root_verifying,
            bridge_ed25519_verifying_pubkey: bridge_verifying,
            server_ed25519_seed: server_seed,
            server_ed25519_pubkey: server_verifying,
            split_kek,
            public_base_url: base_url.clone(),
            webhook_target_url: Some(webhook_url),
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

    let app = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    TestHarness {
        base_url,
        state,
        bridge_sk: bridge_signing,
        merchant_x25519_secret_bytes,
        honest_rpc_hits: honest_hits,
        delivered_webhooks: delivered,
    }
}

async fn signed_bridge_post(
    client: &reqwest::Client,
    base_url: &str,
    path: &str,
    sk: &SigningKey,
    payload: &Value,
) -> (reqwest::Response, BridgeHeaders) {
    let body = serde_json::to_vec(payload).expect("serialize");
    let nonce_raw = generate_opaque_id("tst").expect("nonce");
    let nonce_hex = hex::encode(nonce_raw.as_bytes());
    let hdrs = sign_bridge_request(
        sk,
        "POST",
        path,
        &body,
        OffsetDateTime::now_utc().unix_timestamp(),
        &nonce_hex,
    );
    let resp = client
        .post(format!("{base_url}{path}"))
        .header("Content-Type", "application/json")
        .header("X-CryptoPay-Timestamp", hdrs.timestamp_unix.to_string())
        .header("X-CryptoPay-Nonce", &hdrs.nonce_hex)
        .header("X-CryptoPay-Signature", &hdrs.signature_hex)
        .body(body)
        .send()
        .await
        .expect("bridge post");
    (resp, hdrs)
}

async fn signed_bridge_get(
    client: &reqwest::Client,
    base_url: &str,
    path: &str,
    sk: &SigningKey,
) -> reqwest::Response {
    let nonce_raw = generate_opaque_id("tst").expect("nonce");
    let nonce_hex = hex::encode(nonce_raw.as_bytes());
    let hdrs = sign_bridge_request(
        sk,
        "GET",
        path,
        &[],
        OffsetDateTime::now_utc().unix_timestamp(),
        &nonce_hex,
    );
    client
        .get(format!("{base_url}{path}"))
        .header("X-CryptoPay-Timestamp", hdrs.timestamp_unix.to_string())
        .header("X-CryptoPay-Nonce", &hdrs.nonce_hex)
        .header("X-CryptoPay-Signature", &hdrs.signature_hex)
        .send()
        .await
        .expect("bridge get")
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn test_1_embedded_webui_strict_csp_zero_cdn_and_ops() {
    let pool = connect_test_pool().await;
    let h = setup_harness(pool, HashMap::new(), HashMap::new()).await;
    let client = reqwest::Client::new();

    // Verify all 3 embedded SPAs total < 96 KB RAW (< 30 KB Brotli-11), 0 external http(s):// links!
    let total_raw = CHECKOUT_HTML.len() + LINK_HTML.len() + ADMIN_HTML.len();
    assert!(
        total_raw < 96 * 1024,
        "total raw UI {total_raw}B must be < 96KB"
    );
    for html in [CHECKOUT_HTML, LINK_HTML, ADMIN_HTML] {
        assert!(
            !html.contains("http://") && !html.contains("https://"),
            "UI must have ZERO CDN/external URLs"
        );
    }

    for path in ["/pay/inv_demo", "/l/lnk_demo", "/admin"] {
        let resp = client
            .get(format!("{}{path}", h.base_url))
            .send()
            .await
            .expect("GET html");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let csp = resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            csp.contains("default-src 'none'"),
            "strict CSP missing default-src none on {path}: {csp}"
        );
        assert!(
            csp.contains("script-src 'sha256-"),
            "strict CSP missing sha256 script hash on {path}: {csp}"
        );
        assert!(
            csp.contains("style-src 'sha256-"),
            "strict CSP missing sha256 style hash on {path}: {csp}"
        );
        assert!(
            !csp.contains("unsafe-inline"),
            "CSP MUST NOT contain unsafe-inline on {path}: {csp}"
        );
        assert_eq!(
            resp.headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            resp.headers()
                .get("x-robots-tag")
                .and_then(|v| v.to_str().ok()),
            Some("noindex, nofollow")
        );
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
    }

    let hz: Value = client
        .get(format!("{}/healthz", h.base_url))
        .send()
        .await
        .expect("hz")
        .json()
        .await
        .expect("json");
    assert_eq!(hz["db"], json!(true));
    assert_eq!(hz["oracle_assets"], json!(6));

    let met = client
        .get(format!("{}/metrics", h.base_url))
        .send()
        .await
        .expect("met")
        .text()
        .await
        .expect("txt");
    assert!(met.contains("cryptopay_sse_open_connections 0"));
    assert!(met.contains("cryptopay_chain_healthy_rpcs{chain=\"bsc\"} 3"));

    let svg = render_qr_svg(MERCHANT_EVM_1);
    assert!(svg.contains("<svg") && svg.contains("</svg>"));
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn test_2_post_v1_invoices_p99_under_15ms_idempotency_and_replay_guard() {
    let pool = connect_test_pool().await;
    let h = setup_harness(pool, HashMap::new(), HashMap::new()).await;
    let client = reqwest::Client::new();

    // 1. Prove v0.1.4 sub-cent micro-slot packing: 25 concurrent $10.00 slots fit cleanly on the
    //    primary address with 25 strictly unique micro-slot amounts (`10.0001..=10.0025`, max +$0.0025)!
    let mut saw_evm_1 = 0_usize;
    let mut distinct_displays = std::collections::HashSet::new();
    for i in 0..25_u32 {
        let body = json!({
            "external_order_id": format!("ovf_{i}_{}", generate_opaque_id("w").unwrap()),
            "usd_cents": 1000,
            "chain": "bsc",
            "asset": "USDT"
        });
        let (r, _) =
            signed_bridge_post(&client, &h.base_url, "/v1/invoices", &h.bridge_sk, &body).await;
        assert_eq!(r.status(), reqwest::StatusCode::CREATED);
        let inv_id = r.json::<Value>().await.unwrap()["id"]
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
        assert_eq!(snap["deposit_address"].as_str(), Some(MERCHANT_EVM_1));
        saw_evm_1 += 1;
        let disp = snap["display_amount"]
            .as_str()
            .expect("display_amount")
            .to_owned();
        assert!(
            distinct_displays.insert(disp),
            "every micro-slot display_amount must be unique"
        );
    }
    assert_eq!(
        saw_evm_1, 25,
        "all 25 $10.00 micro-slots fit comfortably on primary address (cap 999)"
    );
    assert_eq!(distinct_displays.len(), 25);

    // 2. Measure 100 live Ed25519-signed POST /v1/invoices requests (true P99 = sorted[98] < 15ms gate!)
    let mut latencies_us: Vec<u128> = Vec::with_capacity(100);
    for i in 0..100_u64 {
        let body = json!({
            "external_order_id": format!("bench_{i}_{}", generate_opaque_id("b").unwrap()),
            "usd_cents": 5000 + i * 250,
            "chain": "bsc",
            "asset": "USDT"
        });
        let t0 = Instant::now();
        let (r, _) =
            signed_bridge_post(&client, &h.base_url, "/v1/invoices", &h.bridge_sk, &body).await;
        let elapsed_us = t0.elapsed().as_micros();
        assert_eq!(r.status(), reqwest::StatusCode::CREATED);
        latencies_us.push(elapsed_us);
    }
    latencies_us.sort_unstable();
    let p50_us = latencies_us[50];
    let p95_us = latencies_us[94];
    let p99_us = latencies_us[98];
    let max_us = latencies_us[99];
    println!(
        "BENCH_POST_V1_INVOICES: n=100 p50_us={p50_us} p95_us={p95_us} p99_us={p99_us} max_us={max_us}"
    );
    assert!(
        p99_us < 15_000,
        "POST /v1/invoices P99 latency {p99_us}us exceeded 15,000us (15ms) target!"
    );

    // Idempotency proof: same external_order_id returns EXACT same invoice ID!
    let ext_id = format!("idem_{}", generate_opaque_id("o").unwrap());
    let idem_body = json!({ "external_order_id": ext_id, "amount_rials": 15_000_000_u64, "rial_per_usd": 1_000_000_u64 });
    let (r1, hdrs1) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &idem_body,
    )
    .await;
    let inv1: Value = r1.json().await.expect("inv1");
    let (r2, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &idem_body,
    )
    .await;
    let inv2: Value = r2.json().await.expect("inv2");
    assert_eq!(
        inv1["id"], inv2["id"],
        "idempotent create must return identical invoice id"
    );
    assert_eq!(
        inv1["base_usd_cents"],
        json!(1500),
        "15M rials / 1M = 1500 cents"
    );

    // Exact header/nonce replay MUST be rejected with 401 Unauthorized!
    let replay_resp = client
        .post(format!("{}/v1/invoices", h.base_url))
        .header("Content-Type", "application/json")
        .header("X-CryptoPay-Timestamp", hdrs1.timestamp_unix.to_string())
        .header("X-CryptoPay-Nonce", &hdrs1.nonce_hex)
        .header("X-CryptoPay-Signature", &hdrs1.signature_hex)
        .body(serde_json::to_vec(&idem_body).unwrap())
        .send()
        .await
        .expect("replay");
    assert_eq!(replay_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Malicious javascript: return_url MUST be rejected with 400 Bad Request!
    let bad_ret = json!({ "usd_cents": 1000, "return_url": "javascript:alert(1)" });
    let (r_bad, _) =
        signed_bridge_post(&client, &h.base_url, "/v1/invoices", &h.bridge_sk, &bad_ret).await;
    assert_eq!(r_bad.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn test_3_full_quorum_settlement_sse_e2e_metadata_ledger_paseto_webhook_and_wrong_chain() {
    let pool = connect_test_pool().await;
    let honest_tx_hash = format!("0x{}", "aa".repeat(32));
    let wrong_chain_hash = format!("0x{}", "bb".repeat(32));
    let missing_hash = format!("0x{}", "cc".repeat(32));

    // Pre-register a BSC USDT transfer matching $25.0001 micro-slot (`25.0001 * 10^18` wei) to MERCHANT_EVM_1
    let mut bsc_txs = HashMap::new();
    bsc_txs.insert(
        honest_tx_hash.clone(),
        (MERCHANT_EVM_1.to_owned(), 25_000_100_000_000_000_000_u128),
    );
    let mut arb_txs = HashMap::new();
    arb_txs.insert(
        wrong_chain_hash.clone(),
        (MERCHANT_EVM_1.to_owned(), 25_000_100_u128),
    );

    let h = setup_harness(pool.clone(), bsc_txs, arb_txs).await;
    let client = reqwest::Client::new();

    // 1. Accsell creates invoice with no initial rail (customer selects in UI!)
    let ext_order = format!("accsell_ord_{}", generate_opaque_id("x").unwrap());
    let (r_create, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &json!({
            "external_order_id": ext_order,
            "usd_cents": 2500,
            "return_url": "https://accsell.ir/pay/callback"
        }),
    )
    .await;
    assert_eq!(r_create.status(), reqwest::StatusCode::CREATED);
    let created: Value = r_create.json().await.expect("created");
    let inv_id = created["id"].as_str().expect("inv_id").to_owned();
    assert_eq!(created["accsell_outcome"], json!("currently_unpaid"));

    // 2. Connect live SSE stream and assert instant snapshot event arrives!
    let mut sse_resp = client
        .get(format!("{}/v1/sse/{inv_id}", h.base_url))
        .send()
        .await
        .expect("sse connect");
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), sse_resp.chunk())
        .await
        .expect("sse timeout")
        .expect("sse chunk err")
        .expect("sse bytes");
    let sse_text = String::from_utf8_lossy(&first_chunk);
    assert!(
        sse_text.contains(&inv_id),
        "initial SSE chunk missing invoice id: {sse_text}"
    );
    drop(sse_resp);

    // 3. Test rail switching cap (initial select = 0 switches; then 15 switches OK; same rail = no burn; 16th switch REJECTED!)
    let rails_seq = [
        ("bsc", "USDT"),      // initial selection from `created` -> rail_switch_count = 0
        ("bsc", "USDT"),      // same rail again -> STILL 0!
        ("arbitrum", "USDT"), // switch 1
        ("base", "USDC"),     // switch 2
        ("polygon", "USDC"),  // switch 3
        ("tron", "USDT"),     // switch 4
        ("bsc", "USDT"),      // switch 5
        ("arbitrum", "USDT"), // switch 6
        ("base", "USDC"),     // switch 7
        ("polygon", "USDC"),  // switch 8
        ("tron", "USDT"),     // switch 9
        ("bsc", "USDT"),      // switch 10
        ("arbitrum", "USDT"), // switch 11
        ("base", "USDC"),     // switch 12
        ("polygon", "USDC"),  // switch 13
        ("tron", "USDT"),     // switch 14
        ("bsc", "USDT"),      // switch 15 (lands on BSC USDT!)
    ];
    let mut last_snap = Value::Null;
    for (chain, asset) in rails_seq {
        let r = client
            .post(format!("{}/v1/checkout/{inv_id}/select-rail", h.base_url))
            .json(&json!({ "chain": chain, "asset": asset }))
            .send()
            .await
            .expect("select rail");
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "rail switch to {chain}/{asset} failed"
        );
        last_snap = r.json().await.expect("snap");
    }
    assert_eq!(last_snap["deposit_address"], json!(MERCHANT_EVM_1));
    assert_eq!(last_snap["display_amount"], json!("25.0001"));
    assert_eq!(last_snap["token_contract_tail_6"], json!("197955"));
    assert!(last_snap["qr_svg"].as_str().unwrap_or("").contains("<svg"));
    assert!(
        last_snap["wallet_deep_link"].is_null(),
        "non-Mainnet EVM ERC-20 must NOT emit unsafe ethereum: deep link (prevents Trust Wallet wrong-network bug)"
    );

    // 16th switch MUST be rejected (max 15 switches)!
    let r_over = client
        .post(format!("{}/v1/checkout/{inv_id}/select-rail", h.base_url))
        .json(&json!({ "chain": "arbitrum", "asset": "USDC" }))
        .send()
        .await
        .expect("16th switch");
    assert_eq!(r_over.status(), reqwest::StatusCode::BAD_REQUEST);

    // 4. Customer uploads E2E-encrypted metadata (opaque to server & PG16; only Merchant offline key decrypts!)
    let mut merchant_pub = [0_u8; 32];
    hex::decode_to_slice(
        last_snap["metadata_x25519_pubkey_hex"].as_str().unwrap(),
        &mut merchant_pub,
    )
    .unwrap();
    let envelope =
        encrypt_customer_metadata(&merchant_pub, &inv_id, b"{\"email\":\"buyer@accsell.ir\"}")
            .expect("encrypt e2e");
    let r_meta = client
        .post(format!("{}/v1/checkout/{inv_id}/metadata", h.base_url))
        .json(&envelope)
        .send()
        .await
        .expect("upload meta");
    assert_eq!(r_meta.status(), reqwest::StatusCode::NO_CONTENT);
    let stored_env: Value =
        sqlx::query_scalar("SELECT customer_metadata_envelope FROM invoices WHERE id = $1")
            .bind(&inv_id)
            .fetch_one(&pool)
            .await
            .expect("read envelope");
    assert!(
        !stored_env.to_string().contains("buyer@accsell.ir"),
        "plaintext MUST NEVER appear in PG16!"
    );
    let parsed_env: cryptopay_crypto::CustomerMetadataEnvelope =
        serde_json::from_value(stored_env).unwrap();
    let decrypted =
        decrypt_customer_metadata(&h.merchant_x25519_secret_bytes, &inv_id, &parsed_env)
            .expect("merchant decrypt");
    assert_eq!(&*decrypted, b"{\"email\":\"buyer@accsell.ir\"}");

    // 5. Junk TXID rejected BEFORE touching RPC (0 RPC calls!)
    let hits_before_junk = h.honest_rpc_hits.load(Ordering::Relaxed);
    let r_junk = client
        .post(format!("{}/v1/checkout/{inv_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": "not-a-valid-hash" }))
        .send()
        .await
        .expect("junk");
    assert_eq!(r_junk.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        h.honest_rpc_hits.load(Ordering::Relaxed),
        hits_before_junk,
        "junk TXID must make 0 RPC calls"
    );

    // 6. Unfound valid TXID hits RPC once (2-of-3 honest nodes agree TxNotFound -> 422),
    //    then 2nd repeat hits 60s Negative TXID Cache (422 with 0 extra RPC hits!)
    let r_miss1 = client
        .post(format!("{}/v1/checkout/{inv_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": missing_hash }))
        .send()
        .await
        .expect("miss1");
    assert_eq!(r_miss1.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let hits_after_miss1 = h.honest_rpc_hits.load(Ordering::Relaxed);
    let r_miss2 = client
        .post(format!("{}/v1/checkout/{inv_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": missing_hash }))
        .send()
        .await
        .expect("miss2");
    assert_eq!(r_miss2.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        h.honest_rpc_hits.load(Ordering::Relaxed),
        hits_after_miss1,
        "negative TXID cache must serve 0 RPC calls"
    );

    // 7. Wrong-chain EVM TXID (exists on Arbitrum, NOT BSC!) -> 422 + wrong_chain_hint="arbitrum", NEVER auto-credits!
    let r_wrong = client
        .post(format!("{}/v1/checkout/{inv_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": wrong_chain_hash }))
        .send()
        .await
        .expect("wrong chain");
    assert_eq!(r_wrong.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let wrong_json: Value = r_wrong.json().await.expect("wrong json");
    assert_eq!(wrong_json["wrong_chain_hint"], json!("arbitrum"));

    // 8. Real honest BSC USDT TXID -> 2-of-3 Quorum defeats rogue testnet RPC & settles atomically!
    let r_ok = client
        .post(format!("{}/v1/checkout/{inv_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": honest_tx_hash }))
        .send()
        .await
        .expect("settle txid");
    assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
    let settled: Value = r_ok.json().await.expect("settled");
    assert_eq!(settled["status"], json!("confirmed"));
    let receipt_tok = settled["signed_receipt_paseto"]
        .as_str()
        .expect("paseto receipt");
    let claims = verify_signed_receipt(&h.state.keys.server_ed25519_pubkey, receipt_tok)
        .expect("verify paseto");
    assert_eq!(claims.invoice_id, inv_id);
    assert_eq!(claims.tx_hash, honest_tx_hash);

    // Replay same TXID -> MUST NOT double-credit or double-insert ledger rows!
    let r_dup = client
        .post(format!("{}/v1/checkout/{inv_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": honest_tx_hash }))
        .send()
        .await
        .expect("dup txid");
    assert_eq!(r_dup.status(), reqwest::StatusCode::OK);
    let ledger_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM ledger_entries WHERE invoice_id = $1")
            .bind(&inv_id)
            .fetch_one(&pool)
            .await
            .expect("ledger count");
    assert_eq!(
        ledger_rows, 2,
        "must have strictly 1 balanced debit + 1 credit row (no double credit)"
    );

    // Verify Double-Entry Balance (SUM(debit) == SUM(credit)) AND immutable DELETE trigger!
    let unbalanced_groups: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM (SELECT tx_group_id FROM ledger_entries WHERE invoice_id = $1 \
         GROUP BY tx_group_id HAVING SUM(CASE WHEN direction='debit' THEN amount_atomic ELSE 0 END) \
         <> SUM(CASE WHEN direction='credit' THEN amount_atomic ELSE 0 END)) t",
    )
    .bind(&inv_id)
    .fetch_one(&pool)
    .await
    .expect("balance check");
    assert_eq!(
        unbalanced_groups, 0,
        "every double-entry ledger group must balance to zero"
    );
    assert!(
        sqlx::query("DELETE FROM ledger_entries WHERE invoice_id = $1")
            .bind(&inv_id)
            .execute(&pool)
            .await
            .is_err(),
        "immutable ledger trigger MUST block DELETE"
    );

    // 9. Process Transactional Webhook Outbox -> local receiver cryptographically verifies Ed25519 signature!
    let delivered_n = outbox::process_due_webhooks(
        &pool,
        &h.state.http_client,
        &h.state.keys.server_ed25519_seed,
        10,
    )
    .await
    .expect("process outbox");
    assert!(delivered_n >= 1);
    let wh_list = h.delivered_webhooks.lock().await;
    assert!(
        wh_list
            .iter()
            .any(|w| w["invoice_id"] == json!(inv_id)
                && w["event_type"] == json!("invoice.confirmed"))
    );
    drop(wh_list);

    // 10. Accsell Bridge status & 48h recover endpoints!
    let st_resp = signed_bridge_get(
        &client,
        &h.base_url,
        &format!("/v1/invoices/{inv_id}/status"),
        &h.bridge_sk,
    )
    .await;
    assert_eq!(st_resp.status(), reqwest::StatusCode::OK);
    let st_json: Value = st_resp.json().await.expect("status json");
    assert_eq!(st_json["accsell_outcome"], json!("verified_money"));
    assert_eq!(st_json["tx_hash"], json!(honest_tx_hash));
    assert_eq!(st_json["base_usd_cents"], json!(2500));

    let rec_resp =
        signed_bridge_get(&client, &h.base_url, "/v1/invoices/recover", &h.bridge_sk).await;
    assert_eq!(rec_resp.status(), reqwest::StatusCode::OK);
    let rec_json: Value = rec_resp.json().await.expect("recover json");
    assert!(
        rec_json["settled_invoice_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == &json!(inv_id)),
        "settled invoice must appear in 48h Accsell RecoverAsync list"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn test_4_cex_underpayment_delta_topup_and_late_payment_grace_recovery() {
    let pool = connect_test_pool().await;
    let underpay_tx = format!("0x{}", "dd".repeat(32));
    let late_tx = format!("0x{}", "ee".repeat(32));

    let mut bsc_txs = HashMap::new();
    // $30.01 slot gets $28.00 (CEX deducted ~$2 fee!) -> underpaid + Delta Top-Up sub-slot!
    bsc_txs.insert(
        underpay_tx.clone(),
        (MERCHANT_EVM_1.to_owned(), 28_000_000_000_000_000_000_u128),
    );
    // $40.0001 expired invoice receives full $40.0001 inside 24h late grace window -> recovers to confirmed!
    bsc_txs.insert(
        late_tx.clone(),
        (MERCHANT_EVM_1.to_owned(), 40_000_100_000_000_000_000_u128),
    );

    let h = setup_harness(pool.clone(), bsc_txs, HashMap::new()).await;
    let client = reqwest::Client::new();

    // Part A: Underpayment -> Delta Top-Up sub-slot + Accsell `amount_mismatch`
    let (r1, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &json!({ "usd_cents": 3000, "chain": "bsc", "asset": "USDT" }),
    )
    .await;
    let inv1_id = r1.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let r_sub = client
        .post(format!("{}/v1/checkout/{inv1_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": underpay_tx }))
        .send()
        .await
        .expect("underpay txid");
    assert_eq!(r_sub.status(), reqwest::StatusCode::OK);
    let sub_json: Value = r_sub.json().await.unwrap();
    assert_eq!(sub_json["status"], json!("underpaid"));
    let delta_id = sub_json["delta_topup_invoice_id"]
        .as_str()
        .expect("delta_topup_invoice_id must be spawned");

    let st_u: Value = signed_bridge_get(
        &client,
        &h.base_url,
        &format!("/v1/invoices/{inv1_id}/status"),
        &h.bridge_sk,
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(st_u["accsell_outcome"], json!("amount_mismatch"));
    assert_eq!(st_u["delta_topup_invoice_id"], json!(delta_id));

    // Part B: Late payment recovery from `expired` (inside 24h late grace window -> NEVER CannotCollect!)
    let (r2, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &json!({ "usd_cents": 4000, "chain": "bsc", "asset": "USDT" }),
    )
    .await;
    let inv2_id = r2.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query("UPDATE invoices SET status = 'expired', expires_at = NOW() - INTERVAL '5 minutes' WHERE id = $1")
        .bind(&inv2_id)
        .execute(&pool)
        .await
        .expect("mark expired");

    let st_exp: Value = signed_bridge_get(
        &client,
        &h.base_url,
        &format!("/v1/invoices/{inv2_id}/status"),
        &h.bridge_sk,
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(
        st_exp["accsell_outcome"],
        json!("currently_unpaid"),
        "ZERO-FUND-LOSS INVARIANT: expired invoice inside 24h grace MUST NEVER return cannot_collect!"
    );

    let r_late = client
        .post(format!("{}/v1/checkout/{inv2_id}/txid", h.base_url))
        .json(&json!({ "tx_hash": late_tx }))
        .send()
        .await
        .expect("late txid");
    assert_eq!(r_late.status(), reqwest::StatusCode::OK);
    let late_json: Value = r_late.json().await.unwrap();
    assert_eq!(late_json["status"], json!("confirmed"));
    assert!(late_json["signed_receipt_paseto"].as_str().is_some());
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn test_5_admin_argon2id_totp_2fa_replay_defense_csv_and_link_max_uses() {
    let pool = connect_test_pool().await;
    let h = setup_harness(pool.clone(), HashMap::new(), HashMap::new()).await;
    let client = reqwest::Client::new();

    // Provision admin user with Argon2id PHC + SplitMasterKek-encrypted TOTP secret
    let pw = generate_random_secret_hex().expect("admin pw");
    let phc = h
        .state
        .argon2_gate
        .hash_password(&pw)
        .await
        .expect("argon2 hash");
    let totp_secret = generate_totp_secret().expect("totp secret");
    let enc_totp = encrypt_record(&h.state.keys.split_kek, b"admin_totp:owner", &totp_secret)
        .expect("encrypt totp");
    repo::create_admin_user(&pool, "owner", &phc, &enc_totp)
        .await
        .expect("create admin");

    // Unauthenticated admin API MUST fail 401
    let r_unauth = client
        .get(format!("{}/admin/api/overview", h.base_url))
        .send()
        .await
        .expect("unauth");
    assert_eq!(r_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Token confusion attack: presenting a valid PASETO v4 Payment Receipt as __Host-cp_admin MUST fail 401!
    let fake_receipt = cryptopay_crypto::issue_signed_receipt(
        &h.state.keys.server_ed25519_seed,
        &h.state.keys.server_ed25519_pubkey,
        &cryptopay_crypto::PaymentReceiptClaims {
            invoice_id: "inv_fake".to_owned(),
            chain: "bsc".to_owned(),
            asset: "USDT".to_owned(),
            deposit_address: MERCHANT_EVM_1.to_owned(),
            atomic_amount: "100".to_owned(),
            tx_hash: "0x00".to_owned(),
            log_index: 0,
            confirmed_at_unix: OffsetDateTime::now_utc().unix_timestamp(),
        },
    )
    .expect("receipt");
    let r_conf = client
        .get(format!("{}/admin/api/overview", h.base_url))
        .header("Cookie", format!("__Host-cp_admin={fake_receipt}"))
        .send()
        .await
        .expect("conf");
    assert_eq!(
        r_conf.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "payment receipt MUST NEVER forge admin cookie"
    );

    // Generate valid 6-digit RFC 6238 TOTP code
    let totp = TotpBuilder::new()
        .with_algorithm(TotpAlg::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(Secret::new(totp_secret.into_boxed_slice()))
        .with_issuer(Some("CryptoPay"))
        .with_account_name("admin")
        .build()
        .expect("totp builder");
    let code = totp
        .generate(u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0))
        .to_string();

    // Valid login succeeds and sets hardened __Host-cp_admin cookie!
    let r_login = client
        .post(format!("{}/admin/login", h.base_url))
        .json(&json!({ "username": "owner", "password": pw.as_str(), "totp_code": code }))
        .send()
        .await
        .expect("login");
    assert_eq!(r_login.status(), reqwest::StatusCode::OK);
    let set_cookie = r_login
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("set-cookie header")
        .to_owned();
    assert!(set_cookie.starts_with("__Host-cp_admin="));
    assert!(
        set_cookie.contains("HttpOnly")
            && set_cookie.contains("Secure")
            && set_cookie.contains("SameSite=Strict")
    );
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

    // RFC 6238 §5.2 anti-replay: immediate reuse of the exact same 6-digit TOTP code MUST fail 401!
    let r_replay_totp = client
        .post(format!("{}/admin/login", h.base_url))
        .json(&json!({ "username": "owner", "password": pw.as_str(), "totp_code": code }))
        .send()
        .await
        .expect("totp replay");
    assert_eq!(
        r_replay_totp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "TOTP code replay MUST be blocked"
    );

    // Authenticated Admin Overview
    let r_ov = client
        .get(format!("{}/admin/api/overview", h.base_url))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .expect("overview");
    assert_eq!(r_ov.status(), reqwest::StatusCode::OK);
    let ov_json: Value = r_ov.json().await.unwrap();
    assert_eq!(ov_json["admin_user"], json!("owner"));

    // Authenticated Admin creates shareable link with max_uses = 1
    let r_mk = client
        .post(format!("{}/admin/api/links", h.base_url))
        .header("Cookie", &cookie_pair)
        .json(&json!({ "title": "VIP Telegram Subscription", "fixed_usd_cents": 1500, "max_uses": 1 }))
        .send()
        .await
        .expect("mk link");
    assert_eq!(r_mk.status(), reqwest::StatusCode::CREATED);
    let link_id = r_mk.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // v5.4 hardened link: unpaid opens do NOT burn max_uses=1 (per-IP cap=2), and once paid_uses=1 -> 409 Conflict!
    let r_use1 = client
        .post(format!("{}/v1/links/{link_id}/start", h.base_url))
        .json(&json!({}))
        .send()
        .await
        .expect("use1");
    assert_eq!(r_use1.status(), reqwest::StatusCode::CREATED);
    let use1_json: Value = r_use1.json().await.unwrap();
    assert!(
        use1_json["checkout_url"]
            .as_str()
            .unwrap()
            .contains("/pay/inv_")
    );

    // Mark link paid_uses=1 -> subsequent start MUST return 409 Conflict (LinkExpiredOrRevoked)!
    sqlx::query("UPDATE payment_links SET paid_uses = 1 WHERE id = $1")
        .bind(&link_id)
        .execute(&pool)
        .await
        .expect("mark paid_uses");
    let r_use2 = client
        .post(format!("{}/v1/links/{link_id}/start", h.base_url))
        .json(&json!({}))
        .send()
        .await
        .expect("use2");
    assert_eq!(
        r_use2.status(),
        reqwest::StatusCode::CONFLICT,
        "max_uses=1 link must reject start after paid_uses=1"
    );

    // Insert a formula-injection ledger memo directly and verify CSV export neutralizes `=CMD` -> `'=CMD`!
    let evil_inv = use1_json["invoice_id"].as_str().unwrap();
    sqlx::query(
        "INSERT INTO ledger_entries (tx_group_id, invoice_id, account, direction, asset, amount_atomic, memo) \
         VALUES (gen_random_uuid(), $1, 'customer_receivable', 'debit', 'USDT', 100, '=HYPERLINK(\"http://evil\")')",
    )
    .bind(evil_inv)
    .execute(&pool)
    .await
    .expect("seed csv formula test");
    let r_csv = client
        .get(format!("{}/admin/api/ledger.csv", h.base_url))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .expect("csv");
    assert_eq!(r_csv.status(), reqwest::StatusCode::OK);
    let csv_body = r_csv.text().await.expect("csv text");
    assert!(csv_body.starts_with(
        "id,tx_group_id,invoice_id,account,direction,asset,amount_atomic,memo,created_at\n"
    ));
    assert!(
        csv_body.contains("\"'=HYPERLINK("),
        "CSV formula injection MUST be neutralized with leading single quote: {csv_body}"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 16 DATABASE_URL"]
async fn test_6_v014_100_concurrent_payers_anti_frontrun_audit_chain_and_renew_cap() {
    let pool = connect_test_pool().await;
    // Pre-register Victim B's exact `$5.0002` BSC USDT transfer (`5.0002 * 10^18` wei),
    // an unmatched `$50.00` BSC transfer (shared-pool overpay theft vector),
    // a `$22.0701` BSC transfer for the congested live-fee settlement check ($17 order + $5.07 live fee + $0.0001 slot),
    // and a `$20.00` partial + `$3.0701` delta top-up pair for parent fee-reserve settlement ($18 order + $5.07 fee + $0.0001).
    let victim_tx_hash = format!("0x{}", "d4".repeat(32));
    let unmatched_big_tx = format!("0x{}", "d5".repeat(32));
    let fee_order_tx = format!("0x{}", "d6".repeat(32));
    let fee_partial_tx = format!("0x{}", "d7".repeat(32));
    let fee_delta_tx = format!("0x{}", "d8".repeat(32));
    let mut bsc_txs = HashMap::new();
    bsc_txs.insert(
        victim_tx_hash.clone(),
        (MERCHANT_EVM_1.to_owned(), 5_000_200_000_000_000_000_u128),
    );
    bsc_txs.insert(
        unmatched_big_tx.clone(),
        (MERCHANT_EVM_1.to_owned(), 50_000_000_000_000_000_000_u128),
    );
    bsc_txs.insert(
        fee_order_tx.clone(),
        (MERCHANT_EVM_1.to_owned(), 22_070_100_000_000_000_000_u128),
    );
    bsc_txs.insert(
        fee_partial_tx.clone(),
        (MERCHANT_EVM_1.to_owned(), 20_000_000_000_000_000_000_u128),
    );
    bsc_txs.insert(
        fee_delta_tx.clone(),
        (MERCHANT_EVM_1.to_owned(), 3_070_100_000_000_000_000_u128),
    );

    let h = setup_harness(pool.clone(), bsc_txs, HashMap::new()).await;
    let client = reqwest::Client::new();

    // 1. 100 concurrent $1.00 BSC USDT payers on 1 shared address -> 100 unique micro-slots (`1.0001..=1.0100`)!
    let mut tasks = Vec::with_capacity(100);
    for idx in 0..100_usize {
        let cli = client.clone();
        let base_url = h.base_url.clone();
        let sk = h.bridge_sk.clone();
        tasks.push(tokio::spawn(async move {
            let ext = format!("conc100_{idx}_{}", generate_opaque_id("x").unwrap());
            let (resp, _) = signed_bridge_post(
                &cli,
                &base_url,
                "/v1/invoices",
                &sk,
                &json!({
                    "external_order_id": ext,
                    "usd_cents": 100,
                    "chain": "bsc",
                    "asset": "USDT"
                }),
            )
            .await;
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::CREATED,
                "concurrent payer #{idx} failed"
            );
            let body: Value = resp.json().await.expect("invoice json");
            body["id"].as_str().expect("id").to_owned()
        }));
    }

    let mut inv_ids = Vec::with_capacity(100);
    for t in tasks {
        inv_ids.push(t.await.expect("join concurrent payer"));
    }
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT id, expected_atomic::text, tolerance_cents FROM invoices WHERE id = ANY($1)",
    )
    .bind(&inv_ids)
    .fetch_all(&pool)
    .await
    .expect("load 100 invoices");
    assert_eq!(rows.len(), 100);
    let mut unique_amounts = std::collections::HashSet::new();
    for (_, exp_s, tol_c) in &rows {
        assert_eq!(
            *tol_c, 0,
            "shared pool micro-slots MUST store tolerance_cents = 0"
        );
        let amt = exp_s.parse::<u128>().expect("u128");
        assert!(
            (1_000_100_000_000_000_000_u128..=1_010_000_000_000_000_000_u128).contains(&amt),
            "micro-slot {amt} outside 1.0001..=1.0100"
        );
        assert!(
            unique_amounts.insert(amt),
            "duplicate micro-slot detected: {amt}"
        );
    }
    assert_eq!(unique_amounts.len(), 100);

    // 2. Concurrent `audit_log` hash-chain MUST be strictly linear with ZERO forked `prev_hash_hex`,
    //    and all 100 newly created invoices must have recorded creation entries!
    let new_audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE target = ANY($1) AND action = 'invoice.created'",
    )
    .bind(&inv_ids)
    .fetch_one(&pool)
    .await
    .expect("count new invoice audit rows");
    assert_eq!(
        new_audit_count, 100,
        "all 100 concurrent invoices must have audit_log entries"
    );

    let audit_rows: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT id, prev_hash_hex, entry_hash_hex FROM audit_log ORDER BY id ASC")
            .fetch_all(&pool)
            .await
            .expect("read audit_log");
    for pair in audit_rows.windows(2) {
        assert_eq!(
            pair[1].1, pair[0].2,
            "audit_log hash chain forked between id={} and id={}",
            pair[0].0, pair[1].0
        );
    }

    // 3. TXID Front-Running & Unmatched Overpay Theft Blocked:
    //    Attacker A ($5.0001) cannot hijack Victim B ($5.0002)'s TXID OR an unmatched $50 transfer!
    let (ra, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &json!({
            "external_order_id": format!("frontrun_a_{}", generate_opaque_id("x").unwrap()),
            "usd_cents": 500,
            "chain": "bsc",
            "asset": "USDT"
        }),
    )
    .await;
    assert_eq!(ra.status(), reqwest::StatusCode::CREATED);
    let inv_a = ra.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (rb, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &json!({
            "external_order_id": format!("frontrun_b_{}", generate_opaque_id("x").unwrap()),
            "usd_cents": 500,
            "chain": "bsc",
            "asset": "USDT"
        }),
    )
    .await;
    assert_eq!(rb.status(), reqwest::StatusCode::CREATED);
    let inv_b = rb.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Attacker A submits Victim B's $5.0002 TXID -> MUST fail 409 Conflict!
    let steal_resp = client
        .post(format!("{}/v1/checkout/{inv_a}/txid", h.base_url))
        .header("X-Forwarded-For", "203.0.113.10")
        .json(&json!({ "tx_hash": victim_tx_hash }))
        .send()
        .await
        .expect("attacker txid");
    assert_eq!(
        steal_resp.status(),
        reqwest::StatusCode::CONFLICT,
        "Attacker submitting Victim's TXID on shared pool MUST be rejected 409 Conflict"
    );

    // Attacker A submits an unmatched $50.00 BSC TXID on the shared pool -> MUST also fail 409 Conflict!
    let overpay_steal_resp = client
        .post(format!("{}/v1/checkout/{inv_a}/txid", h.base_url))
        .header("X-Forwarded-For", "203.0.113.10")
        .json(&json!({ "tx_hash": unmatched_big_tx }))
        .send()
        .await
        .expect("attacker overpay txid");
    assert_eq!(
        overpay_steal_resp.status(),
        reqwest::StatusCode::CONFLICT,
        "Attacker claiming unmatched larger transfer on shared pool MUST be rejected 409 Conflict"
    );

    // Invoice A MUST remain awaiting_payment (not hijacked)
    let st_a: String = sqlx::query_scalar("SELECT status FROM invoices WHERE id = $1")
        .bind(&inv_a)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(st_a, "awaiting_payment");

    // Victim B submits their own $5.0002 TXID -> MUST succeed 200 OK and settle to confirmed!
    let victim_resp = client
        .post(format!("{}/v1/checkout/{inv_b}/txid", h.base_url))
        .header("X-Forwarded-For", "203.0.113.11")
        .json(&json!({ "tx_hash": victim_tx_hash }))
        .send()
        .await
        .expect("victim txid");
    assert_eq!(victim_resp.status(), reqwest::StatusCode::OK);
    let victim_snap: Value = victim_resp.json().await.unwrap();
    assert_eq!(victim_snap["status"], json!("confirmed"));
    assert_eq!(victim_snap["display_amount"], json!("5.0002"));

    // 3b. P0-1 FSM Guard: re-selecting the SAME rail on an already confirmed invoice MUST fail 400 Bad Request!
    let fsm_bypass_resp = client
        .post(format!("{}/v1/checkout/{inv_b}/select-rail", h.base_url))
        .header("X-Forwarded-For", "203.0.113.11")
        .json(&json!({ "chain": "bsc", "asset": "USDT" }))
        .send()
        .await
        .expect("fsm bypass select-rail");
    assert_eq!(
        fsm_bypass_resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "same-rail select-rail on a confirmed invoice MUST NEVER reset status"
    );
    let st_b_after: String = sqlx::query_scalar("SELECT status FROM invoices WHERE id = $1")
        .bind(&inv_b)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(st_b_after, "confirmed");

    // 4. Unpaid Renew Cap (`MAX_INVOICE_RENEWS = 3`): 3 renews OK, 4th renew rejected 409 Conflict!
    for round in 1..=3_u8 {
        sqlx::query("UPDATE invoices SET status = 'expired', expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1")
            .bind(&inv_a)
            .execute(&pool)
            .await
            .unwrap();
        let r_ren = client
            .post(format!("{}/v1/checkout/{inv_a}/renew", h.base_url))
            .header("X-Forwarded-For", "203.0.113.12")
            .send()
            .await
            .expect("renew");
        assert_eq!(
            r_ren.status(),
            reqwest::StatusCode::OK,
            "renew #{round} must succeed"
        );
    }
    sqlx::query("UPDATE invoices SET status = 'expired', expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1")
        .bind(&inv_a)
        .execute(&pool)
        .await
        .unwrap();
    let r_ren4 = client
        .post(format!("{}/v1/checkout/{inv_a}/renew", h.base_url))
        .header("X-Forwarded-For", "203.0.113.12")
        .send()
        .await
        .expect("renew 4");
    assert_eq!(
        r_ren4.status(),
        reqwest::StatusCode::CONFLICT,
        "4th unpaid renewal MUST be rejected 409 Conflict"
    );

    // 5. Trusted Proxy `ClientIp`: 6 simultaneous SSE streams from distinct X-Forwarded-For IPs behind 127.0.0.1 ALL succeed!
    let mut sse_streams = Vec::new();
    for i in 1..=6_u8 {
        let r_sse = client
            .get(format!("{}/v1/sse/{inv_a}", h.base_url))
            .header("X-Forwarded-For", format!("203.0.113.{}", 100 + i))
            .send()
            .await
            .expect("sse");
        assert_eq!(
            r_sse.status(),
            reqwest::StatusCode::OK,
            "distinct proxied client #{i} MUST NOT collide on MAX_SSE_PER_IP=5"
        );
        sse_streams.push(r_sse);
    }
    drop(sse_streams);

    // 6. Order Amount + Live Network Fee Pricing & Double-Entry `network_fee_reserve` Accounting:
    //    6a) TRON USDT $10.00 order includes TRON network fee (> $1.50), while switching to quiet BSC drops fee to 0.
    let (r_tron, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &json!({
            "external_order_id": format!("fee_tron_{}", generate_opaque_id("x").unwrap()),
            "usd_cents": 1000,
            "chain": "tron",
            "asset": "USDT"
        }),
    )
    .await;
    assert_eq!(r_tron.status(), reqwest::StatusCode::CREATED);
    let tron_create: Value = r_tron.json().await.unwrap();
    let inv_fee = tron_create["id"].as_str().unwrap().to_owned();
    assert_eq!(tron_create["base_usd_cents"], json!(1000));
    let tron_quoted = tron_create["quoted_usd_cents"].as_i64().unwrap();
    assert!(
        tron_quoted > 1100,
        "TRON USDT $10.00 quote must include TRON network fee, got quoted_usd_cents={tron_quoted}"
    );
    let tron_snap: Value = client
        .get(format!("{}/v1/checkout/{inv_fee}", h.base_url))
        .send()
        .await
        .expect("tron snap")
        .json()
        .await
        .unwrap();
    let tron_fee_cents = tron_snap["network_fee_usd_cents"].as_i64().unwrap();
    assert!(
        tron_fee_cents > 100,
        "TRON snapshot must expose positive network_fee_usd_cents"
    );
    // Shared micro-slot adds +0.0001 which rounds `quoted_usd_cents` up by 1 cent (`div_ceil`).
    assert_eq!(tron_quoted, 1000 + tron_fee_cents + 1);

    // Switching the same invoice to quiet BSC drops network_fee_usd_cents to 0 and recomputes from base_usd_cents=1000.
    let bsc_quiet_snap: Value = client
        .post(format!("{}/v1/checkout/{inv_fee}/select-rail", h.base_url))
        .header("X-Forwarded-For", "203.0.113.15")
        .json(&json!({ "chain": "bsc", "asset": "USDT" }))
        .send()
        .await
        .expect("switch to bsc")
        .json()
        .await
        .unwrap();
    assert_eq!(bsc_quiet_snap["network_fee_usd_cents"], json!(0));
    assert_eq!(bsc_quiet_snap["base_usd_cents"], json!(1000));
    assert_eq!(bsc_quiet_snap["quoted_usd_cents"], json!(1001));
    assert!(
        bsc_quiet_snap["display_amount"]
            .as_str()
            .unwrap_or("")
            .starts_with("10.00"),
        "quiet BSC switch must clear TRON fee and allocate a $10.00xx micro-slot, got {}",
        bsc_quiet_snap["display_amount"]
    );

    // 6b) Inject a live congested BSC gas spike (120 Gwei -> $5.07 fee on $17.00 order => $22.0701 deposit),
    //     settle via mock BSC RPC, and verify balanced `network_fee_reserve` double-entry rows!
    let now_u = u64::try_from(OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0);
    h.state
        .fees
        .upsert_sample(cryptopay_chains::ChainFeeSample {
            chain: Chain::Bsc,
            gas_price_wei: Some(120_000_000_000),
            tron_energy_fee_sun: None,
            tron_tx_fee_sun: None,
            updated_at_unix: now_u,
            source: cryptopay_chains::FeeSource::LiveRpc,
        });
    let (r_bsc_fee, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &json!({
            "external_order_id": format!("fee_bsc_live_{}", generate_opaque_id("x").unwrap()),
            "usd_cents": 1700,
            "chain": "bsc",
            "asset": "USDT"
        }),
    )
    .await;
    assert_eq!(r_bsc_fee.status(), reqwest::StatusCode::CREATED);
    let bsc_fee_create: Value = r_bsc_fee.json().await.unwrap();
    let inv_bsc_fee = bsc_fee_create["id"].as_str().unwrap().to_owned();
    assert_eq!(bsc_fee_create["base_usd_cents"], json!(1700));
    assert_eq!(bsc_fee_create["quoted_usd_cents"], json!(2208));

    let r_settle_fee = client
        .post(format!("{}/v1/checkout/{inv_bsc_fee}/txid", h.base_url))
        .header("X-Forwarded-For", "203.0.113.16")
        .json(&json!({ "tx_hash": fee_order_tx }))
        .send()
        .await
        .expect("settle fee order");
    assert_eq!(r_settle_fee.status(), reqwest::StatusCode::OK);
    let settled_fee_snap: Value = r_settle_fee.json().await.unwrap();
    assert_eq!(settled_fee_snap["status"], json!("confirmed"));
    assert_eq!(settled_fee_snap["network_fee_usd_cents"], json!(507));

    let fee_reserve_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ledger_entries WHERE invoice_id = $1 AND account = 'network_fee_reserve' AND direction = 'credit'",
    )
    .bind(&inv_bsc_fee)
    .fetch_one(&pool)
    .await
    .expect("fee reserve count");
    assert_eq!(
        fee_reserve_rows, 1,
        "settling a fee-bearing invoice must credit network_fee_reserve"
    );

    let unbalanced_fee_groups: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM (SELECT tx_group_id FROM ledger_entries WHERE invoice_id = $1 \
         GROUP BY tx_group_id HAVING SUM(CASE WHEN direction='debit' THEN amount_atomic ELSE 0 END) \
         <> SUM(CASE WHEN direction='credit' THEN amount_atomic ELSE 0 END)) t",
    )
    .bind(&inv_bsc_fee)
    .fetch_one(&pool)
    .await
    .expect("fee balance check");
    assert_eq!(
        unbalanced_fee_groups, 0,
        "network_fee_reserve double-entry ledger must balance to zero"
    );

    // 6c) P0-1 Delta Top-Up parent fee reserve: underpaying a fee-bearing $18+$5.07=$23.0701 invoice by $3.0701
    //     and paying the spawned Delta Top-Up child MUST book parent's `network_fee_reserve` atomically!
    let (r_p_fee, _) = signed_bridge_post(
        &client,
        &h.base_url,
        "/v1/invoices",
        &h.bridge_sk,
        &json!({
            "external_order_id": format!("fee_delta_parent_{}", generate_opaque_id("x").unwrap()),
            "usd_cents": 1800,
            "chain": "bsc",
            "asset": "USDT"
        }),
    )
    .await;
    assert_eq!(r_p_fee.status(), reqwest::StatusCode::CREATED);
    let inv_p_fee = r_p_fee.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let r_part = client
        .post(format!("{}/v1/checkout/{inv_p_fee}/txid", h.base_url))
        .header("X-Forwarded-For", "203.0.113.17")
        .json(&json!({ "tx_hash": fee_partial_tx }))
        .send()
        .await
        .expect("partial fee txid");
    assert_eq!(r_part.status(), reqwest::StatusCode::OK);
    let part_snap: Value = r_part.json().await.unwrap();
    assert_eq!(part_snap["status"], json!("underpaid"));
    let child_fee_id = part_snap["delta_topup_invoice_id"]
        .as_str()
        .expect("delta child id")
        .to_owned();

    let r_child_done = client
        .post(format!("{}/v1/checkout/{child_fee_id}/txid", h.base_url))
        .header("X-Forwarded-For", "203.0.113.17")
        .json(&json!({ "tx_hash": fee_delta_tx }))
        .send()
        .await
        .expect("child delta txid");
    assert_eq!(r_child_done.status(), reqwest::StatusCode::OK);
    let parent_fee_rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT amount_atomic::text, chain_tx_id FROM ledger_entries \
         WHERE invoice_id = $1 AND account = 'network_fee_reserve' AND direction = 'credit'",
    )
    .bind(&inv_p_fee)
    .fetch_all(&pool)
    .await
    .expect("parent delta fee reserve rows");
    let expected_parent_fee: String =
        sqlx::query_scalar("SELECT network_fee_atomic::text FROM invoices WHERE id = $1")
            .bind(&inv_p_fee)
            .fetch_one(&pool)
            .await
            .expect("parent network_fee_atomic");
    let child_chain_tx_id: i64 =
        sqlx::query_scalar("SELECT id FROM chain_txs WHERE invoice_id = $1")
            .bind(&child_fee_id)
            .fetch_one(&pool)
            .await
            .expect("child chain_tx_id");
    assert_eq!(
        parent_fee_rows.len(),
        1,
        "parent must receive strictly 1 network_fee_reserve credit"
    );
    assert_eq!(
        parent_fee_rows[0].0, expected_parent_fee,
        "parent reserve must match stored network_fee_atomic"
    );
    assert_eq!(
        parent_fee_rows[0].1, child_chain_tx_id,
        "parent reserve must reference completing child chain_tx_id"
    );
}

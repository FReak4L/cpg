//! Mock-HTTP unit tests + Live Mainnet Zero-API-Key Sanctions/Freeze/GoPlus/MIT-Feed Proof Suite.

use std::collections::HashMap;
use std::time::Duration;

use axum::routing::{get, post};
use axum::{Json, Router};
use cryptopay_chains::{
    ChainRpcPool, ProviderEndpoint, build_safe_http_client, default_mainnet_pools,
};
use cryptopay_risk::{
    BehavioralRiskSignals, DEFAULT_PERMISSIVE_FEEDS, FeedKind, GOPLUS_DEFAULT_BASE_URL,
    KytCredentials, KytProviderKind, OnChainRiskSignals, RiskBand, RiskError,
    build_bloom_from_records, evaluate_risk, fetch_bounded_bytes,
    fetch_bounded_bytes_unchecked_url, parse_feed_bytes, query_commercial_kyt_unchecked_url,
    query_goplus_address_security, screen_sender_onchain,
};
use cryptopay_types::{Asset, Chain};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[tokio::test]
async fn base_chain_cross_queries_eth_oracle_and_native_base_usdc_freeze() {
    // Mock ETH RPC returning Chainalysis Oracle = true (0x..01) and ETH USDT = false (0x..00)
    let eth_app = Router::new().route(
        "/",
        post(|Json(req): Json<Value>| async move {
            let to = req["params"][0]["to"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase();
            let res = if to.contains("40c57923924b5c5c5455c48d93317139addac8fb") {
                format!("0x{}01", "0".repeat(62))
            } else {
                format!("0x{}00", "0".repeat(62))
            };
            Json(json!({ "jsonrpc": "2.0", "id": 1, "result": res }))
        }),
    );
    let eth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eth_addr = eth_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(eth_listener, eth_app).await;
    });

    // Mock Base RPC returning Base USDC isBlacklisted = true (0x..01) and nonce = 0x2
    let base_app = Router::new().route(
        "/",
        post(|Json(req): Json<Value>| async move {
            let method = req["method"].as_str().unwrap_or("");
            let res = if method == "eth_getTransactionCount" {
                "0x2".to_owned()
            } else {
                format!("0x{}01", "0".repeat(62))
            };
            Json(json!({ "jsonrpc": "2.0", "id": 1, "result": res }))
        }),
    );
    let base_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_addr = base_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(base_listener, base_app).await;
    });

    let mut pools = HashMap::new();
    pools.insert(
        Chain::Ethereum,
        ChainRpcPool {
            chain: Chain::Ethereum,
            providers: vec![ProviderEndpoint {
                name: "eth_mock".to_owned(),
                url: format!("http://{eth_addr}"),
            }],
        },
    );
    pools.insert(
        Chain::Base,
        ChainRpcPool {
            chain: Chain::Base,
            providers: vec![ProviderEndpoint {
                name: "base_mock".to_owned(),
                url: format!("http://{base_addr}"),
            }],
        },
    );

    let client = reqwest::Client::new();
    let res = screen_sender_onchain(
        &client,
        &pools,
        Chain::Base,
        Asset::Usdc,
        "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
    )
    .await;
    assert!(
        res.is_sanctioned,
        "Base MUST cross-query Ethereum Chainalysis Oracle"
    );
    assert!(
        res.is_token_frozen,
        "Base MUST query native Base USDC isBlacklisted"
    );
    assert_eq!(res.sender_tx_count, Some(2));
    assert!(
        res.checked_sources
            .contains(&"chainalysis_oracle:ethereum".to_owned())
    );
    assert!(
        res.checked_sources
            .contains(&"base_usdc_blacklist".to_owned())
    );
}

#[tokio::test]
async fn bounded_feed_fetcher_blocks_oversized_oom_payload_and_kyt_plugin_works() {
    let app = Router::new()
        .route("/huge", get(|| async { "A".repeat(4096) }))
        .route(
            "/kyt",
            post(|| async { Json(json!({ "risk_score": 85, "label": "darknet_cluster" })) }),
        )
        .route(
            "/api/v1/address_security/{addr}",
            get(|| async { axum::http::StatusCode::TOO_MANY_REQUESTS }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    // 1. Streaming cap rejects 4096B payload when max_bytes=1024!
    let err = fetch_bounded_bytes_unchecked_url(&client, &format!("http://{addr}/huge"), 1024)
        .await
        .expect_err("oversized feed must fail closed");
    assert!(matches!(err, RiskError::FeedTooLarge { max_bytes: 1024 }));

    // 2. GoPlus 429 degrades cleanly to UpstreamUnavailable (never panics!)
    let gp_err = query_goplus_address_security(
        &client,
        &format!("http://{addr}"),
        Chain::Bsc,
        "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
    )
    .await
    .expect_err("429 must return error");
    assert!(matches!(gp_err, RiskError::UpstreamUnavailable { .. }));

    // 3. Optional Commercial KYT plugin parses integer risk score cleanly
    let creds = KytCredentials {
        kind: KytProviderKind::AmlBot,
        endpoint_url: format!("http://{addr}/kyt"),
        api_key: Zeroizing::new("ephemeral_test_key".to_owned()),
    };
    let report = query_commercial_kyt_unchecked_url(
        &client,
        &creds,
        Chain::Tron,
        "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
        None,
    )
    .await
    .expect("kyt report");
    assert_eq!(report.risk_score_0_100, 85);
    assert_eq!(report.provider, "amlbot");
}

#[tokio::test]
#[ignore = "hits live public mainnet RPCs, GoPlus & GitHub MIT feeds; run explicitly with --ignored"]
async fn live_mainnet_sanctions_freeze_goplus_ton_and_mit_ofac_proof() {
    let client = build_safe_http_client(Duration::from_secs(10)).expect("safe SSRF HTTP client");
    let pools = default_mainnet_pools();

    // 1. Fetch LIVE MIT OFAC ETH & TRX lists from 0xB10C and build 256 KiB ThreatBloom
    let ofac_eth_raw = fetch_bounded_bytes(&client, DEFAULT_PERMISSIVE_FEEDS[0].url, 1024 * 1024)
        .await
        .expect("fetch MIT OFAC ETH");
    let ofac_trx_raw = fetch_bounded_bytes(&client, DEFAULT_PERMISSIVE_FEEDS[1].url, 1024 * 1024)
        .await
        .expect("fetch MIT OFAC TRX");
    let mut recs = parse_feed_bytes(FeedKind::OfacEvmTxt, &ofac_eth_raw);
    let trx_recs = parse_feed_bytes(FeedKind::OfacTronTxt, &ofac_trx_raw);
    recs.addresses.extend(trx_recs.addresses);
    assert!(
        recs.addresses.len() >= 300,
        "expected >= 300 live OFAC ETH+TRX addresses"
    );

    let bloom = build_bloom_from_records(&recs);
    let live_ofac_eth = "0x0330070FD38Ec3bB94F58FA55D40368271E9e54A";
    let live_ofac_trx = "TA3rH2A7iHnm6pKH8gr9cK1EZnShnmZdFg";
    let clean_evm = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
    assert!(bloom.might_contain_address("evm", live_ofac_eth));
    assert!(bloom.might_contain_address("tron", live_ofac_trx));
    assert!(!bloom.might_contain_address("evm", clean_evm));

    // 2. Live on-chain Base screen for OFAC ETH -> proves cross-querying Ethereum Oracle + ETH USDT!
    let evm_bad =
        screen_sender_onchain(&client, &pools, Chain::Base, Asset::Usdc, live_ofac_eth).await;
    assert!(
        evm_bad.is_sanctioned,
        "live Chainalysis Oracle must flag {live_ofac_eth}"
    );
    assert!(
        evm_bad.is_token_frozen,
        "live ETH USDT/USDC must flag {live_ofac_eth}"
    );
    let verdict_bad = evaluate_risk(
        &OnChainRiskSignals {
            sanctioned: evm_bad.is_sanctioned,
            stablecoin_frozen: evm_bad.is_token_frozen,
            ..Default::default()
        },
        &BehavioralRiskSignals::default(),
    );
    assert_eq!(verdict_bad.score, 100);
    assert_eq!(verdict_bad.band, RiskBand::Red);
    assert!(verdict_bad.hard_veto);

    // 3. Live on-chain TRON USDT getBlackListStatus on real OFAC TRX address!
    let tron_bad =
        screen_sender_onchain(&client, &pools, Chain::Tron, Asset::Usdt, live_ofac_trx).await;
    assert!(
        tron_bad.is_token_frozen,
        "live TRON USDT must flag {live_ofac_trx}"
    );

    // 4. Live GoPlus free 20-flag API on real OFAC ETH address!
    let gp = query_goplus_address_security(
        &client,
        GOPLUS_DEFAULT_BASE_URL,
        Chain::Ethereum,
        live_ofac_eth,
    )
    .await
    .expect("live GoPlus query");
    assert!(
        gp.severe_count >= 1,
        "live GoPlus must flag severe threat on {live_ofac_eth}: {gp:?}"
    );

    // 5. Live TONAPI account reputation check on official TON USDT master (clean!)
    let ton_ok = screen_sender_onchain(
        &client,
        &pools,
        Chain::Ton,
        Asset::Ton,
        "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
    )
    .await;
    assert!(!ton_ok.is_ton_scam);
    assert!(
        ton_ok
            .checked_sources
            .contains(&"tonapi_account_reputation".to_owned())
    );

    // 6. Live clean EVM address -> Green (score 0)!
    let evm_clean =
        screen_sender_onchain(&client, &pools, Chain::Bsc, Asset::Usdt, clean_evm).await;
    assert!(!evm_clean.is_sanctioned && !evm_clean.is_token_frozen);
    let verdict_clean = evaluate_risk(
        &OnChainRiskSignals {
            sanctioned: evm_clean.is_sanctioned,
            stablecoin_frozen: evm_clean.is_token_frozen,
            ..Default::default()
        },
        &BehavioralRiskSignals::default(),
    );
    assert_eq!(verdict_clean.score, 0);
    assert_eq!(verdict_clean.band, RiskBand::Green);
    println!(
        "LIVE_MAINNET_V54_RISK_PROOF: PASS (OFAC_BLOOM={}, EVM_SANCTIONED=true, TRON_FROZEN=true, GOPLUS_FLAGS={:?}, TON_OK=true, CLEAN=Green/0)",
        recs.addresses.len(),
        gp.triggered_names
    );
}

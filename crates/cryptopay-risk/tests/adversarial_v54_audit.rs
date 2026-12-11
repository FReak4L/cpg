//! Red-team adversarial regression suite for v5.4 Tasks 1-3 audit findings.
//! Every test reproduces a concrete bypass, `DoS`, evasion, or fail-open vulnerability and proves it closed.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::routing::{get, post};
use axum::{Json, Router};
use cryptopay_chains::{ChainRpcPool, ProviderEndpoint};
use cryptopay_risk::{
    BehavioralRiskSignals, FeedKind, KytCredentials, KytProviderKind, OnChainRiskSignals, RiskBand,
    RiskError, ThreatBloom, evaluate_risk, extract_ascii_domain, issue_altcha_challenge_scoped,
    parse_cex_allowlist_json, parse_feed_bytes, parse_ton_stack_num,
    query_commercial_kyt_unchecked_url, query_goplus_address_security, sanitize_merchant_text,
    screen_sender_onchain, solve_altcha_challenge, validate_allowed_host, validate_safe_return_url,
    verify_altcha_solution_scoped,
};
use cryptopay_types::{Asset, Chain, TonAddress};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[test]
fn vector_01_altcha_blocks_salt_forging_giant_salt_dos_and_cross_scope_replay() {
    let secret = [0x42_u8; 32];
    let now = 1_796_000_000_i64;
    let mut rnd_a = [0_u8; 8];
    let mut rnd_b = [0_u8; 8];
    getrandom::fill(&mut rnd_a).unwrap();
    getrandom::fill(&mut rnd_b).unwrap();
    let scope_a = hex::encode(rnd_a);
    let scope_b = hex::encode(rnd_b);
    let ch = issue_altcha_challenge_scoped(&secret, 400, 120, now, Some(&scope_a)).unwrap();
    let sol = solve_altcha_challenge(&ch).expect("solvable");

    // Valid scope passes
    assert_eq!(
        verify_altcha_solution_scoped(&secret, &sol, now + 5, Some(&scope_a)).unwrap(),
        ch.challenge
    );

    // Cross-scope replay against another payment link or unscoped endpoint MUST FAIL!
    assert!(verify_altcha_solution_scoped(&secret, &sol, now + 5, Some(&scope_b)).is_err());
    assert!(verify_altcha_solution_scoped(&secret, &sol, now + 5, None).is_err());

    // Forged expires in salt (reusing valid challenge+signature) MUST FAIL HMAC immediately!
    let mut forged = sol.clone();
    forged.salt = format!("deadbeef?expires={}&scope={scope_a}", now + 999_999);
    assert!(verify_altcha_solution_scoped(&secret, &forged, now + 200, Some(&scope_a)).is_err());

    // Giant salt CPU-DoS payload (>128 bytes) MUST be rejected before hashing!
    let mut giant = sol;
    giant.salt = format!("{}?expires={}&scope=lnk_alpha", "a".repeat(256), now + 60);
    assert!(verify_altcha_solution_scoped(&secret, &giant, now + 5, Some("lnk_alpha")).is_err());
}

#[test]
fn vector_02_bloom_defeats_cross_format_ton_tron_evm_and_ipv4_mapped_v6_evasion() {
    let mut bloom = ThreatBloom::new();

    // TON: insert bounceable EQ..., query non-bounceable UQ... AND raw 0:... -> ZERO false negatives!
    let ton_eq = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
    let ton_parsed = TonAddress::parse(ton_eq).unwrap();
    bloom.insert_address("ton", ton_eq);
    assert!(bloom.might_contain_address("ton", &ton_parsed.to_non_bounceable_uq()));
    assert!(bloom.might_contain_address("ton", &ton_parsed.to_raw()));

    // TRON: insert 41-prefixed hex, query Base58 T... -> ZERO false negatives!
    bloom.insert_address("tron", "41a614f803b6fd780986a42c78ec9c7f77e6ded13c");
    assert!(bloom.might_contain_address("tron", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"));

    // EVM: insert lowercase, query EIP-55 AND uppercase 0X -> ZERO false negatives!
    bloom.insert_address("evm", "0x71c7656ec7ab88b098defb751b7401b5f6d8976f");
    assert!(bloom.might_contain_address("evm", "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"));
    assert!(bloom.might_contain_address("evm", "0X71C7656EC7AB88B098DEFB751B7401B5F6D8976F"));

    // IPv4-mapped IPv6 & non-canonical IPv6 compression -> ZERO false negatives!
    bloom.insert_ip("203.0.113.9");
    assert!(bloom.might_contain_ip("::ffff:203.0.113.9"));
    bloom.insert_ip("2001:0db8:0000:0000:0000:0000:0000:0001");
    assert!(bloom.might_contain_ip("2001:db8::1"));
}

#[test]
fn vector_03_risk_engine_enforces_hard_veto_100_and_fails_safe_when_onchain_degraded() {
    // TON scam hard veto MUST ALWAYS be exact score 100 / Red even if allowlisted!
    let ton_scam = evaluate_risk(
        &OnChainRiskSignals {
            ton_scam_flag: true,
            verified_cex_sender: true,
            ..Default::default()
        },
        &BehavioralRiskSignals::default(),
    );
    assert_eq!(ton_scam.score, 100);
    assert!(ton_scam.hard_veto);
    assert_eq!(ton_scam.band, RiskBand::Red);

    // Screening RPC outage MUST fail CLOSED to Orange (>= 65, requires_quarantine() == true)!
    let degraded = evaluate_risk(
        &OnChainRiskSignals {
            onchain_screening_degraded: true,
            ..Default::default()
        },
        &BehavioralRiskSignals::default(),
    );
    assert_eq!(degraded.score, 65);
    assert_eq!(degraded.band, RiskBand::Orange);
    assert!(degraded.band.requires_quarantine());
    assert!(!degraded.band.is_clean_for_sweep());
    assert!(!RiskBand::Yellow.is_clean_for_sweep());
    assert!(RiskBand::Green.is_clean_for_sweep());
    assert!(
        degraded
            .reasons
            .iter()
            .any(|r| r == "onchain_screening_unavailable_fail_safe")
    );

    // Degraded + triangle-scam mismatch + high-value first order escalates straight to Red (100)!
    let degraded_plus_triangle = evaluate_risk(
        &OnChainRiskSignals {
            onchain_screening_degraded: true,
            ..Default::default()
        },
        &BehavioralRiskSignals {
            creator_payer_ip_mismatch: true,
            first_order_high_value: true,
            ..Default::default()
        },
    );
    assert_eq!(degraded_plus_triangle.score, 100);
    assert_eq!(degraded_plus_triangle.band, RiskBand::Red);
}

#[test]
fn vector_04_sanitizer_blocks_host_suffix_bypass_userinfo_phishing_and_keeps_persian_zwnj() {
    let allowed = vec!["pay.accsell.ir".to_owned(), "::1".to_owned()];

    // Host header bypass tricks MUST ALL FAIL!
    assert!(validate_allowed_host("pay.accsell.ir:@evil.com", &allowed).is_err());
    assert!(validate_allowed_host("pay.accsell.ir:notaport", &allowed).is_err());
    assert!(validate_allowed_host("pay.accsell.ir:0", &allowed).is_err());
    assert!(validate_allowed_host("pay.accsell.ir:99999", &allowed).is_err());
    assert!(validate_allowed_host("pay.accsell.ir:443:80", &allowed).is_err());
    assert!(validate_allowed_host("[::1]evil.com", &allowed).is_err());
    assert!(validate_allowed_host("xn--py-2fa.accsell.ir", &allowed).is_err());
    assert!(validate_allowed_host("[::1]:8090", &allowed).is_ok());
    assert!(validate_allowed_host("pay.accsell.ir:443", &allowed).is_ok());

    // return_url anti-phishing: userinfo, http://, ftp://, BiDi, homograph MUST FAIL!
    assert!(validate_safe_return_url("https://pay.accsell.ir@evil.xyz/callback").is_err());
    assert!(validate_safe_return_url("http://pay.accsell.ir/callback").is_err());
    assert!(extract_ascii_domain("ftp://evil.xyz/file").is_err());
    assert_eq!(
        validate_safe_return_url("https://Accsell.IR/orders/123").unwrap(),
        "accsell.ir"
    );

    // Persian ZWNJ (U+200C نیم‌فاصله) MUST PASS while newline/ZWSP/BiDi MUST FAIL!
    let persian_zwnj = "اشتراک ویژه اکسل — پرداخت ایمن می‌شود";
    assert_eq!(
        sanitize_merchant_text(persian_zwnj, 140).unwrap(),
        persian_zwnj
    );
    assert!(sanitize_merchant_text("Line1\nFakeWarning", 140).is_err());
    assert!(sanitize_merchant_text("ZeroWidth\u{200B}Space", 140).is_err());
    assert!(sanitize_merchant_text("Soft\u{00AD}Hyphen", 140).is_err());
}

#[test]
fn vector_05_feed_parsers_block_cidr_dos_deduplicate_and_parse_cex_allowlist() {
    // Poisoned CIDR feed with /0, /99, loopback, private ranges -> ONLY safe public CIDR kept & deduplicated!
    let drop = parse_feed_bytes(
        FeedKind::SpamhausDropTxt,
        b"0.0.0.0/0 ; poison\n198.51.100.0/99 ; pg_crash\n127.0.0.0/8 ; loopback\n10.0.0.0/8 ; rfc1918\n198.51.100.0/24 ; SBL1\n198.51.100.0/24 ; dup\n",
    );
    assert_eq!(drop.ip_cidrs, vec!["198.51.100.0/24".to_owned()]);

    // Duplicate OpenPhish URLs on same host + bare IP literal -> deduplicated hostname only!
    let phish = parse_feed_bytes(
        FeedKind::PhishingDomainsTxt,
        b"https://evil.example/a\nhttps://EVIL.EXAMPLE/b\nhttp://198.51.100.5/login\n",
    );
    assert_eq!(phish.domains, vec!["evil.example".to_owned()]);

    // BadIpsTxt rejects private/loopback and canonicalizes IPv4-mapped IPv6
    let ips = parse_feed_bytes(
        FeedKind::BadIpsTxt,
        b"127.0.0.1\n192.168.1.1\n203.0.113.5\n::ffff:203.0.113.5\n",
    );
    assert_eq!(ips.ip_cidrs, vec!["203.0.113.5".to_owned()]);

    // CEX allowlist JSON canonicalizes EVM/TRON/TON & deduplicates
    let cex = parse_cex_allowlist_json(
        br#"[
            {"chain_family":"evm","address":"0x71C7656EC7ab88b098defB751B7401B5f6d8976F","exchange":"Binance"},
            {"chain_family":"evm","address":"0x71c7656ec7ab88b098defb751b7401b5f6d8976f","exchange":"BinanceDup"},
            {"chain_family":"ton","address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","exchange":"OKX"},
            {"chain_family":"evm","address":"not_an_address","exchange":"Bad"}
        ]"#,
    );
    assert_eq!(cex.len(), 2);
    assert_eq!(cex[0].chain_family, "evm");
    assert_eq!(cex[1].chain_family, "ton");
    assert!(cex[1].address_norm.starts_with("0:"));
}

#[tokio::test]
async fn vector_06_evm_rogue_rpc_override_bsc_usdc_cross_check_and_outage_fail_safe() {
    // 1. Rogue RPC #1 returns false (0x..00), honest RPC #2 returns true (0x..01) on Chainalysis + ETH USDC!
    let rogue_app = Router::new().route(
        "/",
        post(|| async {
            Json(json!({ "jsonrpc": "2.0", "id": 1, "result": format!("0x{}00", "0".repeat(62)) }))
        }),
    );
    let honest_app = Router::new().route(
        "/",
        post(|Json(req): Json<Value>| async move {
            let to = req["params"][0]["to"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase();
            // Flag Chainalysis Oracle AND Ethereum L1 Circle USDC (even though payment is BSC USDT!)
            let res = if to.contains("40c57923924b5c5c5455c48d93317139addac8fb")
                || to.contains("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
            {
                format!("0x{}01", "0".repeat(62))
            } else {
                format!("0x{}00", "0".repeat(62))
            };
            Json(json!({ "jsonrpc": "2.0", "id": 1, "result": res }))
        }),
    );

    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l1, rogue_app).await;
    });

    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l2, honest_app).await;
    });

    let mut pools = HashMap::new();
    pools.insert(
        Chain::Ethereum,
        ChainRpcPool {
            chain: Chain::Ethereum,
            providers: vec![
                ProviderEndpoint {
                    name: "eth_rogue".to_owned(),
                    url: format!("http://{a1}"),
                },
                ProviderEndpoint {
                    name: "eth_honest".to_owned(),
                    url: format!("http://{a2}"),
                },
            ],
        },
    );
    pools.insert(
        Chain::Bsc,
        ChainRpcPool {
            chain: Chain::Bsc,
            providers: vec![
                ProviderEndpoint {
                    name: "bsc_rogue".to_owned(),
                    url: format!("http://{a1}"),
                },
                ProviderEndpoint {
                    name: "bsc_honest".to_owned(),
                    url: format!("http://{a2}"),
                },
            ],
        },
    );

    let client = reqwest::Client::new();
    let bsc_res = screen_sender_onchain(
        &client,
        &pools,
        Chain::Bsc,
        Asset::Usdt,
        "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
    )
    .await;
    assert!(
        bsc_res.is_sanctioned,
        "honest RPC #2 must override rogue RPC #1 returning false"
    );
    assert!(
        bsc_res.is_token_frozen,
        "BSC USDT must cross-check Ethereum L1 Circle USDC blacklist!"
    );
    assert!(!bsc_res.all_critical_checks_failed());

    // 2. Total outage -> all_critical_checks_failed() MUST be true (never silently Green!)
    let dead_pools: HashMap<Chain, ChainRpcPool> = HashMap::new();
    let dead_res = screen_sender_onchain(
        &client,
        &dead_pools,
        Chain::Ethereum,
        Asset::Usdt,
        "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
    )
    .await;
    assert!(dead_res.all_critical_checks_failed());
}

#[tokio::test]
async fn vector_07_ton_status_and_native_ton_checks_usdt_freeze() {
    let client = reqwest::Client::new();
    // TON stack numeric parsing ("0x00" = clean 0, "0x3" = frozen 3) + native TON checks USDT freeze!
    assert_eq!(parse_ton_stack_num("0x00"), Some(0));
    assert_eq!(parse_ton_stack_num("0X0"), Some(0));
    assert_eq!(parse_ton_stack_num("0x3"), Some(3));

    let ton_calls = Arc::new(AtomicUsize::new(0));
    let ton_calls_c = Arc::clone(&ton_calls);
    let ton_mock = Router::new()
        .route("/accounts/{uq}", get(|| async { Json(json!({ "is_scam": false })) }))
        .route(
            "/jetton/wallets",
            get(|| async { Json(json!({ "jetton_wallets": [{ "address": "0:1111111111111111111111111111111111111111111111111111111111111111" }] })) }),
        )
        .route(
            "/runGetMethod",
            post(move || {
                let c = ton_calls_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    let v = if c == 0 { "0x00" } else { "0x3" };
                    Json(json!({ "exit_code": 0, "stack": [{ "type": "num", "value": v }] }))
                }
            }),
        );
    let lt = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = lt.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(lt, ton_mock).await;
    });

    let mut ton_pools = HashMap::new();
    ton_pools.insert(
        Chain::Ton,
        ChainRpcPool {
            chain: Chain::Ton,
            providers: vec![
                ProviderEndpoint {
                    name: "tonapi_mock".to_owned(),
                    url: format!("http://{at}"),
                },
                ProviderEndpoint {
                    name: "toncenter_mock".to_owned(),
                    url: format!("http://{at}"),
                },
            ],
        },
    );
    let ton_clean = screen_sender_onchain(
        &client,
        &ton_pools,
        Chain::Ton,
        Asset::Ton,
        "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
    )
    .await;
    assert!(
        !ton_clean.is_token_frozen,
        "0x00 must NOT false-positive freeze"
    );
    let ton_frozen_native = screen_sender_onchain(
        &client,
        &ton_pools,
        Chain::Ton,
        Asset::Ton,
        "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
    )
    .await;
    assert!(
        ton_frozen_native.is_token_frozen,
        "USDT-frozen TON sender must be caught even on native TON!"
    );
}

#[tokio::test]
async fn vector_08_goplus_soft_rate_limit_and_kyt_secret_hygiene() {
    let client = reqwest::Client::new();
    let api_mock = Router::new()
        .route(
            "/api/v1/address_security/{addr}",
            get(|| async {
                Json(json!({ "code": 4029, "message": "too many requests", "result": null }))
            }),
        )
        .route(
            "/kyt_str",
            post(|| async { Json(json!({ "risk_score": "92", "label": "ransomware\ncluster" })) }),
        );
    let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let aa = la.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(la, api_mock).await;
    });

    let gp_soft = query_goplus_address_security(
        &client,
        &format!("http://{aa}"),
        Chain::Ethereum,
        "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
    )
    .await
    .expect_err("GoPlus code=4029 must NOT silently return clean");
    assert!(matches!(gp_soft, RiskError::UpstreamUnavailable { .. }));

    // Invalid address rejected BEFORE network call
    assert!(matches!(
        query_goplus_address_security(&client, &format!("http://{aa}"), Chain::Ethereum, "../evil")
            .await,
        Err(RiskError::UnsafeInput(_))
    ));

    // CRLF API key rejected
    let bad_creds = KytCredentials {
        kind: KytProviderKind::MistTrack,
        endpoint_url: format!("http://{aa}/kyt_str"),
        api_key: Zeroizing::new("key\r\nX-Evil: 1".to_owned()),
    };
    assert!(matches!(
        query_commercial_kyt_unchecked_url(
            &client,
            &bad_creds,
            Chain::Ethereum,
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            None
        )
        .await,
        Err(RiskError::UnsafeInput(_))
    ));

    // String score parsed cleanly and control chars stripped from summary
    let ok_creds = KytCredentials {
        kind: KytProviderKind::MistTrack,
        endpoint_url: format!("http://{aa}/kyt_str"),
        api_key: Zeroizing::new("valid_key_123".to_owned()),
    };
    let rep = query_commercial_kyt_unchecked_url(
        &client,
        &ok_creds,
        Chain::Ethereum,
        "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        None,
    )
    .await
    .unwrap();
    assert_eq!(rep.risk_score_0_100, 92);
    assert_eq!(rep.summary, "ransomwarecluster");
}

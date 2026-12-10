//! Live Mainnet Zero-CEX Integration Proof (run explicitly with `cargo test --test live_mainnet_proof -- --ignored --nocapture`).
//!
//! Proves our REAL Rust `cryptopay-chains` post-DNS SSRF-safe `rustls` client works LIVE on mainnet across:
//! 1. All 5 Chainlink feeds (`ETH`, `USDT`, `USDC`, `BNB`, `TRX`) over 2-of-2 independent RPC Quorum.
//! 2. `STON.fi` + `DeDust` Dual-DEX TON/USD on TON Mainnet (`spread <= 1.5%`).
//! 3. Live 2-of-2 TRON Solidity Quorum (`TronGrid` + `PublicNode`) verifying a REAL finalized TRC-20 USDT tx!
//! 4. Live 2-of-2 TON Jetton Quorum (`Toncenter v3` Base64 + `TONAPI` hex) verifying a REAL mainnet USDT Jetton tx!

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cryptopay_chains::{
    CHAINLINK_FEEDS, MAX_RPC_RESPONSE_BYTES, TonDualDexTwap, build_safe_http_client,
    canonicalize_ton_hash, default_mainnet_pools, fetch_and_verify_ton_jetton_tx,
    fetch_and_verify_tron_tx, fetch_chainlink_price_usd_micros,
    fetch_ton_dual_dex_price_usd_micros, read_bounded_json,
};
use cryptopay_types::{Asset, Chain, TonAddress, TronAddress};
use serde_json::json;

#[tokio::test]
#[ignore = "hits live public mainnet RPCs; run explicitly with --ignored"]
async fn live_mainnet_zero_cex_chainlink_quorum_and_ton_dual_dex_proof() {
    let client = build_safe_http_client(Duration::from_secs(12)).unwrap();
    let pools = default_mainnet_pools();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    for spec in CHAINLINK_FEEDS {
        let pool = &pools[&spec.chain];
        let quorum = fetch_chainlink_price_usd_micros(&client, &pool.providers, spec, now_unix)
            .await
            .unwrap_or_else(|e| panic!("Live Chainlink {:?} failed: {e}", spec.asset));
        assert!(quorum.agreed_providers.len() >= 2);
        println!(
            "LIVE_CHAINLINK {:?} ({:?}): price_usd_micros={} agreed={:?}",
            spec.asset, spec.chain, quorum.value, quorum.agreed_providers
        );
    }

    let (ston_p, dedust_p) = fetch_ton_dual_dex_price_usd_micros(
        &client,
        "https://toncenter.com/api/v3",
        "https://tonapi.io/v2",
    )
    .await
    .expect("Live TON Dual-DEX fetch failed");
    let mut twap = TonDualDexTwap::new();
    let median = twap
        .record_dual_dex_quote(ston_p, dedust_p)
        .expect("TON Dual-DEX spread exceeded 1.5%");
    println!("LIVE_TON_DUAL_DEX: stonfi={ston_p} dedust={dedust_p} median_usd_micros={median}");
}

#[tokio::test]
#[ignore = "hits live public mainnet RPCs; run explicitly with --ignored"]
async fn live_mainnet_tron_usdt_2_of_3_solidity_quorum_proof() {
    let client = build_safe_http_client(Duration::from_secs(15)).unwrap();
    let pools = default_mainnet_pools();

    // Query `solidity_tip - 5` (~15s old) from PublicNode so we don't exhaust TronGrid's 300-credit/s unauthenticated bucket.
    let now_resp = client
        .post("https://tron-rpc.publicnode.com/walletsolidity/getblock")
        .json(&json!({"detail": false}))
        .send()
        .await
        .unwrap();
    let now_hdr = read_bounded_json(now_resp, "publicnode_tip", MAX_RPC_RESPONSE_BYTES)
        .await
        .unwrap();
    let tip_num = now_hdr
        .pointer("/block_header/raw_data/number")
        .and_then(serde_json::Value::as_u64)
        .unwrap();
    let blk_resp = client
        .post("https://tron-rpc.publicnode.com/walletsolidity/getblockbynum")
        .json(&json!({"num": tip_num - 5}))
        .send()
        .await
        .unwrap();
    let blk = read_bounded_json(blk_resp, "publicnode_settled_blk", 4 * 1024 * 1024)
        .await
        .unwrap();
    let mut found_trc = None;
    if let Some(txs) = blk
        .get("transactions")
        .and_then(serde_json::Value::as_array)
    {
        for tx in txs {
            let ret = tx
                .pointer("/ret/0/contractRet")
                .and_then(serde_json::Value::as_str);
            let ctype = tx
                .pointer("/raw_data/contract/0/type")
                .and_then(serde_json::Value::as_str);
            let caddr = tx
                .pointer("/raw_data/contract/0/parameter/value/contract_address")
                .and_then(serde_json::Value::as_str);
            let data = tx
                .pointer("/raw_data/contract/0/parameter/value/data")
                .and_then(serde_json::Value::as_str);
            if ret == Some("SUCCESS")
                && ctype == Some("TriggerSmartContract")
                && caddr.map(str::to_ascii_lowercase).as_deref()
                    == Some("41a614f803b6fd780986a42c78ec9c7f77e6ded13c")
                && let (Some(txid), Some(call_data)) =
                    (tx.get("txID").and_then(serde_json::Value::as_str), data)
                && call_data.starts_with("a9059cbb")
                && call_data.len() >= 72
            {
                let to_hex20 = &call_data[32..72];
                if let Ok(recipient) = TronAddress::parse_log_hex(to_hex20) {
                    found_trc = Some((txid.to_owned(), recipient));
                    break;
                }
            }
        }
    }
    let (trc_txid, trc_recipient) =
        found_trc.expect("expected at least 1 TRC-20 USDT transfer in settled TRON block");
    let trc_quorum = fetch_and_verify_tron_tx(
        &client,
        &pools[&Chain::Tron].providers,
        Asset::Usdt,
        &trc_txid,
        trc_recipient,
        1_700_000_000,
    )
    .await
    .unwrap_or_else(|e| panic!("Live TRON 2-of-N Quorum failed on {trc_txid}: {e}"));
    assert!(trc_quorum.agreed_providers.len() >= 2);
    assert_ne!(trc_quorum.value.len(), 0);
    println!(
        "LIVE_TRON_USDT_QUORUM: tx={} blk={} amount_atomic={} agreed={:?}",
        trc_quorum.value[0].tx_hash,
        trc_quorum.value[0].block_number,
        trc_quorum.value[0].amount.raw(),
        trc_quorum.agreed_providers
    );
}

#[tokio::test]
#[ignore = "hits live public mainnet RPCs; run explicitly with --ignored"]
async fn live_mainnet_ton_usdt_jetton_2_of_2_quorum_proof() {
    let client = build_safe_http_client(Duration::from_secs(15)).unwrap();
    // Respect Toncenter free-tier 1 req/s spacing after preceding live test
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let tc_resp = client
        .get("https://toncenter.com/api/v3/jetton/transfers?jetton_master=EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs&limit=5")
        .send()
        .await
        .unwrap();
    let tc_json = read_bounded_json(tc_resp, "toncenter_recent", MAX_RPC_RESPONSE_BYTES)
        .await
        .unwrap();
    let mut found_jetton = None;
    for item in tc_json["jetton_transfers"].as_array().unwrap() {
        if item["transaction_aborted"].as_bool() == Some(false)
            && let (Some(h), Some(d)) = (
                item["transaction_hash"].as_str(),
                item["destination"].as_str(),
            )
            && let (Ok(hex_h), Ok(dest_addr)) = (canonicalize_ton_hash(h), TonAddress::parse(d))
        {
            found_jetton = Some((hex_h, dest_addr));
            break;
        }
    }
    let (jetton_tx_hex, jetton_recipient) =
        found_jetton.expect("expected at least 1 live TON USDT Jetton transfer");
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let jetton_quorum = fetch_and_verify_ton_jetton_tx(
        &client,
        "https://toncenter.com/api/v3",
        "https://tonapi.io/v2",
        &jetton_tx_hex,
        jetton_recipient,
        1_700_000_000,
    )
    .await
    .unwrap_or_else(|e| panic!("Live TON 2-of-2 Quorum failed on {jetton_tx_hex}: {e}"));
    assert_eq!(
        jetton_quorum.agreed_providers,
        vec!["tonapi", "toncenter_v3"]
    );
    println!(
        "LIVE_TON_USDT_QUORUM: tx={} lt={} amount_atomic={} agreed={:?}",
        jetton_quorum.value.tx_hash,
        jetton_quorum.value.ton_lt,
        jetton_quorum.value.amount.raw(),
        jetton_quorum.agreed_providers
    );
}

#[tokio::test]
#[ignore = "hits live public mainnet RPCs; run explicitly with --ignored"]
async fn live_mainnet_fee_probe_and_dynamic_ranking_proof() {
    use cryptopay_chains::{
        ChainCircuitBreaker, FeeSource, FeeStore, MAX_FEE_SAMPLE_AGE_SECS, OracleQuote,
        OracleSnapshot, OracleStore, poll_chain_fee_sample, rank_healthy_rails_with_fees,
    };
    use cryptopay_types::asset::ALLOWED_RAILS;
    use std::collections::HashMap;

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let client = build_safe_http_client(Duration::from_secs(10)).unwrap();
    let pools = default_mainnet_pools();

    // 1. Live Chainlink zero-CEX prices
    let oracle = OracleStore::new();
    let mut quotes = HashMap::new();
    for spec in CHAINLINK_FEEDS {
        let pool = &pools[&spec.chain];
        if let Ok(q) =
            fetch_chainlink_price_usd_micros(&client, &pool.providers, spec, now_unix).await
        {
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
    assert!(
        quotes.contains_key(&Asset::Usdt),
        "live Chainlink USDT quote required"
    );
    assert!(
        quotes.contains_key(&Asset::Bnb),
        "live Chainlink BNB quote required"
    );
    oracle.update(OracleSnapshot {
        quotes,
        refreshed_at_unix: now_unix,
    });

    // 2. Live on-chain fee polling across all configured mainnet RPC pools
    let fees = FeeStore::new();
    let mut breakers = HashMap::new();
    for (&chain, pool) in &pools {
        let mut cb = ChainCircuitBreaker::new(chain, &pool.providers, 3, 60);
        for p in &pool.providers {
            cb.record_success(&p.name);
        }
        breakers.insert(chain, cb);
        if let Some(sample) = poll_chain_fee_sample(&client, chain, &pool.providers, now_unix).await
        {
            println!(
                "LIVE_FEE_SAMPLE: chain={:?} gas_wei={:?} tron_energy_sun={:?} src={:?}",
                sample.chain, sample.gas_price_wei, sample.tron_energy_fee_sun, sample.source
            );
            fees.upsert_sample(sample);
        }
    }

    let usdt_rails: Vec<_> = ALLOWED_RAILS
        .iter()
        .filter(|r| r.rail.asset == Asset::Usdt)
        .collect();
    let ranked = rank_healthy_rails_with_fees(
        &usdt_rails,
        &oracle,
        &fees,
        &breakers,
        now_unix,
        600,
        MAX_FEE_SAMPLE_AGE_SECS,
    );
    assert!(!ranked.is_empty(), "expected live ranked USDT rails");
    for (idx, r) in ranked.iter().enumerate() {
        println!(
            "LIVE_RANK #{}: {:?} {} eta={}s fee={} ({}us) congestion={:?} src={:?} score={} rec={}",
            idx + 1,
            r.spec.rail.chain,
            r.spec.contract.map_or("native", |c| c.standard),
            r.effective_eta_secs,
            r.estimated_fee_display,
            r.estimated_fee_usd_micros,
            r.congestion,
            r.fee_source,
            r.score,
            r.recommended
        );
    }
    let live_count = ranked
        .iter()
        .filter(|r| r.fee_source == FeeSource::LiveRpc)
        .count();
    assert!(
        live_count >= 4,
        "expected >= 4 live RPC fee samples, got {live_count}"
    );
    assert!(
        ranked[0].recommended,
        "top healthy rail must be recommended"
    );
}

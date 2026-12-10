//! Comprehensive Phase 1 <-> Phase 2 End-to-End Integration Proof Suite.
//!
//! Proves BOTH:
//! 1. Standalone Gateway E2E (offline signed wallets -> watch-only HD -> `ArcSwap` oracle ->
//!    lossless quote -> browser E2E metadata -> real local HTTP 2-of-3 Quorum vs rogue RPC & OOM bomb ->
//!    atomic settlement -> FSM -> PASETO v4 signed receipt).
//! 2. Step-by-Step Accsell Integration Contract (`IPaymentGateway` / `PaymentFlow.cs` IRR->USD ceiling,
//!    Ed25519 bridge auth, zero-fund-loss 24h late-payment grace `GatewayOutcome` mapping, and zero-leak
//!    Persian `ProblemCode` error hygiene).

use std::collections::HashMap;
use std::time::Duration;

use cryptopay_chains::{
    ChainCircuitBreaker, ChainError, ChainRpcPool, ERC20_TRANSFER_TOPIC0, EvmInvoiceTarget,
    MAX_RPC_RESPONSE_BYTES, OracleQuote, OracleSnapshot, OracleStore, ProviderEndpoint,
    build_checkout_quote, canonicalize_ton_hash, fetch_and_verify_evm_tx,
    probe_wrong_evm_network_hint, rank_healthy_rails, read_bounded_json,
};
use cryptopay_crypto::{
    NonceReplayCache, PaymentReceiptClaims, decrypt_customer_metadata, derive_evm_child,
    derive_tron_child, encrypt_customer_metadata, issue_signed_receipt, sign_bridge_request,
    sign_wallet_manifest, verify_bridge_request, verify_signed_receipt, verify_wallet_manifest,
};
use cryptopay_types::{
    AccsellGatewayOutcome, Asset, AtomicPaymentMatch, CanonicalAddress, Chain, InvoiceState,
    PaymentRail, TonAddress, UsdCents, evaluate_atomic_payment, rials_to_usd_cents_ceil,
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

const BIP44_EVM_XPUB: &str = "xpub6EF8jXqFeFEW5bwMU7RpQtHkzE4KJxcqJtvkCjJumzW8CPpacXkb92ek4WzLQXjL93HycJwTPUAcuNxCqFPKKU5m5Z2Vq4nCyh5CyPeBFFr";
const BIP44_TRON_XPUB: &str = "xpub6EuK4CZWW5urEHdwAVDdDw327danAtccFcrXYvgf1DHrPXRwErt36xStQ2PNhn4hpwzPbzJ8pJVpewgChRnSs59q5Ay61GCfQZKUe71gbLq";

/// Spawns a tiny real loopback HTTP server answering JSON-RPC requests using `handler`.
async fn spawn_mock_http_rpc<F>(handler: F) -> String
where
    F: Fn(&str) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = std::sync::Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let h = handler.clone();
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let resp_body = h(body);
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(http.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

/// Exact integer decimal string parser (proves `parse_decimal(display, decimals) == expected_atomic`!).
fn parse_decimal_to_atomic_exact(display: &str, decimals: u8) -> u128 {
    let mut parts = display.split('.');
    let whole: u128 = parts.next().unwrap().parse().unwrap();
    let frac_str = parts.next().unwrap_or("");
    assert!(
        parts.next().is_none(),
        "display string had multiple dots: {display}"
    );
    assert!(
        frac_str.len() <= usize::from(decimals),
        "display exceeded asset decimals"
    );
    let scale = 10_u128.pow(u32::from(decimals));
    let padded = format!("{frac_str:0<width$}", width = usize::from(decimals));
    let frac: u128 = if padded.is_empty() {
        0
    } else {
        padded.parse().unwrap()
    };
    whole * scale + frac
}

async fn spawn_honest_bsc_mock(
    tx_hash: String,
    blk_hash: String,
    sender: cryptopay_types::EvmAddress,
    recipient: cryptopay_types::EvmAddress,
    amount_atomic: u128,
    ts: u64,
) -> String {
    let t0 = format!("0x{}", hex::encode(ERC20_TRANSFER_TOPIC0));
    let t1 = format!(
        "0x000000000000000000000000{}",
        hex::encode(sender.as_bytes())
    );
    let t2 = format!(
        "0x000000000000000000000000{}",
        hex::encode(recipient.as_bytes())
    );
    let data = format!("0x{amount_atomic:064x}");
    spawn_mock_http_rpc(move |body: &str| {
        let v: Value = serde_json::from_str(body).unwrap_or_default();
        match v.get("method").and_then(Value::as_str).unwrap_or("") {
            "eth_chainId" => json!({"jsonrpc":"2.0","id":1,"result":"0x38"}).to_string(),
            "eth_getTransactionReceipt" => json!({
                "jsonrpc":"2.0","id":1,"result":{
                    "transactionHash": tx_hash,
                    "blockNumber": "0x200",
                    "blockHash": blk_hash,
                    "status": "0x1",
                    "logs": [{
                        "address": "0x55d398326f99059ff775485246999027b3197955",
                        "topics": [t0, t1, t2],
                        "data": data,
                        "logIndex": "0x3",
                        "removed": false
                    }]
                }
            })
            .to_string(),
            "eth_getBlockByHash" => json!({
                "jsonrpc":"2.0","id":1,"result":{
                    "number": "0x200",
                    "hash": blk_hash,
                    "timestamp": format!("0x{ts:x}")
                }
            })
            .to_string(),
            "eth_blockNumber" => json!({"jsonrpc":"2.0","id":1,"result":"0x205"}).to_string(),
            "eth_getBlockByNumber" => {
                json!({"jsonrpc":"2.0","id":1,"result":{"number":"0x204"}}).to_string()
            }
            _ => json!({"jsonrpc":"2.0","id":1,"result":null}).to_string(),
        }
    })
    .await
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn standalone_full_lifecycle_phase1_plus_phase2_with_real_http_quorum() {
    let root_seed = [0x42_u8; 32];
    let root_signing = SigningKey::from_bytes(&root_seed);
    let root_verifying = root_signing.verifying_key().to_bytes();

    let meta_sec = [0x24_u8; 32];
    let meta_pub = *X25519PublicKey::from(&X25519StaticSecret::from(meta_sec)).as_bytes();

    let merchant_evm = derive_evm_child(BIP44_EVM_XPUB, 0).unwrap();
    let merchant_tron = derive_tron_child(BIP44_TRON_XPUB, 0).unwrap();
    let manifest = format!(
        "version = 1\nmerchant_id = \"standalone-shop\"\nevm = \"{}\"\ntron = \"{}\"\n",
        merchant_evm.to_eip55(),
        merchant_tron.to_base58()
    );
    let manifest_sig = sign_wallet_manifest(&root_signing, manifest.as_bytes());
    verify_wallet_manifest(&root_verifying, manifest.as_bytes(), &manifest_sig).unwrap();

    let now = 1_795_979_000_u64;
    let oracle_store = OracleStore::new();
    let mut quotes = HashMap::new();
    quotes.insert(
        Asset::Usdt,
        OracleQuote {
            asset: Asset::Usdt,
            price_usd_micros: 999_500,
            updated_at_unix: now - 10,
            source: "chainlink".to_owned(),
        },
    );
    oracle_store.update(OracleSnapshot {
        quotes,
        refreshed_at_unix: now,
    });

    let bsc_eps = vec![
        ProviderEndpoint::new_public("p1", "https://bsc-rpc.publicnode.com").unwrap(),
        ProviderEndpoint::new_public("p2", "https://bsc-dataseed.binance.org").unwrap(),
    ];
    let eth_eps = vec![
        ProviderEndpoint::new_public("e1", "https://eth.drpc.org").unwrap(),
        ProviderEndpoint::new_public("e2", "https://ethereum-rpc.publicnode.com").unwrap(),
    ];
    let mut cb_bsc = ChainCircuitBreaker::new(Chain::Bsc, &bsc_eps, 1, 60);
    cb_bsc.record_success_with_latency("p1", 85);
    let mut cb_eth = ChainCircuitBreaker::new(Chain::Ethereum, &eth_eps, 1, 60);
    cb_eth.record_failure("e1", now);

    let mut breakers = HashMap::new();
    breakers.insert(Chain::Bsc, cb_bsc);
    breakers.insert(Chain::Ethereum, cb_eth);

    let bsc_usdt_spec = PaymentRail {
        chain: Chain::Bsc,
        asset: Asset::Usdt,
    }
    .spec()
    .unwrap();
    let eth_usdt_spec = PaymentRail {
        chain: Chain::Ethereum,
        asset: Asset::Usdt,
    }
    .spec()
    .unwrap();
    let ranked = rank_healthy_rails(
        &[eth_usdt_spec, bsc_usdt_spec],
        &oracle_store,
        &breakers,
        now,
        120,
    );
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].spec.rail.chain, Chain::Bsc);
    assert!(ranked[0].recommended);

    let quote = build_checkout_quote(
        PaymentRail {
            chain: Chain::Bsc,
            asset: Asset::Usdt,
        },
        UsdCents::new(2_500).unwrap(),
        &[2_501],
        oracle_store.get_fresh_price(Asset::Usdt, now, 120).unwrap(),
        CanonicalAddress::Evm(merchant_evm),
        None,
        false,
    )
    .unwrap();
    assert_eq!(quote.display_amount, "25.06");
    assert_eq!(quote.token_contract_tail_6.as_deref(), Some("197955"));
    assert_eq!(quote.visual_checksum.0, "0x9858");
    assert_eq!(quote.visual_checksum.2, "aEda94");

    let env =
        encrypt_customer_metadata(&meta_pub, "inv_standalone_001", b"email:buyer@example.com")
            .unwrap();
    assert_eq!(
        &*decrypt_customer_metadata(&meta_sec, "inv_standalone_001", &env).unwrap(),
        b"email:buyer@example.com"
    );

    let tx_hash = format!("0x{}", "ab".repeat(32));
    let blk_hash = format!("0x{}", "cd".repeat(32));
    let sender = derive_evm_child(BIP44_EVM_XPUB, 1).unwrap();
    let url1 = spawn_honest_bsc_mock(
        tx_hash.clone(),
        blk_hash.clone(),
        sender,
        merchant_evm,
        quote.expected_atomic.raw(),
        now + 15,
    )
    .await;
    let url2 = spawn_honest_bsc_mock(
        tx_hash.clone(),
        blk_hash,
        sender,
        merchant_evm,
        quote.expected_atomic.raw(),
        now + 15,
    )
    .await;
    let url_rogue =
        spawn_mock_http_rpc(|_| json!({"jsonrpc":"2.0","id":1,"result":"0x61"}).to_string()).await;

    let test_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mock_providers = vec![
        ProviderEndpoint {
            name: "honest_1".to_owned(),
            url: url1,
        },
        ProviderEndpoint {
            name: "honest_2".to_owned(),
            url: url2,
        },
        ProviderEndpoint {
            name: "rogue_testnet".to_owned(),
            url: url_rogue,
        },
    ];
    let target = EvmInvoiceTarget {
        chain: Chain::Bsc,
        asset: Asset::Usdt,
        recipient: merchant_evm,
        invoice_created_unix: now,
        invoice_usd_cents: quote.quoted_usd_cents.raw(),
    };
    let quorum = fetch_and_verify_evm_tx(&test_client, &mock_providers, target, &tx_hash)
        .await
        .unwrap();
    assert_eq!(quorum.agreed_providers, vec!["honest_1", "honest_2"]);
    assert_eq!(
        evaluate_atomic_payment(
            quote.expected_atomic,
            quorum.value[0].amount,
            quote.tolerance_atomic
        ),
        AtomicPaymentMatch::Exact
    );

    let state = InvoiceState::Created
        .transition_to(InvoiceState::AwaitingPayment)
        .unwrap()
        .transition_to(InvoiceState::Confirmed)
        .unwrap();
    assert!(state.is_settled());

    let receipt_claims = PaymentReceiptClaims {
        invoice_id: "inv_standalone_001".to_owned(),
        chain: "bsc".to_owned(),
        asset: "USDT".to_owned(),
        deposit_address: quote.deposit_address,
        atomic_amount: quorum.value[0].amount.raw().to_string(),
        tx_hash: quorum.value[0].tx_hash.clone(),
        log_index: quorum.value[0].log_index,
        confirmed_at_unix: i64::try_from(now + 20).unwrap(),
    };
    let paseto = issue_signed_receipt(&root_seed, &root_verifying, &receipt_claims).unwrap();
    assert_eq!(
        verify_signed_receipt(&root_verifying, &paseto).unwrap(),
        receipt_claims
    );
}

#[tokio::test]
async fn standalone_oom_response_cap_and_wrong_chain_rescue_over_real_http() {
    // 1. Malicious RPC sending a 600 KiB JSON bomb (> 512 KiB limit) MUST be aborted cleanly!
    let bomb_url = spawn_mock_http_rpc(|_| {
        format!(
            "{{\"result\":\"{}\"}}",
            "A".repeat(MAX_RPC_RESPONSE_BYTES + 10_000)
        )
    })
    .await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let resp = client.post(&bomb_url).body("{}").send().await.unwrap();
    let err = read_bounded_json(resp, "evil_oom_rpc", MAX_RPC_RESPONSE_BYTES).await;
    assert!(matches!(
        err,
        Err(ChainError::ResponseTooLarge {
            max_bytes: MAX_RPC_RESPONSE_BYTES
        })
    ));

    // 2. Wrong-network rescue probe: user paid on BSC instead of Arbitrum -> returns Some(Chain::Bsc)!
    let arb_null =
        spawn_mock_http_rpc(|_| json!({"jsonrpc":"2.0","id":1,"result":null}).to_string()).await;
    let bsc_hit = spawn_mock_http_rpc(|_| {
        json!({"jsonrpc":"2.0","id":1,"result":{"status":"0x1"}}).to_string()
    })
    .await;
    let mut pools = HashMap::new();
    pools.insert(
        Chain::Arbitrum,
        ChainRpcPool {
            chain: Chain::Arbitrum,
            providers: vec![ProviderEndpoint {
                name: "arb_a".to_owned(),
                url: arb_null,
            }],
        },
    );
    pools.insert(
        Chain::Bsc,
        ChainRpcPool {
            chain: Chain::Bsc,
            providers: vec![ProviderEndpoint {
                name: "bsc_a".to_owned(),
                url: bsc_hit,
            }],
        },
    );
    let tx_h = format!("0x{}", "ef".repeat(32));
    let hint = probe_wrong_evm_network_hint(&client, &pools, Chain::Arbitrum, &tx_h).await;
    assert_eq!(hint, Some(Chain::Bsc));
}

#[test]
#[allow(clippy::too_many_lines)]
fn accsell_step_by_step_integration_contract_and_zero_fund_loss_proof() {
    // Step 1: Accsell stores integer Rials (`long amountRials`) & StoreSettings.ExchangeRates["USD"].
    // 7,500,000 IRR at 700,000 IRR/USD = $10.71428... -> MUST ceil to $10.72 (1072 cents), NEVER $10.71!
    let usd_cents = rials_to_usd_cents_ceil(7_500_000, 700_000).unwrap();
    assert_eq!(usd_cents.raw(), 1_072);

    // Step 2: Accsell <-> CryptoPay Ed25519 bridge authentication + replay protection
    let bridge_signing = SigningKey::from_bytes(&[0x77_u8; 32]);
    let bridge_verifying = bridge_signing.verifying_key().to_bytes();
    let created_at = 1_795_979_000_i64;
    let body = br#"{"external_order_id":"accsell_ord_42","usd_cents":1072}"#;
    let nonce = cryptopay_crypto::generate_random_nonce_hex().unwrap();
    let hdrs = sign_bridge_request(
        &bridge_signing,
        "POST",
        "/v1/invoices",
        body,
        created_at,
        &nonce,
    );
    let mut replay = NonceReplayCache::new();
    verify_bridge_request(
        &bridge_verifying,
        "POST",
        "/v1/invoices",
        body,
        &hdrs,
        created_at + 2,
        &mut replay,
    )
    .unwrap();
    assert!(
        verify_bridge_request(
            &bridge_verifying,
            "POST",
            "/v1/invoices",
            body,
            &hdrs,
            created_at + 3,
            &mut replay
        )
        .is_err()
    );

    // Step 3: Accsell PaymentFlow.cs GatewayOutcome mapping — ZERO FUND LOSS on late CEX withdrawals!
    let grace_until = 1_795_979_000_u64 + 86_400; // 24h late-payment grace
    // During active window -> CurrentlyUnpaid (Accsell VerifyRetry keeps Pending!)
    assert_eq!(
        InvoiceState::AwaitingPayment.to_accsell_outcome(1_795_979_300, grace_until),
        AccsellGatewayOutcome::CurrentlyUnpaid
    );
    // Seen unconfirmed / confirming -> PaidAwaitingVerification
    assert_eq!(
        InvoiceState::Confirming.to_accsell_outcome(1_795_979_350, grace_until),
        AccsellGatewayOutcome::PaidAwaitingVerification
    );
    // Underpaid (CEX fee deducted) -> AmountMismatch (Accsell logs & keeps Pending for Delta Top-Up!)
    assert_eq!(
        InvoiceState::Underpaid.to_accsell_outcome(1_795_979_400, grace_until),
        AccsellGatewayOutcome::AmountMismatch
    );
    // CRITICAL: Expired INSIDE 24h late-payment grace -> CurrentlyUnpaid (NEVER CannotCollect/Failed!)
    assert_eq!(
        InvoiceState::Expired.to_accsell_outcome(1_795_979_999, grace_until),
        AccsellGatewayOutcome::CurrentlyUnpaid
    );
    // Late CEX withdrawal arrives at T+45m -> LatePaymentDetected -> Confirmed -> VerifiedMoney (OrderReturn credits Wallet!)
    let recovered = InvoiceState::Expired
        .transition_to(InvoiceState::LatePaymentDetected)
        .unwrap()
        .transition_to(InvoiceState::Confirmed)
        .unwrap();
    assert_eq!(
        recovered.to_accsell_outcome(1_795_981_700, grace_until),
        AccsellGatewayOutcome::VerifiedMoney
    );
    // Only AFTER full 24h grace elapses with zero payment -> CannotCollect (Accsell safely fails PaymentRow!)
    assert_eq!(
        InvoiceState::Expired.to_accsell_outcome(grace_until, grace_until),
        AccsellGatewayOutcome::CannotCollect
    );
    // Deep reorg hold -> Unresolved (safe manual/re-confirm hold)
    assert_eq!(
        InvoiceState::ReorgedHold.to_accsell_outcome(1_795_979_500, grace_until),
        AccsellGatewayOutcome::Unresolved
    );

    // Step 4: UX Error Hygiene — EVERY ChainError maps to leak-free Persian message_fa()!
    let sample_errors = [
        ChainError::SsrfBlocked("http://169.254.169.254/secret".to_owned()),
        ChainError::RpcTransport {
            provider: "secret_rpc".to_owned(),
            detail: "https://internal:8545 refused".to_owned(),
        },
        ChainError::QuorumDisagreement,
        ChainError::CircuitOpen {
            chain: Chain::Tron,
            healthy: 1,
        },
        ChainError::TxReverted("OUT_OF_ENERGY".to_owned()),
        ChainError::FakeContract,
        ChainError::PreInvoiceTx,
        ChainError::FinalityNotReached {
            tx_block: 10,
            finalized_block: 5,
        },
        ChainError::OracleStale {
            age_secs: 9999,
            max_secs: 3900,
        },
        ChainError::ResponseTooLarge { max_bytes: 524_288 },
        ChainError::WrongChainRpc {
            expected: 56,
            actual: 97,
        },
        ChainError::BelowChainMinimum,
    ];
    for e in sample_errors {
        let msg = e.problem_code().message_fa();
        assert_ne!(msg, "");
        assert!(
            !msg.contains("http://")
                && !msg.contains("https://")
                && !msg.contains("169.254")
                && !msg.contains("secret_rpc")
        );
    }
}

#[test]
fn fund_safety_invariants_across_all_15_rails_zero_display_truncation_and_ton_hash_norm() {
    let evm_wallet = CanonicalAddress::Evm(derive_evm_child(BIP44_EVM_XPUB, 0).unwrap());
    let trc_wallet = CanonicalAddress::Tron(derive_tron_child(BIP44_TRON_XPUB, 0).unwrap());
    let jetton_wallet = CanonicalAddress::Ton(TonAddress::new(0, [0x11; 32]));

    let prices: &[(Asset, u128)] = &[
        (Asset::Usdt, 1_000_000),
        (Asset::Usdc, 1_000_000),
        (Asset::Trx, 299_111),
        (Asset::Ton, 979_774),
        (Asset::Bnb, 559_058_700),
        (Asset::Eth, 1_670_260_700),
    ];

    let mut tested = 0_usize;
    for spec in cryptopay_types::asset::ALLOWED_RAILS {
        let addr = if spec.rail.chain.is_evm() {
            evm_wallet
        } else if spec.rail.chain == Chain::Tron {
            trc_wallet
        } else {
            jetton_wallet
        };
        let price = prices
            .iter()
            .find(|(a, _)| *a == spec.rail.asset)
            .unwrap()
            .1;
        let quote = build_checkout_quote(
            spec.rail,
            UsdCents::new(2_500).unwrap(), // $25.00 clears every fresh sub-wallet floor
            &[],
            price,
            addr,
            Some("INV-PROOF"),
            true,
        )
        .unwrap_or_else(|e| panic!("quote failed on {:?}: {e}", spec.rail));

        // MATHEMATICAL ZERO-LOSS PROOF:
        // Re-parsing the EXACT displayed string MUST equal `expected_atomic` bit-for-bit!
        let reparsed = parse_decimal_to_atomic_exact(&quote.display_amount, spec.decimals);
        assert_eq!(
            reparsed,
            quote.expected_atomic.raw(),
            "display truncation detected on {:?}: display={} != expected_atomic={}",
            spec.rail,
            quote.display_amount,
            quote.expected_atomic.raw()
        );

        // TON deposit address MUST ALWAYS be non-bounceable `UQ...`!
        if spec.rail.chain == Chain::Ton {
            assert!(quote.deposit_address.starts_with("UQ"));
        }
        tested += 1;
    }
    assert_eq!(tested, 15);

    // Fresh TRON sub-wallet floor guard: $1.00 = ~3.35 TRX < 5 TRX activation floor -> MUST reject!
    let tiny_trx = build_checkout_quote(
        PaymentRail {
            chain: Chain::Tron,
            asset: Asset::Trx,
        },
        UsdCents::new(100).unwrap(),
        &[],
        299_111,
        trc_wallet,
        None,
        true,
    );
    assert!(matches!(tiny_trx, Err(ChainError::BelowChainMinimum)));

    // TON hash canonicalization: Base64 (Toncenter v3) & Base64URL MUST equal TONAPI lowercase hex!
    let ta_hex = "6f2cac59f228ddd4eb9ea70cb6f6a0b0016096534d56e8e744407810c64d8ca9";
    let raw_bytes = hex::decode(ta_hex).unwrap();
    let tc_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw_bytes);
    let tc_b64url = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &raw_bytes,
    );
    assert_eq!(canonicalize_ton_hash(&tc_b64).unwrap(), ta_hex);
    assert_eq!(canonicalize_ton_hash(&tc_b64url).unwrap(), ta_hex);
    assert_eq!(
        canonicalize_ton_hash(&ta_hex.to_ascii_uppercase()).unwrap(),
        ta_hex
    );
}

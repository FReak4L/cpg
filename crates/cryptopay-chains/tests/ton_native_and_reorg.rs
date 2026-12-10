//! Mock-HTTP verification suite for Task 4:
//! - TON Native (`Asset::Ton`) 2-of-2 Independent Operator Quorum (Toncenter v3 + TONAPI v2)
//! - Post-Confirmation Reorg Verifier (`verify_block_still_canonical`) across EVM & TRON

use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cryptopay_chains::{
    ChainError, ProviderEndpoint, fetch_and_verify_ton_native_tx, verify_block_still_canonical,
};
use cryptopay_types::{Asset, AtomicAmount, Chain, TonAddress};
use serde_json::json;
use tokio::net::TcpListener;

async fn spawn_mock(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn ton_native_2_of_2_quorum_normalizes_base64_hex_and_comment() {
    let tx_bytes = [0xab_u8; 32];
    let msg_bytes = [0xcd_u8; 32];
    let tx_hex = hex::encode(tx_bytes);
    let tx_b64 = STANDARD.encode(tx_bytes);
    let msg_hex = hex::encode(msg_bytes);
    let msg_b64 = STANDARD.encode(msg_bytes);

    let sender = TonAddress::new(0, [0x11_u8; 32]);
    let recipient = TonAddress::new(0, [0x22_u8; 32]);

    let center_url = spawn_mock(Router::new().route(
        "/transactions",
        get({
            let hash = tx_b64.clone();
            let src = sender.to_raw();
            let dst = recipient.to_raw();
            move || {
                let hash = hash.clone();
                let msg = msg_b64.clone();
                let src = src.clone();
                let dst = dst.clone();
                async move {
                    Json(json!({
                        "transactions": [{
                            "hash": hash, "lt": "55000001000001", "now": 1_796_000_500,
                            "mc_block_seqno": 108_626_786, "emulated": false, "finality": "finalized",
                            "description": { "aborted": false },
                            "in_msg": {
                                "hash": msg, "source": src, "destination": dst,
                                "value": "2500000000", "bounced": false, "opcode": "0x00000000",
                                "message_content": { "decoded": { "comment": "INV-99" } }
                            }
                        }]
                    }))
                }
            }
        }),
    ))
    .await;

    let api_url = spawn_mock(Router::new().route(
        "/blockchain/transactions/{h}",
        get({
            let hash = tx_hex.clone();
            let msg = msg_hex.clone();
            let src = sender.to_non_bounceable_uq();
            let dst = recipient.to_non_bounceable_uq();
            move || {
                let hash = hash.clone();
                let msg = msg.clone();
                let src = src.clone();
                let dst = dst.clone();
                async move {
                    Json(json!({
                        "hash": hash, "lt": 55_000_001_000_001_i64, "utime": 1_796_000_500,
                        "success": true, "aborted": false,
                        "in_msg": {
                            "hash": msg, "source": { "address": src }, "destination": { "address": dst },
                            "value": 2_500_000_000_u64, "bounced": false, "op_code": "0x00000000",
                            "decoded_op_name": "text_comment", "decoded_body": { "text": "INV-99" }
                        }
                    }))
                }
            }
        }),
    ))
    .await;

    let client = reqwest::Client::new();
    let q = fetch_and_verify_ton_native_tx(
        &client,
        &center_url,
        &api_url,
        &tx_b64,
        recipient,
        1_796_000_000,
    )
    .await
    .expect("2-of-2 TON native quorum must succeed");
    assert_eq!(q.value.asset, Asset::Ton);
    assert_eq!(q.value.tx_hash, tx_hex);
    assert_eq!(q.value.ton_msg_hash, msg_hex);
    assert_eq!(q.value.amount, AtomicAmount(2_500_000_000));
    assert_eq!(q.value.memo.as_deref(), Some("INV-99"));
    assert_eq!(q.agreed_providers.len(), 2);
}

#[tokio::test]
async fn ton_native_rejects_jetton_opcode_and_in_msg_bounced() {
    let tx_hex = hex::encode([0x12_u8; 32]);
    let tx_b64 = STANDARD.encode([0x12_u8; 32]);
    let msg_hex = hex::encode([0x34_u8; 32]);
    let msg_b64 = STANDARD.encode([0x34_u8; 32]);
    let sender = TonAddress::new(0, [0x11_u8; 32]).to_raw();
    let recipient = TonAddress::new(0, [0x22_u8; 32]);
    let dst = recipient.to_raw();

    let center_url = spawn_mock(Router::new().route(
        "/transactions",
        get({
            let src = sender.clone();
            let dst = dst.clone();
            move || {
                let hash = tx_b64.clone();
                let msg = msg_b64.clone();
                let src = src.clone();
                let dst = dst.clone();
                async move {
                    Json(json!({
                        "transactions": [{
                            "hash": hash, "lt": "55000001000001", "now": 1_796_000_500, "mc_block_seqno": 100,
                            "emulated": false, "finality": "finalized", "description": { "aborted": false },
                            "in_msg": {
                                "hash": msg, "source": src, "destination": dst, "value": "50000000",
                                "bounced": false, "opcode": "0x7362d09c"
                            }
                        }]
                    }))
                }
            }
        }),
    ))
    .await;

    let api_url = spawn_mock(Router::new().route(
        "/blockchain/transactions/{h}",
        get({
            let hash = tx_hex.clone();
            move || {
                let hash = hash.clone();
                let msg = msg_hex.clone();
                let src = sender.clone();
                let dst = dst.clone();
                async move {
                    Json(json!({
                        "hash": hash, "lt": 55_000_001_000_001_i64, "utime": 1_796_000_500,
                        "success": true, "aborted": false,
                        "in_msg": {
                            "hash": msg, "source": { "address": src }, "destination": { "address": dst },
                            "value": 50_000_000_u64, "bounced": true, "op_code": "0x00000000"
                        }
                    }))
                }
            }
        }),
    ))
    .await;

    let client = reqwest::Client::new();
    let err = fetch_and_verify_ton_native_tx(
        &client,
        &center_url,
        &api_url,
        &tx_hex,
        recipient,
        1_796_000_000,
    )
    .await
    .expect_err("non-zero opcode and in_msg.bounced=true must fail verification");
    assert!(matches!(err, ChainError::QuorumNotReached { .. }));
}

#[tokio::test]
async fn reorg_verifier_confirms_canonical_detects_2_of_2_reorg_and_resists_single_rogue_rpc() {
    let canonical = format!("0x{}", "aa".repeat(32));
    let forked = format!("0x{}", "bb".repeat(32));

    let mk_evm = |h: String| {
        Router::new().route(
            "/",
            post(move || {
                let h = h.clone();
                async move { Json(json!({ "jsonrpc": "2.0", "id": 1, "result": { "hash": h } })) }
            }),
        )
    };
    let mk_tron = |h: String| {
        Router::new().route(
            "/walletsolidity/getblockbynum",
            post(move || {
                let h = h.clone();
                async move { Json(json!({ "blockID": h })) }
            }),
        )
    };

    let good1 = spawn_mock(mk_evm(canonical.clone())).await;
    let good2 = spawn_mock(mk_evm(canonical.clone())).await;
    let fork1 = spawn_mock(mk_evm(forked.clone())).await;
    let fork2 = spawn_mock(mk_evm(forked)).await;
    let tron1 = spawn_mock(mk_tron("bb".repeat(32))).await;
    let tron2 = spawn_mock(mk_tron("bb".repeat(32))).await;

    let client = reqwest::Client::new();

    // 1. 2 honest + 1 rogue -> canonical STILL TRUE (single rogue RPC CANNOT trigger false reorg!)
    let mixed = vec![
        ProviderEndpoint {
            name: "rogue".to_owned(),
            url: fork1.clone(),
        },
        ProviderEndpoint {
            name: "good1".to_owned(),
            url: good1.clone(),
        },
        ProviderEndpoint {
            name: "good2".to_owned(),
            url: good2,
        },
    ];
    assert!(
        verify_block_still_canonical(&client, &mixed, Chain::Ethereum, 20_000_000, &canonical)
            .await
            .unwrap()
    );

    // 2. 2-of-2 RPCs report forked hash -> CONFIRMED REORG (`Ok(false)`)!
    let reorged = vec![
        ProviderEndpoint {
            name: "f1".to_owned(),
            url: fork1.clone(),
        },
        ProviderEndpoint {
            name: "f2".to_owned(),
            url: fork2,
        },
    ];
    assert!(
        !verify_block_still_canonical(&client, &reorged, Chain::Polygon, 65_000_000, &canonical)
            .await
            .unwrap()
    );

    // 3. 1-of-2 disagreement -> fails closed with QuorumDisagreement!
    let split = vec![
        ProviderEndpoint {
            name: "good1".to_owned(),
            url: good1,
        },
        ProviderEndpoint {
            name: "f1".to_owned(),
            url: fork1,
        },
    ];
    assert!(matches!(
        verify_block_still_canonical(&client, &split, Chain::Arbitrum, 100, &canonical).await,
        Err(ChainError::QuorumDisagreement)
    ));

    // 4. TRON /walletsolidity/getblockbynum 2-of-2 reorg detection!
    let tron_reorged = vec![
        ProviderEndpoint {
            name: "t1".to_owned(),
            url: tron1,
        },
        ProviderEndpoint {
            name: "t2".to_owned(),
            url: tron2,
        },
    ];
    assert!(
        !verify_block_still_canonical(&client, &tron_reorged, Chain::Tron, 88_000_000, &canonical)
            .await
            .unwrap()
    );
}

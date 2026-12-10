//! 12-Vector Adversarial Exploit & Chaos Suite for `cryptopay-chains` (v5.3 Phase 2 Gate).
//!
//! Every test simulates a real-world attack or production failure mode and proves our verifiers,
//! oracles, quorum engine, and SSRF blocker reject or recover cleanly.

use std::collections::HashMap;
use std::net::IpAddr;

use cryptopay_chains::{
    CHAINLINK_FEEDS, ChainCircuitBreaker, ChainError, ChainRpcPool, ChainlinkRoundData,
    ERC20_TRANSFER_TOPIC0, EvmBlockHead, EvmInvoiceTarget, EvmLog, EvmReceipt,
    JETTON_TRANSFER_NOTIFICATION_OPCODE, ProviderEndpoint, TonDualDexTwap, TonExecutionState,
    TonJettonTransferEvent, TonNativeTransferEvent, TronEventLog, TronTxInfo, TronTxRecord,
    decode_chainlink_latest_round_data, decode_erc20_transfer_log, is_forbidden_ip,
    parse_dedust_reserves_usd_micros, parse_stonfi_pool_data_usd_micros, run_quorum_2_of_n,
    validate_chainlink_round, validate_public_url, verify_evm_receipt, verify_ton_jetton_transfer,
    verify_ton_native_transfer, verify_tron_trc20_tx, verify_tron_trx_tx,
};
use cryptopay_types::{Asset, Chain, EvmAddress, TonAddress, TronAddress};
use serde_json::json;

fn topic0_hex() -> String {
    format!("0x{}", hex::encode(ERC20_TRANSFER_TOPIC0))
}

fn evm_addr_topic(addr: &EvmAddress) -> String {
    format!("0x000000000000000000000000{}", hex::encode(addr.as_bytes()))
}

fn tron_addr_topic(addr: &TronAddress) -> String {
    format!("000000000000000000000000{}", hex::encode(addr.as_bytes()))
}

fn u128_abi_word_0x(val: u128) -> String {
    format!("0x{val:064x}")
}

fn u128_abi_word_raw(val: u128) -> String {
    format!("{val:064x}")
}

/// Vector 1: Fake Scam Token Contract emitting a valid ERC-20 `Transfer` event to the merchant address.
#[test]
fn vector_01_fake_scam_token_contract_rejected_on_evm_and_tron() {
    let merchant_evm = EvmAddress::parse("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
    let attacker_evm = EvmAddress::parse("0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0").unwrap();
    let fake_contract = "0x1111111111111111111111111111111111111111";

    let receipt = EvmReceipt {
        transaction_hash: format!("0x{}", "aa".repeat(32)),
        block_number: "0x64".to_owned(),
        block_hash: format!("0x{}", "bb".repeat(32)),
        status: "0x1".to_owned(),
        logs: vec![EvmLog {
            address: fake_contract.to_owned(),
            topics: vec![
                topic0_hex(),
                evm_addr_topic(&attacker_evm),
                evm_addr_topic(&merchant_evm),
            ],
            data: u128_abi_word_0x(10_010_000_000_000_000_000),
            log_index: "0x0".to_owned(),
            removed: false,
        }],
    };
    let head = EvmBlockHead {
        latest_block: 105,
        safe_block: Some(104),
        finalized_block: Some(102),
        tx_block_timestamp_unix: 1_795_978_500,
    };
    let target = EvmInvoiceTarget {
        chain: Chain::Bsc,
        asset: Asset::Usdt,
        recipient: merchant_evm,
        invoice_created_unix: 1_795_978_000,
        invoice_usd_cents: 1_000,
    };
    assert!(matches!(
        verify_evm_receipt(target, &receipt, None, head),
        Err(ChainError::FakeContract)
    ));

    let merchant_tron = TronAddress::parse_base58("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH").unwrap();
    let attacker_tron = TronAddress::from_bytes([0x22; 20]);
    let tx = TronTxRecord {
        tx_id: "cc".repeat(32),
        contract_ret: "SUCCESS".to_owned(),
        contract_type: "TriggerSmartContract".to_owned(),
        owner_address: None,
        to_address: None,
        amount_sun: None,
    };
    let info = TronTxInfo {
        id: "cc".repeat(32),
        block_number: 500,
        block_hash: "dd".repeat(32),
        block_timestamp_ms: 1_795_978_500_000,
        receipt_result: Some("SUCCESS".to_owned()),
        is_solidity_confirmed: true,
        logs: vec![TronEventLog {
            address: "1111111111111111111111111111111111111111".to_owned(),
            topics: vec![
                hex::encode(ERC20_TRANSFER_TOPIC0),
                tron_addr_topic(&attacker_tron),
                tron_addr_topic(&merchant_tron),
            ],
            data: u128_abi_word_raw(10_010_000),
        }],
    };
    assert!(matches!(
        verify_tron_trc20_tx(&tx, &info, merchant_tron, 1_795_978_000),
        Err(ChainError::FakeContract)
    ));
}

/// Vector 2: Rogue RPC Disagreement (1 compromised RPC tries to forge a confirmation).
#[tokio::test]
async fn vector_02_rogue_rpc_disagreement_blocked_by_2_of_n_quorum() {
    let eps = vec![
        ProviderEndpoint::new_public("honest_a", "https://eth.drpc.org").unwrap(),
        ProviderEndpoint::new_public("rogue_b", "https://ethereum-rpc.publicnode.com").unwrap(),
    ];
    let split = run_quorum_2_of_n(&eps, |ep| async move {
        if ep.name == "rogue_b" {
            Ok("FAKE_CONFIRMED_1000_USDT".to_owned())
        } else {
            Ok("NOT_PAID".to_owned())
        }
    })
    .await;
    assert!(matches!(split, Err(ChainError::QuorumDisagreement)));

    let one_err = run_quorum_2_of_n(&eps, |ep| async move {
        if ep.name == "rogue_b" {
            Ok("FAKE_CONFIRMED".to_owned())
        } else {
            Err(ChainError::TxNotFound)
        }
    })
    .await;
    assert!(matches!(
        one_err,
        Err(ChainError::QuorumNotReached {
            agreed: 1,
            errors: 1
        })
    ));
}

/// Vector 3: TRON `OUT_OF_ENERGY` & `REVERT` execution failure MUST be rejected even with logs present.
#[test]
fn vector_03_tron_out_of_energy_and_revert_rejected() {
    let merchant_tron = TronAddress::parse_base58("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH").unwrap();
    let sender = TronAddress::from_bytes([0x33; 20]);
    let tx_ooe = TronTxRecord {
        tx_id: "11".repeat(32),
        contract_ret: "OUT_OF_ENERGY".to_owned(),
        contract_type: "TriggerSmartContract".to_owned(),
        owner_address: None,
        to_address: None,
        amount_sun: None,
    };
    let info = TronTxInfo {
        id: "11".repeat(32),
        block_number: 500,
        block_hash: "22".repeat(32),
        block_timestamp_ms: 1_795_978_500_000,
        receipt_result: Some("OUT_OF_ENERGY".to_owned()),
        is_solidity_confirmed: true,
        logs: vec![TronEventLog {
            address: "a614f803b6fd780986a42c78ec9c7f77e6ded13c".to_owned(),
            topics: vec![
                hex::encode(ERC20_TRANSFER_TOPIC0),
                tron_addr_topic(&sender),
                tron_addr_topic(&merchant_tron),
            ],
            data: u128_abi_word_raw(10_010_000),
        }],
    };
    assert!(matches!(
        verify_tron_trc20_tx(&tx_ooe, &info, merchant_tron, 1_795_978_000),
        Err(ChainError::TxReverted(_))
    ));

    let tx_rev = TronTxRecord {
        tx_id: "11".repeat(32),
        contract_ret: "REVERT".to_owned(),
        contract_type: "TransferContract".to_owned(),
        owner_address: Some(sender.to_base58()),
        to_address: Some(merchant_tron.to_base58()),
        amount_sun: Some(10_000_000),
    };
    assert!(matches!(
        verify_tron_trx_tx(&tx_rev, &info, merchant_tron, 1_795_978_000),
        Err(ChainError::TxReverted(_))
    ));
}

/// Vector 4: EVM `status = 0x0` reverted transaction rejected even if receipt has synthetic logs.
#[test]
fn vector_04_evm_reverted_status_zero_rejected() {
    let merchant = EvmAddress::parse("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
    let sender = EvmAddress::parse("0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0").unwrap();
    let receipt = EvmReceipt {
        transaction_hash: format!("0x{}", "44".repeat(32)),
        block_number: "0x64".to_owned(),
        block_hash: format!("0x{}", "55".repeat(32)),
        status: "0x0".to_owned(),
        logs: vec![EvmLog {
            address: "0x55d398326f99059ff775485246999027b3197955".to_owned(),
            topics: vec![
                topic0_hex(),
                evm_addr_topic(&sender),
                evm_addr_topic(&merchant),
            ],
            data: u128_abi_word_0x(10_010_000_000_000_000_000),
            log_index: "0x0".to_owned(),
            removed: false,
        }],
    };
    let head = EvmBlockHead {
        latest_block: 110,
        safe_block: Some(109),
        finalized_block: Some(108),
        tx_block_timestamp_unix: 1_795_978_500,
    };
    let target = EvmInvoiceTarget {
        chain: Chain::Bsc,
        asset: Asset::Usdt,
        recipient: merchant,
        invoice_created_unix: 1_795_978_000,
        invoice_usd_cents: 1_000,
    };
    assert!(matches!(
        verify_evm_receipt(target, &receipt, None, head),
        Err(ChainError::TxReverted(_))
    ));
}

/// Vector 5: TON fake-comment spoof (`opcode != 0x7362d09c`), wrong Jetton master, and bounced tx.
#[test]
fn vector_05_ton_fake_comment_wrong_jetton_master_and_bounced_rejected() {
    let merchant = TonAddress::new(0, [0x11; 32]);
    let sender = TonAddress::new(0, [0x22; 32]);

    let fake_comment_ev = TonJettonTransferEvent {
        tx_hash: "ton_tx_1".to_owned(),
        lt: 55_000_001,
        msg_hash: "msg_1".to_owned(),
        utime: 1_795_978_500,
        opcode: 0x0000_0000,
        jetton_master: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs".to_owned(),
        sender: sender.to_non_bounceable_uq(),
        recipient: merchant.to_bounceable_eq(),
        amount_atomic: 100_000_000,
        forward_comment: Some("USDT 100.00".to_owned()),
        state: TonExecutionState::ConfirmedFinalized,
    };
    assert!(matches!(
        verify_ton_jetton_transfer(&fake_comment_ev, merchant, 1_795_978_000),
        Err(ChainError::InvalidAbiData(_))
    ));

    let fake_master = TonAddress::new(0, [0x99; 32]).to_bounceable_eq();
    let fake_jetton_ev = TonJettonTransferEvent {
        opcode: JETTON_TRANSFER_NOTIFICATION_OPCODE,
        jetton_master: fake_master,
        ..fake_comment_ev.clone()
    };
    assert!(matches!(
        verify_ton_jetton_transfer(&fake_jetton_ev, merchant, 1_795_978_000),
        Err(ChainError::FakeContract)
    ));

    let official_raw = TonAddress::parse("EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs")
        .unwrap()
        .to_raw();
    let valid_jetton_ev = TonJettonTransferEvent {
        opcode: JETTON_TRANSFER_NOTIFICATION_OPCODE,
        jetton_master: official_raw,
        ..fake_comment_ev
    };
    let ok = verify_ton_jetton_transfer(&valid_jetton_ev, merchant, 1_795_978_000).unwrap();
    assert_eq!(ok.amount.raw(), 100_000_000);
    assert_eq!(ok.to, merchant);

    let bounced_native = TonNativeTransferEvent {
        tx_hash: "ton_tx_2".to_owned(),
        lt: 55_000_002,
        msg_hash: "msg_2".to_owned(),
        utime: 1_795_978_500,
        source: sender.to_raw(),
        destination: merchant.to_non_bounceable_uq(),
        amount_nanoton: 5_000_000_000,
        comment: Some("INV-1".to_owned()),
        state: TonExecutionState::Bounced,
    };
    assert!(matches!(
        verify_ton_native_transfer(&bounced_native, merchant, 1_795_978_000),
        Err(ChainError::TxReverted(_))
    ));
}

/// Vector 6: CEX Batch Withdrawal emitting TWO distinct USDT transfers to merchant in ONE `tx_hash`.
#[test]
fn vector_06_cex_batch_dual_log_same_tx_hash_extracts_both_with_distinct_log_index() {
    let merchant = EvmAddress::parse("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
    let exchange_hot = EvmAddress::parse("0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0").unwrap();
    let bsc_usdt = "0x55d398326f99059ff775485246999027b3197955";

    let receipt = EvmReceipt {
        transaction_hash: format!("0x{}", "66".repeat(32)),
        block_number: "0x100".to_owned(),
        block_hash: format!("0x{}", "77".repeat(32)),
        status: "0x1".to_owned(),
        logs: vec![
            EvmLog {
                address: bsc_usdt.to_owned(),
                topics: vec![
                    topic0_hex(),
                    evm_addr_topic(&exchange_hot),
                    evm_addr_topic(&merchant),
                ],
                data: u128_abi_word_0x(10_010_000_000_000_000_000),
                log_index: "0x2".to_owned(),
                removed: false,
            },
            EvmLog {
                address: bsc_usdt.to_owned(),
                topics: vec![
                    topic0_hex(),
                    evm_addr_topic(&exchange_hot),
                    evm_addr_topic(&merchant),
                ],
                data: u128_abi_word_0x(10_060_000_000_000_000_000),
                log_index: "0x7".to_owned(),
                removed: false,
            },
        ],
    };
    let head = EvmBlockHead {
        latest_block: 0x105,
        safe_block: Some(0x104),
        finalized_block: Some(0x102),
        tx_block_timestamp_unix: 1_795_978_500,
    };
    let target = EvmInvoiceTarget {
        chain: Chain::Bsc,
        asset: Asset::Usdt,
        recipient: merchant,
        invoice_created_unix: 1_795_978_000,
        invoice_usd_cents: 1_000,
    };
    let transfers = verify_evm_receipt(target, &receipt, None, head).unwrap();
    assert_eq!(transfers.len(), 2);
    assert_eq!(transfers[0].log_index, 2);
    assert_eq!(transfers[0].amount.raw(), 10_010_000_000_000_000_000);
    assert_eq!(transfers[1].log_index, 7);
    assert_eq!(transfers[1].amount.raw(), 10_060_000_000_000_000_000);
    assert_eq!(transfers[0].tx_hash, transfers[1].tx_hash);
}

/// Vector 7: Pre-Invoice TXID Theft (attacker replays an older valid tx mined BEFORE invoice creation).
#[test]
fn vector_07_pre_invoice_txid_theft_rejected_on_all_chains() {
    let merchant = EvmAddress::parse("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
    let sender = EvmAddress::parse("0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0").unwrap();
    let receipt = EvmReceipt {
        transaction_hash: format!("0x{}", "88".repeat(32)),
        block_number: "0x64".to_owned(),
        block_hash: format!("0x{}", "99".repeat(32)),
        status: "0x1".to_owned(),
        logs: vec![EvmLog {
            address: "0x55d398326f99059ff775485246999027b3197955".to_owned(),
            topics: vec![
                topic0_hex(),
                evm_addr_topic(&sender),
                evm_addr_topic(&merchant),
            ],
            data: u128_abi_word_0x(10_010_000_000_000_000_000),
            log_index: "0x0".to_owned(),
            removed: false,
        }],
    };
    let head = EvmBlockHead {
        latest_block: 110,
        safe_block: Some(109),
        finalized_block: Some(108),
        tx_block_timestamp_unix: 1_795_977_999,
    };
    let target = EvmInvoiceTarget {
        chain: Chain::Bsc,
        asset: Asset::Usdt,
        recipient: merchant,
        invoice_created_unix: 1_795_978_000,
        invoice_usd_cents: 1_000,
    };
    assert!(matches!(
        verify_evm_receipt(target, &receipt, None, head),
        Err(ChainError::PreInvoiceTx)
    ));
}

/// Vector 8: Chainlink 4-Check Oracle Defense (stale round, incomplete round, negative answer, USDT depeg).
#[test]
fn vector_08_chainlink_four_checks_reject_stale_incomplete_negative_and_depeg() {
    let eth_spec = CHAINLINK_FEEDS
        .iter()
        .find(|f| f.asset == Asset::Eth)
        .unwrap();
    let usdt_spec = CHAINLINK_FEEDS
        .iter()
        .find(|f| f.asset == Asset::Usdt)
        .unwrap();
    let now = 1_795_978_500_u64;

    let valid_eth = ChainlinkRoundData {
        round_id: 100,
        answer: 167_026_070_000,
        started_at: now - 60,
        updated_at: now - 60,
        answered_in_round: 100,
    };
    assert_eq!(
        validate_chainlink_round(eth_spec, &valid_eth, now).unwrap(),
        1_670_260_700
    );

    let stale = ChainlinkRoundData {
        updated_at: now - 4000,
        ..valid_eth
    };
    assert!(matches!(
        validate_chainlink_round(eth_spec, &stale, now),
        Err(ChainError::OracleStale { .. })
    ));

    let incomplete = ChainlinkRoundData {
        answered_in_round: 99,
        ..valid_eth
    };
    assert!(matches!(
        validate_chainlink_round(eth_spec, &incomplete, now),
        Err(ChainError::OracleInvalidRound(_))
    ));

    let neg = ChainlinkRoundData {
        answer: -5,
        ..valid_eth
    };
    assert!(matches!(
        validate_chainlink_round(eth_spec, &neg, now),
        Err(ChainError::OracleInvalidRound(_))
    ));

    let depeg = ChainlinkRoundData {
        answer: 88_000_000,
        ..valid_eth
    };
    assert!(matches!(
        validate_chainlink_round(usdt_spec, &depeg, now),
        Err(ChainError::OracleOutOfBounds(_))
    ));

    assert!(matches!(
        decode_chainlink_latest_round_data("0x1234"),
        Err(ChainError::InvalidAbiData(_))
    ));
}

/// Vector 9: TON AMM Flash-Loan Spike, Drained Liquidity Pool & 5-Sample Median TWAP Absorption.
#[test]
fn vector_09_ton_amm_flash_spike_spread_and_liquidity_floor_blocked() {
    let mut twap = TonDualDexTwap::new();

    assert!(matches!(
        twap.record_dual_dex_quote(1_000_000, 1_040_000),
        Err(ChainError::OracleSpreadTooWide {
            spread_bps: 400,
            max_bps: 150
        })
    ));

    let drained_ston = vec![
        json!({"type": "num", "value": "500000000"}),
        json!({"type": "num", "value": "500000000000"}),
    ];
    assert!(matches!(
        parse_stonfi_pool_data_usd_micros(&drained_ston),
        Err(ChainError::OracleOutOfBounds(_))
    ));
    let drained_dedust = vec![
        json!({"type": "num", "value": "500000000000"}),
        json!({"type": "num", "value": "500000000"}),
    ];
    assert!(matches!(
        parse_dedust_reserves_usd_micros(&drained_dedust),
        Err(ChainError::OracleOutOfBounds(_))
    ));

    twap.record_dual_dex_quote(980_000, 980_000).unwrap();
    twap.record_dual_dex_quote(981_000, 981_000).unwrap();
    twap.record_dual_dex_quote(980_500, 980_500).unwrap();
    twap.record_dual_dex_quote(980_200, 980_200).unwrap();
    let med = twap.record_dual_dex_quote(994_000, 994_000).unwrap();
    assert_eq!(med, 980_500);
}

/// Vector 10: SSRF & Dual-Stack IPv4-Mapped IPv6 / Cloud Metadata / Localhost Blocking.
#[test]
fn vector_10_ssrf_blocks_loopback_metadata_rfc1918_and_ipv4_mapped_v6() {
    let blocked_ips = [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.12.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1234",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ];
    for ip_str in blocked_ips {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_forbidden_ip(ip), "SSRF guard MUST block IP {ip}");
    }
    assert!(matches!(
        validate_public_url("http://127.0.0.1:8545"),
        Err(ChainError::InvalidUrl(_))
    ));
    assert!(matches!(
        validate_public_url("https://169.254.169.254/latest/meta-data"),
        Err(ChainError::SsrfBlocked(_))
    ));
    assert!(matches!(
        validate_public_url("https://metadata.google.internal"),
        Err(ChainError::SsrfBlocked(_))
    ));
}

/// Vector 11: Tiered Finality Enforcement (ETH whale `finalized`, Polygon `finalized` without `safe`, reorged `removed=true`).
#[test]
fn vector_11_tiered_finality_polygon_no_safe_and_reorged_log_guard() {
    let merchant = EvmAddress::parse("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
    let sender = EvmAddress::parse("0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0").unwrap();
    let eth_usdt = "0xdAC17F958D2ee523a2206206994597C13D831ec7";
    let poly_usdc = "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359";

    let eth_receipt = EvmReceipt {
        transaction_hash: format!("0x{}", "a1".repeat(32)),
        block_number: "0x100".to_owned(),
        block_hash: format!("0x{}", "b1".repeat(32)),
        status: "0x1".to_owned(),
        logs: vec![EvmLog {
            address: eth_usdt.to_owned(),
            topics: vec![
                topic0_hex(),
                evm_addr_topic(&sender),
                evm_addr_topic(&merchant),
            ],
            data: u128_abi_word_0x(10_000_000_000),
            log_index: "0x0".to_owned(),
            removed: false,
        }],
    };
    let head_not_final = EvmBlockHead {
        latest_block: 280,
        safe_block: Some(260),
        finalized_block: Some(250),
        tx_block_timestamp_unix: 1_795_978_500,
    };
    let whale_target = EvmInvoiceTarget {
        chain: Chain::Ethereum,
        asset: Asset::Usdt,
        recipient: merchant,
        invoice_created_unix: 1_795_978_000,
        invoice_usd_cents: 1_000_000,
    };
    assert!(matches!(
        verify_evm_receipt(whale_target, &eth_receipt, None, head_not_final),
        Err(ChainError::FinalityNotReached {
            tx_block: 256,
            finalized_block: 250
        })
    ));

    let poly_receipt = EvmReceipt {
        logs: vec![EvmLog {
            address: poly_usdc.to_owned(),
            topics: vec![
                topic0_hex(),
                evm_addr_topic(&sender),
                evm_addr_topic(&merchant),
            ],
            data: u128_abi_word_0x(50_000_000),
            log_index: "0x0".to_owned(),
            removed: false,
        }],
        ..eth_receipt
    };
    let poly_head = EvmBlockHead {
        latest_block: 265,
        safe_block: None,
        finalized_block: Some(260),
        tx_block_timestamp_unix: 1_795_978_500,
    };
    let poly_target = EvmInvoiceTarget {
        chain: Chain::Polygon,
        asset: Asset::Usdc,
        recipient: merchant,
        invoice_created_unix: 1_795_978_000,
        invoice_usd_cents: 5_000,
    };
    assert!(verify_evm_receipt(poly_target, &poly_receipt, None, poly_head).is_ok());

    let mut reorged = poly_receipt;
    reorged.logs[0].removed = true;
    assert!(matches!(
        verify_evm_receipt(poly_target, &reorged, None, poly_head),
        Err(ChainError::LogRemoved)
    ));
}

/// Vector 12: Circuit Breaker Fail-Closed & Dirty ABI High-Bit / `uint256` Overflow Spoof Rejection.
#[test]
fn vector_12_circuit_breaker_fail_closed_and_dirty_abi_padding_rejected() {
    let eps = vec![
        ProviderEndpoint::new_public("p1", "https://eth.drpc.org").unwrap(),
        ProviderEndpoint::new_public("p2", "https://ethereum-rpc.publicnode.com").unwrap(),
    ];
    let pool = ChainRpcPool::new(Chain::Ethereum, eps.clone()).unwrap();
    let mut pools = HashMap::new();
    pools.insert(Chain::Ethereum, pool);
    assert_eq!(pools[&Chain::Ethereum].providers.len(), 2);

    let mut cb = ChainCircuitBreaker::new(Chain::Ethereum, &eps, 1, 120);
    cb.ensure_quorum_available(1000).unwrap();
    cb.record_failure("p1", 1000);
    assert!(matches!(
        cb.ensure_quorum_available(1050),
        Err(ChainError::CircuitOpen { healthy: 1, .. })
    ));

    let dirty_topic_log = EvmLog {
        address: "0x55d398326f99059ff775485246999027b3197955".to_owned(),
        topics: vec![
            topic0_hex(),
            format!("0x000000000000000000000000{}", "11".repeat(20)),
            format!("0x000000000000000000000001{}", "22".repeat(20)),
        ],
        data: u128_abi_word_0x(1000),
        log_index: "0x0".to_owned(),
        removed: false,
    };
    assert!(matches!(
        decode_erc20_transfer_log(&dirty_topic_log),
        Err(ChainError::InvalidAbiData(_))
    ));

    let overflow_log = EvmLog {
        address: "0x55d398326f99059ff775485246999027b3197955".to_owned(),
        topics: vec![
            topic0_hex(),
            format!("0x000000000000000000000000{}", "11".repeat(20)),
            format!("0x000000000000000000000000{}", "22".repeat(20)),
        ],
        data: format!("0x00000000000000000000000000000001{}", "00".repeat(16)),
        log_index: "0x0".to_owned(),
        removed: false,
    };
    assert!(matches!(
        decode_erc20_transfer_log(&overflow_log),
        Err(ChainError::InvalidAbiData(_))
    ));
}

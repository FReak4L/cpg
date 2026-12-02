//! Decentralized Zero-CEX Oracles, Post-DNS SSRF Blocker, and 2-of-N Independent RPC Quorum
//! Verifiers for `cryptopay-gateway`.
//!
//! - Zero centralized exchange (CEX) price dependencies: Chainlink on-chain feeds + TON Dual-DEX
//!   (`STON.fi` + `DeDust`) median TWAP cached lock-free in `ArcSwap<OracleSnapshot>`.
//! - Strict `#![forbid(unsafe_code)]` and `clippy::float_arithmetic = "deny"` (100% checked integer math).
//! - Post-DNS SSRF blocking prevents DNS rebinding & internal metadata probes on admin-configured RPCs.

pub mod error;
pub mod evm;
pub mod fees;
pub mod oracle;
pub mod quorum;
pub mod quote;
pub mod reorg;
pub mod ssrf;
pub mod ton;
pub mod tron;

pub use error::ChainError;
pub use evm::{
    ERC20_TRANSFER_TOPIC0, EvmBlockHead, EvmInvoiceTarget, EvmLog, EvmReceipt, EvmTxObject,
    VerifiedEvmTransfer, build_eip681_uri, decode_erc20_transfer_log, fetch_and_verify_evm_tx,
    probe_wrong_evm_network_hint, validate_evm_tx_hash, verify_evm_receipt,
};
pub use fees::{
    ChainFeeSample, CongestionLevel, FeeSnapshot, FeeSource, FeeStore, MAX_FEE_SAMPLE_AGE_SECS,
    RailFeeEstimate, estimate_rail_fee, estimate_rail_fee_for_recipient,
    fee_usd_micros_to_billable_cents, fetch_evm_gas_price_wei, fetch_tron_chain_parameters,
    format_fee_usd_micros, parse_evm_hex_u128, parse_tron_chain_parameters, poll_chain_fee_sample,
};
pub use oracle::{
    CHAINLINK_FEEDS, ChainlinkFeedSpec, ChainlinkRoundData, FALLBACK_STABLECOIN_FEEDS, OracleQuote,
    OracleSnapshot, OracleStore, TonDualDexTwap, decode_chainlink_latest_round_data,
    fetch_chainlink_price_usd_micros, fetch_ton_dual_dex_price_usd_micros,
    parse_dedust_reserves_usd_micros, parse_stonfi_pool_data_usd_micros,
    validate_chainlink_round,
};
pub use quorum::{
    ChainCircuitBreaker, ChainRpcPool, ProviderEndpoint, QuorumResult, default_mainnet_pools,
    run_quorum_2_of_n,
};
pub use quote::{
    CheckoutQuote, RankedRail, build_checkout_quote, build_checkout_quote_micro,
    rank_healthy_rails, rank_healthy_rails_with_fees,
};
pub use reorg::{normalize_block_hash, verify_block_still_canonical};
pub use ssrf::{
    MAX_RPC_RESPONSE_BYTES, SsrfSafeDnsResolver, build_safe_http_client, is_forbidden_ip,
    read_bounded_json, validate_public_url,
};
pub use ton::{
    JETTON_TRANSFER_NOTIFICATION_OPCODE, TonExecutionState, TonJettonTransferEvent,
    TonNativeTransferEvent, VerifiedTonTransfer, build_ton_jetton_deep_link,
    build_ton_native_deep_link, canonicalize_ton_hash, fetch_and_verify_ton_jetton_tx,
    fetch_and_verify_ton_native_tx, verify_ton_jetton_transfer, verify_ton_native_transfer,
};
pub use tron::{
    TronEventLog, TronTxInfo, TronTxRecord, VerifiedTronTransfer, fetch_and_verify_tron_tx,
    validate_tron_tx_hash, verify_tron_trc20_tx, verify_tron_trx_tx,
};

use cryptopay_types::{Chain, ProblemCode, TypesError};
use thiserror::Error;

/// Typed errors across SSRF defense, 2-of-N RPC Quorum, Zero-CEX Oracles, and chain verifiers.
#[derive(Debug, Error)]
pub enum ChainError {
    #[error("SSRF defense blocked forbidden destination: {0}")]
    SsrfBlocked(String),
    #[error("invalid or unsupported external URL: {0}")]
    InvalidUrl(&'static str),
    #[error("HTTP/RPC transport error on provider '{provider}': {detail}")]
    RpcTransport { provider: String, detail: String },
    #[error("2-of-N RPC quorum not reached (agreed={agreed}, required=2, errors={errors})")]
    QuorumNotReached { agreed: usize, errors: usize },
    #[error("rogue or split RPC quorum disagreement across independent providers")]
    QuorumDisagreement,
    #[error("circuit breaker open for chain {chain:?}: healthy RPC count ({healthy}) < 2")]
    CircuitOpen { chain: Chain, healthy: usize },
    #[error("invalid transaction hash syntax: {0}")]
    InvalidTxHash(&'static str),
    #[error("transaction not found on chain")]
    TxNotFound,
    #[error("transaction reverted or failed on-chain ({0})")]
    TxReverted(String),
    #[error("fake or non-allowlisted token contract rejected")]
    FakeContract,
    #[error("transfer recipient does not match expected merchant deposit address")]
    WrongRecipient,
    #[error("pre-invoice transaction rejected (tx timestamp precedes invoice creation)")]
    PreInvoiceTx,
    #[error(
        "required finality depth not yet reached (tx_block={tx_block}, finalized_block={finalized_block})"
    )]
    FinalityNotReached { tx_block: u64, finalized_block: u64 },
    #[error("reorged or removed on-chain log rejected")]
    LogRemoved,
    #[error("invalid or non-canonical ABI / RPC payload: {0}")]
    InvalidAbiData(&'static str),
    #[error("Chainlink oracle data is stale (age_secs={age_secs}, max_secs={max_secs})")]
    OracleStale { age_secs: u64, max_secs: u64 },
    #[error("Chainlink oracle round invalid or incomplete: {0}")]
    OracleInvalidRound(&'static str),
    #[error("DEX oracle spread too wide ({spread_bps} bps > max {max_bps} bps)")]
    OracleSpreadTooWide { spread_bps: u64, max_bps: u64 },
    #[error("oracle price or liquidity out of safety bounds: {0}")]
    OracleOutOfBounds(&'static str),
    #[error("RPC response exceeded maximum safe byte ceiling ({max_bytes} bytes)")]
    ResponseTooLarge { max_bytes: usize },
    #[error("RPC chainId mismatch (expected={expected}, actual={actual})")]
    WrongChainRpc { expected: u64, actual: u64 },
    #[error("invoice amount below fresh sub-wallet minimum floor")]
    BelowChainMinimum,
    #[error("domain type error: {0}")]
    Types(#[from] TypesError),
}

impl ChainError {
    /// Maps any internal network/RPC/ABI error to a safe, user-facing `ProblemCode`
    /// with Persian `message_fa()` — **NEVER** leaks RPC URLs, DNS details, or raw JSON!
    pub const fn problem_code(&self) -> ProblemCode {
        match self {
            Self::FinalityNotReached { .. } => ProblemCode::TxPendingFinality,
            Self::TxReverted(_) | Self::LogRemoved => ProblemCode::TxFailedOnChain,
            Self::FakeContract => ProblemCode::FakeTokenContract,
            Self::PreInvoiceTx => ProblemCode::PreInvoiceTxRejected,
            Self::OracleStale { .. }
            | Self::OracleInvalidRound(_)
            | Self::OracleSpreadTooWide { .. }
            | Self::OracleOutOfBounds(_) => ProblemCode::OracleUnavailable,
            Self::BelowChainMinimum => ProblemCode::AmountBelowChainMinimum,
            Self::CircuitOpen { .. }
            | Self::QuorumNotReached { .. }
            | Self::QuorumDisagreement
            | Self::RpcTransport { .. }
            | Self::ResponseTooLarge { .. }
            | Self::WrongChainRpc { .. } => ProblemCode::ChainTemporarilyUnavailable,
            Self::Types(t) => t.problem_code(),
            Self::SsrfBlocked(_)
            | Self::InvalidUrl(_)
            | Self::InvalidTxHash(_)
            | Self::TxNotFound
            | Self::WrongRecipient
            | Self::InvalidAbiData(_) => ProblemCode::InvalidAddress,
        }
    }
}

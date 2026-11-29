use cryptopay_types::ProblemCode;
use thiserror::Error;

/// Errors returned by the `cryptopay-risk` engine, `PoW` verifier, sanitizer, and threat-intel fetchers.
#[derive(Debug, Error)]
pub enum RiskError {
    #[error("PoW challenge expired or invalid: {0}")]
    InvalidPow(&'static str),
    #[error("unsafe text or homograph rejected: {0}")]
    UnsafeInput(&'static str),
    #[error("origin/host mismatch: {0}")]
    OriginMismatch(&'static str),
    #[error("upstream screening unavailable ({provider}): {detail}")]
    UpstreamUnavailable { provider: String, detail: String },
    #[error("threat feed exceeds safety cap ({max_bytes} bytes)")]
    FeedTooLarge { max_bytes: usize },
    #[error("rng failure")]
    RngFailed,
}

impl RiskError {
    pub const fn problem_code(&self) -> ProblemCode {
        match self {
            Self::InvalidPow(_) => ProblemCode::PowRequired,
            Self::UnsafeInput(_) => ProblemCode::InvalidAddress,
            Self::OriginMismatch(_) => ProblemCode::OriginMismatch,
            Self::UpstreamUnavailable { .. } | Self::FeedTooLarge { .. } => {
                ProblemCode::ChainTemporarilyUnavailable
            }
            Self::RngFailed => ProblemCode::CryptoOperationFailed,
        }
    }
}

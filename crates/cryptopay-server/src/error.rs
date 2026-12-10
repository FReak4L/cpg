use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use cryptopay_chains::ChainError;
use cryptopay_crypto::{CryptoError, generate_opaque_id};
use cryptopay_risk::RiskError;
use cryptopay_types::{ProblemCode, TypesError};
use serde::Serialize;
use thiserror::Error;

/// RFC 7807 / Accsell-compatible safe public error response (ZERO stack traces, SQL, or RPC URL leaks!).
#[derive(Debug, Serialize)]
pub struct ProblemDetails {
    pub code: ProblemCode,
    pub message_fa: &'static str,
    pub trace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrong_chain_hint: Option<&'static str>,
}

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("rate limited; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },
    #[error("resource not found")]
    NotFound,
    #[error("unauthorized")]
    Unauthorized,
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("service overloaded: {0}")]
    Overloaded(&'static str),
    #[error("wrong chain hint: {0}")]
    WrongChainDetected(&'static str),
    #[error("AML quarantine hold")]
    AmlQuarantined,
    #[error("PoW required or invalid")]
    PowRequired,
    #[error("origin host mismatch")]
    OriginMismatch,
    #[error("payment link unavailable")]
    LinkUnavailable,
    #[error("risk error: {0}")]
    Risk(#[from] RiskError),
    #[error("domain error: {0}")]
    Types(#[from] TypesError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("chain error: {0}")]
    Chain(#[from] ChainError),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

impl IntoResponse for ServerError {
    #[allow(clippy::too_many_lines)]
    fn into_response(self) -> Response {
        let trace_id = generate_opaque_id("trc").unwrap_or_else(|_| "trc_fallback".to_owned());
        let (status, code, retry_after, hint) = match &self {
            Self::RateLimited { retry_after_secs } => (
                StatusCode::TOO_MANY_REQUESTS,
                ProblemCode::RateLimited,
                Some(*retry_after_secs),
                None,
            ),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                ProblemCode::InvalidAddress,
                None,
                None,
            ),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                ProblemCode::InvalidSignature,
                None,
                None,
            ),
            Self::Conflict(_) => (
                StatusCode::CONFLICT,
                ProblemCode::InvalidStateTransition,
                None,
                None,
            ),
            Self::BadRequest(_) => (
                StatusCode::BAD_REQUEST,
                ProblemCode::InvalidAddress,
                None,
                None,
            ),
            Self::Overloaded(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                ProblemCode::ChainTemporarilyUnavailable,
                Some(5),
                None,
            ),
            Self::WrongChainDetected(chain_name) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                ProblemCode::InvalidRail,
                None,
                Some(*chain_name),
            ),
            Self::AmlQuarantined => (
                StatusCode::FORBIDDEN,
                ProblemCode::AmlQuarantined,
                None,
                None,
            ),
            Self::PowRequired => (
                StatusCode::UNAUTHORIZED,
                ProblemCode::PowRequired,
                None,
                None,
            ),
            Self::OriginMismatch => (
                StatusCode::MISDIRECTED_REQUEST,
                ProblemCode::OriginMismatch,
                None,
                None,
            ),
            Self::LinkUnavailable => (
                StatusCode::CONFLICT,
                ProblemCode::LinkExpiredOrRevoked,
                None,
                None,
            ),
            Self::Risk(e) => match e {
                RiskError::InvalidPow(_) => (
                    StatusCode::UNAUTHORIZED,
                    ProblemCode::PowRequired,
                    None,
                    None,
                ),
                RiskError::OriginMismatch(_) => (
                    StatusCode::MISDIRECTED_REQUEST,
                    ProblemCode::OriginMismatch,
                    None,
                    None,
                ),
                RiskError::UnsafeInput(_) => (
                    StatusCode::BAD_REQUEST,
                    ProblemCode::InvalidAddress,
                    None,
                    None,
                ),
                RiskError::UpstreamUnavailable { .. } | RiskError::FeedTooLarge { .. } => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    ProblemCode::ChainTemporarilyUnavailable,
                    Some(5),
                    None,
                ),
                RiskError::RngFailed => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ProblemCode::CryptoOperationFailed,
                    None,
                    None,
                ),
            },
            Self::Types(e) => (StatusCode::BAD_REQUEST, e.problem_code(), None, None),
            Self::Crypto(e) => {
                let s = match e {
                    CryptoError::InvalidSignature
                    | CryptoError::ReplayDetected
                    | CryptoError::TimestampSkewed
                    | CryptoError::PasswordAuthFailed
                    | CryptoError::TotpFailed => StatusCode::UNAUTHORIZED,
                    CryptoError::ReplayCacheFull => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::BAD_REQUEST,
                };
                (s, e.problem_code(), None, None)
            }
            Self::Chain(e) => {
                let s = match e {
                    ChainError::FinalityNotReached { .. } => StatusCode::ACCEPTED,
                    ChainError::CircuitOpen { .. }
                    | ChainError::QuorumNotReached { .. }
                    | ChainError::QuorumDisagreement
                    | ChainError::RpcTransport { .. }
                    | ChainError::OracleStale { .. }
                    | ChainError::OracleOutOfBounds(_) => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::UNPROCESSABLE_ENTITY,
                };
                (s, e.problem_code(), None, None)
            }
            Self::Db(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ProblemCode::ChainTemporarilyUnavailable,
                None,
                None,
            ),
        };

        let body = ProblemDetails {
            code,
            message_fa: code.message_fa(),
            trace_id,
            retry_after_secs: retry_after,
            wrong_chain_hint: hint,
        };
        let mut resp = (status, Json(body)).into_response();
        if let Some(secs) = retry_after
            && let Ok(hv) = secs.to_string().parse()
        {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, hv);
        }
        resp
    }
}

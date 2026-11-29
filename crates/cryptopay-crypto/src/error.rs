use cryptopay_types::ProblemCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("OS CSPRNG failure")]
    RngFailed,
    #[error("invalid key material length or format: {0}")]
    InvalidKey(&'static str),
    #[error("AEAD encryption or authentication failed")]
    AeadFailed,
    #[error("digital signature verification failed")]
    InvalidSignature,
    #[error("request timestamp outside allowed window")]
    TimestampSkewed,
    #[error("request nonce replay detected")]
    ReplayDetected,
    #[error("in-RAM replay cache saturated; refusing to evict unexpired nonces (fail closed)")]
    ReplayCacheFull,
    #[error("PASETO v4 receipt verification failed")]
    InvalidReceipt,
    #[error("password hashing or verification failed")]
    PasswordAuthFailed,
    #[error("TOTP 2FA verification failed")]
    TotpFailed,
    #[error("secret/private key material rejected: {0}")]
    SecretMaterialRejected(&'static str),
    #[error("watch-only HD derivation failed: {0}")]
    DerivationFailed(&'static str),
}

impl CryptoError {
    pub const fn problem_code(&self) -> ProblemCode {
        match self {
            Self::SecretMaterialRejected(_) => ProblemCode::SecretMaterialRejected,
            Self::TimestampSkewed => ProblemCode::TimestampSkewed,
            Self::ReplayDetected => ProblemCode::ReplayDetected,
            Self::ReplayCacheFull => ProblemCode::RateLimited,
            Self::InvalidSignature | Self::InvalidReceipt => ProblemCode::InvalidSignature,
            _ => ProblemCode::CryptoOperationFailed,
        }
    }
}

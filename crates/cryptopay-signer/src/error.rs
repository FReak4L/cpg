use thiserror::Error;

/// Strict error taxonomy for the isolated destination-pinned signer.
#[derive(Debug, Error)]
pub enum SignerError {
    /// Offline-signed `wallets.toml` failed Ed25519 verification or schema validation.
    #[error("wallet manifest verification failed: {0}")]
    ManifestVerification(&'static str),
    /// Unsigned transaction encoding (RLP / protobuf / TON descriptor) is malformed or non-canonical.
    #[error("invalid unsigned transaction encoding: {0}")]
    InvalidTransaction(&'static str),
    /// Destination, selector, token contract, or gas-topup cap violated destination-pinning policy.
    #[error("destination-pinning policy violation: {0}")]
    PolicyViolation(&'static str),
    /// Cryptographic key derivation or signing failed.
    #[error("signing failed: {0}")]
    Signing(&'static str),
    /// Configuration or loopback transport error.
    #[error("transport error: {0}")]
    Transport(String),
}

//! 2026 H2 Zero-Overhead 3-Domain Split Cryptography for `cryptopay-gateway`.
//!
//! - Zero hardcoded secrets or salts in source code (Kerckhoffs's principle).
//! - `#![forbid(unsafe_code)]` across every module.
//! - Watch-only HD derivation (`xpub` + TON `subwallet_id`) with active secret/seed rejection.

pub mod aead;
pub mod auth;
pub mod error;
pub mod keyguard;
pub mod receipt;
pub mod signing;
pub mod watchonly;

pub use aead::{
    CustomerMetadataEnvelope, SplitMasterKek, decrypt_customer_metadata, decrypt_record,
    encrypt_customer_metadata, encrypt_record, is_valid_x25519_pubkey,
};
pub use auth::{
    Argon2Gate, format_totp_otpauth_uri, generate_opaque_id, generate_random_nonce_hex,
    generate_random_secret_hex, generate_totp_secret, totp_secret_to_base32, verify_totp_code,
    verify_totp_code_with_step,
};
pub use error::CryptoError;
pub use keyguard::reject_secret_material;
pub use receipt::{
    PaymentReceiptClaims, issue_admin_session, issue_signed_receipt, verify_admin_session,
    verify_signed_receipt,
};
pub use signing::{
    BridgeHeaders, NonceReplayCache, sign_bridge_request, sign_wallet_manifest,
    verify_bridge_request, verify_wallet_manifest,
};
pub use watchonly::{
    TON_V4R2_CODE_DEPTH, TON_V4R2_CODE_HASH, TON_V4R2_DEFAULT_SUBWALLET_ID, derive_evm_child,
    derive_ton_subwallet_id, derive_ton_v4r2_invoice_subwallet, derive_ton_v4r2_subwallet,
    derive_tron_child,
};

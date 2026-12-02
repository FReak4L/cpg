//! Zero-I/O domain primitives for `cryptopay-gateway`.
//!
//! Enforces compile-time memory safety (`#![forbid(unsafe_code)]`) and prohibits
//! floating-point math (`#![deny(clippy::float_arithmetic)]`) across all monetary types.

pub mod address;
pub mod asset;
pub mod error;
pub mod fsm;
pub mod money;

pub use address::{CanonicalAddress, EvmAddress, TonAddress, TronAddress};
pub use asset::{
    Asset, Chain, FinalityPolicy, PaymentRail, RailSpec, TokenContract, is_official_token_contract,
};
pub use error::{ProblemCode, TypesError};
pub use fsm::{
    AccsellGatewayOutcome, AirlockStatus, InvoiceState, MAX_INVOICE_RENEWS, MAX_RAIL_SWITCHES,
    rials_to_usd_cents_ceil,
};
pub use money::{
    AtomicAmount, AtomicPaymentMatch, DEFAULT_SLOT_STEP_CENTS, DEFAULT_TOLERANCE_CENTS,
    MAX_MICRO_SLOTS_PER_ADDRESS, MAX_SLOTS_PER_ADDRESS, PaymentMatch, UsdCents,
    allocate_unique_micro_slot, allocate_unique_micro_slot_with_bands, allocate_unique_slot,
    evaluate_atomic_payment,
    evaluate_usd_payment, format_atomic, micro_step_atomic, quantize_atomic_ceil,
    usd_cents_to_atomic, usd_cents_to_tolerance_atomic,
};

//! Standalone ultra-low-RAM Zero-CEX crypto payment gateway server (`cryptopay-server`).
//!
//! - Serves embedded Persian RTL / English LTR Checkout SPA (`/pay/{id}`), standalone Payment Links
//!   (`/l/{id}`), real-time SSE (`/v1/sse/{id}`), Argon2id + RFC 6238 TOTP 2FA Admin Console (`/admin`),
//!   and Ed25519-signed `Accsell` Bridge API (`/v1/invoices*`) from a single zero-CDN Rust binary.
//! - `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` inherited from workspace lints.

pub mod config;
pub mod error;
pub mod guards;
pub mod outbox;
pub mod repo;
pub mod routes;
pub mod state;

pub use config::{RuntimeKeys, WalletRegistry};
pub use error::{ProblemDetails, ServerError};
pub use routes::{ADMIN_HTML, CHECKOUT_HTML, LINK_HTML, build_router};
pub use state::{AppState, InvoiceBroadcast, render_qr_svg};

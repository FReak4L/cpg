//! Standalone ultra-low-RAM Zero-CEX crypto payment gateway server (`cryptopay-server`).
//!
//! - Serves embedded Persian RTL / English LTR Checkout SPA (`/pay/{id}`), standalone Payment Links
//!   (`/l/{id}`), real-time SSE (`/v1/sse/{id}`), Argon2id + RFC 6238 TOTP 2FA Admin Console (`/admin`),
//!   and Ed25519-signed `Accsell` Bridge API (`/v1/invoices*`) from a single zero-CDN Rust binary.
//! - v5.4 Clean-Funds Airlock HD Vault isolation, `256 KiB` `ArcSwap<ThreatBloom>`, live on-chain
//!   sanctions/freeze AML gate, MIT `ALTCHA` `PoW`, two-way anti-phishing, demand watcher & reorg monitor.
//! - `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` inherited from workspace lints.

pub mod auto_sweep;
pub mod config;
pub mod email_receipt;
pub mod error;
pub mod gas_station;
pub mod guards;
pub mod i18n;
pub mod outbox;
pub mod repo;
pub mod repo_v54;
pub mod risk_gate;
pub mod routes;
pub mod routes_v54;
pub mod state;
pub mod watcher;

pub use config::{MerchantProfile, RiskRuntimeConfig, RuntimeKeys, WalletRegistry};
pub use error::{ProblemDetails, ServerError};
pub use routes::{ADMIN_HTML, CHECKOUT_HTML, LINK_HTML, build_router};
pub use state::{AppState, InvoiceBroadcast, render_qr_svg};

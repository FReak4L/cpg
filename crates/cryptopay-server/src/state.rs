use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use cryptopay_chains::{ChainCircuitBreaker, ChainRpcPool, FeeStore, OracleStore};
use cryptopay_crypto::{Argon2Gate, NonceReplayCache};
use cryptopay_risk::{KytCredentials, ThreatBloom};
use cryptopay_types::Chain;
use qrcode::QrCode;
use qrcode::render::svg;
use sqlx::PgPool;
use tokio::sync::{Mutex, RwLock, broadcast};

use crate::config::{RiskRuntimeConfig, RuntimeKeys, WalletRegistry};
use crate::guards::{
    GcraRateLimiter, NegativeTxidCache, SseConnectionTracker, TxidSingleflight,
};

/// Real-time invoice update pushed to connected SSE clients (bounded channel cap = 128).
#[derive(Debug, Clone)]
pub struct InvoiceBroadcast {
    pub invoice_id: String,
    pub payload_json: String,
    pub is_terminal: bool,
    pub emitted_unix_nanos: i128,
}

/// Shared application state (lock-free hot reads via `ArcSwap` for wallets, oracle quotes & `256 KiB` `ThreatBloom`!).
#[derive(Debug)]
pub struct AppState {
    pub pool: PgPool,
    pub wallets: ArcSwap<WalletRegistry>,
    pub oracle: OracleStore,
    pub fees: FeeStore,
    pub threat_bloom: ArcSwap<ThreatBloom>,
    pub risk_config: RiskRuntimeConfig,
    pub kyt_credentials: RwLock<Option<KytCredentials>>,
    pub rpc_pools: HashMap<Chain, ChainRpcPool>,
    pub breakers: RwLock<HashMap<Chain, ChainCircuitBreaker>>,
    pub http_client: reqwest::Client,
    pub keys: RuntimeKeys,
    pub argon2_gate: Argon2Gate,
    pub public_limiter: GcraRateLimiter,
    pub txid_limiter: GcraRateLimiter,
    pub negative_txid_cache: NegativeTxidCache,
    pub txid_singleflight: TxidSingleflight,
    pub sse_tracker: Arc<SseConnectionTracker>,
    pub bridge_replay_cache: Mutex<NonceReplayCache>,
    pub admin_last_totp_step: Mutex<HashMap<String, u64>>,
    pub sse_tx: broadcast::Sender<InvoiceBroadcast>,
}

/// Generates a crisp, standalone server-rendered SVG QR code (zero client JS QR library bloat,
/// works even in `NoScript` / restricted Iranian networks!).
pub fn render_qr_svg(data: &str) -> String {
    let Ok(code) = QrCode::new(data.as_bytes()) else {
        return String::new();
    };
    code.render::<svg::Color>()
        .min_dimensions(160, 160)
        .dark_color(svg::Color("#0b1020"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build()
}

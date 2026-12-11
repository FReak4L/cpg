//! Isolated Destination-Pinned Signer (`cryptopay-signer`) for Mode B Airlock Auto-Sweep.
//!
//! Security invariants:
//! 1. **Never shipped in the `cryptopay-server` runtime container** (verified in CI).
//! 2. **Independently verifies `wallets.toml` + `wallets.toml.sig`** against the pinned Merchant
//!    Root Ed25519 public key before signing ANY transaction (`VerifiedColdVaultPolicy` fields are
//!    strictly private/immutable after verification).
//! 3. **Purpose-isolated keys + rolling 24h `GasTopUp` budget (`CWE-770`):**
//!    - `ColdVaultSweep` signs exclusively with the Airlock sweep key.
//!    - `GasTopUp` signs exclusively with the dedicated Gas Tank key and enforces both per-tx
//!      and rolling 24-hour cumulative ceilings per chain.
//! 4. **Cryptographic destination pinning & anti-fee-burn (`CWE-1284`):**
//!    - Sweeps can ONLY target `[active]` Cold Vault addresses.
//!    - Smart-contract calls are strictly limited to 68-byte `transfer(address,uint256)` (`0xa9059cbb`)
//!      on official allowlisted USDT/USDC contracts with bounded `max_fee_per_gas` & intrinsic gas;
//!      `approve()`, `transferFrom()`, arbitrary calls, contract creation, and non-empty `access_list`
//!      are unconditionally refused.
//! 5. `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`, `ZeroizeOnDrop` key hygiene.

pub mod error;
pub mod policy;
pub mod rlp;
pub mod tron_ton;

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cryptopay_types::Chain;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use error::SignerError;
pub use policy::{
    SweepPurpose, VerifiedColdVaultPolicy, evm_chain_from_id, max_daily_gas_topup_atomic,
    max_evm_fee_per_gas_wei, max_gas_topup_atomic,
};
pub use rlp::{
    ERC20_TRANSFER_SELECTOR, MAX_UNSIGNED_EVM_TX_BYTES, MIN_ERC20_TRANSFER_GAS_LIMIT,
    VerifiedEip1559Tx, encode_unsigned_eip1559_tx, verify_and_sign_eip1559,
    verify_unsigned_eip1559_tx,
};
pub use tron_ton::{
    MAX_TRON_TRC20_FEE_LIMIT_SUN, SignedTonTransfer, TonUnsignedTransfer, VerifiedTronTx,
    verify_and_sign_ton_v4r2, verify_and_sign_tron_raw, verify_tron_raw_protobuf,
};

const GAS_WINDOW_SECS: u64 = 86_400;
const MAX_GAS_RESERVATIONS_PER_CHAIN: usize = 4_096;
const MAX_SIGNER_HTTP_BODY_BYTES: usize = 16 * 1024;

/// Purpose-isolated key ring held strictly inside `cryptopay-signer` with automatic zeroization.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SignerKeyMaterial {
    /// 32-byte secp256k1 key used exclusively for `ColdVaultSweep` (EVM/TRON Airlock sweep).
    pub airlock_secp256k1_key: Option<[u8; 32]>,
    /// 32-byte secp256k1 key used exclusively for `GasTopUp` (EVM/TRON Gas Tank funding).
    pub gas_tank_secp256k1_key: Option<[u8; 32]>,
    /// 32-byte Ed25519 seed used exclusively for TON `ColdVaultSweep`.
    pub airlock_ton_ed25519_seed: Option<[u8; 32]>,
    /// 32-byte Ed25519 seed used exclusively for TON `GasTopUp`.
    pub gas_tank_ton_ed25519_seed: Option<[u8; 32]>,
}

impl SignerKeyMaterial {
    /// Eagerly validates every loaded secp256k1 scalar & ensures at least one signing key is loaded
    /// BEFORE `/healthz` ever reports ready.
    pub fn validate(&self) -> Result<(), SignerError> {
        if self.airlock_secp256k1_key.is_none()
            && self.gas_tank_secp256k1_key.is_none()
            && self.airlock_ton_ed25519_seed.is_none()
            && self.gas_tank_ton_ed25519_seed.is_none()
        {
            return Err(SignerError::Signing("no signing keys loaded"));
        }
        if let Some(ref k) = self.airlock_secp256k1_key {
            Secp256k1SigningKey::from_slice(k).map_err(|_| {
                SignerError::Signing("invalid CRYPTOPAY_SIGNER_SECP256K1_KEY_HEX scalar")
            })?;
        }
        if let Some(ref k) = self.gas_tank_secp256k1_key {
            Secp256k1SigningKey::from_slice(k).map_err(|_| {
                SignerError::Signing("invalid CRYPTOPAY_SIGNER_GAS_TANK_SECP256K1_KEY_HEX scalar")
            })?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for SignerKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerKeyMaterial")
            .field(
                "has_airlock_secp256k1",
                &self.airlock_secp256k1_key.is_some(),
            )
            .field(
                "has_gas_tank_secp256k1",
                &self.gas_tank_secp256k1_key.is_some(),
            )
            .field("has_airlock_ton", &self.airlock_ton_ed25519_seed.is_some())
            .field(
                "has_gas_tank_ton",
                &self.gas_tank_ton_ed25519_seed.is_some(),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct GasReservation {
    recorded_at_unix: u64,
    amount_atomic: u128,
}

#[derive(Debug, Default)]
struct ChainGasBudget {
    entries: VecDeque<GasReservation>,
    active_spent: u128,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedGasLedger {
    entries: HashMap<String, Vec<GasReservation>>,
}

fn current_unix_secs() -> Result<u64, SignerError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| SignerError::Signing("system clock before UNIX_EPOCH"))
}

fn parse_chain_key(raw: &str) -> Option<Chain> {
    match raw {
        "tron" => Some(Chain::Tron),
        "ton" => Some(Chain::Ton),
        "bsc" => Some(Chain::Bsc),
        "arbitrum" => Some(Chain::Arbitrum),
        "base" => Some(Chain::Base),
        "polygon" => Some(Chain::Polygon),
        "ethereum" => Some(Chain::Ethereum),
        _ => None,
    }
}

fn load_gas_ledger(
    path: &Path,
    now_unix: u64,
) -> Result<HashMap<Chain, ChainGasBudget>, SignerError> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let bytes = std::fs::read(path)
        .map_err(|e| SignerError::Transport(format!("failed to read gas ledger: {e}")))?;
    let persisted: PersistedGasLedger = serde_json::from_slice(&bytes)
        .map_err(|e| SignerError::Transport(format!("corrupt gas ledger JSON: {e}")))?;
    let mut restored: HashMap<Chain, ChainGasBudget> = HashMap::new();
    for (chain_str, list) in persisted.entries {
        let Some(chain) = parse_chain_key(&chain_str) else {
            continue;
        };
        let mut budget = ChainGasBudget::default();
        for entry in list {
            if now_unix.saturating_sub(entry.recorded_at_unix) < GAS_WINDOW_SECS {
                budget.active_spent = budget.active_spent.saturating_add(entry.amount_atomic);
                budget.entries.push_back(entry);
            }
        }
        if !budget.entries.is_empty() {
            restored.insert(chain, budget);
        }
    }
    Ok(restored)
}

fn persist_gas_ledger(
    path: &Path,
    state: &HashMap<Chain, ChainGasBudget>,
) -> Result<(), SignerError> {
    let mut entries: HashMap<String, Vec<GasReservation>> = HashMap::new();
    for (&chain, budget) in state {
        if !budget.entries.is_empty() {
            entries.insert(
                chain.as_str().to_owned(),
                budget.entries.iter().copied().collect(),
            );
        }
    }
    let payload = serde_json::to_vec(&PersistedGasLedger { entries })
        .map_err(|_| SignerError::Signing("failed to serialize gas ledger"))?;
    let tmp_path = path.with_extension("json.tmp");
    let mut file = std::fs::File::create(&tmp_path)
        .map_err(|e| SignerError::Transport(format!("failed to create gas ledger tmp: {e}")))?;
    file.write_all(&payload)
        .and_then(|()| file.sync_all())
        .map_err(|e| SignerError::Transport(format!("failed to flush gas ledger: {e}")))?;
    std::fs::rename(&tmp_path, path)
        .map_err(|e| SignerError::Transport(format!("failed to commit gas ledger: {e}")))?;
    Ok(())
}

/// Destination-pinned signing engine holding an immutable verified Cold Vault policy,
/// purpose-isolated keys, and per-chain persistent sliding 24h `GasTopUp` budget guards.
#[derive(Debug)]
pub struct DestinationPinnedSigner {
    policy: VerifiedColdVaultPolicy,
    keys: SignerKeyMaterial,
    gas_budget: Mutex<HashMap<Chain, ChainGasBudget>>,
    ledger_path: Option<PathBuf>,
}

impl DestinationPinnedSigner {
    /// Creates an in-memory signer bound to a cryptographically verified `wallets.toml` policy
    /// (for unit tests or ephemeral harnesses; production daemon uses [`Self::new_with_ledger`]).
    pub fn new(
        policy: VerifiedColdVaultPolicy,
        keys: SignerKeyMaterial,
    ) -> Result<Self, SignerError> {
        Self::new_with_ledger(policy, keys, None)
    }

    /// Creates a signer with optional durable cross-restart `GasTopUp` reservation persistence
    /// (`CWE-799`), restoring all unexpired (< 24h) reservations BEFORE accepting any requests.
    pub fn new_with_ledger(
        policy: VerifiedColdVaultPolicy,
        keys: SignerKeyMaterial,
        ledger_path: Option<PathBuf>,
    ) -> Result<Self, SignerError> {
        keys.validate()?;
        let now_unix = current_unix_secs()?;
        let initial_budget = match &ledger_path {
            Some(path) => load_gas_ledger(path, now_unix)?,
            None => HashMap::new(),
        };
        Ok(Self {
            policy,
            keys,
            gas_budget: Mutex::new(initial_budget),
            ledger_path,
        })
    }

    /// Returns the immutable verified destination policy.
    pub const fn policy(&self) -> &VerifiedColdVaultPolicy {
        &self.policy
    }

    fn reserve_gas_topup_budget(
        &self,
        chain: Chain,
        amount_atomic: u128,
    ) -> Result<(), SignerError> {
        let now_unix = current_unix_secs()?;
        self.reserve_gas_topup_budget_at(chain, amount_atomic, now_unix)
    }

    fn reserve_gas_topup_budget_at(
        &self,
        chain: Chain,
        amount_atomic: u128,
        now_unix: u64,
    ) -> Result<(), SignerError> {
        let cap = max_daily_gas_topup_atomic(chain);
        let mut guard = self
            .gas_budget
            .lock()
            .map_err(|_| SignerError::Signing("gas budget lock poisoned"))?;
        let budget = guard.entry(chain).or_default();
        // O(1) amortized sliding 24-hour window: evict ONLY expired reservations and maintain a
        // checked running total so burst spend stays charged across window edges without rescans.
        while let Some(front) = budget.entries.front() {
            if now_unix.saturating_sub(front.recorded_at_unix) >= GAS_WINDOW_SECS {
                let expired = budget.entries.pop_front().map_or(0, |e| e.amount_atomic);
                budget.active_spent = budget.active_spent.saturating_sub(expired);
            } else {
                break;
            }
        }
        if budget.entries.len() >= MAX_GAS_RESERVATIONS_PER_CHAIN {
            return Err(SignerError::PolicyViolation(
                "rolling 24h GasTopUp reservation count cap exceeded for chain",
            ));
        }
        let next =
            budget
                .active_spent
                .checked_add(amount_atomic)
                .ok_or(SignerError::PolicyViolation(
                    "rolling 24h GasTopUp budget overflow",
                ))?;
        if next > cap {
            return Err(SignerError::PolicyViolation(
                "rolling 24h GasTopUp cumulative budget exceeded for chain",
            ));
        }
        budget.entries.push_back(GasReservation {
            recorded_at_unix: now_unix,
            amount_atomic,
        });
        budget.active_spent = next;

        // Persist atomically BEFORE releasing any signature (CWE-799 cross-restart enforcement!).
        if let Some(ref path) = self.ledger_path
            && let Err(err) = persist_gas_ledger(path, &guard)
        {
            if let Some(b) = guard.get_mut(&chain)
                && let Some(popped) = b.entries.pop_back()
            {
                b.active_spent = b.active_spent.saturating_sub(popped.amount_atomic);
            }
            return Err(err);
        }
        Ok(())
    }

    fn select_secp256k1_key(
        &self,
        purpose: SweepPurpose,
    ) -> Result<Secp256k1SigningKey, SignerError> {
        let key_bytes = match purpose {
            SweepPurpose::ColdVaultSweep => self
                .keys
                .airlock_secp256k1_key
                .as_ref()
                .ok_or(SignerError::Signing("airlock secp256k1 key not loaded"))?,
            SweepPurpose::GasTopUp { .. } => self
                .keys
                .gas_tank_secp256k1_key
                .as_ref()
                .ok_or(SignerError::Signing("gas_tank secp256k1 key not loaded"))?,
        };
        Secp256k1SigningKey::from_slice(key_bytes)
            .map_err(|_| SignerError::Signing("invalid secp256k1 private key"))
    }

    fn select_ton_key(&self, purpose: SweepPurpose) -> Result<Ed25519SigningKey, SignerError> {
        let seed = match purpose {
            SweepPurpose::ColdVaultSweep => self
                .keys
                .airlock_ton_ed25519_seed
                .as_ref()
                .ok_or(SignerError::Signing("airlock TON Ed25519 seed not loaded"))?,
            SweepPurpose::GasTopUp { .. } => self
                .keys
                .gas_tank_ton_ed25519_seed
                .as_ref()
                .ok_or(SignerError::Signing("gas_tank TON Ed25519 seed not loaded"))?,
        };
        Ok(Ed25519SigningKey::from_bytes(seed))
    }

    /// Verifies and signs an unsigned EIP-1559 EVM transaction using the purpose-isolated key.
    pub fn sign_evm_eip1559(
        &self,
        unsigned_tx: &[u8],
        purpose: SweepPurpose,
    ) -> Result<(Vec<u8>, [u8; 32], VerifiedEip1559Tx), SignerError> {
        let preview = verify_unsigned_eip1559_tx(unsigned_tx, &self.policy, purpose)?;
        let sk = self.select_secp256k1_key(purpose)?;
        if matches!(purpose, SweepPurpose::GasTopUp { .. }) {
            self.reserve_gas_topup_budget(preview.chain, preview.value)?;
        }
        verify_and_sign_eip1559(unsigned_tx, &self.policy, purpose, &sk)
    }

    /// Verifies and signs a raw TRON `Transaction.raw` protobuf payload using the purpose-isolated key.
    pub fn sign_tron_raw(
        &self,
        raw_data: &[u8],
        expected_tx_id: Option<&[u8; 32]>,
        purpose: SweepPurpose,
    ) -> Result<([u8; 65], VerifiedTronTx), SignerError> {
        let preview = verify_tron_raw_protobuf(raw_data, expected_tx_id, &self.policy, purpose)?;
        let sk = self.select_secp256k1_key(purpose)?;
        if matches!(purpose, SweepPurpose::GasTopUp { .. }) {
            self.reserve_gas_topup_budget(Chain::Tron, u128::from(preview.amount_sun))?;
        }
        verify_and_sign_tron_raw(raw_data, expected_tx_id, &self.policy, purpose, &sk)
    }

    /// Verifies and signs a TON Wallet v4R2 transfer using the purpose-isolated Ed25519 key.
    pub fn sign_ton_v4r2(
        &self,
        req: &TonUnsignedTransfer,
    ) -> Result<SignedTonTransfer, SignerError> {
        let sk = self.select_ton_key(req.purpose)?;
        // Dry-verify policy before consuming GasTopUp budget!
        let signed = verify_and_sign_ton_v4r2(req, &self.policy, &sk)?;
        if matches!(req.purpose, SweepPurpose::GasTopUp { .. }) {
            self.reserve_gas_topup_budget(Chain::Ton, u128::from(req.amount_nanotons))?;
        }
        Ok(signed)
    }
}

/// JSON request payload for `POST /v1/sign/evm`.
#[derive(Debug, Deserialize)]
pub struct SignEvmRequest {
    pub unsigned_tx_hex: String,
    pub purpose: SweepPurpose,
}

/// JSON response payload for `POST /v1/sign/evm`.
#[derive(Debug, Serialize)]
pub struct SignEvmResponse {
    pub signed_tx_hex: String,
    pub tx_hash_hex: String,
    pub verified_recipient: String,
    pub is_erc20_transfer: bool,
}

/// JSON request payload for `POST /v1/sign/tron`.
#[derive(Debug, Deserialize)]
pub struct SignTronRequest {
    pub raw_data_hex: String,
    pub expected_tx_id_hex: Option<String>,
    pub purpose: SweepPurpose,
}

/// JSON response payload for `POST /v1/sign/tron`.
#[derive(Debug, Serialize)]
pub struct SignTronResponse {
    pub tx_id_hex: String,
    pub signature_hex: String,
    pub verified_recipient: String,
    pub is_trc20_transfer: bool,
}

/// Builds the loopback-only HTTP router for the isolated signer daemon with a strict 16 KiB body cap.
pub fn build_signer_router(signer: Arc<DestinationPinnedSigner>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/v1/sign/evm", post(handle_sign_evm))
        .route("/v1/sign/tron", post(handle_sign_tron))
        .route("/v1/sign/ton", post(handle_sign_ton))
        .layer(DefaultBodyLimit::max(MAX_SIGNER_HTTP_BODY_BYTES))
        .with_state(signer)
}

async fn handle_healthz(
    State(signer): State<Arc<DestinationPinnedSigner>>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "merchant_id": signer.policy().merchant_id(),
        "pinned_cold_evm": signer.policy().active_evm().len(),
        "pinned_cold_tron": signer.policy().active_tron().len(),
        "pinned_cold_ton": signer.policy().active_ton().len(),
        "pinned_ton_jetton_wallets": signer.policy().ton_jetton_wallets().len(),
    }))
}

async fn handle_sign_evm(
    State(signer): State<Arc<DestinationPinnedSigner>>,
    Json(req): Json<SignEvmRequest>,
) -> Result<Json<SignEvmResponse>, (StatusCode, Json<serde_json::Value>)> {
    let raw_hex = req
        .unsigned_tx_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(req.unsigned_tx_hex.trim());
    if raw_hex.len() > MAX_UNSIGNED_EVM_TX_BYTES * 2 {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "unsigned_tx_hex too large",
        ));
    }
    let unsigned =
        hex::decode(raw_hex).map_err(|_| err_resp(StatusCode::BAD_REQUEST, "bad hex"))?;
    let (raw_signed, tx_hash, verified) = signer
        .sign_evm_eip1559(&unsigned, req.purpose)
        .map_err(|e| map_signer_err(&e))?;
    Ok(Json(SignEvmResponse {
        signed_tx_hex: format!("0x{}", hex::encode(raw_signed)),
        tx_hash_hex: format!("0x{}", hex::encode(tx_hash)),
        verified_recipient: verified.recipient.to_eip55(),
        is_erc20_transfer: verified.is_erc20_transfer,
    }))
}

async fn handle_sign_tron(
    State(signer): State<Arc<DestinationPinnedSigner>>,
    Json(req): Json<SignTronRequest>,
) -> Result<Json<SignTronResponse>, (StatusCode, Json<serde_json::Value>)> {
    if req.raw_data_hex.trim().len() > 16_384 {
        return Err(err_resp(StatusCode::BAD_REQUEST, "raw_data_hex too large"));
    }
    let raw = hex::decode(req.raw_data_hex.trim())
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "bad raw_data_hex"))?;
    let expected = match req.expected_tx_id_hex {
        Some(ref s) => {
            let mut arr = [0_u8; 32];
            hex::decode_to_slice(s.trim(), &mut arr)
                .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "bad expected_tx_id_hex"))?;
            Some(arr)
        }
        None => None,
    };
    let (sig, verified) = signer
        .sign_tron_raw(&raw, expected.as_ref(), req.purpose)
        .map_err(|e| map_signer_err(&e))?;
    Ok(Json(SignTronResponse {
        tx_id_hex: hex::encode(verified.tx_id),
        signature_hex: hex::encode(sig),
        verified_recipient: verified.recipient.to_base58(),
        is_trc20_transfer: verified.is_trc20_transfer,
    }))
}

async fn handle_sign_ton(
    State(signer): State<Arc<DestinationPinnedSigner>>,
    Json(req): Json<TonUnsignedTransfer>,
) -> Result<Json<SignedTonTransfer>, (StatusCode, Json<serde_json::Value>)> {
    let res = signer.sign_ton_v4r2(&req).map_err(|e| map_signer_err(&e))?;
    Ok(Json(res))
}

fn map_signer_err(err: &SignerError) -> (StatusCode, Json<serde_json::Value>) {
    let status = match err {
        SignerError::PolicyViolation(_) => StatusCode::FORBIDDEN,
        SignerError::InvalidTransaction(_) | SignerError::ManifestVerification(_) => {
            StatusCode::BAD_REQUEST
        }
        SignerError::Signing(_) | SignerError::Transport(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err_resp(status, &err.to_string())
}

fn err_resp(status: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": msg })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tron_ton::{encode_proto_bytes_field, encode_proto_varint_field};
    use cryptopay_crypto::{
        TON_V4R2_DEFAULT_SUBWALLET_ID, derive_evm_child, derive_ton_v4r2_invoice_subwallet,
        sign_wallet_manifest,
    };
    use cryptopay_types::{EvmAddress, TonAddress, TronAddress};
    use sha2::{Digest, Sha256};

    const COLD_EVM: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
    const ATTACKER_EVM: &str = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
    const BASE_USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const COLD_TRON: &str = "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH";
    const ATTACKER_TRON: &str = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL";
    const TRON_USDT: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
    const AIRLOCK_EVM_XPUB: &str = "xpub6EF8jXqFeFEW5bwMU7RpQtHkzE4KJxcqJtvkCjJumzW8CPpacXkb92ek4WzLQXjL93HycJwTPUAcuNxCqFPKKU5m5Z2Vq4nCyh5CyPeBFFr";
    const TON_MASTER_PK_HEX: &str =
        "1234567890123456789012345678901234567890123456789012345678901234";

    fn build_test_signer() -> (DestinationPinnedSigner, TonAddress, TonAddress, [u8; 32]) {
        let root_key = Ed25519SigningKey::from_bytes(&[0x42_u8; 32]);
        let root_verifying = root_key.verifying_key().to_bytes();
        let cold_ton = TonAddress::new(0, [0x77_u8; 32]);
        let pinned_jetton_wallet = TonAddress::new(0, [0x66_u8; 32]);
        let toml = format!(
            r#"version = 2
merchant_id = "test_merchant"
metadata_x25519_pubkey_hex = "{x25519}"

[active]
evm_addresses = ["{COLD_EVM}"]
tron_addresses = ["{COLD_TRON}"]
ton_addresses = ["{cold_ton_uq}"]

[airlock]
evm_xpub = "{AIRLOCK_EVM_XPUB}"
ton_master_pubkey_hex = "{TON_MASTER_PK_HEX}"
ton_base_subwallet_id = {TON_V4R2_DEFAULT_SUBWALLET_ID}
ton_jetton_wallets = ["{jetton_wallet_uq}"]
"#,
            x25519 = "11".repeat(32),
            cold_ton_uq = cold_ton.to_non_bounceable_uq(),
            jetton_wallet_uq = pinned_jetton_wallet.to_non_bounceable_uq(),
        );
        let sig = sign_wallet_manifest(&root_key, toml.as_bytes());
        let policy =
            VerifiedColdVaultPolicy::load_verified(&root_verifying, toml.as_bytes(), &sig).unwrap();
        let signer = DestinationPinnedSigner::new(
            policy,
            SignerKeyMaterial {
                airlock_secp256k1_key: Some([0x19_u8; 32]),
                gas_tank_secp256k1_key: Some([0x21_u8; 32]),
                airlock_ton_ed25519_seed: Some([0x29_u8; 32]),
                gas_tank_ton_ed25519_seed: Some([0x31_u8; 32]),
            },
        )
        .unwrap();
        (signer, cold_ton, pinned_jetton_wallet, root_verifying)
    }

    fn erc20_calldata(selector: [u8; 4], recipient: EvmAddress, amount_u128: u128) -> Vec<u8> {
        let mut data = Vec::with_capacity(68);
        data.extend_from_slice(&selector);
        data.extend_from_slice(&[0_u8; 12]);
        data.extend_from_slice(recipient.as_bytes());
        data.extend_from_slice(&[0_u8; 16]);
        data.extend_from_slice(&amount_u128.to_be_bytes());
        data
    }

    fn build_tron_raw_opts(
        contract_type: u64,
        type_url: Option<&str>,
        inner: &[u8],
        fee_limit: Option<u64>,
    ) -> Vec<u8> {
        let mut any_buf = Vec::new();
        if let Some(url) = type_url {
            encode_proto_bytes_field(1, url.as_bytes(), &mut any_buf);
        }
        encode_proto_bytes_field(2, inner, &mut any_buf);

        let mut contract_buf = Vec::new();
        encode_proto_varint_field(1, contract_type, &mut contract_buf);
        encode_proto_bytes_field(2, &any_buf, &mut contract_buf);

        let mut raw_buf = Vec::new();
        encode_proto_bytes_field(11, &contract_buf, &mut raw_buf);
        if let Some(limit) = fee_limit {
            encode_proto_varint_field(18, limit, &mut raw_buf);
        }
        raw_buf
    }

    fn build_tron_raw(contract_type: u64, type_url: &str, inner: &[u8]) -> Vec<u8> {
        let default_fee_limit = if contract_type == 31 {
            Some(50_000_000)
        } else {
            None
        };
        build_tron_raw_opts(contract_type, Some(type_url), inner, default_fee_limit)
    }

    #[test]
    fn tampered_wallets_manifest_and_zero_secp256k1_key_are_rejected() {
        let root_key = Ed25519SigningKey::from_bytes(&[0x55_u8; 32]);
        let root_verifying = root_key.verifying_key().to_bytes();
        let toml = format!(
            "version = 2\nmerchant_id = \"m1\"\n[active]\nevm_addresses = [\"{COLD_EVM}\"]\n"
        );
        let sig = sign_wallet_manifest(&root_key, toml.as_bytes());
        let tampered = toml.replace(COLD_EVM, ATTACKER_EVM);
        assert!(
            VerifiedColdVaultPolicy::load_verified(&root_verifying, tampered.as_bytes(), &sig)
                .is_err()
        );

        let valid_policy =
            VerifiedColdVaultPolicy::load_verified(&root_verifying, toml.as_bytes(), &sig).unwrap();
        assert!(
            DestinationPinnedSigner::new(
                valid_policy,
                SignerKeyMaterial {
                    airlock_secp256k1_key: Some([0_u8; 32]),
                    gas_tank_secp256k1_key: None,
                    airlock_ton_ed25519_seed: None,
                    gas_tank_ton_ed25519_seed: None,
                }
            )
            .is_err(),
            "zero secp256k1 key must fail startup validation"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evm_eip1559_allows_pinned_cold_vault_and_blocks_all_adversarial_bypasses() {
        let (signer, _, _, _) = build_test_signer();
        let cold = EvmAddress::parse(COLD_EVM).unwrap();
        let attacker = EvmAddress::parse(ATTACKER_EVM).unwrap();
        let base_usdc = EvmAddress::parse(BASE_USDC).unwrap();
        let mut seq = 7_u64;
        let mut next_seq = || {
            let cur = seq;
            seq += 1;
            cur
        };

        // 1. Valid Base USDC ERC-20 transfer to pinned Cold Vault succeeds.
        let valid_erc20 = encode_unsigned_eip1559_tx(
            8453,
            next_seq(),
            1_000_000,
            20_000_000,
            65_000,
            base_usdc,
            0,
            &erc20_calldata(ERC20_TRANSFER_SELECTOR, cold, 25_000_000),
        );
        let (raw_signed, tx_hash, verified) = signer
            .sign_evm_eip1559(&valid_erc20, SweepPurpose::ColdVaultSweep)
            .expect("valid pinned ERC-20 transfer must sign");
        assert_eq!(raw_signed[0], 0x02);
        assert_ne!(tx_hash, [0_u8; 32]);
        assert!(verified.is_erc20_transfer);
        assert_eq!(verified.recipient, cold);

        // 2. Hard-refuse ERC-20 approve() (0x095ea7b3) even with Cold Vault as spender!
        let approve_tx = encode_unsigned_eip1559_tx(
            8453,
            next_seq(),
            1_000_000,
            20_000_000,
            65_000,
            base_usdc,
            0,
            &erc20_calldata([0x09, 0x5e, 0xa7, 0xb3], cold, u128::MAX),
        );
        assert!(matches!(
            signer.sign_evm_eip1559(&approve_tx, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // 3. Hard-refuse attacker destination, rogue contract, dirty ABI, insufficient ERC-20 gas,
        //    oversized payload (> 2 KiB), and validator fee-burn max_fee_per_gas!
        let attacker_erc20 = encode_unsigned_eip1559_tx(
            8453,
            next_seq(),
            1_000_000,
            20_000_000,
            65_000,
            base_usdc,
            0,
            &erc20_calldata(ERC20_TRANSFER_SELECTOR, attacker, 25_000_000),
        );
        assert!(matches!(
            signer.sign_evm_eip1559(&attacker_erc20, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        let rogue_contract = encode_unsigned_eip1559_tx(
            8453,
            next_seq(),
            1_000_000,
            20_000_000,
            65_000,
            attacker,
            0,
            &erc20_calldata(ERC20_TRANSFER_SELECTOR, cold, 25_000_000),
        );
        assert!(matches!(
            signer.sign_evm_eip1559(&rogue_contract, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        let mut dirty_data = erc20_calldata(ERC20_TRANSFER_SELECTOR, cold, 10_000_000);
        dirty_data[4] = 0x01;
        let dirty_tx = encode_unsigned_eip1559_tx(
            8453,
            next_seq(),
            1_000_000,
            20_000_000,
            65_000,
            base_usdc,
            0,
            &dirty_data,
        );
        assert!(matches!(
            signer.sign_evm_eip1559(&dirty_tx, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // Insufficient intrinsic gas for ERC-20 (21_000 < 25_000) rejected!
        let low_gas_erc20 = encode_unsigned_eip1559_tx(
            8453,
            next_seq(),
            1_000_000,
            20_000_000,
            21_000,
            base_usdc,
            0,
            &erc20_calldata(ERC20_TRANSFER_SELECTOR, cold, 25_000_000),
        );
        assert!(matches!(
            signer.sign_evm_eip1559(&low_gas_erc20, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // Validator fee-burn max_fee_per_gas (1000 gwei on Base > 50 gwei cap) rejected!
        let fee_burn_tx = encode_unsigned_eip1559_tx(
            8453,
            next_seq(),
            1_000_000_000_000,
            1_000_000_000_000,
            65_000,
            base_usdc,
            0,
            &erc20_calldata(ERC20_TRANSFER_SELECTOR, cold, 25_000_000),
        );
        assert!(matches!(
            signer.sign_evm_eip1559(&fee_burn_tx, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // Oversized raw EVM payload (> 2 KiB) rejected before RLP tree construction!
        let giant_raw = vec![0x02_u8; MAX_UNSIGNED_EVM_TX_BYTES + 1];
        assert!(matches!(
            signer.sign_evm_eip1559(&giant_raw, SweepPurpose::ColdVaultSweep),
            Err(SignerError::InvalidTransaction(_))
        ));

        // 4. Capped GasTopUp uses dedicated gas_tank key & enforces rolling 24h cumulative budget!
        let airlock_child_1 = derive_evm_child(AIRLOCK_EVM_XPUB, 1).unwrap();
        let valid_topup = encode_unsigned_eip1559_tx(
            8453,
            next_seq(),
            1_000_000,
            10_000_000,
            21_000,
            airlock_child_1,
            5_000_000_000_000_000, // 0.005 ETH == Base single-tx cap
            &[],
        );
        for _ in 0..10 {
            assert!(
                signer
                    .sign_evm_eip1559(
                        &valid_topup,
                        SweepPurpose::GasTopUp {
                            derivation_index: Some(1)
                        }
                    )
                    .is_ok()
            );
        }
        // 11th top-up in 24h window MUST fail with rolling budget violation (CWE-770)!
        assert!(matches!(
            signer.sign_evm_eip1559(
                &valid_topup,
                SweepPurpose::GasTopUp {
                    derivation_index: Some(1)
                }
            ),
            Err(SignerError::PolicyViolation(_))
        ));
    }

    #[test]
    fn tron_protobuf_verifier_signs_pinned_trc20_and_blocks_bypass_attempts() {
        let (signer, _, _, _) = build_test_signer();
        let cold = TronAddress::parse_base58(COLD_TRON).unwrap();
        let attacker = TronAddress::parse_base58(ATTACKER_TRON).unwrap();
        let usdt = TronAddress::parse_base58(TRON_USDT).unwrap();

        let tron_21 = |a: TronAddress| {
            let mut b = [0_u8; 21];
            b[0] = 0x41;
            b[1..21].copy_from_slice(a.as_bytes());
            b
        };

        let mut data = Vec::with_capacity(68);
        data.extend_from_slice(&ERC20_TRANSFER_SELECTOR);
        data.extend_from_slice(&[0_u8; 12]);
        data.extend_from_slice(cold.as_bytes());
        data.extend_from_slice(&[0_u8; 16]);
        data.extend_from_slice(&50_000_000_u128.to_be_bytes());

        let mut trig = Vec::new();
        encode_proto_bytes_field(1, &tron_21(attacker), &mut trig);
        encode_proto_bytes_field(2, &tron_21(usdt), &mut trig);
        encode_proto_bytes_field(4, &data, &mut trig);
        let raw = build_tron_raw(
            31,
            "type.googleapis.com/protocol.TriggerSmartContract",
            &trig,
        );
        let tx_id: [u8; 32] = Sha256::digest(&raw).into();

        let (sig, verified) = signer
            .sign_tron_raw(&raw, Some(&tx_id), SweepPurpose::ColdVaultSweep)
            .expect("pinned TRC-20 transfer must sign");
        assert_eq!(sig.len(), 65);
        assert!(verified.is_trc20_transfer);
        assert_eq!(verified.recipient, cold);

        // Native TRON amount > i64::MAX must be rejected.
        let mut bad_xfer = Vec::new();
        encode_proto_bytes_field(1, &tron_21(attacker), &mut bad_xfer);
        encode_proto_bytes_field(2, &tron_21(cold), &mut bad_xfer);
        encode_proto_varint_field(3, (i64::MAX as u64) + 1, &mut bad_xfer);
        let bad_xfer_raw = build_tron_raw(
            1,
            "type.googleapis.com/protocol.TransferContract",
            &bad_xfer,
        );
        assert!(matches!(
            signer.sign_tron_raw(&bad_xfer_raw, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // Attacker recipient inside protobuf is hard-refused.
        let mut evil_data = data;
        evil_data[16..36].copy_from_slice(attacker.as_bytes());
        let mut evil_trig = Vec::new();
        encode_proto_bytes_field(1, &tron_21(attacker), &mut evil_trig);
        encode_proto_bytes_field(2, &tron_21(usdt), &mut evil_trig);
        encode_proto_bytes_field(4, &evil_data, &mut evil_trig);
        let evil_raw = build_tron_raw(
            31,
            "type.googleapis.com/protocol.TriggerSmartContract",
            &evil_trig,
        );
        assert!(matches!(
            signer.sign_tron_raw(&evil_raw, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // Mismatched expected_tx_id (blind-hash swap) is hard-refused.
        assert!(matches!(
            signer.sign_tron_raw(&raw, Some(&[0xaa_u8; 32]), SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ton_v4r2_verifier_allows_destroy_sweep_and_blocks_evil_dest_and_bad_jetton() {
        let (signer, cold_ton, pinned_jetton_wallet, _) = build_test_signer();
        let mut pk = [0_u8; 32];
        hex::decode_to_slice(TON_MASTER_PK_HEX, &mut pk).unwrap();
        let (sub_id, child_addr) =
            derive_ton_v4r2_invoice_subwallet(&pk, 0, TON_V4R2_DEFAULT_SUBWALLET_ID, 3).unwrap();

        // 1. Native TON mode-160 destroy-sweep to Cold Vault succeeds!
        let sweep_req = TonUnsignedTransfer {
            subwallet_id: sub_id,
            valid_until: 1_900_000_000,
            seqno: 0,
            destination: cold_ton.to_non_bounceable_uq(),
            amount_nanotons: 0,
            send_mode: 160,
            is_jetton_transfer: false,
            jetton_amount: None,
            jetton_recipient: None,
            response_destination: None,
            purpose: SweepPurpose::ColdVaultSweep,
        };
        let ton_env = signer
            .sign_ton_v4r2(&sweep_req)
            .expect("mode-160 cold sweep must sign");
        assert_eq!(
            ton_env.verified_recipient_uq,
            cold_ton.to_non_bounceable_uq()
        );
        assert_eq!(ton_env.send_mode, 160);
        // Cross-verified bit-for-bit against official `@ton/core` `storeMessageRelaxed(internal(...))` + Wallet v4R2!
        assert_eq!(
            ton_env.signing_digest_hex,
            "013880097bef5dedc2cc5097efcd35e3406a4141f875494ec798c17d86c50cae",
            "TON mode-160 ColdVaultSweep digest must match official @ton/core TL-B cell hash"
        );

        // 1b. Native mode-3 transfer (0.065 TON) cross-verified against official `@ton/core` vector!
        let mode3_sweep = TonUnsignedTransfer {
            subwallet_id: TON_V4R2_DEFAULT_SUBWALLET_ID,
            valid_until: 1_900_000_000,
            seqno: 12,
            destination: cold_ton.to_non_bounceable_uq(),
            amount_nanotons: 65_000_000,
            send_mode: 3,
            is_jetton_transfer: false,
            jetton_amount: None,
            jetton_recipient: None,
            response_destination: None,
            purpose: SweepPurpose::ColdVaultSweep,
        };
        let mode3_env = signer.sign_ton_v4r2(&mode3_sweep).unwrap();
        assert_eq!(
            mode3_env.signing_digest_hex,
            "79c32b91b6b4755ba29094b417202665c63a596245e0b9f52c10632f4015c99d",
            "TON mode-3 native transfer digest must match official @ton/core TL-B cell hash"
        );

        // 2. Jetton transfer with missing response_destination or carry-all mode 160 is refused!
        let bad_jetton = TonUnsignedTransfer {
            subwallet_id: sub_id,
            valid_until: 1_900_000_000,
            seqno: 1,
            destination: pinned_jetton_wallet.to_non_bounceable_uq(),
            amount_nanotons: 65_000_000,
            send_mode: 160,
            is_jetton_transfer: true,
            jetton_amount: Some(50_000_000),
            jetton_recipient: Some(cold_ton.to_non_bounceable_uq()),
            response_destination: None,
            purpose: SweepPurpose::ColdVaultSweep,
        };
        assert!(matches!(
            signer.sign_ton_v4r2(&bad_jetton),
            Err(SignerError::PolicyViolation(_))
        ));

        // 3. Valid Jetton transfer with mode=3, pinned Jetton wallet, positive jetton_amount,
        //    and pinned response_destination succeeds, matches the independently verified TL-B
        //    cell representation hash, and commits jetton_amount into the signing digest!
        let valid_jetton = TonUnsignedTransfer {
            send_mode: 3,
            response_destination: Some(cold_ton.to_non_bounceable_uq()),
            ..bad_jetton
        };
        let jetton_env = signer.sign_ton_v4r2(&valid_jetton).unwrap();
        assert_eq!(
            jetton_env.verified_recipient_uq,
            cold_ton.to_non_bounceable_uq()
        );
        // Independently verified bit-for-bit via pure-Python TON TVM TL-B cell representation
        // hasher (`SHA-256(d1 || d2 || bits || ref_depth || ref_hash)`), cross-checked against
        // both `@ton/core` native vectors above (`01388009...` and `79c32b91...`):
        // - TEP-74 body cell (depth=0): `8c90961a40a8ff1eb58e4a50b5a6f2d0c4351220c42cfe436c3b21aa13fe0624`
        // - MessageRelaxed cell (depth=1): `51f896a6475909a846262a40c724876b47699046ac67c87fef8adac68caa2d71`
        // - Wallet v4R2 signing body (depth=2): `e968337f7b14e97ae8c145b3bebb3ca4927a69df5479f6724f12768766143dd9`
        assert_eq!(
            jetton_env.signing_digest_hex,
            "e968337f7b14e97ae8c145b3bebb3ca4927a69df5479f6724f12768766143dd9",
            "TON TEP-74 Jetton transfer digest must match independently verified TL-B cell hash"
        );
        let valid_jetton_diff_amt = TonUnsignedTransfer {
            jetton_amount: Some(50_000_001),
            ..valid_jetton
        };
        let jetton_env_diff = signer.sign_ton_v4r2(&valid_jetton_diff_amt).unwrap();
        assert_ne!(
            jetton_env.signing_digest_hex, jetton_env_diff.signing_digest_hex,
            "Jetton signing digest must commit to non-zero jetton_amount"
        );

        // 4. Capped 0.065 TON GasTopUp to derived Airlock child #3 succeeds!
        let topup_req = TonUnsignedTransfer {
            subwallet_id: TON_V4R2_DEFAULT_SUBWALLET_ID,
            valid_until: 1_900_000_000,
            seqno: 12,
            destination: child_addr.to_non_bounceable_uq(),
            amount_nanotons: 65_000_000,
            send_mode: 3,
            is_jetton_transfer: false,
            jetton_amount: None,
            jetton_recipient: None,
            response_destination: None,
            purpose: SweepPurpose::GasTopUp {
                derivation_index: Some(3),
            },
        };
        assert!(signer.sign_ton_v4r2(&topup_req).is_ok());

        // 5. Attacker destination is hard-refused!
        let evil_ton = TonAddress::new(0, [0x99_u8; 32]);
        let mut evil_req = sweep_req;
        evil_req.destination = evil_ton.to_non_bounceable_uq();
        assert!(matches!(
            signer.sign_ton_v4r2(&evil_req),
            Err(SignerError::PolicyViolation(_))
        ));
    }

    #[test]
    fn rolling_gas_topup_budget_expires_entries_individually_across_24h_boundary() {
        let (signer, _, _, _) = build_test_signer();
        let per_tx = max_gas_topup_atomic(Chain::Base);
        let t0: u64 = 1_800_000_000;

        // Hour 0: 1 top-up.
        assert!(
            signer
                .reserve_gas_topup_budget_at(Chain::Base, per_tx, t0)
                .is_ok()
        );
        // Hour 23: 9 more top-ups fill the exact 10x daily cap; an 11th is rejected.
        let t23 = t0 + 23 * 3_600;
        for _ in 0..9 {
            assert!(
                signer
                    .reserve_gas_topup_budget_at(Chain::Base, per_tx, t23)
                    .is_ok()
            );
        }
        assert!(matches!(
            signer.reserve_gas_topup_budget_at(Chain::Base, per_tx, t23),
            Err(SignerError::PolicyViolation(_))
        ));

        // Hour 24 + 1s: ONLY the Hour-0 reservation expires! The 9 Hour-23 reservations remain
        // charged, so exactly 1 new top-up fits and a 2nd is hard-refused (blocks 2x boundary bypass).
        let t24 = t0 + GAS_WINDOW_SECS + 1;
        assert!(
            signer
                .reserve_gas_topup_budget_at(Chain::Base, per_tx, t24)
                .is_ok()
        );
        assert!(matches!(
            signer.reserve_gas_topup_budget_at(Chain::Base, per_tx, t24),
            Err(SignerError::PolicyViolation(_))
        ));
    }

    #[test]
    fn gas_topup_budget_persists_across_signer_restart() {
        let ledger_path = std::env::temp_dir().join(format!(
            "cryptopay-signer-ledger-test-{}.json",
            current_unix_secs().unwrap()
        ));
        let _ = std::fs::remove_file(&ledger_path);
        let (base_signer, _, _, _) = build_test_signer();
        let policy = base_signer.policy().clone();
        let keys = SignerKeyMaterial {
            airlock_secp256k1_key: Some([0x11_u8; 32]),
            gas_tank_secp256k1_key: Some([0x22_u8; 32]),
            airlock_ton_ed25519_seed: Some([0x33_u8; 32]),
            gas_tank_ton_ed25519_seed: Some([0x44_u8; 32]),
        };
        let per_tx = max_gas_topup_atomic(Chain::Base);

        // Session 1: fill the entire 10x daily cap and persist atomically to disk.
        {
            let s1 = DestinationPinnedSigner::new_with_ledger(
                policy.clone(),
                keys,
                Some(ledger_path.clone()),
            )
            .unwrap();
            for _ in 0..10 {
                assert!(s1.reserve_gas_topup_budget(Chain::Base, per_tx).is_ok());
            }
        }

        // Session 2 (simulated daemon restart): restores all 10 unexpired reservations & rejects #11!
        let keys2 = SignerKeyMaterial {
            airlock_secp256k1_key: Some([0x11_u8; 32]),
            gas_tank_secp256k1_key: Some([0x22_u8; 32]),
            airlock_ton_ed25519_seed: Some([0x33_u8; 32]),
            gas_tank_ton_ed25519_seed: Some([0x44_u8; 32]),
        };
        let s2 = DestinationPinnedSigner::new_with_ledger(policy, keys2, Some(ledger_path.clone()))
            .unwrap();
        assert!(matches!(
            s2.reserve_gas_topup_budget(Chain::Base, per_tx),
            Err(SignerError::PolicyViolation(_))
        ));
        let _ = std::fs::remove_file(&ledger_path);
    }

    #[test]
    fn ton_jetton_rejects_unpinned_destination_zero_or_missing_amount_and_omitted_manifest_allowlist()
     {
        let (signer, cold_ton, pinned_jetton_wallet, _) = build_test_signer();
        let attacker_ton = TonAddress::new(0, [0x99_u8; 32]);
        let base_jetton = TonUnsignedTransfer {
            subwallet_id: TON_V4R2_DEFAULT_SUBWALLET_ID,
            valid_until: 1_900_000_000,
            seqno: 7,
            destination: pinned_jetton_wallet.to_non_bounceable_uq(),
            amount_nanotons: 65_000_000,
            send_mode: 3,
            is_jetton_transfer: true,
            jetton_amount: Some(25_000_000),
            jetton_recipient: Some(cold_ton.to_non_bounceable_uq()),
            response_destination: Some(cold_ton.to_non_bounceable_uq()),
            purpose: SweepPurpose::ColdVaultSweep,
        };

        // 1. Unpinned attacker destination on Jetton transfer MUST be rejected.
        let evil_dest = TonUnsignedTransfer {
            destination: attacker_ton.to_non_bounceable_uq(),
            ..base_jetton.clone()
        };
        assert!(matches!(
            signer.sign_ton_v4r2(&evil_dest),
            Err(SignerError::PolicyViolation(_))
        ));

        // 2. Unpinned [active] address (not in ton_jetton_wallets) MUST be rejected.
        let cold_as_jetton_wallet = TonUnsignedTransfer {
            destination: cold_ton.to_non_bounceable_uq(),
            ..base_jetton.clone()
        };
        assert!(matches!(
            signer.sign_ton_v4r2(&cold_as_jetton_wallet),
            Err(SignerError::PolicyViolation(_))
        ));

        // 3. Missing jetton_amount (None) MUST be rejected.
        let none_amount = TonUnsignedTransfer {
            jetton_amount: None,
            ..base_jetton.clone()
        };
        assert!(matches!(
            signer.sign_ton_v4r2(&none_amount),
            Err(SignerError::PolicyViolation(_))
        ));

        // 4. Zero jetton_amount (Some(0)) MUST be rejected.
        let zero_amount = TonUnsignedTransfer {
            jetton_amount: Some(0),
            ..base_jetton.clone()
        };
        assert!(matches!(
            signer.sign_ton_v4r2(&zero_amount),
            Err(SignerError::PolicyViolation(_))
        ));

        // 5. Jetton amount overflowing TON VarUInteger 16 (2^120) MUST be rejected.
        let overflow_amount = TonUnsignedTransfer {
            jetton_amount: Some(1_u128 << 120),
            ..base_jetton.clone()
        };
        assert!(matches!(
            signer.sign_ton_v4r2(&overflow_amount),
            Err(SignerError::PolicyViolation(_))
        ));

        // 6. Legacy wallets.toml without ton_jetton_wallets parses cleanly and fails closed on Jetton sweeps.
        let root_key = Ed25519SigningKey::from_bytes(&[0x43_u8; 32]);
        let root_pk = root_key.verifying_key().to_bytes();
        let legacy_toml = format!(
            "version = 2\nmerchant_id = \"legacy\"\n[active]\nton_addresses = [\"{}\"]\n",
            cold_ton.to_non_bounceable_uq()
        );
        let sig = sign_wallet_manifest(&root_key, legacy_toml.as_bytes());
        let legacy_policy =
            VerifiedColdVaultPolicy::load_verified(&root_pk, legacy_toml.as_bytes(), &sig)
                .expect("wallets.toml without ton_jetton_wallets must still parse");
        assert_eq!(legacy_policy.ton_jetton_wallets(), []);
        let legacy_signer = DestinationPinnedSigner::new(
            legacy_policy,
            SignerKeyMaterial {
                airlock_secp256k1_key: None,
                gas_tank_secp256k1_key: None,
                airlock_ton_ed25519_seed: Some([0x29_u8; 32]),
                gas_tank_ton_ed25519_seed: None,
            },
        )
        .unwrap();
        assert!(matches!(
            legacy_signer.sign_ton_v4r2(&base_jetton),
            Err(SignerError::PolicyViolation(_))
        ));

        // 7. JSON payload omitting jetton_amount deserializes cleanly (#[serde(default)]) and fails closed for Jetton.
        let json_missing_amt = serde_json::json!({
            "subwallet_id": TON_V4R2_DEFAULT_SUBWALLET_ID,
            "valid_until": 1_900_000_000_u32,
            "seqno": 7_u32,
            "destination": pinned_jetton_wallet.to_non_bounceable_uq(),
            "amount_nanotons": 65_000_000_u64,
            "send_mode": 3_u8,
            "is_jetton_transfer": true,
            "jetton_recipient": cold_ton.to_non_bounceable_uq(),
            "response_destination": cold_ton.to_non_bounceable_uq(),
            "purpose": { "kind": "cold_vault_sweep" },
        });
        let parsed: TonUnsignedTransfer = serde_json::from_value(json_missing_amt).unwrap();
        assert_eq!(parsed.jetton_amount, None);
        assert!(matches!(
            signer.sign_ton_v4r2(&parsed),
            Err(SignerError::PolicyViolation(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tron_protobuf_rejects_fee_limit_abuse_auths_scripts_and_missing_type_url() {
        let (signer, _, _, _) = build_test_signer();
        let cold = TronAddress::parse_base58(COLD_TRON).unwrap();
        let attacker = TronAddress::parse_base58(ATTACKER_TRON).unwrap();
        let usdt = TronAddress::parse_base58(TRON_USDT).unwrap();

        let tron_21 = |a: TronAddress| {
            let mut b = [0_u8; 21];
            b[0] = 0x41;
            b[1..21].copy_from_slice(a.as_bytes());
            b
        };

        let mut data = Vec::with_capacity(68);
        data.extend_from_slice(&ERC20_TRANSFER_SELECTOR);
        data.extend_from_slice(&[0_u8; 12]);
        data.extend_from_slice(cold.as_bytes());
        data.extend_from_slice(&[0_u8; 16]);
        data.extend_from_slice(&50_000_000_u128.to_be_bytes());

        let mut trig = Vec::new();
        encode_proto_bytes_field(1, &tron_21(attacker), &mut trig);
        encode_proto_bytes_field(2, &tron_21(usdt), &mut trig);
        encode_proto_bytes_field(4, &data, &mut trig);

        // 1. TriggerSmartContract with fee_limit = 15_000 TRX (15_000_000_000 sun) is REJECTED (CWE-1284).
        let huge_fee = build_tron_raw_opts(
            31,
            Some("type.googleapis.com/protocol.TriggerSmartContract"),
            &trig,
            Some(15_000_000_000),
        );
        assert!(matches!(
            signer.sign_tron_raw(&huge_fee, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // 2. TriggerSmartContract with fee_limit = 150 TRX + 1 sun is REJECTED; exact 150 TRX succeeds.
        let over_cap = build_tron_raw_opts(
            31,
            Some("type.googleapis.com/protocol.TriggerSmartContract"),
            &trig,
            Some(MAX_TRON_TRC20_FEE_LIMIT_SUN + 1),
        );
        assert!(matches!(
            signer.sign_tron_raw(&over_cap, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));
        let exact_cap = build_tron_raw_opts(
            31,
            Some("type.googleapis.com/protocol.TriggerSmartContract"),
            &trig,
            Some(MAX_TRON_TRC20_FEE_LIMIT_SUN),
        );
        assert!(
            signer
                .sign_tron_raw(&exact_cap, None, SweepPurpose::ColdVaultSweep)
                .is_ok()
        );

        // 3. TriggerSmartContract with fee_limit = 0 (omitted OR explicit 0) is REJECTED.
        let omitted_fee = build_tron_raw_opts(
            31,
            Some("type.googleapis.com/protocol.TriggerSmartContract"),
            &trig,
            None,
        );
        assert!(matches!(
            signer.sign_tron_raw(&omitted_fee, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));
        let explicit_zero_fee = build_tron_raw_opts(
            31,
            Some("type.googleapis.com/protocol.TriggerSmartContract"),
            &trig,
            Some(0),
        );
        assert!(matches!(
            signer.sign_tron_raw(&explicit_zero_fee, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // 4. TransferContract with non-zero fee_limit is REJECTED; fee_limit = 0 succeeds.
        let mut xfer = Vec::new();
        encode_proto_bytes_field(1, &tron_21(attacker), &mut xfer);
        encode_proto_bytes_field(2, &tron_21(cold), &mut xfer);
        encode_proto_varint_field(3, 1_000_000, &mut xfer);
        let xfer_with_fee = build_tron_raw_opts(
            1,
            Some("type.googleapis.com/protocol.TransferContract"),
            &xfer,
            Some(1_000_000),
        );
        assert!(matches!(
            signer.sign_tron_raw(&xfer_with_fee, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));
        let xfer_zero_fee = build_tron_raw_opts(
            1,
            Some("type.googleapis.com/protocol.TransferContract"),
            &xfer,
            None,
        );
        assert!(
            signer
                .sign_tron_raw(&xfer_zero_fee, None, SweepPurpose::ColdVaultSweep)
                .is_ok()
        );

        // 5. Transaction.raw with field 9 (`auths`) is REJECTED.
        let mut with_auths = exact_cap.clone();
        encode_proto_bytes_field(9, b"evil-auth", &mut with_auths);
        assert!(matches!(
            signer.sign_tron_raw(&with_auths, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // 6. Transaction.raw with field 12 (`scripts`) is REJECTED.
        let mut with_scripts = exact_cap;
        encode_proto_bytes_field(12, b"evil-script", &mut with_scripts);
        assert!(matches!(
            signer.sign_tron_raw(&with_scripts, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // 7. Omitted Any.type_url (None) is REJECTED on both TransferContract and TriggerSmartContract.
        let missing_url_trig = build_tron_raw_opts(31, None, &trig, Some(50_000_000));
        assert!(matches!(
            signer.sign_tron_raw(&missing_url_trig, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));
        let missing_url_xfer = build_tron_raw_opts(1, None, &xfer, None);
        assert!(matches!(
            signer.sign_tron_raw(&missing_url_xfer, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));

        // 8. Forged prefix Any.type_url (even with matching suffix) is REJECTED.
        let forged_url_trig = build_tron_raw_opts(
            31,
            Some("evil.attacker/protocol.TriggerSmartContract"),
            &trig,
            Some(50_000_000),
        );
        assert!(matches!(
            signer.sign_tron_raw(&forged_url_trig, None, SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[allow(clippy::too_many_lines)]
    async fn gas_topup_64_task_concurrency_stress_enforces_daily_cap_and_persists_intact_ledger() {
        let unique_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ledger_path = std::env::temp_dir().join(format!(
            "cryptopay-signer-stress64-{}-{unique_nanos}.json",
            std::process::id(),
        ));
        let _ = std::fs::remove_file(&ledger_path);

        let (base_signer, _, _, _) = build_test_signer();
        let policy = base_signer.policy().clone();
        let make_keys = || SignerKeyMaterial {
            airlock_secp256k1_key: Some([0x19_u8; 32]),
            gas_tank_secp256k1_key: Some([0x21_u8; 32]),
            airlock_ton_ed25519_seed: Some([0x29_u8; 32]),
            gas_tank_ton_ed25519_seed: Some([0x31_u8; 32]),
        };

        let signer = Arc::new(
            DestinationPinnedSigner::new_with_ledger(
                policy.clone(),
                make_keys(),
                Some(ledger_path.clone()),
            )
            .unwrap(),
        );

        let airlock_child_1 = derive_evm_child(AIRLOCK_EVM_XPUB, 1).unwrap();
        let per_tx = max_gas_topup_atomic(Chain::Base);
        let daily_cap = max_daily_gas_topup_atomic(Chain::Base);
        assert_eq!(daily_cap, per_tx * 10);

        let total_tasks = 64_usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(total_tasks));
        let mut handles = Vec::with_capacity(total_tasks);

        for idx in 0..total_tasks {
            let s = Arc::clone(&signer);
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                let unsigned = encode_unsigned_eip1559_tx(
                    8453,
                    idx as u64,
                    1_000_000,
                    10_000_000,
                    21_000,
                    airlock_child_1,
                    per_tx,
                    &[],
                );
                b.wait().await;
                s.sign_evm_eip1559(
                    &unsigned,
                    SweepPurpose::GasTopUp {
                        derivation_index: Some(1),
                    },
                )
            }));
        }

        let mut approved = 0_usize;
        let mut policy_rejected = 0_usize;
        let mut total_approved_wei = 0_u128;

        for handle in handles {
            match handle.await.expect("stress task must not panic") {
                Ok((_, _, verified)) => {
                    approved += 1;
                    total_approved_wei += verified.value;
                }
                Err(SignerError::PolicyViolation(_)) => {
                    policy_rejected += 1;
                }
                Err(other) => {
                    panic!("unexpected non-policy error under concurrency stress: {other}");
                }
            }
        }

        assert_eq!(
            approved, 10,
            "exactly 10 GasTopUp requests must succeed for 10x rolling 24h ceiling"
        );
        assert_eq!(
            policy_rejected,
            total_tasks - 10,
            "all 54 excess concurrent GasTopUp requests must be cleanly rejected with PolicyViolation"
        );
        assert_eq!(total_approved_wei, daily_cap);

        // Verify persisted JSON ledger on disk has exact count & sum.
        let raw_json = std::fs::read(&ledger_path).expect("ledger file must exist on disk");
        let persisted: PersistedGasLedger =
            serde_json::from_slice(&raw_json).expect("persisted JSON ledger must be valid JSON");
        let base_entries = persisted
            .entries
            .get("base")
            .expect("persisted ledger must contain base chain entries");
        assert_eq!(base_entries.len(), 10);
        let persisted_sum: u128 = base_entries.iter().map(|e| e.amount_atomic).sum();
        assert_eq!(persisted_sum, daily_cap);

        // Reload into a fresh signer instance (simulating daemon restart) and verify exact state & enforcement.
        let reloaded = DestinationPinnedSigner::new_with_ledger(
            policy,
            make_keys(),
            Some(ledger_path.clone()),
        )
        .expect("reloading persisted gas ledger must succeed");
        {
            let guard = reloaded.gas_budget.lock().unwrap();
            let budget = guard
                .get(&Chain::Base)
                .expect("reloaded budget must contain Chain::Base");
            assert_eq!(budget.entries.len(), 10);
            assert_eq!(budget.active_spent, daily_cap);
        }
        let extra_1_wei = encode_unsigned_eip1559_tx(
            8453,
            999,
            1_000_000,
            10_000_000,
            21_000,
            airlock_child_1,
            1,
            &[],
        );
        assert!(matches!(
            reloaded.sign_evm_eip1559(
                &extra_1_wei,
                SweepPurpose::GasTopUp {
                    derivation_index: Some(1),
                },
            ),
            Err(SignerError::PolicyViolation(_))
        ));

        let _ = std::fs::remove_file(&ledger_path);
        let _ = std::fs::remove_file(ledger_path.with_extension("json.tmp"));
    }
}

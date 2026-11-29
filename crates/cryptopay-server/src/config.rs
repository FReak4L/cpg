use std::path::Path;

use cryptopay_crypto::{
    SplitMasterKek, derive_evm_child, derive_tron_child, is_valid_x25519_pubkey,
    reject_secret_material, verify_wallet_manifest,
};
use cryptopay_risk::{DEFAULT_ALTCHA_MAX_NUMBER, GOPLUS_DEFAULT_BASE_URL, KytScreeningPolicy};
use cryptopay_types::{
    CanonicalAddress, Chain, EvmAddress, TonAddress, TronAddress, is_official_token_contract,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::ServerError;

/// Raw TOML schema for offline-signed `wallets.toml` (supports `version = 1` & `version = 2` Airlock HD).
#[derive(Debug, Clone, Deserialize)]
struct RawWalletManifest {
    version: u32,
    merchant_id: String,
    metadata_x25519_pubkey_hex: String,
    active: RawWalletSet,
    #[serde(default)]
    airlock: RawWalletSet,
    #[serde(default)]
    retired_watch_only: RawWalletSet,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawWalletSet {
    #[serde(default)]
    evm_addresses: Vec<String>,
    #[serde(default)]
    tron_addresses: Vec<String>,
    #[serde(default)]
    ton_addresses: Vec<String>,
    evm_xpub: Option<String>,
    tron_xpub: Option<String>,
}

/// Verified, immutable in-memory wallet pool loaded strictly from `wallets.toml` + `wallets.toml.sig`
/// verified against the pinned Merchant Root Ed25519 public key (stored in `ArcSwap<WalletRegistry>`).
///
/// In v5.4 (`version = 2`), untrusted customer deposits land strictly on `[airlock]` (per-invoice
/// watch-only HD child derived from `airlock_*_xpub` or isolated `airlock_*` pool), NEVER touching
/// the clean `[active]` Cold Vault until screened and swept offline!
#[derive(Debug, Clone)]
pub struct WalletRegistry {
    pub version: u32,
    pub merchant_id: String,
    pub metadata_x25519_pubkey_hex: String,
    pub active_evm: Vec<EvmAddress>,
    pub active_tron: Vec<TronAddress>,
    pub active_ton: Vec<TonAddress>,
    pub active_evm_xpub: Option<String>,
    pub active_tron_xpub: Option<String>,
    pub airlock_evm: Vec<EvmAddress>,
    pub airlock_tron: Vec<TronAddress>,
    pub airlock_ton: Vec<TonAddress>,
    pub airlock_evm_xpub: Option<String>,
    pub airlock_tron_xpub: Option<String>,
    pub retired_evm: Vec<EvmAddress>,
    pub retired_tron: Vec<TronAddress>,
    pub retired_ton: Vec<TonAddress>,
}

impl WalletRegistry {
    /// Verifies Ed25519 signature over raw `manifest_bytes`, runs active `KeyGuard` private-key
    /// rejection, blocks burn/zero/token-contract addresses, enforces v2 Airlock-vs-ColdVault
    /// zero-overlap segregation, and parses canonical wallet sets.
    pub fn load_verified(
        root_ed25519_pubkey: &[u8; 32],
        manifest_bytes: &[u8],
        signature_bytes: &[u8; 64],
    ) -> Result<Self, ServerError> {
        verify_wallet_manifest(root_ed25519_pubkey, manifest_bytes, signature_bytes)?;
        let text = std::str::from_utf8(manifest_bytes)
            .map_err(|_| ServerError::BadRequest("wallets.toml must be valid UTF-8"))?;
        reject_secret_material(text)?;

        let raw: RawWalletManifest =
            toml::from_str(text).map_err(|_| ServerError::BadRequest("invalid wallets.toml syntax"))?;
        if !matches!(raw.version, 1 | 2) || raw.merchant_id.trim().is_empty() {
            return Err(ServerError::BadRequest("unsupported wallets.toml version or empty merchant_id"));
        }
        let mut meta_pub = [0_u8; 32];
        hex::decode_to_slice(raw.metadata_x25519_pubkey_hex.trim(), &mut meta_pub)
            .map_err(|_| ServerError::BadRequest("invalid metadata_x25519_pubkey_hex"))?;
        if !is_valid_x25519_pubkey(&meta_pub) {
            return Err(ServerError::BadRequest("non-contributory X25519 metadata pubkey rejected"));
        }

        let active_evm = parse_safe_evm_list(&raw.active.evm_addresses)?;
        let active_tron = parse_safe_tron_list(&raw.active.tron_addresses)?;
        let active_ton_list = parse_safe_ton_list(&raw.active.ton_addresses)?;
        let airlock_evm = parse_safe_evm_list(&raw.airlock.evm_addresses)?;
        let airlock_tron = parse_safe_tron_list(&raw.airlock.tron_addresses)?;
        let airlock_ton_list = parse_safe_ton_list(&raw.airlock.ton_addresses)?;
        let retired_evm = parse_safe_evm_list(&raw.retired_watch_only.evm_addresses)?;
        let retired_tron = parse_safe_tron_list(&raw.retired_watch_only.tron_addresses)?;
        let retired_ton_list = parse_safe_ton_list(&raw.retired_watch_only.ton_addresses)?;

        // Zero-Contamination Guard: An Airlock intake address/xpub MUST NEVER overlap a Clean Cold Vault!
        if airlock_evm.iter().any(|a| active_evm.contains(a))
            || airlock_tron.iter().any(|a| active_tron.contains(a))
            || airlock_ton_list.iter().any(|a| active_ton_list.contains(a))
            || (raw.airlock.evm_xpub.is_some() && raw.airlock.evm_xpub == raw.active.evm_xpub)
            || (raw.airlock.tron_xpub.is_some() && raw.airlock.tron_xpub == raw.active.tron_xpub)
        {
            return Err(ServerError::BadRequest(
                "airlock intake address or xpub overlaps clean cold vault active wallet",
            ));
        }

        for xpub in raw.active.evm_xpub.iter().chain(raw.airlock.evm_xpub.iter()) {
            let _ = derive_evm_child(xpub, 0)?;
        }
        for xpub in raw.active.tron_xpub.iter().chain(raw.airlock.tron_xpub.iter()) {
            let _ = derive_tron_child(xpub, 0)?;
        }

        Ok(Self {
            version: raw.version,
            merchant_id: raw.merchant_id,
            metadata_x25519_pubkey_hex: raw.metadata_x25519_pubkey_hex.trim().to_ascii_lowercase(),
            active_evm,
            active_tron,
            active_ton: active_ton_list,
            active_evm_xpub: raw.active.evm_xpub,
            active_tron_xpub: raw.active.tron_xpub,
            airlock_evm,
            airlock_tron,
            airlock_ton: airlock_ton_list,
            airlock_evm_xpub: raw.airlock.evm_xpub,
            airlock_tron_xpub: raw.airlock.tron_xpub,
            retired_evm,
            retired_tron,
            retired_ton: retired_ton_list,
        })
    }

    pub fn load_from_files(
        root_ed25519_pubkey: &[u8; 32],
        manifest_path: &Path,
        sig_path: &Path,
    ) -> Result<Self, ServerError> {
        let manifest_bytes = std::fs::read(manifest_path)
            .map_err(|_| ServerError::BadRequest("failed to read wallets.toml"))?;
        let sig_hex = std::fs::read_to_string(sig_path)
            .map_err(|_| ServerError::BadRequest("failed to read wallets.toml.sig"))?;
        let mut sig = [0_u8; 64];
        hex::decode_to_slice(sig_hex.trim(), &mut sig)
            .map_err(|_| ServerError::BadRequest("invalid wallets.toml.sig hex"))?;
        Self::load_verified(root_ed25519_pubkey, &manifest_bytes, &sig)
    }

    /// Returns the watch-only HD `xpub` used for isolated `hd_per_invoice` Airlock derivation on `chain`.
    pub fn airlock_hd_xpub(&self, chain: Chain) -> Option<&str> {
        if chain.is_evm() {
            self.airlock_evm_xpub.as_deref().or(self.active_evm_xpub.as_deref())
        } else if chain == Chain::Tron {
            self.airlock_tron_xpub.as_deref().or(self.active_tron_xpub.as_deref())
        } else {
            None
        }
    }

    /// Returns deposit pool candidates & mode (`"airlock_pool"` when `[airlock]` is configured,
    /// NEVER exposing clean `[active]` Cold Vault addresses when Airlock is active!).
    pub fn deposit_pool_for_chain(&self, chain: Chain) -> (Vec<CanonicalAddress>, &'static str) {
        if chain.is_evm() {
            if !self.airlock_evm.is_empty() {
                return (
                    self.airlock_evm.iter().copied().map(CanonicalAddress::Evm).collect(),
                    "airlock_pool",
                );
            }
            (self.active_evm.iter().copied().map(CanonicalAddress::Evm).collect(), "static_pool")
        } else if chain == Chain::Tron {
            if !self.airlock_tron.is_empty() {
                return (
                    self.airlock_tron.iter().copied().map(CanonicalAddress::Tron).collect(),
                    "airlock_pool",
                );
            }
            (self.active_tron.iter().copied().map(CanonicalAddress::Tron).collect(), "static_pool")
        } else if !self.airlock_ton.is_empty() {
            (
                self.airlock_ton.iter().copied().map(CanonicalAddress::Ton).collect(),
                "airlock_pool",
            )
        } else {
            (self.active_ton.iter().copied().map(CanonicalAddress::Ton).collect(), "static_pool")
        }
    }

    /// Returns `true` when `chain` has either an Airlock HD `xpub` OR at least one configured deposit address.
    pub fn supports_chain(&self, chain: Chain) -> bool {
        self.airlock_hd_xpub(chain).is_some() || !self.deposit_pool_for_chain(chain).0.is_empty()
    }

    /// Returns all active candidate addresses for `chain` (preferring Airlock pool if configured).
    pub fn active_addresses_for_chain(&self, chain: Chain) -> Vec<CanonicalAddress> {
        self.deposit_pool_for_chain(chain).0
    }
}

fn parse_safe_evm_list(list: &[String]) -> Result<Vec<EvmAddress>, ServerError> {
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        let a = EvmAddress::parse(s)?;
        if a.is_known_burn() || is_official_token_contract(s) {
            return Err(ServerError::BadRequest("burn or token contract EVM address forbidden"));
        }
        out.push(a);
    }
    Ok(out)
}

fn parse_safe_tron_list(list: &[String]) -> Result<Vec<TronAddress>, ServerError> {
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        let a = TronAddress::parse_base58(s)?;
        if a.is_zero() || is_official_token_contract(s) {
            return Err(ServerError::BadRequest("zero or token contract TRON address forbidden"));
        }
        out.push(a);
    }
    Ok(out)
}

fn parse_safe_ton_list(list: &[String]) -> Result<Vec<TonAddress>, ServerError> {
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        let a = TonAddress::parse(s)?;
        if a.is_zero() || is_official_token_contract(s) {
            return Err(ServerError::BadRequest("zero or token contract TON address forbidden"));
        }
        out.push(a);
    }
    Ok(out)
}

/// Core runtime keys held strictly in RAM (`Zeroizing` on drop, zero secrets logged).
pub struct RuntimeKeys {
    pub merchant_root_ed25519_pubkey: [u8; 32],
    pub bridge_ed25519_verifying_pubkey: [u8; 32],
    pub server_ed25519_seed: Zeroizing<[u8; 32]>,
    pub server_ed25519_pubkey: [u8; 32],
    pub split_kek: SplitMasterKek,
    pub public_base_url: String,
    pub webhook_target_url: Option<String>,
}

impl std::fmt::Debug for RuntimeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeKeys")
            .field("public_base_url", &self.public_base_url)
            .field("server_ed25519_pubkey", &hex::encode(self.server_ed25519_pubkey))
            .finish_non_exhaustive()
    }
}

/// v5.4 runtime security, anti-phishing, ALTCHA `PoW`, and Clean-Funds AML configuration.
pub struct RiskRuntimeConfig {
    /// Strict canonical `Host` header allowlist (empty disables `421` check for ephemeral loopback tests).
    pub allowed_hosts: Vec<String>,
    /// HMAC-SHA256 key for stateless self-hosted MIT `ALTCHA` `PoW` challenges (`Zeroizing`).
    pub pow_hmac_secret: Zeroizing<[u8; 32]>,
    /// Require single-use scope-bound `ALTCHA` `PoW` on `POST /v1/links/{id}/start` (production default: `true`).
    pub require_pow_on_links: bool,
    /// `ALTCHA` `PoW` difficulty upper bound (default `25_000` ≈ 50ms mobile browser).
    pub pow_difficulty: u32,
    /// Enable live zero-key on-chain Chainalysis/USDT/USDC/TRON/TON screening on deposits (default: `true`).
    pub enable_live_onchain_screening: bool,
    /// Free `GoPlus` base URL (`None` disables `GoPlus` in offline mock tests).
    pub goplus_base_url: Option<String>,
    /// Optional commercial KYT cost-control policy (default: disabled `$0/month`).
    pub kyt_policy: KytScreeningPolicy,
    /// Fail-safe `+40 Yellow` penalty when ALL live on-chain screening RPCs fail (default: `true`).
    pub fail_closed_on_screening_outage: bool,
    /// Pre-computed valid Argon2id PHC hash verified on unknown admin usernames (closes timing oracle!).
    pub dummy_argon2_phc: String,
}

impl std::fmt::Debug for RiskRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RiskRuntimeConfig")
            .field("allowed_hosts", &self.allowed_hosts)
            .field("require_pow_on_links", &self.require_pow_on_links)
            .field("pow_difficulty", &self.pow_difficulty)
            .field("enable_live_onchain_screening", &self.enable_live_onchain_screening)
            .field("kyt_policy", &self.kyt_policy)
            .finish_non_exhaustive()
    }
}

impl RiskRuntimeConfig {
    /// Production-hardened defaults: strict `PoW`, live on-chain screening, `GoPlus` enabled, `$0` KYT default.
    pub fn production_default(
        allowed_hosts: Vec<String>,
        pow_hmac_secret: Zeroizing<[u8; 32]>,
        dummy_argon2_phc: String,
    ) -> Self {
        Self {
            allowed_hosts,
            pow_hmac_secret,
            require_pow_on_links: true,
            pow_difficulty: DEFAULT_ALTCHA_MAX_NUMBER,
            enable_live_onchain_screening: true,
            goplus_base_url: Some(GOPLUS_DEFAULT_BASE_URL.to_owned()),
            kyt_policy: KytScreeningPolicy::default(),
            fail_closed_on_screening_outage: true,
            dummy_argon2_phc,
        }
    }
}

use std::path::Path;

use cryptopay_crypto::{
    SplitMasterKek, derive_evm_child, derive_tron_child, is_valid_x25519_pubkey,
    reject_secret_material, verify_wallet_manifest,
};
use cryptopay_types::{
    CanonicalAddress, Chain, EvmAddress, TonAddress, TronAddress, is_official_token_contract,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::ServerError;

/// Raw TOML schema for offline-signed `wallets.toml`.
#[derive(Debug, Clone, Deserialize)]
struct RawWalletManifest {
    version: u32,
    merchant_id: String,
    metadata_x25519_pubkey_hex: String,
    active: RawWalletSet,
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
#[derive(Debug, Clone)]
pub struct WalletRegistry {
    pub merchant_id: String,
    pub metadata_x25519_pubkey_hex: String,
    pub active_evm: Vec<EvmAddress>,
    pub active_tron: Vec<TronAddress>,
    pub active_ton: Vec<TonAddress>,
    pub active_evm_xpub: Option<String>,
    pub active_tron_xpub: Option<String>,
    pub retired_evm: Vec<EvmAddress>,
    pub retired_tron: Vec<TronAddress>,
    pub retired_ton: Vec<TonAddress>,
}

impl WalletRegistry {
    /// Verifies Ed25519 signature over raw `manifest_bytes`, runs active `KeyGuard` private-key
    /// rejection, blocks burn/zero/token-contract addresses, and parses canonical wallet sets.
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
        if raw.version != 1 || raw.merchant_id.trim().is_empty() {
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
        let retired_evm = parse_safe_evm_list(&raw.retired_watch_only.evm_addresses)?;
        let retired_tron = parse_safe_tron_list(&raw.retired_watch_only.tron_addresses)?;
        let retired_ton_list = parse_safe_ton_list(&raw.retired_watch_only.ton_addresses)?;

        if let Some(xpub) = &raw.active.evm_xpub {
            let _ = derive_evm_child(xpub, 0)?;
        }
        if let Some(xpub) = &raw.active.tron_xpub {
            let _ = derive_tron_child(xpub, 0)?;
        }

        Ok(Self {
            merchant_id: raw.merchant_id,
            metadata_x25519_pubkey_hex: raw.metadata_x25519_pubkey_hex.trim().to_ascii_lowercase(),
            active_evm,
            active_tron,
            active_ton: active_ton_list,
            active_evm_xpub: raw.active.evm_xpub,
            active_tron_xpub: raw.active.tron_xpub,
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

    /// Returns all active candidate cold addresses for `chain` (ordered for slot overflow failover).
    pub fn active_addresses_for_chain(&self, chain: Chain) -> Vec<CanonicalAddress> {
        if chain.is_evm() {
            self.active_evm.iter().copied().map(CanonicalAddress::Evm).collect()
        } else if chain == Chain::Tron {
            self.active_tron.iter().copied().map(CanonicalAddress::Tron).collect()
        } else {
            self.active_ton.iter().copied().map(CanonicalAddress::Ton).collect()
        }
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

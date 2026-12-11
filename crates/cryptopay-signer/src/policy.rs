use cryptopay_crypto::{
    TON_V4R2_DEFAULT_SUBWALLET_ID, derive_evm_child, derive_ton_v4r2_invoice_subwallet,
    derive_tron_child, reject_secret_material, verify_wallet_manifest,
};
use cryptopay_types::asset::ALLOWED_RAILS;
use cryptopay_types::{Chain, EvmAddress, TonAddress, TronAddress};
use serde::{Deserialize, Serialize};

use crate::error::SignerError;

/// Maximum atomic native value permitted for an automated `GasTopUp` to a verified Airlock child.
/// Pure integer ceilings — prevents draining the Gas Tank even if the gateway host is compromised.
pub const fn max_gas_topup_atomic(chain: Chain) -> u128 {
    match chain {
        Chain::Ethereum => 20_000_000_000_000_000, // 0.02 ETH
        Chain::Arbitrum | Chain::Base => 5_000_000_000_000_000, // 0.005 ETH
        Chain::Bsc => 50_000_000_000_000_000,      // 0.05 BNB
        Chain::Polygon => 5_000_000_000_000_000_000, // 5 POL
        Chain::Tron => 30_000_000,                 // 30 TRX (sun)
        Chain::Ton => 250_000_000,                 // 0.25 TON (nanotons)
    }
}

/// Hard per-chain ceiling on EIP-1559 `max_fee_per_gas` (in wei) to block validator fee-burn
/// drain attacks (`CWE-1284`) even if the gateway host is compromised.
pub const fn max_evm_fee_per_gas_wei(chain: Chain) -> u128 {
    match chain {
        Chain::Ethereum => 500_000_000_000,              // 500 gwei
        Chain::Bsc | Chain::Polygon => 200_000_000_000,  // 200 gwei
        Chain::Arbitrum | Chain::Base => 50_000_000_000, // 50 gwei
        Chain::Tron | Chain::Ton => 0,
    }
}

/// Rolling 24-hour cumulative `GasTopUp` budget per chain (`10x` single-tx ceiling, `CWE-770`).
pub const fn max_daily_gas_topup_atomic(chain: Chain) -> u128 {
    max_gas_topup_atomic(chain).saturating_mul(10)
}

/// Explicitly declared purpose of a signing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SweepPurpose {
    /// Clean Airlock sweep strictly to a Cold Vault address pinned in `[active]` of `wallets.toml`.
    ColdVaultSweep,
    /// Capped native-gas funding strictly to a verified `[airlock]` child address.
    GasTopUp {
        /// Optional HD derivation index (EVM/TRON BIP-44 child index or TON `invoice_seq >= 1`).
        derivation_index: Option<u32>,
    },
}

#[derive(Debug, Clone, Deserialize)]
struct RawWalletManifest {
    version: u32,
    merchant_id: String,
    active: RawWalletSet,
    #[serde(default)]
    airlock: RawWalletSet,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawWalletSet {
    #[serde(default)]
    evm_addresses: Vec<String>,
    #[serde(default)]
    tron_addresses: Vec<String>,
    #[serde(default)]
    ton_addresses: Vec<String>,
    #[serde(default)]
    ton_jetton_wallets: Vec<String>,
    evm_xpub: Option<String>,
    tron_xpub: Option<String>,
    ton_master_pubkey_hex: Option<String>,
    ton_base_subwallet_id: Option<u32>,
}

/// Independently verified, immutable Cold Vault + Airlock destination policy loaded directly
/// from offline-signed `wallets.toml` + `wallets.toml.sig` against the pinned Merchant Root pubkey.
///
/// All fields are strictly private so library callers can NEVER mutate destination allowlists
/// after `load_verified` succeeds.
#[derive(Debug, Clone)]
pub struct VerifiedColdVaultPolicy {
    merchant_id: String,
    active_evm: Vec<EvmAddress>,
    active_tron: Vec<TronAddress>,
    active_ton: Vec<TonAddress>,
    airlock_evm: Vec<EvmAddress>,
    airlock_tron: Vec<TronAddress>,
    airlock_ton: Vec<TonAddress>,
    ton_jetton_wallets: Vec<TonAddress>,
    airlock_evm_xpub: Option<String>,
    airlock_tron_xpub: Option<String>,
    airlock_ton_pubkey: Option<[u8; 32]>,
    airlock_ton_base_subwallet_id: u32,
}

impl VerifiedColdVaultPolicy {
    /// Returns the verified `merchant_id` from signed `wallets.toml`.
    pub fn merchant_id(&self) -> &str {
        &self.merchant_id
    }

    /// Read-only view of pinned `[active]` EVM Cold Vault addresses.
    pub fn active_evm(&self) -> &[EvmAddress] {
        &self.active_evm
    }

    /// Read-only view of pinned `[active]` TRON Cold Vault addresses.
    pub fn active_tron(&self) -> &[TronAddress] {
        &self.active_tron
    }

    /// Read-only view of pinned `[active]` TON Cold Vault addresses.
    pub fn active_ton(&self) -> &[TonAddress] {
        &self.active_ton
    }

    /// Read-only view of explicitly pinned TON Jetton wallet addresses from signed `wallets.toml`.
    pub fn ton_jetton_wallets(&self) -> &[TonAddress] {
        &self.ton_jetton_wallets
    }

    /// Cryptographically verifies `wallets.toml` + `wallets.toml.sig` against `root_ed25519_pubkey`
    /// and extracts the immutable destination allowlist.
    pub fn load_verified(
        root_ed25519_pubkey: &[u8; 32],
        manifest_bytes: &[u8],
        signature_bytes: &[u8; 64],
    ) -> Result<Self, SignerError> {
        verify_wallet_manifest(root_ed25519_pubkey, manifest_bytes, signature_bytes)
            .map_err(|_| SignerError::ManifestVerification("Ed25519 signature invalid"))?;

        let text = std::str::from_utf8(manifest_bytes)
            .map_err(|_| SignerError::ManifestVerification("wallets.toml must be UTF-8"))?;
        reject_secret_material(text)
            .map_err(|_| SignerError::ManifestVerification("secret material detected"))?;

        let raw: RawWalletManifest = toml::from_str(text)
            .map_err(|_| SignerError::ManifestVerification("invalid TOML syntax"))?;
        if !(1..=2).contains(&raw.version) || raw.merchant_id.trim().is_empty() {
            return Err(SignerError::ManifestVerification(
                "unsupported wallets.toml version or empty merchant_id",
            ));
        }

        let cold_evm = parse_evm_list(&raw.active.evm_addresses)?;
        let cold_tron = parse_tron_list(&raw.active.tron_addresses)?;
        let cold_ton_list = parse_ton_list(&raw.active.ton_addresses)?;
        if cold_evm.is_empty() && cold_tron.is_empty() && cold_ton_list.is_empty() {
            return Err(SignerError::ManifestVerification(
                "at least one [active] Cold Vault address is required",
            ));
        }

        let air_evm = parse_evm_list(&raw.airlock.evm_addresses)?;
        let air_tron = parse_tron_list(&raw.airlock.tron_addresses)?;
        let air_ton_list = parse_ton_list(&raw.airlock.ton_addresses)?;
        let mut ton_jetton_wallets = parse_ton_list(&raw.airlock.ton_jetton_wallets)?;
        ton_jetton_wallets.extend(parse_ton_list(&raw.active.ton_jetton_wallets)?);

        let airlock_ton_pubkey = match raw.airlock.ton_master_pubkey_hex {
            Some(ref h) => {
                let mut pk = [0_u8; 32];
                hex::decode_to_slice(h.trim(), &mut pk).map_err(|_| {
                    SignerError::ManifestVerification("invalid airlock ton_master_pubkey_hex")
                })?;
                if pk == [0_u8; 32] {
                    return Err(SignerError::ManifestVerification(
                        "airlock ton_master_pubkey_hex cannot be zero",
                    ));
                }
                Some(pk)
            }
            None => None,
        };

        Ok(Self {
            merchant_id: raw.merchant_id,
            active_evm: cold_evm,
            active_tron: cold_tron,
            active_ton: cold_ton_list,
            airlock_evm: air_evm,
            airlock_tron: air_tron,
            airlock_ton: air_ton_list,
            ton_jetton_wallets,
            airlock_evm_xpub: raw.airlock.evm_xpub,
            airlock_tron_xpub: raw.airlock.tron_xpub,
            airlock_ton_pubkey,
            airlock_ton_base_subwallet_id: raw
                .airlock
                .ton_base_subwallet_id
                .unwrap_or(TON_V4R2_DEFAULT_SUBWALLET_ID),
        })
    }

    /// Checks whether `dest` is a pinned Cold Vault EVM address in `[active]`.
    pub fn is_pinned_cold_evm(&self, dest: EvmAddress) -> bool {
        !dest.is_known_burn() && self.active_evm.contains(&dest)
    }

    /// Checks whether `dest` is a pinned Cold Vault TRON address in `[active]`.
    pub fn is_pinned_cold_tron(&self, dest: TronAddress) -> bool {
        !dest.is_zero() && self.active_tron.contains(&dest)
    }

    /// Checks whether `dest` is a pinned Cold Vault TON address in `[active]`.
    pub fn is_pinned_cold_ton(&self, dest: TonAddress) -> bool {
        !dest.is_zero() && self.active_ton.contains(&dest)
    }

    /// Checks whether `dest` is an explicitly pinned TON Jetton wallet in signed `wallets.toml`.
    /// Fails closed (`false`) whenever `ton_jetton_wallets` is omitted or empty.
    pub fn is_pinned_ton_jetton_wallet(&self, dest: TonAddress) -> bool {
        !dest.is_zero() && self.ton_jetton_wallets.contains(&dest)
    }

    /// Checks whether `dest` is a verified EVM Airlock address (static pool OR derived from `airlock.evm_xpub`).
    pub fn is_verified_airlock_evm(&self, dest: EvmAddress, derivation_index: Option<u32>) -> bool {
        if dest.is_known_burn() {
            return false;
        }
        if self.airlock_evm.contains(&dest) {
            return true;
        }
        if let (Some(xpub), Some(idx)) = (self.airlock_evm_xpub.as_deref(), derivation_index)
            && let Ok(derived) = derive_evm_child(xpub, idx)
        {
            return derived == dest;
        }
        false
    }

    /// Checks whether `dest` is a verified TRON Airlock address (static pool OR derived from `airlock.tron_xpub`).
    pub fn is_verified_airlock_tron(
        &self,
        dest: TronAddress,
        derivation_index: Option<u32>,
    ) -> bool {
        if dest.is_zero() {
            return false;
        }
        if self.airlock_tron.contains(&dest) {
            return true;
        }
        if let (Some(xpub), Some(idx)) = (self.airlock_tron_xpub.as_deref(), derivation_index)
            && let Ok(derived) = derive_tron_child(xpub, idx)
        {
            return derived == dest;
        }
        false
    }

    /// Checks whether `dest` is a verified TON Airlock address (static pool OR derived v4R2 subwallet).
    pub fn is_verified_airlock_ton(&self, dest: TonAddress, derivation_index: Option<u32>) -> bool {
        if dest.is_zero() {
            return false;
        }
        if self.airlock_ton.contains(&dest) {
            return true;
        }
        if let (Some(pk), Some(seq)) = (self.airlock_ton_pubkey, derivation_index)
            && let Ok(wc) = i8::try_from(dest.workchain)
            && let Ok((_, derived)) =
                derive_ton_v4r2_invoice_subwallet(&pk, wc, self.airlock_ton_base_subwallet_id, seq)
        {
            return derived == dest;
        }
        false
    }

    /// Returns `true` iff `contract` is an official allowlisted ERC-20 token contract on `chain`.
    pub fn is_allowlisted_evm_token_contract(chain: Chain, contract: EvmAddress) -> bool {
        for spec in ALLOWED_RAILS {
            if spec.rail.chain != chain {
                continue;
            }
            if let Some(c) = spec.contract
                && let Ok(allowed) = EvmAddress::parse(c.address)
                && allowed == contract
            {
                return true;
            }
        }
        false
    }

    /// Returns `true` iff `contract` is an official allowlisted TRC-20 token contract on TRON.
    pub fn is_allowlisted_tron_token_contract(contract: TronAddress) -> bool {
        for spec in ALLOWED_RAILS {
            if spec.rail.chain != Chain::Tron {
                continue;
            }
            if let Some(c) = spec.contract
                && let Ok(allowed) = TronAddress::parse_base58(c.address)
                && allowed == contract
            {
                return true;
            }
        }
        false
    }
}

/// Maps an EVM EIP-155 `chain_id` back to our allowlisted `Chain` enum.
pub fn evm_chain_from_id(chain_id: u64) -> Result<Chain, SignerError> {
    for chain in [
        Chain::Ethereum,
        Chain::Arbitrum,
        Chain::Base,
        Chain::Bsc,
        Chain::Polygon,
    ] {
        if chain.evm_chain_id() == Some(chain_id) {
            return Ok(chain);
        }
    }
    Err(SignerError::PolicyViolation("unsupported EVM chain_id"))
}

fn parse_evm_list(raw: &[String]) -> Result<Vec<EvmAddress>, SignerError> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let addr = EvmAddress::parse(s)
            .map_err(|_| SignerError::ManifestVerification("invalid EVM address"))?;
        if addr.is_known_burn() {
            return Err(SignerError::ManifestVerification(
                "burn/zero EVM address forbidden",
            ));
        }
        out.push(addr);
    }
    Ok(out)
}

fn parse_tron_list(raw: &[String]) -> Result<Vec<TronAddress>, SignerError> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let addr = TronAddress::parse_base58(s)
            .map_err(|_| SignerError::ManifestVerification("invalid TRON address"))?;
        if addr.is_zero() {
            return Err(SignerError::ManifestVerification(
                "zero TRON address forbidden",
            ));
        }
        out.push(addr);
    }
    Ok(out)
}

fn parse_ton_list(raw: &[String]) -> Result<Vec<TonAddress>, SignerError> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let addr = TonAddress::parse(s)
            .map_err(|_| SignerError::ManifestVerification("invalid TON address"))?;
        if addr.is_zero() {
            return Err(SignerError::ManifestVerification(
                "zero TON address forbidden",
            ));
        }
        out.push(addr);
    }
    Ok(out)
}

use std::path::Path;

use cryptopay_crypto::{
    SplitMasterKek, derive_evm_child, derive_tron_child, is_valid_x25519_pubkey,
    reject_secret_material, verify_wallet_manifest,
};
use cryptopay_risk::{
    DEFAULT_ALTCHA_MAX_NUMBER, GOPLUS_DEFAULT_BASE_URL, KytScreeningPolicy, extract_ascii_domain,
    sanitize_merchant_text, validate_safe_return_url,
};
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
    #[serde(default)]
    merchant: RawMerchantProfile,
}

/// Optional offline-signed `[merchant]` trust profile inside `wallets.toml`.
/// Because `wallets.toml` is verified against the Merchant Root Ed25519 key,
/// neither API callers nor a compromised runtime env can forge `verified = true`,
/// swap the store logo, fake registration dates, or inject external redirect hosts.
#[derive(Debug, Clone, Default, Deserialize)]
struct RawMerchantProfile {
    display_name: Option<String>,
    domain: Option<String>,
    logo_url: Option<String>,
    #[serde(default)]
    verified: bool,
    registered_since: Option<String>,
    #[serde(default)]
    allowed_return_hosts: Vec<String>,
}

/// Cryptographically attested merchant trust metadata rendered in checkout footers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerchantProfile {
    pub display_name: String,
    pub domain: Option<String>,
    pub logo_url: Option<String>,
    pub verified: bool,
    pub registered_since: Option<String>,
    pub allowed_return_hosts: Vec<String>,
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
    pub merchant: MerchantProfile,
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

        let raw: RawWalletManifest = toml::from_str(text)
            .map_err(|_| ServerError::BadRequest("invalid wallets.toml syntax"))?;
        if !matches!(raw.version, 1 | 2) || raw.merchant_id.trim().is_empty() {
            return Err(ServerError::BadRequest(
                "unsupported wallets.toml version or empty merchant_id",
            ));
        }
        let mut meta_pub = [0_u8; 32];
        hex::decode_to_slice(raw.metadata_x25519_pubkey_hex.trim(), &mut meta_pub)
            .map_err(|_| ServerError::BadRequest("invalid metadata_x25519_pubkey_hex"))?;
        if !is_valid_x25519_pubkey(&meta_pub) {
            return Err(ServerError::BadRequest(
                "non-contributory X25519 metadata pubkey rejected",
            ));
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

        for xpub in raw
            .active
            .evm_xpub
            .iter()
            .chain(raw.airlock.evm_xpub.iter())
        {
            let _ = derive_evm_child(xpub, 0)?;
        }
        for xpub in raw
            .active
            .tron_xpub
            .iter()
            .chain(raw.airlock.tron_xpub.iter())
        {
            let _ = derive_tron_child(xpub, 0)?;
        }

        let merchant = parse_verified_merchant_profile(&raw.merchant_id, &raw.merchant)?;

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
            merchant,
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
    /// NEVER falls back to `[active]` Cold Vault `xpub` (prevents untrusted payer funds from ever
    /// landing directly on clean Cold Vault HD children!).
    pub fn airlock_hd_xpub(&self, chain: Chain) -> Option<&str> {
        if chain.is_evm() {
            self.airlock_evm_xpub.as_deref()
        } else if chain == Chain::Tron {
            self.airlock_tron_xpub.as_deref()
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
                    self.airlock_evm
                        .iter()
                        .copied()
                        .map(CanonicalAddress::Evm)
                        .collect(),
                    "airlock_pool",
                );
            }
            (
                self.active_evm
                    .iter()
                    .copied()
                    .map(CanonicalAddress::Evm)
                    .collect(),
                "static_pool",
            )
        } else if chain == Chain::Tron {
            if !self.airlock_tron.is_empty() {
                return (
                    self.airlock_tron
                        .iter()
                        .copied()
                        .map(CanonicalAddress::Tron)
                        .collect(),
                    "airlock_pool",
                );
            }
            (
                self.active_tron
                    .iter()
                    .copied()
                    .map(CanonicalAddress::Tron)
                    .collect(),
                "static_pool",
            )
        } else if !self.airlock_ton.is_empty() {
            (
                self.airlock_ton
                    .iter()
                    .copied()
                    .map(CanonicalAddress::Ton)
                    .collect(),
                "airlock_pool",
            )
        } else {
            (
                self.active_ton
                    .iter()
                    .copied()
                    .map(CanonicalAddress::Ton)
                    .collect(),
                "static_pool",
            )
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

    /// Checks whether `host` is allowed as a post-payment `return_url` destination.
    /// When `[merchant].allowed_return_hosts` is configured in signed `wallets.toml`,
    /// only exact or direct/nested subdomain matches are permitted (blocks open redirects!).
    pub fn is_return_host_allowed(&self, host: &str) -> bool {
        if self.merchant.allowed_return_hosts.is_empty() {
            return true;
        }
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.merchant
            .allowed_return_hosts
            .iter()
            .any(|allowed| h == *allowed || h.ends_with(&format!(".{allowed}")))
    }
}

fn parse_clean_merchant_host(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ServerError::BadRequest("invalid merchant host"));
    }
    Ok(extract_ascii_domain(&format!("https://{trimmed}"))?)
}

fn parse_verified_merchant_profile(
    merchant_id: &str,
    raw: &RawMerchantProfile,
) -> Result<MerchantProfile, ServerError> {
    let display_name = match raw.display_name.as_deref() {
        Some(name) => sanitize_merchant_text(name, 64)?,
        None => sanitize_merchant_text(merchant_id, 64)?,
    };
    let domain = match raw.domain.as_deref() {
        Some(d) => {
            let trimmed = d.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(parse_clean_merchant_host(trimmed)?)
            }
        }
        None => None,
    };
    if raw.verified && domain.is_none() {
        return Err(ServerError::BadRequest(
            "merchant.verified=true requires merchant.domain",
        ));
    }
    let logo_url = match raw.logo_url.as_deref() {
        Some(u) => Some(validate_merchant_logo_url(u, domain.as_deref())?),
        None => None,
    };
    let registered_since = match raw.registered_since.as_deref() {
        Some(d) => Some(validate_registered_since(d)?),
        None => None,
    };
    let mut allowed_return_hosts = Vec::with_capacity(raw.allowed_return_hosts.len());
    for h in &raw.allowed_return_hosts {
        let clean = parse_clean_merchant_host(h)?;
        if !allowed_return_hosts.contains(&clean) {
            allowed_return_hosts.push(clean);
        }
    }
    if allowed_return_hosts.is_empty()
        && let Some(ref d) = domain
    {
        allowed_return_hosts.push(d.clone());
    }
    Ok(MerchantProfile {
        display_name,
        domain,
        logo_url,
        verified: raw.verified,
        registered_since,
        allowed_return_hosts,
    })
}

fn validate_merchant_logo_url(raw: &str, domain: Option<&str>) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ServerError::BadRequest("invalid merchant.logo_url"));
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.contains('\\') || trimmed.contains("..") {
            return Err(ServerError::BadRequest("unsafe relative merchant.logo_url"));
        }
        return Ok(trimmed.to_owned());
    }
    let logo_host = validate_safe_return_url(trimmed)?;
    if let Some(d) = domain {
        let same_or_sub = logo_host == d || logo_host.ends_with(&format!(".{d}"));
        if !same_or_sub {
            return Err(ServerError::BadRequest(
                "merchant.logo_url host must match merchant.domain",
            ));
        }
    }
    Ok(trimmed.to_owned())
}

fn validate_registered_since(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    let valid = match parts.as_slice() {
        [y, m] => {
            y.len() == 4
                && m.len() == 2
                && matches!(y.parse::<u16>(), Ok(2015..=2099))
                && matches!(m.parse::<u8>(), Ok(1..=12))
        }
        [y, m, d] => {
            y.len() == 4
                && m.len() == 2
                && d.len() == 2
                && matches!(y.parse::<u16>(), Ok(2015..=2099))
                && matches!(m.parse::<u8>(), Ok(1..=12))
                && matches!(d.parse::<u8>(), Ok(1..=31))
        }
        _ => false,
    };
    if !valid {
        return Err(ServerError::BadRequest(
            "merchant.registered_since must be YYYY-MM or YYYY-MM-DD",
        ));
    }
    Ok(trimmed.to_owned())
}

fn parse_safe_evm_list(list: &[String]) -> Result<Vec<EvmAddress>, ServerError> {
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        let a = EvmAddress::parse(s)?;
        if a.is_known_burn() || is_official_token_contract(s) {
            return Err(ServerError::BadRequest(
                "burn or token contract EVM address forbidden",
            ));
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
            return Err(ServerError::BadRequest(
                "zero or token contract TRON address forbidden",
            ));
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
            return Err(ServerError::BadRequest(
                "zero or token contract TON address forbidden",
            ));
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
            .field(
                "server_ed25519_pubkey",
                &hex::encode(self.server_ed25519_pubkey),
            )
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
            .field(
                "enable_live_onchain_screening",
                &self.enable_live_onchain_screening,
            )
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

#[cfg(test)]
mod merchant_profile_tests {
    use super::*;
    use cryptopay_crypto::{sign_wallet_manifest, verify_wallet_manifest};
    use ed25519_dalek::SigningKey;

    fn sample_toml(merchant_block: &str) -> String {
        format!(
            r#"version = 1
merchant_id = "accsell_demo"
metadata_x25519_pubkey_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

[active]
evm_addresses = ["0x1111111111111111111111111111111111111111"]
tron_addresses = []
ton_addresses = []

{merchant_block}
"#
        )
    }

    fn load_signed(toml: &str) -> Result<WalletRegistry, ServerError> {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let sig = sign_wallet_manifest(&key, toml.as_bytes());
        let pubkey = key.verifying_key().to_bytes();
        assert!(verify_wallet_manifest(&pubkey, toml.as_bytes(), &sig).is_ok());
        WalletRegistry::load_verified(&pubkey, toml.as_bytes(), &sig)
    }

    #[test]
    fn default_manifest_without_merchant_section_is_unverified_and_backward_compatible() {
        let reg = load_signed(&sample_toml("")).expect("default manifest must load");
        assert_eq!(reg.merchant.display_name, "accsell_demo");
        assert!(!reg.merchant.verified);
        assert!(reg.merchant.domain.is_none());
        assert!(reg.merchant.logo_url.is_none());
        assert!(reg.merchant.registered_since.is_none());
        assert_eq!(reg.merchant.allowed_return_hosts, Vec::<String>::new());
        assert!(reg.is_return_host_allowed("merchant.example"));
    }

    #[test]
    fn signed_merchant_profile_validates_and_enforces_return_allowlist() {
        let toml = sample_toml(
            r#"[merchant]
display_name = "Accsell Store"
domain = "merchant.example"
logo_url = "https://cdn.merchant.example/logo.png"
verified = true
registered_since = "2024-03"
"#,
        );
        let reg = load_signed(&toml).expect("valid merchant profile must load");
        assert_eq!(reg.merchant.display_name, "Accsell Store");
        assert_eq!(reg.merchant.domain.as_deref(), Some("merchant.example"));
        assert_eq!(
            reg.merchant.logo_url.as_deref(),
            Some("https://cdn.merchant.example/logo.png")
        );
        assert!(reg.merchant.verified);
        assert_eq!(reg.merchant.registered_since.as_deref(), Some("2024-03"));
        // Auto-pinned from merchant.domain when allowed_return_hosts is omitted:
        assert!(reg.is_return_host_allowed("merchant.example"));
        assert!(reg.is_return_host_allowed("shop.merchant.example"));
        assert!(!reg.is_return_host_allowed("merchant.example.evil.com"));
        assert!(!reg.is_return_host_allowed("evil.com"));
    }

    #[test]
    fn tampered_verified_flag_fails_ed25519_verification() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let clean = sample_toml(
            "[merchant]\ndisplay_name = \"Shop\"\ndomain = \"shop.example\"\nverified = false\n",
        );
        let sig = sign_wallet_manifest(&key, clean.as_bytes());
        let tampered = clean.replace("verified = false", "verified = true");
        assert!(
            WalletRegistry::load_verified(
                &key.verifying_key().to_bytes(),
                tampered.as_bytes(),
                &sig
            )
            .is_err(),
            "tampered verified=true MUST be rejected by Ed25519 signature check"
        );
    }

    #[test]
    fn merchant_profile_rejects_phishing_spoofing_and_bad_inputs() {
        // verified=true without domain
        assert!(
            load_signed(&sample_toml(
                "[merchant]\ndisplay_name = \"Fake\"\nverified = true\n"
            ))
            .is_err()
        );
        // BiDi override in display_name
        assert!(
            load_signed(&sample_toml(
                "[merchant]\ndisplay_name = \"Shop\u{202E}moc.live\"\n"
            ))
            .is_err()
        );
        // Userinfo / path smuggling in domain
        assert!(load_signed(&sample_toml("[merchant]\ndomain = \"good.com@evil.com\"\n")).is_err());
        assert!(load_signed(&sample_toml("[merchant]\ndomain = \"good.com/evil\"\n")).is_err());
        // Off-domain or javascript logo
        assert!(
            load_signed(&sample_toml(
                "[merchant]\ndomain = \"merchant.example\"\nlogo_url = \"https://evil.com/x.png\"\n"
            ))
            .is_err()
        );
        assert!(
            load_signed(&sample_toml(
                "[merchant]\ndomain = \"merchant.example\"\nlogo_url = \"javascript:alert(1)\"\n"
            ))
            .is_err()
        );
        assert!(
            load_signed(&sample_toml(
                "[merchant]\ndomain = \"merchant.example\"\nlogo_url = \"/../secret.png\"\n"
            ))
            .is_err()
        );
        // Invalid registered_since
        assert!(load_signed(&sample_toml("[merchant]\nregistered_since = \"1999-01\"\n")).is_err());
        assert!(load_signed(&sample_toml("[merchant]\nregistered_since = \"2024-13\"\n")).is_err());
        assert!(load_signed(&sample_toml("[merchant]\nregistered_since = \"2024/03\"\n")).is_err());
    }
}

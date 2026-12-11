//! Air-gapped Merchant CLI for `cryptopay-gateway`.
//!
//! Runs strictly on the merchant's offline machine — NEVER deployed to the live VPS!
//! Generates Merchant Root Ed25519 + Metadata X25519 keypairs, validates & signs
//! `wallets.toml` -> `wallets.toml.sig`, and verifies watch-only `xpub` derivations.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use cryptopay_crypto::{
    derive_evm_child, derive_tron_child, is_valid_x25519_pubkey, reject_secret_material,
    sign_wallet_manifest, verify_wallet_manifest,
};
use cryptopay_types::{EvmAddress, TonAddress, TronAddress, is_official_token_contract};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

const SWEEP_MANIFEST_DOMAIN: &[u8] = b"cryptopay:sweep_manifest:v1";
const XPUB_CROSS_CHECK_DEPTH: u32 = 64;

#[derive(Debug, Parser)]
#[command(
    name = "cryptopay-offline-keygen",
    about = "Air-gapped Merchant Root & Wallet Manifest CLI"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generates offline Merchant Root Ed25519 + E2E Metadata X25519 keypairs (chmod 600).
    InitRoot {
        #[arg(long)]
        out_dir: PathBuf,
        /// Overwrite existing offline key files in `--out-dir` (DANGEROUS: destroys previous keys!).
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Validates wallets.toml (zero private keys + valid checksums) and writes wallets.toml.sig.
    SignWallets {
        #[arg(long)]
        root_key: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verifies wallets.toml against wallets.toml.sig and a 64-hex Merchant Root Ed25519 pubkey.
    VerifyWallets {
        #[arg(long)]
        root_pubkey_hex: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        sig: PathBuf,
    },
    /// Derives sample watch-only EVM & TRON addresses (0..count) from an account-level xpub.
    DeriveSample {
        #[arg(long)]
        xpub: String,
        #[arg(long, default_value_t = 3)]
        count: u32,
    },
    /// Generates a fresh Ed25519 keypair (seed + verifying pubkey hex) for Accsell Bridge or `CryptoPay` Server.
    GenEd25519 {
        #[arg(long, default_value = "bridge")]
        label: String,
    },
    /// Verifies an Ed25519-signed Clean-Sweep manifest exported from `/admin/api/sweep-manifest`,
    /// rejecting any quarantined/high-risk entries and re-deriving Airlock HD paths offline!
    VerifySweepManifest {
        #[arg(long)]
        server_pubkey_hex: String,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        airlock_evm_xpub: Option<String>,
        #[arg(long)]
        airlock_tron_xpub: Option<String>,
        #[arg(long)]
        expected_merchant_id: Option<String>,
        /// Maximum allowed age in seconds for `generated_at_unix` (`0` disables freshness check).
        #[arg(long, default_value_t = 86_400)]
        max_age_secs: u64,
    },
}

#[derive(Debug, Deserialize)]
struct WalletManifest {
    version: u32,
    merchant_id: String,
    metadata_x25519_pubkey_hex: String,
    active: WalletSet,
    #[serde(default)]
    airlock: WalletSet,
    #[serde(default)]
    retired_watch_only: WalletSet,
}

#[derive(Debug, Deserialize)]
struct SignedSweepManifestFile {
    payload_json: String,
    server_pubkey_hex: String,
    signature_hex: String,
    item_count: usize,
}

#[derive(Debug, Deserialize)]
struct SweepManifestBody {
    version: u32,
    merchant_id: String,
    #[serde(default)]
    generated_at_unix: Option<i64>,
    items: Vec<SweepManifestItem>,
}

#[derive(Debug, Deserialize)]
struct SweepManifestItem {
    invoice_id: String,
    chain: String,
    asset: String,
    deposit_address: String,
    airlock_status: String,
    hd_derivation_index: Option<i32>,
    received_atomic: String,
    risk_score: Option<i16>,
}

#[derive(Debug, Default, Deserialize)]
struct WalletSet {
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
}

fn main() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::InitRoot { out_dir, force } => run_init_root(&out_dir, force),
        Command::SignWallets {
            root_key,
            input,
            output,
        } => run_sign_wallets(&root_key, &input, &output),
        Command::VerifyWallets {
            root_pubkey_hex,
            input,
            sig,
        } => run_verify_wallets(&root_pubkey_hex, &input, &sig),
        Command::DeriveSample { xpub, count } => run_derive_sample(&xpub, count),
        Command::GenEd25519 { label } => run_gen_ed25519(&label),
        Command::VerifySweepManifest {
            server_pubkey_hex,
            manifest,
            airlock_evm_xpub,
            airlock_tron_xpub,
            expected_merchant_id,
            max_age_secs,
        } => run_verify_sweep_manifest(
            &server_pubkey_hex,
            &manifest,
            airlock_evm_xpub.as_deref(),
            airlock_tron_xpub.as_deref(),
            expected_merchant_id.as_deref(),
            max_age_secs,
        ),
    }
}

fn write_secret_file(path: &Path, contents: &str, force: bool) -> Result<(), String> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| {
        if !force && e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "refusing to overwrite existing secret key {} (pass --force to overwrite)",
                path.display()
            )
        } else {
            format!("failed to open {}: {e}", path.display())
        }
    })?;
    f.write_all(contents.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_manifest_text(text: &str) -> Result<WalletManifest, String> {
    reject_secret_material(text).map_err(|e| format!("SECURITY REJECTION: {e}"))?;
    let manifest: WalletManifest =
        toml::from_str(text).map_err(|e| format!("TOML parse error: {e}"))?;
    if !matches!(manifest.version, 1 | 2) {
        return Err(format!(
            "unsupported wallets.toml version: {}",
            manifest.version
        ));
    }
    if manifest.merchant_id.trim().is_empty() {
        return Err("merchant_id must not be empty".to_owned());
    }
    let mut meta_pub = [0_u8; 32];
    hex::decode_to_slice(manifest.metadata_x25519_pubkey_hex.trim(), &mut meta_pub)
        .map_err(|_| "metadata_x25519_pubkey_hex must be 64 hex chars".to_owned())?;
    if !is_valid_x25519_pubkey(&meta_pub) {
        return Err(
            "SECURITY REJECTION: metadata_x25519_pubkey_hex is zero or low-order Curve25519 point"
                .to_owned(),
        );
    }

    for set in [
        &manifest.active,
        &manifest.airlock,
        &manifest.retired_watch_only,
    ] {
        for addr in &set.evm_addresses {
            let parsed = EvmAddress::parse(addr)
                .map_err(|e| format!("invalid EVM address '{addr}': {e}"))?;
            if parsed.is_known_burn() {
                return Err(format!(
                    "FUND-LOSS REJECTION: burn/zero EVM address '{addr}' is forbidden"
                ));
            }
            if is_official_token_contract(addr) {
                return Err(format!(
                    "FUND-LOSS REJECTION: token contract '{addr}' cannot be used as deposit wallet"
                ));
            }
        }
        for addr in &set.tron_addresses {
            let parsed = TronAddress::parse_base58(addr)
                .map_err(|e| format!("invalid TRON Base58 address '{addr}': {e}"))?;
            if parsed.is_zero() {
                return Err(format!(
                    "FUND-LOSS REJECTION: zero TRON address '{addr}' is forbidden"
                ));
            }
            if is_official_token_contract(addr) {
                return Err(format!(
                    "FUND-LOSS REJECTION: token contract '{addr}' cannot be used as deposit wallet"
                ));
            }
        }
        for addr in &set.ton_addresses {
            let parsed = TonAddress::parse(addr)
                .map_err(|e| format!("invalid TON mainnet address '{addr}': {e}"))?;
            if parsed.is_zero() {
                return Err(format!(
                    "FUND-LOSS REJECTION: zero TON address '{addr}' is forbidden"
                ));
            }
            if is_official_token_contract(addr) {
                return Err(format!(
                    "FUND-LOSS REJECTION: token contract '{addr}' cannot be used as deposit wallet"
                ));
            }
        }
        for addr in &set.ton_jetton_wallets {
            let parsed = TonAddress::parse(addr)
                .map_err(|e| format!("invalid TON Jetton wallet address '{addr}': {e}"))?;
            if parsed.is_zero() {
                return Err(format!(
                    "FUND-LOSS REJECTION: zero TON Jetton wallet address '{addr}' is forbidden"
                ));
            }
            if is_official_token_contract(addr) {
                return Err(format!(
                    "FUND-LOSS REJECTION: Jetton master contract '{addr}' cannot be pinned in ton_jetton_wallets"
                ));
            }
        }
        if let Some(xpub) = &set.evm_xpub {
            derive_evm_child(xpub, 0).map_err(|e| format!("invalid evm_xpub: {e}"))?;
        }
        if let Some(xpub) = &set.tron_xpub {
            derive_tron_child(xpub, 0).map_err(|e| format!("invalid tron_xpub: {e}"))?;
        }
    }
    // Zero-Contamination Check: Airlock intake addresses & xpubs MUST NEVER overlap Clean Cold Vault active wallets!
    for a in &manifest.airlock.evm_addresses {
        if let Ok(pa) = EvmAddress::parse(a)
            && manifest
                .active
                .evm_addresses
                .iter()
                .any(|c| EvmAddress::parse(c).ok() == Some(pa))
        {
            return Err(format!(
                "CONTAMINATION REJECTION: airlock EVM '{a}' overlaps active Cold Vault"
            ));
        }
    }
    for a in &manifest.airlock.tron_addresses {
        if let Ok(pa) = TronAddress::parse_base58(a)
            && manifest
                .active
                .tron_addresses
                .iter()
                .any(|c| TronAddress::parse_base58(c).ok() == Some(pa))
        {
            return Err(format!(
                "CONTAMINATION REJECTION: airlock TRON '{a}' overlaps active Cold Vault"
            ));
        }
    }
    for a in &manifest.airlock.ton_addresses {
        if let Ok(pa) = TonAddress::parse(a)
            && manifest
                .active
                .ton_addresses
                .iter()
                .any(|c| TonAddress::parse(c).ok() == Some(pa))
        {
            return Err(format!(
                "CONTAMINATION REJECTION: airlock TON '{a}' overlaps active Cold Vault"
            ));
        }
    }
    if let (Some(air_xpub), Some(act_xpub)) =
        (&manifest.airlock.evm_xpub, &manifest.active.evm_xpub)
        && air_xpub.trim() == act_xpub.trim()
    {
        return Err(
            "CONTAMINATION REJECTION: airlock evm_xpub overlaps active Cold Vault evm_xpub"
                .to_owned(),
        );
    }
    if let (Some(air_xpub), Some(act_xpub)) =
        (&manifest.airlock.tron_xpub, &manifest.active.tron_xpub)
        && air_xpub.trim() == act_xpub.trim()
    {
        return Err(
            "CONTAMINATION REJECTION: airlock tron_xpub overlaps active Cold Vault tron_xpub"
                .to_owned(),
        );
    }

    // Bidirectional HD-to-static cross-derivation check (0..64) so an xpub can NEVER derive
    // any static address in the opposing vault!
    let active_evm_set: HashSet<EvmAddress> = manifest
        .active
        .evm_addresses
        .iter()
        .filter_map(|a| EvmAddress::parse(a).ok())
        .collect();
    let airlock_evm_set: HashSet<EvmAddress> = manifest
        .airlock
        .evm_addresses
        .iter()
        .filter_map(|a| EvmAddress::parse(a).ok())
        .collect();
    let active_tron_set: HashSet<TronAddress> = manifest
        .active
        .tron_addresses
        .iter()
        .filter_map(|a| TronAddress::parse_base58(a).ok())
        .collect();
    let airlock_tron_set: HashSet<TronAddress> = manifest
        .airlock
        .tron_addresses
        .iter()
        .filter_map(|a| TronAddress::parse_base58(a).ok())
        .collect();

    if let Some(xpub) = &manifest.active.evm_xpub {
        for idx in 0..XPUB_CROSS_CHECK_DEPTH {
            let child = derive_evm_child(xpub, idx)
                .map_err(|e| format!("invalid active evm_xpub/{idx}: {e}"))?;
            if airlock_evm_set.contains(&child) {
                return Err(format!(
                    "CONTAMINATION REJECTION: active evm_xpub/{idx} ({}) overlaps airlock EVM address",
                    child.to_eip55()
                ));
            }
        }
    }
    if let Some(xpub) = &manifest.airlock.evm_xpub {
        for idx in 0..XPUB_CROSS_CHECK_DEPTH {
            let child = derive_evm_child(xpub, idx)
                .map_err(|e| format!("invalid airlock evm_xpub/{idx}: {e}"))?;
            if active_evm_set.contains(&child) {
                return Err(format!(
                    "CONTAMINATION REJECTION: airlock evm_xpub/{idx} ({}) overlaps active Cold Vault EVM address",
                    child.to_eip55()
                ));
            }
        }
    }
    if let Some(xpub) = &manifest.active.tron_xpub {
        for idx in 0..XPUB_CROSS_CHECK_DEPTH {
            let child = derive_tron_child(xpub, idx)
                .map_err(|e| format!("invalid active tron_xpub/{idx}: {e}"))?;
            if airlock_tron_set.contains(&child) {
                return Err(format!(
                    "CONTAMINATION REJECTION: active tron_xpub/{idx} ({}) overlaps airlock TRON address",
                    child.to_base58()
                ));
            }
        }
    }
    if let Some(xpub) = &manifest.airlock.tron_xpub {
        for idx in 0..XPUB_CROSS_CHECK_DEPTH {
            let child = derive_tron_child(xpub, idx)
                .map_err(|e| format!("invalid airlock tron_xpub/{idx}: {e}"))?;
            if active_tron_set.contains(&child) {
                return Err(format!(
                    "CONTAMINATION REJECTION: airlock tron_xpub/{idx} ({}) overlaps active Cold Vault TRON address",
                    child.to_base58()
                ));
            }
        }
    }
    Ok(manifest)
}

fn run_init_root(out_dir: &Path, force: bool) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir failed: {e}"))?;

    let ed_key_path = out_dir.join("root.ed25519.key");
    let x_key_path = out_dir.join("metadata.x25519.key");
    if !force {
        for p in [&ed_key_path, &x_key_path] {
            if p.exists() {
                return Err(format!(
                    "refusing to overwrite existing secret key {} (pass --force to overwrite)",
                    p.display()
                ));
            }
        }
    }

    let mut ed_seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *ed_seed).map_err(|_| "OS CSPRNG failed".to_owned())?;
    let signing_key = SigningKey::from_bytes(&ed_seed);
    let root_pubkey = signing_key.verifying_key().to_bytes();

    let mut x_seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *x_seed).map_err(|_| "OS CSPRNG failed".to_owned())?;
    let meta_pubkey = *X25519PublicKey::from(&X25519StaticSecret::from(*x_seed)).as_bytes();

    write_secret_file(&ed_key_path, &format!("{}\n", hex::encode(*ed_seed)), force)?;
    write_secret_file(&x_key_path, &format!("{}\n", hex::encode(*x_seed)), force)?;

    println!(
        "OFFLINE_ROOT_ED25519_PUBKEY_HEX={}",
        hex::encode(root_pubkey)
    );
    println!(
        "OFFLINE_METADATA_X25519_PUBKEY_HEX={}",
        hex::encode(meta_pubkey)
    );
    println!(
        "Keep {} and {} strictly OFFLINE (never upload to VPS).",
        ed_key_path.display(),
        x_key_path.display()
    );
    Ok(())
}

fn run_sign_wallets(root_key_path: &Path, input: &Path, output: &Path) -> Result<(), String> {
    let key_hex = Zeroizing::new(
        fs::read_to_string(root_key_path)
            .map_err(|e| format!("read key failed: {e}"))?
            .trim()
            .to_owned(),
    );
    let mut seed = Zeroizing::new([0_u8; 32]);
    hex::decode_to_slice(&*key_hex, &mut *seed)
        .map_err(|_| "root key must be 64 hex chars".to_owned())?;
    let sk = SigningKey::from_bytes(&seed);

    let manifest_bytes = fs::read(input).map_err(|e| format!("read wallets.toml failed: {e}"))?;
    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| "wallets.toml must be UTF-8".to_owned())?;
    let parsed = validate_manifest_text(manifest_str)?;

    let sig = sign_wallet_manifest(&sk, &manifest_bytes);
    fs::write(output, format!("{}\n", hex::encode(sig)))
        .map_err(|e| format!("write signature failed: {e}"))?;
    println!(
        "SIGNED merchant={} root_pubkey={} sig_path={}",
        parsed.merchant_id,
        hex::encode(sk.verifying_key().to_bytes()),
        output.display()
    );
    Ok(())
}

fn run_verify_wallets(root_pubkey_hex: &str, input: &Path, sig_path: &Path) -> Result<(), String> {
    let mut pubkey = [0_u8; 32];
    hex::decode_to_slice(root_pubkey_hex.trim(), &mut pubkey)
        .map_err(|_| "root_pubkey_hex must be 64 hex chars".to_owned())?;
    let sig_hex = fs::read_to_string(sig_path).map_err(|e| format!("read sig failed: {e}"))?;
    let mut sig = [0_u8; 64];
    hex::decode_to_slice(sig_hex.trim(), &mut sig)
        .map_err(|_| "sig must be 128 hex chars".to_owned())?;

    let manifest_bytes = fs::read(input).map_err(|e| format!("read wallets.toml failed: {e}"))?;
    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| "wallets.toml must be UTF-8".to_owned())?;
    validate_manifest_text(manifest_str)?;
    verify_wallet_manifest(&pubkey, &manifest_bytes, &sig)
        .map_err(|e| format!("SIGNATURE VERIFICATION FAILED: {e}"))?;
    println!("WALLETS_MANIFEST_VERIFIED_OK");
    Ok(())
}

fn run_derive_sample(xpub: &str, count: u32) -> Result<(), String> {
    for i in 0..count {
        let evm = derive_evm_child(xpub, i).map_err(|e| e.to_string())?;
        let tron = derive_tron_child(xpub, i).map_err(|e| e.to_string())?;
        println!("index={i} evm={} tron={}", evm.to_eip55(), tron.to_base58());
    }
    Ok(())
}

fn run_gen_ed25519(label: &str) -> Result<(), String> {
    let clean: String = label
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<String>()
        .to_ascii_uppercase();
    let prefix = if clean.is_empty() {
        "KEY"
    } else {
        clean.as_str()
    };
    let mut seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| "OS CSPRNG failed".to_owned())?;
    let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    println!("{prefix}_PRIVATE_SEED_HEX={}", hex::encode(*seed));
    println!("{prefix}_PUBLIC_KEY_HEX={}", hex::encode(pubkey));
    Ok(())
}

fn run_verify_sweep_manifest(
    expected_server_pubkey_hex: &str,
    manifest_path: &Path,
    airlock_evm_xpub: Option<&str>,
    airlock_tron_xpub: Option<&str>,
    expected_merchant_id: Option<&str>,
    max_age_secs: u64,
) -> Result<(), String> {
    let raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("failed to read sweep manifest: {e}"))?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    verify_sweep_manifest_json(
        expected_server_pubkey_hex,
        &raw,
        airlock_evm_xpub,
        airlock_tron_xpub,
        expected_merchant_id,
        max_age_secs,
        now_unix,
    )
}

#[allow(clippy::too_many_lines)]
fn verify_sweep_manifest_json(
    expected_server_pubkey_hex: &str,
    manifest_json: &str,
    airlock_evm_xpub: Option<&str>,
    airlock_tron_xpub: Option<&str>,
    expected_merchant_id: Option<&str>,
    max_age_secs: u64,
    now_unix: i64,
) -> Result<(), String> {
    let mut expected_pk = [0_u8; 32];
    hex::decode_to_slice(expected_server_pubkey_hex.trim(), &mut expected_pk)
        .map_err(|_| "server_pubkey_hex must be 64 hex chars".to_owned())?;
    let envelope: SignedSweepManifestFile = serde_json::from_str(manifest_json)
        .map_err(|e| format!("invalid signed sweep manifest JSON: {e}"))?;
    let mut file_pk = [0_u8; 32];
    hex::decode_to_slice(envelope.server_pubkey_hex.trim(), &mut file_pk)
        .map_err(|_| "manifest server_pubkey_hex invalid".to_owned())?;
    if file_pk != expected_pk {
        return Err(
            "SECURITY REJECTION: manifest server_pubkey_hex does not match pinned key".to_owned(),
        );
    }

    let mut sig_bytes = [0_u8; 64];
    hex::decode_to_slice(envelope.signature_hex.trim(), &mut sig_bytes)
        .map_err(|_| "manifest signature_hex must be 128 hex chars".to_owned())?;
    let vk =
        VerifyingKey::from_bytes(&expected_pk).map_err(|_| "invalid Ed25519 pubkey".to_owned())?;
    let sig = Signature::from_bytes(&sig_bytes);

    let mut h = Sha256::new();
    h.update(SWEEP_MANIFEST_DOMAIN);
    let len_u64 = u64::try_from(envelope.payload_json.len()).unwrap_or(u64::MAX);
    h.update(len_u64.to_be_bytes());
    h.update(envelope.payload_json.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    vk.verify_strict(&digest, &sig).map_err(|_| {
        "SIGNATURE VERIFICATION FAILED: sweep manifest tampered or wrong key".to_owned()
    })?;

    let body: SweepManifestBody = serde_json::from_str(&envelope.payload_json)
        .map_err(|e| format!("invalid sweep manifest payload: {e}"))?;
    if body.version != 1 || body.items.len() != envelope.item_count {
        return Err("invalid sweep manifest version or item_count mismatch".to_owned());
    }
    if let Some(exp_m) = expected_merchant_id
        && body.merchant_id != exp_m
    {
        return Err(format!(
            "MERCHANT MISMATCH: expected '{exp_m}', manifest has '{}'",
            body.merchant_id
        ));
    }
    if max_age_secs > 0 {
        let gen_ts = body.generated_at_unix.ok_or_else(|| {
            "STALE/REPLAY REJECTION: manifest missing generated_at_unix timestamp".to_owned()
        })?;
        let max_age_i64 = i64::try_from(max_age_secs).unwrap_or(i64::MAX);
        if gen_ts > now_unix.saturating_add(300) || now_unix.saturating_sub(gen_ts) > max_age_i64 {
            return Err(format!(
                "STALE/REPLAY REJECTION: manifest timestamp {gen_ts} outside allowed window ({max_age_secs}s)"
            ));
        }
    }

    for item in &body.items {
        if item.airlock_status != "clean_ready_to_sweep" {
            return Err(format!(
                "CONTAMINATION REJECTION: invoice {} has airlock_status='{}' (ONLY clean_ready_to_sweep allowed!)",
                item.invoice_id, item.airlock_status
            ));
        }
        if !matches!(item.risk_score, Some(0..=29)) {
            return Err(format!(
                "AML REJECTION: invoice {} has missing or non-green risk_score {:?} (required 0..=29)",
                item.invoice_id, item.risk_score
            ));
        }
        let chain_kind = match item.chain.as_str() {
            "tron" => "tron",
            "ton" => "ton",
            "ethereum" | "bsc" | "arbitrum" | "base" | "polygon" => "evm",
            other => {
                return Err(format!(
                    "UNSUPPORTED CHAIN REJECTION: invoice {} has unsupported chain '{other}'",
                    item.invoice_id
                ));
            }
        };
        let path_str = if let Some(idx) = item.hd_derivation_index {
            let idx_u32 =
                u32::try_from(idx).map_err(|_| "negative hd_derivation_index".to_owned())?;
            match chain_kind {
                "tron" => {
                    let xpub = airlock_tron_xpub.ok_or_else(|| {
                        format!(
                            "SECURITY REJECTION: --airlock-tron-xpub is REQUIRED to verify HD item {}",
                            item.invoice_id
                        )
                    })?;
                    let derived = derive_tron_child(xpub, idx_u32).map_err(|e| e.to_string())?;
                    let actual = TronAddress::parse_base58(&item.deposit_address)
                        .map_err(|e| e.to_string())?;
                    if derived != actual {
                        return Err(format!(
                            "ADDRESS MISMATCH: invoice {} does not match airlock_tron_xpub/{idx_u32}",
                            item.invoice_id
                        ));
                    }
                    format!("m/44'/195'/0'/0/{idx_u32}")
                }
                "evm" => {
                    let xpub = airlock_evm_xpub.ok_or_else(|| {
                        format!(
                            "SECURITY REJECTION: --airlock-evm-xpub is REQUIRED to verify HD item {}",
                            item.invoice_id
                        )
                    })?;
                    let derived = derive_evm_child(xpub, idx_u32).map_err(|e| e.to_string())?;
                    let actual =
                        EvmAddress::parse(&item.deposit_address).map_err(|e| e.to_string())?;
                    if derived != actual {
                        return Err(format!(
                            "ADDRESS MISMATCH: invoice {} does not match airlock_evm_xpub/{idx_u32}",
                            item.invoice_id
                        ));
                    }
                    format!("m/44'/60'/0'/0/{idx_u32}")
                }
                _ => {
                    return Err(format!(
                        "SECURITY REJECTION: TON invoice {} cannot use BIP-32 hd_derivation_index in Mode A manifest",
                        item.invoice_id
                    ));
                }
            }
        } else {
            match chain_kind {
                "tron" => {
                    TronAddress::parse_base58(&item.deposit_address).map_err(|e| {
                        format!("INVALID TRON POOL ADDRESS on {}: {e}", item.invoice_id)
                    })?;
                }
                "evm" => {
                    EvmAddress::parse(&item.deposit_address).map_err(|e| {
                        format!("INVALID EVM POOL ADDRESS on {}: {e}", item.invoice_id)
                    })?;
                }
                _ => {
                    TonAddress::parse(&item.deposit_address).map_err(|e| {
                        format!("INVALID TON POOL ADDRESS on {}: {e}", item.invoice_id)
                    })?;
                }
            }
            "pool".to_owned()
        };
        println!(
            "CLEAN_SWEEP_ITEM merchant={} invoice={} chain={} asset={} path={} addr={} amount_atomic={}",
            body.merchant_id,
            item.invoice_id,
            item.chain,
            item.asset,
            path_str,
            item.deposit_address,
            item.received_atomic
        );
    }
    println!("SWEEP_MANIFEST_VERIFIED_OK items={}", body.items.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_sign_and_verify_roundtrip_and_rejects_secret_manifest() {
        let dir = std::env::temp_dir().join(format!("cp_keygen_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        run_init_root(&dir, false).unwrap();

        let key_hex = fs::read_to_string(dir.join("root.ed25519.key")).unwrap();
        let mut seed = [0_u8; 32];
        hex::decode_to_slice(key_hex.trim(), &mut seed).unwrap();
        let root_pub_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());

        let non_zero_ton = TonAddress::new(0, [0x11_u8; 32]).to_non_bounceable_uq();
        let valid_toml = format!(
            r#"
version = 1
merchant_id = "accsell-test"
metadata_x25519_pubkey_hex = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
[active]
evm_addresses = ["0x9858EfFD232B4033E47d90003D41EC34EcaEda94"]
tron_addresses = ["TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"]
ton_addresses = ["{non_zero_ton}"]
"#
        );
        let wpath = dir.join("wallets.toml");
        let spath = dir.join("wallets.toml.sig");
        fs::write(&wpath, &valid_toml).unwrap();

        run_sign_wallets(&dir.join("root.ed25519.key"), &wpath, &spath).unwrap();
        run_verify_wallets(&root_pub_hex, &wpath, &spath).unwrap();

        // Tamper 1 address char -> MUST FAIL verification
        fs::write(&wpath, valid_toml.replace("accsell-test", "attacker-mod")).unwrap();
        assert!(run_verify_wallets(&root_pub_hex, &wpath, &spath).is_err());

        // Inject accidental xprv -> MUST FAIL validation before signing!
        let bad_xprv = format!(
            "{valid_toml}\nevm_xpub = \"xprv9s21ZrQH143K{}\"\n",
            "a".repeat(97)
        );
        fs::write(&wpath, bad_xprv).unwrap();
        assert!(run_sign_wallets(&dir.join("root.ed25519.key"), &wpath, &spath).is_err());

        // Fund-loss guards: burn EVM, official USDT contract, EVM-in-TRON, zero TON, zero X25519 -> ALL REJECTED!
        let bad_cases = [
            valid_toml.replace(
                "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
                "0x000000000000000000000000000000000000dEaD",
            ),
            valid_toml.replace(
                "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH",
                "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
            ),
            valid_toml.replace(
                "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH",
                "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
            ),
            valid_toml.replace(
                &non_zero_ton,
                "UQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJKZ",
            ),
            valid_toml.replace(
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                &"00".repeat(32),
            ),
        ];
        for bad in bad_cases {
            fs::write(&wpath, bad).unwrap();
            assert!(run_sign_wallets(&dir.join("root.ed25519.key"), &wpath, &spath).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn offline_sweep_manifest_verifier_accepts_clean_xpub_match_and_blocks_quarantined_or_tampered()
    {
        use ed25519_dalek::Signer as _;
        // Official BIP-32 public xpub (non-secret test vector)
        let evm_xpub = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
        let child1 = derive_evm_child(evm_xpub, 1).unwrap().to_eip55();

        let sk = SigningKey::from_bytes(&[0x33_u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let sign_payload = |payload_str: &str| -> String {
            let mut h = Sha256::new();
            h.update(SWEEP_MANIFEST_DOMAIN);
            h.update(u64::try_from(payload_str.len()).unwrap().to_be_bytes());
            h.update(payload_str.as_bytes());
            let d: [u8; 32] = h.finalize().into();
            hex::encode(sk.sign(&d).to_bytes())
        };

        // 1. Clean item matching airlock_evm_xpub/1 + fresh timestamp + expected merchant -> PASS!
        let now_ts = 1_770_000_500_i64;
        let clean_body = format!(
            r#"{{"version":1,"merchant_id":"accsell","generated_at_unix":{now_ts},"items":[{{"invoice_id":"inv_clean","chain":"base","asset":"USDC","deposit_address":"{child1}","airlock_status":"clean_ready_to_sweep","hd_derivation_index":1,"received_atomic":"10000000","risk_score":0}}]}}"#
        );
        let env_clean = serde_json::json!({
            "payload_json": clean_body,
            "server_pubkey_hex": pk_hex,
            "signature_hex": sign_payload(&clean_body),
            "item_count": 1
        })
        .to_string();
        verify_sweep_manifest_json(
            &pk_hex,
            &env_clean,
            Some(evm_xpub),
            None,
            Some("accsell"),
            3_600,
            now_ts + 60,
        )
        .unwrap();

        // 1b. Missing required xpub, wrong merchant_id, or stale manifest -> ALL REJECTED!
        assert!(
            verify_sweep_manifest_json(
                &pk_hex,
                &env_clean,
                None,
                None,
                Some("accsell"),
                3_600,
                now_ts + 60
            )
            .is_err()
        );
        assert!(
            verify_sweep_manifest_json(
                &pk_hex,
                &env_clean,
                Some(evm_xpub),
                None,
                Some("other-merchant"),
                3_600,
                now_ts + 60
            )
            .is_err()
        );
        assert!(
            verify_sweep_manifest_json(
                &pk_hex,
                &env_clean,
                Some(evm_xpub),
                None,
                Some("accsell"),
                3_600,
                now_ts + 7_200
            )
            .is_err()
        );

        // 2. Quarantined item even if signed by server -> REJECTED!
        let dirty_body = clean_body.replace("clean_ready_to_sweep", "quarantined_burned");
        let env_dirty = serde_json::json!({
            "payload_json": dirty_body,
            "server_pubkey_hex": pk_hex,
            "signature_hex": sign_payload(&dirty_body),
            "item_count": 1
        })
        .to_string();
        assert!(
            verify_sweep_manifest_json(
                &pk_hex,
                &env_dirty,
                Some(evm_xpub),
                None,
                Some("accsell"),
                3_600,
                now_ts + 60
            )
            .is_err()
        );

        // 3. Swapped address not matching airlock_evm_xpub/1 -> REJECTED!
        let swapped_body =
            clean_body.replace(&child1, "0x71C7656EC7ab88b098defB751B7401B5f6d8976F");
        let env_swapped = serde_json::json!({
            "payload_json": swapped_body,
            "server_pubkey_hex": pk_hex,
            "signature_hex": sign_payload(&swapped_body),
            "item_count": 1
        })
        .to_string();
        assert!(
            verify_sweep_manifest_json(
                &pk_hex,
                &env_swapped,
                Some(evm_xpub),
                None,
                Some("accsell"),
                3_600,
                now_ts + 60
            )
            .is_err()
        );
    }

    #[test]
    fn init_root_refuses_overwrite_without_force_and_allows_with_force() {
        let dir = std::env::temp_dir().join(format!("cp_keygen_force_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        run_init_root(&dir, false).unwrap();
        let orig_ed = fs::read_to_string(dir.join("root.ed25519.key")).unwrap();
        let orig_x = fs::read_to_string(dir.join("metadata.x25519.key")).unwrap();

        // Rerunning without --force MUST refuse and leave existing keys untouched!
        let err = run_init_root(&dir, false).unwrap_err();
        assert!(
            err.contains("refusing to overwrite"),
            "unexpected err: {err}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("root.ed25519.key")).unwrap(),
            orig_ed
        );
        assert_eq!(
            fs::read_to_string(dir.join("metadata.x25519.key")).unwrap(),
            orig_x
        );

        // Direct write_secret_file with force=false MUST also fail with O_EXCL (AlreadyExists).
        assert!(write_secret_file(&dir.join("root.ed25519.key"), "bad\n", false).is_err());
        assert_eq!(
            fs::read_to_string(dir.join("root.ed25519.key")).unwrap(),
            orig_ed
        );

        // Rerunning with --force succeeds and overwrites cleanly.
        run_init_root(&dir, true).unwrap();
        let new_ed = fs::read_to_string(dir.join("root.ed25519.key")).unwrap();
        assert_ne!(new_ed, orig_ed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_manifest_rejects_bidirectional_xpub_static_contamination() {
        // Official public BIP-32/44 non-secret test vectors
        let evm_xpub = "xpub6EF8jXqFeFEW5bwMU7RpQtHkzE4KJxcqJtvkCjJumzW8CPpacXkb92ek4WzLQXjL93HycJwTPUAcuNxCqFPKKU5m5Z2Vq4nCyh5CyPeBFFr";
        let tron_xpub = "xpub6EuK4CZWW5urEHdwAVDdDw327danAtccFcrXYvgf1DHrPXRwErt36xStQ2PNhn4hpwzPbzJ8pJVpewgChRnSs59q5Ay61GCfQZKUe71gbLq";
        let evm_child_63 = derive_evm_child(evm_xpub, 63).unwrap().to_eip55();
        let evm_child_12 = derive_evm_child(evm_xpub, 12).unwrap().to_eip55();
        let tron_child_63 = derive_tron_child(tron_xpub, 63).unwrap().to_base58();
        let tron_child_7 = derive_tron_child(tron_xpub, 7).unwrap().to_base58();

        let base_hdr = r#"
version = 1
merchant_id = "accsell-test"
metadata_x25519_pubkey_hex = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
"#;

        // 1. active.evm_xpub derives an address present in airlock.evm_addresses (index 63) -> REJECT!
        let m1 = format!(
            "{base_hdr}\n[active]\nevm_xpub = \"{evm_xpub}\"\n[airlock]\nevm_addresses = [\"{evm_child_63}\"]\n"
        );
        assert!(
            validate_manifest_text(&m1)
                .unwrap_err()
                .contains("CONTAMINATION REJECTION")
        );

        // 2. airlock.evm_xpub derives an address present in active.evm_addresses (index 12) -> REJECT!
        let m2 = format!(
            "{base_hdr}\n[active]\nevm_addresses = [\"{evm_child_12}\"]\n[airlock]\nevm_xpub = \"{evm_xpub}\"\n"
        );
        assert!(
            validate_manifest_text(&m2)
                .unwrap_err()
                .contains("CONTAMINATION REJECTION")
        );

        // 3. active.tron_xpub derives an address present in airlock.tron_addresses (index 63) -> REJECT!
        let m3 = format!(
            "{base_hdr}\n[active]\ntron_xpub = \"{tron_xpub}\"\n[airlock]\ntron_addresses = [\"{tron_child_63}\"]\n"
        );
        assert!(
            validate_manifest_text(&m3)
                .unwrap_err()
                .contains("CONTAMINATION REJECTION")
        );

        // 4. airlock.tron_xpub derives an address present in active.tron_addresses (index 7) -> REJECT!
        let m4 = format!(
            "{base_hdr}\n[active]\ntron_addresses = [\"{tron_child_7}\"]\n[airlock]\ntron_xpub = \"{tron_xpub}\"\n"
        );
        assert!(
            validate_manifest_text(&m4)
                .unwrap_err()
                .contains("CONTAMINATION REJECTION")
        );

        // 5. Completely disjoint active xpub + airlock static address -> PASS!
        let m_ok = format!(
            "{base_hdr}\n[active]\nevm_xpub = \"{evm_xpub}\"\n[airlock]\nevm_addresses = [\"0x71C7656EC7ab88b098defB751B7401B5f6d8976F\"]\n"
        );
        validate_manifest_text(&m_ok).unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sweep_manifest_enforces_risk_score_bounds_and_explicit_chain_allowlist() {
        use ed25519_dalek::Signer as _;

        let evm_xpub = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
        let tron_xpub = "xpub6EuK4CZWW5urEHdwAVDdDw327danAtccFcrXYvgf1DHrPXRwErt36xStQ2PNhn4hpwzPbzJ8pJVpewgChRnSs59q5Ay61GCfQZKUe71gbLq";
        let evm_child = derive_evm_child(evm_xpub, 2).unwrap().to_eip55();
        let tron_child = derive_tron_child(tron_xpub, 3).unwrap().to_base58();

        let sk = SigningKey::from_bytes(&[0x44_u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let now_ts = 1_770_000_500_i64;

        let make_signed = |chain: &str, addr: &str, hd_idx: Option<i32>, risk: Option<i16>| {
            let body = serde_json::json!({
                "version": 1,
                "merchant_id": "accsell",
                "generated_at_unix": now_ts,
                "items": [{
                    "invoice_id": "inv_1",
                    "chain": chain,
                    "asset": "USDT",
                    "deposit_address": addr,
                    "airlock_status": "clean_ready_to_sweep",
                    "hd_derivation_index": hd_idx,
                    "received_atomic": "1000000",
                    "risk_score": risk
                }]
            })
            .to_string();
            let mut h = Sha256::new();
            h.update(SWEEP_MANIFEST_DOMAIN);
            h.update(u64::try_from(body.len()).unwrap().to_be_bytes());
            h.update(body.as_bytes());
            let d: [u8; 32] = h.finalize().into();
            let sig_hex = hex::encode(sk.sign(&d).to_bytes());
            serde_json::json!({
                "payload_json": body,
                "server_pubkey_hex": pk_hex,
                "signature_hex": sig_hex,
                "item_count": 1
            })
            .to_string()
        };

        // Risk score boundary: 0 and 29 pass; None, -1, and 30 MUST fail!
        verify_sweep_manifest_json(
            &pk_hex,
            &make_signed("ethereum", &evm_child, Some(2), Some(29)),
            Some(evm_xpub),
            Some(tron_xpub),
            Some("accsell"),
            3_600,
            now_ts + 10,
        )
        .unwrap();
        for bad_risk in [None, Some(-1), Some(30)] {
            let err = verify_sweep_manifest_json(
                &pk_hex,
                &make_signed("ethereum", &evm_child, Some(2), bad_risk),
                Some(evm_xpub),
                Some(tron_xpub),
                Some("accsell"),
                3_600,
                now_ts + 10,
            )
            .unwrap_err();
            assert!(
                err.contains("AML REJECTION"),
                "unexpected err for {bad_risk:?}: {err}"
            );
        }

        // Valid allowlisted TRON chain passes
        verify_sweep_manifest_json(
            &pk_hex,
            &make_signed("tron", &tron_child, Some(3), Some(0)),
            Some(evm_xpub),
            Some(tron_xpub),
            Some("accsell"),
            3_600,
            now_ts + 10,
        )
        .unwrap();

        // Valid clean TON pool item passes (compatible with mixed TON/EVM Mode A manifest exports)
        let ton_pool_addr = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
        verify_sweep_manifest_json(
            &pk_hex,
            &make_signed("ton", ton_pool_addr, None, Some(0)),
            Some(evm_xpub),
            Some(tron_xpub),
            Some("accsell"),
            3_600,
            now_ts + 10,
        )
        .unwrap();
        // TON with BIP-32 HD index or invalid TON address MUST fail
        let ton_hd_err = verify_sweep_manifest_json(
            &pk_hex,
            &make_signed("ton", ton_pool_addr, Some(2), Some(0)),
            Some(evm_xpub),
            Some(tron_xpub),
            Some("accsell"),
            3_600,
            now_ts + 10,
        )
        .unwrap_err();
        assert!(ton_hd_err.contains("SECURITY REJECTION"), "{ton_hd_err}");
        let ton_bad_addr_err = verify_sweep_manifest_json(
            &pk_hex,
            &make_signed("ton", &evm_child, None, Some(0)),
            Some(evm_xpub),
            Some(tron_xpub),
            Some("accsell"),
            3_600,
            now_ts + 10,
        )
        .unwrap_err();
        assert!(
            ton_bad_addr_err.contains("INVALID TON POOL ADDRESS"),
            "{ton_bad_addr_err}"
        );

        // Unsupported chains (both HD and pool) MUST fail instead of falling through to EVM!
        for bad_chain in ["solana", "bitcoin", "Ethereum", "TRON"] {
            for hd_idx in [Some(2), None] {
                let err = verify_sweep_manifest_json(
                    &pk_hex,
                    &make_signed(bad_chain, &evm_child, hd_idx, Some(0)),
                    Some(evm_xpub),
                    Some(tron_xpub),
                    Some("accsell"),
                    3_600,
                    now_ts + 10,
                )
                .unwrap_err();
                assert!(
                    err.contains("UNSUPPORTED CHAIN REJECTION"),
                    "unexpected err for {bad_chain}/{hd_idx:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn offline_sign_and_verify_validate_ton_jetton_wallets_in_active_and_airlock() {
        let dir = std::env::temp_dir().join(format!(
            "cp_keygen_jetton_wallets_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        run_init_root(&dir, false).unwrap();

        let key_path = dir.join("root.ed25519.key");
        let key_hex = fs::read_to_string(&key_path).unwrap();
        let mut seed = [0_u8; 32];
        hex::decode_to_slice(key_hex.trim(), &mut seed).unwrap();
        let sk = SigningKey::from_bytes(&seed);
        let root_pub_hex = hex::encode(sk.verifying_key().to_bytes());

        let cold_ton = TonAddress::new(0, [0x11_u8; 32]).to_non_bounceable_uq();
        let valid_jetton_active = TonAddress::new(0, [0x22_u8; 32]).to_non_bounceable_uq();
        let valid_jetton_airlock = TonAddress::new(0, [0x33_u8; 32]).to_non_bounceable_uq();
        let valid_toml = format!(
            r#"
version = 2
merchant_id = "accsell-jetton"
metadata_x25519_pubkey_hex = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

[active]
ton_addresses = ["{cold_ton}"]
ton_jetton_wallets = ["{valid_jetton_active}"]

[airlock]
ton_jetton_wallets = ["{valid_jetton_airlock}"]
"#
        );
        let wpath = dir.join("wallets.toml");
        let spath = dir.join("wallets.toml.sig");
        fs::write(&wpath, &valid_toml).unwrap();
        run_sign_wallets(&key_path, &wpath, &spath).unwrap();
        run_verify_wallets(&root_pub_hex, &wpath, &spath).unwrap();

        // Malformed, zero, and testnet entries in [active] or [airlock] ton_jetton_wallets
        // must be rejected by both `sign-wallets` and `verify-wallets`.
        let bad_manifests = [
            valid_toml.replace(&valid_jetton_active, "not-a-ton-address"),
            valid_toml.replace(&valid_jetton_airlock, "not-a-ton-address"),
            valid_toml.replace(
                &valid_jetton_airlock,
                "UQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJKZ",
            ),
            // Valid-CRC16 non-zero testnet tag (0xD1 -> 0Q...) must be rejected by TonAddress::parse.
            valid_toml.replace(
                &valid_jetton_active,
                "0QAiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiInuN",
            ),
        ];
        for bad in bad_manifests {
            fs::write(&wpath, &bad).unwrap();
            assert!(
                run_sign_wallets(&key_path, &wpath, &spath).is_err(),
                "sign-wallets must reject invalid ton_jetton_wallets"
            );
            // Even if signed directly with the root key, `verify-wallets` must still reject it.
            let raw_sig = sign_wallet_manifest(&sk, bad.as_bytes());
            fs::write(&spath, format!("{}\n", hex::encode(raw_sig))).unwrap();
            assert!(
                run_verify_wallets(&root_pub_hex, &wpath, &spath).is_err(),
                "verify-wallets must reject invalid ton_jetton_wallets"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

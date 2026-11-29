//! Air-gapped Merchant CLI for `cryptopay-gateway`.
//!
//! Runs strictly on the merchant's offline machine — NEVER deployed to the live VPS!
//! Generates Merchant Root Ed25519 + Metadata X25519 keypairs, validates & signs
//! `wallets.toml` -> `wallets.toml.sig`, and verifies watch-only `xpub` derivations.

use std::fs;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use cryptopay_crypto::{
    derive_evm_child, derive_tron_child, is_valid_x25519_pubkey, reject_secret_material,
    sign_wallet_manifest, verify_wallet_manifest,
};
use cryptopay_types::{EvmAddress, TonAddress, TronAddress, is_official_token_contract};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(name = "cryptopay-offline-keygen", about = "Air-gapped Merchant Root & Wallet Manifest CLI")]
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
}

#[derive(Debug, Deserialize)]
struct WalletManifest {
    version: u32,
    merchant_id: String,
    metadata_x25519_pubkey_hex: String,
    active: WalletSet,
    #[serde(default)]
    retired_watch_only: WalletSet,
}

#[derive(Debug, Default, Deserialize)]
struct WalletSet {
    #[serde(default)]
    evm_addresses: Vec<String>,
    #[serde(default)]
    tron_addresses: Vec<String>,
    #[serde(default)]
    ton_addresses: Vec<String>,
    evm_xpub: Option<String>,
    tron_xpub: Option<String>,
}

fn main() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::InitRoot { out_dir } => run_init_root(&out_dir),
        Command::SignWallets { root_key, input, output } => run_sign_wallets(&root_key, &input, &output),
        Command::VerifyWallets { root_pubkey_hex, input, sig } => {
            run_verify_wallets(&root_pubkey_hex, &input, &sig)
        }
        Command::DeriveSample { xpub, count } => run_derive_sample(&xpub, count),
    }
}

fn write_secret_file(path: &Path, contents: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
        f.write_all(contents.as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents).map_err(|e| format!("failed to write {}: {e}", path.display()))
    }
}

fn validate_manifest_text(text: &str) -> Result<WalletManifest, String> {
    reject_secret_material(text).map_err(|e| format!("SECURITY REJECTION: {e}"))?;
    let manifest: WalletManifest = toml::from_str(text).map_err(|e| format!("TOML parse error: {e}"))?;
    if manifest.version != 1 {
        return Err(format!("unsupported wallets.toml version: {}", manifest.version));
    }
    if manifest.merchant_id.trim().is_empty() {
        return Err("merchant_id must not be empty".to_owned());
    }
    let mut meta_pub = [0_u8; 32];
    hex::decode_to_slice(manifest.metadata_x25519_pubkey_hex.trim(), &mut meta_pub)
        .map_err(|_| "metadata_x25519_pubkey_hex must be 64 hex chars".to_owned())?;
    if !is_valid_x25519_pubkey(&meta_pub) {
        return Err("SECURITY REJECTION: metadata_x25519_pubkey_hex is zero or low-order Curve25519 point".to_owned());
    }

    for set in [&manifest.active, &manifest.retired_watch_only] {
        for addr in &set.evm_addresses {
            let parsed = EvmAddress::parse(addr).map_err(|e| format!("invalid EVM address '{addr}': {e}"))?;
            if parsed.is_known_burn() {
                return Err(format!("FUND-LOSS REJECTION: burn/zero EVM address '{addr}' is forbidden"));
            }
            if is_official_token_contract(addr) {
                return Err(format!("FUND-LOSS REJECTION: token contract '{addr}' cannot be used as deposit wallet"));
            }
        }
        for addr in &set.tron_addresses {
            let parsed = TronAddress::parse_base58(addr).map_err(|e| format!("invalid TRON Base58 address '{addr}': {e}"))?;
            if parsed.is_zero() {
                return Err(format!("FUND-LOSS REJECTION: zero TRON address '{addr}' is forbidden"));
            }
            if is_official_token_contract(addr) {
                return Err(format!("FUND-LOSS REJECTION: token contract '{addr}' cannot be used as deposit wallet"));
            }
        }
        for addr in &set.ton_addresses {
            let parsed = TonAddress::parse(addr).map_err(|e| format!("invalid TON mainnet address '{addr}': {e}"))?;
            if parsed.is_zero() {
                return Err(format!("FUND-LOSS REJECTION: zero TON address '{addr}' is forbidden"));
            }
            if is_official_token_contract(addr) {
                return Err(format!("FUND-LOSS REJECTION: token contract '{addr}' cannot be used as deposit wallet"));
            }
        }
        if let Some(xpub) = &set.evm_xpub {
            derive_evm_child(xpub, 0).map_err(|e| format!("invalid evm_xpub: {e}"))?;
        }
        if let Some(xpub) = &set.tron_xpub {
            derive_tron_child(xpub, 0).map_err(|e| format!("invalid tron_xpub: {e}"))?;
        }
    }
    Ok(manifest)
}

fn run_init_root(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir failed: {e}"))?;

    let mut ed_seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *ed_seed).map_err(|_| "OS CSPRNG failed".to_owned())?;
    let signing_key = SigningKey::from_bytes(&ed_seed);
    let root_pubkey = signing_key.verifying_key().to_bytes();

    let mut x_seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *x_seed).map_err(|_| "OS CSPRNG failed".to_owned())?;
    let meta_pubkey = *X25519PublicKey::from(&X25519StaticSecret::from(*x_seed)).as_bytes();

    let ed_key_path = out_dir.join("root.ed25519.key");
    let x_key_path = out_dir.join("metadata.x25519.key");
    write_secret_file(&ed_key_path, &format!("{}\n", hex::encode(*ed_seed)))?;
    write_secret_file(&x_key_path, &format!("{}\n", hex::encode(*x_seed)))?;

    println!("OFFLINE_ROOT_ED25519_PUBKEY_HEX={}", hex::encode(root_pubkey));
    println!("OFFLINE_METADATA_X25519_PUBKEY_HEX={}", hex::encode(meta_pubkey));
    println!("Keep {} and {} strictly OFFLINE (never upload to VPS).", ed_key_path.display(), x_key_path.display());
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
    hex::decode_to_slice(&*key_hex, &mut *seed).map_err(|_| "root key must be 64 hex chars".to_owned())?;
    let sk = SigningKey::from_bytes(&seed);

    let manifest_bytes = fs::read(input).map_err(|e| format!("read wallets.toml failed: {e}"))?;
    let manifest_str = std::str::from_utf8(&manifest_bytes).map_err(|_| "wallets.toml must be UTF-8".to_owned())?;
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
    let sig_hex = fs::read_to_string(sig_path)
        .map_err(|e| format!("read sig failed: {e}"))?;
    let mut sig = [0_u8; 64];
    hex::decode_to_slice(sig_hex.trim(), &mut sig)
        .map_err(|_| "sig must be 128 hex chars".to_owned())?;

    let manifest_bytes = fs::read(input).map_err(|e| format!("read wallets.toml failed: {e}"))?;
    let manifest_str = std::str::from_utf8(&manifest_bytes).map_err(|_| "wallets.toml must be UTF-8".to_owned())?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_sign_and_verify_roundtrip_and_rejects_secret_manifest() {
        let dir = std::env::temp_dir().join(format!("cp_keygen_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        run_init_root(&dir).unwrap();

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
        let bad_xprv = format!("{valid_toml}\nevm_xpub = \"xprv9s21ZrQH143K{}\"\n", "a".repeat(97));
        fs::write(&wpath, bad_xprv).unwrap();
        assert!(run_sign_wallets(&dir.join("root.ed25519.key"), &wpath, &spath).is_err());

        // Fund-loss guards: burn EVM, official USDT contract, EVM-in-TRON, zero TON, zero X25519 -> ALL REJECTED!
        let bad_cases = [
            valid_toml.replace("0x9858EfFD232B4033E47d90003D41EC34EcaEda94", "0x000000000000000000000000000000000000dEaD"),
            valid_toml.replace("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"),
            valid_toml.replace("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH", "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"),
            valid_toml.replace(&non_zero_ton, "UQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJKZ"),
            valid_toml.replace("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", &"00".repeat(32)),
        ];
        for bad in bad_cases {
            fs::write(&wpath, bad).unwrap();
            assert!(run_sign_wallets(&dir.join("root.ed25519.key"), &wpath, &spath).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

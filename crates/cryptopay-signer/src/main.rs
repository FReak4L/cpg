//! Isolated loopback-only daemon for `cryptopay-signer` (Mode B opt-in Airlock Auto-Sweep).
//!
//! Binds strictly to loopback (`127.0.0.1` / `::1`), eagerly validates every loaded private key,
//! and refuses to start unless `wallets.toml` + `wallets.toml.sig` cryptographically verify
//! against `CRYPTOPAY_ROOT_PUBKEY_HEX`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use cryptopay_signer::{
    DestinationPinnedSigner, SignerError, SignerKeyMaterial, VerifiedColdVaultPolicy,
    build_signer_router,
};
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "cryptopay-signer",
    about = "Isolated destination-pinned Mode B Airlock auto-sweep signer"
)]
struct Cli {
    /// Loopback bind address (default: env `CRYPTOPAY_SIGNER_BIND` or `127.0.0.1:8099`).
    #[arg(long)]
    bind: Option<SocketAddr>,

    /// Path to offline-signed `wallets.toml` (default: env `CRYPTOPAY_WALLETS_TOML` or `wallets.toml`).
    #[arg(long)]
    wallets_toml: Option<PathBuf>,

    /// Path to Ed25519 signature `wallets.toml.sig` (default: env `CRYPTOPAY_WALLETS_SIG` or `wallets.toml.sig`).
    #[arg(long)]
    wallets_sig: Option<PathBuf>,

    /// Pinned Merchant Root Ed25519 public key (64 hex chars; default: env `CRYPTOPAY_ROOT_PUBKEY_HEX`).
    #[arg(long)]
    root_pubkey_hex: Option<String>,

    /// Durable file path for sliding 24h `GasTopUp` reservation ledger (default: env `CRYPTOPAY_SIGNER_GAS_LEDGER_PATH` or `signer-gas-ledger.json`).
    #[arg(long)]
    gas_ledger: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), SignerError> {
    let cli = Cli::parse();
    let bind: SocketAddr = match cli.bind {
        Some(addr) => addr,
        None => std::env::var("CRYPTOPAY_SIGNER_BIND")
            .unwrap_or_else(|_| "127.0.0.1:8099".to_owned())
            .parse()
            .map_err(|_| SignerError::Transport("invalid CRYPTOPAY_SIGNER_BIND".to_owned()))?,
    };
    if !bind.ip().is_loopback() {
        return Err(SignerError::Transport(
            "cryptopay-signer refuses non-loopback bind address (must be 127.0.0.1 or ::1)"
                .to_owned(),
        ));
    }

    let root_pubkey_hex = match cli.root_pubkey_hex {
        Some(v) => v,
        None => std::env::var("CRYPTOPAY_ROOT_PUBKEY_HEX").map_err(|_| {
            SignerError::ManifestVerification("CRYPTOPAY_ROOT_PUBKEY_HEX is required")
        })?,
    };
    let mut root_pk = [0_u8; 32];
    hex::decode_to_slice(root_pubkey_hex.trim(), &mut root_pk)
        .map_err(|_| SignerError::ManifestVerification("invalid root_pubkey_hex"))?;

    let wallets_toml = cli.wallets_toml.unwrap_or_else(|| {
        PathBuf::from(
            std::env::var("CRYPTOPAY_WALLETS_TOML").unwrap_or_else(|_| "wallets.toml".to_owned()),
        )
    });
    let wallets_sig = cli.wallets_sig.unwrap_or_else(|| {
        PathBuf::from(
            std::env::var("CRYPTOPAY_WALLETS_SIG")
                .unwrap_or_else(|_| "wallets.toml.sig".to_owned()),
        )
    });

    let manifest_bytes = std::fs::read(&wallets_toml)
        .map_err(|e| SignerError::Transport(format!("failed to read wallets.toml: {e}")))?;
    let sig_hex = std::fs::read_to_string(&wallets_sig)
        .map_err(|e| SignerError::Transport(format!("failed to read wallets.toml.sig: {e}")))?;
    let mut sig_bytes = [0_u8; 64];
    hex::decode_to_slice(sig_hex.trim(), &mut sig_bytes)
        .map_err(|_| SignerError::ManifestVerification("invalid wallets.toml.sig hex"))?;

    let policy = VerifiedColdVaultPolicy::load_verified(&root_pk, &manifest_bytes, &sig_bytes)?;

    let keys = SignerKeyMaterial {
        airlock_secp256k1_key: load_opt_32b_env("CRYPTOPAY_SIGNER_SECP256K1_KEY_HEX")?,
        gas_tank_secp256k1_key: load_opt_32b_env("CRYPTOPAY_SIGNER_GAS_TANK_SECP256K1_KEY_HEX")?,
        airlock_ton_ed25519_seed: load_opt_32b_env("CRYPTOPAY_SIGNER_TON_ED25519_SEED_HEX")?,
        gas_tank_ton_ed25519_seed: load_opt_32b_env(
            "CRYPTOPAY_SIGNER_GAS_TANK_TON_ED25519_SEED_HEX",
        )?,
    };

    let gas_ledger = cli.gas_ledger.unwrap_or_else(|| {
        PathBuf::from(
            std::env::var("CRYPTOPAY_SIGNER_GAS_LEDGER_PATH")
                .unwrap_or_else(|_| "signer-gas-ledger.json".to_owned()),
        )
    });

    // Eagerly validates every configured secp256k1 key & restores unexpired 24h GasTopUp reservations before binding `/healthz`!
    let signer = Arc::new(DestinationPinnedSigner::new_with_ledger(
        policy,
        keys,
        Some(gas_ledger),
    )?);
    let app = build_signer_router(signer);
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| SignerError::Transport(format!("bind failed: {e}")))?;
    axum::serve(listener, app)
        .await
        .map_err(|e| SignerError::Transport(format!("serve failed: {e}")))?;
    Ok(())
}

fn load_opt_32b_env(var: &str) -> Result<Option<[u8; 32]>, SignerError> {
    let Ok(raw) = std::env::var(var) else {
        return Ok(None);
    };
    let secret = Zeroizing::new(raw);
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let hex_body = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let mut out = [0_u8; 32];
    hex::decode_to_slice(hex_body, &mut out)
        .map_err(|_| SignerError::Signing("invalid 32-byte hex key material in env"))?;
    Ok(Some(out))
}

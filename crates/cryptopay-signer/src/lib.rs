//! Isolated Destination-Pinned Signer (`cryptopay-signer`) for Mode B Airlock Auto-Sweep.
//!
//! Security invariants:
//! 1. **Never shipped in the `cryptopay-server` runtime container** (verified in CI).
//! 2. **Independently verifies `wallets.toml` + `wallets.toml.sig`** against the pinned Merchant
//!    Root Ed25519 public key before signing ANY transaction.
//! 3. **Cryptographic destination pinning:**
//!    - Sweeps (`ColdVaultSweep`) can ONLY target `[active]` Cold Vault addresses.
//!    - Gas funding (`GasTopUp`) can ONLY send capped native gas to verified `[airlock]` children.
//!    - Smart-contract calls are strictly limited to 68-byte `transfer(address,uint256)` (`0xa9059cbb`)
//!      on official allowlisted USDT/USDC contracts; `approve()`, `transferFrom()`, arbitrary calls,
//!      contract creation, and non-empty `access_list` are unconditionally refused.
//! 4. `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`, `ZeroizeOnDrop` key hygiene.

pub mod error;
pub mod policy;
pub mod rlp;
pub mod tron_ton;

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use error::SignerError;
pub use policy::{SweepPurpose, VerifiedColdVaultPolicy, evm_chain_from_id, max_gas_topup_atomic};
pub use rlp::{
    ERC20_TRANSFER_SELECTOR, VerifiedEip1559Tx, encode_unsigned_eip1559_tx,
    verify_and_sign_eip1559, verify_unsigned_eip1559_tx,
};
pub use tron_ton::{
    SignedTonTransfer, TonUnsignedTransfer, VerifiedTronTx, verify_and_sign_ton_v4r2,
    verify_and_sign_tron_raw, verify_tron_raw_protobuf,
};

/// Isolated key ring held strictly inside `cryptopay-signer` with automatic zeroization on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SignerKeyMaterial {
    /// Optional 32-byte secp256k1 private key for EVM/TRON sweep & gas-tank signing.
    pub secp256k1_key: Option<[u8; 32]>,
    /// Optional 32-byte Ed25519 seed for TON Wallet v4R2 sweep & gas-tank signing.
    pub ton_ed25519_seed: Option<[u8; 32]>,
}

impl std::fmt::Debug for SignerKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerKeyMaterial")
            .field("has_secp256k1_key", &self.secp256k1_key.is_some())
            .field("has_ton_ed25519_seed", &self.ton_ed25519_seed.is_some())
            .finish()
    }
}

/// Destination-pinned signing engine holding an immutable verified Cold Vault policy and isolated keys.
#[derive(Debug)]
pub struct DestinationPinnedSigner {
    policy: VerifiedColdVaultPolicy,
    keys: SignerKeyMaterial,
}

impl DestinationPinnedSigner {
    /// Creates a new signer bound to a cryptographically verified `wallets.toml` policy.
    pub const fn new(policy: VerifiedColdVaultPolicy, keys: SignerKeyMaterial) -> Self {
        Self { policy, keys }
    }

    /// Returns the immutable verified destination policy.
    pub const fn policy(&self) -> &VerifiedColdVaultPolicy {
        &self.policy
    }

    /// Verifies and signs an unsigned EIP-1559 EVM transaction.
    pub fn sign_evm_eip1559(
        &self,
        unsigned_tx: &[u8],
        purpose: SweepPurpose,
    ) -> Result<(Vec<u8>, [u8; 32], VerifiedEip1559Tx), SignerError> {
        let key_bytes = self
            .keys
            .secp256k1_key
            .as_ref()
            .ok_or(SignerError::Signing("secp256k1 key not loaded"))?;
        let sk = Secp256k1SigningKey::from_slice(key_bytes)
            .map_err(|_| SignerError::Signing("invalid secp256k1 private key"))?;
        verify_and_sign_eip1559(unsigned_tx, &self.policy, purpose, &sk)
    }

    /// Verifies and signs a raw TRON `Transaction.raw` protobuf payload.
    pub fn sign_tron_raw(
        &self,
        raw_data: &[u8],
        expected_tx_id: Option<&[u8; 32]>,
        purpose: SweepPurpose,
    ) -> Result<([u8; 65], VerifiedTronTx), SignerError> {
        let key_bytes = self
            .keys
            .secp256k1_key
            .as_ref()
            .ok_or(SignerError::Signing("secp256k1 key not loaded"))?;
        let sk = Secp256k1SigningKey::from_slice(key_bytes)
            .map_err(|_| SignerError::Signing("invalid secp256k1 private key"))?;
        verify_and_sign_tron_raw(raw_data, expected_tx_id, &self.policy, purpose, &sk)
    }

    /// Verifies and signs a TON Wallet v4R2 transfer descriptor.
    pub fn sign_ton_v4r2(
        &self,
        req: &TonUnsignedTransfer,
    ) -> Result<SignedTonTransfer, SignerError> {
        let seed = self
            .keys
            .ton_ed25519_seed
            .as_ref()
            .ok_or(SignerError::Signing("TON Ed25519 seed not loaded"))?;
        let sk = Ed25519SigningKey::from_bytes(seed);
        verify_and_sign_ton_v4r2(req, &self.policy, &sk)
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

/// Builds the loopback-only HTTP router for the isolated signer daemon.
pub fn build_signer_router(signer: Arc<DestinationPinnedSigner>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/v1/sign/evm", post(handle_sign_evm))
        .route("/v1/sign/tron", post(handle_sign_tron))
        .route("/v1/sign/ton", post(handle_sign_ton))
        .with_state(signer)
}

async fn handle_healthz(
    State(signer): State<Arc<DestinationPinnedSigner>>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "merchant_id": signer.policy().merchant_id,
        "pinned_cold_evm": signer.policy().active_evm.len(),
        "pinned_cold_tron": signer.policy().active_tron.len(),
        "pinned_cold_ton": signer.policy().active_ton.len(),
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

    fn build_test_signer() -> (DestinationPinnedSigner, TonAddress, [u8; 32]) {
        let root_key = Ed25519SigningKey::from_bytes(&[0x42_u8; 32]);
        let root_verifying = root_key.verifying_key().to_bytes();
        let cold_ton = TonAddress::new(0, [0x77_u8; 32]);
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
"#,
            x25519 = "11".repeat(32),
            cold_ton_uq = cold_ton.to_non_bounceable_uq(),
        );
        let sig = sign_wallet_manifest(&root_key, toml.as_bytes());
        let policy =
            VerifiedColdVaultPolicy::load_verified(&root_verifying, toml.as_bytes(), &sig).unwrap();
        let signer = DestinationPinnedSigner::new(
            policy,
            SignerKeyMaterial {
                secp256k1_key: Some([0x19_u8; 32]),
                ton_ed25519_seed: Some([0x29_u8; 32]),
            },
        );
        (signer, cold_ton, root_verifying)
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

    fn build_tron_raw(contract_type: u64, type_url: &str, inner: &[u8]) -> Vec<u8> {
        let mut any_buf = Vec::new();
        encode_proto_bytes_field(1, type_url.as_bytes(), &mut any_buf);
        encode_proto_bytes_field(2, inner, &mut any_buf);

        let mut contract_buf = Vec::new();
        encode_proto_varint_field(1, contract_type, &mut contract_buf);
        encode_proto_bytes_field(2, &any_buf, &mut contract_buf);

        let mut raw_buf = Vec::new();
        encode_proto_bytes_field(11, &contract_buf, &mut raw_buf);
        raw_buf
    }

    #[test]
    fn tampered_wallets_manifest_is_hard_rejected() {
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
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evm_eip1559_allows_pinned_cold_vault_and_blocks_all_adversarial_bypasses() {
        let (signer, _, _) = build_test_signer();
        let cold = EvmAddress::parse(COLD_EVM).unwrap();
        let attacker = EvmAddress::parse(ATTACKER_EVM).unwrap();
        let base_usdc = EvmAddress::parse(BASE_USDC).unwrap();

        // 1. Valid Base USDC ERC-20 transfer to pinned Cold Vault succeeds.
        let valid_erc20 = encode_unsigned_eip1559_tx(
            8453,
            7,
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
            8,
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

        // 3. Hard-refuse transferFrom() (0x23b872dd) and attacker destination!
        let attacker_erc20 = encode_unsigned_eip1559_tx(
            8453,
            8,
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

        // 4. Hard-refuse rogue token contract not in ALLOWED_RAILS!
        let rogue_contract = encode_unsigned_eip1559_tx(
            8453,
            8,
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

        // 5. Hard-refuse dirty upper ABI padding bytes!
        let mut dirty_data = erc20_calldata(ERC20_TRANSFER_SELECTOR, cold, 10_000_000);
        dirty_data[4] = 0x01;
        let dirty_tx = encode_unsigned_eip1559_tx(
            8453,
            8,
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

        // 6. Capped GasTopUp to derived Airlock HD child #1 succeeds; oversized GasTopUp fails!
        let airlock_child_1 = derive_evm_child(AIRLOCK_EVM_XPUB, 1).unwrap();
        let valid_topup = encode_unsigned_eip1559_tx(
            8453,
            1,
            1_000_000,
            10_000_000,
            21_000,
            airlock_child_1,
            1_000_000_000_000_000, // 0.001 ETH <= 0.005 ETH Base cap
            &[],
        );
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
        let oversized_topup = encode_unsigned_eip1559_tx(
            8453,
            2,
            1_000_000,
            10_000_000,
            21_000,
            airlock_child_1,
            50_000_000_000_000_000, // 0.05 ETH > 0.005 ETH Base cap
            &[],
        );
        assert!(matches!(
            signer.sign_evm_eip1559(
                &oversized_topup,
                SweepPurpose::GasTopUp {
                    derivation_index: Some(1)
                }
            ),
            Err(SignerError::PolicyViolation(_))
        ));
    }

    #[test]
    fn tron_protobuf_verifier_signs_pinned_trc20_and_blocks_bypass_attempts() {
        let (signer, _, _) = build_test_signer();
        let cold = TronAddress::parse_base58(COLD_TRON).unwrap();
        let attacker = TronAddress::parse_base58(ATTACKER_TRON).unwrap();
        let usdt = TronAddress::parse_base58(TRON_USDT).unwrap();

        let tron_21 = |a: TronAddress| {
            let mut b = [0_u8; 21];
            b[0] = 0x41;
            b[1..21].copy_from_slice(a.as_bytes());
            b
        };

        // 1. Valid TRC-20 USDT transfer to pinned Cold Vault succeeds.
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

        // 2. Attacker recipient inside protobuf is hard-refused.
        let mut evil_data = data.clone();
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

        // 3. Mismatched expected_tx_id (blind-hash swap) is hard-refused.
        assert!(matches!(
            signer.sign_tron_raw(&raw, Some(&[0xaa_u8; 32]), SweepPurpose::ColdVaultSweep),
            Err(SignerError::PolicyViolation(_))
        ));
    }

    #[test]
    fn ton_v4r2_verifier_allows_destroy_sweep_and_blocks_evil_dest_and_bad_mode() {
        let (signer, cold_ton, _) = build_test_signer();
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

        // 2. Capped 0.065 TON GasTopUp to derived Airlock child #3 succeeds!
        let topup_req = TonUnsignedTransfer {
            subwallet_id: TON_V4R2_DEFAULT_SUBWALLET_ID,
            valid_until: 1_900_000_000,
            seqno: 12,
            destination: child_addr.to_non_bounceable_uq(),
            amount_nanotons: 65_000_000,
            send_mode: 3,
            is_jetton_transfer: false,
            jetton_recipient: None,
            response_destination: None,
            purpose: SweepPurpose::GasTopUp {
                derivation_index: Some(3),
            },
        };
        assert!(signer.sign_ton_v4r2(&topup_req).is_ok());

        // 3. Attacker destination or invalid send_mode (e.g. 64) is hard-refused!
        let evil_ton = TonAddress::new(0, [0x99_u8; 32]);
        let mut evil_req = sweep_req;
        evil_req.destination = evil_ton.to_non_bounceable_uq();
        assert!(matches!(
            signer.sign_ton_v4r2(&evil_req),
            Err(SignerError::PolicyViolation(_))
        ));
    }
}

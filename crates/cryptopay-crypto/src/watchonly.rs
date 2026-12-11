use bip32::{ChildNumber, XPub};
use cryptopay_types::{EvmAddress, TonAddress, TronAddress};
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

use crate::error::CryptoError;
use crate::keyguard::reject_secret_material;

/// Default TON Wallet v4R2 mainnet `subwallet_id` (`0x29a9a317` = `698_983_191`).
pub const TON_V4R2_DEFAULT_SUBWALLET_ID: u32 = 698_983_191;

/// Official TON Wallet v4R2 code cell representation SHA-256 hash
/// (`feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0`).
pub const TON_V4R2_CODE_HASH: [u8; 32] = [
    0xfe, 0xb5, 0xff, 0x68, 0x20, 0xe2, 0xff, 0x0d, 0x94, 0x83, 0xe7, 0xe0, 0xd6, 0x2c, 0x81, 0x7d,
    0x84, 0x67, 0x89, 0xfb, 0x4a, 0xe5, 0x80, 0xc8, 0x78, 0x86, 0x6d, 0x95, 0x9d, 0xab, 0xd5, 0xc0,
];

/// Official TON Wallet v4R2 code cell Merkle depth (`7`).
pub const TON_V4R2_CODE_DEPTH: u16 = 7;

/// Derives a watch-only EVM child address (`index` under an account-level change `xpub`,
/// e.g., `m/44'/60'/0'/0` compatible 1:1 with Trust Wallet, `MetaMask`, and Ledger).
///
/// Strictly rejects hardened indices (`>= 2^31`) and private keys (`xprv`).
pub fn derive_evm_child(account_xpub: &str, index: u32) -> Result<EvmAddress, CryptoError> {
    reject_secret_material(account_xpub)?;
    let addr_bytes = derive_keccak_last20(account_xpub, index)?;
    Ok(EvmAddress::from_bytes(addr_bytes))
}

/// Derives a watch-only TRON child address (`index` under an account-level change `xpub`,
/// e.g., `m/44'/195'/0'/0` compatible 1:1 with Trust Wallet & `TronLink`).
pub fn derive_tron_child(account_xpub: &str, index: u32) -> Result<TronAddress, CryptoError> {
    reject_secret_material(account_xpub)?;
    let addr_bytes = derive_keccak_last20(account_xpub, index)?;
    Ok(TronAddress::from_bytes(addr_bytes))
}

/// Computes a deterministic TON `subwallet_id` from `base_subwallet_id` + `invoice_seq`
/// so a single offline Ed25519 master key controls billions of watch-only TON sub-wallets.
pub fn derive_ton_subwallet_id(
    base_subwallet_id: u32,
    invoice_seq: u32,
) -> Result<u32, CryptoError> {
    if invoice_seq == 0 {
        return Err(CryptoError::DerivationFailed("invoice_seq must be >= 1"));
    }
    base_subwallet_id
        .checked_add(invoice_seq)
        .ok_or(CryptoError::DerivationFailed("TON subwallet_id overflow"))
}

/// Derives a deterministic watch-only **TON Wallet v4R2** `StateInit` account address
/// from a 32-byte Ed25519 master public key, workchain (`-1` or `0`), and `subwallet_id`.
///
/// Uses pure-Rust TVM cell representation hashing (SHA-256 over canonical descriptors + refs),
/// matching `@ton/ton` `WalletContractV4` byte-for-byte with zero external TON runtime crates:
/// - Data cell (321 bits): `seqno(32)=0 || subwallet_id(32) || pubkey(256) || plugins_empty(1)=0`
///   (`d1 = 0x00`, `d2 = 0x51`, trailing completion byte `0x40`, depth `0`).
/// - `StateInit` cell (5 bits `00110`, 2 refs): `d1 = 0x02`, `d2 = 0x01`, data byte `0x34`,
///   code cell depth `7` + `TON_V4R2_CODE_HASH`, data cell depth `0` + `data_hash`.
pub fn derive_ton_v4r2_subwallet(
    pubkey_32: &[u8; 32],
    workchain: i8,
    subwallet_id: u32,
) -> Result<TonAddress, CryptoError> {
    if !(-1..=0).contains(&workchain) {
        return Err(CryptoError::DerivationFailed(
            "TON workchain must be 0 (basechain) or -1 (masterchain)",
        ));
    }
    if *pubkey_32 == [0_u8; 32] {
        return Err(CryptoError::DerivationFailed(
            "TON Ed25519 public key must be non-zero",
        ));
    }
    let vk = VerifyingKey::from_bytes(pubkey_32).map_err(|_| {
        CryptoError::DerivationFailed("TON Ed25519 public key is not a valid curve point")
    })?;
    if vk.is_weak() {
        return Err(CryptoError::DerivationFailed(
            "TON Ed25519 public key is a weak/small-order point",
        ));
    }

    // 1. Wallet v4R2 initial persistent data cell (321 bits, 0 refs, depth 0).
    let mut data_hasher = Sha256::new();
    data_hasher.update([0x00_u8, 0x51_u8]); // d1=0 refs, d2=floor(321/8)+ceil(321/8)=81
    data_hasher.update(0_u32.to_be_bytes()); // seqno = 0
    data_hasher.update(subwallet_id.to_be_bytes());
    data_hasher.update(pubkey_32);
    data_hasher.update([0x40_u8]); // empty plugins dict bit (0) + completion bit (1) + 000000
    let data_hash: [u8; 32] = data_hasher.finalize().into();

    // 2. StateInit cell (5 bits = 00110, 2 refs: code depth 7 + data depth 0).
    let mut si_hasher = Sha256::new();
    si_hasher.update([0x02_u8, 0x01_u8, 0x34_u8]); // d1=2 refs, d2=1, 0b0011_0100
    si_hasher.update(TON_V4R2_CODE_DEPTH.to_be_bytes());
    si_hasher.update(0_u16.to_be_bytes());
    si_hasher.update(TON_V4R2_CODE_HASH);
    si_hasher.update(data_hash);
    let account_hash: [u8; 32] = si_hasher.finalize().into();

    Ok(TonAddress::new(i32::from(workchain), account_hash))
}

/// Derives `(subwallet_id, TonAddress)` for a per-invoice TON Wallet v4R2 Airlock subwallet
/// from `base_subwallet_id` + `invoice_seq` (`>= 1`).
pub fn derive_ton_v4r2_invoice_subwallet(
    pubkey_32: &[u8; 32],
    workchain: i8,
    base_subwallet_id: u32,
    invoice_seq: u32,
) -> Result<(u32, TonAddress), CryptoError> {
    let subwallet_id = derive_ton_subwallet_id(base_subwallet_id, invoice_seq)?;
    let addr = derive_ton_v4r2_subwallet(pubkey_32, workchain, subwallet_id)?;
    Ok((subwallet_id, addr))
}

fn derive_keccak_last20(xpub_str: &str, index: u32) -> Result<[u8; 20], CryptoError> {
    let xpub: XPub = xpub_str
        .trim()
        .parse()
        .map_err(|_| CryptoError::DerivationFailed("invalid BIP-32 xpub"))?;
    let child_num = ChildNumber::new(index, false)
        .map_err(|_| CryptoError::DerivationFailed("hardened child index not allowed on xpub"))?;
    let child = xpub
        .derive_child(child_num)
        .map_err(|_| CryptoError::DerivationFailed("BIP-32 public child derivation failed"))?;

    // Uncompressed 65-byte SEC1 public key [0x04 || X(32) || Y(32)]; Keccak-256 of X||Y, take last 20 bytes.
    let uncompressed = child.public_key().to_sec1_point(false);
    let xy = &uncompressed.as_bytes()[1..65];
    let mut hash = [0_u8; 32];
    let mut keccak = Keccak::v256();
    keccak.update(xy);
    keccak.finalize(&mut hash);

    let mut out = [0_u8; 20];
    out.copy_from_slice(&hash[12..32]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Official BIP-32 Test Vector 1 master xpub (public, non-secret test vector from BIP-0032 spec).
    const BIP32_VEC1_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    // Official BIP-39 ("abandon"*11 + "about", empty passphrase) account-change xpubs:
    // m/44'/60'/0'/0 (Ethereum / BSC / Arbitrum / Base / Polygon — MetaMask/Trust Wallet/Ledger standard)
    const BIP44_EVM_CHANGE_XPUB: &str = "xpub6EF8jXqFeFEW5bwMU7RpQtHkzE4KJxcqJtvkCjJumzW8CPpacXkb92ek4WzLQXjL93HycJwTPUAcuNxCqFPKKU5m5Z2Vq4nCyh5CyPeBFFr";
    // m/44'/195'/0'/0 (TRON — Trust Wallet / TronLink standard)
    const BIP44_TRON_CHANGE_XPUB: &str = "xpub6EuK4CZWW5urEHdwAVDdDw327danAtccFcrXYvgf1DHrPXRwErt36xStQ2PNhn4hpwzPbzJ8pJVpewgChRnSs59q5Ay61GCfQZKUe71gbLq";

    #[test]
    fn matches_official_bip44_metamask_trustwallet_and_tronlink_vectors() {
        assert_eq!(
            derive_evm_child(BIP44_EVM_CHANGE_XPUB, 0)
                .unwrap()
                .to_eip55(),
            "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
        );
        assert_eq!(
            derive_evm_child(BIP44_EVM_CHANGE_XPUB, 1)
                .unwrap()
                .to_eip55(),
            "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0"
        );
        assert_eq!(
            derive_tron_child(BIP44_TRON_CHANGE_XPUB, 0)
                .unwrap()
                .to_base58(),
            "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
        );
    }

    #[test]
    fn watch_only_derives_deterministic_distinct_evm_and_tron_children() {
        let e0 = derive_evm_child(BIP32_VEC1_XPUB, 0).unwrap();
        let e1 = derive_evm_child(BIP32_VEC1_XPUB, 1).unwrap();
        assert_ne!(e0, e1);
        assert_eq!(derive_evm_child(BIP32_VEC1_XPUB, 0).unwrap(), e0);

        let t0 = derive_tron_child(BIP32_VEC1_XPUB, 0).unwrap();
        let t1 = derive_tron_child(BIP32_VEC1_XPUB, 1).unwrap();
        assert_ne!(t0, t1);
        // Same secp256k1 20-byte hash when given the same xpub & index!
        assert_eq!(e0.as_bytes(), t0.as_bytes());
        assert!(t0.to_base58().starts_with('T'));
    }

    #[test]
    fn rejects_hardened_index_and_xprv() {
        assert!(derive_evm_child(BIP32_VEC1_XPUB, 0x8000_0000).is_err());
        let xprv = format!("xprv9s21ZrQH143K{}", "a".repeat(97));
        assert!(derive_evm_child(&xprv, 0).is_err());
    }

    #[test]
    fn ton_subwallet_id_is_monotonic_and_checked() {
        let id = derive_ton_subwallet_id(TON_V4R2_DEFAULT_SUBWALLET_ID, 42).unwrap();
        assert_eq!(id, TON_V4R2_DEFAULT_SUBWALLET_ID + 42);
        assert!(derive_ton_subwallet_id(TON_V4R2_DEFAULT_SUBWALLET_ID, 0).is_err());
        assert!(derive_ton_subwallet_id(u32::MAX, 1).is_err());
    }

    #[test]
    fn ton_v4r2_subwallet_matches_official_ton_sdk_vectors() {
        let mut pubkey = [0_u8; 32];
        hex::decode_to_slice(
            "1234567890123456789012345678901234567890123456789012345678901234",
            &mut pubkey,
        )
        .unwrap();

        let base = derive_ton_v4r2_subwallet(&pubkey, 0, TON_V4R2_DEFAULT_SUBWALLET_ID).unwrap();
        assert_eq!(
            hex::encode(base.hash),
            "1377088ee0d9c3fef836c0f29755fc03b9b770f23e384a756b0e260b8e97dfd8"
        );
        assert_eq!(
            base.to_bounceable_eq(),
            "EQATdwiO4NnD_vg2wPKXVfwDubdw8j44SnVrDiYLjpff2NNO"
        );
        assert_eq!(
            base.to_non_bounceable_uq(),
            "UQATdwiO4NnD_vg2wPKXVfwDubdw8j44SnVrDiYLjpff2I6L"
        );

        let (sub_id_1, child_1) =
            derive_ton_v4r2_invoice_subwallet(&pubkey, 0, TON_V4R2_DEFAULT_SUBWALLET_ID, 1)
                .unwrap();
        assert_eq!(sub_id_1, TON_V4R2_DEFAULT_SUBWALLET_ID + 1);
        assert_eq!(
            hex::encode(child_1.hash),
            "7152054577a35265ed9d4bd91e8548cdf5dbf26868be3d8c93d4df8058a27eeb"
        );
        assert_eq!(
            child_1.to_non_bounceable_uq(),
            "UQBxUgVFd6NSZe2dS9kehUjN9dvyaGi-PYyT1N-AWKJ-6-ap"
        );
        assert_ne!(base, child_1);

        // Masterchain (-1) succeeds; unsupported workchain and zero pubkey fail cleanly.
        assert!(derive_ton_v4r2_subwallet(&pubkey, -1, TON_V4R2_DEFAULT_SUBWALLET_ID).is_ok());
        assert!(derive_ton_v4r2_subwallet(&pubkey, 1, TON_V4R2_DEFAULT_SUBWALLET_ID).is_err());
        assert!(derive_ton_v4r2_subwallet(&[0_u8; 32], 0, TON_V4R2_DEFAULT_SUBWALLET_ID).is_err());
    }

    #[test]
    fn ton_v4r2_subwallet_rejects_weak_and_invalid_ed25519_pubkeys() {
        // Identity point (order 1): weak/small-order point MUST be rejected.
        let mut identity_pk = [0_u8; 32];
        identity_pk[0] = 1;
        assert!(VerifyingKey::from_bytes(&identity_pk).unwrap().is_weak());
        assert!(derive_ton_v4r2_subwallet(&identity_pk, 0, TON_V4R2_DEFAULT_SUBWALLET_ID).is_err());

        // Order-2 point (y = p - 1 = -1): weak/small-order point MUST be rejected.
        let mut order2_pk = [0xff_u8; 32];
        order2_pk[0] = 0xec;
        order2_pk[31] = 0x7f;
        assert!(VerifyingKey::from_bytes(&order2_pk).unwrap().is_weak());
        assert!(derive_ton_v4r2_subwallet(&order2_pk, 0, TON_V4R2_DEFAULT_SUBWALLET_ID).is_err());

        // Non-curve point (not a valid compressed Edwards Y coordinate) MUST be rejected.
        let mut off_curve = [0_u8; 32];
        off_curve[0] = 2;
        if VerifyingKey::from_bytes(&off_curve).is_ok() {
            // Find deterministic off-curve byte pattern
            for b in 3_u8..=255 {
                off_curve[0] = b;
                if VerifyingKey::from_bytes(&off_curve).is_err() {
                    break;
                }
            }
        }
        assert!(VerifyingKey::from_bytes(&off_curve).is_err());
        assert!(derive_ton_v4r2_subwallet(&off_curve, 0, TON_V4R2_DEFAULT_SUBWALLET_ID).is_err());
    }
}

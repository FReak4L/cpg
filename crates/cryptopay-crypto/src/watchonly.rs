use bip32::{ChildNumber, XPub};
use cryptopay_types::{EvmAddress, TronAddress};
use tiny_keccak::{Hasher, Keccak};

use crate::error::CryptoError;
use crate::keyguard::reject_secret_material;

/// Default TON Wallet v4R2 mainnet `subwallet_id` (`0x29a9a317` = `698_983_191`).
pub const TON_V4R2_DEFAULT_SUBWALLET_ID: u32 = 698_983_191;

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
}

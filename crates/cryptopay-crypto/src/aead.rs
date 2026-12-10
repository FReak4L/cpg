use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::CryptoError;

const SPLIT_KEK_SALT: &[u8] = b"cryptopay-split-kek-v1";
const SPLIT_KEK_INFO: &[u8] = b"master-kek-256";
const XCHACHA_NONCE_LEN: usize = 24;
const AES_GCM_NONCE_LEN: usize = 12;

/// In-RAM 256-bit Master Key-Encryption-Key formed by combining TWO independent shares:
/// - `share_a`: Host-sealed credential (`systemd-creds --with-key=host` in `/run/credentials/`)
/// - `share_b`: Runtime unseal share delivered in RAM from the API/Admin domain.
///
/// Automatically zeroized on drop. Never persisted to disk or logged.
pub struct SplitMasterKek(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for SplitMasterKek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SplitMasterKek([REDACTED])")
    }
}

fn ct_bytes_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl SplitMasterKek {
    /// Derives the active 256-bit KEK strictly from two distinct non-empty shares (`>= 16` bytes each).
    pub fn combine(share_a: &[u8], share_b: &[u8]) -> Result<Self, CryptoError> {
        if share_a.len() < 16 || share_b.len() < 16 {
            return Err(CryptoError::InvalidKey(
                "each split-KEK share must be >= 16 bytes",
            ));
        }
        if ct_bytes_equal(share_a, share_b) {
            return Err(CryptoError::InvalidKey(
                "split-KEK share_a and share_b must be distinct",
            ));
        }
        let mut ikm = Zeroizing::new(Vec::with_capacity(share_a.len() + share_b.len() + 4));
        let len_a =
            u32::try_from(share_a.len()).map_err(|_| CryptoError::InvalidKey("share too large"))?;
        ikm.extend_from_slice(&len_a.to_be_bytes());
        ikm.extend_from_slice(share_a);
        ikm.extend_from_slice(share_b);

        let hk = Hkdf::<Sha256>::new(Some(SPLIT_KEK_SALT), &ikm);
        let mut out = Zeroizing::new([0_u8; 32]);
        hk.expand(SPLIT_KEK_INFO, &mut *out)
            .map_err(|_| CryptoError::InvalidKey("HKDF expand failed"))?;
        Ok(Self(out))
    }

    fn derive_record_dek(&self, record_aad: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let hk = Hkdf::<Sha256>::new(Some(b"cryptopay-record-dek-v1"), &*self.0);
        let mut dek = Zeroizing::new([0_u8; 32]);
        hk.expand(record_aad, &mut *dek)
            .map_err(|_| CryptoError::InvalidKey("DEK HKDF expand failed"))?;
        Ok(dek)
    }
}

/// Encrypts a sensitive DB field (e.g., RPC API key, webhook secret, TOTP seed) with
/// per-record HKDF-derived DEK + **XChaCha20-Poly1305** (192-bit CSPRNG nonce) + AAD binding.
///
/// Output format: `[24-byte nonce || ciphertext || 16-byte Poly1305 tag]`.
pub fn encrypt_record(
    kek: &SplitMasterKek,
    record_aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if record_aad.is_empty() {
        return Err(CryptoError::InvalidKey("record_aad must not be empty"));
    }
    let dek = kek.derive_record_dek(record_aad)?;
    let cipher = XChaCha20Poly1305::new((&*dek).into());
    let mut nonce_bytes = [0_u8; XCHACHA_NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|_| CryptoError::RngFailed)?;
    let nonce = XNonce::from(nonce_bytes);

    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: record_aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;
    let mut blob = Vec::with_capacity(XCHACHA_NONCE_LEN + ct.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Decrypts a DB field encrypted by [`encrypt_record`], verifying both Poly1305 tag and `record_aad`.
pub fn decrypt_record(
    kek: &SplitMasterKek,
    record_aad: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if record_aad.is_empty() || blob.len() < XCHACHA_NONCE_LEN + 16 {
        return Err(CryptoError::AeadFailed);
    }
    let dek = kek.derive_record_dek(record_aad)?;
    let cipher = XChaCha20Poly1305::new((&*dek).into());
    let mut nonce_arr = [0_u8; XCHACHA_NONCE_LEN];
    nonce_arr.copy_from_slice(&blob[..XCHACHA_NONCE_LEN]);
    let nonce = XNonce::from(nonce_arr);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &blob[XCHACHA_NONCE_LEN..],
                aad: record_aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;
    Ok(Zeroizing::new(pt))
}

/// End-to-End encrypted customer metadata envelope (encrypted in customer browser to the
/// Merchant's offline X25519 public key via X25519 ECDH + HKDF-SHA256 + AES-256-GCM).
/// Neither Creator, API, Server, nor DB can decrypt this payload!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerMetadataEnvelope {
    pub version: u8,
    pub ephemeral_pubkey_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

fn derive_e2e_aes_key(
    shared_secret: &[u8; 32],
    eph_pub: &[u8; 32],
    merchant_pub: &[u8; 32],
    invoice_id: &str,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    // Full HPKE-style transcript binding: prevents key-substitution & cross-invoice replay.
    let mut info = Vec::with_capacity(64 + invoice_id.len());
    info.extend_from_slice(eph_pub);
    info.extend_from_slice(merchant_pub);
    info.extend_from_slice(invoice_id.as_bytes());

    let mut aes_key = Zeroizing::new([0_u8; 32]);
    let hk = Hkdf::<Sha256>::new(Some(b"cryptopay-e2e-meta-v1"), shared_secret);
    hk.expand(&info, &mut *aes_key)
        .map_err(|_| CryptoError::InvalidKey("E2E HKDF failed"))?;
    Ok(aes_key)
}

/// Validates that a 32-byte X25519 public key is contributory (rejects all-zero & low-order Curve25519 points).
pub fn is_valid_x25519_pubkey(pubkey: &[u8; 32]) -> bool {
    let probe_secret = X25519StaticSecret::from([7_u8; 32]);
    let peer = X25519PublicKey::from(*pubkey);
    probe_secret.diffie_hellman(&peer).was_contributory()
}

/// Encrypts optional customer checkout metadata (email/note/refund addr) to the Merchant's
/// offline X25519 public key (`32` bytes), bound to `(eph_pub, merchant_pub, invoice_id)`.
pub fn encrypt_customer_metadata(
    merchant_x25519_pubkey: &[u8; 32],
    invoice_id: &str,
    plaintext: &[u8],
) -> Result<CustomerMetadataEnvelope, CryptoError> {
    if invoice_id.trim().is_empty() {
        return Err(CryptoError::InvalidKey("invoice_id must not be empty"));
    }
    let mut eph_bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *eph_bytes).map_err(|_| CryptoError::RngFailed)?;
    let eph_secret = X25519StaticSecret::from(*eph_bytes);
    let eph_pub = X25519PublicKey::from(&eph_secret);
    let merchant_pub = X25519PublicKey::from(*merchant_x25519_pubkey);
    let dh = eph_secret.diffie_hellman(&merchant_pub);
    if !dh.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory X25519 merchant public key",
        ));
    }
    let shared = Zeroizing::new(dh.to_bytes());
    let aes_key = derive_e2e_aes_key(
        &shared,
        eph_pub.as_bytes(),
        merchant_pub.as_bytes(),
        invoice_id,
    )?;

    let mut nonce_bytes = [0_u8; AES_GCM_NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|_| CryptoError::RngFailed)?;
    let cipher = Aes256Gcm::new((&*aes_key).into());
    let ct = cipher
        .encrypt(
            &AesNonce::from(nonce_bytes),
            aes_gcm::aead::Payload {
                msg: plaintext,
                aad: invoice_id.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;

    Ok(CustomerMetadataEnvelope {
        version: 1,
        ephemeral_pubkey_hex: hex::encode(eph_pub.as_bytes()),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ct),
    })
}

/// Offline Merchant decryption of [`CustomerMetadataEnvelope`] (runs ONLY on Merchant's device).
pub fn decrypt_customer_metadata(
    merchant_x25519_secret: &[u8; 32],
    invoice_id: &str,
    env: &CustomerMetadataEnvelope,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if env.version != 1 || invoice_id.trim().is_empty() {
        return Err(CryptoError::AeadFailed);
    }
    let mut eph_pub_bytes = [0_u8; 32];
    hex::decode_to_slice(&env.ephemeral_pubkey_hex, &mut eph_pub_bytes)
        .map_err(|_| CryptoError::InvalidKey("bad ephemeral pubkey hex"))?;
    let mut nonce_bytes = [0_u8; AES_GCM_NONCE_LEN];
    hex::decode_to_slice(&env.nonce_hex, &mut nonce_bytes).map_err(|_| CryptoError::AeadFailed)?;
    let ct = hex::decode(&env.ciphertext_hex).map_err(|_| CryptoError::AeadFailed)?;

    let secret = X25519StaticSecret::from(*merchant_x25519_secret);
    let merchant_pub = X25519PublicKey::from(&secret);
    let dh = secret.diffie_hellman(&X25519PublicKey::from(eph_pub_bytes));
    if !dh.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory X25519 ephemeral public key",
        ));
    }
    let shared = Zeroizing::new(dh.to_bytes());
    let aes_key = derive_e2e_aes_key(&shared, &eph_pub_bytes, merchant_pub.as_bytes(), invoice_id)?;

    let cipher = Aes256Gcm::new((&*aes_key).into());
    let pt = cipher
        .decrypt(
            &AesNonce::from(nonce_bytes),
            aes_gcm::aead::Payload {
                msg: &ct,
                aad: invoice_id.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_kek_xchacha_roundtrip_and_aad_tamper_rejected() {
        let kek =
            SplitMasterKek::combine(b"host-sealed-share-a-0001", b"api-ram-share-b-9999").unwrap();
        let ct = encrypt_record(&kek, b"rpc_endpoints:1:api_key", b"super-secret-rpc-key").unwrap();
        let pt = decrypt_record(&kek, b"rpc_endpoints:1:api_key", &ct).unwrap();
        assert_eq!(&*pt, b"super-secret-rpc-key");

        // Transplanting ciphertext to another row's AAD MUST fail!
        assert!(decrypt_record(&kek, b"rpc_endpoints:2:api_key", &ct).is_err());

        // Wrong Share B MUST fail!
        let wrong_kek =
            SplitMasterKek::combine(b"host-sealed-share-a-0001", b"wrong-share-b-0000").unwrap();
        assert!(decrypt_record(&wrong_kek, b"rpc_endpoints:1:api_key", &ct).is_err());
    }

    #[test]
    fn e2e_customer_metadata_roundtrip_and_invoice_binding() {
        let mut merchant_sec = [0_u8; 32];
        getrandom::fill(&mut merchant_sec).unwrap();
        let merchant_pub =
            *X25519PublicKey::from(&X25519StaticSecret::from(merchant_sec)).as_bytes();

        let env =
            encrypt_customer_metadata(&merchant_pub, "inv_abc123", b"tg:@buyer_example").unwrap();
        let pt = decrypt_customer_metadata(&merchant_sec, "inv_abc123", &env).unwrap();
        assert_eq!(&*pt, b"tg:@buyer_example");

        // Replaying envelope onto another invoice_id MUST fail AAD + HKDF check!
        assert!(decrypt_customer_metadata(&merchant_sec, "inv_other999", &env).is_err());

        // Low-order Curve25519 points (RFC 7748 all-zero & order-2/4/8) MUST be rejected!
        let low_order_points: [[u8; 32]; 3] = [
            [0_u8; 32],
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
        ];
        for bad_pt in low_order_points {
            assert!(!is_valid_x25519_pubkey(&bad_pt));
            assert!(encrypt_customer_metadata(&bad_pt, "inv_abc123", b"secret").is_err());
            let mut poisoned = env.clone();
            poisoned.ephemeral_pubkey_hex = hex::encode(bad_pt);
            assert!(decrypt_customer_metadata(&merchant_sec, "inv_abc123", &poisoned).is_err());
        }

        // Identical split-KEK shares & empty AAD MUST be rejected!
        assert!(SplitMasterKek::combine(b"same-share-01234567", b"same-share-01234567").is_err());
        let kek =
            SplitMasterKek::combine(b"host-sealed-share-a-0001", b"api-ram-share-b-9999").unwrap();
        assert!(encrypt_record(&kek, b"", b"payload").is_err());
    }
}

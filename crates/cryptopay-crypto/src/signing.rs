use std::collections::{HashMap, VecDeque};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::CryptoError;

const WALLETS_DOMAIN: &[u8] = b"cryptopay-wallets-manifest-v1:\n";
const BRIDGE_DOMAIN: &[u8] = b"cryptopay-bridge-http-v1:\n";
/// Maximum allowed clock skew on signed Accsell <-> `CryptoPay` bridge & webhook requests (seconds).
pub const MAX_TIMESTAMP_SKEW_SECS: u64 = 300;
/// Strictly bounded RAM replay cache (8,192 entries ≈ ~512 KB max).
pub const MAX_REPLAY_NONCES: usize = 8_192;

/// Signed HTTP bridge / webhook authentication headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeHeaders {
    pub timestamp_unix: i64,
    pub nonce_hex: String,
    pub signature_hex: String,
}

/// Bounded in-RAM replay cache (`O(1)` lookup, strictly capped at `MAX_REPLAY_NONCES`).
#[derive(Debug, Default)]
pub struct NonceReplayCache {
    seen: HashMap<String, i64>,
    order: VecDeque<(String, i64)>,
}

impl NonceReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Ok(())` and records `nonce` if unseen; returns `ReplayDetected` if already seen.
    /// Evicts ONLY expired nonces (`ts < now - 2*MAX_SKEW`). If the cache is still at capacity
    /// with live unexpired nonces, **fails closed** (`ReplayCacheFull`) instead of evicting an
    /// active nonce and opening a replay window!
    pub fn check_and_insert(&mut self, nonce: &str, now_unix: i64) -> Result<(), CryptoError> {
        let retention_window = i64::try_from(MAX_TIMESTAMP_SKEW_SECS * 2).unwrap_or(600);
        let cutoff = now_unix.saturating_sub(retention_window);
        while let Some((_old_nonce, ts)) = self.order.front() {
            if *ts < cutoff {
                if let Some((removed, _)) = self.order.pop_front() {
                    self.seen.remove(&removed);
                }
            } else {
                break;
            }
        }
        if self.seen.contains_key(nonce) {
            return Err(CryptoError::ReplayDetected);
        }
        if self.seen.len() >= MAX_REPLAY_NONCES {
            return Err(CryptoError::ReplayCacheFull);
        }
        let owned = nonce.to_owned();
        self.seen.insert(owned.clone(), now_unix);
        self.order.push_back((owned, now_unix));
        Ok(())
    }
}

/// Offline-signs canonical `wallets.toml` bytes with the Merchant's offline Root Ed25519 key.
pub fn sign_wallet_manifest(root_signing_key: &SigningKey, manifest_bytes: &[u8]) -> [u8; 64] {
    let digest = domain_digest(WALLETS_DOMAIN, manifest_bytes);
    root_signing_key.sign(&digest).to_bytes()
}

/// Verifies `wallets.toml` bytes against the compile-time `.rodata` Merchant Root Ed25519 public key.
pub fn verify_wallet_manifest(
    root_pubkey_bytes: &[u8; 32],
    manifest_bytes: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(root_pubkey_bytes)
        .map_err(|_| CryptoError::InvalidKey("invalid Ed25519 root pubkey"))?;
    let sig = Signature::from_bytes(signature_bytes);
    let digest = domain_digest(WALLETS_DOMAIN, manifest_bytes);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Signs an Accsell <-> `CryptoPay` bridge or webhook request (`method`, `path`, `body`, `timestamp`, `nonce`).
pub fn sign_bridge_request(
    signing_key: &SigningKey,
    method: &str,
    path: &str,
    body: &[u8],
    timestamp_unix: i64,
    nonce_hex: &str,
) -> BridgeHeaders {
    let msg = bridge_signing_digest(method, path, body, timestamp_unix, nonce_hex);
    let sig = signing_key.sign(&msg);
    BridgeHeaders {
        timestamp_unix,
        nonce_hex: nonce_hex.to_owned(),
        signature_hex: hex::encode(sig.to_bytes()),
    }
}

/// Verifies an incoming Ed25519 signed bridge/webhook request, enforcing `±300s` timestamp window
/// (overflow-safe `abs_diff`) and strict nonce anti-replay.
pub fn verify_bridge_request(
    verifying_key_bytes: &[u8; 32],
    method: &str,
    path: &str,
    body: &[u8],
    headers: &BridgeHeaders,
    now_unix: i64,
    replay_cache: &mut NonceReplayCache,
) -> Result<(), CryptoError> {
    if now_unix.abs_diff(headers.timestamp_unix) > MAX_TIMESTAMP_SKEW_SECS {
        return Err(CryptoError::TimestampSkewed);
    }
    if headers.nonce_hex.len() < 16
        || headers.nonce_hex.len() > 128
        || !headers.nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CryptoError::InvalidSignature);
    }
    let vk = VerifyingKey::from_bytes(verifying_key_bytes)
        .map_err(|_| CryptoError::InvalidKey("invalid Ed25519 bridge pubkey"))?;
    let mut sig_arr = [0_u8; 64];
    hex::decode_to_slice(&headers.signature_hex, &mut sig_arr)
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = bridge_signing_digest(
        method,
        path,
        body,
        headers.timestamp_unix,
        &headers.nonce_hex,
    );
    vk.verify_strict(&msg, &sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    // Only insert into replay cache AFTER signature is verified so unauthenticated spam cannot pollute cache!
    replay_cache.check_and_insert(&headers.nonce_hex, now_unix)
}

fn domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(payload);
    h.finalize().into()
}

fn update_len_prefixed(h: &mut Sha256, field: &[u8]) {
    let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
    h.update(len.to_be_bytes());
    h.update(field);
}

fn bridge_signing_digest(
    method: &str,
    path: &str,
    body: &[u8],
    timestamp_unix: i64,
    nonce_hex: &str,
) -> [u8; 32] {
    // Length-prefixed canonical framing: completely immune to embedded newline/delimiter collisions.
    let body_hash = Sha256::digest(body);
    let mut h = Sha256::new();
    h.update(BRIDGE_DOMAIN);
    update_len_prefixed(&mut h, method.as_bytes());
    update_len_prefixed(&mut h, path.as_bytes());
    h.update(timestamp_unix.to_be_bytes());
    update_len_prefixed(&mut h, nonce_hex.as_bytes());
    h.update(body_hash);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> SigningKey {
        let mut seed = [0_u8; 32];
        getrandom::fill(&mut seed).unwrap();
        SigningKey::from_bytes(&seed)
    }

    #[test]
    fn wallet_manifest_signature_detects_single_byte_address_swap() {
        let root = test_key();
        let pubkey = root.verifying_key().to_bytes();
        let manifest = b"tron_addresses = [\"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t\"]\n";
        let sig = sign_wallet_manifest(&root, manifest);
        verify_wallet_manifest(&pubkey, manifest, &sig).unwrap();

        let tampered = b"tron_addresses = [\"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6X\"]\n";
        assert!(verify_wallet_manifest(&pubkey, tampered, &sig).is_err());
    }

    #[test]
    fn bridge_request_rejects_replay_and_clock_skew() {
        let key = test_key();
        let pubkey = key.verifying_key().to_bytes();
        let now = 1_795_975_000_i64;
        let nonce_1 = crate::auth::generate_random_nonce_hex().unwrap();
        let nonce_2 = crate::auth::generate_random_nonce_hex().unwrap();
        let hdrs = sign_bridge_request(
            &key,
            "POST",
            "/v1/invoices",
            b"{\"usd_cents\":1000}",
            now,
            &nonce_1,
        );
        let mut cache = NonceReplayCache::new();

        verify_bridge_request(
            &pubkey,
            "POST",
            "/v1/invoices",
            b"{\"usd_cents\":1000}",
            &hdrs,
            now + 5,
            &mut cache,
        )
        .unwrap();

        // Exact replay MUST fail
        assert!(matches!(
            verify_bridge_request(
                &pubkey,
                "POST",
                "/v1/invoices",
                b"{\"usd_cents\":1000}",
                &hdrs,
                now + 6,
                &mut cache
            ),
            Err(CryptoError::ReplayDetected)
        ));

        // Skewed timestamp (>300s) MUST fail
        assert!(matches!(
            verify_bridge_request(
                &pubkey,
                "POST",
                "/v1/invoices",
                b"{\"usd_cents\":1000}",
                &hdrs,
                now + 301,
                &mut cache
            ),
            Err(CryptoError::TimestampSkewed)
        ));

        // Extreme i64::MIN timestamp MUST NOT panic or overflow!
        let extreme = BridgeHeaders {
            timestamp_unix: i64::MIN,
            nonce_hex: nonce_2,
            signature_hex: hdrs.signature_hex.clone(),
        };
        assert!(matches!(
            verify_bridge_request(
                &pubkey,
                "POST",
                "/v1/invoices",
                b"{}",
                &extreme,
                now,
                &mut cache
            ),
            Err(CryptoError::TimestampSkewed)
        ));
    }

    #[test]
    fn replay_cache_fails_closed_instead_of_evicting_unexpired_nonces() {
        let mut cache = NonceReplayCache::new();
        let now = 1_795_975_000_i64;
        let mut seed_bytes = [0_u8; 8];
        getrandom::fill(&mut seed_bytes).unwrap();
        let base = u64::from_le_bytes(seed_bytes);
        let mut first_nonce = String::new();
        for i in 0..MAX_REPLAY_NONCES {
            let n = format!("{:032x}", base.wrapping_add(u64::try_from(i).unwrap()));
            if i == 0 {
                first_nonce.clone_from(&n);
            }
            cache.check_and_insert(&n, now).unwrap();
        }
        let overflow_nonce = format!(
            "{:032x}",
            base.wrapping_add(u64::try_from(MAX_REPLAY_NONCES).unwrap())
        );
        // Cache full of live unexpired nonces -> MUST fail closed, NOT evict entry 0!
        assert!(matches!(
            cache.check_and_insert(&overflow_nonce, now + 10),
            Err(CryptoError::ReplayCacheFull)
        ));
        // Entry 0 MUST still be rejected as a replay!
        assert!(matches!(
            cache.check_and_insert(&first_nonce, now + 10),
            Err(CryptoError::ReplayDetected)
        ));
        // After full retention window expires (>600s), old nonces expire and new inserts succeed
        cache.check_and_insert(&overflow_nonce, now + 601).unwrap();
    }

    #[test]
    fn length_prefixed_bridge_digest_prevents_newline_framing_collision() {
        let d1 = bridge_signing_digest("POST", "/a\n/b", b"", 100, "0123456789abcdef");
        let d2 = bridge_signing_digest("POST\n/a", "/b", b"", 100, "0123456789abcdef");
        assert_ne!(d1, d2);
    }

    #[test]
    fn verify_strict_rejects_small_order_ed25519_pubkey_and_signature() {
        // Identity point (order 1) as pubkey & R with S = 0 satisfies cofactor equation
        // under non-strict verify(), but verify_strict() MUST reject it.
        let mut identity_pk = [0_u8; 32];
        identity_pk[0] = 1;
        let mut small_order_sig = [0_u8; 64];
        small_order_sig[0] = 1; // R = identity, S = 0

        assert!(matches!(
            verify_wallet_manifest(&identity_pk, b"wallets.toml", &small_order_sig),
            Err(CryptoError::InvalidSignature)
        ));

        let now = 1_795_975_000_i64;
        let hdrs = BridgeHeaders {
            timestamp_unix: now,
            nonce_hex: crate::auth::generate_random_nonce_hex().unwrap(),
            signature_hex: hex::encode(small_order_sig),
        };
        let mut cache = NonceReplayCache::new();
        assert!(matches!(
            verify_bridge_request(
                &identity_pk,
                "POST",
                "/v1/invoices",
                b"{}",
                &hdrs,
                now,
                &mut cache,
            ),
            Err(CryptoError::InvalidSignature)
        ));

        // Order-4 small-order pubkey ([0; 32]) MUST also be rejected.
        let order4_pk = [0_u8; 32];
        assert!(matches!(
            verify_wallet_manifest(&order4_pk, b"wallets.toml", &small_order_sig),
            Err(CryptoError::InvalidSignature)
        ));
    }
}

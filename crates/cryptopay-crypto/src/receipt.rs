use ed25519_dalek::SigningKey;
use pasetors::Public;
use pasetors::claims::{Claims, ClaimsValidationRules};
use pasetors::keys::{AsymmetricPublicKey, AsymmetricSecretKey};
use pasetors::public;
use pasetors::token::UntrustedToken;
use pasetors::version4::V4;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Tamper-evident signed payment proof issued as a `PASETO v4.public` (Ed25519) token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentReceiptClaims {
    pub invoice_id: String,
    pub chain: String,
    pub asset: String,
    pub deposit_address: String,
    pub atomic_amount: String,
    pub tx_hash: String,
    pub log_index: u32,
    pub confirmed_at_unix: i64,
}

/// Issues a `PASETO v4.public` signed payment receipt using an Ed25519 seed & verifying public key.
/// Explicitly verifies `derive_pubkey(seed) == pubkey` (blocking Ed25519 mismatched-pubkey scalar leaks)
/// and zeroizes the temporary 64-byte secret keypair buffer on drop.
pub fn issue_signed_receipt(
    ed25519_seed_32: &[u8; 32],
    ed25519_pubkey_32: &[u8; 32],
    receipt: &PaymentReceiptClaims,
) -> Result<String, CryptoError> {
    let derived_pub = SigningKey::from_bytes(ed25519_seed_32)
        .verifying_key()
        .to_bytes();
    if derived_pub != *ed25519_pubkey_32 {
        return Err(CryptoError::InvalidKey("Ed25519 seed/pubkey mismatch"));
    }
    let mut kp = Zeroizing::new([0_u8; 64]);
    kp[..32].copy_from_slice(ed25519_seed_32);
    kp[32..].copy_from_slice(&derived_pub);
    let sk = AsymmetricSecretKey::<V4>::from(&*kp)
        .map_err(|_| CryptoError::InvalidKey("bad PASETO v4 secret key"))?;

    let mut claims = Claims::new().map_err(|_| CryptoError::InvalidReceipt)?;
    claims.non_expiring();
    claims
        .issuer("cryptopay-gateway")
        .map_err(|_| CryptoError::InvalidReceipt)?;
    claims
        .subject(&receipt.invoice_id)
        .map_err(|_| CryptoError::InvalidReceipt)?;
    claims
        .add_additional(
            "receipt",
            serde_json::to_value(receipt).map_err(|_| CryptoError::InvalidReceipt)?,
        )
        .map_err(|_| CryptoError::InvalidReceipt)?;

    public::sign(&sk, &claims, None, Some(b"cryptopay-receipt-v1"))
        .map_err(|_| CryptoError::InvalidReceipt)
}

/// Verifies a `PASETO v4.public` payment receipt against the 32-byte Ed25519 verifying public key.
pub fn verify_signed_receipt(
    ed25519_pubkey_32: &[u8; 32],
    token_str: &str,
) -> Result<PaymentReceiptClaims, CryptoError> {
    let pk = AsymmetricPublicKey::<V4>::from(ed25519_pubkey_32)
        .map_err(|_| CryptoError::InvalidKey("bad PASETO v4 public key"))?;
    let untrusted = UntrustedToken::<Public, V4>::try_from(token_str)
        .map_err(|_| CryptoError::InvalidReceipt)?;
    let mut rules = ClaimsValidationRules::new();
    rules.validate_issuer_with("cryptopay-gateway");
    rules.allow_non_expiring();
    rules.disable_valid_at();

    let trusted = public::verify(&pk, &untrusted, &rules, None, Some(b"cryptopay-receipt-v1"))
        .map_err(|_| CryptoError::InvalidReceipt)?;
    let val = trusted
        .payload_claims()
        .and_then(|c| c.get_claim("receipt"))
        .ok_or(CryptoError::InvalidReceipt)?;
    serde_json::from_value(val.clone()).map_err(|_| CryptoError::InvalidReceipt)
}

/// Issues a short-lived `PASETO v4.public` Admin Console session token (`exp` strictly enforced).
/// Uses a distinct implicit assertion (`cryptopay-admin-session-v1`) and issuer (`cryptopay-admin`)
/// so a payment receipt token can NEVER be replayed as an admin session!
pub fn issue_admin_session(
    ed25519_seed_32: &[u8; 32],
    ed25519_pubkey_32: &[u8; 32],
    username: &str,
    ttl_secs: u64,
) -> Result<String, CryptoError> {
    if username.trim().is_empty() || ttl_secs == 0 || ttl_secs > 86_400 {
        return Err(CryptoError::InvalidReceipt);
    }
    let derived_pub = SigningKey::from_bytes(ed25519_seed_32)
        .verifying_key()
        .to_bytes();
    if derived_pub != *ed25519_pubkey_32 {
        return Err(CryptoError::InvalidKey("Ed25519 seed/pubkey mismatch"));
    }
    let mut kp = Zeroizing::new([0_u8; 64]);
    kp[..32].copy_from_slice(ed25519_seed_32);
    kp[32..].copy_from_slice(&derived_pub);
    let sk = AsymmetricSecretKey::<V4>::from(&*kp)
        .map_err(|_| CryptoError::InvalidKey("bad PASETO v4 secret key"))?;

    let mut claims = Claims::new_expires_in(&std::time::Duration::from_secs(ttl_secs))
        .map_err(|_| CryptoError::InvalidReceipt)?;
    claims
        .issuer("cryptopay-admin")
        .map_err(|_| CryptoError::InvalidReceipt)?;
    claims
        .subject(username)
        .map_err(|_| CryptoError::InvalidReceipt)?;

    public::sign(&sk, &claims, None, Some(b"cryptopay-admin-session-v1"))
        .map_err(|_| CryptoError::InvalidReceipt)
}

/// Verifies a `PASETO v4.public` Admin Console session token, returning the authenticated `username`.
pub fn verify_admin_session(
    ed25519_pubkey_32: &[u8; 32],
    token_str: &str,
) -> Result<String, CryptoError> {
    let pk = AsymmetricPublicKey::<V4>::from(ed25519_pubkey_32)
        .map_err(|_| CryptoError::InvalidKey("bad PASETO v4 public key"))?;
    let untrusted = UntrustedToken::<Public, V4>::try_from(token_str)
        .map_err(|_| CryptoError::InvalidReceipt)?;
    let mut rules = ClaimsValidationRules::new();
    rules.validate_issuer_with("cryptopay-admin");

    let trusted = public::verify(
        &pk,
        &untrusted,
        &rules,
        None,
        Some(b"cryptopay-admin-session-v1"),
    )
    .map_err(|_| CryptoError::InvalidReceipt)?;
    let sub = trusted
        .payload_claims()
        .and_then(|c| c.get_claim("sub"))
        .and_then(serde_json::Value::as_str)
        .ok_or(CryptoError::InvalidReceipt)?;
    Ok(sub.to_owned())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    #[test]
    fn paseto_v4_receipt_sign_verify_and_tamper_rejected() {
        let mut seed = [0_u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let sk = SigningKey::from_bytes(&seed);
        let pk = sk.verifying_key().to_bytes();

        let claims = PaymentReceiptClaims {
            invoice_id: "inv_0123456789abcdef".to_owned(),
            chain: "tron".to_owned(),
            asset: "USDT".to_owned(),
            deposit_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t".to_owned(),
            atomic_amount: "10060000".to_owned(),
            tx_hash: "a".repeat(64),
            log_index: 3,
            confirmed_at_unix: 1_795_975_000,
        };
        let token = issue_signed_receipt(&seed, &pk, &claims).unwrap();
        assert!(token.starts_with("v4.public."));
        let verified = verify_signed_receipt(&pk, &token).unwrap();
        assert_eq!(verified, claims);

        // Tamper 1 character -> verification MUST fail
        let mut chars: Vec<char> = token.chars().collect();
        let idx = chars.len() - 5;
        chars[idx] = if chars[idx] == 'a' { 'b' } else { 'a' };
        let tampered: String = chars.into_iter().collect();
        assert!(verify_signed_receipt(&pk, &tampered).is_err());

        // Mismatched Ed25519 seed + wrong pubkey MUST be rejected before signing!
        let mut wrong_pk = pk;
        wrong_pk[0] ^= 0xff;
        assert!(issue_signed_receipt(&seed, &wrong_pk, &claims).is_err());

        // Domain separation: payment receipt MUST NEVER verify as an Admin Session token!
        assert!(verify_admin_session(&pk, &token).is_err());
        let admin_tok = issue_admin_session(&seed, &pk, "owner", 3600).unwrap();
        assert_eq!(verify_admin_session(&pk, &admin_tok).unwrap(), "owner");
        // And an Admin Session token MUST NEVER verify as a Payment Receipt!
        assert!(verify_signed_receipt(&pk, &admin_tok).is_err());
    }
}

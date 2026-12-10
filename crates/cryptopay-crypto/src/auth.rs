use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::sync::Semaphore;
use totp_rs::{Algorithm as TotpAlg, Builder as TotpBuilder, Secret};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::CryptoError;

/// OWASP-compliant low-RAM Argon2id parameters: `19 MiB` (`19_456 KiB`), `t=2`, `p=1`.
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

/// Anti-OOM concurrency gate for Argon2id password hashing/verification.
/// Strictly limits concurrent Argon2id executions to **1** (`Semaphore(1)`), guaranteeing
/// peak Argon2id memory stays `<= 19 MiB` even under a 10,000 req/s login `DDoS`!
#[derive(Debug, Clone)]
pub struct Argon2Gate {
    sem: Arc<Semaphore>,
}

impl Default for Argon2Gate {
    fn default() -> Self {
        Self::new()
    }
}

impl Argon2Gate {
    pub fn new() -> Self {
        Self {
            sem: Arc::new(Semaphore::new(1)),
        }
    }

    fn hasher() -> Result<Argon2<'static>, CryptoError> {
        let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(32))
            .map_err(|_| CryptoError::PasswordAuthFailed)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    pub async fn hash_password(&self, password: &str) -> Result<String, CryptoError> {
        if password.len() < 12 || password.len() > 128 {
            return Err(CryptoError::PasswordAuthFailed);
        }
        let _permit = self
            .sem
            .acquire()
            .await
            .map_err(|_| CryptoError::PasswordAuthFailed)?;
        let pw = Zeroizing::new(password.to_owned());
        tokio::task::spawn_blocking(move || {
            let hasher = Self::hasher()?;
            let hash = hasher
                .hash_password(pw.as_bytes())
                .map_err(|_| CryptoError::PasswordAuthFailed)?;
            Ok(hash.to_string())
        })
        .await
        .map_err(|_| CryptoError::PasswordAuthFailed)?
    }

    pub async fn verify_password(
        &self,
        password: &str,
        phc_hash: &str,
    ) -> Result<bool, CryptoError> {
        // Reject oversized passwords BEFORE acquiring semaphore to prevent memory/CPU DoS.
        if password.is_empty() || password.len() > 128 || phc_hash.len() > 256 {
            return Ok(false);
        }
        let parsed_check =
            PasswordHash::new(phc_hash).map_err(|_| CryptoError::PasswordAuthFailed)?;
        if parsed_check.algorithm != Algorithm::Argon2id.ident() {
            return Err(CryptoError::PasswordAuthFailed);
        }
        // Guard against tampered DB PHC strings requesting huge m_cost / t_cost OOM!
        let params =
            Params::try_from(&parsed_check).map_err(|_| CryptoError::PasswordAuthFailed)?;
        if params.m_cost() > ARGON2_M_COST_KIB || params.t_cost() > 10 || params.p_cost() > 4 {
            return Err(CryptoError::PasswordAuthFailed);
        }

        let _permit = self
            .sem
            .acquire()
            .await
            .map_err(|_| CryptoError::PasswordAuthFailed)?;
        let pw = Zeroizing::new(password.to_owned());
        let stored = phc_hash.to_owned();
        tokio::task::spawn_blocking(move || {
            let parsed = PasswordHash::new(&stored).map_err(|_| CryptoError::PasswordAuthFailed)?;
            let hasher = Self::hasher()?;
            Ok(hasher.verify_password(pw.as_bytes(), &parsed).is_ok())
        })
        .await
        .map_err(|_| CryptoError::PasswordAuthFailed)?
    }
}

/// Generates a short, unguessable 128-bit CSPRNG opaque identifier (`<prefix>_<22-base64url-chars>`).
pub fn generate_opaque_id(prefix: &str) -> Result<String, CryptoError> {
    let mut raw = [0_u8; 16];
    getrandom::fill(&mut raw).map_err(|_| CryptoError::RngFailed)?;
    Ok(format!("{prefix}_{}", URL_SAFE_NO_PAD.encode(raw)))
}

/// Generates a 128-bit CSPRNG lowercase hex nonce (32 characters) for bridge/replay protection.
pub fn generate_random_nonce_hex() -> Result<String, CryptoError> {
    let mut raw = [0_u8; 16];
    getrandom::fill(&mut raw).map_err(|_| CryptoError::RngFailed)?;
    Ok(hex::encode(raw))
}

/// Generates a 192-bit CSPRNG lowercase hex secret wrapped in [`Zeroizing`] (48 characters),
/// suitable for per-boot constant-time Argon2id dummy hashes or ephemeral credentials.
pub fn generate_random_secret_hex() -> Result<Zeroizing<String>, CryptoError> {
    let mut raw = [0_u8; 24];
    getrandom::fill(&mut raw).map_err(|_| CryptoError::RngFailed)?;
    let encoded = Zeroizing::new(hex::encode(raw));
    raw.zeroize();
    Ok(encoded)
}

/// Generates a fresh 160-bit RFC 6238 TOTP secret (raw bytes) for mandatory Admin 2FA.
pub fn generate_totp_secret() -> Result<Vec<u8>, CryptoError> {
    let mut raw = vec![0_u8; 20];
    getrandom::fill(&mut raw).map_err(|_| CryptoError::RngFailed)?;
    Ok(raw)
}

/// Verifies a 6-digit RFC 6238 TOTP code (allowing ±1 time step skew = ±30s) and enforces
/// RFC 6238 §5.2 monotonic step anti-replay: returns `Ok(Some(matched_step))` ONLY if
/// `matched_step > last_used_step` so a 6-digit code can never be replayed inside its 30s window!
pub fn verify_totp_code_with_step(
    secret_bytes: &[u8],
    code: &str,
    unix_time: u64,
    last_used_step: Option<u64>,
) -> Result<Option<u64>, CryptoError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let totp = TotpBuilder::new()
        .with_algorithm(TotpAlg::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(Secret::new(secret_bytes.to_vec().into_boxed_slice()))
        .with_issuer(Some("CryptoPay"))
        .with_account_name("admin")
        .build()
        .map_err(|_| CryptoError::TotpFailed)?;
    let Some(matched_step) = totp.check(code, unix_time) else {
        return Ok(None);
    };
    if let Some(prev) = last_used_step
        && matched_step <= prev
    {
        return Ok(None);
    }
    Ok(Some(matched_step))
}

/// Verifies a 6-digit RFC 6238 TOTP code (allowing ±1 time step skew = ±30s).
pub fn verify_totp_code(
    secret_bytes: &[u8],
    code: &str,
    unix_time: u64,
) -> Result<bool, CryptoError> {
    Ok(verify_totp_code_with_step(secret_bytes, code, unix_time, None)?.is_some())
}

/// Encodes raw TOTP secret bytes as unpadded uppercase RFC 4648 Base32 (for Authenticator apps).
pub fn totp_secret_to_base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = usize::try_from((buf >> bits) & 0x1f).unwrap_or(0);
            out.push(char::from(ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = usize::try_from((buf << (5 - bits)) & 0x1f).unwrap_or(0);
        out.push(char::from(ALPHABET[idx]));
    }
    out
}

/// Formats a standard `otpauth://totp/...` URI compatible with Google Authenticator, Ente Auth, and 2FAS.
pub fn format_totp_otpauth_uri(username: &str, secret_bytes: &[u8]) -> String {
    let b32 = totp_secret_to_base32(secret_bytes);
    let safe_user: String = username
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
        .collect();
    let label = if safe_user.is_empty() {
        "admin"
    } else {
        safe_user.as_str()
    };
    format!(
        "otpauth://totp/CryptoPay:{label}?secret={b32}&issuer=CryptoPay&algorithm=SHA1&digits=6&period=30"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn argon2_gate_hashes_verifies_and_blocks_oom_phc() {
        let gate = Argon2Gate::new();
        let valid_pw = generate_random_secret_hex().unwrap();
        let wrong_pw = generate_random_secret_hex().unwrap();
        let phc = gate.hash_password(&valid_pw).await.unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(gate.verify_password(&valid_pw, &phc).await.unwrap());
        assert!(!gate.verify_password(&wrong_pw, &phc).await.unwrap());

        // Oversized password (>128 bytes) rejected immediately
        let huge = valid_pw.repeat(4);
        assert!(!gate.verify_password(&huge, &phc).await.unwrap());

        // Malicious PHC requesting 2 GiB RAM (m=2097152) MUST be rejected before Argon2 runs!
        let evil_phc = "$argon2id$v=19$m=2097152,t=2,p=1$c29tZXNhbHQxMjM0NTY$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(gate.verify_password(&valid_pw, evil_phc).await.is_err());
    }

    #[test]
    fn opaque_ids_are_unique_and_short() {
        let a = generate_opaque_id("inv").unwrap();
        let b = generate_opaque_id("inv").unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 26); // "inv_" (4) + 22 chars
    }

    #[test]
    fn rfc6238_official_sha1_vectors_and_step_replay_protection() {
        // Official RFC 6238 Appendix B SHA-1 test secret ("12345678901234567890", 20 bytes)
        // Last 6 digits of RFC 6238 8-digit vectors:
        // t=59 -> 94287082 -> "287082"
        // t=1111111109 -> 07081804 -> "081804"
        // t=1234567890 -> 89005924 -> "005924"
        let rfc_secret = b"12345678901234567890";
        assert_eq!(
            verify_totp_code_with_step(rfc_secret, "287082", 59, None).unwrap(),
            Some(1)
        );
        assert_eq!(
            verify_totp_code_with_step(rfc_secret, "081804", 1_111_111_109, None).unwrap(),
            Some(37_037_036)
        );
        let step = verify_totp_code_with_step(rfc_secret, "005924", 1_234_567_890, None)
            .unwrap()
            .unwrap();
        assert_eq!(step, 41_152_263);

        // Replaying the exact same 6-digit code in the same step MUST fail!
        assert_eq!(
            verify_totp_code_with_step(rfc_secret, "005924", 1_234_567_891, Some(step)).unwrap(),
            None
        );

        // ±1 step (±30s) skew accepted; ±2 steps (±60s) rejected
        assert!(verify_totp_code(rfc_secret, "005924", 1_234_567_890 + 30).unwrap());
        assert!(!verify_totp_code(rfc_secret, "005924", 1_234_567_890 + 60).unwrap());

        // Short weak secret (<128 bits) MUST fail
        assert!(verify_totp_code(b"short", "123456", 59).is_err());

        // RFC 4648 Base32 & otpauth URI verification
        assert_eq!(
            totp_secret_to_base32(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        let uri = format_totp_otpauth_uri("ops_admin", b"12345678901234567890");
        assert!(uri.starts_with("otpauth://totp/CryptoPay:ops_admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=CryptoPay"));
    }
}

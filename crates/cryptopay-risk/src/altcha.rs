use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::RiskError;

/// Default self-hosted `ALTCHA` `PoW` search bound (`25,000` iterations ≈ `~40-80ms` on mobile browsers,
/// stopping link-spam bots with zero external Google/Cloudflare CDN!).
pub const DEFAULT_ALTCHA_MAX_NUMBER: u32 = 25_000;
/// Maximum allowed `PoW` challenge TTL (`300s` = 5 minutes).
pub const MAX_ALTCHA_TTL_SECS: u64 = 300;

/// Self-hosted MIT `ALTCHA`-compatible SHA-256 Proof-of-Work challenge sent to `link.html`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AltchaChallenge {
    pub algorithm: String,
    pub challenge: String,
    pub maxnumber: u32,
    pub salt: String,
    pub signature: String,
}

/// Client-submitted solution to an [`AltchaChallenge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AltchaSolution {
    pub algorithm: String,
    pub challenge: String,
    pub number: u32,
    pub salt: String,
    pub signature: String,
}

/// Issues a fresh stateless `ALTCHA` SHA-256 Proof-of-Work challenge signed with server `hmac_secret`.
/// Embeds `expires=<unix>` inside `salt` so expired challenges are rejected before hashing.
pub fn issue_altcha_challenge(
    hmac_secret: &[u8; 32],
    max_number: u32,
    ttl_secs: u64,
    now_unix: i64,
) -> Result<AltchaChallenge, RiskError> {
    let bounded_max = max_number.clamp(100, 200_000);
    let bounded_ttl = ttl_secs.clamp(30, MAX_ALTCHA_TTL_SECS);
    let mut rnd = [0_u8; 16];
    getrandom::fill(&mut rnd).map_err(|_| RiskError::RngFailed)?;

    let secret_num_raw = u32::from_le_bytes([rnd[0], rnd[1], rnd[2], rnd[3]]);
    let secret_number = secret_num_raw % bounded_max;
    let expires_unix = now_unix.saturating_add(i64::try_from(bounded_ttl).unwrap_or(300));
    let salt = format!("{}?expires={expires_unix}", hex::encode(&rnd[4..16]));
    let challenge = sha256_challenge_hex(&salt, secret_number);
    let signature = hmac_sha256_hex(hmac_secret, challenge.as_bytes());

    Ok(AltchaChallenge {
        algorithm: "SHA-256".to_owned(),
        challenge,
        maxnumber: bounded_max,
        salt,
        signature,
    })
}

/// Verifies an [`AltchaSolution`] in constant time (algorithm, expiry, HMAC signature, and SHA-256 preimage).
/// Returns the unique 64-char `challenge` hex on success so callers can insert it into `replay_nonces`!
pub fn verify_altcha_solution(
    hmac_secret: &[u8; 32],
    sol: &AltchaSolution,
    now_unix: i64,
) -> Result<String, RiskError> {
    if sol.algorithm != "SHA-256" || sol.challenge.len() != 64 || sol.signature.len() != 64 {
        return Err(RiskError::InvalidPow("malformed ALTCHA solution"));
    }
    let expires_unix = parse_salt_expires(&sol.salt)?;
    if now_unix > expires_unix {
        return Err(RiskError::InvalidPow("ALTCHA challenge expired"));
    }

    let expected_sig = hmac_sha256_hex(hmac_secret, sol.challenge.as_bytes());
    let sig_ok: bool = expected_sig.as_bytes().ct_eq(sol.signature.as_bytes()).into();
    if !sig_ok {
        return Err(RiskError::InvalidPow("ALTCHA HMAC signature mismatch"));
    }

    let computed = sha256_challenge_hex(&sol.salt, sol.number);
    let hash_ok: bool = computed.as_bytes().ct_eq(sol.challenge.as_bytes()).into();
    if !hash_ok {
        return Err(RiskError::InvalidPow("ALTCHA SHA-256 preimage mismatch"));
    }
    Ok(sol.challenge.clone())
}

/// Deterministic client/test solver (mirrors browser `SubtleCrypto.digest('SHA-256')` loop).
pub fn solve_altcha_challenge(ch: &AltchaChallenge) -> Option<AltchaSolution> {
    for candidate in 0..=ch.maxnumber {
        if sha256_challenge_hex(&ch.salt, candidate) == ch.challenge {
            return Some(AltchaSolution {
                algorithm: ch.algorithm.clone(),
                challenge: ch.challenge.clone(),
                number: candidate,
                salt: ch.salt.clone(),
                signature: ch.signature.clone(),
            });
        }
    }
    None
}

fn sha256_challenge_hex(salt: &str, number: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(number.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

fn parse_salt_expires(salt: &str) -> Result<i64, RiskError> {
    let (_, query) = salt
        .split_once("?expires=")
        .ok_or(RiskError::InvalidPow("ALTCHA salt missing expires"))?;
    query
        .parse::<i64>()
        .map_err(|_| RiskError::InvalidPow("ALTCHA salt invalid expires"))
}

/// Pure RFC 2104 `HMAC-SHA256` using workspace `sha2` (zero extra dependencies!).
fn hmac_sha256_hex(key: &[u8; 32], message: &[u8]) -> String {
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for (idx, &kb) in key.iter().enumerate() {
        ipad[idx] ^= kb;
        opad[idx] ^= kb;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn altcha_pow_solve_verify_rejects_expired_tampered_and_wrong_secret() {
        let secret = [0x5a_u8; 32];
        let now = 1_796_000_000_i64;
        let challenge = issue_altcha_challenge(&secret, 500, 120, now).unwrap();
        let solution = solve_altcha_challenge(&challenge).expect("must find PoW preimage");

        // 1. Valid solution passes
        let verified_id = verify_altcha_solution(&secret, &solution, now + 10).unwrap();
        assert_eq!(verified_id, challenge.challenge);

        // 2. Expired solution rejected
        assert!(verify_altcha_solution(&secret, &solution, now + 121).is_err());

        // 3. Wrong HMAC secret rejected
        assert!(verify_altcha_solution(&[0x99_u8; 32], &solution, now + 10).is_err());

        // 4. Tampered number rejected
        let mut tampered = solution;
        tampered.number = tampered.number.wrapping_add(1);
        assert!(verify_altcha_solution(&secret, &tampered, now + 10).is_err());
    }
}

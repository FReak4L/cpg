use std::net::IpAddr;

use cryptopay_types::{EvmAddress, TonAddress, TronAddress};
use sha2::{Digest, Sha256};

/// Exact in-RAM size of the lock-free `ThreatBloom` filter: `256 KiB` (`2,097,152` bits = `2^21`).
/// Yields `< 0.002%` false-positive rate at `50,000` inserted threat indicators with **ZERO false negatives**.
pub const BLOOM_BYTES: usize = 256 * 1024;
const BLOOM_BITS: usize = BLOOM_BYTES * 8;
const BLOOM_BIT_MASK: usize = BLOOM_BITS - 1;
const BLOOM_HASH_PROBES: u64 = 5;

/// Fixed-size `256 KiB` double-hashed Bloom filter designed for `ArcSwap<ThreatBloom>` hot-path
/// lookups (`< 100ns` per check, zero heap growth, zero floating-point math).
#[derive(Clone)]
pub struct ThreatBloom {
    bits: Box<[u8; BLOOM_BYTES]>,
    count: usize,
    overflowed: bool,
}

impl std::fmt::Debug for ThreatBloom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreatBloom")
            .field("bytes", &BLOOM_BYTES)
            .field("inserted_count", &self.count)
            .field("overflowed", &self.overflowed)
            .finish_non_exhaustive()
    }
}

impl Default for ThreatBloom {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreatBloom {
    /// Creates an empty `256 KiB` Bloom filter (`0` items).
    pub fn new() -> Self {
        Self {
            bits: vec![0_u8; BLOOM_BYTES]
                .into_boxed_slice()
                .try_into()
                .expect("exact BLOOM_BYTES length"),
            count: 0,
            overflowed: false,
        }
    }

    pub const fn byte_len(&self) -> usize {
        BLOOM_BYTES
    }

    pub const fn inserted_count(&self) -> usize {
        self.count
    }

    /// Marks this Bloom filter as truncated/overflowed (> PG load cap) so callers fall back to
    /// direct indexed PostgreSQL lookups instead of risking silent false negatives!
    pub const fn mark_overflowed(&mut self) {
        self.overflowed = true;
    }

    pub const fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Inserts a normalized blockchain address under its chain family (`"evm"`, `"tron"`, `"ton"`).
    pub fn insert_address(&mut self, chain_family: &str, address: &str) {
        let key = format!(
            "addr:{}:{}",
            chain_family.trim().to_ascii_lowercase(),
            normalize_addr(chain_family, address)
        );
        self.insert_raw(key.as_bytes());
    }

    /// Checks whether `(chain_family, address)` might exist in PG16 `threat_addresses`.
    /// `false` is a **100% mathematical proof** of absence; `true` triggers an indexed PG16 lookup.
    pub fn might_contain_address(&self, chain_family: &str, address: &str) -> bool {
        let key = format!(
            "addr:{}:{}",
            chain_family.trim().to_ascii_lowercase(),
            normalize_addr(chain_family, address)
        );
        self.might_contain_raw(key.as_bytes())
    }

    /// Inserts a normalized ASCII lowercase domain into the phishing/drainer namespace.
    pub fn insert_domain(&mut self, domain: &str) {
        let key = format!(
            "dom:{}",
            domain.trim().trim_end_matches('.').to_ascii_lowercase()
        );
        self.insert_raw(key.as_bytes());
    }

    pub fn might_contain_domain(&self, domain: &str) -> bool {
        let key = format!(
            "dom:{}",
            domain.trim().trim_end_matches('.').to_ascii_lowercase()
        );
        self.might_contain_raw(key.as_bytes())
    }

    /// Inserts an exact IP string (`IPv4`, `IPv6`, or IPv4-mapped `::ffff:a.b.c.d`) into the bad-IP namespace.
    pub fn insert_ip(&mut self, ip: &str) {
        let key = format!("ip:{}", normalize_ip(ip));
        self.insert_raw(key.as_bytes());
    }

    pub fn might_contain_ip(&self, ip: &str) -> bool {
        let key = format!("ip:{}", normalize_ip(ip));
        self.might_contain_raw(key.as_bytes())
    }

    fn insert_raw(&mut self, bytes: &[u8]) {
        let (h1, h2) = hash_pair(bytes);
        for probe in 0..BLOOM_HASH_PROBES {
            let bit_idx = probe_bit_index(h1, h2, probe);
            self.bits[bit_idx >> 3] |= 1_u8 << (bit_idx & 7);
        }
        self.count = self.count.saturating_add(1);
    }

    fn might_contain_raw(&self, bytes: &[u8]) -> bool {
        let (h1, h2) = hash_pair(bytes);
        for probe in 0..BLOOM_HASH_PROBES {
            let bit_idx = probe_bit_index(h1, h2, probe);
            if (self.bits[bit_idx >> 3] & (1_u8 << (bit_idx & 7))) == 0 {
                return false;
            }
        }
        true
    }
}

/// Canonicalizes addresses deterministically across ALL wire representations to prevent cross-format AML evasion:
/// - `"evm"`: strict lowercase `0x<40-hex>` (identical across EIP-55, lowercase, and `0X` inputs).
/// - `"tron"`: canonical `Base58Check` `T...` (identical across `T...` and `41<40-hex>` inputs).
/// - `"ton"`: canonical raw `<wc>:<64-lowercase-hex>` (identical across `EQ...`, `UQ...`, and `0:...` inputs!).
pub fn normalize_addr(chain_family: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    if chain_family.eq_ignore_ascii_case("evm") {
        if let Ok(a) = EvmAddress::parse(trimmed) {
            return format!("0x{}", hex::encode(a.as_bytes()));
        }
        return trimmed.to_ascii_lowercase();
    }
    if chain_family.eq_ignore_ascii_case("tron") {
        if let Ok(a) = TronAddress::parse(trimmed) {
            return a.to_base58();
        }
        return trimmed.to_owned();
    }
    if chain_family.eq_ignore_ascii_case("ton") {
        if let Ok(a) = TonAddress::parse(trimmed) {
            return a.to_raw();
        }
        return trimmed.to_owned();
    }
    trimmed.to_owned()
}

/// Canonicalizes IP strings via `IpAddr`, unwrapping IPv4-mapped IPv6 (`::ffff:1.2.3.4` -> `1.2.3.4`)
/// and compressing leading-zero IPv6 (`2001:0db8::1` -> `2001:db8::1`).
pub fn normalize_ip(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let canonical = match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        };
        return canonical.to_string();
    }
    trimmed.to_ascii_lowercase()
}

fn hash_pair(bytes: &[u8]) -> (u64, u64) {
    let digest = Sha256::digest(bytes);
    let mut b1 = [0_u8; 8];
    let mut b2 = [0_u8; 8];
    b1.copy_from_slice(&digest[0..8]);
    b2.copy_from_slice(&digest[8..16]);
    let h1 = u64::from_le_bytes(b1);
    // Odd secondary hash guarantees full period modulo 2^21.
    let h2 = u64::from_le_bytes(b2) | 1;
    (h1, h2)
}

#[allow(clippy::cast_possible_truncation)]
fn probe_bit_index(h1: u64, h2: u64, probe: u64) -> usize {
    let mixed = h1.wrapping_add(probe.wrapping_mul(h2));
    (mixed as usize) & BLOOM_BIT_MASK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloom_256kib_zero_false_negatives_and_low_fp_rate_over_20k_entries() {
        let mut bloom = ThreatBloom::new();
        assert_eq!(bloom.byte_len(), 262_144);
        for idx in 0..20_000_u32 {
            bloom.insert_address("evm", &format!("0x{idx:040x}"));
        }
        assert_eq!(bloom.inserted_count(), 20_000);
        // Zero false negatives across all 20,000 inserted addresses (case-insensitive on EVM!)
        for idx in 0..20_000_u32 {
            assert!(bloom.might_contain_address("evm", &format!("0x{idx:040X}")));
        }
        // Check false-positive rate on 10,000 unseen addresses must be < 0.1% (< 10 hits)
        let mut fp = 0_usize;
        for idx in 100_000..110_000_u32 {
            if bloom.might_contain_address("evm", &format!("0x{idx:040x}")) {
                fp += 1;
            }
        }
        assert!(
            fp < 10,
            "Bloom false-positive count {fp}/10000 exceeded 0.1% bound"
        );
        // Namespace isolation: EVM address does not collide with domain namespace
        bloom.insert_domain("Evil-Phish.Example.");
        assert!(bloom.might_contain_domain("evil-phish.example"));
        assert!(!bloom.might_contain_address("evm", "evil-phish.example"));
    }
}

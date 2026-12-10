use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

use crate::error::TypesError;

/// Canonical 20-byte EVM address (Ethereum, Arbitrum, Base, BSC, Polygon).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvmAddress([u8; 20]);

impl EvmAddress {
    pub const fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    pub const fn is_zero(&self) -> bool {
        const ZERO: [u8; 20] = [0_u8; 20];
        matches!(self.0, ZERO)
    }

    /// Returns `true` for the EVM zero address (`0x000...0000`) or `0x000...dEaD` burn address.
    pub const fn is_known_burn(&self) -> bool {
        const ZERO: [u8; 20] = [0_u8; 20];
        const DEAD: [u8; 20] = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad,
        ];
        matches!(self.0, ZERO | DEAD)
    }

    /// Parses a `0x`-prefixed 40-hex-char EVM address.
    /// If mixed-case, strictly enforces EIP-55 checksum validity.
    pub fn parse(input: &str) -> Result<Self, TypesError> {
        let trimmed = input.trim();
        let hex_part = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .ok_or(TypesError::InvalidAddress("EVM address must start with 0x"))?;
        if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TypesError::InvalidAddress(
                "EVM address must be 40 hex chars",
            ));
        }
        let mut bytes = [0_u8; 20];
        hex::decode_to_slice(hex_part, &mut bytes)
            .map_err(|_| TypesError::InvalidAddress("EVM hex decode failed"))?;
        let addr = Self(bytes);

        let has_upper = hex_part.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = hex_part.bytes().any(|b| b.is_ascii_lowercase());
        if has_upper && has_lower {
            let expected = addr.to_eip55();
            if expected[2..] != *hex_part {
                return Err(TypesError::InvalidAddress("EVM EIP-55 checksum mismatch"));
            }
        }
        Ok(addr)
    }

    /// Formats canonical EIP-55 checksummed string (`0x...`).
    pub fn to_eip55(&self) -> String {
        let lower = hex::encode(self.0);
        let mut hash = [0_u8; 32];
        let mut keccak = Keccak::v256();
        keccak.update(lower.as_bytes());
        keccak.finalize(&mut hash);

        let mut out = String::with_capacity(42);
        out.push_str("0x");
        for (i, ch) in lower.chars().enumerate() {
            let nibble = if i % 2 == 0 {
                hash[i / 2] >> 4
            } else {
                hash[i / 2] & 0x0f
            };
            if ch.is_ascii_alphabetic() && nibble >= 8 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
        }
        out
    }
}

/// Canonical 20-byte TRON address payload (omitting the `0x41` mainnet tag byte).
/// Eliminates mismatch between `Base58Check` (`T...`), `41...` hex, and `TronGrid` 20-byte log hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TronAddress([u8; 20]);

impl TronAddress {
    pub const MAINNET_PREFIX: u8 = 0x41;

    pub const fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    pub const fn is_zero(&self) -> bool {
        const ZERO: [u8; 20] = [0_u8; 20];
        matches!(self.0, ZERO)
    }

    /// Strictly parses a user/merchant TRON `Base58Check` mainnet address (`T...`, 34 chars).
    /// NEVER accepts EVM `0x...` hex addresses, preventing cross-chain misconfiguration.
    pub fn parse_base58(input: &str) -> Result<Self, TypesError> {
        let s = input.trim();
        if !s.starts_with('T') || s.len() != 34 {
            return Err(TypesError::InvalidAddress(
                "TRON Base58 address must be 34 chars starting with T",
            ));
        }
        let decoded = bs58::decode(s)
            .with_check(None)
            .into_vec()
            .map_err(|_| TypesError::InvalidAddress("invalid TRON Base58Check checksum"))?;
        if decoded.len() != 21 || decoded[0] != Self::MAINNET_PREFIX {
            return Err(TypesError::InvalidAddress(
                "TRON address must decode to 0x41 + 20 bytes",
            ));
        }
        let mut raw = [0_u8; 20];
        raw.copy_from_slice(&decoded[1..21]);
        Ok(Self(raw))
    }

    /// Parses a `TronGrid` event log / RPC hex payload (`41<40-hex>`, `0x<40-hex>`, or `<40-hex>`).
    /// Use ONLY when decoding trusted on-chain RPC logs, never for merchant wallet config input!
    pub fn parse_log_hex(input: &str) -> Result<Self, TypesError> {
        let s = input.trim();
        let hex_part = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        if hex_part.len() == 42 && hex_part.starts_with("41") {
            let mut raw = [0_u8; 20];
            hex::decode_to_slice(&hex_part[2..], &mut raw)
                .map_err(|_| TypesError::InvalidAddress("invalid TRON 41-hex address"))?;
            return Ok(Self(raw));
        }
        if hex_part.len() == 40 {
            let mut raw = [0_u8; 20];
            hex::decode_to_slice(hex_part, &mut raw)
                .map_err(|_| TypesError::InvalidAddress("invalid TRON 20-byte log hex"))?;
            return Ok(Self(raw));
        }
        Err(TypesError::InvalidAddress("invalid TRON hex format"))
    }

    /// Parses canonical `Base58Check` (`T...`) OR explicit `41<40-hex>` TRON mainnet hex.
    /// Deliberately REJECTS bare `0x<40-hex>` EVM addresses to prevent silent cross-chain paste bugs.
    pub fn parse(input: &str) -> Result<Self, TypesError> {
        let s = input.trim();
        if s.starts_with('T') {
            return Self::parse_base58(s);
        }
        if s.len() == 42 && s.starts_with("41") {
            return Self::parse_log_hex(s);
        }
        Err(TypesError::InvalidAddress(
            "TRON address must be Base58 (T...) or 41-prefixed hex",
        ))
    }

    /// Encodes canonical `Base58Check` mainnet address (`T...`).
    pub fn to_base58(&self) -> String {
        let mut payload = [0_u8; 21];
        payload[0] = Self::MAINNET_PREFIX;
        payload[1..21].copy_from_slice(&self.0);
        let checksum = double_sha256_checksum(&payload);
        let mut full = [0_u8; 25];
        full[..21].copy_from_slice(&payload);
        full[21..25].copy_from_slice(&checksum);
        bs58::encode(full).into_string()
    }
}

fn double_sha256_checksum(data: &[u8]) -> [u8; 4] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    [second[0], second[1], second[2], second[3]]
}

/// Canonical TON address: `(workchain, 32-byte account hash)`.
/// Eliminates all `EQ...` vs `UQ...` vs `0:...` comparison bugs across Toncenter v3 & TONAPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TonAddress {
    pub workchain: i32,
    pub hash: [u8; 32],
}

impl TonAddress {
    const TAG_BOUNCEABLE: u8 = 0x11;
    const TAG_NON_BOUNCEABLE: u8 = 0x51;

    pub const fn new(workchain: i32, hash: [u8; 32]) -> Self {
        Self { workchain, hash }
    }

    pub const fn is_zero(&self) -> bool {
        const ZERO: [u8; 32] = [0_u8; 32];
        matches!(self.hash, ZERO)
    }

    /// Parses mainnet raw (`0:<64-hex>` or `-1:<64-hex>`) OR mainnet user-friendly
    /// Base64/Base64URL (`EQ`/`UQ`) with strict CRC16-CCITT (XMODEM) verification.
    /// Explicitly REJECTS testnet-only tags (`0x91` `kQ...` / `0xD1` `0Q...`).
    pub fn parse(input: &str) -> Result<Self, TypesError> {
        let s = input.trim();
        if let Some((wc_str, hash_hex)) = s.split_once(':') {
            let workchain: i32 = wc_str
                .parse()
                .map_err(|_| TypesError::InvalidAddress("invalid TON raw workchain"))?;
            if !(-1..=0).contains(&workchain) {
                return Err(TypesError::InvalidAddress("unsupported TON workchain"));
            }
            if hash_hex.len() != 64 {
                return Err(TypesError::InvalidAddress(
                    "TON raw hash must be 64 hex chars",
                ));
            }
            let mut hash = [0_u8; 32];
            hex::decode_to_slice(hash_hex, &mut hash)
                .map_err(|_| TypesError::InvalidAddress("invalid TON raw hex hash"))?;
            return Ok(Self { workchain, hash });
        }

        if s.len() != 48 {
            return Err(TypesError::InvalidAddress(
                "TON friendly address must be 48 chars",
            ));
        }
        let bytes = URL_SAFE
            .decode(s)
            .or_else(|_| URL_SAFE_NO_PAD.decode(s))
            .or_else(|_| STANDARD.decode(s))
            .map_err(|_| TypesError::InvalidAddress("invalid TON base64 encoding"))?;
        if bytes.len() != 36 {
            return Err(TypesError::InvalidAddress(
                "TON friendly payload must be 36 bytes",
            ));
        }
        let expected_crc = crc16_xmodem(&bytes[..34]);
        let actual_crc = u16::from_be_bytes([bytes[34], bytes[35]]);
        if expected_crc != actual_crc {
            return Err(TypesError::InvalidAddress("TON CRC16 checksum mismatch"));
        }
        let tag = bytes[0];
        let valid_mainnet_tag = matches!(tag, Self::TAG_BOUNCEABLE | Self::TAG_NON_BOUNCEABLE);
        if !valid_mainnet_tag {
            return Err(TypesError::InvalidAddress(
                "TON address tag must be mainnet EQ (0x11) or UQ (0x51)",
            ));
        }
        // Workchain is signed 8-bit integer (0x00 = basechain 0, 0xff = masterchain -1).
        let workchain = i32::from(i8::from_be_bytes([bytes[1]]));
        if !(-1..=0).contains(&workchain) {
            return Err(TypesError::InvalidAddress("unsupported TON workchain"));
        }
        let mut hash = [0_u8; 32];
        hash.copy_from_slice(&bytes[2..34]);
        Ok(Self { workchain, hash })
    }

    /// Formats non-bounceable `UQ...` address — ALWAYS display this for fresh/uninitialized
    /// customer deposit addresses so incoming funds never bounce back!
    pub fn to_non_bounceable_uq(&self) -> String {
        self.encode_friendly(Self::TAG_NON_BOUNCEABLE)
    }

    /// Formats bounceable `EQ...` address (used for smart contracts like Jetton masters).
    pub fn to_bounceable_eq(&self) -> String {
        self.encode_friendly(Self::TAG_BOUNCEABLE)
    }

    /// Formats canonical raw representation (`0:<64-lowercase-hex>`).
    pub fn to_raw(&self) -> String {
        format!("{}:{}", self.workchain, hex::encode(self.hash))
    }

    fn encode_friendly(&self, tag: u8) -> String {
        let mut buf = [0_u8; 36];
        buf[0] = tag;
        let wc_byte = match self.workchain {
            -1 => 0xff_u8,
            _ => 0x00_u8,
        };
        buf[1] = wc_byte;
        buf[2..34].copy_from_slice(&self.hash);
        let crc = crc16_xmodem(&buf[..34]).to_be_bytes();
        buf[34] = crc[0];
        buf[35] = crc[1];
        URL_SAFE.encode(buf)
    }
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Unified canonical deposit address across all supported address families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "family", content = "value", rename_all = "snake_case")]
pub enum CanonicalAddress {
    Evm(EvmAddress),
    Tron(TronAddress),
    Ton(TonAddress),
}

impl CanonicalAddress {
    /// Canonical user-facing display string (EIP-55 for EVM, Base58 `T...` for TRON, `UQ...` for TON).
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Evm(a) => a.to_eip55(),
            Self::Tron(a) => a.to_base58(),
            Self::Ton(a) => a.to_non_bounceable_uq(),
        }
    }

    /// Splits display string into `(first_6, middle, last_6)` for anti-clipboard-hijacker visual highlighting.
    pub fn visual_checksum_parts(&self) -> (String, String, String) {
        let full = self.to_display_string();
        if full.len() <= 12 {
            return (full, String::new(), String::new());
        }
        let first = full[..6].to_owned();
        let mid = full[6..full.len() - 6].to_owned();
        let last = full[full.len() - 6..].to_owned();
        (first, mid, last)
    }

    /// 3-zone 16-character visual checksum `(first_6, pre_mid, mid_4, post_mid, last_6)` defeating
    /// vanity Address-Poisoning attacks that only spoof the first 6 and last 6 characters.
    pub fn visual_checksum_3zone(&self) -> (String, String, String, String, String) {
        let full = self.to_display_string();
        if full.len() < 18 {
            return (
                full,
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            );
        }
        let mid_start = (full.len() / 2).saturating_sub(2);
        let mid_end = mid_start + 4;
        let tail_start = full.len() - 6;
        (
            full[..6].to_owned(),
            full[6..mid_start].to_owned(),
            full[mid_start..mid_end].to_owned(),
            full[mid_end..tail_start].to_owned(),
            full[tail_start..].to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn evm_eip55_valid_and_corrupted_rejected() {
        let valid = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
        let addr = EvmAddress::parse(valid).unwrap();
        assert_eq!(addr.to_eip55(), valid);

        // Flip one letter's case -> must fail EIP-55 check
        let corrupted = "0xa0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
        assert!(EvmAddress::parse(corrupted).is_err());

        // All-lowercase still accepted & canonicalized
        let lower = valid.to_ascii_lowercase();
        assert_eq!(EvmAddress::parse(&lower).unwrap(), addr);
    }

    #[test]
    fn tron_base58_and_trongrid_log_hex_canonicalize_identically() {
        let usdt_b58 = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
        let a = TronAddress::parse_base58(usdt_b58).unwrap();
        assert_eq!(a.to_base58(), usdt_b58);

        let log_hex = "a614f803b6fd780986a42c78ec9c7f77e6ded13c";
        let b = TronAddress::parse_log_hex(log_hex).unwrap();
        assert_eq!(a, b);

        let prefixed_hex = "41a614f803b6fd780986a42c78ec9c7f77e6ded13c";
        let c = TronAddress::parse(prefixed_hex).unwrap();
        assert_eq!(a, c);

        // Bare EVM 0x address MUST be rejected by TronAddress::parse & parse_base58!
        assert!(TronAddress::parse("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48").is_err());
        assert!(TronAddress::parse_base58("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48").is_err());

        // 3-zone 16-char visual checksum reconstructs exact address across EVM, TRON, TON
        for canon in [
            CanonicalAddress::Evm(
                EvmAddress::parse("0x71C7656EC7ab88b098defB751B7401B5f6d8976F").unwrap(),
            ),
            CanonicalAddress::Tron(
                TronAddress::parse_base58("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t").unwrap(),
            ),
            CanonicalAddress::Ton(TonAddress::new(0, [0x42_u8; 32])),
        ] {
            let (head, pre, mid, post, tail) = canon.visual_checksum_3zone();
            assert_eq!(head.len(), 6);
            assert_eq!(mid.len(), 4);
            assert_eq!(tail.len(), 6);
            assert_eq!(
                format!("{head}{pre}{mid}{post}{tail}"),
                canon.to_display_string()
            );
        }

        // Extreme boundaries [0x00; 20] & [0xff; 20] MUST always encode to 34-char Base58 starting with 'T'
        let min_tron = TronAddress::from_bytes([0x00; 20]).to_base58();
        let max_tron = TronAddress::from_bytes([0xff; 20]).to_base58();
        assert_eq!(min_tron.len(), 34);
        assert_eq!(max_tron.len(), 34);
        assert!(min_tron.starts_with('T') && max_tron.starts_with('T'));
        assert!(TronAddress::parse_base58(&min_tron).unwrap().is_zero());
    }

    #[test]
    fn official_eip55_specification_vectors_all_pass() {
        // Official EIP-55 test vectors from https://eips.ethereum.org/EIPS/eip-55
        let vectors = [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27b1fdb04752bbc536007a920d24acb045561c26",
        ];
        for v in vectors {
            let parsed = EvmAddress::parse(v).unwrap();
            assert_eq!(parsed.to_eip55(), v);
        }
        assert!(
            EvmAddress::parse("0x0000000000000000000000000000000000000000")
                .unwrap()
                .is_known_burn()
        );
        assert!(
            EvmAddress::parse("0x000000000000000000000000000000000000dEaD")
                .unwrap()
                .is_known_burn()
        );
    }

    #[test]
    fn ton_rejects_testnet_tags_kq_and_0q_on_mainnet() {
        let mainnet =
            TonAddress::parse("EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs").unwrap();
        // Construct testnet-only bounceable (0x91 = kQ...) and non-bounceable (0xD1 = 0Q...)
        for testnet_tag in [0x91_u8, 0xD1_u8] {
            let mut buf = [0_u8; 36];
            buf[0] = testnet_tag;
            buf[1] = 0x00;
            buf[2..34].copy_from_slice(&mainnet.hash);
            let crc = crc16_xmodem(&buf[..34]).to_be_bytes();
            buf[34] = crc[0];
            buf[35] = crc[1];
            let encoded = URL_SAFE.encode(buf);
            assert!(
                TonAddress::parse(&encoded).is_err(),
                "mainnet TonAddress::parse MUST reject testnet tag 0x{testnet_tag:02x}"
            );
        }
    }

    #[test]
    fn ton_eq_uq_and_raw_canonicalize_identically() {
        let usdt_eq = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
        let a = TonAddress::parse(usdt_eq).unwrap();
        assert_eq!(a.workchain, 0);
        assert_eq!(a.to_bounceable_eq(), usdt_eq);

        let uq = a.to_non_bounceable_uq();
        assert!(uq.starts_with("UQ"));
        assert_eq!(TonAddress::parse(&uq).unwrap(), a);

        let raw = a.to_raw();
        assert_eq!(TonAddress::parse(&raw).unwrap(), a);

        // Corrupt last char -> CRC16 must reject
        let bad = format!("{}A", &usdt_eq[..47]);
        assert!(TonAddress::parse(&bad).is_err());
    }

    proptest! {
        #[test]
        fn evm_roundtrip_property(raw in any::<[u8; 20]>()) {
            let a = EvmAddress::from_bytes(raw);
            let s = a.to_eip55();
            prop_assert_eq!(EvmAddress::parse(&s).unwrap(), a);
        }

        #[test]
        fn tron_roundtrip_property(raw in any::<[u8; 20]>()) {
            let a = TronAddress::from_bytes(raw);
            let s = a.to_base58();
            prop_assert!(s.starts_with('T'));
            prop_assert_eq!(TronAddress::parse(&s).unwrap(), a);
        }

        #[test]
        fn ton_roundtrip_property(wc in prop_oneof![Just(-1_i32), Just(0_i32)], hash in any::<[u8; 32]>()) {
            let a = TonAddress::new(wc, hash);
            let uq = a.to_non_bounceable_uq();
            let eq = a.to_bounceable_eq();
            let raw = a.to_raw();
            prop_assert_eq!(TonAddress::parse(&uq).unwrap(), a);
            prop_assert_eq!(TonAddress::parse(&eq).unwrap(), a);
            prop_assert_eq!(TonAddress::parse(&raw).unwrap(), a);
        }
    }
}

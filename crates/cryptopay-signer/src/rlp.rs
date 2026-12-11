//! Strict canonical RLP parser/encoder and EIP-1559 (Type 2) destination-pinned verifier.
//!
//! Zero external RLP crates, zero `unsafe`, zero floating-point math.
//! Hard-refuses non-canonical encodings, contract creation, non-empty `access_list`,
//! `approve()` (`0x095ea7b3`), `transferFrom()` (`0x23b872dd`), arbitrary calldata,
//! non-allowlisted token contracts, and any recipient outside `[active]` Cold Vault.

use cryptopay_types::{Chain, EvmAddress};
use k256::ecdsa::SigningKey;
use tiny_keccak::{Hasher, Keccak};

use crate::error::SignerError;
use crate::policy::{
    SweepPurpose, VerifiedColdVaultPolicy, evm_chain_from_id, max_evm_fee_per_gas_wei,
    max_gas_topup_atomic,
};

/// Exact ERC-20 `transfer(address,uint256)` 4-byte ABI function selector.
pub const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
/// Hard byte-length cap on raw unsigned EVM EIP-1559 payloads before RLP decoding (`DoS` guard).
pub const MAX_UNSIGNED_EVM_TX_BYTES: usize = 2_048;
/// Minimum EVM gas limit for 68-byte ERC-20 `transfer(address,uint256)` calldata (`> 21_000 + 68*16`).
pub const MIN_ERC20_TRANSFER_GAS_LIMIT: u64 = 25_000;

/// Decoded and policy-verified EIP-1559 unsigned transaction fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEip1559Tx {
    pub chain: Chain,
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: EvmAddress,
    pub value: u128,
    pub data: Vec<u8>,
    pub recipient: EvmAddress,
    pub is_erc20_transfer: bool,
}

#[derive(Debug)]
enum RlpItem<'a> {
    Bytes(&'a [u8]),
    List(Vec<RlpItem<'a>>),
}

/// Decodes a canonical RLP byte slice with strict minimal-length & zero-trailing-byte checks.
fn decode_rlp_exact(input: &[u8]) -> Result<RlpItem<'_>, SignerError> {
    let (item, consumed) = decode_rlp_item(input, 0)?;
    if consumed != input.len() {
        return Err(SignerError::InvalidTransaction("trailing RLP bytes"));
    }
    Ok(item)
}

fn decode_rlp_item(input: &[u8], depth: u8) -> Result<(RlpItem<'_>, usize), SignerError> {
    if depth > 4 {
        return Err(SignerError::InvalidTransaction("RLP nesting too deep"));
    }
    let &prefix = input
        .first()
        .ok_or(SignerError::InvalidTransaction("empty RLP slice"))?;

    match prefix {
        0x00..=0x7f => Ok((RlpItem::Bytes(&input[..1]), 1)),
        0x80..=0xb7 => {
            let len = usize::from(prefix - 0x80);
            let end = 1_usize
                .checked_add(len)
                .ok_or(SignerError::InvalidTransaction("RLP length overflow"))?;
            let payload = input
                .get(1..end)
                .ok_or(SignerError::InvalidTransaction("truncated RLP string"))?;
            if len == 1 && payload[0] < 0x80 {
                return Err(SignerError::InvalidTransaction(
                    "non-canonical single-byte RLP string",
                ));
            }
            Ok((RlpItem::Bytes(payload), end))
        }
        0xb8..=0xbf => {
            let len_of_len = usize::from(prefix - 0xb7);
            let len = decode_canonical_len(input, len_of_len, 56)?;
            let start = 1 + len_of_len;
            let end = start
                .checked_add(len)
                .ok_or(SignerError::InvalidTransaction("RLP length overflow"))?;
            let payload = input
                .get(start..end)
                .ok_or(SignerError::InvalidTransaction("truncated long RLP string"))?;
            Ok((RlpItem::Bytes(payload), end))
        }
        0xc0..=0xf7 => {
            let len = usize::from(prefix - 0xc0);
            let end = 1_usize
                .checked_add(len)
                .ok_or(SignerError::InvalidTransaction("RLP list overflow"))?;
            let slice = input
                .get(1..end)
                .ok_or(SignerError::InvalidTransaction("truncated RLP list"))?;
            let items = decode_rlp_list_items(slice, depth + 1)?;
            Ok((RlpItem::List(items), end))
        }
        0xf8..=0xff => {
            let len_of_len = usize::from(prefix - 0xf7);
            let len = decode_canonical_len(input, len_of_len, 56)?;
            let start = 1 + len_of_len;
            let end = start
                .checked_add(len)
                .ok_or(SignerError::InvalidTransaction("RLP list overflow"))?;
            let slice = input
                .get(start..end)
                .ok_or(SignerError::InvalidTransaction("truncated long RLP list"))?;
            let items = decode_rlp_list_items(slice, depth + 1)?;
            Ok((RlpItem::List(items), end))
        }
    }
}

fn decode_canonical_len(
    input: &[u8],
    len_of_len: usize,
    min_len: usize,
) -> Result<usize, SignerError> {
    if len_of_len == 0 || len_of_len > 4 {
        return Err(SignerError::InvalidTransaction("RLP length field invalid"));
    }
    let len_bytes = input
        .get(1..1 + len_of_len)
        .ok_or(SignerError::InvalidTransaction("truncated RLP length"))?;
    if len_bytes[0] == 0 {
        return Err(SignerError::InvalidTransaction(
            "non-canonical RLP length leading zero",
        ));
    }
    let mut len = 0_usize;
    for &b in len_bytes {
        len = (len << 8) | usize::from(b);
    }
    if len < min_len {
        return Err(SignerError::InvalidTransaction(
            "non-canonical long RLP prefix for short payload",
        ));
    }
    Ok(len)
}

fn decode_rlp_list_items(mut slice: &[u8], depth: u8) -> Result<Vec<RlpItem<'_>>, SignerError> {
    let mut out = Vec::new();
    while !slice.is_empty() {
        let (item, used) = decode_rlp_item(slice, depth)?;
        out.push(item);
        slice = &slice[used..];
    }
    Ok(out)
}

fn item_bytes<'a>(item: &'a RlpItem<'a>) -> Result<&'a [u8], SignerError> {
    match item {
        RlpItem::Bytes(b) => Ok(b),
        RlpItem::List(_) => Err(SignerError::InvalidTransaction(
            "expected RLP byte string, got list",
        )),
    }
}

fn decode_canonical_u64(item: &RlpItem<'_>) -> Result<u64, SignerError> {
    let b = item_bytes(item)?;
    if b.len() > 8 || (b.len() > 1 && b[0] == 0) || (b.len() == 1 && b[0] == 0) {
        return Err(SignerError::InvalidTransaction(
            "non-canonical RLP u64 integer",
        ));
    }
    let mut val = 0_u64;
    for &byte in b {
        val = (val << 8) | u64::from(byte);
    }
    Ok(val)
}

fn decode_canonical_u128(item: &RlpItem<'_>) -> Result<u128, SignerError> {
    let b = item_bytes(item)?;
    if b.len() > 16 || (b.len() > 1 && b[0] == 0) || (b.len() == 1 && b[0] == 0) {
        return Err(SignerError::InvalidTransaction(
            "non-canonical RLP u128 integer",
        ));
    }
    let mut val = 0_u128;
    for &byte in b {
        val = (val << 8) | u128::from(byte);
    }
    Ok(val)
}

/// Encodes a byte slice as canonical RLP.
pub fn encode_rlp_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
    } else if bytes.len() <= 55 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(0x80 + bytes.len() as u8);
        out.extend_from_slice(bytes);
    } else {
        let len_be = trim_be_usize(bytes.len());
        #[allow(clippy::cast_possible_truncation)]
        out.push(0xb7 + len_be.len() as u8);
        out.extend_from_slice(&len_be);
        out.extend_from_slice(bytes);
    }
}

/// Encodes an unsigned integer (`u128`) as canonical minimal big-endian RLP bytes.
pub fn encode_rlp_u128(val: u128, out: &mut Vec<u8>) {
    if val == 0 {
        out.push(0x80);
        return;
    }
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(15);
    encode_rlp_bytes(&be[first_nz..], out);
}

/// Wraps an already-encoded RLP list payload in its canonical RLP list header.
pub fn encode_rlp_list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    if payload.len() <= 55 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(0xc0 + payload.len() as u8);
    } else {
        let len_be = trim_be_usize(payload.len());
        #[allow(clippy::cast_possible_truncation)]
        out.push(0xf7 + len_be.len() as u8);
        out.extend_from_slice(&len_be);
    }
    out.extend_from_slice(payload);
    out
}

fn trim_be_usize(val: usize) -> Vec<u8> {
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    be[first_nz..].to_vec()
}

/// Builds an unsigned canonical EIP-1559 (Type 2) transaction payload (`0x02 || RLP([...])`).
#[allow(clippy::too_many_arguments)]
pub fn encode_unsigned_eip1559_tx(
    chain_id: u64,
    tx_sequence: u64,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
    gas_limit: u64,
    to: EvmAddress,
    value: u128,
    data: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(96 + data.len());
    encode_rlp_u128(u128::from(chain_id), &mut payload);
    encode_rlp_u128(u128::from(tx_sequence), &mut payload);
    encode_rlp_u128(max_priority_fee_per_gas, &mut payload);
    encode_rlp_u128(max_fee_per_gas, &mut payload);
    encode_rlp_u128(u128::from(gas_limit), &mut payload);
    encode_rlp_bytes(to.as_bytes(), &mut payload);
    encode_rlp_u128(value, &mut payload);
    encode_rlp_bytes(data, &mut payload);
    payload.push(0xc0); // empty access_list []
    let mut raw = Vec::with_capacity(1 + payload.len() + 9);
    raw.push(0x02);
    raw.extend_from_slice(&encode_rlp_list(&payload));
    raw
}

/// Parses an unsigned EIP-1559 (Type 2) raw transaction and enforces strict destination pinning
/// against `policy` and `purpose`.
#[allow(clippy::too_many_lines)]
pub fn verify_unsigned_eip1559_tx(
    unsigned_tx: &[u8],
    policy: &VerifiedColdVaultPolicy,
    purpose: SweepPurpose,
) -> Result<VerifiedEip1559Tx, SignerError> {
    if unsigned_tx.len() > MAX_UNSIGNED_EVM_TX_BYTES {
        return Err(SignerError::InvalidTransaction(
            "unsigned EIP-1559 payload exceeds 2 KiB safety limit",
        ));
    }
    if unsigned_tx.first() != Some(&0x02) {
        return Err(SignerError::InvalidTransaction(
            "only EIP-1559 Type-2 (0x02) EVM transactions are permitted",
        ));
    }
    let RlpItem::List(fields) = decode_rlp_exact(&unsigned_tx[1..])? else {
        return Err(SignerError::InvalidTransaction(
            "EIP-1559 payload must be an RLP list",
        ));
    };
    if fields.len() != 9 {
        return Err(SignerError::InvalidTransaction(
            "unsigned EIP-1559 list must contain exactly 9 fields",
        ));
    }

    let chain_id = decode_canonical_u64(&fields[0])?;
    let chain = evm_chain_from_id(chain_id)?;
    let nonce = decode_canonical_u64(&fields[1])?;
    let max_priority_fee_per_gas = decode_canonical_u128(&fields[2])?;
    let max_fee_per_gas = decode_canonical_u128(&fields[3])?;
    let gas_limit = decode_canonical_u64(&fields[4])?;
    if max_fee_per_gas == 0 || max_priority_fee_per_gas > max_fee_per_gas {
        return Err(SignerError::InvalidTransaction(
            "invalid EIP-1559 fee bounds (zero or priority > max_fee)",
        ));
    }
    if max_fee_per_gas > max_evm_fee_per_gas_wei(chain) {
        return Err(SignerError::PolicyViolation(
            "EVM max_fee_per_gas exceeds per-chain anti-fee-burn ceiling",
        ));
    }
    if !(21_000..=300_000).contains(&gas_limit) {
        return Err(SignerError::PolicyViolation(
            "EVM gas_limit outside safe [21_000, 300_000] sweep bounds",
        ));
    }
    let worst_case_fee = u128::from(gas_limit)
        .checked_mul(max_fee_per_gas)
        .ok_or(SignerError::PolicyViolation("EVM worst-case fee overflow"))?;
    if worst_case_fee > max_gas_topup_atomic(chain) {
        return Err(SignerError::PolicyViolation(
            "EVM gas_limit * max_fee_per_gas exceeds per-chain fee-burn ceiling",
        ));
    }

    let to_bytes = item_bytes(&fields[5])?;
    if to_bytes.len() != 20 {
        return Err(SignerError::PolicyViolation(
            "contract creation or invalid EVM `to` address forbidden",
        ));
    }
    let mut to_arr = [0_u8; 20];
    to_arr.copy_from_slice(to_bytes);
    let to = EvmAddress::from_bytes(to_arr);
    if to.is_known_burn() {
        return Err(SignerError::PolicyViolation(
            "burn/zero EVM destination forbidden",
        ));
    }

    let value = decode_canonical_u128(&fields[6])?;
    let data = item_bytes(&fields[7])?;

    // Strictly require empty access_list [] to eliminate gas-griefing or unexpected state warming.
    match &fields[8] {
        RlpItem::List(al) if al.is_empty() => {}
        _ => {
            return Err(SignerError::PolicyViolation(
                "non-empty EIP-1559 access_list is forbidden",
            ));
        }
    }

    let (recipient, is_erc20_transfer) = if data.is_empty() {
        if value == 0 {
            return Err(SignerError::PolicyViolation(
                "zero-value native EVM transfer forbidden",
            ));
        }
        match purpose {
            SweepPurpose::ColdVaultSweep => {
                if !policy.is_pinned_cold_evm(to) {
                    return Err(SignerError::PolicyViolation(
                        "EVM native sweep destination is NOT pinned in [active] Cold Vault",
                    ));
                }
            }
            SweepPurpose::GasTopUp { derivation_index } => {
                if !policy.is_verified_airlock_evm(to, derivation_index) {
                    return Err(SignerError::PolicyViolation(
                        "EVM gas top-up destination is NOT a verified [airlock] address",
                    ));
                }
                if value > max_gas_topup_atomic(chain) {
                    return Err(SignerError::PolicyViolation(
                        "EVM gas top-up exceeds hard per-chain safety ceiling",
                    ));
                }
            }
        }
        (to, false)
    } else {
        if gas_limit < MIN_ERC20_TRANSFER_GAS_LIMIT {
            return Err(SignerError::PolicyViolation(
                "EVM gas_limit insufficient for 68-byte ERC-20 transfer calldata",
            ));
        }
        if !matches!(purpose, SweepPurpose::ColdVaultSweep) {
            return Err(SignerError::PolicyViolation(
                "ERC-20 contract calls are forbidden for GasTopUp",
            ));
        }
        if value != 0 {
            return Err(SignerError::PolicyViolation(
                "non-zero native ETH value attached to ERC-20 transfer is forbidden",
            ));
        }
        if data.len() != 68 {
            return Err(SignerError::PolicyViolation(
                "ERC-20 calldata must be exact 68-byte transfer(address,uint256)",
            ));
        }
        if data[0..4] != ERC20_TRANSFER_SELECTOR {
            return Err(SignerError::PolicyViolation(
                "forbidden EVM function selector (only ERC-20 transfer 0xa9059cbb allowed; approve/transferFrom blocked)",
            ));
        }
        if data[4..16] != [0_u8; 12] {
            return Err(SignerError::PolicyViolation(
                "non-zero ABI padding in ERC-20 recipient address",
            ));
        }
        if data[36..68].iter().all(|&b| b == 0) {
            return Err(SignerError::PolicyViolation(
                "zero-amount ERC-20 transfer forbidden",
            ));
        }
        if !VerifiedColdVaultPolicy::is_allowlisted_evm_token_contract(chain, to) {
            return Err(SignerError::PolicyViolation(
                "target EVM contract is NOT in official USDT/USDC allowlist",
            ));
        }
        let mut rcpt_arr = [0_u8; 20];
        rcpt_arr.copy_from_slice(&data[16..36]);
        let recipient = EvmAddress::from_bytes(rcpt_arr);
        if !policy.is_pinned_cold_evm(recipient) {
            return Err(SignerError::PolicyViolation(
                "ERC-20 transfer recipient is NOT pinned in [active] Cold Vault",
            ));
        }
        (recipient, true)
    };

    Ok(VerifiedEip1559Tx {
        chain,
        chain_id,
        nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit,
        to,
        value,
        data: data.to_vec(),
        recipient,
        is_erc20_transfer,
    })
}

/// Verifies and signs an unsigned EIP-1559 transaction using secp256k1 recoverable ECDSA (low-S).
/// Returns `(signed_raw_tx, tx_hash_32, verified_summary)`.
pub fn verify_and_sign_eip1559(
    unsigned_tx: &[u8],
    policy: &VerifiedColdVaultPolicy,
    purpose: SweepPurpose,
    signing_key: &SigningKey,
) -> Result<(Vec<u8>, [u8; 32], VerifiedEip1559Tx), SignerError> {
    let verified = verify_unsigned_eip1559_tx(unsigned_tx, policy, purpose)?;

    let mut prehash = [0_u8; 32];
    let mut keccak = Keccak::v256();
    keccak.update(unsigned_tx);
    keccak.finalize(&mut prehash);

    let (sig, rec_id) = signing_key.sign_prehash_recoverable(&prehash);
    let sig_bytes = sig.to_bytes();
    let r = trim_leading_zeros(&sig_bytes[0..32]);
    let s = trim_leading_zeros(&sig_bytes[32..64]);
    let y_parity = u128::from(rec_id.to_byte() & 1);

    let mut payload = Vec::with_capacity(unsigned_tx.len() + 80);
    encode_rlp_u128(u128::from(verified.chain_id), &mut payload);
    encode_rlp_u128(u128::from(verified.nonce), &mut payload);
    encode_rlp_u128(verified.max_priority_fee_per_gas, &mut payload);
    encode_rlp_u128(verified.max_fee_per_gas, &mut payload);
    encode_rlp_u128(u128::from(verified.gas_limit), &mut payload);
    encode_rlp_bytes(verified.to.as_bytes(), &mut payload);
    encode_rlp_u128(verified.value, &mut payload);
    encode_rlp_bytes(&verified.data, &mut payload);
    payload.push(0xc0); // empty access_list []
    encode_rlp_u128(y_parity, &mut payload);
    encode_rlp_bytes(r, &mut payload);
    encode_rlp_bytes(s, &mut payload);

    let mut signed_raw = Vec::with_capacity(1 + payload.len() + 9);
    signed_raw.push(0x02);
    signed_raw.extend_from_slice(&encode_rlp_list(&payload));

    let mut tx_hash = [0_u8; 32];
    let mut tx_keccak = Keccak::v256();
    tx_keccak.update(&signed_raw);
    tx_keccak.finalize(&mut tx_hash);

    Ok((signed_raw, tx_hash, verified))
}

fn trim_leading_zeros(slice: &[u8]) -> &[u8] {
    let idx = slice.iter().position(|&b| b != 0).unwrap_or(slice.len());
    &slice[idx..]
}

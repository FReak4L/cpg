//! TRON raw protobuf & TON Wallet v4R2 destination-pinned verifiers and signers.
//!
//! Never trusts caller-supplied JSON destination fields over raw serialized transaction bytes:
//! TRON `Transaction.raw` protobuf bytes are decoded directly before verifying `TransferContract`
//! or `TriggerSmartContract` (`0xa9059cbb` TRC-20 `transfer` ONLY) and signing `SHA-256(raw_data)`.

use cryptopay_types::{Chain, TonAddress, TronAddress};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::SignerError;
use crate::policy::{SweepPurpose, VerifiedColdVaultPolicy, max_gas_topup_atomic};
use crate::rlp::ERC20_TRANSFER_SELECTOR;

const TRON_CONTRACT_TRANSFER: u64 = 1;
const TRON_CONTRACT_TRIGGER_SMART: u64 = 31;
/// Official TON TEP-74 Jetton `transfer` opcode (`0x0f8a7ea5`).
const TON_JETTON_TRANSFER_OPCODE: u32 = 0x0f8a_7ea5;

/// Verified summary of a TRON `Transaction.raw` protobuf payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTronTx {
    pub tx_id: [u8; 32],
    pub recipient: TronAddress,
    pub is_trc20_transfer: bool,
    pub amount_sun: u64,
}

/// Unsigned TON Wallet v4R2 transfer descriptor verified before Ed25519 signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TonUnsignedTransfer {
    pub subwallet_id: u32,
    pub valid_until: u32,
    pub seqno: u32,
    /// On-chain destination address (`UQ...`/`EQ...`/`0:...`).
    /// For native sweeps/top-ups this is the beneficiary; for Jetton transfers this is the sender's Jetton wallet.
    pub destination: String,
    pub amount_nanotons: u64,
    /// Strict TVM send mode: `3` (pay fees separately), `128` (carry all), or `160` (`128+32` destroy empty subwallet).
    pub send_mode: u8,
    pub is_jetton_transfer: bool,
    /// Required when `is_jetton_transfer == true`: must be pinned in `[active].ton_addresses`.
    pub jetton_recipient: Option<String>,
    /// Required when `is_jetton_transfer == true`: excess TON gas return address (`response_destination`).
    pub response_destination: Option<String>,
    pub purpose: SweepPurpose,
}

/// Verified & signed TON Wallet v4R2 transfer envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTonTransfer {
    pub signing_digest_hex: String,
    pub signature_hex: String,
    pub verified_recipient_uq: String,
    pub send_mode: u8,
}

/// Parses and policy-verifies TRON `Transaction.raw` protobuf bytes, then signs `SHA-256(raw_data)`.
/// Returns `(signature_65_bytes, verified_summary)`.
pub fn verify_and_sign_tron_raw(
    raw_data: &[u8],
    expected_tx_id: Option<&[u8; 32]>,
    policy: &VerifiedColdVaultPolicy,
    purpose: SweepPurpose,
    signing_key: &Secp256k1SigningKey,
) -> Result<([u8; 65], VerifiedTronTx), SignerError> {
    let verified = verify_tron_raw_protobuf(raw_data, expected_tx_id, policy, purpose)?;
    let (sig, rec_id) = signing_key.sign_prehash_recoverable(&verified.tx_id);
    let mut out = [0_u8; 65];
    out[0..64].copy_from_slice(&sig.to_bytes());
    out[64] = rec_id.to_byte();
    Ok((out, verified))
}

/// Parses raw TRON `Transaction.raw` protobuf wire bytes and enforces strict destination pinning.
#[allow(clippy::too_many_lines)]
pub fn verify_tron_raw_protobuf(
    raw_data: &[u8],
    expected_tx_id: Option<&[u8; 32]>,
    policy: &VerifiedColdVaultPolicy,
    purpose: SweepPurpose,
) -> Result<VerifiedTronTx, SignerError> {
    if raw_data.is_empty() || raw_data.len() > 8_192 {
        return Err(SignerError::InvalidTransaction(
            "TRON raw_data empty or oversized",
        ));
    }
    let tx_id: [u8; 32] = Sha256::digest(raw_data).into();
    if let Some(expected) = expected_tx_id
        && *expected != tx_id
    {
        return Err(SignerError::PolicyViolation(
            "TRON tx_id does not match SHA-256(raw_data)",
        ));
    }

    // Extract field 11 (`repeated Contract contract`) from Transaction.raw; enforce EXACTLY 1 contract.
    let mut cursor = ProtoCursor::new(raw_data);
    let mut contracts: Vec<&[u8]> = Vec::new();
    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (11, 2) => contracts.push(cursor.read_bytes()?),
            _ => cursor.skip_field(wire_type)?,
        }
    }
    if contracts.len() != 1 {
        return Err(SignerError::PolicyViolation(
            "TRON Transaction.raw must contain exactly one Contract",
        ));
    }

    // Parse Transaction.Contract: field 1 = type (varint), field 2 = parameter (Any).
    let mut c_cur = ProtoCursor::new(contracts[0]);
    let mut contract_type: Option<u64> = None;
    let mut any_bytes: Option<&[u8]> = None;
    while !c_cur.is_eof() {
        let (field_num, wire_type) = c_cur.read_tag()?;
        match (field_num, wire_type) {
            (1, 0) => contract_type = Some(c_cur.read_varint()?),
            (2, 2) => any_bytes = Some(c_cur.read_bytes()?),
            (5, 0) => {
                let perm_id = c_cur.read_varint()?;
                if perm_id != 0 {
                    return Err(SignerError::PolicyViolation(
                        "non-zero TRON permission_id forbidden",
                    ));
                }
            }
            _ => c_cur.skip_field(wire_type)?,
        }
    }
    let c_type = contract_type.ok_or(SignerError::InvalidTransaction(
        "missing TRON contract type",
    ))?;
    let any_raw = any_bytes.ok_or(SignerError::InvalidTransaction(
        "missing TRON contract parameter",
    ))?;

    // Parse google.protobuf.Any: field 1 = type_url, field 2 = value.
    let mut a_cur = ProtoCursor::new(any_raw);
    let mut type_url: Option<&str> = None;
    let mut inner_bytes: Option<&[u8]> = None;
    while !a_cur.is_eof() {
        let (field_num, wire_type) = a_cur.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                let b = a_cur.read_bytes()?;
                type_url = Some(
                    std::str::from_utf8(b)
                        .map_err(|_| SignerError::InvalidTransaction("invalid Any.type_url"))?,
                );
            }
            (2, 2) => inner_bytes = Some(a_cur.read_bytes()?),
            _ => a_cur.skip_field(wire_type)?,
        }
    }
    let inner = inner_bytes.ok_or(SignerError::InvalidTransaction("missing Any.value"))?;

    match c_type {
        TRON_CONTRACT_TRANSFER => {
            if let Some(url) = type_url
                && !url.ends_with("protocol.TransferContract")
            {
                return Err(SignerError::PolicyViolation(
                    "TRON Any.type_url mismatch for TransferContract",
                ));
            }
            let (to_addr, amount_sun) = parse_tron_transfer_contract(inner)?;
            if amount_sun == 0 || i64::try_from(amount_sun).is_err() {
                return Err(SignerError::PolicyViolation(
                    "TRON TransferContract amount must be in positive int64 range (1..=i64::MAX)",
                ));
            }
            match purpose {
                SweepPurpose::ColdVaultSweep => {
                    if !policy.is_pinned_cold_tron(to_addr) {
                        return Err(SignerError::PolicyViolation(
                            "TRON native sweep destination is NOT pinned in [active] Cold Vault",
                        ));
                    }
                }
                SweepPurpose::GasTopUp { derivation_index } => {
                    if !policy.is_verified_airlock_tron(to_addr, derivation_index) {
                        return Err(SignerError::PolicyViolation(
                            "TRON gas top-up destination is NOT a verified [airlock] address",
                        ));
                    }
                    if u128::from(amount_sun) > max_gas_topup_atomic(Chain::Tron) {
                        return Err(SignerError::PolicyViolation(
                            "TRON gas top-up exceeds 30 TRX safety ceiling",
                        ));
                    }
                }
            }
            Ok(VerifiedTronTx {
                tx_id,
                recipient: to_addr,
                is_trc20_transfer: false,
                amount_sun,
            })
        }
        TRON_CONTRACT_TRIGGER_SMART => {
            if !matches!(purpose, SweepPurpose::ColdVaultSweep) {
                return Err(SignerError::PolicyViolation(
                    "TRC-20 TriggerSmartContract is forbidden for GasTopUp",
                ));
            }
            if let Some(url) = type_url
                && !url.ends_with("protocol.TriggerSmartContract")
            {
                return Err(SignerError::PolicyViolation(
                    "TRON Any.type_url mismatch for TriggerSmartContract",
                ));
            }
            let (contract_addr, call_value, data) = parse_tron_trigger_smart_contract(inner)?;
            if call_value != 0 {
                return Err(SignerError::PolicyViolation(
                    "non-zero TRX call_value on TRC-20 transfer is forbidden",
                ));
            }
            if !VerifiedColdVaultPolicy::is_allowlisted_tron_token_contract(contract_addr) {
                return Err(SignerError::PolicyViolation(
                    "TRON contract is NOT in official TRC-20 USDT allowlist",
                ));
            }
            if data.len() != 68 {
                return Err(SignerError::PolicyViolation(
                    "TRC-20 calldata must be exact 68-byte transfer(address,uint256)",
                ));
            }
            if data[0..4] != ERC20_TRANSFER_SELECTOR {
                return Err(SignerError::PolicyViolation(
                    "forbidden TRC-20 selector (only 0xa9059cbb transfer allowed; approve/transferFrom blocked)",
                ));
            }
            if data[4..16] != [0_u8; 12] {
                return Err(SignerError::PolicyViolation(
                    "non-zero ABI padding in TRC-20 recipient address",
                ));
            }
            if data[36..68].iter().all(|&b| b == 0) {
                return Err(SignerError::PolicyViolation(
                    "zero-amount TRC-20 transfer forbidden",
                ));
            }
            let mut rcpt = [0_u8; 20];
            rcpt.copy_from_slice(&data[16..36]);
            let recipient = TronAddress::from_bytes(rcpt);
            if !policy.is_pinned_cold_tron(recipient) {
                return Err(SignerError::PolicyViolation(
                    "TRC-20 transfer recipient is NOT pinned in [active] Cold Vault",
                ));
            }
            Ok(VerifiedTronTx {
                tx_id,
                recipient,
                is_trc20_transfer: true,
                amount_sun: 0,
            })
        }
        _ => Err(SignerError::PolicyViolation(
            "forbidden TRON contract type (only TransferContract and allowlisted TRC-20 transfer permitted)",
        )),
    }
}

/// Verifies a TON Wallet v4R2 transfer against destination pinning and signs the canonical
/// TON Wallet v4R2 TVM signing-body cell SHA-256 representation hash:
/// `subwallet_id(32) | valid_until(32) | seqno(32) | op=0(8) | send_mode(8)` + `ref(internal_msg)`.
#[allow(clippy::too_many_lines)]
pub fn verify_and_sign_ton_v4r2(
    req: &TonUnsignedTransfer,
    policy: &VerifiedColdVaultPolicy,
    signing_key: &Ed25519SigningKey,
) -> Result<SignedTonTransfer, SignerError> {
    if !matches!(req.send_mode, 3 | 128 | 160) {
        return Err(SignerError::PolicyViolation(
            "TON send_mode must be 3 (standard), 128 (carry all), or 160 (carry all + destroy)",
        ));
    }
    if req.valid_until == 0 {
        return Err(SignerError::InvalidTransaction(
            "TON valid_until must be > 0",
        ));
    }

    let dest = TonAddress::parse(&req.destination)
        .map_err(|_| SignerError::InvalidTransaction("invalid TON destination address"))?;
    if dest.is_zero() {
        return Err(SignerError::PolicyViolation(
            "zero TON destination forbidden",
        ));
    }

    let (verified_recipient, refund_dest_opt) = if req.is_jetton_transfer {
        if !matches!(req.purpose, SweepPurpose::ColdVaultSweep) {
            return Err(SignerError::PolicyViolation(
                "TON Jetton transfer is forbidden for GasTopUp",
            ));
        }
        if req.send_mode != 3 {
            return Err(SignerError::PolicyViolation(
                "TON Jetton transfer must use bounded send_mode = 3 (not carry-all 128/160)",
            ));
        }
        let j_rcpt_str = req
            .jetton_recipient
            .as_deref()
            .ok_or(SignerError::PolicyViolation(
                "missing jetton_recipient for TON Jetton sweep",
            ))?;
        let j_rcpt = TonAddress::parse(j_rcpt_str)
            .map_err(|_| SignerError::InvalidTransaction("invalid TON jetton_recipient"))?;
        if !policy.is_pinned_cold_ton(j_rcpt) {
            return Err(SignerError::PolicyViolation(
                "TON Jetton recipient is NOT pinned in [active] Cold Vault",
            ));
        }
        let resp_str = req
            .response_destination
            .as_deref()
            .ok_or(SignerError::PolicyViolation(
                "missing response_destination for TON Jetton sweep",
            ))?;
        let resp = TonAddress::parse(resp_str)
            .map_err(|_| SignerError::InvalidTransaction("invalid TON response_destination"))?;
        if resp.is_zero()
            || (!policy.is_pinned_cold_ton(resp) && !policy.is_verified_airlock_ton(resp, None))
        {
            return Err(SignerError::PolicyViolation(
                "TON Jetton response_destination must be pinned in [active] or [airlock]",
            ));
        }
        if req.amount_nanotons == 0
            || u128::from(req.amount_nanotons) > max_gas_topup_atomic(Chain::Ton)
        {
            return Err(SignerError::PolicyViolation(
                "TON Jetton forward gas attachment outside (0, 0.25 TON] ceiling",
            ));
        }
        (j_rcpt, Some(resp))
    } else {
        match req.purpose {
            SweepPurpose::ColdVaultSweep => {
                if !policy.is_pinned_cold_ton(dest) {
                    return Err(SignerError::PolicyViolation(
                        "TON native sweep destination is NOT pinned in [active] Cold Vault",
                    ));
                }
                if req.send_mode == 3 && req.amount_nanotons == 0 {
                    return Err(SignerError::PolicyViolation(
                        "zero-amount TON mode-3 transfer forbidden",
                    ));
                }
            }
            SweepPurpose::GasTopUp { derivation_index } => {
                if req.send_mode != 3 {
                    return Err(SignerError::PolicyViolation(
                        "TON GasTopUp must use send_mode = 3",
                    ));
                }
                if !policy.is_verified_airlock_ton(dest, derivation_index) {
                    return Err(SignerError::PolicyViolation(
                        "TON gas top-up destination is NOT a verified [airlock] v4R2 address",
                    ));
                }
                if req.amount_nanotons == 0
                    || u128::from(req.amount_nanotons) > max_gas_topup_atomic(Chain::Ton)
                {
                    return Err(SignerError::PolicyViolation(
                        "TON gas top-up outside (0, 0.25 TON] safety ceiling",
                    ));
                }
            }
        }
        (dest, None)
    };

    // Build canonical TON Wallet v4R2 TVM signing-body cell hash (pure-Rust TVM cell repr):
    let (msg_cell_depth, msg_cell_hash) = if let Some(refund_dest) = refund_dest_opt {
        let mut j_body = Vec::with_capacity(96);
        j_body.extend_from_slice(&TON_JETTON_TRANSFER_OPCODE.to_be_bytes());
        j_body.extend_from_slice(&0_u64.to_be_bytes()); // query_id = 0
        j_body.extend_from_slice(&verified_recipient.workchain.to_be_bytes());
        j_body.extend_from_slice(&verified_recipient.hash);
        j_body.extend_from_slice(&refund_dest.workchain.to_be_bytes());
        j_body.extend_from_slice(&refund_dest.hash);
        let j_hash = tvm_ordinary_cell_hash(&j_body, &[]);

        let mut int_msg = Vec::with_capacity(48);
        int_msg.push(0x18); // int_msg_info$0 ihr_disabled:1 bounce:1 bounced:0
        int_msg.extend_from_slice(&dest.workchain.to_be_bytes());
        int_msg.extend_from_slice(&dest.hash);
        int_msg.extend_from_slice(&req.amount_nanotons.to_be_bytes());
        let msg_hash = tvm_ordinary_cell_hash(&int_msg, &[(0_u16, j_hash)]);
        (1_u16, msg_hash)
    } else {
        let mut int_msg = Vec::with_capacity(48);
        int_msg.push(0x10); // non-bounceable int_msg_info
        int_msg.extend_from_slice(&dest.workchain.to_be_bytes());
        int_msg.extend_from_slice(&dest.hash);
        int_msg.extend_from_slice(&req.amount_nanotons.to_be_bytes());
        let msg_hash = tvm_ordinary_cell_hash(&int_msg, &[]);
        (0_u16, msg_hash)
    };

    let mut body_bytes = Vec::with_capacity(14);
    body_bytes.extend_from_slice(&req.subwallet_id.to_be_bytes());
    body_bytes.extend_from_slice(&req.valid_until.to_be_bytes());
    body_bytes.extend_from_slice(&req.seqno.to_be_bytes());
    body_bytes.push(0_u8); // v4R2 op = 0 (simple send)
    body_bytes.push(req.send_mode);
    let digest = tvm_ordinary_cell_hash(&body_bytes, &[(msg_cell_depth, msg_cell_hash)]);

    let sig = signing_key.sign(&digest);
    Ok(SignedTonTransfer {
        signing_digest_hex: hex::encode(digest),
        signature_hex: hex::encode(sig.to_bytes()),
        verified_recipient_uq: verified_recipient.to_non_bounceable_uq(),
        send_mode: req.send_mode,
    })
}

/// Computes canonical TON TVM ordinary cell SHA-256 representation hash for byte-aligned data + refs.
fn tvm_ordinary_cell_hash(data: &[u8], refs: &[(u16, [u8; 32])]) -> [u8; 32] {
    let mut h = Sha256::new();
    #[allow(clippy::cast_possible_truncation)]
    let d1 = refs.len() as u8;
    #[allow(clippy::cast_possible_truncation)]
    let d2 = (data.len() * 2) as u8;
    h.update([d1, d2]);
    h.update(data);
    for (depth, _) in refs {
        h.update(depth.to_be_bytes());
    }
    for (_, ref_hash) in refs {
        h.update(ref_hash);
    }
    h.finalize().into()
}

fn parse_tron_21b_address(bytes: &[u8]) -> Result<TronAddress, SignerError> {
    if bytes.len() != 21 || bytes[0] != TronAddress::MAINNET_PREFIX {
        return Err(SignerError::InvalidTransaction(
            "TRON protobuf address must be 21 bytes starting with 0x41",
        ));
    }
    let mut arr = [0_u8; 20];
    arr.copy_from_slice(&bytes[1..21]);
    let addr = TronAddress::from_bytes(arr);
    if addr.is_zero() {
        return Err(SignerError::PolicyViolation("zero TRON address forbidden"));
    }
    Ok(addr)
}

fn parse_tron_transfer_contract(bytes: &[u8]) -> Result<(TronAddress, u64), SignerError> {
    let mut cur = ProtoCursor::new(bytes);
    let mut to_addr: Option<TronAddress> = None;
    let mut amount: u64 = 0;
    while !cur.is_eof() {
        let (field_num, wire_type) = cur.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                let _owner = parse_tron_21b_address(cur.read_bytes()?)?;
            }
            (2, 2) => to_addr = Some(parse_tron_21b_address(cur.read_bytes()?)?),
            (3, 0) => amount = cur.read_varint()?,
            _ => {
                return Err(SignerError::InvalidTransaction(
                    "unexpected field in TRON TransferContract",
                ));
            }
        }
    }
    let to = to_addr.ok_or(SignerError::InvalidTransaction(
        "missing to_address in TRON TransferContract",
    ))?;
    Ok((to, amount))
}

fn parse_tron_trigger_smart_contract(
    bytes: &[u8],
) -> Result<(TronAddress, u64, &[u8]), SignerError> {
    let mut cur = ProtoCursor::new(bytes);
    let mut contract: Option<TronAddress> = None;
    let mut call_value: u64 = 0;
    let mut data: Option<&[u8]> = None;
    while !cur.is_eof() {
        let (field_num, wire_type) = cur.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                let _owner = parse_tron_21b_address(cur.read_bytes()?)?;
            }
            (2, 2) => contract = Some(parse_tron_21b_address(cur.read_bytes()?)?),
            (3, 0) => call_value = cur.read_varint()?,
            (4, 2) => data = Some(cur.read_bytes()?),
            _ => {
                return Err(SignerError::InvalidTransaction(
                    "unexpected field in TRON TriggerSmartContract",
                ));
            }
        }
    }
    let contract_addr = contract.ok_or(SignerError::InvalidTransaction(
        "missing contract_address in TRON TriggerSmartContract",
    ))?;
    let calldata = data.ok_or(SignerError::InvalidTransaction(
        "missing data in TRON TriggerSmartContract",
    ))?;
    Ok((contract_addr, call_value, calldata))
}

/// Minimal zero-dependency strict protobuf wire reader (rejects truncated/overflowing varints).
struct ProtoCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64, SignerError> {
        let mut result = 0_u64;
        let mut shift = 0_u32;
        for _ in 0..10 {
            let &byte = self
                .buf
                .get(self.pos)
                .ok_or(SignerError::InvalidTransaction("truncated protobuf varint"))?;
            self.pos += 1;
            let low = u64::from(byte & 0x7f);
            if shift == 63 && low > 1 {
                return Err(SignerError::InvalidTransaction("protobuf varint overflow"));
            }
            result |= low << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(SignerError::InvalidTransaction("protobuf varint too long"))
    }

    fn read_tag(&mut self) -> Result<(u64, u64), SignerError> {
        let tag = self.read_varint()?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 0 {
            return Err(SignerError::InvalidTransaction("protobuf field number 0"));
        }
        Ok((field_num, wire_type))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], SignerError> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64)
            .map_err(|_| SignerError::InvalidTransaction("protobuf length overflow"))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(SignerError::InvalidTransaction("protobuf slice overflow"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(SignerError::InvalidTransaction("truncated protobuf bytes"))?;
        self.pos = end;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u64) -> Result<(), SignerError> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                let end = self
                    .pos
                    .checked_add(8)
                    .filter(|&e| e <= self.buf.len())
                    .ok_or(SignerError::InvalidTransaction("truncated 64-bit field"))?;
                self.pos = end;
                Ok(())
            }
            2 => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            5 => {
                let end = self
                    .pos
                    .checked_add(4)
                    .filter(|&e| e <= self.buf.len())
                    .ok_or(SignerError::InvalidTransaction("truncated 32-bit field"))?;
                self.pos = end;
                Ok(())
            }
            _ => Err(SignerError::InvalidTransaction(
                "unsupported protobuf wire type",
            )),
        }
    }
}

/// Helper to encode a protobuf varint (used for tests & TRON transaction construction).
pub fn encode_proto_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        #[allow(clippy::cast_possible_truncation)]
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

/// Helper to encode a length-delimited protobuf field.
pub fn encode_proto_bytes_field(field_num: u64, data: &[u8], out: &mut Vec<u8>) {
    encode_proto_varint((field_num << 3) | 2, out);
    encode_proto_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

/// Helper to encode a varint protobuf field.
pub fn encode_proto_varint_field(field_num: u64, val: u64, out: &mut Vec<u8>) {
    encode_proto_varint(field_num << 3, out);
    encode_proto_varint(val, out);
}

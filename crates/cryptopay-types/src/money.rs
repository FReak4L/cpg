use serde::{Deserialize, Serialize};

use crate::error::TypesError;

/// Minimum USD invoice amount: $1.00 (100 cents).
pub const MIN_USD_CENTS: u64 = 100;
/// Maximum USD invoice amount: $1,000,000.00 (100,000,000 cents).
pub const MAX_USD_CENTS: u64 = 100_000_000;
/// Default tolerance band: ±$0.02 (2 cents).
pub const DEFAULT_TOLERANCE_CENTS: u64 = 2;
/// Minimum spacing between concurrent active unique amounts on the same `(chain, asset, address)`:
/// `$0.05` (5 cents) guarantees ZERO overlap between `±$0.02` tolerance windows!
pub const DEFAULT_SLOT_STEP_CENTS: u64 = 5;
/// 20 concurrent slots per exact base price on a single cold address (`+0.01 .. +0.96`).
pub const MAX_SLOTS_PER_ADDRESS: u8 = 20;
/// 999 concurrent sub-cent micro-slots per shared address (`+0.0001 .. +0.0999` — 100 users fit in <= $0.01!).
pub const MAX_MICRO_SLOTS_PER_ADDRESS: u16 = 999;

/// USD value in integer cents (zero floating-point anywhere).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UsdCents(u64);

impl UsdCents {
    pub fn new(cents: u64) -> Result<Self, TypesError> {
        if !(MIN_USD_CENTS..=MAX_USD_CENTS).contains(&cents) {
            return Err(TypesError::AmountOutOfRange);
        }
        Ok(Self(cents))
    }

    /// Validated USD amount for CEX Delta Top-Up sub-slots (allows `$0.01 .. $1,000,000.00`).
    pub fn new_delta_topup(cents: u64) -> Result<Self, TypesError> {
        if !(1..=MAX_USD_CENTS).contains(&cents) {
            return Err(TypesError::AmountOutOfRange);
        }
        Ok(Self(cents))
    }

    pub const fn from_raw_unchecked(cents: u64) -> Self {
        Self(cents)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// On-chain atomic integer unit (wei / sun / nanoton / micro-USDT).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AtomicAmount(pub u128);

impl AtomicAmount {
    pub const fn raw(self) -> u128 {
        self.0
    }
}

/// Allocates a 2-decimal unique USD amount (`>= $0.05` step spacing) that is guaranteed
/// NOT to collide or overlap `±$0.02` tolerance bands with any `active_amounts_cents`
/// currently open on the same `(chain, asset, deposit_address)`.
pub fn allocate_unique_slot(
    base: UsdCents,
    active_amounts_cents: &[u64],
    tolerance_cents: u64,
) -> Result<UsdCents, TypesError> {
    let min_gap = tolerance_cents
        .checked_mul(2)
        .and_then(|v| v.checked_add(1))
        .ok_or(TypesError::ArithmeticOverflow)?;
    let step = min_gap.max(DEFAULT_SLOT_STEP_CENTS);

    // Start at base + 1 cent so unique amounts are visibly distinct and CEX 2-decimal compatible.
    for slot_idx in 0..u64::from(MAX_SLOTS_PER_ADDRESS) {
        let offset = slot_idx
            .checked_mul(step)
            .and_then(|v| v.checked_add(1))
            .ok_or(TypesError::ArithmeticOverflow)?;
        let candidate = base
            .raw()
            .checked_add(offset)
            .ok_or(TypesError::ArithmeticOverflow)?;
        if candidate > MAX_USD_CENTS {
            return Err(TypesError::AmountOutOfRange);
        }
        let overlaps = active_amounts_cents
            .iter()
            .any(|&existing| existing.abs_diff(candidate) < min_gap);
        if !overlaps {
            return UsdCents::new(candidate);
        }
    }
    Err(TypesError::SlotExhausted)
}

/// Returns the atomic step size for 1 unit at `display_decimals` (e.g. `0.0001` -> `10^(decimals - 4)`).
pub fn micro_step_atomic(decimals: u8, display_decimals: u8) -> Result<u128, TypesError> {
    if display_decimals > decimals || decimals > 18 {
        return Err(TypesError::ArithmeticOverflow);
    }
    let shift = u32::from(decimals - display_decimals);
    10_u128
        .checked_pow(shift)
        .ok_or(TypesError::ArithmeticOverflow)
}

/// Allocates a collision-free sub-cent micro-amount (`0.0001` step for 4-decimal stablecoins/TRX/TON,
/// `0.000001` step for 6-decimal ETH/BNB) supporting up to **999 concurrent invoices per shared address**
/// (`100` concurrent `$1.00` payers land in `1.0001 .. 1.0100`, max `$0.01` overhead, zero slot overlap!).
/// Allocates a sub-cent unique micro-slot against active `(expected_atomic, tolerance_atomic)`
/// bands on a shared deposit address, ensuring zero tolerance overlap even with legacy invoices.
pub fn allocate_unique_micro_slot_with_bands(
    base_usd_cents: UsdCents,
    active_bands: &[(u128, u128)],
    price_usd_micros: u128,
    decimals: u8,
    display_decimals: u8,
) -> Result<AtomicAmount, TypesError> {
    let raw_base = usd_cents_to_atomic(base_usd_cents, price_usd_micros, decimals)?;
    let quantized_base = quantize_atomic_ceil(raw_base, decimals, display_decimals)?.raw();
    let step = micro_step_atomic(decimals, display_decimals)?;
    let my_tol = step / 3;

    for k in 1_u128..=u128::from(MAX_MICRO_SLOTS_PER_ADDRESS) {
        let delta = k.checked_mul(step).ok_or(TypesError::ArithmeticOverflow)?;
        let candidate = quantized_base
            .checked_add(delta)
            .ok_or(TypesError::ArithmeticOverflow)?;
        let collides = active_bands.iter().any(|&(existing, existing_tol)| {
            existing.abs_diff(candidate) <= existing_tol.saturating_add(my_tol)
        });
        if !collides {
            return Ok(AtomicAmount(candidate));
        }
    }
    Err(TypesError::SlotExhausted)
}

/// Allocates a sub-cent unique micro-slot assuming active slots share the same micro-step band.
pub fn allocate_unique_micro_slot(
    base_usd_cents: UsdCents,
    active_atomic: &[u128],
    price_usd_micros: u128,
    decimals: u8,
    display_decimals: u8,
) -> Result<AtomicAmount, TypesError> {
    let step = micro_step_atomic(decimals, display_decimals)?;
    let my_tol = step / 3;
    let bands: Vec<(u128, u128)> = active_atomic.iter().map(|&a| (a, my_tol)).collect();
    allocate_unique_micro_slot_with_bands(
        base_usd_cents,
        &bands,
        price_usd_micros,
        decimals,
        display_decimals,
    )
}

/// Outcome of evaluating a received payment against an invoice's expected amount & tolerance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PaymentMatch {
    Exact,
    /// Within `±tolerance_cents` (`±$0.02`); `diff_cents` is positive for slight overpay, negative for slight underpay.
    WithinTolerance {
        diff_cents: i64,
    },
    /// Strictly below `expected - tolerance`; triggers Delta Top-Up Recovery UI.
    Underpaid {
        shortfall_cents: u64,
    },
    /// Strictly above `expected + tolerance`; settles invoice & records `OVERPAID_CREDIT_DUE` ledger entry.
    Overpaid {
        excess_cents: u64,
    },
}

pub fn evaluate_usd_payment(
    expected: UsdCents,
    received_cents: u64,
    tolerance_cents: u64,
) -> PaymentMatch {
    let exp = expected.raw();
    if received_cents == exp {
        return PaymentMatch::Exact;
    }
    let diff = exp.abs_diff(received_cents);
    if diff <= tolerance_cents {
        let signed = if received_cents > exp {
            i64::try_from(diff).unwrap_or(i64::MAX)
        } else {
            -i64::try_from(diff).unwrap_or(i64::MAX)
        };
        return PaymentMatch::WithinTolerance { diff_cents: signed };
    }
    if received_cents < exp {
        PaymentMatch::Underpaid {
            shortfall_cents: exp - received_cents,
        }
    } else {
        PaymentMatch::Overpaid {
            excess_cents: received_cents - exp,
        }
    }
}

/// Converts `usd_cents` into atomic token units using a decentralized integer price quote
/// (`price_usd_micros`: USD price scaled by `10^6`, e.g., `$1.00 = 1_000_000`, `$553.775 = 553_775_000`).
/// Rounds UP (ceiling) by 1 atomic unit so the merchant never loses dust to rounding.
///
/// Uses pure checked `u128` arithmetic (scales cleanly up to 18 decimals without overflow).
pub fn usd_cents_to_atomic(
    usd_cents: UsdCents,
    price_usd_micros: u128,
    decimals: u8,
) -> Result<AtomicAmount, TypesError> {
    if price_usd_micros == 0 || decimals > 18 {
        return Err(TypesError::ArithmeticOverflow);
    }
    // usd_cents / 100 USD = (usd_cents * 10_000) / 1_000_000 USD.
    // atomic = ceil((usd_cents * 10_000 * 10^decimals) / price_usd_micros).
    // Split 10^decimals to avoid u128 overflow for 18 decimals when usd_cents is large:
    // Notice 10_000 * 10^18 = 10^22, and MAX_USD_CENTS = 10^8 => max numerator = 10^30 < u128::MAX (~3.4e38)!
    let scale = 10_u128
        .checked_pow(u32::from(decimals))
        .ok_or(TypesError::ArithmeticOverflow)?;
    let numerator = u128::from(usd_cents.raw())
        .checked_mul(10_000)
        .and_then(|v| v.checked_mul(scale))
        .ok_or(TypesError::ArithmeticOverflow)?;
    let quotient = numerator / price_usd_micros;
    let remainder = numerator % price_usd_micros;
    let rounded_up = if remainder > 0 {
        quotient
            .checked_add(1)
            .ok_or(TypesError::ArithmeticOverflow)?
    } else {
        quotient
    };
    Ok(AtomicAmount(rounded_up))
}

/// Quantizes an atomic amount UP (ceiling) to `display_decimals` significant decimal places
/// so the displayed amount string is 100% lossless (`parse(format) == quantized`) and never
/// rounds down against the merchant.
pub fn quantize_atomic_ceil(
    amount: AtomicAmount,
    decimals: u8,
    display_decimals: u8,
) -> Result<AtomicAmount, TypesError> {
    if decimals > 18 {
        return Err(TypesError::ArithmeticOverflow);
    }
    let keep = display_decimals.min(decimals);
    let drop_digits = decimals - keep;
    if drop_digits == 0 {
        return Ok(amount);
    }
    let step = 10_u128
        .checked_pow(u32::from(drop_digits))
        .ok_or(TypesError::ArithmeticOverflow)?;
    let rem = amount.0 % step;
    if rem == 0 {
        return Ok(amount);
    }
    let bumped = amount
        .0
        .checked_add(step - rem)
        .ok_or(TypesError::ArithmeticOverflow)?;
    Ok(AtomicAmount(bumped))
}

/// Atomic-unit evaluation outcome for on-chain watcher settlement (pure integer `u128`, zero float drift).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AtomicPaymentMatch {
    Exact,
    WithinTolerance { diff_atomic: u128, underpaid: bool },
    Underpaid { shortfall_atomic: u128 },
    Overpaid { excess_atomic: u128 },
}

/// Evaluates an on-chain received atomic amount directly against expected atomic amount & tolerance.
pub fn evaluate_atomic_payment(
    expected: AtomicAmount,
    received: AtomicAmount,
    tolerance: AtomicAmount,
) -> AtomicPaymentMatch {
    if received.0 == expected.0 {
        return AtomicPaymentMatch::Exact;
    }
    let diff = expected.0.abs_diff(received.0);
    if diff <= tolerance.0 {
        return AtomicPaymentMatch::WithinTolerance {
            diff_atomic: diff,
            underpaid: received.0 < expected.0,
        };
    }
    if received.0 < expected.0 {
        AtomicPaymentMatch::Underpaid {
            shortfall_atomic: diff,
        }
    } else {
        AtomicPaymentMatch::Overpaid {
            excess_atomic: diff,
        }
    }
}

/// Converts a USD cent tolerance band (e.g., `2` cents = `$0.02`) into atomic token units (rounded DOWN
/// so tolerance never silently widens beyond the configured USD ceiling).
pub fn usd_cents_to_tolerance_atomic(
    tolerance_cents: u64,
    price_usd_micros: u128,
    decimals: u8,
) -> Result<AtomicAmount, TypesError> {
    if price_usd_micros == 0 || decimals > 18 {
        return Err(TypesError::ArithmeticOverflow);
    }
    if tolerance_cents == 0 {
        return Ok(AtomicAmount(0));
    }
    let scale = 10_u128
        .checked_pow(u32::from(decimals))
        .ok_or(TypesError::ArithmeticOverflow)?;
    let numerator = u128::from(tolerance_cents)
        .checked_mul(10_000)
        .and_then(|v| v.checked_mul(scale))
        .ok_or(TypesError::ArithmeticOverflow)?;
    Ok(AtomicAmount(numerator / price_usd_micros))
}

/// Formats atomic integer units as a clean human-readable decimal string (zero float math, panic-free).
/// If `max_display_decimals < decimals` and lower digits are non-zero, rounds **UP (ceiling)**
/// so a customer copying the formatted string NEVER underpays!
pub fn format_atomic(amount: AtomicAmount, decimals: u8, max_display_decimals: u8) -> String {
    if decimals == 0 {
        return amount.0.to_string();
    }
    let safe_decimals = decimals.min(18);
    let rounded =
        quantize_atomic_ceil(amount, safe_decimals, max_display_decimals).unwrap_or(amount);
    let scale = 10_u128.pow(u32::from(safe_decimals));
    let whole = rounded.0 / scale;
    let frac = rounded.0 % scale;
    let mut frac_str = format!("{frac:0>width$}", width = usize::from(safe_decimals));
    let cap = usize::from(max_display_decimals.min(safe_decimals));
    frac_str.truncate(cap);
    let trimmed = frac_str.trim_end_matches('0');
    if trimmed.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{trimmed}")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn stablecoin_scaling_6_vs_18_decimals() {
        let ten_06 = UsdCents::new(1006).unwrap(); // $10.06
        let peg = 1_000_000_u128; // $1.00
        let trc20 = usd_cents_to_atomic(ten_06, peg, 6).unwrap();
        assert_eq!(trc20.raw(), 10_060_000);
        assert_eq!(format_atomic(trc20, 6, 6), "10.06");

        let bep20 = usd_cents_to_atomic(ten_06, peg, 18).unwrap();
        assert_eq!(bep20.raw(), 10_060_000_000_000_000_000);
        assert_eq!(format_atomic(bep20, 18, 6), "10.06");
    }

    #[test]
    fn quantize_and_format_never_round_down_and_never_panic() {
        // $10.015008 USDT displayed at 2 decimals MUST ceil to "10.02" (NEVER truncate to "10.01"!)
        let raw = AtomicAmount(10_015_008);
        assert_eq!(format_atomic(raw, 6, 2), "10.02");
        assert_eq!(format_atomic(raw, 6, 6), "10.015008");
        assert_eq!(quantize_atomic_ceil(raw, 6, 2).unwrap().raw(), 10_020_000);

        // Extreme bogus decimals=255 MUST NOT panic!
        assert_ne!(format_atomic(AtomicAmount(42), 255, 6), "");

        // Atomic evaluation matches exact / tolerance / underpaid / overpaid cleanly
        let tol = usd_cents_to_tolerance_atomic(2, 1_000_000, 6).unwrap(); // 20_000 micro-USDT
        assert_eq!(tol.raw(), 20_000);
        assert_eq!(
            evaluate_atomic_payment(AtomicAmount(10_010_000), AtomicAmount(10_010_000), tol),
            AtomicPaymentMatch::Exact
        );
        assert_eq!(
            evaluate_atomic_payment(AtomicAmount(10_010_000), AtomicAmount(9_990_000), tol),
            AtomicPaymentMatch::WithinTolerance {
                diff_atomic: 20_000,
                underpaid: true
            }
        );
        assert_eq!(
            evaluate_atomic_payment(AtomicAmount(10_010_000), AtomicAmount(9_989_999), tol),
            AtomicPaymentMatch::Underpaid {
                shortfall_atomic: 20_001
            }
        );
        assert_eq!(
            evaluate_atomic_payment(AtomicAmount(10_010_000), AtomicAmount(10_030_001), tol),
            AtomicPaymentMatch::Overpaid {
                excess_atomic: 20_001
            }
        );
    }

    #[test]
    fn allocate_20_non_overlapping_slots_then_exhaust() {
        let base = UsdCents::new(1000).unwrap();
        let mut active = Vec::new();
        for _ in 0..MAX_SLOTS_PER_ADDRESS {
            let slot = allocate_unique_slot(base, &active, DEFAULT_TOLERANCE_CENTS).unwrap();
            // Verify zero overlap of ±$0.02 tolerance bands with all existing active slots
            for &prev in &active {
                assert!(prev.abs_diff(slot.raw()) >= 5);
            }
            active.push(slot.raw());
        }
        assert!(matches!(
            allocate_unique_slot(base, &active, DEFAULT_TOLERANCE_CENTS),
            Err(TypesError::SlotExhausted)
        ));
    }

    #[test]
    fn allocate_100_and_999_concurrent_micro_slots_zero_overlap_then_exhaust() {
        let base = UsdCents::new(100).unwrap(); // $1.00
        let decimals = 18_u8;
        let display_dec = 4_u8;
        let step = micro_step_atomic(decimals, display_dec).unwrap();
        let tol = step / 3;
        let mut active: Vec<u128> = Vec::with_capacity(usize::from(MAX_MICRO_SLOTS_PER_ADDRESS));

        // 100 concurrent $1.00 payers -> 1.0001 ..= 1.0100 (max +$0.01 overhead!)
        for i in 1..=100_u128 {
            let slot = allocate_unique_micro_slot(base, &active, 1_000_000, decimals, display_dec)
                .unwrap();
            assert_eq!(slot.raw(), 1_000_000_000_000_000_000_u128 + i * step);
            for &prev in &active {
                assert!(
                    prev.abs_diff(slot.raw()) > tol * 2,
                    "micro-slot tolerance overlap!"
                );
            }
            active.push(slot.raw());
        }
        assert_eq!(
            format_atomic(AtomicAmount(active[0]), decimals, display_dec),
            "1.0001"
        );
        assert_eq!(
            format_atomic(AtomicAmount(active[99]), decimals, display_dec),
            "1.01"
        );

        // Scale up to full 999 concurrent slots on 1 shared address
        for _ in 100..usize::from(MAX_MICRO_SLOTS_PER_ADDRESS) {
            let slot = allocate_unique_micro_slot(base, &active, 1_000_000, decimals, display_dec)
                .unwrap();
            active.push(slot.raw());
        }
        assert_eq!(active.len(), usize::from(MAX_MICRO_SLOTS_PER_ADDRESS));
        // 1000th concurrent slot cleanly fails closed with SlotExhausted
        assert!(matches!(
            allocate_unique_micro_slot(base, &active, 1_000_000, decimals, display_dec),
            Err(TypesError::SlotExhausted)
        ));
    }

    proptest! {
        #[test]
        fn no_two_allocated_slots_ever_share_tolerance_band(
            base_cents in 100_u64..10_000_000_u64,
            count in 2_usize..=20_usize,
        ) {
            let base = UsdCents::new(base_cents).unwrap();
            let mut slots = Vec::with_capacity(count);
            for _ in 0..count {
                let s = allocate_unique_slot(base, &slots, DEFAULT_TOLERANCE_CENTS).unwrap();
                slots.push(s.raw());
            }
            // Any hypothetical payment amount can match AT MOST ONE slot within ±$0.02!
            for &a in &slots {
                for &b in &slots {
                    if a != b {
                        prop_assert!(a.abs_diff(b) > DEFAULT_TOLERANCE_CENTS * 2);
                    }
                }
            }
        }

        #[test]
        fn atomic_conversion_never_overflows_for_valid_bounds(
            cents in MIN_USD_CENTS..=MAX_USD_CENTS,
            price_micros in 10_000_u128..=100_000_000_000_u128,
            decimals in prop_oneof![Just(6_u8), Just(9_u8), Just(18_u8)],
        ) {
            let amt = usd_cents_to_atomic(UsdCents::new(cents).unwrap(), price_micros, decimals).unwrap();
            prop_assert!(amt.raw() > 0);
        }
    }
}

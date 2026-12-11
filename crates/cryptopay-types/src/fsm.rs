use serde::{Deserialize, Serialize};

use crate::error::TypesError;

/// Maximum pre-payment coin/network switches per invoice (generous UX ceiling while stopping slot-churn `DoS`).
pub const MAX_RAIL_SWITCHES: u8 = 15;
/// Maximum unpaid invoice renewals (`POST /v1/checkout/{id}/renew` — prevents infinite HD gap-limit / slot abuse).
pub const MAX_INVOICE_RENEWS: u8 = 3;

/// Strict Finite State Machine for crypto invoices (matches PostgreSQL CHECK & monotonic SQL guards).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceState {
    Created,
    AwaitingPayment,
    DetectedUnconfirmed,
    Confirming,
    Confirmed,
    Underpaid,
    Overpaid,
    Expired,
    LatePaymentDetected,
    ReorgedHold,
    /// Isolated on-chain deposit held on an Airlock child address due to AML/KYT risk (`score >= 60` or hard veto).
    /// NEVER auto-delivers goods and NEVER sweeps into the clean Cold Vault without explicit admin clearance!
    QuarantinedAmlHold,
}

/// Airlock vault custody/cleanliness lifecycle state for per-invoice isolated deposit addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AirlockStatus {
    PendingScreening,
    CleanReadyToSweep,
    QuarantinedBurned,
    SweptToCold,
}

impl AirlockStatus {
    /// Returns `true` ONLY when this Airlock address passed AML screening and is safe to sweep into the clean Cold Vault.
    pub const fn is_sweepable(self) -> bool {
        matches!(self, Self::CleanReadyToSweep)
    }
}

impl InvoiceState {
    /// Whether this invoice holds an active unique-amount slot in `idx_active_amount_slot`.
    pub const fn holds_active_slot(self) -> bool {
        matches!(
            self,
            Self::AwaitingPayment | Self::DetectedUnconfirmed | Self::Confirming
        )
    }

    /// Whether the customer may safely switch coin/network before sending funds.
    pub const fn allows_rail_switch(self) -> bool {
        matches!(self, Self::Created | Self::AwaitingPayment)
    }

    /// Whether the invoice is settled financially (Accsell `GatewayOutcome::VerifiedMoney`).
    pub const fn is_settled(self) -> bool {
        matches!(self, Self::Confirmed | Self::Overpaid)
    }

    /// Enforces legal monotonic transitions only — illegal jumps are hard-rejected.
    pub fn transition_to(self, next: Self) -> Result<Self, TypesError> {
        let allowed = matches!(
            (self, next),
            (Self::Created, Self::AwaitingPayment | Self::Expired)
                | (
                    Self::AwaitingPayment,
                    Self::DetectedUnconfirmed
                        | Self::Confirming
                        | Self::Confirmed
                        | Self::Underpaid
                        | Self::Overpaid
                        | Self::Expired
                        | Self::QuarantinedAmlHold,
                )
                | (
                    Self::DetectedUnconfirmed,
                    Self::Confirming
                        | Self::Confirmed
                        | Self::Underpaid
                        | Self::Overpaid
                        | Self::Expired
                        | Self::QuarantinedAmlHold,
                )
                | (
                    Self::Confirming,
                    Self::Confirmed
                        | Self::Underpaid
                        | Self::Overpaid
                        | Self::ReorgedHold
                        | Self::QuarantinedAmlHold,
                )
                | (
                    Self::Underpaid,
                    Self::Confirming
                        | Self::Confirmed
                        | Self::Overpaid
                        | Self::Expired
                        | Self::QuarantinedAmlHold,
                )
                | (Self::Expired, Self::LatePaymentDetected)
                | (
                    Self::LatePaymentDetected,
                    Self::Confirmed | Self::Overpaid | Self::Underpaid | Self::QuarantinedAmlHold,
                )
                | (
                    Self::Confirmed | Self::Overpaid,
                    Self::ReorgedHold | Self::QuarantinedAmlHold,
                )
                | (
                    Self::ReorgedHold,
                    Self::Confirmed | Self::Overpaid | Self::Expired
                )
                | (
                    Self::QuarantinedAmlHold,
                    Self::Confirmed | Self::Overpaid | Self::Underpaid
                )
        );
        if allowed {
            Ok(next)
        } else {
            Err(TypesError::InvalidTransition {
                from: self,
                to: next,
            })
        }
    }

    /// Validates pre-payment rail switch count & state.
    pub fn check_rail_switch(self, current_switches: u8) -> Result<u8, TypesError> {
        if !self.allows_rail_switch() {
            return Err(TypesError::InvalidTransition {
                from: self,
                to: Self::AwaitingPayment,
            });
        }
        if current_switches >= MAX_RAIL_SWITCHES {
            return Err(TypesError::RailSwitchLimitExceeded(MAX_RAIL_SWITCHES));
        }
        Ok(current_switches + 1)
    }

    /// Maps internal crypto invoice FSM state to Accsell's exact `Accsell.Api.Payments.GatewayOutcome`
    /// while enforcing the **Zero-Fund-Loss Late-Payment Grace Invariant**:
    /// - NEVER returns `CannotCollect` while inside the 24h CEX late-payment grace window, because
    ///   Accsell `PaymentFlow.cs` marks `PaymentRow` permanently `Failed` on `CannotCollect` and would
    ///   refuse to credit a late CEX withdrawal!
    pub const fn to_accsell_outcome(
        self,
        now_unix: u64,
        late_grace_until_unix: u64,
    ) -> AccsellGatewayOutcome {
        match self {
            Self::Confirmed | Self::Overpaid => AccsellGatewayOutcome::VerifiedMoney,
            Self::DetectedUnconfirmed | Self::Confirming | Self::LatePaymentDetected => {
                AccsellGatewayOutcome::PaidAwaitingVerification
            }
            Self::Created | Self::AwaitingPayment => AccsellGatewayOutcome::CurrentlyUnpaid,
            Self::Underpaid => AccsellGatewayOutcome::AmountMismatch,
            Self::ReorgedHold | Self::QuarantinedAmlHold => AccsellGatewayOutcome::Unresolved,
            Self::Expired => {
                if now_unix < late_grace_until_unix {
                    AccsellGatewayOutcome::CurrentlyUnpaid
                } else {
                    AccsellGatewayOutcome::CannotCollect
                }
            }
        }
    }
}

/// Exact 1:1 mirror of `Accsell.Api.Payments.GatewayOutcome` (`backend/Accsell.Api/Payments/PaymentGateway.cs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccsellGatewayOutcome {
    VerifiedMoney,
    PaidAwaitingVerification,
    CannotCollect,
    CurrentlyUnpaid,
    Unresolved,
    AmountMismatch,
}

/// Converts Accsell integer Rials (`long amountRials`) to `UsdCents` using `StoreSettings.ExchangeRates["USD"]`
/// (integer Rials per `$1.00 USD`), strictly rounding **UP (ceiling)** so the merchant never loses dust.
pub fn rials_to_usd_cents_ceil(
    amount_rials: u64,
    rials_per_usd: u64,
) -> Result<crate::UsdCents, TypesError> {
    if amount_rials == 0 || rials_per_usd == 0 {
        return Err(TypesError::AmountOutOfRange);
    }
    let numerator = u128::from(amount_rials)
        .checked_mul(100)
        .ok_or(TypesError::ArithmeticOverflow)?;
    let cents_u128 = numerator.div_ceil(u128::from(rials_per_usd));
    let cents = u64::try_from(cents_u128).map_err(|_| TypesError::AmountOutOfRange)?;
    crate::UsdCents::new(cents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_confirmed_cannot_regress_to_expired_or_awaiting() {
        assert!(
            InvoiceState::Confirmed
                .transition_to(InvoiceState::Expired)
                .is_err()
        );
        assert!(
            InvoiceState::Confirmed
                .transition_to(InvoiceState::AwaitingPayment)
                .is_err()
        );
        assert!(
            InvoiceState::Confirmed
                .transition_to(InvoiceState::ReorgedHold)
                .is_ok()
        );
    }

    #[test]
    fn late_payment_recovery_from_expired_is_legal() {
        let s = InvoiceState::Expired
            .transition_to(InvoiceState::LatePaymentDetected)
            .unwrap();
        assert_eq!(
            s.transition_to(InvoiceState::Confirmed).unwrap(),
            InvoiceState::Confirmed
        );
    }

    #[test]
    fn rail_switch_enforces_state_and_cap() {
        assert_eq!(
            InvoiceState::AwaitingPayment.check_rail_switch(0).unwrap(),
            1
        );
        assert!(
            InvoiceState::AwaitingPayment
                .check_rail_switch(MAX_RAIL_SWITCHES)
                .is_err()
        );
        assert!(
            InvoiceState::DetectedUnconfirmed
                .check_rail_switch(0)
                .is_err()
        );
    }

    #[test]
    fn quarantined_aml_hold_maps_to_accsell_unresolved_and_blocks_regression() {
        let q = InvoiceState::AwaitingPayment
            .transition_to(InvoiceState::QuarantinedAmlHold)
            .unwrap();
        assert!(!q.is_settled());
        assert!(!q.holds_active_slot());
        assert_eq!(
            q.to_accsell_outcome(1_000, 2_000),
            AccsellGatewayOutcome::Unresolved
        );
        assert!(q.transition_to(InvoiceState::AwaitingPayment).is_err());
        // Post-settlement late tainted deposit MUST be able to quarantine an unswept invoice (C1)!
        assert_eq!(
            InvoiceState::Confirmed
                .transition_to(InvoiceState::QuarantinedAmlHold)
                .unwrap(),
            InvoiceState::QuarantinedAmlHold
        );
        assert_eq!(
            InvoiceState::Overpaid
                .transition_to(InvoiceState::QuarantinedAmlHold)
                .unwrap(),
            InvoiceState::QuarantinedAmlHold
        );
        assert_eq!(
            q.transition_to(InvoiceState::Confirmed).unwrap(),
            InvoiceState::Confirmed
        );
        assert_eq!(
            serde_json::to_string(&AirlockStatus::QuarantinedBurned).unwrap(),
            "\"quarantined_burned\""
        );
        assert!(AirlockStatus::CleanReadyToSweep.is_sweepable());
        assert!(!AirlockStatus::QuarantinedBurned.is_sweepable());
    }
}

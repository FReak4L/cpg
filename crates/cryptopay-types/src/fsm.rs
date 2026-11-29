use serde::{Deserialize, Serialize};

use crate::error::TypesError;

/// Maximum pre-payment coin/network switches per invoice (prevents slot-churn `DoS`).
pub const MAX_RAIL_SWITCHES: u8 = 5;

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
}

impl InvoiceState {
    /// Whether this invoice holds an active unique-amount slot in `idx_active_amount_slot`.
    pub const fn holds_active_slot(self) -> bool {
        matches!(self, Self::AwaitingPayment | Self::DetectedUnconfirmed | Self::Confirming)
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
                        | Self::Expired,
                )
                | (
                    Self::DetectedUnconfirmed,
                    Self::Confirming
                        | Self::Confirmed
                        | Self::Underpaid
                        | Self::Overpaid
                        | Self::Expired,
                )
                | (
                    Self::Confirming,
                    Self::Confirmed | Self::Underpaid | Self::Overpaid | Self::ReorgedHold,
                )
                | (
                    Self::Underpaid,
                    Self::Confirming | Self::Confirmed | Self::Overpaid | Self::Expired,
                )
                | (Self::Expired, Self::LatePaymentDetected)
                | (Self::LatePaymentDetected, Self::Confirmed | Self::Overpaid | Self::Underpaid)
                | (Self::Confirmed | Self::Overpaid, Self::ReorgedHold)
                | (Self::ReorgedHold, Self::Confirmed | Self::Overpaid | Self::Expired)
        );
        if allowed {
            Ok(next)
        } else {
            Err(TypesError::InvalidTransition { from: self, to: next })
        }
    }

    /// Validates pre-payment rail switch count & state.
    pub fn check_rail_switch(self, current_switches: u8) -> Result<u8, TypesError> {
        if !self.allows_rail_switch() {
            return Err(TypesError::InvalidTransition { from: self, to: Self::AwaitingPayment });
        }
        if current_switches >= MAX_RAIL_SWITCHES {
            return Err(TypesError::RailSwitchLimitExceeded(MAX_RAIL_SWITCHES));
        }
        Ok(current_switches + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_confirmed_cannot_regress_to_expired_or_awaiting() {
        assert!(InvoiceState::Confirmed.transition_to(InvoiceState::Expired).is_err());
        assert!(InvoiceState::Confirmed.transition_to(InvoiceState::AwaitingPayment).is_err());
        assert!(InvoiceState::Confirmed.transition_to(InvoiceState::ReorgedHold).is_ok());
    }

    #[test]
    fn late_payment_recovery_from_expired_is_legal() {
        let s = InvoiceState::Expired.transition_to(InvoiceState::LatePaymentDetected).unwrap();
        assert_eq!(s.transition_to(InvoiceState::Confirmed).unwrap(), InvoiceState::Confirmed);
    }

    #[test]
    fn rail_switch_enforces_state_and_cap() {
        assert_eq!(InvoiceState::AwaitingPayment.check_rail_switch(0).unwrap(), 1);
        assert!(InvoiceState::AwaitingPayment.check_rail_switch(MAX_RAIL_SWITCHES).is_err());
        assert!(InvoiceState::DetectedUnconfirmed.check_rail_switch(0).is_err());
    }
}

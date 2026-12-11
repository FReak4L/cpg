[← Back to workspace README](../../README.md)

# `cryptopay-types`

Zero-I/O domain primitives for `cryptopay-gateway`. No network sockets, no DB drivers, no floats (`#![deny(clippy::float_arithmetic)]`), and zero `unsafe` (`#![forbid(unsafe_code)]`). Every downstream crate shares these exact types so an address, amount, or invoice transition means the same thing everywhere.

## What lives in here

| Module | Key exports | What it locks down |
| :--- | :--- | :--- |
| `address` | `CanonicalAddress`, `EvmAddress`, `TronAddress`, `TonAddress` | Canonical byte parsing with strict checksum enforcement and cross-chain paste rejection |
| `asset` | `Chain`, `Asset`, `PaymentRail`, `RailSpec`, `FinalityPolicy`, `TokenContract`, `ALLOWED_RAILS`, `is_official_token_contract` | 7 chains, 15 allowlisted rails, hardcoded mainnet token contracts, tiered finality |
| `money` | `UsdCents`, `AtomicAmount`, `PaymentMatch`, `AtomicPaymentMatch`, `allocate_unique_slot`, `allocate_unique_micro_slot_with_bands`, `usd_cents_to_atomic`, `quantize_atomic_ceil` | Checked `u128` atomic math, ceiling rounding, collision-free `$0.05` cent slots (up to `20` attempts) and micro-slots (up to `999` per address) |
| `fsm` | `InvoiceState`, `AirlockStatus`, `AccsellGatewayOutcome`, `MAX_RAIL_SWITCHES`, `MAX_INVOICE_RENEWS`, `rials_to_usd_cents_ceil` | 11-state monotonic invoice FSM, Airlock sweep gate, frozen v1 Accsell outcome mapping |
| `error` | `TypesError`, `ProblemCode` | Typed errors + 24 stable `ProblemCode` variants with safe Persian `message_fa()` copy |

## Chains, rails & address rules

- **7 chains:** `tron`, `ton`, `bsc`, `arbitrum`, `base`, `polygon`, `ethereum`.
- **15 allowlisted rails (`ALLOWED_RAILS`):**
  - `USDT`: TRON (TRC-20, 6 dec), TON (Jetton, 6 dec), BSC (BEP-20, **18 dec**), Arbitrum, Polygon, Ethereum (ERC-20, 6 dec).
  - `USDC`: Base, Arbitrum, Polygon, Ethereum (ERC-20, 6 dec), BSC (BEP-20, **18 dec**). Note: TRC-20 USDC is explicitly rejected.
  - Native coins: `TRX` (6 dec), `TON` (9 dec), `BNB` (18 dec), `ETH` (18 dec).
- **Strict parsers:**
  - `EvmAddress::parse`: requires `0x` + 40 hex chars; enforces EIP-55 checksum on any mixed-case input; flags burn addresses (`0x000...0000`, `0x000...dEaD`).
  - `TronAddress::parse`: accepts `T...` Base58Check (34 chars, `0x41` mainnet tag) or `41<40-hex>`, and rejects bare `0x` EVM strings so nobody pastes an ETH address into TRON config.
  - `TonAddress::parse`: normalizes mainnet `EQ...` (bounceable) and `UQ...` (non-bounceable) addresses with CRC16-CCITT checksums, plus raw `0:`/`-1:` `<64-hex>` addresses (no CRC), while blocking testnet tags (`0x91`/`0xD1`).
- **Checked integer math:** `UsdCents` bounds invoices to `$1.00..=$1,000,000.00` (`100..=100_000_000`). All conversions (`usd_cents_to_atomic`, `quantize_atomic_ceil`, `rials_to_usd_cents_ceil`) round UP via checked `u128` math so rounding dust never eats merchant margin.

## 11-state `InvoiceState` FSM

Legal transitions are enforced by `InvoiceState::transition_to` (matching the PostgreSQL state guards). Pre-payment rail switches are capped at `MAX_RAIL_SWITCHES = 15`, and unpaid renewals at `MAX_INVOICE_RENEWS = 3`.

```mermaid
stateDiagram-v2
    [*] --> Created
    Created --> AwaitingPayment
    Created --> Expired

    AwaitingPayment --> DetectedUnconfirmed
    AwaitingPayment --> Confirming
    AwaitingPayment --> Confirmed
    AwaitingPayment --> Underpaid
    AwaitingPayment --> Overpaid
    AwaitingPayment --> Expired
    AwaitingPayment --> QuarantinedAmlHold

    DetectedUnconfirmed --> Confirming
    DetectedUnconfirmed --> Confirmed
    DetectedUnconfirmed --> Underpaid
    DetectedUnconfirmed --> Overpaid
    DetectedUnconfirmed --> Expired
    DetectedUnconfirmed --> QuarantinedAmlHold

    Confirming --> Confirmed
    Confirming --> Underpaid
    Confirming --> Overpaid
    Confirming --> ReorgedHold
    Confirming --> QuarantinedAmlHold

    Underpaid --> Confirming
    Underpaid --> Confirmed
    Underpaid --> Overpaid
    Underpaid --> Expired
    Underpaid --> QuarantinedAmlHold

    Expired --> LatePaymentDetected
    LatePaymentDetected --> Confirmed
    LatePaymentDetected --> Overpaid
    LatePaymentDetected --> Underpaid
    LatePaymentDetected --> QuarantinedAmlHold

    Confirmed --> ReorgedHold
    Overpaid --> ReorgedHold
    Confirmed --> QuarantinedAmlHold
    Overpaid --> QuarantinedAmlHold

    ReorgedHold --> Confirmed
    ReorgedHold --> Overpaid
    ReorgedHold --> Expired

    QuarantinedAmlHold --> Confirmed
    QuarantinedAmlHold --> Overpaid
    QuarantinedAmlHold --> Underpaid
```

## Frozen v1 `AccsellGatewayOutcome` contract

`InvoiceState::to_accsell_outcome(now_unix, late_grace_until_unix)` maps 1:1 to `Accsell.Api.Payments.GatewayOutcome`. While `Expired` is still inside the 24h CEX late-payment grace window, it returns `CurrentlyUnpaid` instead of `CannotCollect` so Accsell never permanently fails a late withdrawal.

| `InvoiceState` | Condition | `AccsellGatewayOutcome` |
| :--- | :--- | :--- |
| `Confirmed`, `Overpaid` | Always | `VerifiedMoney` |
| `DetectedUnconfirmed`, `Confirming`, `LatePaymentDetected` | Always | `PaidAwaitingVerification` |
| `Created`, `AwaitingPayment` | Always | `CurrentlyUnpaid` |
| `Expired` | `now_unix < late_grace_until_unix` | `CurrentlyUnpaid` |
| `Expired` | `now_unix >= late_grace_until_unix` | `CannotCollect` |
| `Underpaid` | Always | `AmountMismatch` |
| `ReorgedHold`, `QuarantinedAmlHold` | Always | `Unresolved` |

## Verify locally

```bash
cargo test -p cryptopay-types
cargo clippy -p cryptopay-types --all-targets -- -D warnings
```

[← Workspace README](../../README.md)

# `cryptopay-signer`

Isolated, loopback-only Mode B Airlock auto-sweep signer. Built strictly as a separate workspace binary and **never shipped inside the `cryptopay-server` Docker image** (enforced in `Dockerfile` and CI).

## Trust Boundary

```mermaid
flowchart LR
    GW["cryptopay-server (Watch-Only, 0 Hot Keys)"] -->|"Queues sweep_jobs (signing)"| PG[("PostgreSQL 16")]
    PG -->|"Polls signing jobs"| DISP["External Dispatcher (operator-supplied; not wired in server yet)"]
    DISP -->|"Loopback Only (127.0.0.1 / ::1, 16 KiB cap)"| SIG["cryptopay-signer"]
    ROOT["Offline wallets.toml + wallets.toml.sig"] -->|"Verify vs CRYPTOPAY_ROOT_PUBKEY_HEX"| SIG
    LEDGER["Persistent 24h Gas Ledger (tmp + sync_all + rename)"] <-->|"CWE-799 / CWE-863"| SIG
    SIG -->|"ColdVaultSweep (Airlock Key Only)"| COLD["Pinned [active] Cold Vault"]
    SIG -->|"GasTopUp (Gas Tank Key Only, Capped)"| AIR["Verified [airlock] Child"]
```

> [!NOTE]
> `cryptopay-server` transitions eligible `sweep_jobs` to `signing` in PostgreSQL, while the HTTP client calling `cryptopay-signer` (`External Dispatcher`) is supplied separately by the operator and is not wired into `cryptopay-server` yet.

## Hard Security Invariants

1. **Loopback-Only Bind:** Refuses to start on any non-loopback IP. Only `127.0.0.1` and `::1` are accepted.
2. **Independent Offline Manifest Verification:** Verifies `wallets.toml` + `wallets.toml.sig` against `CRYPTOPAY_ROOT_PUBKEY_HEX` at boot. `VerifiedColdVaultPolicy` fields stay private and immutable afterward.
3. **Eager Key Validation & Purpose Isolation (`ZeroizeOnDrop`):** Requires at least one key loaded and validates every secp256k1 scalar before `/healthz` reports ready.
   - `ColdVaultSweep` uses only `CRYPTOPAY_SIGNER_SECP256K1_KEY_HEX` (EVM/TRON) or `CRYPTOPAY_SIGNER_TON_ED25519_SEED_HEX` (TON).
   - `GasTopUp` uses only `CRYPTOPAY_SIGNER_GAS_TANK_SECP256K1_KEY_HEX` (EVM/TRON) or `CRYPTOPAY_SIGNER_GAS_TANK_TON_ED25519_SEED_HEX` (TON).
4. **Chain-Level Verification & Anti-Fee-Burn (`CWE-1284`):**
   - **EVM (EIP-1559 Type-2):** Enforces a `2 KiB` (`2,048 B`) pre-RLP cap, empty `access_list`, no contract creation, bounded `gas_limit` (`21,000..=300,000`), and per-chain `max_fee_per_gas` plus worst-case native fee ceilings. ERC-20 calls require `>= 25,000` gas, zero ETH value, exact 68-byte `transfer(address,uint256)` (`0xa9059cbb`) on allowlisted USDT/USDC contracts only (`approve`/`transferFrom` blocked), and an `[active]` Cold Vault recipient.
   - **TRON (`Transaction.raw` protobuf):** Decodes raw protobuf wire bytes (`<= 8,192 B`), requires exactly 1 contract (`TransferContract` or allowlisted TRC-20 `TriggerSmartContract` `0xa9059cbb`), `permission_id == 0`, and positive `i64` amounts (`1..=i64::MAX`). External dispatchers must meet these protobuf rules:
     - Field `18` (`fee_limit`): must be `0` (or omitted) for `TransferContract` (`GasTopUp` and native TRX sweeps) and `1..=150_000_000` sun (`150 TRX` max) for `TriggerSmartContract` (`ColdVaultSweep` TRC-20). An omitted `fee_limit` is decoded as `0` and rejected (`403 Forbidden`) on TRC-20 sweeps.
     - Fields `9` (`auths`) and `12` (`scripts`) are rejected (`403 Forbidden`).
     - `Any.type_url` is required and must be exactly `type.googleapis.com/protocol.TransferContract` or `type.googleapis.com/protocol.TriggerSmartContract`.
     - `expected_tx_id_hex` is optional in the request schema: callers **must** supply it to enforce TXID matching against `SHA-256(raw_data)`.
   - **TON (Wallet v4R2):** Builds canonical TL-B `MessageRelaxed` (`int_msg_info$0`) and TEP-74 Jetton body cell hashes verified bit-for-bit against `@ton/core` and the TVM cell spec. Jetton sweeps require:
     - Sender Jetton wallet pinned under `ton_jetton_wallets` in offline-signed `wallets.toml` (`[airlock]` or `[active]`; fails closed if omitted or empty).
     - Positive `jetton_amount` (`1..=2^120 - 1`) in `TonUnsignedTransfer` (`POST /v1/sign/ton`), which is committed directly into the TEP-74 transfer body cell hash (must be omitted for native TON transfers).
     - Bounded `send_mode = 3`, a pinned `jetton_recipient` (`[active]`), a pinned `response_destination` (`[active]` or `[airlock]`), and `(0, 0.25 TON]` forward gas.
     - Native sweeps allow `send_mode = 160` (`128 + 32` carry-all + destroy empty subwallet) to `[active]`.
5. **Persistent Sliding 24h `GasTopUp` Ledger (`CWE-799`, `CWE-863`):** Tracks per-chain reservations in an O(1) amortized 24h sliding window (`4,096` entry cap per chain, `10x` single-tx rolling daily ceiling). Writes atomically (`tmp` + `sync_all` + `rename`) to `CRYPTOPAY_SIGNER_GAS_LEDGER_PATH` **before** releasing any signature, and restores unexpired entries on startup.

## Per-Chain Hard Safety Ceilings (`src/policy.rs`)

| Chain | Max Single `GasTopUp` | Rolling 24h `GasTopUp` Cap (`10x`) | Max EVM `max_fee_per_gas` |
| --- | --- | --- | --- |
| Ethereum | `0.02 ETH` (`20_000_000_000_000_000` wei) | `0.20 ETH` | `500 gwei` |
| Arbitrum / Base | `0.005 ETH` (`5_000_000_000_000_000` wei) | `0.05 ETH` | `50 gwei` |
| BSC | `0.05 BNB` (`50_000_000_000_000_000` wei) | `0.50 BNB` | `200 gwei` |
| Polygon | `5 POL` (`5_000_000_000_000_000_000` wei) | `50 POL` | `200 gwei` |
| TRON | `30 TRX` (`30_000_000` sun) | `300 TRX` | n/a |
| TON | `0.25 TON` (`250_000_000` nanotons) | `2.50 TON` | n/a |

## CLI Flags & Environment Variables

| CLI Flag | Env Var | Default | Purpose |
| --- | --- | --- | --- |
| `--bind` | `CRYPTOPAY_SIGNER_BIND` | `127.0.0.1:8099` | Loopback bind address (`127.0.0.1` or `::1` only) |
| `--wallets-toml` | `CRYPTOPAY_WALLETS_TOML` | `wallets.toml` | Path to offline-signed `wallets.toml` |
| `--wallets-sig` | `CRYPTOPAY_WALLETS_SIG` | `wallets.toml.sig` | Path to Ed25519 `wallets.toml.sig` |
| `--root-pubkey-hex` | `CRYPTOPAY_ROOT_PUBKEY_HEX` | (required) | Pinned 64-hex Merchant Root Ed25519 pubkey |
| `--gas-ledger` | `CRYPTOPAY_SIGNER_GAS_LEDGER_PATH` | `signer-gas-ledger.json` | Durable sliding 24h `GasTopUp` reservation file |

Key material env vars (32-byte hex, optional `0x` prefix):
- `CRYPTOPAY_SIGNER_SECP256K1_KEY_HEX` (EVM/TRON `ColdVaultSweep`)
- `CRYPTOPAY_SIGNER_GAS_TANK_SECP256K1_KEY_HEX` (EVM/TRON `GasTopUp`)
- `CRYPTOPAY_SIGNER_TON_ED25519_SEED_HEX` (TON `ColdVaultSweep`)
- `CRYPTOPAY_SIGNER_GAS_TANK_TON_ED25519_SEED_HEX` (TON `GasTopUp`)

## HTTP Endpoints (`16 KiB` Body Cap)

| Endpoint | Purpose |
| --- | --- |
| `GET /healthz` | Returns `ok`, verified `merchant_id`, and pinned `[active]` Cold Vault address counts |
| `POST /v1/sign/evm` | Verifies & signs unsigned EIP-1559 tx hex (`unsigned_tx_hex`, `purpose`) |
| `POST /v1/sign/tron` | Verifies & signs raw TRON protobuf hex (`raw_data_hex`, optional `expected_tx_id_hex`, `purpose`) |
| `POST /v1/sign/ton` | Verifies & signs TON Wallet v4R2 transfer descriptor (`TonUnsignedTransfer`) |

Status semantics: `400 Bad Request` on malformed hex/payloads, `403 Forbidden` on any destination/fee/budget `PolicyViolation`, and `500 Internal Server Error` on missing key or ledger I/O failure.

## First-Time Setup & Run

Create the writable ledger directory before starting the daemon (atomic rename fails if the parent directory does not exist):

```bash
sudo install -d -o <signer-user> /var/lib/cryptopay-signer

CRYPTOPAY_ROOT_PUBKEY_HEX="<64-hex-root-pubkey>" \
CRYPTOPAY_WALLETS_TOML="/etc/cryptopay/wallets.toml" \
CRYPTOPAY_WALLETS_SIG="/etc/cryptopay/wallets.toml.sig" \
CRYPTOPAY_SIGNER_BIND="127.0.0.1:8099" \
CRYPTOPAY_SIGNER_GAS_LEDGER_PATH="/var/lib/cryptopay-signer/gas-ledger.json" \
CRYPTOPAY_SIGNER_SECP256K1_KEY_HEX="<airlock-sweep-key>" \
CRYPTOPAY_SIGNER_GAS_TANK_SECP256K1_KEY_HEX="<gas-tank-key>" \
  cargo run --release -p cryptopay-signer
```

Verify loopback health after boot:

```bash
curl -fsS http://127.0.0.1:8099/healthz
```

## Test Command

```bash
cargo test -p cryptopay-signer
```

# 06: Dual-Mode Airlock Auto-Sweep, Isolated Signer & Gas Station

Operational and security guide for `cpg`'s **Dual-Mode Airlock** architecture (`Mode A` default offline signed manifests vs `Mode B` opt-in pre-sweep queue worker + isolated loopback `cryptopay-signer` daemon + pure-integer EVM/TRON/TON Gas Station).

---

## 1. Mode A vs Mode B Security Model

| Property | Mode A (Default) | Mode B (Opt-In) |
| --- | --- | --- |
| Activation | Default (`CRYPTOPAY_AUTO_SWEEP_ENABLED=false`) | Explicit opt-in (`CRYPTOPAY_AUTO_SWEEP_ENABLED=true`) |
| Hot keys inside `cryptopay-server` | **Zero** | **Zero** (enforced in CI: `test ! -e /app/cryptopay-signer`) |
| Cold Vault custody | Air-gapped offline hardware/CLI | Air-gapped offline Cold Vault (sweep destinations cryptographically pinned) |
| Sweep workflow | Export signed `GET /admin/api/sweep-manifest` -> verify offline -> sweep manually | Pre-sweep queue worker (`queued -> prescreening -> signing` in PG16) + external dispatcher calling loopback `cryptopay-signer` (server-to-signer HTTP dispatch not wired yet) |
| Zero-taint enforcement | Rust FSM + PG16 `invoices_quarantine_never_sweepable_check` | Rust + PG16 `trg_forbid_quarantined_sweep_job` (`FOR KEY SHARE`) + `trg_abort_sweep_jobs_on_invoice_hold` (disarms pre-broadcast jobs only) |

---

## 2. Architecture & Trust Boundaries

```mermaid
flowchart LR
  S["cryptopay-server\n(Watch-Only, 0 Hot Keys)"] -->|"Producer + SKIP LOCKED\nSecondary KYT + Reorg Check"| PG[("PostgreSQL 16\nsweep_jobs + sweep_attempts\n+ gas_tank_wallets")]
  S -.->|"Mode A (Default)\nSigned Manifest"| OFF["Offline Hardware Wallet\n(verify-sweep-manifest)"]
  PG -.->|"Mode B: signing jobs\n(external dispatcher -> 127.0.0.1:8099)"| SIG["Isolated cryptopay-signer\n(Verified wallets.toml.sig\n+ Persistent 24h Gas Ledger)"]
  SIG -->|"Destination-Pinned\nEVM / TRON / TON v4R2"| COLD["[active] Cold Vault"]
  SIG -->|"Capped GasTopUp\n(Gas Tank Key Only)"| AIR["Verified [airlock] Child"]
```

---

## 3. Isolated `cryptopay-signer` Daemon (`crates/cryptopay-signer`)

`cryptopay-signer` is a separate workspace binary that is **never built into the `cryptopay-server` Docker image** (verified on every PR by CI's `Runtime Container & Airlock Binary Isolation Check`).

### Hard Security Invariants
1. **Loopback-Only Bind:** Refuses to start on any non-loopback address (only `127.0.0.1` or `::1`).
2. **Independent Offline Manifest Verification:** Verifies `wallets.toml` + `wallets.toml.sig` against `CRYPTOPAY_ROOT_PUBKEY_HEX` before starting; `VerifiedColdVaultPolicy` fields remain private and immutable after load.
3. **Purpose-Isolated Key Ring (`ZeroizeOnDrop`):**
   - `ColdVaultSweep` signs exclusively with `CRYPTOPAY_SIGNER_SECP256K1_KEY_HEX` (EVM/TRON) or `CRYPTOPAY_SIGNER_TON_ED25519_SEED_HEX` (TON).
   - `GasTopUp` signs exclusively with `CRYPTOPAY_SIGNER_GAS_TANK_SECP256K1_KEY_HEX` (EVM/TRON) or `CRYPTOPAY_SIGNER_GAS_TANK_TON_ED25519_SEED_HEX` (TON).
   - Every loaded secp256k1 scalar is eagerly validated before `/healthz` reports ready.
4. **Cryptographic Destination Pinning & Anti-Fee-Burn (`CWE-1284`):**
   - **EVM (EIP-1559):** Rejects payloads `> 2 KiB` pre-RLP, non-empty `access_list`, contract creation, arbitrary calldata (`approve`, `transferFrom`, etc.), gas limits `< 25,000` on ERC-20 `transfer(address,uint256)` (`0xa9059cbb`), and fees exceeding per-chain `max_fee_per_gas` or worst-case native fee ceilings. Only allowlisted USDT/USDC contracts and `[active]` Cold Vault recipients pass.
   - **TRON:** Parses raw `Transaction.raw` protobuf directly (no blind-hash signing), requires positive `i64` amounts, rejects fields `9` (`auths`) and `12` (`scripts`), requires exact `Any.type_url` (`type.googleapis.com/protocol.TransferContract` or `type.googleapis.com/protocol.TriggerSmartContract`), enforces `fee_limit == 0` on `TransferContract` and `1..=150_000_000` sun (`150 TRX` max) on TRC-20 `TriggerSmartContract`, and pins recipients to `[active]` Cold Vault (or verified `[airlock]` child for capped `GasTopUp`). `expected_tx_id_hex` on `POST /v1/sign/tron` is **optional** (`Option<String>`): callers must supply it to enforce expected TXID matching.
   - **TON (Wallet v4R2):** Builds canonical TL-B `MessageRelaxed` (`int_msg_info$0`) and TEP-74 Jetton body cell hashes (bit-for-bit verified against `@ton/core` and the TVM cell spec), requires sender Jetton wallets to be pinned in `ton_jetton_wallets` inside signed `wallets.toml`, requires positive `jetton_amount` (`1..=2^120 - 1`), bounded `send_mode = 3`, and pinned `response_destination` for Jetton sweeps, and reserves `send_mode = 160` (`128 + 32` carry-all + destroy) strictly for native TON rent-reclaiming sweeps.
5. **Cross-Restart Persistent Sliding 24h `GasTopUp` Ledger (`CWE-799`, `CWE-863`):**
   - Tracks per-chain reservations in an O(1) amortized sliding 24-hour window (`MAX_GAS_RESERVATIONS_PER_CHAIN = 4096`) with per-entry expiry (blocking 2x window-boundary double-spend).
   - Persists reservations atomically (`tmp + sync_all + rename`) to `CRYPTOPAY_SIGNER_GAS_LEDGER_PATH` (default `signer-gas-ledger.json`) BEFORE releasing any signature, and restores unexpired entries on startup.

### Running `cryptopay-signer`

`cryptopay-signer` writes the gas ledger file directly and does **not** auto-create parent directories. Create the ledger directory first before launching:

```bash
sudo install -d -o <signer-user> /var/lib/cryptopay-signer
```

```bash
CRYPTOPAY_ROOT_PUBKEY_HEX="<64-hex-root-pubkey>" \
CRYPTOPAY_WALLETS_TOML="/etc/cryptopay/wallets.toml" \
CRYPTOPAY_WALLETS_SIG="/etc/cryptopay/wallets.toml.sig" \
CRYPTOPAY_SIGNER_BIND="127.0.0.1:8099" \
CRYPTOPAY_SIGNER_GAS_LEDGER_PATH="/var/lib/cryptopay-signer/gas-ledger.json" \
CRYPTOPAY_SIGNER_SECP256K1_KEY_HEX="<airlock-sweep-key>" \
CRYPTOPAY_SIGNER_GAS_TANK_SECP256K1_KEY_HEX="<gas-tank-key>" \
CRYPTOPAY_SIGNER_TON_ED25519_SEED_HEX="<ton-airlock-seed>" \
CRYPTOPAY_SIGNER_GAS_TANK_TON_ED25519_SEED_HEX="<ton-gas-tank-seed>" \
  cryptopay-signer
```

HTTP endpoints (loopback only, `16 KiB` body cap):
- `GET /healthz`
- `POST /v1/sign/evm`
- `POST /v1/sign/tron`
- `POST /v1/sign/ton`

---

## 4. Mode B Pre-Sweep Queue Worker & Safety Bounds (`auto_sweep.rs`)

When `CRYPTOPAY_AUTO_SWEEP_ENABLED=true`, `cryptopay-server` starts background worker #8 (`run_auto_sweep_tick_once` every 30s). It discovers eligible parent `clean_ready_to_sweep` invoices (`parent_invoice_id IS NULL` using keyset cursor pagination up to 512/tick), runs Secondary KYT + canonicality checks, and advances strictly `Green` jobs to `signing` in PostgreSQL.

> **Current Mode B status:** Automatic HTTP dispatch from `cryptopay-server` to `cryptopay-signer` is **not wired yet** (`CRYPTOPAY_SIGNER_URL` is parsed and logged only). Keep **Mode A** offline signed manifests in production, or run an external dispatcher that claims `signing` jobs from PostgreSQL and calls `cryptopay-signer` over loopback.

### External Dispatcher Prerequisites (TON Jetton & TRON Upgrade)

Before pointing an external dispatcher at `cryptopay-signer` for Mode B sweeps:
- **TON Jetton manifest allowlist:** Pin every sender Jetton wallet address under `ton_jetton_wallets` in `[airlock]` or `[active]` of `wallets.toml` and re-sign offline with `cryptopay-offline-keygen sign-wallets` (which validates each entry with `TonAddress::parse` and rejects invalid, zero, testnet-tagged friendly `kQ...`/`0Q...`, or known allowlisted token master addresses from `ALLOWED_RAILS` via `is_official_token_contract`). Note that raw `0:<hash>` TON addresses carry no network flag, so `TonAddress::parse` cannot distinguish mainnet from testnet on raw addresses, and offline signing cannot prove on-chain that an arbitrary non-zero TON address is a deployed Jetton wallet. Operators MUST independently verify every sender Jetton wallet address against the **mainnet** Jetton master before pinning and signing. Jetton signing fails closed if `ton_jetton_wallets` is omitted or empty.
- **TON Jetton request payload (`POST /v1/sign/ton`):** Supply a positive `jetton_amount` (`1..=2^120 - 1` atomic units) inside `TonUnsignedTransfer` whenever `is_jetton_transfer` is `true`, along with `send_mode = 3`, a pinned `jetton_recipient` (`[active]`), and a pinned `response_destination` (`[active]` or `[airlock]`). Omit `jetton_amount` for native TON transfers.
- **TRON protobuf payload (`POST /v1/sign/tron`):** Set `Any.type_url` to exact `type.googleapis.com/protocol.TransferContract` (with `fee_limit = 0` or omitted) or `type.googleapis.com/protocol.TriggerSmartContract` (with field `18` `fee_limit` in `1..=150_000_000` sun, `150 TRX` max; omitted `fee_limit` defaults to `0` and returns `403`). Do not include protobuf fields `9` (`auths`) or `12` (`scripts`).

### Environment Variables & Hard Safety Clamps

| Env Variable | Default | Hard Safety Clamp | Purpose |
| --- | --- | --- | --- |
| `CRYPTOPAY_AUTO_SWEEP_ENABLED` | `false` | Boolean | `false` = Mode A offline manifest only |
| `CRYPTOPAY_SIGNER_URL` | unset | Loopback URL | Reserved for isolated `cryptopay-signer` endpoint (parsed/logged only; HTTP dispatch not wired yet) |
| `CRYPTOPAY_AUTO_SWEEP_SOAK_SECS` | `900` (15m) | `900..=86_400` | Post-finality soak floor (also enforced directly in Rust on enqueue) |
| `CRYPTOPAY_AUTO_SWEEP_MAX_GAS_BPS` | `500` (5.00%) | `10..=500` | Pure-integer ceiling EV gas drag cap |
| `CRYPTOPAY_AUTO_SWEEP_MAX_RBF_BUMPS` | `5` | `1..=10` | Max `+15%` integer RBF fee bumps per job |
| `CRYPTOPAY_AUTO_SWEEP_DAILY_CAP_CENTS` | `5_000_000` ($50k) | `10_000..=1_000_000_000` | Per-chain rolling 24h carried-USD cap (counts overpayments) |

### Saga & Screening Invariants
- **Invoice-First Lock Order:** Both `claim_next_runnable_sweep_job` (`FOR UPDATE SKIP LOCKED`) and `run_secondary_kyt_presweep_gate` lock `invoices` before `sweep_jobs`, matching `mark_invoice_reorged_tx` and eliminating PG16 lock cycles.
- **Recoverable Expiring Leases:** `prescreening` claims carry a 5-minute microsecond fencing lease (`next_retry_at`); crashed claims are reclaimed automatically and stale/expired workers are rejected.
- **Delta Top-Up & Secondary KYT Gate:** Re-screens every non-reorged transfer across both the parent invoice and any Delta Top-Up child invoices, re-verifies exact transfer-set equality under lock, and re-validates on-chain block canonicality via 2-of-N hash-agreement quorum (`cryptopay-chains/src/reorg.rs`).
  - `Orange`/`Red` late hit: burns Airlock child (`quarantined_burned`), writes `risk_assessments`, appends `audit_log`, queues `invoice.quarantined_aml` webhook, and sets `aborted_quarantine`.
  - `Yellow`: holds the job out of automatic sweeps (`yellow_manual_review_hold:*`) without burning the invoice until released via `release_manual_review_sweep_job` (which re-checks the 24h chain velocity cap). **Important limitations:** `release_manual_review_sweep_job` is currently a Rust library helper in `crates/cryptopay-server/src/auto_sweep.rs` with **no HTTP admin endpoint exposed yet**, AND because a Yellow pre-sweep hold leaves the parent invoice's original `clean_ready_to_sweep` status and `< 30` score unchanged, Mode A (`GET /admin/api/sweep-manifest`) can still export that invoice. Operators falling back to Mode A MUST review `sweep_jobs` rows with `last_error LIKE 'yellow_manual_review_hold:%'` before manually sweeping!
  - `Green`: advances to `signing` only if the fenced active-lease update affects exactly 1 row.
- **Idempotent Nonce & RBF:** `allocate_nonce_and_record_intent` reuses committed `intent_recorded` attempts idempotently and rejects non-`signing` jobs; `prepare_rbf_bump` resumes pending `intent_recorded`/`signed` replacements without prematurely marking prior broadcasts `replaced_rbf` until `confirm_rbf_broadcast` commits (and acknowledges exact replays idempotently).

---

## 5. Pure-Integer Multi-Chain Gas Station (`gas_station.rs`)

- **EVM:** `plan_evm_erc20_gas_topup` (`>= 25,000` gas floor, `max_fee_per_gas_wei > 0`, integer ceiling margin bps) and `plan_evm_exact_native_sweep` (`sweep_amount_wei + gas_cost_wei == balance_wei`, zero wei dust).
- **TRON:** `plan_tron_trc20_sweep_resources` (`1.2 TRX` activation for unactivated addresses + Stake 2.0 `DelegateResourceContract` `65k`/`131k` Energy delegation with exact TRX burn fallback).
- **TON:** `plan_ton_sweep` (`0.065 TON` cap + `send_mode = 3` + required `response_destination` for Jettons; `send_mode = 160` + `0` top-up for native TON rent-reclaiming sweeps).
- **Admin Telemetry Endpoint:** `GET /admin/api/gas-station` (authenticated via `__Host-cp_admin` PASETO v4 cookie) returns truthful clamped bounds, `gas_tank_wallets` balances formatted without floats, and live `sweep_jobs` counts rendered in `/admin` (Airlock & Gas view).

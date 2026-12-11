# `migrations/`: PostgreSQL 16/18 Schema & DB Safety Invariants

All SQL migrations are embedded into `cryptopay-server` via `include_str!` (`crates/cryptopay-server/src/repo.rs`) and applied idempotently at startup by `repo::ensure_schema`, tracked in `schema_migrations`.

Back to root: [`../README.md`](../README.md) | API & verification matrix: [`../docs/05-api-and-verification-proofs.md`](../docs/05-api-and-verification-proofs.md).

## Core, v5.4 & Mode B Entity Relationship Diagram

```mermaid
erDiagram
    payment_links |o--o{ invoices : "starts (optional)"
    invoices |o--o{ invoices : "parent_invoice_id (optional)"
    invoices ||--o{ chain_txs : "receives"
    invoices ||--o{ ledger_entries : "books"
    chain_txs |o--o{ ledger_entries : "evidences (optional)"
    invoices ||--o{ webhook_outbox : "emits"
    invoices ||--o{ risk_assessments : "screens"
    invoices ||--o| sweep_jobs : "queues"
    sweep_batches |o--o{ sweep_jobs : "groups (optional)"
    sweep_jobs ||--o{ sweep_attempts : "logs"
    sweep_jobs ||--o| sweep_fee_variance : "measures"

    invoices {
        text id PK
        text parent_invoice_id FK
        text status
        text airlock_mode
        text airlock_status
        bigint base_usd_cents
        numeric expected_atomic
        numeric received_atomic
        text sweep_tx_hash
    }

    sweep_jobs {
        bigint id PK
        text invoice_id UK
        text chain
        text asset
        text source_address
        text destination_address
        numeric amount_atomic
        text status
        text tx_hash
    }

    gas_tank_wallets {
        bigint id PK
        text chain UK
        text address
        numeric min_balance_atomic
        numeric last_balance_atomic
        text status
    }
```

Standalone operational and threat-intel tables outside the FK graph above: `schema_migrations`, `chain_checkpoints`, `chain_scan_cursors`, `hd_derivation_counters`, `audit_log`, `replay_nonces`, `admin_users`, `encrypted_rpc_endpoints`, `threat_addresses`, `threat_domains`, `threat_ip_cidrs` (`GIST inet_ops`), `cex_allowlist`, `threat_feed_sync_state`, and `kyt_providers`.

## Migration Ledger (`0001`..`0006`)

| File | `schema_migrations.version` | Summary |
| --- | --- | --- |
| [`0001_init.sql`](0001_init.sql) | *(detected via `invoices` table; not inserted in `schema_migrations`)* | Core schema: `payment_links`, `invoices`, `chain_txs`, immutable `ledger_entries`, `webhook_outbox`, `chain_checkpoints`, immutable `audit_log`, `replay_nonces`, `admin_users`, `encrypted_rpc_endpoints`. |
| [`0002_v54_airlock_risk_antiphishing.sql`](0002_v54_airlock_risk_antiphishing.sql) | `0002_v54_airlock_risk_antiphishing` | Adds `schema_migrations`, Airlock HD isolation columns & `quarantined_aml_hold`, `aml_quarantine_escrow` ledger account, hardened `payment_links`, `hd_derivation_counters`, immutable `risk_assessments`, local threat-intel tables, `cex_allowlist`, `kyt_providers`. |
| [`0003_order_context_image.sql`](0003_order_context_image.sql) | `0003_order_context_image` | Adds optional `invoices.order_context_image_url` (`<= 512` chars) for checkout Order Context card thumbnails. |
| [`0004_email_receipt_sent_marker.sql`](0004_email_receipt_sent_marker.sql) | `0004_email_receipt_sent_marker` | Adds zero-PII receipt delivery timestamps `email_receipt_claimed_at` (120s lease) and `email_receipt_sent_at` on `invoices` (no email addresses stored). |
| [`0005_v014_micro_slots_and_cursors.sql`](0005_v014_micro_slots_and_cursors.sql) | `0005_v014_micro_slots_and_cursors` | Expands `rail_switch_count` (`0..=15`), adds `renew_count` (`0..=10`), live network fee columns, `aml_burned_loss` / `network_fee_reserve` ledger accounts, `chain_scan_cursors` (`NOT VALID` + separate `VALIDATE CONSTRAINT`). |
| [`0006_auto_sweep_and_gas_station.sql`](0006_auto_sweep_and_gas_station.sql) | `0006_auto_sweep_and_gas_station` | Adds opt-in Mode B tables (`gas_tank_wallets`, `sweep_batches`, `sweep_jobs`, `sweep_attempts`, `sweep_fee_variance`), `canonical_sweep_address()`, and DB-level zero-taint / disarm triggers. |

## Database-Level Triggers & Safety Guarantees

| Guard | Table(s) | What PostgreSQL Enforces |
| --- | --- | --- |
| `forbid_immutable_mutation()` | `ledger_entries`, `audit_log`, `risk_assessments` | Raises an exception on any `UPDATE` or `DELETE`, keeping accounting, audit hashes, and AML scores append-only. |
| `idx_active_amount_slot` | `invoices` | Unique partial index on `(chain, asset, deposit_address, expected_atomic)` for active states so two concurrent invoices never collide on the same amount slot. |
| `idx_invoices_airlock_hd_address_unique` | `invoices` | Prevents any two `hd_per_invoice` invoices from ever sharing a deposit address (lowercased on EVM, case-preserving on TRON/TON). |
| `invoices_quarantine_never_sweepable_check` | `invoices` | Blocks any `quarantined_aml_hold` invoice from having `airlock_status` set to `clean_ready_to_sweep` or `swept_to_cold`. |
| `invoices_swept_requires_tx_hash_check` | `invoices` | Requires a recorded `sweep_tx_hash` (`>= 16` chars) whenever `airlock_status = 'swept_to_cold'`. |
| `idx_chain_txs_evm_tron_replay` / `_ton_replay` | `chain_txs` | CEX batch-safe replay protection unique on `(chain, tx_hash, log_index)` for EVM/TRON and `(chain, tx_hash, ton_lt, ton_msg_hash)` for TON. |
| `canonical_sweep_address()` + `sweep_jobs_no_self_sweep_check` | `sweep_jobs` | Normalizes EVM lowercase and TON `<workchain>:<hex>` (decoding `EQ`/`UQ` Base64) to block self-sweep loops. For TRON it trims whitespace only (so Base58 `T...` vs `41`-hex equivalents are not cross-normalized at SQL level; always use Base58). |
| `trg_forbid_quarantined_sweep_job` | `sweep_jobs` | Locks the parent `invoices` row (`FOR KEY SHARE`), verifies settled + `clean_ready_to_sweep` status, and enforces exact `(chain, asset, source_address, derivation_index)` binding. |
| `trg_abort_sweep_jobs_on_invoice_hold` | `invoices` -> `sweep_jobs` | Atomically transitions visible **pre-broadcast** sweep jobs (`queued`, `prescreening`, `gas_funding`, `signing`) to `aborted_quarantine` or `cancelled_reorg` when an invoice is quarantined, burned, or reorg-held. Already-`broadcast` jobs are untouched, and any concurrent uncommitted insert is blocked/rechecked by `trg_forbid_quarantined_sweep_job` and the subsequent pre-sweep gate. |

## Domain Check Constraints Quick Reference

- **11 `invoices.status` states (`0002`):** `created`, `awaiting_payment`, `detected_unconfirmed`, `confirming`, `confirmed`, `underpaid`, `overpaid`, `expired`, `late_payment_detected`, `reorged_hold`, `quarantined_aml_hold`.
- **8 `ledger_entries.account` buckets (`0005`):** `customer_receivable`, `merchant_cold_treasury`, `tolerance_dust_adjustment`, `overpaid_credit_due`, `reorg_suspense`, `aml_quarantine_escrow`, `aml_burned_loss`, `network_fee_reserve`.
- **9 `sweep_jobs.status` states (`0006`):** `queued`, `prescreening`, `gas_funding`, `signing`, `broadcast`, `confirmed`, `cancelled_reorg`, `aborted_quarantine`, `failed`.
- **Integer money rule:** Every on-chain atomic amount uses `NUMERIC(38, 0)` and USD amounts use `BIGINT` cents (`0` floating-point columns anywhere in the schema).

## How `ensure_schema` Runs & How to Test

1. On startup, `repo::ensure_schema` checks whether `invoices` exists (`0001`), then checks `schema_migrations` for each subsequent version (`0002`..`0006`) and applies any missing SQL file in order.
2. Lock-safe constraint additions (like `0005`) add `CHECK (...) NOT VALID` inside the transaction and run `ALTER TABLE ... VALIDATE CONSTRAINT` outside the `ACCESS EXCLUSIVE` lock.
3. Verify schema idempotency and SQL triggers against a live PostgreSQL 16 database:

```bash
DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/cryptopay_e2e" \
  cargo test -p cryptopay-server --test server_e2e --test v54_security_e2e -- --ignored --test-threads=1
```

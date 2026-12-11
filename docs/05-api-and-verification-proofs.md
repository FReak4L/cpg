# 05: HTTP API Reference, FSM Mapping, Schema & Verification Proofs

Complete source-verified HTTP contract, invoice state machine, PostgreSQL schema invariants, and reproducible verification commands.

## 1. HTTP API Reference (`crates/cryptopay-server/src/routes.rs` & `routes_v54.rs`)

Global HTTP constraints applied to all routes:
- Hard request body limit: **`16 KiB`** (`MAX_BODY_BYTES`).
- Host-Lock middleware: **`421 Misdirected Request`** when `CRYPTOPAY_ALLOWED_HOSTS` is non-empty and `Host` is not listed.
- Security headers on every response: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `X-Robots-Tag: noindex, nofollow`, `Permissions-Policy`, `Cache-Control: no-store`, strict SHA-256 CSP (zero `'unsafe-inline'`, zero external CDNs) on HTML pages.

### A. Operational & Embedded Zero-CDN WebUIs

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| `GET` | `/healthz` | Internal only (block on Traefik) | Returns `{"status":"ok","db":true,"oracle_assets":N,"sse_connections":N}` |
| `GET` | `/metrics` | Internal only (block on Traefik) | Prometheus text format (`cryptopay_sse_open_connections`, `cryptopay_oracle_assets_loaded`, `cryptopay_chain_healthy_rpcs`) |
| `GET` | `/pay/{id}` | Public | Embedded Persian/English Checkout SPA (`webui/checkout.html`) |
| `GET` | `/l/{id}` | Public | Embedded Shareable Payment Link SPA (`webui/link.html`) |
| `GET` | `/admin` | Public shell (API gated) | Embedded Argon2id + TOTP 2FA Admin Console (`webui/admin.html`) |

### B. Public Checkout, Real-Time SSE & Shareable Payment Links

| Method | Path | Auth / Guard | Request / Response Summary |
| --- | --- | --- | --- |
| `GET` | `/v1/pow/challenge?scope=<id>` | Public GCRA (`120/30`) | Issues stateless self-hosted MIT `ALTCHA` SHA-256 PoW challenge (`algorithm`, `challenge`, `maxnumber`, `salt`, `signature`) |
| `GET` | `/v1/checkout/{id}` | Public GCRA | Returns `CheckoutSnapshotDto` (status, rail, deposit address, visual checksums, QR SVG, `checkout_sig_hex`, `server_pubkey_hex`, `available_rails`, `signed_receipt_paseto`) |
| `POST` | `/v1/checkout/{id}/select-rail` | Public GCRA | Body: `{"chain":"tron","asset":"USDT"}` -> locks rail/quote (max `5` switches), allocates Airlock HD child or unique-amount slot |
| `POST` | `/v1/checkout/{id}/prescreen` | Public GCRA | Body: `{"from_address":"...","chain?":"...","asset?":"..."}` -> screens sender before deposit (`403 AmlQuarantined` on `Orange`/`Red`) |
| `POST` | `/v1/checkout/{id}/txid` | TXID GCRA (`20/5`), Negative Cache, Singleflight | Body: `{"tx_hash":"..."}` -> runs live 2-of-N RPC quorum + AML gate + atomic PG settlement + wrong-EVM-chain hint |
| `POST` | `/v1/checkout/{id}/metadata` | Public GCRA | Body: `CustomerMetadataEnvelope` (`version=1`, X25519 `ephemeral_pubkey_hex`, `nonce_hex`, `ciphertext_hex <= 8192`) -> `204 No Content` |
| `POST` | `/v1/checkout/{id}/renew` | Public GCRA | Safely renews an unpaid expired invoice with a fresh 15-minute window & live oracle quote |
| `GET` | `/v1/sse/{id}` | `SseConnectionTracker` | Server-Sent Events stream pushing live `CheckoutSnapshotDto` updates (15s keep-alive) |
| `GET` | `/v1/links/{id}` | Public GCRA | Returns active, unrevoked, non-expired `PaymentLinkRow` |
| `POST` | `/v1/links/{id}/start` | Public GCRA + single-use scoped `ALTCHA` PoW | Body: `{"usd_cents?":1500,"pow":{...}}` -> `201 Created` `{"invoice_id":"inv_...","checkout_url":"..."}` |

### C. Ed25519-Signed Accsell Bridge API

Every request MUST carry valid `X-CryptoPay-Timestamp` (`±300s`), `X-CryptoPay-Nonce` (`16..=128` hex chars, checked in RAM `NonceReplayCache` AND persisted PG `replay_nonces`), and `X-CryptoPay-Signature` (128 hex chars, `cryptopay-bridge-http-v1:\n`).

| Method | Path | Request / Response Summary |
| --- | --- | --- |
| `POST` | `/v1/invoices` | Body: `external_order_id`, `usd_cents` OR `(amount_rials, rial_per_usd)`, optional `chain`/`asset`, `return_url`, `order_context_title`, `masked_buyer_hint`, `creator_ip`. Returns `201 Created` with `id`, `checkout_url`, `base_usd_cents`, `merchant_root_pubkey_hex`, **`attestation_sig_hex`** (`cryptopay:create_attest:v1`) |
| `GET` | `/v1/invoices/{id}/status` | Returns `status`, `accsell_outcome`, `base_usd_cents`, `tx_hash`, `signed_receipt_paseto`, `delta_topup_invoice_id`, `merchant_root_pubkey_hex`, `server_receipt_pubkey_hex` |
| `GET` | `/v1/invoices/recover` | Returns `{"settled_invoice_ids":["inv_...", ...]}` for Accsell's periodic verify-retry reconciliation |
| `POST` | `/v1/links` | Creates a sanitized, hardened payment link (`title`, `fixed_usd_cents`/`min_usd_cents`/`max_usd_cents`, `max_uses`, `max_active_unpaid`, `expires_in_secs`, `require_pre_screen`) |

### D. Standalone Admin Console API

Authenticated via `__Host-cp_admin=<PASETO v4.public>` (`HttpOnly; Secure; SameSite=Strict; Max-Age=3600`).

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/admin/login` | Body: `{"username":"...","password":"...","totp_code":"123456"}` -> Argon2id (`Semaphore(1)` + dummy constant-time guard) + RFC 6238 monotonic TOTP -> sets `__Host-cp_admin` |
| `POST` | `/admin/logout` | Clears `__Host-cp_admin` cookie immediately (`Max-Age=0`) |
| `GET` | `/admin/api/overview` | Returns admin username, `merchant_id`, DB overview counts, merchant trust profile, live rail fees, and oracle quotes |
| `GET` | `/admin/api/invoices` | Filterable invoice list (`?status=&q=&limit=`) matching `status` and `q` (`id`, `deposit_address`, `external_order_id`); returns at most `200` newest rows (`limit` clamped `1..=200`, default `100`, no cursor/offset pagination) |
| `GET` | `/admin/api/gas-station` | Returns Mode A/B status, clamped safety limits (`soak >= 900s`, `max_gas_bps <= 500`), `gas_tank_wallets` balances (zero-float formatted), and live `sweep_jobs` counts |
| `GET` | `/admin/api/webhooks` | Returns webhook delivery & outbox DLQ counters plus recent outbox rows |
| `POST` | `/admin/api/webhooks/{id}/replay` | Re-queues a failed or `dead_letter` webhook outbox entry for immediate redelivery |
| `POST` | `/admin/api/links` | Creates a payment link from the Admin Console |
| `POST` | `/admin/api/links/{id}/revoke` | Instant payment-link kill-switch (`revoked_at = NOW()`, `active = false`) |
| `GET` | `/admin/api/quarantine` | Lists all `quarantined_aml_hold` invoices with latest immutable `risk_assessments` |
| `POST` | `/admin/api/quarantine/{id}/decision` | Body: `{"decision":"approve_clean"\|"confirm_burned","note":"..."}` |
| `GET` | `/admin/api/sweep-manifest` | Exports Ed25519-signed `SignedSweepManifest` containing strictly `airlock_status='clean_ready_to_sweep'` items |
| `POST` | `/admin/api/sweep-manifest/confirm` | Body: `{"invoice_ids":[...],"sweep_tx_hash":"..."}` -> marks items `swept_to_cold` |
| `GET` | `/admin/api/ledger.csv` | Downloads RFC 4180 double-entry financial ledger CSV (`cryptopay-ledger.csv`) |

### E. Accsell.Api Crypto Endpoints (`backend/Accsell.Api/Payments/PaymentsEndpoints.cs`)

| Method | Path | Security Contract |
| --- | --- | --- |
| `GET` | `/payments/{id}/launch` | Validates owner session OR `ReadKey` + channel-bound `CryptoLaunchToken` (`ch`, `exp`, `sig`) before returning `GatewayRedirectUrl` |
| `GET` | `/payments/crypto/callback` | Validates `invoice` via `CryptoGateway.SessionId`, pulls authoritative status + `PASETO v4` receipt via `PaymentFlow`, redirects to `{Web:BaseUrl}/pay/callback?payment={id}&key={readKey}` |
| `POST` | `/payments/crypto/webhook` | `64 KiB` body cap, verifies server Ed25519 signature + `CryptoNonceReplayCache`, then triggers authoritative `PaymentFlow.CallbackAsync` verification (never trusts raw webhook body alone) |

## 2. Invoice FSM <-> `AccsellGatewayOutcome` Mapping

Verified in `crates/cryptopay-types/src/fsm.rs` (`InvoiceState::to_accsell_outcome`):

| CryptoPay `InvoiceState` | Active Slot? | `AccsellGatewayOutcome` | Accsell Effect |
| --- | --- | --- | --- |
| `created`, `awaiting_payment` | Yes (`awaiting_payment`) | `currently_unpaid` | Payment remains `Pending` |
| `detected_unconfirmed`, `confirming`, `late_payment_detected` | Yes (except `late_payment_detected`) | `paid_awaiting_verification` | Payment stays `Pending`; verify-retry tracks it |
| `confirmed`, `overpaid` | No | `verified_money` | Verified via `PASETO v4` receipt + locked `Quote` -> **Order Paid / Delivered** |
| `underpaid` | No | `amount_mismatch` | Keeps pending; delta top-up child invoice handles remaining balance |
| `reorged_hold`, `quarantined_aml_hold` | No | `unresolved` | **Held for manual review:** never auto-delivered |
| `expired` (`now < late_grace_until`, 24h) | No | `currently_unpaid` | **Zero-Fund-Loss Grace Invariant:** keeps Accsell payment recoverable for late CEX withdrawals |
| `expired` (`now >= late_grace_until`) | No | `cannot_collect` | Safely transitions Accsell payment to `Failed` |

## 3. PostgreSQL Schema & Immutability Invariants

Applied automatically from `migrations/0001_init.sql` through `migrations/0006_auto_sweep_and_gas_station.sql`:

- **Core Tables:** `payment_links`, `invoices`, `chain_txs`, `ledger_entries`, `webhook_outbox`, `chain_checkpoints`, `audit_log`, `replay_nonces`, `admin_users`, `encrypted_rpc_endpoints`.
- **v5.4 Tables:** `schema_migrations`, `hd_derivation_counters`, `risk_assessments`, `threat_addresses`, `threat_domains`, `threat_ip_cidrs` (`GIST inet_ops`), `cex_allowlist`, `threat_feed_sync_state`, `kyt_providers`.
- **Mode B Auto-Sweep & Gas Station Tables (`0006`):** `gas_tank_wallets`, `sweep_batches`, `sweep_jobs`, `sweep_attempts`, `sweep_fee_variance`, plus `canonical_sweep_address()`, `trg_forbid_quarantined_sweep_job` (`FOR KEY SHARE` zero-taint + source/rail/derivation binding), and `trg_abort_sweep_jobs_on_invoice_hold` (auto-disarms **pre-broadcast** sweep jobs only: `queued`, `prescreening`, `gas_funding`, and `signing` on quarantine/burn/reorg in any commit order; already-`broadcast` jobs are untouched).
- **Append-Only Triggers (`forbid_immutable_mutation`):** Block `UPDATE` and `DELETE` on `ledger_entries`, `audit_log`, and `risk_assessments`.
- **Database Concurrency & Safety Constraints:**
  - `idx_active_amount_slot`: Impossible for two active invoices on `(chain, asset, deposit_address)` to share the same `expected_atomic`.
  - `idx_invoices_airlock_hd_address_unique`: No two `hd_per_invoice` invoices can ever reuse the same deposit address.
  - `invoices_quarantine_never_sweepable_check`: A `quarantined_aml_hold` row can never be `clean_ready_to_sweep` or `swept_to_cold`.
  - `invoices_swept_requires_tx_hash_check`: `swept_to_cold` requires `sweep_tx_hash` (`char_length >= 16`).
  - `idx_chain_txs_evm_tron_replay` (`chain, tx_hash, log_index`) & `idx_chain_txs_ton_replay` (`chain, tx_hash, ton_lt, ton_msg_hash`): CEX batch-withdrawal safe replay protection.

## 4. Reproducible Verification Commands & Observed Results

### Commands

```bash
# 1. Rust static analysis & unit/adversarial suites (92 tests)
cd crypto-gateway
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Live PostgreSQL 16 E2E suites (server_e2e + v54_security_e2e, run in --release for production latency)
export DATABASE_URL="postgres://cryptopay_app:<pass>@127.0.0.1:5432/cryptopay_test"
cargo test --release -p cryptopay-server --test server_e2e -- --ignored --test-threads=1
cargo test --release -p cryptopay-server --test v54_security_e2e -- --ignored --test-threads=1

# 3. Accsell .NET 10 build, format & crypto tests
dotnet build backend/Accsell.Api/Accsell.Api.csproj -c Release
dotnet format backend/Accsell.sln --verify-no-changes

# 4. Accsell Web checks
pnpm --dir web generate --check && pnpm --dir web format:check && pnpm --dir web lint && pnpm --dir web test && pnpm --dir web typecheck && pnpm --dir web build

# 5. Secret leak scan (zero findings required)
gitleaks git --no-banner --exit-code 1 .
```

### Fresh Verified Results Matrix

| Verification Gate | Result | Scope / Evidence |
| --- | --- | --- |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS (0W / 0E)** | All 6 Rust crates (`rustc 1.100.0`, `edition 2024`, `#![forbid(unsafe_code)]`) |
| `cargo test --workspace` | **PASS (92 / 92)** | 12 adversarial chain vectors, 9+8 risk/AML tests, 16 crypto tests (incl. RFC 6238 & Base32), 23 types/FSM tests, 2 offline-keygen tests, 3 guard tests |
| Live CLI (`init-root`, `gen-ed25519`, `sign-wallets`, `verify-wallets`) | **PASS** | Signed & verified v2 Airlock `wallets.toml.example` (`WALLETS_MANIFEST_VERIFIED_OK`) |
| Live `seed-admin` + Live `cryptopay-server` TOTP & Host-Lock | **PASS** | `ADMIN_SEEDED`, `/healthz` `200`, evil `Host` -> `421`, RFC 6238 TOTP login -> `200` + `__Host-cp_admin=v4.public.`, `/admin/api/overview` `200`, TOTP replay -> `401` |
| Live PG16 `server_e2e` | **PASS (5 / 5)** | Strict SHA-256 CSP, `< 15ms` P99 create, full quorum + SSE + E2E metadata + PASETO + webhook, delta top-up + grace recovery, Argon2id+TOTP replay |
| Live PG16 `v54_security_e2e` (`--release`) | **PASS (3 / 3)** | Gates 1–11: Airlock HD zero-contamination, CEX allowlist, Host-Lock 421, ALTCHA PoW, constant-time Argon2id, `POST /v1/invoices` `n=100` `P50=2.99ms` / `P95=4.00ms` / `P99=4.78ms` / `max=11.18ms` (`< 15ms` budget) |
| `.NET 10` Build + Format + Security Runner + Live EF Migration | **PASS** | `0W/0E`, `dotnet format` clean, `7/7` C# security tests, PG16 Up/Down/Re-Up migration |
| `web` Quality + Tests + Production Build | **PASS** | `188/188` test files (`2,940` tests), `67/67` routes built, OpenAPI/Kiota/TS schema 0-diff |
| Live Cross-Process E2E (`Accsell.Api.dll` <-> `cryptopay-server`) | **PASS (8 / 8)** | Mutual Ed25519 bridge, `create_attest:v1`, `/pay/launch` HKDF+HMAC web/bot isolation, bot-swarm caps, PASETO receipt settlement |
| `gitleaks` Secret Scan | **PASS (0 leaks)** | Full commit history verified |

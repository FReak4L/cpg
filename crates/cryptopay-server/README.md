[← Workspace README](../../README.md)

# `cryptopay-server`

Standalone, watch-only Axum HTTP/SSE payment gateway binary. Zero hot spending keys ever touch this process, and the Tokio runtime pins itself to `2` worker threads and `4` blocking threads to stay comfortable inside a `96 MiB` VPS RAM budget (`#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`).

For the embedded zero-CDN frontend, see [`webui/README.md`](webui/README.md). For full API schemas and Mode B operations, see [`docs/05-api-and-verification-proofs.md`](../../docs/05-api-and-verification-proofs.md) and [`docs/06-mode-b-auto-sweep-and-signer.md`](../../docs/06-mode-b-auto-sweep-and-signer.md).

## Core Guarantees

- **Watch-Only Wallet Custody:** Loads offline-signed `wallets.toml` + `wallets.toml.sig` verified against `CRYPTOPAY_MERCHANT_ROOT_PUBKEY_HEX`. Both `cryptopay-offline-keygen` and `cryptopay-signer` are excluded from the runtime Docker image (verified in CI).
- **Hardened HTTP Edge:** `16 KiB` default body cap, `Host` header lock (`421 Misdirected Request` via `CRYPTOPAY_ALLOWED_HOSTS`), strict SHA-256 CSP, `X-Frame-Options: DENY`, GCRA per-IP rate limiters (`public_limiter`, `txid_limiter`, isolated `i18n` limiter), and trusted-proxy IP extraction.
- **Frozen `v1` Bridge Contract:** Mutual Ed25519 request auth (`±300s` + replay cache), `cryptopay:create_attest:v1` response attestation, and `PASETO v4.public` payment receipts (`cryptopay-receipt-v1`).

## Module Map

| Module | Responsibility |
| --- | --- |
| `main.rs` | `2`-worker Tokio bootstrap, env/key loading, 8 background workers, `seed-admin` CLI |
| `routes.rs` & `routes_v54.rs` | Axum router, Host-Lock, SHA-256 CSP static serving, Bridge v1, Checkout/SSE, Admin API |
| `repo.rs` & `repo_v54.rs` | PG16/18 queries, schema bootstrap, invoice FSM persistence, quarantine & admin ledger |
| `watcher.rs` | Demand-only on-chain poller, stale invoice expiry sweeper, reorg monitor, threat feed sync |
| `auto_sweep.rs` & `gas_station.rs` | Opt-in Mode B pre-sweep queue saga, Secondary KYT gate, pure-integer EVM/TRON/TON gas math |
| `outbox.rs`, `risk_gate.rs`, `guards.rs` | Ed25519 webhook outbox, AML scoring bridge, GCRA limiters, singleflight & negative TXID cache |
| `i18n.rs`, `email_receipt.rs`, `config.rs` | 13-locale catalog, HMAC email receipt hook, verified watch-only `WalletRegistry` |

## Background Workers (8 Loops)

| # | Worker | Cadence | What It Does |
| --- | --- | --- | --- |
| 1 | Zero-CEX Oracles | `45s` | Polls Chainlink feeds (with BSC/Arbitrum USDT/USDC fallbacks) and TON Dual-DEX TWAP; evicts depegged quotes immediately |
| 2 | Webhook Outbox | `5s` | Delivers Ed25519-signed merchant webhooks (batch `16`) through the `ThreatBloom` egress guard |
| 3 | Expiry Sweeper | `15s` | Expires stale unpaid invoices and frees active unique-amount slots |
| 4 | Demand Poller | `12s` | Scans chains strictly for open unpaid invoices (`0` RPC calls when idle) |
| 5 | Reorg Monitor | `60s` | Rechecks EVM + TRON (`chain <> 'ton'`) invoices `>= $500` confirmed `< 15m`; sets `reorged_hold` only on `>= 2` RPC hash disagreement |
| 6 | Threat Feeds | `15m` | Syncs permissive threat-intel feeds with conditional ETag caching and swaps the `256 KiB` `ArcSwap<ThreatBloom>` |
| 7 | Live Network Fees | `30s` | Refreshes per-rail RPC gas/congestion samples into lock-free `FeeStore` |
| 8 | Mode B Pre-Sweep Worker | `30s` | Opt-in (`CRYPTOPAY_AUTO_SWEEP_ENABLED=true`, default `false`); screens clean parent invoices and stages `signing` jobs in PG16 |

## Mode B Auto-Sweep: Current Status (No Hype)

Mode A (offline signed sweep manifests via `GET /admin/api/sweep-manifest`) stays the default. When Mode B is turned on, worker #8:
1. Discovers clean parent invoices (`parent_invoice_id IS NULL`, keyset cursor up to `512` per tick) and enforces `>= 900s` post-finality soak, `<= 500 bps` pure-integer gas drag, and rolling 24h chain velocity caps.
2. Runs Secondary KYT across every non-reorged transfer on the parent invoice and any Delta Top-Up child invoices, plus a 2-of-N block canonicality check.
3. Burns late `Orange`/`Red` hits (`aborted_quarantine`), holds `Yellow` jobs (`yellow_manual_review_hold:*`), and advances strictly `Green` jobs to `signing` in PG16.

**What is NOT wired yet:**
- Automatic HTTP dispatch from `cryptopay-server` to `cryptopay-signer` is not wired yet. Worker #8 stops at advancing verified `Green` jobs to `signing` in PG16; an external/isolated orchestrator or operator must invoke `cryptopay-signer` and broadcast.
- `release_manual_review_sweep_job` (`src/auto_sweep.rs`) is currently a Rust helper without an admin HTTP route.

## HTTP Surface

| Group | Key Endpoints | Auth / Notes |
| --- | --- | --- |
| Ops & UI | `GET /healthz`, `GET /metrics`, `GET /pay/{id}`, `GET /l/{id}`, `GET /admin`, `GET /v1/i18n/{lang}`, `GET /assets/font.woff2` | Static assets precompressed (`br`/`gzip`) with SHA-256 CSP |
| Public Checkout | `GET /v1/pow/challenge`, `GET /v1/checkout/{id}`, `POST /v1/checkout/{id}/{prescreen,renew,select-rail,metadata,email-receipt,txid}`, `GET /v1/sse/{id}` | GCRA rate-limited; MIT ALTCHA PoW; pre-deposit AML prescreen |
| Payment Links | `GET /v1/links/{id}`, `POST /v1/links/{id}/start` | Public voucher + PoW-protected invoice creation |
| Frozen `v1` Bridge | `GET /v1/bridge/info`, `POST /v1/invoices`, `GET /v1/invoices/recover`, `GET /v1/invoices/{id}/status`, `POST /v1/links` | Mutual Ed25519 signed HTTP headers |
| Admin Console | `POST /admin/{login,logout}`, `GET /admin/api/{overview,invoices,gas-station,quarantine,sweep-manifest,webhooks,ledger.csv}`, `POST /admin/api/...` | Argon2id + RFC 6238 TOTP -> `__Host-cp_admin` PASETO v4 cookie |

Notable admin endpoint behavior:
- `GET /admin/api/invoices` returns at most `200` matching rows (`limit` clamped `1..=200`, default `100`), with optional `status` and substring `q` filters (no cursor or offset pagination).
- `GET /admin/api/gas-station` returns the clamped safety limits (`max_gas_bps`, `soak_cooldown_secs`, `daily_velocity_cap_usd_cents`), zero-float `gas_tank_wallets` balances, and `sweep_jobs` status counts.

## Environment Variables

| Group | Variables |
| --- | --- |
| Required Core | `DATABASE_URL`, `CRYPTOPAY_MERCHANT_ROOT_PUBKEY_HEX`, `CRYPTOPAY_BRIDGE_VERIFYING_PUBKEY_HEX`, `CRYPTOPAY_SERVER_ED25519_SEED_HEX`, `CRYPTOPAY_KEK_SHARE_A`, `CRYPTOPAY_KEK_SHARE_B` |
| Runtime & Edge | `CRYPTOPAY_BIND` (default `127.0.0.1:8090`), `CRYPTOPAY_WALLETS_TOML`, `CRYPTOPAY_WALLETS_SIG`, `CRYPTOPAY_PUBLIC_BASE_URL`, `CRYPTOPAY_WEBHOOK_URL`, `CRYPTOPAY_ALLOWED_HOSTS`, `CRYPTOPAY_POW_HMAC_SECRET_HEX`, `CRYPTOPAY_TRUSTED_PROXY_CIDRS`, `CRYPTOPAY_TRUST_CF_HEADER` |
| Optional KYT & Email | `CRYPTOPAY_KYT_PROVIDER` (`amlbot` or `misttrack`), `CRYPTOPAY_KYT_ENDPOINT_URL`, `CRYPTOPAY_KYT_API_KEY`, `CRYPTOPAY_KYT_MIN_USD_CENTS`, `CRYPTOPAY_KYT_SKIP_VERIFIED_CEX`, `CRYPTOPAY_EMAIL_WEBHOOK_URL`, `CRYPTOPAY_EMAIL_HMAC_SECRET` |
| Opt-In Mode B | `CRYPTOPAY_AUTO_SWEEP_ENABLED` (`false`), `CRYPTOPAY_SIGNER_URL`, `CRYPTOPAY_AUTO_SWEEP_SOAK_SECS` (`900..=86400`), `CRYPTOPAY_AUTO_SWEEP_MAX_GAS_BPS` (`10..=500`), `CRYPTOPAY_AUTO_SWEEP_MAX_RBF_BUMPS` (`1..=10`), `CRYPTOPAY_AUTO_SWEEP_DAILY_CAP_CENTS` (`10000..=1000000000`) |

## Bootstrap Admin (`seed-admin`) & Run

Create or rotate an Admin Console account before opening `/admin`. Password length (`12..=128` UTF-8 bytes, so multi-byte characters count by byte length) is read from `CRYPTOPAY_ADMIN_PASSWORD` or stdin, never CLI args:

```bash
DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/cryptopay" \
CRYPTOPAY_KEK_SHARE_A="<share-a>" \
CRYPTOPAY_KEK_SHARE_B="<share-b>" \
CRYPTOPAY_ADMIN_PASSWORD="<12-to-128-char-password>" \
  cargo run -p cryptopay-server -- seed-admin --username admin
```

Save the printed `TOTP_SECRET_BASE32` / `TOTP_OTPAUTH_URI` in your authenticator app immediately. Start the HTTP/SSE server with `cargo run --release -p cryptopay-server` once required env vars and `wallets.toml` + `wallets.toml.sig` are in place.

## Test Commands

```bash
# Unit & embedded WebUI/CSP tests (no database required)
cargo test -p cryptopay-server --lib --bins

# Frozen v1 bridge contract golden test (no database required)
cargo test -p cryptopay-server --test bridge_contract_v1_golden

# Live PostgreSQL 16/18 E2E security & flow suites
DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/cryptopay_e2e" \
  cargo test -p cryptopay-server --test server_e2e --test v54_security_e2e -- --ignored --test-threads=1
```

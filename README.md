# `cpg` — CryptoPay Standalone Non-Custodial Gateway

[![CI](https://github.com/FReak4L/cpg/actions/workflows/ci.yml/badge.svg)](https://github.com/FReak4L/cpg/actions/workflows/ci.yml)
[![CodeQL](https://github.com/FReak4L/cpg/actions/workflows/codeql.yml/badge.svg)](https://github.com/FReak4L/cpg/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/FReak4L/cpg/badge)](https://scorecard.dev/viewer/?uri=github.com/FReak4L/cpg)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Self-hosted, non-custodial, zero-CEX multi-chain cryptocurrency payment gateway written in Rust (`edition = "2024"`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`).

Designed to run on a low-RAM VPS beside any merchant backend over a cryptographically signed HTTP/JSON bridge, with **zero private spending keys ever touching the online server**.

---

## Key Security & Engineering Properties

- **Zero Spending Keys on Server (Air-Gapped Root):** The runtime server (`cryptopay-server`) only loads an offline-signed watch-only `wallets.toml` + `wallets.toml.sig` verified against the offline Merchant Root Ed25519 public key. `cryptopay-offline-keygen` is never compiled into the runtime Docker image.
- **Airlock HD Isolation & Clean-Sweep:** Untrusted customer deposits land exclusively on isolated `[airlock]` child addresses (`hd_per_invoice` via watch-only `xpub` or dedicated `[airlock]` pools), never touching `[active]` Cold Vault addresses until screened clean and swept offline via signed sweep manifests.
- **7 Mainnets · 15 Allowlisted Rails · 2-of-N Quorum:** Supports TRON, TON, BSC, Arbitrum, Base, Polygon, and Ethereum. Every deposit is verified bit-for-bit across `>= 2` independent public RPC providers with fail-closed circuit breakers, tiered finality, and reorg monitoring.
- **Zero-CEX On-Chain Pricing & Live Fee Sync:** Chainlink on-chain feeds + TON Dual-DEX (`STON.fi` + `DeDust`) TWAP and live per-rail RPC fee & congestion ranker (`$0/month` API-key dependency).
- **End-to-End Cryptographic Bridge (Frozen `v1` Contract):** Mutual RFC 8032 Ed25519 HTTP request signing (`±300s` + fail-closed replay cache), Ed25519 `POST /v1/invoices` create-response attestation (`cryptopay:create_attest:v1`), `PASETO v4.public` payment receipts (`cryptopay-receipt-v1`), and signed read-only `GET /v1/bridge/info` diagnostics.
- **Zero-CDN Embedded WebUI (`< 64 KiB`, Strict SHA-256 CSP):** Self-contained bilingual (`fa` / `en`) checkout stepper (`/pay/{id}`), ALTCHA PoW payment links (`/l/{id}`), and Argon2id + TOTP 2FA admin console (`/admin`) with zero external HTTP(S) asset requests and zero inline event handlers or styles.

---

## Architecture

```mermaid
flowchart LR
    U["Customer Browser"] -->|"HTTPS /pay/{id} (SHA-256 CSP)"| CP["cryptopay-server (Rust)"]
    M["Merchant Backend (e.g. Accsell.Api)"] <-->|"Ed25519 Bridge + create_attest:v1\n+ GET /v1/bridge/info"| CP
    CP <-->|"2-of-N RPC Quorum + On-Chain AML\n+ Chainlink / TON Dual-DEX Oracles"| BC["7 Mainnets\n(TRON / TON / BSC / Arb / Base / Poly / ETH)"]
    CP -->|"Ed25519 Webhook + PASETO v4.public Receipt"| M
    CP -.->|"Offline verify-sweep-manifest"| OFFLINE["Air-Gapped cryptopay-offline-keygen\n& Cold Vault"]
```

---

## Workspace Crates

| Crate | Path | Responsibility |
| --- | --- | --- |
| `cryptopay-types` | [`crates/cryptopay-types`](crates/cryptopay-types) | 7 chains, 15 allowlisted rails, EIP-55/TRON/TON canonical parsers, checked integer atomic math, 11-state invoice FSM & frozen v1 outcome mapping |
| `cryptopay-crypto` | [`crates/cryptopay-crypto`](crates/cryptopay-crypto) | Ed25519 manifest & bridge signing, `NonceReplayCache`, `PASETO v4.public` receipts & admin sessions, `SplitMasterKek` (`XChaCha20-Poly1305`), X25519+AES-256-GCM metadata, `Argon2Gate`, RFC 6238 TOTP, BIP-32 watch-only HD, `KeyGuard` |
| `cryptopay-chains` | [`crates/cryptopay-chains`](crates/cryptopay-chains) | 2-of-N RPC quorum, fail-closed circuit breakers, EVM/TRON/TON verifiers, live fee & congestion ranker, tiered finality, reorg monitor, Chainlink + TON Dual-DEX oracles, pre/post-DNS SSRF blocker |
| `cryptopay-risk` | [`crates/cryptopay-risk`](crates/cryptopay-risk) | `0..=100` integer risk engine, free on-chain Chainalysis/USDT/USDC/TRON/TON sanction/freeze probers, GoPlus, optional KYT plugin, 11 permissive threat feeds, `256 KiB` `ThreatBloom`, self-hosted MIT `ALTCHA` PoW, Host-Lock |
| `cryptopay-server` | [`crates/cryptopay-server`](crates/cryptopay-server) | Axum HTTP/SSE server, embedded zero-CDN WebUIs (`/pay/{id}`, `/l/{id}`, `/admin`), PostgreSQL 16/18 migrations/repo/outbox, demand-only watcher, `seed-admin` CLI |
| `cryptopay-offline-keygen` | [`crates/cryptopay-offline-keygen`](crates/cryptopay-offline-keygen) | Air-gapped CLI: `init-root`, `gen-ed25519`, `sign-wallets`, `verify-wallets`, `verify-sweep-manifest` (excluded from server container) |

---

## Quick Start

### 1. Run Unit, Adversarial & Frozen-v1 Contract Tests
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --lib --bins
cargo test -p cryptopay-server --test bridge_contract_v1_golden
cargo test -p cryptopay-chains --test adversarial_12_vectors --test phase1_phase2_integration_e2e --test ton_native_and_reorg
cargo test -p cryptopay-risk --test adversarial_v54_audit
```

### 2. Run Live PostgreSQL E2E Suite
```bash
DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/cryptopay_e2e" \
  cargo test -p cryptopay-server --test server_e2e --test v54_security_e2e -- --ignored --test-threads=1
```

### 3. Build Runtime Container
```bash
docker build -t cpg:local .
```
See [`.env.example`](.env.example) and the deployment guide for complete production configuration.

---

## Frozen `v1` Bridge Contract Guarantee

The HTTP/JSON bridge endpoints (`/v1/invoices`, `/v1/invoices/{id}/status`, `/v1/invoices/recover`, `/v1/bridge/info`), cryptographic domain separators (`cryptopay-bridge-http-v1:\n`, `cryptopay:create_attest:v1`, `cryptopay-receipt-v1`), and `accsell_outcome` settlement values are **frozen for `v1`** and enforced in CI by [`crates/cryptopay-server/tests/bridge_contract_v1_golden.rs`](crates/cryptopay-server/tests/bridge_contract_v1_golden.rs). Breaking wire changes are forbidden in `v1` and require a new `/v2/` namespace.

---

## Documentation

| Guide | Topics |
| --- | --- |
| [`docs/01-offline-keygen-and-wallets.md`](docs/01-offline-keygen-and-wallets.md) | Air-gapped key generation, signed `wallets.toml` v2 schema, `[merchant]` metadata & `allowed_return_hosts` |
| [`docs/02-deploy-and-accsell-wiring.md`](docs/02-deploy-and-accsell-wiring.md) | Docker/PostgreSQL deployment, Host-Lock, environment variables, and merchant backend bridge wiring |
| [`docs/03-security-and-cryptography.md`](docs/03-security-and-cryptography.md) | Threat model, Ed25519/PASETO v4/X25519 cryptography, SSRF & anti-phishing architecture |
| [`docs/04-operations-sweep-and-incidents.md`](docs/04-operations-sweep-and-incidents.md) | Day-2 Clean-Sweep workflow, AML quarantine handling, and incident response |
| [`docs/05-api-and-verification-proofs.md`](docs/05-api-and-verification-proofs.md) | Full HTTP/SSE API reference and verification suite catalog |

---

## Security & Non-Custodial Disclaimer

`cpg` is self-hosted, non-custodial payment infrastructure provided under the [MIT License](LICENSE). Operators remain solely responsible for offline root key custody, Airlock sweep verification, regulatory compliance, and RPC/database hardening. To report a security vulnerability privately, please follow [`SECURITY.md`](SECURITY.md).

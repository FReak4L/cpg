<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/brand/logo-wordmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/brand/logo-wordmark-light.svg" />
    <img alt="cpg: CryptoPay Standalone Non-Custodial Gateway" src="./docs/assets/brand/logo-wordmark-dark.svg" width="210" />
  </picture>
</h1>

<br />

**Self-hosted, non-custodial, zero-CEX multi-chain crypto payment gateway in Rust (`edition = "2024"`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`).**

[![CI](https://github.com/FReak4L/cpg/actions/workflows/ci.yml/badge.svg)](https://github.com/FReak4L/cpg/actions/workflows/ci.yml)
[![CodeQL](https://github.com/FReak4L/cpg/actions/workflows/codeql.yml/badge.svg)](https://github.com/FReak4L/cpg/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/FReak4L/cpg/badge)](https://scorecard.dev/viewer/?uri=github.com/FReak4L/cpg)
[![Release](https://img.shields.io/github/v/release/FReak4L/cpg?sort=semver)](https://github.com/FReak4L/cpg/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

Built for a low-RAM VPS beside any merchant backend over a signed HTTP/JSON bridge, with **zero private spending keys ever loaded into `cryptopay-server`** (and zero spending keys on the host in default Mode A).

## Visual Showcase

![cpg Invoice Quote and Signed Bridge Response](./docs/assets/showcase/01-gateway-overview.png)

<details>
<summary><strong>Explore More Visuals (Zero-Taint Airlock &amp; AML, Embedded WebUI &amp; CSP)</strong></summary>

#### Fail-Closed AML Engine &amp; Isolated Signer
![Zero-Taint Airlock and Fail-Closed AML](./docs/assets/showcase/03-airlock-and-aml.png)

#### Zero-CDN Embedded WebUI &amp; Strict SHA-256 CSP
![Embedded Swiss Clearinghouse WebUI Surfaces](./docs/assets/showcase/04-webui-and-security.png)

</details>

## Why `cpg`

- **Zero spending keys in `cryptopay-server`:** The server process only loads an offline-signed watch-only `wallets.toml` + `wallets.toml.sig` verified against your offline Merchant Root Ed25519 pubkey. CI enforces that neither `cryptopay-offline-keygen` nor `cryptopay-signer` ships inside the runtime container. (In Mode A default, zero spending keys exist on the host; in opt-in Mode B, only the separate isolated `cryptopay-signer` daemon holds Airlock/gas-tank keys on loopback or a dedicated signer host.)
- **Airlock isolation by design:** Untrusted customer deposits land on `[airlock]` addresses (`hd_per_invoice` via watch-only `xpub` for EVM and TRON, and dedicated `[airlock]` address pools for TON or static setups). Heads-up: if `[active]` has addresses for a chain without `[airlock]` configured, `deposit_pool_for_chain` (`crates/cryptopay-server/src/config.rs`) falls back to `[active]` (`static_pool`), so always configure `[airlock]` on every enabled chain to guarantee isolation.
- **7 mainnets, 15 allowlisted rails, 2-of-N RPC quorum:** Supports TRON, TON, BSC, Arbitrum, Base, Polygon, and Ethereum. Every deposit requires bit-for-bit agreement across `>= 2` independent RPC providers with fail-closed circuit breakers, tiered finality, and hash-agreement reorg monitoring across EVM + TRON (TON is excluded because TON masterchain finality is BFT-final, so `verify_block_still_canonical` returns `Ok(true)` immediately).
- **Zero-CEX pricing and live fee sync:** Chainlink on-chain feeds + TON Dual-DEX (`STON.fi` + `DeDust`) TWAP with depeg eviction and live per-rail RPC fee ranking (`$0/month` API-key cost).
- **Frozen `v1` cryptographic bridge:** Mutual RFC 8032 Ed25519 request signing (`+/-300s` + fail-closed RAM/PG replay cache), `POST /v1/invoices` create attestation (`cryptopay:create_attest:v1`), `PASETO v4.public` receipts (`cryptopay-receipt-v1`), and signed `GET /v1/bridge/info`.
- **Zero-CDN Swiss Clearinghouse WebUI (`< 64 KiB`, strict SHA-256 CSP):** 13-locale checkout (`/pay/{id}`), compact payment link voucher (`/l/{id}`), and 7-view Argon2id + TOTP 2FA admin console (`/admin`) with zero external asset requests.

## System Architecture

![cpg v0.2.0 Minimal 4-Stage Architecture](./docs/assets/showcase/02-architecture-minimal.png)

<details>
<summary><strong>View Mermaid Text Diagram</strong></summary>

```mermaid
flowchart LR
    U["Customer Browser"] -->|"HTTPS /pay/{id}\n(Strict SHA-256 CSP)"| CP["cryptopay-server\n(Watch-Only Rust, 0 Hot Keys)"]
    M["Merchant Backend\n(e.g. Accsell.Api)"] <-->|"Ed25519 Bridge v1\n+ create_attest:v1"| CP
    CP <-->|"2-of-N RPC Quorum\n+ On-Chain AML + Oracles"| BC["7 Mainnets\n(TRON / TON / BSC / Arb / Base / Poly / ETH)"]
    CP -->|"Ed25519 Webhook\n+ PASETO v4 Receipt"| M
    CP -->|"Migrations 0001..0006\nImmutable Ledger & Saga"| PG[("PostgreSQL 16/18")]
    CP -.->|"Mode A (Default)\nSigned Sweep Manifest"| OFF["Air-Gapped cryptopay-offline-keygen\n& Cold Vault"]
    PG -.->|"Mode B (Opt-In)\nsigning jobs via external dispatcher"| SIG["Loopback cryptopay-signer\n(127.0.0.1, Destination-Pinned)"]
```

</details>

## Dual-Mode Airlock

| Dimension | Mode A (Default) | Mode B (Opt-In) |
| --- | --- | --- |
| Activation | Default (`CRYPTOPAY_AUTO_SWEEP_ENABLED=false`) | `CRYPTOPAY_AUTO_SWEEP_ENABLED=true` |
| Hot keys in `cryptopay-server` | Zero | Zero (verified in CI container check) |
| Sweep flow | Export signed `GET /admin/api/sweep-manifest`, verify offline with `cryptopay-offline-keygen`, sweep from cold/air-gapped wallet | Worker #8 enqueues parent `clean_ready_to_sweep` invoices, runs Secondary KYT + canonicality checks, and advances `Green` jobs to `signing` in PG16; an external dispatcher calls loopback `cryptopay-signer` (server-to-signer HTTP dispatch is not wired yet) |
| DB zero-taint guard | `invoices_quarantine_never_sweepable_check` | `trg_forbid_quarantined_sweep_job` (`FOR KEY SHARE`) + `trg_abort_sweep_jobs_on_invoice_hold` (disarms pre-broadcast jobs only) |
| Gas handling | Manual / cold wallet | Pure-integer EVM/TRON/TON Gas Station + persistent 24h `GasTopUp` ledger in `cryptopay-signer` |

## Workspace Crates

| Crate | README | Responsibility |
| --- | --- | --- |
| `cryptopay-types` | [README](crates/cryptopay-types/README.md) | 7 chains, 15 allowlisted rails, EIP-55/TRON/TON parsers, checked integer math, 11-state invoice FSM & frozen v1 outcomes |
| `cryptopay-crypto` | [README](crates/cryptopay-crypto/README.md) | Ed25519 manifest & bridge signing, `NonceReplayCache`, `PASETO v4.public`, `SplitMasterKek`, X25519+AES-256-GCM, Argon2id, TOTP, BIP-32 watch-only HD + TON v4R2 |
| `cryptopay-chains` | [README](crates/cryptopay-chains/README.md) | 2-of-N RPC quorum, fail-closed circuit breakers, EVM/TRON/TON verifiers, live fee ranker, EVM+TRON reorg monitor, Chainlink + TON Dual-DEX oracles, SSRF blocker |
| `cryptopay-risk` | [README](crates/cryptopay-risk/README.md) | `0..=100` integer risk engine, free on-chain OFAC/USDT/USDC/TRON/TON freeze probers, GoPlus, optional KYT plugin, 11 threat feeds, `256 KiB` `ThreatBloom`, MIT `ALTCHA` PoW, Host-Lock |
| `cryptopay-server` | [README](crates/cryptopay-server/README.md) | Axum HTTP/SSE server, embedded zero-CDN WebUIs (`/pay/{id}`, `/l/{id}`, `/admin`), PG 16/18 repo/outbox, demand-only watcher, Mode B pre-sweep worker & Gas Station, `seed-admin` |
| `cryptopay-offline-keygen` | [README](crates/cryptopay-offline-keygen/README.md) | Air-gapped CLI: `init-root`, `gen-ed25519`, `sign-wallets`, `verify-wallets`, `derive-sample`, `verify-sweep-manifest` (excluded from runtime Docker image) |
| `cryptopay-signer` | [README](crates/cryptopay-signer/README.md) | Isolated loopback-only Mode B destination-pinned signer for EVM (EIP-1559), TRON raw protobuf, and TON v4R2 with purpose-isolated keys & 24h gas ledger (excluded from runtime Docker image) |

## Quick Start

### 1. Run Clippy, Unit, Adversarial & Frozen-v1 Golden Tests

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --lib --bins
cargo test -p cryptopay-server --test bridge_contract_v1_golden
cargo test -p cryptopay-chains --test adversarial_12_vectors --test phase1_phase2_integration_e2e --test ton_native_and_reorg
cargo test -p cryptopay-risk --test adversarial_v54_audit
```

### 2. Run Live PostgreSQL 16 E2E Suites

```bash
DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/cryptopay_e2e" \
  cargo test -p cryptopay-server --test server_e2e --test v54_security_e2e -- --ignored --test-threads=1
```

### 3. Build the Runtime Container

```bash
docker build -t cpg:local .
```

See [`.env.example`](.env.example), [`wallets.toml.example`](wallets.toml.example), and [`deploy/README.md`](deploy/README.md) for production setup.

## Roadmap

| Phase | Status | Highlights |
| --- | --- | --- |
| `v0.1.x` Waves 1-4 | **Shipped** | 7 mainnets / 15 rails, 2-of-N RPC quorum, zero-CEX oracles, Airlock HD isolation, 13-locale zero-CDN WebUI, Cloudflare email receipt relay, Mode B PG16 pre-sweep worker (`0006`), pure-integer Gas Station, isolated loopback `cryptopay-signer` |
| Next | **Planned** | Wire automatic `cryptopay-server` -> `cryptopay-signer` loopback dispatch, expose HTTP admin endpoint for `release_manual_review_sweep_job`, expand fuzz corpora |

## Complete Directory README Map

| Area | Path | What lives there |
| --- | --- | --- |
| Docs Hub | [`docs/README.md`](docs/README.md) | Role-based reading paths and all 7 operational & security guides |
| Ops & Deploy | [`deploy/README.md`](deploy/README.md) | Docker build/run, Host-Lock proxy checklist, Cloudflare Email Worker |
| Database | [`migrations/README.md`](migrations/README.md) | PG 16/18 ER diagram, migrations `0001`..`0006`, DB trigger invariants |
| Fuzzing | [`fuzz/README.md`](fuzz/README.md) | `cargo-fuzz` targets (`accept_encoding`, `chain_and_risk_parsers`, `i18n_locale`) |
| Embedded WebUI | [`crates/cryptopay-server/webui/README.md`](crates/cryptopay-server/webui/README.md) | Zero-CDN Swiss Clearinghouse SPAs (`checkout.html`, `link.html`, `admin.html`) |
| Localization (`i18n`) | [`crates/cryptopay-server/i18n/README.md`](crates/cryptopay-server/i18n/README.md) | 13-locale JSON bundles (`en`, `fa`, `ur`, `bal`, ...) precompressed at build time |
| Types Crate | [`crates/cryptopay-types/README.md`](crates/cryptopay-types/README.md) | Chains, rails, canonical address parsers, atomic math, invoice FSM |
| Crypto Crate | [`crates/cryptopay-crypto/README.md`](crates/cryptopay-crypto/README.md) | Ed25519, PASETO v4, SplitMasterKek, X25519, Argon2id, TOTP, watch-only HD |
| Chains Crate | [`crates/cryptopay-chains/README.md`](crates/cryptopay-chains/README.md) | Quorum RPC client, verifiers, oracles, fee ranker, reorg monitor, SSRF guard |
| Risk Crate | [`crates/cryptopay-risk/README.md`](crates/cryptopay-risk/README.md) | Integer risk engine, on-chain sanction probers, ThreatBloom, ALTCHA PoW |
| Server Crate | [`crates/cryptopay-server/README.md`](crates/cryptopay-server/README.md) | Axum routes, SSE, PG repo/outbox, watchers, Mode B worker, `seed-admin` |
| Offline Keygen | [`crates/cryptopay-offline-keygen/README.md`](crates/cryptopay-offline-keygen/README.md) | Air-gapped keygen & offline wallet/sweep manifest signer & verifier |
| Isolated Signer | [`crates/cryptopay-signer/README.md`](crates/cryptopay-signer/README.md) | Loopback destination-pinned EVM/TRON/TON signer & 24h gas ledger |

## Frozen `v1` Bridge Contract Guarantee

The HTTP/JSON bridge endpoints (`/v1/invoices`, `/v1/invoices/{id}/status`, `/v1/invoices/recover`, `/v1/bridge/info`), domain separators (`cryptopay-bridge-http-v1:\n`, `cryptopay:create_attest:v1`, `cryptopay-receipt-v1`), and `accsell_outcome` settlement values are **frozen for `v1`** and gated in CI by [`crates/cryptopay-server/tests/bridge_contract_v1_golden.rs`](crates/cryptopay-server/tests/bridge_contract_v1_golden.rs). Any breaking wire change requires a new `/v2/` namespace.

## License & Security

Released under the [MIT License](LICENSE). `cpg` is self-hosted, non-custodial software: operators own offline root key custody, Airlock sweep verification, and host/DB hardening. Report vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

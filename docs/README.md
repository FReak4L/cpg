# `cpg` Documentation Hub

Everything you need to generate offline keys, ship `cryptopay-server` in production, wire a merchant backend, audit the cryptography, or run Mode A / Mode B Airlock sweeps.

Back to repository overview: [`../README.md`](../README.md).

## Pick Your Reading Path

```mermaid
flowchart LR
    START["Start Here"] --> DEV["New Developer"]
    START --> OPS["Self-Host Ops"]
    START --> SEC["Security Auditor"]
    START --> INT["Merchant Integrator"]

    DEV --> D5["05: API, FSM & Proofs"]
    DEV --> D3["03: Security & Crypto"]
    DEV --> D6["06: Mode B & Signer"]

    OPS --> D1["01: Offline Keygen & Wallets"]
    OPS --> D2["02: Deploy & Wiring"]
    OPS --> D4["04: Sweep & Incidents"]
    OPS --> CF["Cloudflare Email Security"]

    SEC --> D3
    SEC --> D5
    SEC --> D6

    INT --> D2
    INT --> D5
    INT --> CF
```

## Full Guide Index

| Guide | Focus | 1-Line Summary |
| --- | --- | --- |
| [`01-offline-keygen-and-wallets.md`](01-offline-keygen-and-wallets.md) | Offline Custody | Air-gapped key generation, signed v2 `wallets.toml` Airlock schema, `[merchant]` metadata, and `allowed_return_hosts`. |
| [`02-deploy-and-accsell-wiring.md`](02-deploy-and-accsell-wiring.md) | Production Ops | Dedicated PostgreSQL 16/18 role, Docker build/run, Traefik Host-Lock rules, env vars, and merchant bridge wiring. |
| [`03-security-and-cryptography.md`](03-security-and-cryptography.md) | Threat Model | Six-perspective threat model, Ed25519/PASETO v4/X25519/SplitMasterKek specs, SSRF blocking, and anti-phishing guards. |
| [`04-operations-sweep-and-incidents.md`](04-operations-sweep-and-incidents.md) | Day-2 Playbooks | Mode A offline Clean-Sweep workflow, AML quarantine review, wallet rotation, and live incident response. |
| [`05-api-and-verification-proofs.md`](05-api-and-verification-proofs.md) | Contract & Tests | Full HTTP/SSE/Admin API reference, invoice FSM to `accsell_outcome` map, PG invariants, and verification commands. |
| [`06-mode-b-auto-sweep-and-signer.md`](06-mode-b-auto-sweep-and-signer.md) | Opt-In Auto-Sweep | Mode B PG16 pre-sweep worker #8, loopback destination-pinned `cryptopay-signer`, Gas Station math, and current wiring status. |
| [`CLOUDFLARE_EMAIL_SECURITY.md`](CLOUDFLARE_EMAIL_SECURITY.md) | Email Receipts | Zero-PII payment-gated PASETO v4 email receipts with SPF/DKIM/DMARC/MTA-STS, ALTCHA PoW, and HMAC-signed Cloudflare Worker. |

## Quick Jump by Task

| Goal | Start With | Companion README |
| --- | --- | --- |
| First production launch | [`01`](01-offline-keygen-and-wallets.md) -> [`02`](02-deploy-and-accsell-wiring.md) | [`../deploy/README.md`](../deploy/README.md) |
| Wire a merchant backend to frozen `v1` | [`02`](02-deploy-and-accsell-wiring.md) + [`05`](05-api-and-verification-proofs.md) | [`../crates/cryptopay-server/README.md`](../crates/cryptopay-server/README.md) |
| Run Mode A weekly offline sweeps | [`04`](04-operations-sweep-and-incidents.md) | [`../crates/cryptopay-offline-keygen/README.md`](../crates/cryptopay-offline-keygen/README.md) |
| Evaluate Mode B pre-sweep & signer | [`06`](06-mode-b-auto-sweep-and-signer.md) | [`../crates/cryptopay-signer/README.md`](../crates/cryptopay-signer/README.md) |
| Enable signed email receipts | [`CLOUDFLARE_EMAIL_SECURITY.md`](CLOUDFLARE_EMAIL_SECURITY.md) | [`../deploy/README.md`](../deploy/README.md) |
| Audit DB schema, triggers & fuzzers | [`03`](03-security-and-cryptography.md) + [`05`](05-api-and-verification-proofs.md) | [`../migrations/README.md`](../migrations/README.md), [`../fuzz/README.md`](../fuzz/README.md) |

## Five Source-of-Truth Invariants (Read Before Prod)

1. **Configure `[airlock]` per chain in `wallets.toml`:** If `[active]` has addresses for a chain without `[airlock]` configured, `deposit_pool_for_chain` (`crates/cryptopay-server/src/config.rs`) falls back to `[active]` (`static_pool`). Always set `[airlock]` xpubs or pools on every enabled chain to guarantee isolation.
2. **Reorg monitor scope:** Hash-agreement reorg checks (`crates/cryptopay-chains/src/reorg.rs`) cover EVM chains and TRON. The background post-confirmation monitor specifically watches up to `50` joined `chain_txs` rows per pass (most recently confirmed invoices of at least `$500` / `50_000` cents, no cursor) for `15` minutes after confirmation; smaller, older, or overflow rows beyond `50` in that window (including multi-transfer partial payments) are not polled by the background loop. TON returns `Ok(true)` immediately because TON masterchain finality is BFT-final.
3. **Host-Lock needs BOTH hostnames:** `CRYPTOPAY_ALLOWED_HOSTS` must include both your public HTTPS checkout host and the internal Docker/service hostname used by your merchant backend, or bridge calls fail with `421 Misdirected Request`.
4. **Admin invoice search cap:** `GET /admin/api/invoices` filters by `status` and `q` (`id`, `deposit_address`, `external_order_id`) and caps output at `200` newest rows (`limit` clamped `1..=200`, default `100`, no cursor/offset pagination).
5. **Mode B current wiring boundary:** Worker #8 advances `Green` pre-screened parent jobs to `signing` in PostgreSQL. Automatic HTTP dispatch from `cryptopay-server` to `cryptopay-signer` is not wired yet, and `release_manual_review_sweep_job` is currently a Rust library helper with no HTTP admin endpoint exposed yet.

## Keeping Docs Accurate

When changing routes, migrations, or security invariants, update the matching guide and verify against the live test suite in [`05-api-and-verification-proofs.md`](05-api-and-verification-proofs.md) before opening a PR. Never paste real keys, seeds, live `.env` files, or production host IPs into documentation.

```bash
# Quick local sanity gates referenced by the guides
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --lib --bins
cargo test -p cryptopay-server --test bridge_contract_v1_golden
gitleaks git --no-banner --exit-code 1 .
```

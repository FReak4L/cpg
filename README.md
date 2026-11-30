# CryptoPay Standalone Zero-CEX Gateway (v5.4)

Self-hosted, non-custodial, zero-CEX cryptocurrency payment gateway built in Rust (`edition = "2024"`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`) and integrated with `Accsell.Api`, `web`, and `Accsell.Bot`.

## Core Properties

- **Zero Spending Keys on VPS:** The live server only reads an offline-signed watch-only `wallets.toml` + `wallets.toml.sig` verified against the Merchant Root Ed25519 public key.
- **Airlock HD Isolation (v5.4):** Untrusted customer deposits land exclusively on isolated `[airlock]` child addresses (`hd_per_invoice` via watch-only `xpub` or `[airlock]` pools), never touching `[active]` Cold Vault addresses until screened clean and swept offline.
- **2-of-N Mainnet Quorum & Zero-CEX Oracles:** Every on-chain deposit is verified bit-for-bit across `>= 2` independent public RPC providers (fail-closed circuit breaker). Pricing uses on-chain Chainlink feeds + TON dual-DEX (`STON.fi` + `DeDust`) TWAP with `$0/month` API-key cost.
- **End-to-End Cryptographic Bridge:** Mutual Ed25519 request signing (`±300s` + fail-closed replay cache), Ed25519 create-response attestation (`create_attest:v1`), `PASETO v4.public` payment receipts, HKDF channel-separated Web/Bot launch capability tokens, and `PayMessage` phishing guards.
- **Low-RAM VPS Profile:** Tokio pinned to `2` workers / `4` blocking threads, Argon2id gated to `Semaphore(1)` (`<= 19 MiB`), `256 KiB` `ArcSwap` threat Bloom filter, and zero external CDN assets in embedded HTML pages.

## End-to-End Payment Flow

```mermaid
flowchart LR
    U["Customer (Web or Telegram Bot)"] -->|"Signed /pay/launch (HKDF+HMAC)"| W["Accsell Web /pay/launch"]
    W -->|"GET /payments/{id}/launch"| API["Accsell.Api (.NET 10)"]
    API <-->|"Ed25519 Bridge + create_attest:v1"| CP["cryptopay-server (Rust)"]
    U -->|"Browser -> HTTPS pay.<domain>/pay/{id}"| CP
    CP <-->|"2-of-N RPC Quorum + On-Chain AML"| BC["7 Mainnets (TRON/TON/BSC/Arb/Base/Poly/ETH)"]
    CP -->|"Ed25519 Webhook + PASETO v4.public Receipt"| API
    API -->|"Redirect /pay/callback?payment=&key="| W
    CP -.->|"Offline verify-sweep-manifest"| OFFLINE["Air-Gapped Keygen & Cold Vault"]
```

## Workspace & Accsell Map

| Component | Path | Responsibility |
| --- | --- | --- |
| Domain Types & FSM | `crates/cryptopay-types` | 7 chains, 15 allowlisted rails, EIP-55/TRON/TON canonical parsers, checked atomic math, 11-state FSM & `AccsellGatewayOutcome` mapping |
| Cryptography | `crates/cryptopay-crypto` | Ed25519 manifest/bridge signing, `NonceReplayCache`, `PASETO v4.public` receipts & admin sessions, `SplitMasterKek` (`XChaCha20-Poly1305`), X25519+AES-256-GCM metadata, `Argon2Gate`, RFC 6238 TOTP + Base32, BIP-32 watch-only HD, `KeyGuard` |
| Chain Verification | `crates/cryptopay-chains` | 2-of-N RPC quorum, fail-closed circuit breakers, EVM/TRON/TON verifiers, tiered finality, reorg monitor, Chainlink + TON Dual-DEX oracles, pre/post-DNS SSRF blocker |
| AML & Anti-Phishing | `crates/cryptopay-risk` | `0..=100` integer risk engine, free on-chain Chainalysis/USDT/USDC/TRON/TON probers, `GoPlus`, optional commercial KYT plugin, 11 permissive threat feeds, `256 KiB` `ThreatBloom`, self-hosted MIT `ALTCHA` PoW, Host-Lock |
| Runtime Server | `crates/cryptopay-server` | Axum HTTP/SSE server, embedded zero-CDN UIs (`/pay/{id}`, `/l/{id}`, `/admin`), Postgres 16/18 repo & outbox, demand-only watcher, `seed-admin` CLI |
| Offline CLI | `crates/cryptopay-offline-keygen` | Air-gapped keygen (`init-root`, `gen-ed25519`), manifest validator/signer (`sign-wallets`, `verify-wallets`), HD sampler (`derive-sample`), sweep verifier (`verify-sweep-manifest`). **Never deployed to VPS.** |
| Accsell Integration | `../backend/Accsell.Api/Payments/` | `CryptoGateway.cs`, `CryptoBridgeSigner.cs`, `CryptoLaunchToken.cs`, `PaymentsEndpoints.cs`, `PaymentFlow.cs` |
| Storefront & Bot | `../web/`, `../bot/Accsell.Bot/` | `/pay/launch`, `/pay/callback`, `security-headers.ts`, `origin.ts`, `PayMessage.cs` |

## Supported Payment Rails (15 Rails / 7 Chains)

Every token contract and `decimals()` value is hardcoded and verified in `crates/cryptopay-types/src/asset.rs` (note: **only BSC tokens use 18 decimals**; TRC-20 USDC is explicitly rejected).

| Chain | Asset | Standard | Decimals | Default | Typical ETA | Official Contract (Tail-6) |
| --- | --- | --- | --- | --- | --- | --- |
| TRON | `USDT` | TRC-20 | 6 | Yes | ~60s | `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` (`gjLj6t`) |
| TON | `USDT` | Jetton | 6 | Yes | ~6s | `EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs` (`Id_sDs`) |
| BSC | `USDT` | BEP-20 | 18 | Yes | ~4s | `0x55d398326f99059ff775485246999027b3197955` (`197955`) |
| Arbitrum | `USDT` | ERC-20 | 6 | Yes | ~3s | `0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9` (`9FCbb9`) |
| Polygon | `USDT` | ERC-20 | 6 | Optional | ~5s | `0xc2132D05D31c914a87C6611C10748AEb04B58e8F` (`B58e8F`) |
| Ethereum | `USDT` | ERC-20 | 6 | Optional | ~150s | `0xdAC17F958D2ee523a2206206994597C13D831ec7` (`831ec7`) |
| Base | `USDC` | ERC-20 | 6 | Yes | ~4s | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (`A02913`) |
| Arbitrum | `USDC` | ERC-20 | 6 | Yes | ~3s | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` (`8e5831`) |
| Polygon | `USDC` | ERC-20 | 6 | Yes | ~5s | `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` (`5c3359`) |
| Ethereum | `USDC` | ERC-20 | 6 | Optional | ~150s | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` (`06eB48`) |
| BSC | `USDC` | BEP-20 | 18 | Optional | ~4s | `0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d` (`cd580d`) |
| TRON | `TRX` | Native | 6 | Yes | ~60s | Native (5 TRX min on fresh sub-wallet) |
| TON | `TON` | Native | 9 | Yes | ~6s | Native (0.5 TON min) |
| BSC | `BNB` | Native | 18 | Yes | ~4s | Native (0.002 BNB min) |
| Ethereum | `ETH` | Native | 18 | Yes | ~150s | Native (0.001 ETH min) |

## Documentation Index

| Guide | Purpose |
| --- | --- |
| [01 — Offline Keygen & Wallets](docs/01-offline-keygen-and-wallets.md) | Air-gapped key generation on Windows/Linux/Android, v2 Airlock `wallets.toml`, signing, and backups |
| [02 — Deploy & Accsell Wiring](docs/02-deploy-and-accsell-wiring.md) | Postgres role, Dockerfile, Traefik rules, complete env matrices for all 4 services, `seed-admin` 2FA bootstrap, smoke checks |
| [03 — Security & Cryptography](docs/03-security-and-cryptography.md) | 6-perspective threat model, exact cryptographic specs & domain separators, AML 0–100 scoring, anti-phishing & bot-swarm caps |
| [04 — Operations, Sweep & Incidents](docs/04-operations-sweep-and-incidents.md) | Airlock-to-Cold-Vault offline-verified sweep playbook, AML quarantine triage, link kill-switch, wallet/key rotation, incident response |
| [05 — API & Verification Proofs](docs/05-api-and-verification-proofs.md) | Complete HTTP API reference, FSM-to-Accsell mapping, Postgres schema invariants, and reproducible test/benchmark proofs |
| [Accsell Dokploy Runbook](../docs/runbooks/crypto-gateway-deploy.md) | Concise production Dokploy deployment runbook matching `docs/runbooks/backend-deploy.md` |

## Quickstart (Local Smoke Verification)

```bash
cd crypto-gateway

# 1. Build binaries
cargo build --bin cryptopay-offline-keygen --bin cryptopay-server

# 2. Generate offline Root/Metadata + Bridge + Server keys (keep offline/ off any VPS!)
./target/debug/cryptopay-offline-keygen init-root --out-dir ./tmp-offline
./target/debug/cryptopay-offline-keygen gen-ed25519 --label bridge
./target/debug/cryptopay-offline-keygen gen-ed25519 --label server

# 3. Configure wallets.toml from wallets.toml.example, sign & verify
cp wallets.toml.example wallets.toml
# (Update metadata_x25519_pubkey_hex, [active], and [airlock] first)
./target/debug/cryptopay-offline-keygen sign-wallets \
  --root-key ./tmp-offline/root.ed25519.key \
  --input wallets.toml --output wallets.toml.sig

# 4. Seed first Admin 2FA user (reads password via env or stdin, never CLI args)
export DATABASE_URL="postgres://cryptopay_app:<pass>@127.0.0.1:5432/cryptopay"
export CRYPTOPAY_KEK_SHARE_A="$(openssl rand -hex 32)"
export CRYPTOPAY_KEK_SHARE_B="$(openssl rand -hex 32)"
printf '%s\n' '<12..128-char-strong-password>' | ./target/debug/cryptopay-server seed-admin --username admin

# 5. Start server (with all required vars from .env.example exported)
./target/debug/cryptopay-server
```

# 03 — Security Architecture, Threat Model & Cryptographic Specifications

Every security control documented here is backed by source code and verified by automated adversarial tests across Rust, .NET 10, Next.js, and Telegram Bot.

## 1. Six-Perspective Threat Model & Proven Controls

| Perspective | Primary Attack Vectors | Implemented Defense (Source-Backed) |
| --- | --- | --- |
| **1. Third-Party Auditor** | Silent wallet swapping, mutable financial ledger, mid-flight FX slippage, secret leaks in logs/memory | Offline-signed `wallets.toml` verified against pinned `CRYPTOPAY_MERCHANT_ROOT_PUBKEY_HEX`; immutable DB trigger `forbid_immutable_mutation` on `ledger_entries`, `audit_log`, `risk_assessments`; locked `Payment.Quote` verified in `CryptoGateway.VerifySettledReceiptAsync`; `Zeroizing` on all key buffers; `gitleaks` 0 findings |
| **2. External Hacker** | Bridge spoofing, webhook forgery, MITM invoice/redirect substitution, SSRF to internal metadata/DB, Argon2id OOM DoS, timing-oracle admin enumeration | Mutual Ed25519 signing (`±300s`, fail-closed 8,192-entry `NonceReplayCache` + PG `replay_nonces`); Ed25519 `create_attest:v1` before saving `GatewayRedirectUrl`; `PASETO v4.public` receipts; pre- & post-DNS SSRF blocker (`ssrf.rs`); `Argon2Gate` (`Semaphore(1)`, `19 MiB`) + dummy Argon2id on unknown user; `16 KiB` body cap |
| **3. Scammer / Phisher / Triangle Scammer** | Reverse-proxy checkout mirror (`evil.com`), forwarding victim a crypto pay link (Triangle Scam), fake token contract (`USDT` clone), address poisoning, punycode/userinfo Telegram URLs | `host_lock_middleware` (`421 Misdirected Request`); Ed25519 `checkout_sig_hex` binding origin+address+amount; creator-vs-payer keyed IP hash mismatch (`+25` risk); time-bounded channel-separated `CryptoLaunchToken` (HKDF+HMAC); hardcoded official contract allowlist; 3-zone visual checksum + token tail-6; `PayMessage.IsSafePaymentUrl` (HTTPS, no userinfo, no punycode, `Web:BaseUrl` + `/pay/launch` pin) |
| **4. Bug Bounty Hunter** | Path traversal via `sessionId`, cross-channel Web/Bot launch replay, TOTP 30s replay, PASETO receipt-as-admin-cookie confusion, `Referrer`/`Cache-Control` key leak, malicious Argon2 PHC OOM | Strict `CryptoGateway.SessionId` (`inv_[A-Za-z0-9_-]{8,76}`); separate HKDF `info` (`web` vs `bot`); RFC 6238 §5.2 monotonic step anti-replay; separate PASETO `iss` & implicit assertions (`cryptopay-receipt-v1` vs `cryptopay-admin-session-v1`) + `__Host-cp_admin` cookie; `no-referrer` & `no-store` on `/pay/callback` + `no-store` on `/pay/launch`; `Argon2Gate` caps `m_cost <= 19_456`, `t_cost <= 10`, `p_cost <= 4` |
| **5. Flash-Buy / SIM-less Bot Swarm** | Parallel checkout hoarding to drain inventory or exhaust amount slots, payment-link invoice spam, TXID lookup amplification | Accsell `PaymentFlow.cs` caps concurrent pending crypto payments at **`<= 3` per customer** and **`<= 5` per IP** per payment window; single-use scope-bound self-hosted MIT `ALTCHA` PoW on `/v1/links/{id}/start`; GCRA rate limiters (`120/30` public, `20/5` TXID & admin); `NegativeTxidCache`; `TxidSingleflight` coalescing |
| **6. Compromised VPS / Rogue RPC / Tainted Funds** | Spending merchant funds from VPS, dirty/OFAC money poisoning Cold Vault, rogue single RPC faking deposit, CEX batch replay, post-confirmation reorg | Zero spending keys on VPS; `[airlock]` HD child isolation (DB unique index + `CHECK` blocking quarantined sweep); 2-of-N distinct-hostname RPC quorum + fail-closed circuit breaker; `UNIQUE(chain, tx_hash, log_index)` & TON `(lt, msg_hash)`; post-confirmation reorg monitor (`>= $500`, `< 15m`); offline `verify-sweep-manifest` |

## 2. Cryptographic Primitives & Domain Separators

Every protocol boundary uses explicit domain separation and length-prefixed framing to eliminate cross-protocol replay and delimiter-collision attacks.

| Boundary | Algorithm & Framing | Domain Separator / Implicit Assertion | Source Reference |
| --- | --- | --- | --- |
| **Wallet Manifest** | Ed25519 over `SHA256(domain \|\| manifest_bytes)` | `cryptopay-wallets-manifest-v1:\n` | `cryptopay-crypto/src/signing.rs` |
| **Bridge & Webhook HTTP** | Ed25519 over `SHA256(domain \|\| len64(method) \|\| len64(path) \|\| ts_be64 \|\| len64(nonce) \|\| SHA256(body))` | `cryptopay-bridge-http-v1:\n` (`±300s`, fail-closed cache `8,192`) | `cryptopay-crypto/src/signing.rs` & `CryptoBridgeSigner.cs` |
| **Create-Response Attestation** | Ed25519 over `SHA256(domain \|\| len32(orderId) \|\| len32(invId) \|\| len32(checkoutUrl) \|\| len32(cents) \|\| len32(rootPubHex))` | `cryptopay:create_attest:v1` | `cryptopay-server/src/risk_gate.rs` & `CryptoBridgeSigner.cs` |
| **Checkout UI Envelope** | Ed25519 over `SHA256(domain \|\| len32(invId) \|\| len32(origin) \|\| len32(addr) \|\| len32(chain) \|\| len32(asset) \|\| len32(atomic))` | `cryptopay:checkout:v1` | `cryptopay-server/src/risk_gate.rs` |
| **Clean-Sweep Manifest** | Ed25519 over `SHA256(domain \|\| len64(payload) \|\| payload_json)` | `cryptopay:sweep_manifest:v1` | `cryptopay-server/src/risk_gate.rs` & `cryptopay-offline-keygen/src/main.rs` |
| **Payment Receipt** | `PASETO v4.public` (Ed25519), `iss="cryptopay-gateway"`, non-expiring | Implicit assertion: `cryptopay-receipt-v1` | `cryptopay-crypto/src/receipt.rs` & `CryptoBridgeSigner.cs` |
| **Admin Session Cookie** | `PASETO v4.public` (Ed25519), `iss="cryptopay-admin"`, TTL `3600s`, `__Host-cp_admin` (`HttpOnly; Secure; SameSite=Strict`) | Implicit assertion: `cryptopay-admin-session-v1` | `cryptopay-crypto/src/receipt.rs` & `routes.rs` |
| **Web / Bot Launch Token** | `HKDF-SHA256` (IKM=`BridgePrivateKeyHex`) -> `HMAC-SHA256` over `{payId}:{method}:{rials}:{custId}:{ch}:{exp}` | Salt: `accsell-payment-launch-salt-v1`, Info: `accsell:launch:web:v1` vs `accsell:launch:bot:v1` | `backend/Accsell.Api/Payments/CryptoLaunchToken.cs` |
| **Customer E2E Metadata** | Ephemeral `X25519` ECDH + `HKDF-SHA256(eph \|\| merchant_pub \|\| inv_id)` + `AES-256-GCM` | Salt: `cryptopay-e2e-meta-v1` | `cryptopay-crypto/src/aead.rs` |
| **DB Record Encryption** | `SplitMasterKek` (`HKDF-SHA256(len(A)\|\|A\|\|B)`) -> per-record DEK -> `XChaCha20-Poly1305` (192-bit nonce) | Salt: `cryptopay-split-kek-v1`, Info: `master-kek-256`, DEK salt: `cryptopay-record-dek-v1`, TOTP AAD: `admin_totp:{user}` | `cryptopay-crypto/src/aead.rs` |
| **Admin Password & 2FA** | `Argon2id` (`19 MiB`, `t=2`, `p=1`, `Semaphore(1)`) + RFC 6238 SHA-1 TOTP (`6` digits, `30s`, `±1` skew, monotonic step) | Issuer: `CryptoPay` | `cryptopay-crypto/src/auth.rs` |
| **ALTCHA PoW** | `HMAC-SHA256` over `altcha:v1:{salt}\|{challenge}` + `SHA256(salt \|\| number) == challenge` | `altcha:v1:`, default `maxnumber = 25_000`, TTL `<= 300s`, scope-bound + `replay_nonces` | `cryptopay-risk/src/altcha.rs` |
| **Client IP Privacy Hash** | `SHA256("cryptopay:ip_hash:v1:" \|\| server_pubkey \|\| ":" \|\| normalized_ip)` | `cryptopay:ip_hash:v1:` (zero raw PII stored in Postgres) | `cryptopay-server/src/risk_gate.rs` |

### Channel Isolation Between Website and Telegram Bot

- **Website (`ch=web`) & Telegram Bot (`ch=bot`)** derive cryptographically independent 256-bit HMAC subkeys via `HKDF-SHA256` (`CryptoLaunchToken.cs`). A `bot` launch link cannot be replayed as `web` or vice versa, and expired launch URLs fail closed with `409 payment_not_pending`.
- **Accsell Web (`security-headers.ts`, `pay/launch/page.tsx`):**
  - `/pay/launch`: `Cache-Control: no-store`, `safePaymentDestination` rejects `javascript:`, `data:`, userinfo, and non-HTTPS URLs; renders `<a rel="noopener" referrerPolicy="origin">`.
  - `/pay/callback`: `Referrer-Policy: no-referrer`, `Cache-Control: no-store` so `ReadKey` never leaks via `Referer` or caches.
- **Accsell Telegram Bot (`PayMessage.cs`):** Refuses to send any pay button whose URL fails `PayMessage.IsSafePaymentUrl` (HTTPS-only, zero `UserInfo`, ASCII-only / zero `xn--` punycode homographs, pinned to `Web:BaseUrl` host+port + exact path `/pay/launch`).

## 3. Clean-Funds Airlock HD & 0–100 AML Risk Engine

### Deterministic Integer Risk Scoring (`crates/cryptopay-risk/src/scoring.rs`)

Zero floating-point math is permitted (`#![deny(clippy::float_arithmetic)]`). Score is saturated to `0..=100`:

| Band | Score Range | Action |
| --- | --- | --- |
| **Green** | `0..=29` | Auto-settle -> `confirmed`/`overpaid`, emit webhook, mark Airlock `clean_ready_to_sweep` |
| **Yellow** | `30..=59` | Step-up monitoring / stricter review flags (still settles unless escalated) |
| **Orange** | `60..=79` | **Quarantine Hold** (`quarantined_aml_hold` -> Accsell `Unresolved`), emit `invoice.quarantined_aml`, credit `aml_quarantine_escrow` (NEVER `merchant_cold_treasury`), DO NOT auto-deliver |
| **Red** | `80..=100` | **Hard Reject / Permanent Airlock Burn**: `403 AmlQuarantined` on `/prescreen`, or permanent `quarantined_burned` on deposit |

| Signal | Points | Notes |
| --- | --- | --- |
| OFAC / Chainalysis Sanctions Oracle hit | **+100 (Hard Veto -> Red)** | Cannot be attenuated by `cex_allowlist` |
| Stablecoin Issuer Blacklist (USDT / USDC / TRON / TON) | **+100 (Hard Veto -> Red)** | Cannot be attenuated by `cex_allowlist` |
| `TONAPI v2` `is_scam` flag | **+100 (Hard Veto -> Red)** | Cannot be attenuated by `cex_allowlist` |
| Local scam/drainer/hack darklist (`threat_addresses`) | `+80` | Fast-path via `256 KiB` `ThreatBloom` + PG confirmation |
| `GoPlus` severe flags (sanctioned/mixer/stealing/cybercrime) | `+80` | Free API, graceful degrade on timeout/429 |
| Commercial KYT score `>= 70` (if enabled) | `+80` | Disabled (`$0/month`) by default |
| Fresh wallet (`nonce <= 3`) on `>= $150` order | `+45` | **Suppressed** when `verified_cex_sender == true` (protects Binance/OKX/Nobitex users) |
| All live on-chain screening RPCs failed (fail-safe) | `+40` | Prevents silent fail-open `Green/0` during RPC outages |
| `GoPlus` medium flags / Commercial KYT `30..=69` | `+35` | — |
| Malicious IP (`IPsum L3` / `Spamhaus DROP`) / Overpay `> 120%` | `+30` each | — |
| Creator-vs-Payer IP mismatch (Triangle Scam) / `>= 3` abandoned invoices | `+25` each | — |
| Tor exit / proxy IP / `>= 3` failed TXID probes | `+20` each | — |
| First-time order `>= $200` | `+15` | — |

### Live Zero-Key On-Chain Probers & 11 Permissive Threat Feeds

- **On-Chain Contracts (`cryptopay-risk/src/onchain.rs`):**
  - Chainalysis Sanctions Oracle: `0x40C57923924B5c5c5455c48D93317139ADDaC8fb` (`isSanctioned(address)` `0xdf592f7d`; Base cross-queries Ethereum/Arbitrum/Polygon/BSC).
  - Tether ETH USDT `isBlackListed(address)` (`0xe47d6060`), Circle ETH + native L2 USDC `isBlacklisted(address)` (`0xfe575a87`), TRON USDT `getBlackListStatus(address)`, TON USDT `JettonWallet::get_status` + `TONAPI v2` `is_scam`.
- **11 Built-In Permissive Feeds (`cryptopay-risk/src/feeds.rs`, synced every 6h with `5 MiB` streaming cap & `15s` timeout):**
  - 6x `0xB10C` OFAC lists (ETH, TRX, USDT, USDC, BSC, ARB — `MIT`), `MyEtherWallet` darklist (`MIT`), `OpenPhish` community feed, `IPsum` level 3 (`Unlicense`), `Spamhaus DROP`, `Tor` bulk exit list.
  - Zero `GPL-3.0`, `DBAD`, or `CC-BY-NC` feeds.

## 4. On-Chain Quorum & Tiered Finality Policy

Every chain enforces **2-of-N distinct-hostname RPC quorum** (`cryptopay-chains/src/quorum.rs`). Whenever `< 2` independent providers remain healthy on a chain, the per-chain circuit breaker opens (hiding that rail for new checkouts while existing invoices retain retry capability).

| Chain | Retail (`< $500`) | High-Value (`$500 – $4,999`) | Whale (`>= $5,000`) |
| --- | --- | --- | --- |
| **BSC** | `finalized` tag (~1–3s) | `finalized` tag | `finalized` tag |
| **Polygon** | `finalized` tag (~4–5s; never uses unsupported `safe`) | `finalized` tag | `finalized` tag |
| **Base** | 2 soft blocks (2-of-N quorum) | `safe` tag (~43s) | `safe` tag |
| **Arbitrum** | 8 soft blocks (2-of-N quorum) | `safe` tag (~8.6m) | `safe` tag |
| **Ethereum** | 12 confirmations | `safe` tag (~7.4m) | `finalized` tag (~13.8m) |
| **TRON** | `/walletsolidity/*` (~19 blocks / ~57s) | `/walletsolidity/*` | `/walletsolidity/*` |
| **TON** | Masterchain finality (~5s) | Masterchain finality | Masterchain finality |

High-value settled invoices (`>= $500`) are additionally watched for **15 minutes** post-confirmation by `watcher::run_reorg_monitor_once` (`reorged_hold` if a deep reorg invalidates the block).

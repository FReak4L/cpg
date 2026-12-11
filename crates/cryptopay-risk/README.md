[← Back to workspace README](../../README.md)

# `cryptopay-risk`

Ultra-low-RAM Clean-Funds AML/KYT risk engine for `cryptopay-gateway`. Combines a pure integer `0..=100` scoring engine, free live on-chain sanctions/freeze probers, `GoPlus` checks, optional commercial KYT (`AMLBot`/`MistTrack`), 11 strictly permissive threat feeds packed into a `256 KiB` lock-free Bloom filter, self-hosted MIT `ALTCHA` PoW, and Host-Lock anti-phishing validation. Inherits `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]`.

## Module map

| Module | Key exports | What it does |
| :--- | :--- | :--- |
| `scoring` | `evaluate_risk`, `RiskBand`, `RiskVerdict`, `OnChainRiskSignals`, `BehavioralRiskSignals` | Deterministic `0..=100` integer risk engine with unconditional hard vetoes and CEX false-positive shield |
| `onchain` | `screen_sender_onchain`, `OnChainScreenResult`, `CHAINALYSIS_SANCTIONS_ORACLE`, `ETH_USDT_CONTRACT`, `ETH_USDC_CONTRACT`, `TRON_USDT_CONTRACT`, `TON_USDT_MASTER` | Zero-API-key live on-chain sanctions, USDT/USDC freeze, TRON blacklist, TON `is_scam` + Jetton `get_status`, and nonce probes |
| `goplus` | `query_goplus_address_security`, `parse_goplus_response`, `GoPlusFlags`, `GOPLUS_DEFAULT_BASE_URL` | Free `GoPlus` EVM/TRON address security (`2.5s` timeout, `128 KiB` cap, soft-error `code != 1` detection) |
| `kyt_plugin` | `query_commercial_kyt`, `should_invoke_commercial_kyt`, `KytProviderKind`, `KytScreeningPolicy`, `KytCredentials` | Optional operator-configured `AMLBot`/`MistTrack` plugin (off by default, `>= $100` floor, `Zeroizing` key) |
| `bloom` | `ThreatBloom`, `BLOOM_BYTES`, `normalize_addr`, `normalize_ip` | Fixed `256 KiB` (`2,097,152`-bit, 5-probe) filter for `ArcSwap<ThreatBloom>` with `mark_overflowed()` PG fallback flag |
| `feeds` | `DEFAULT_PERMISSIVE_FEEDS`, `parse_feed_bytes`, `fetch_bounded_bytes_with_etag`, `build_bloom_from_records`, `MAX_FEED_BYTES` | 11 permissive threat feeds (`5 MiB` streaming cap, `15s` timeout, ETag 304 support, 3xx redirect rejection) |
| `altcha` | `issue_altcha_challenge_scoped`, `verify_altcha_solution_scoped`, `solve_altcha_challenge`, `DEFAULT_ALTCHA_MAX_NUMBER` | Self-hosted MIT `ALTCHA` SHA-256 PoW (`25,000` default bound, HMAC-first check, scope binding, `<= 128B` salt) |
| `sanitize` | `validate_allowed_host`, `validate_safe_return_url`, `extract_ascii_domain`, `sanitize_merchant_text` | Host-Lock allowlist, Unicode BiDi/control stripping, punycode/homograph and `@` userinfo phishing blocker |

## Risk scoring pipeline (`0..=100`)

`evaluate_risk` uses checked integer weights only. Hard vetoes (`sanctioned`, `stablecoin_frozen`, `ton_scam_flag`) always lock `score = 100` (`Red`) even when `verified_cex_sender = true`. If required live on-chain probes fail (`onchain_screening_degraded`), it adds `+65` (`Orange`) so RPC outages fail closed into quarantine instead of silently clearing into the Cold Vault.

```mermaid
flowchart TD
    In["OnChainRiskSignals + BehavioralRiskSignals"] --> HV{"Hard Veto? (sanctioned / frozen / ton_scam)"}
    HV -->|"Yes"| RedV["score = 100, hard_veto = true -> Red"]
    HV -->|"No"| Sum["Sum integer weights (darklist +80, GoPlus +80/+35, KYT +80/+35, degraded +65, bridge +45 if !CEX, behavioral +15..+30)"]
    Sum --> Cap["Cap score at 100"]
    Cap --> B0["0..=29 -> Green (Auto-settle + CleanReadyToSweep)"]
    Cap --> B1["30..=59 -> Yellow (Step-up; NEVER auto-sweep)"]
    Cap --> B2["60..=79 -> Orange (QuarantinedAmlHold + admin alert)"]
    Cap --> B3["80..=100 -> Red (Hard reject / Airlock burn)"]
```

| Band | Score | `requires_quarantine()` | `is_clean_for_sweep()` | Operational action |
| :--- | :--- | :--- | :--- | :--- |
| `Green` | `0..=29` | `false` | `true` | Auto-settle, deliver order, mark Airlock `CleanReadyToSweep` |
| `Yellow` | `30..=59` | `false` | `false` | Exact payment settles as `confirmed` (`invoice.confirmed`) while Airlock stays `pending_screening`; exception: a Yellow delta settling an underpaid parent marks the parent `clean_ready_to_sweep` with the Yellow score (offline `verify-sweep-manifest` still rejects `risk_score >= 30`) |
| `Orange` | `60..=79` | `true` | `false` | Hold in `QuarantinedAmlHold`, set `airlock_status = 'quarantined_burned'` on post-payment verdict, alert admin, block auto-delivery |
| `Red` | `80..=100` | `true` | `false` | Hard reject pre-screen or permanently burn Airlock child |

### Integer signal weights

| Signal group | Exact weights in `evaluate_risk` |
| :--- | :--- |
| Unconditional hard veto | `sanctioned`, `stablecoin_frozen`, `ton_scam_flag` -> `+100` (`hard_veto = true`, immune to CEX allowlist) |
| High-confidence on-chain / KYT | `local_threat_hit` (`+80`), `goplus_severe_flags > 0` (`+80`), `goplus_medium_flags > 0` (`+35`), `commercial_kyt_score >= 70` (`+80`) or `>= 30` (`+35`) |
| Fail-closed outage guard | `onchain_screening_degraded` (`+65`, lands directly in `Orange` quarantine) |
| CEX-attenuated heuristic | `fresh_bridge_funded_high_value` (`+45`, suppressed when `verified_cex_sender = true`) |
| Behavioral & anti-triangle-scam | `ip_malicious_list` (`+30`), `overpay_gt_120_pct` (`+30`), `creator_payer_ip_mismatch` (`+25`), `rapid_abandoned_invoices >= 3` (`+25`), `ip_tor_or_proxy` (`+20`), `failed_txid_probes >= 3` (`+20`), `first_order_high_value` (`+15`) |

## Free on-chain probers, `GoPlus` & optional KYT

| Chain family | Zero-API-key live checks (`screen_sender_onchain`) | Fail-safe rule |
| :--- | :--- | :--- |
| EVM (`ethereum`, `arbitrum`, `base`, `bsc`, `polygon`) | Chainalysis Sanctions Oracle (`0x40C5...C8fb`, falls back `[Ethereum, Arbitrum, Polygon, Bsc]` for Base), ETH L1 USDT `isBlackListed` (`0xe47d6060`), ETH L1 USDC `isBlacklisted` (`0xfe575a87`, covers BSC too), native-chain USDC `isBlacklisted`, and `eth_getTransactionCount` | Queries up to 2 RPCs in parallel; any `true` flags sanctioned/frozen; outage sets `required_checks_degraded` |
| TRON (`tron`) | Official `TR7NHq...` USDT `getBlackListStatus(address)` across up to 2 independent TRON RPCs | Any `true` flags frozen; outage sets `required_checks_degraded` |
| TON (`ton`) | `TONAPI v2` `/accounts/{addr}` (`is_scam`) + `Toncenter v3` USDT `JettonWallet::get_status` (checked for both `USDT` and native `TON`) | Multi-provider failover; outage sets `required_checks_degraded` |

- **`GoPlus` (`goplus`):** queries `/api/v1/address_security/{addr}` on EVM and TRON (skips TON cleanly) with `2.5s` timeout and `128 KiB` cap, evaluating 8 severe and 6 medium threat flags.
- **Optional commercial KYT (`kyt_plugin`):** disabled by default (`$0/month`). `should_invoke_commercial_kyt` enforces `min_usd_cents` (default `$100`) and `skip_verified_cex: true`. Enforces HTTPS-only pre-DNS validation, `4s` timeout, `128 KiB` cap, and `Zeroizing` bearer keys.

## 11 permissive feeds, `256 KiB` `ThreatBloom`, `ALTCHA` & Host-Lock

| Feed group (`DEFAULT_PERMISSIVE_FEEDS`, 11 total) | Feed names | License tag |
| :--- | :--- | :--- |
| OFAC addresses (6 feeds) | `ofac_eth_0xb10c`, `ofac_trx_0xb10c`, `ofac_usdt_0xb10c`, `ofac_usdc_0xb10c`, `ofac_bsc_0xb10c`, `ofac_arb_0xb10c` | `MIT` |
| Scam / phishing (2 feeds) | `mew_darklist`, `openphish_community` | `MIT` / `Free-Community` |
| Bad IP / Tor exit (3 feeds) | `ipsum_level3`, `spamhaus_drop`, `tor_bulk_exit` | `Unlicense` / `Public-Free` / `Official-Free` |

- **`256 KiB` `ThreatBloom` (`bloom`):** `2,097,152` bits, 5 double-hash probes (`< 0.002%` FP at 50k items, zero false negatives). Canonicalizes EVM lowercase, TRON Base58, TON raw `<wc>:<64-hex>`, and IPv4-mapped IPv6 before hashing. When feed rows exceed the PG load cap, `mark_overflowed()` forces direct indexed PostgreSQL lookups so there are never silent false negatives.
- **MIT `ALTCHA` PoW (`altcha`):** stateless SHA-256 PoW (`DEFAULT_ALTCHA_MAX_NUMBER = 25_000`, `MAX_ALTCHA_TTL_SECS = 300`). `verify_altcha_solution_scoped` validates HMAC-SHA256 over `("altcha:v1:" || salt || "|" || challenge)` BEFORE parsing expiry/scope or running SHA-256 (defeats giant-salt CPU DoS and cross-link replay).
- **Host-Lock & anti-phishing (`sanitize`):** `validate_allowed_host` rejects non-ASCII, `xn--` punycode, multi-colon smuggling, and unallowed hosts; `validate_safe_return_url` requires `https://` and blocks `@` userinfo spoofing; `sanitize_merchant_text` blocks invisible Unicode BiDi overrides and ASCII control chars.

## Quick usage

```rust
use cryptopay_risk::{
    BehavioralRiskSignals, OnChainRiskSignals, ThreatBloom, evaluate_risk,
};

let mut bloom = ThreatBloom::new();
bloom.insert_address("evm", "0x098B716B8Aaf21512996dC57EB0615e2383E2f96");

let verdict = evaluate_risk(
    &OnChainRiskSignals { sanctioned: true, ..Default::default() },
    &BehavioralRiskSignals::default(),
);
assert_eq!(verdict.score, 100);
assert!(verdict.band.requires_quarantine());
assert!(!verdict.band.is_clean_for_sweep());
```

## Verify locally

```bash
cargo test -p cryptopay-risk
cargo test -p cryptopay-risk --test adversarial_v54_audit
cargo clippy -p cryptopay-risk --all-targets -- -D warnings
```

*(Optional live mainnet/feed smoke test: `cargo test -p cryptopay-risk --test live_risk_proof -- --ignored --nocapture`.)*

[← Back to workspace README](../../README.md)

# `cryptopay-chains`

Zero-CEX decentralized price oracles, pre/post-DNS SSRF protection, 2-of-N independent RPC quorum verifiers, live fee/congestion ranking, and post-confirmation reorg checks across EVM, TRON, and TON. Inherits `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` (100% checked integer math).

## Module map

| Module | Key exports | Responsibility |
| :--- | :--- | :--- |
| `quorum` | `run_quorum_2_of_n`, `ChainRpcPool`, `ProviderEndpoint`, `ChainCircuitBreaker`, `default_mainnet_pools` | Parallel 2-of-N RPC consensus across distinct hostnames + fail-closed circuit breakers |
| `evm` | `fetch_and_verify_evm_tx`, `verify_evm_receipt`, `decode_erc20_transfer_log`, `probe_wrong_evm_network_hint`, `build_eip681_uri` | ERC-20 `Transfer` + native ETH/BNB verification, tiered finality, `removed` log rejection |
| `tron` | `fetch_and_verify_tron_tx`, `verify_tron_trc20_tx`, `verify_tron_trx_tx`, `validate_tron_tx_hash` | `/walletsolidity/*` finalized TRC-20 USDT + native TRX checks (`SUCCESS` required; rejects `OUT_OF_ENERGY`/`REVERT`) |
| `ton` | `fetch_and_verify_ton_jetton_tx`, `fetch_and_verify_ton_native_tx`, `canonicalize_ton_hash`, `JETTON_TRANSFER_NOTIFICATION_OPCODE` | 2-of-2 Toncenter v3 (Base64) + TONAPI v2 (hex) verification; TEP-74 `0x7362d09c` opcode guard |
| `oracle` | `OracleStore`, `CHAINLINK_FEEDS`, `FALLBACK_STABLECOIN_FEEDS`, `TonDualDexTwap`, `fetch_chainlink_price_usd_micros`, `fetch_ton_dual_dex_price_usd_micros` | Lock-free `ArcSwap<OracleSnapshot>`, Chainlink 4-check rule, TON Dual-DEX (`STON.fi` + `DeDust`) median TWAP |
| `fees` | `FeeStore`, `ChainFeeSample`, `CongestionLevel`, `poll_chain_fee_sample`, `estimate_rail_fee` | Live on-chain gas/energy polling (`eth_gasPrice`, `/wallet/getchainparameters`) in `ArcSwap<FeeSnapshot>` |
| `quote` | `CheckoutQuote`, `RankedRail`, `build_checkout_quote`, `build_checkout_quote_micro`, `rank_healthy_rails_with_fees` | Lossless quotes, `$0.95..$1.05` stablecoin peg gate, live fee/congestion rail ranker |
| `reorg` | `verify_block_still_canonical`, `normalize_block_hash` | 2-of-N block-hash agreement monitor for EVM + TRON (immediate `Ok(true)` on BFT-final TON) |
| `ssrf` | `validate_public_url`, `SsrfSafeDnsResolver`, `build_safe_http_client`, `is_forbidden_ip`, `read_bounded_json`, `MAX_RPC_RESPONSE_BYTES` | Pre-DNS + post-DNS SSRF blocker, zero redirects, `512 KiB` streaming JSON cap |

## 2-of-N independent RPC quorum

`ChainRpcPool::new` requires `>= 2` distinct hostnames in the pool overall, while `run_quorum_2_of_n` fans out via `JoinSet` and counts matching responses by **provider name** (not hostname), early-exiting the moment 2 providers return bit-for-bit `Eq` values. Operators must ensure every configured provider entry points to an independent host/operator (never register two differently named entries pointing at the same host alongside a third host).

```mermaid
flowchart LR
    Req["Verification Query"] --> Pool["ChainRpcPool (distinct hostnames >= 2)"]
    Pool --> P1["RPC Operator 1"]
    Pool --> P2["RPC Operator 2"]
    Pool --> PN["RPC Operator N"]
    P1 --> Agg["run_quorum_2_of_n (Eq buckets)"]
    P2 --> Agg
    PN --> Agg
    Agg -->|">= 2 identical Ok(val)"| Ok["Ok(QuorumResult) + abort slow tails"]
    Agg -->|">= 2 conflicting Ok vals"| Dis["Err(QuorumDisagreement)"]
    Agg -->|"< 2 agreed"| Fail["Err(QuorumNotReached / consensus Err)"]
```

## Chain verifiers & reorg behavior

| Chain family | Deposit verifier | Finality & safety checks | Reorg check (`verify_block_still_canonical`) |
| :--- | :--- | :--- | :--- |
| EVM (`ethereum`, `arbitrum`, `base`, `bsc`, `polygon`) | `fetch_and_verify_evm_tx` (`evm`) | `eth_getTransactionReceipt` + `ERC20_TRANSFER_TOPIC0`, rejects `removed: true` logs, tiered `FinalityPolicy` (Polygon avoids unsupported `safe` tag), wrong-network hint prober | 2-of-N `eth_getBlockByNumber` canonical 64-hex hash check |
| TRON (`tron`) | `fetch_and_verify_tron_tx` (`tron`) | Finalized `/walletsolidity/*` (~19 blocks), requires `contract_ret == "SUCCESS"`, rejects `OUT_OF_ENERGY`/`REVERT` and fake contracts | 2-of-N `/walletsolidity/getblockbynum` `blockID` check (HTTP 200 error JSON treated as transport error, never false reorg) |
| TON (`ton`) | `fetch_and_verify_ton_jetton_tx`, `fetch_and_verify_ton_native_tx` (`ton`) | `canonicalize_ton_hash` unifies Toncenter v3 Base64 + TONAPI hex; requires `TonExecutionState::ConfirmedFinalized` and opcode `0x7362d09c` on USDT Jettons | Masterchain-finalized TON is BFT-final: returns `Ok(true)` immediately without a hash check |

## Decentralized oracles & depeg circuit breakers

| Source | Assets & chains | Hard safety bounds |
| :--- | :--- | :--- |
| `CHAINLINK_FEEDS` | `ETH`, `USDT`, `USDC` (Ethereum); `BNB`, `TRX` (BSC) | 4-check rule: `answer > 0`, fresh `updated_at` (`<= now + 300s`), `answered_in_round >= round_id`, and price inside `[min_usd_micros, max_usd_micros]` |
| `FALLBACK_STABLECOIN_FEEDS` | `USDT`, `USDC` (BSC + Arbitrum) | Automatic failover if Ethereum RPCs degrade; enforces strict `$0.95..$1.05` (`950_000..=1_050_000` micros) depeg eviction |
| `TonDualDexTwap` | `TON/USDT` via `STON.fi` (`Toncenter v3`) + `DeDust` (`TONAPI v2`) | Rejects cross-DEX spread `> 150 bps` (`1.50%`) or USDT reserves `< $10,000`; 5-sample median resists 1-2 block flash spikes |

- **Fail-closed circuit breakers (`ChainCircuitBreaker`):** tracks consecutive failures and cooldown per provider. `ensure_quorum_available` returns `Err(ChainError::CircuitOpen)` whenever `< 2` independent providers remain healthy, hiding degraded chains from new checkouts while letting open invoices retry.
- **Live fee & congestion ranker (`fees` + `quote`):** `rank_healthy_rails_with_fees` drops chains with `< 2` healthy RPCs or stale quotes, then ranks rails by checked-integer cost score: network fee USD micros (`$0.01 = 10 pts`), effective ETA (`2 pts/s`), `CongestionLevel` penalty (`Low = 0`, `Medium = 150`, `High = 1,000`), best RPC latency (`1 pt/10ms`), and `+35` TON memo tie-breaker.
- **Pre/post-DNS SSRF blocker (`ssrf`):**
  - `validate_public_url`: allows only `https://` or `wss://`, blocks embedded `user:pass@`, raw private/loopback/link-local/CGNAT/metadata IP literals, and `.local`/`.internal`/`.localhost`/`.home.arpa` hosts.
  - `SsrfSafeDnsResolver`: validates every resolved IP post-DNS (including IPv4-mapped IPv6 like `::ffff:169.254.169.254`) to defeat DNS rebinding.
  - `build_safe_http_client`: enforces `Policy::none()` (blocks 302-to-metadata redirects), `https_only(true)`, `no_proxy()`, and `read_bounded_json` caps streaming responses at `MAX_RPC_RESPONSE_BYTES = 512 KiB`.

## Quick usage

```rust
use std::time::Duration;
use cryptopay_chains::{
    build_safe_http_client, default_mainnet_pools, verify_block_still_canonical,
};
use cryptopay_types::Chain;

let client = build_safe_http_client(Duration::from_secs(10))?;
let pools = default_mainnet_pools();
let eth_pool = &pools[&Chain::Ethereum];

// 2-of-N hash check on EVM/TRON; immediate Ok(true) on BFT-final TON.
let still_canonical = verify_block_still_canonical(
    &client, &eth_pool.providers, Chain::Ethereum, block_num, &expected_hash,
).await?;
```

## Test suites & local verification

| Test target | What it proves |
| :--- | :--- |
| `adversarial_12_vectors` | 12 exploit/chaos vectors: fake token contracts, reverted txs, rogue RPC quorum split, depegged/stale oracles, TON fake text comments, SSRF/DNS bypasses |
| `phase1_phase2_integration_e2e` | End-to-end standalone gateway flow + Accsell `GatewayOutcome` / Ed25519 bridge contract against local mock HTTP RPCs |
| `ton_native_and_reorg` | 2-of-2 TON native quorum (Toncenter v3 + TONAPI v2) + EVM/TRON block-hash reorg verifier and TON BFT short-circuit |
| `live_mainnet_proof` *(ignored)* | Live mainnet smoke proof against real Chainlink feeds, STON.fi + DeDust, TRON Solidity, and TON Jettons |

```bash
cargo test -p cryptopay-chains
cargo test -p cryptopay-chains --test adversarial_12_vectors
cargo test -p cryptopay-chains --test phase1_phase2_integration_e2e
cargo test -p cryptopay-chains --test ton_native_and_reorg
cargo clippy -p cryptopay-chains --all-targets -- -D warnings
```

*(Run live mainnet proof explicitly: `cargo test -p cryptopay-chains --test live_mainnet_proof -- --ignored --nocapture`.)*

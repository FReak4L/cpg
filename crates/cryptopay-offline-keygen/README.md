[← Workspace README](../../README.md)

# `cryptopay-offline-keygen`

Air-gapped Merchant CLI for root key generation, watch-only `wallets.toml` signing, and offline Mode A clean-sweep verification. Runs strictly on your offline machine and is **never deployed to the live VPS** or built into the `cryptopay-server` Docker image (enforced in `Dockerfile` and CI).

## Air-Gapped Ceremony Flow

```mermaid
flowchart LR
    INIT["1. init-root (Offline)"] -->|"root.ed25519.key + metadata.x25519.key (chmod 600)"| EDIT["2. Author wallets.toml (Watch-Only)"]
    EDIT --> SIGN["3. sign-wallets (Validate + Ed25519 Sign)"]
    SIGN -->|"Transfer ONLY wallets.toml + .sig + pubkeys"| VPS["4. Live cryptopay-server (Watch-Only)"]
    VPS -.->|"Export GET /admin/api/sweep-manifest"| VER["5. verify-sweep-manifest (Offline 4-Check Gate)"]
    VER -->|"All checks pass"| SWEEP["6. Sign & Broadcast from Cold Vault"]
```

## Custody Boundary: Offline vs VPS

| Artifact | Where It Lives | Why |
| --- | --- | --- |
| `root.ed25519.key` (`0600`) | **Strictly Offline** | Root of trust for signing `wallets.toml`; never leaves the air-gapped machine |
| `metadata.x25519.key` (`0600`) | **Strictly Offline** | Decrypts E2E customer invoice metadata offline |
| Cold Vault & Airlock seeds / hardware wallet | **Strictly Offline** | Signs Mode A clean sweeps after `verify-sweep-manifest` passes |
| `wallets.toml` + `wallets.toml.sig` + pubkeys | **Live VPS (Read-Only)** | Watch-only addresses/xpubs verified at `cryptopay-server` boot |

## Subcommands & Exact Flags

| Subcommand | Flags | What It Does |
| --- | --- | --- |
| `init-root` | `--out-dir <DIR>` | Generates offline `root.ed25519.key` + `metadata.x25519.key` (`0600` on Unix) and prints both public keys |
| `gen-ed25519` | `[--label <NAME>]` (default `bridge`) | Generates a fresh Ed25519 seed + verifying pubkey hex for bridge or server identities |
| `sign-wallets` | `--root-key <FILE> --input <TOML> --output <SIG>` | Validates `wallets.toml` (v1/v2) and writes 128-hex Ed25519 `wallets.toml.sig` |
| `verify-wallets` | `--root-pubkey-hex <64-HEX> --input <TOML> --sig <SIG>` | Re-runs full manifest validation and verifies `wallets.toml.sig` against the root pubkey |
| `derive-sample` | `--xpub <XPUB> [--count <N>]` (default `3`) | Derives watch-only sample EVM (EIP-55) and TRON (Base58) addresses `0..count` from an xpub |
| `verify-sweep-manifest` | `--server-pubkey-hex <64-HEX> --manifest <JSON> [--airlock-evm-xpub <XPUB>] [--airlock-tron-xpub <XPUB>] [--expected-merchant-id <ID>] [--max-age-secs <SECS>]` (default `86400`, `0` disables freshness) | Verifies an exported `/admin/api/sweep-manifest` JSON before touching any cold keys |

## Manifest Guardrails (`sign-wallets` / `verify-wallets`)

Before signing, `validate_manifest_text` hard-rejects:
- Secret material (`xprv`, private keys, mnemonics) via `reject_secret_material`.
- Zero or low-order `metadata_x25519_pubkey_hex` Curve25519 points.
- Burn or zero EVM/TRON/TON addresses, invalid checksums, or official USDT/USDC token contracts pasted as deposit wallets.
- Any overlap between `[airlock]` and `[active]` static address lists, or between their xpub strings (compared separately; does not auto-derive children of `[active]` or `[airlock]` xpubs against the other side's static addresses/xpubs, so verify overlap in both directions independently before signing).

## 4-Check Offline Sweep Verification (`verify-sweep-manifest`)

Every Mode A clean-sweep file must clear all four checks offline before you sign a single transaction:
1. **Pinned Key & Ed25519 Signature:** Confirms `server_pubkey_hex` matches `--server-pubkey-hex`, verifies the signature over `SHA-256("cryptopay:sweep_manifest:v1" || payload_len_be64 || payload_json)`, and checks `version == 1` and `item_count`.
2. **Merchant & Freshness Guard:** Enforces `--expected-merchant-id` (when passed) and checks `generated_at_unix` against `--max-age-secs` (default `86400s`, tolerating `+300s` clock skew).
3. **Zero-Taint AML Filter:** Rejects any item with `airlock_status != "clean_ready_to_sweep"` or `risk_score >= 30`, even if signed by a compromised server.
4. **Offline HD Path Re-Derivation:** For HD items (`hd_derivation_index` present), requires `--airlock-evm-xpub` / `--airlock-tron-xpub` and proves `deposit_address` matches `m/44'/60'/0'/0/{idx}` or `m/44'/195'/0'/0/{idx}`.

## Copy-Paste Ceremony Commands

```bash
# 1. Generate offline root + E2E metadata keypairs (always use a fresh out-dir; rerunning truncates and replaces existing key files)
cargo run --release -p cryptopay-offline-keygen -- init-root --out-dir ./offline-keys

# 2. Generate bridge & server Ed25519 keypairs
cargo run --release -p cryptopay-offline-keygen -- gen-ed25519 --label bridge
cargo run --release -p cryptopay-offline-keygen -- gen-ed25519 --label server

# 3. Sanity-check watch-only xpub derivation (first 3 EVM + TRON children)
cargo run --release -p cryptopay-offline-keygen -- derive-sample --xpub "<xpub>" --count 3

# 4. Validate & sign watch-only wallets.toml -> wallets.toml.sig
cargo run --release -p cryptopay-offline-keygen -- sign-wallets \
  --root-key ./offline-keys/root.ed25519.key \
  --input ./wallets.toml \
  --output ./wallets.toml.sig

# 5. Verify signature before deploying wallets.toml + wallets.toml.sig to VPS
cargo run --release -p cryptopay-offline-keygen -- verify-wallets \
  --root-pubkey-hex "<64-hex-root-pubkey>" \
  --input ./wallets.toml \
  --sig ./wallets.toml.sig

# 6. Verify a Mode A Clean-Sweep manifest offline before sweeping
cargo run --release -p cryptopay-offline-keygen -- verify-sweep-manifest \
  --server-pubkey-hex "<64-hex-server-pubkey>" \
  --manifest ./sweep-manifest.json \
  --airlock-evm-xpub "<airlock-evm-xpub>" \
  --airlock-tron-xpub "<airlock-tron-xpub>" \
  --expected-merchant-id "<merchant-id>" \
  --max-age-secs 86400
```

## Test Command

```bash
cargo test -p cryptopay-offline-keygen
```

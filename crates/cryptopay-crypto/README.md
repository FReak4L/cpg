[← Back to workspace README](../../README.md)

# `cryptopay-crypto`

Zero-overhead, 3-domain split cryptography for `cryptopay-gateway`. Strictly `#![forbid(unsafe_code)]`, zero hardcoded secrets in source, `Zeroizing` buffers on secret material, and watch-only HD derivation paired with `reject_secret_material` (which blocks labeled `xprv`/WIF/PEM/mnemonic patterns; bare 64-hex scalars cannot be distinguished from raw 32-byte public keys such as `metadata_x25519_pubkey_hex`, so operators must still verify key material before placing manifests on the server).

## Module map

| Module | Key exports | Purpose |
| :--- | :--- | :--- |
| `signing` | `sign_wallet_manifest`, `verify_wallet_manifest`, `sign_bridge_request`, `verify_bridge_request`, `BridgeHeaders`, `NonceReplayCache` | Domain-separated Ed25519 signing + length-prefixed HTTP bridge auth with `+-300s` skew check and fail-closed replay cache |
| `receipt` | `PaymentReceiptClaims`, `issue_signed_receipt`, `verify_signed_receipt`, `issue_admin_session`, `verify_admin_session` | `PASETO v4.public` (Ed25519) payment receipts & admin sessions with strict implicit-assertion domain separation |
| `aead` | `SplitMasterKek`, `encrypt_record`, `decrypt_record`, `CustomerMetadataEnvelope`, `encrypt_customer_metadata`, `decrypt_customer_metadata`, `is_valid_x25519_pubkey` | 2-share HKDF Master KEK + per-record `XChaCha20-Poly1305` DB encryption; browser-to-merchant `X25519 + AES-256-GCM` E2E metadata |
| `auth` | `Argon2Gate`, `generate_opaque_id`, `generate_random_nonce_hex`, `generate_random_secret_hex`, `generate_totp_secret`, `verify_totp_code_with_step`, `format_totp_otpauth_uri` | Anti-OOM `Semaphore(1)` Argon2id (`19 MiB`, `t=2`, `p=1`) + RFC 6238 SHA-1 TOTP with monotonic step anti-replay |
| `watchonly` | `derive_evm_child`, `derive_tron_child`, `derive_ton_subwallet_id`, `derive_ton_v4r2_subwallet`, `derive_ton_v4r2_invoice_subwallet`, `TON_V4R2_CODE_HASH` | BIP-32 watch-only EVM/TRON child addresses + pure-Rust TON Wallet v4R2 `StateInit` subwallet derivation |
| `keyguard` | `reject_secret_material` | Active scanner blocking `xprv`/`tprv`/`yprv`/`zprv`/`ltpv`, raw hex keys, WIF, PEM, ETH keystores, and BIP-39 seeds |
| `error` | `CryptoError` | Maps every failure cleanly to a safe `cryptopay_types::ProblemCode` |

## 3-domain key & signing flow

```mermaid
flowchart LR
    Off["Offline Merchant Root Key"] -->|"Ed25519 manifest sig"| Man["verify_wallet_manifest"]
    Off -->|"xpub + TON Ed25519 pubkey"| WD["watchonly HD + TON v4R2"]
    Off -->|"X25519 pubkey"| Meta["encrypt_customer_metadata (AES-256-GCM)"]

    ShareA["share_a (systemd-creds)"] --> KEK["SplitMasterKek::combine (HKDF-SHA256)"]
    ShareB["share_b (runtime unseal)"] --> KEK
    KEK -->|"per-record DEK + AAD"| DB["encrypt_record (XChaCha20-Poly1305)"]

    Srv["Server Ed25519 Key"] -->|"domain: bridge-http-v1"| Bridge["sign_bridge_request + NonceReplayCache"]
    Srv -->|"assertion: receipt-v1"| Rec["PASETO v4.public Receipt"]
    Srv -->|"assertion: admin-session-v1"| Adm["PASETO v4.public Admin Session"]
```

## Signing domains & token isolation

| Primitive | Domain / implicit assertion | Replay & tamper guards |
| :--- | :--- | :--- |
| `wallets.toml` manifest (`signing`) | `cryptopay-wallets-manifest-v1:\n` | Offline Root Ed25519 signature over raw manifest bytes; single-byte edit fails |
| Bridge / webhook HTTP (`signing`) | `cryptopay-bridge-http-v1:\n` | Length-prefixed `(method, path, ts, nonce, SHA256(body))`, `MAX_TIMESTAMP_SKEW_SECS = 300`, `NonceReplayCache` (`MAX_REPLAY_NONCES = 8_192`, fail-closed `ReplayCacheFull`) |
| Payment receipt (`receipt`) | Issuer `cryptopay-gateway`, assertion `cryptopay-receipt-v1` | Non-expiring `PASETO v4.public`; verifies `derive_pubkey(seed) == pubkey` before signing |
| Admin session (`receipt`) | Issuer `cryptopay-admin`, assertion `cryptopay-admin-session-v1` | Short-lived `PASETO v4.public` (`ttl_secs` in `1..=86_400`); cannot cross-verify as receipt |
| Server attestations *(downstream)* | `cryptopay:create_attest:v1` / `cryptopay:sweep_manifest:v1` | Built on `ed25519-dalek` in `cryptopay-server::risk_gate` and verified offline in `cryptopay-offline-keygen` |

## Encryption & authentication invariants

- **`SplitMasterKek` (`aead`):** combines two distinct `>= 16`-byte shares (`share_a` from host `systemd-creds`, `share_b` from runtime unseal) via HKDF-SHA256 (`cryptopay-split-kek-v1`), derives a per-record DEK from non-empty `record_aad`, and encrypts with `XChaCha20-Poly1305` (`[24B nonce || ciphertext || 16B tag]`). Zeroized on drop, redacted in `Debug`.
- **E2E customer metadata (`aead`):** ephemeral `X25519` ECDH verifies `was_contributory()` (rejects all-zero and low-order Curve25519 points), derives an `AES-256-GCM` key bound to `(eph_pub || merchant_pub || invoice_id)`, and keeps customer notes unreadable to the server and DB.
- **`Argon2Gate` (`auth`):** enforces OWASP low-RAM Argon2id (`19_456 KiB`, `t=2`, `p=1`) behind `Semaphore(1)` so login floods stay `<= 19 MiB` RAM. Rejects passwords `> 128` bytes and tampered PHC strings requesting huge `m_cost` / `t_cost` BEFORE acquiring a permit.
- **RFC 6238 TOTP (`auth`):** 160-bit CSPRNG secret, SHA-1, 6 digits, 30s period (`+-1` step skew), Base32 + `otpauth://` URI formatter. `verify_totp_code_with_step` enforces `matched_step > last_used_step` to block code replay inside the same 30s window.

## Watch-only HD derivation & `keyguard`

- **EVM (`m/44'/60'/0'/0/{i}`):** `derive_evm_child` derives non-hardened secp256k1 children from an account-change `xpub`, hashes uncompressed `X||Y` with Keccak-256, and takes the last 20 bytes. Matches MetaMask, Trust Wallet, and Ledger BIP-44 vectors.
- **TRON (`m/44'/195'/0'/0/{i}`):** `derive_tron_child` derives the same Keccak-256 20-byte payload as `TronAddress` (`T...` Base58Check). Matches Trust Wallet and TronLink vectors.
- **Pure-Rust TON Wallet v4R2 (`watchonly`):** `derive_ton_v4r2_subwallet` and `derive_ton_v4r2_invoice_subwallet` hash the 321-bit data cell (`seqno=0 || subwallet_id || pubkey || plugins_empty=0`) and `StateInit` cell (`TON_V4R2_CODE_HASH`, `TON_V4R2_CODE_DEPTH = 7`, default `TON_V4R2_DEFAULT_SUBWALLET_ID = 698_983_191`) in pure Rust with zero external TON runtime crates. Bit-verified against `@ton/ton` `WalletContractV4` vectors.

### What `keyguard::reject_secret_material` blocks

Runs on config/manifest text and inside every `derive_*_child` call so spendable secrets never land on the hot server:

| Pattern class | Examples caught |
| :--- | :--- |
| Extended private keys | `xprv`, `tprv`, `yprv`, `zprv`, `ltpv` (`>= 100` chars) |
| Raw hex private keys / seeds | `0x` + 64 hex (256-bit) and 128 hex (512-bit Ed25519 keypair / BIP-32 seed) |
| WIF private keys | 51-52 Base58 chars starting with `5`, `K`, or `L` |
| PEM & JSON keystores | `-----BEGIN ... PRIVATE KEY-----` blocks and Ethereum keystores (`"ciphertext"` + `"kdf"`) |
| BIP-39 seed phrases | 12, 15, 18, 21, or 24-word mnemonics (single-line, TOML/JSON-quoted, uppercase, or multi-line wrapped) |

## Quick usage

```rust
use cryptopay_crypto::{
    SplitMasterKek, TON_V4R2_DEFAULT_SUBWALLET_ID, derive_ton_v4r2_invoice_subwallet,
    encrypt_record, decrypt_record,
};

let kek = SplitMasterKek::combine(share_a, share_b)?;
let blob = encrypt_record(&kek, b"admin:totp_seed:owner", b"secret-bytes")?;
let plain = decrypt_record(&kek, b"admin:totp_seed:owner", &blob)?;

let (subwallet_id, ton_addr) = derive_ton_v4r2_invoice_subwallet(
    &ton_ed25519_pubkey, 0, TON_V4R2_DEFAULT_SUBWALLET_ID, 1,
)?;
```

## Verify locally

```bash
cargo test -p cryptopay-crypto
cargo clippy -p cryptopay-crypto --all-targets -- -D warnings
```

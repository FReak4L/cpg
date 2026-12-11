# `fuzz/`: libFuzzer Harness (`cargo-fuzz`)

Standalone fuzzing crate (`cryptopay-fuzz`, excluded from the root Cargo workspace via `exclude = ["fuzz"]`) that hammers untrusted HTTP header, locale, blockchain address, email, secret-scanner, and threat-feed parsers against panics, OOMs, and round-trip mismatches.

Back to root: [`../README.md`](../README.md).

## Fuzz Targets

| Target | Source | Tested Functions & Invariants |
| --- | --- | --- |
| `accept_encoding` | [`fuzz_targets/accept_encoding.rs`](fuzz_targets/accept_encoding.rs) | Feeds arbitrary multiline `Accept-Encoding` headers into `cryptopay_server::routes::negotiate_encoding_values`; asserts every returned variant is a valid `WireEncoding` (`Brotli`, `Gzip`, `Identity`) with zero panics. |
| `chain_and_risk_parsers` | [`fuzz_targets/chain_and_risk_parsers.rs`](fuzz_targets/chain_and_risk_parsers.rs) | Fuzzes `EvmAddress::parse` -> `to_eip55`, `TronAddress::parse` -> `to_base58`, and `TonAddress::parse` -> `to_non_bounceable_uq` (asserting exact canonical round-trips), plus `reject_secret_material`, `validate_strict_email`, `normalize_addr`, `normalize_ip`, and `parse_feed_bytes`. |
| `i18n_locale` | [`fuzz_targets/i18n_locale.rs`](fuzz_targets/i18n_locale.rs) | Fuzzes `cryptopay_server::i18n::Locale::from_code`; asserts every recognized locale round-trips `Locale::from_code(meta.code)` and produces minified JSON starting with `{`. |

### Threat-Feed Parsers Covered by `chain_and_risk_parsers`

The first byte of each fuzz input selects one of 6 `cryptopay_risk::FeedKind` parsers:

- `FeedKind::OfacEvmTxt`
- `FeedKind::OfacTronTxt`
- `FeedKind::MewDarklistJson`
- `FeedKind::PhishingDomainsTxt`
- `FeedKind::BadIpsTxt`
- `FeedKind::SpamhausDropTxt`

## Setup & Run Commands

Requires Rust nightly and `cargo-fuzz` (`libfuzzer-sys = "0.4"`):

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

Run from the repository root (`cargo-fuzz` auto-detects `fuzz/Cargo.toml`):

```bash
# Quick 60-second smoke fuzz per target (bounded input length + 2 GiB RSS cap)
cargo +nightly fuzz run accept_encoding -- -max_total_time=60 -max_len=4096 -rss_limit_mb=2048
cargo +nightly fuzz run chain_and_risk_parsers -- -max_total_time=60 -max_len=4096 -rss_limit_mb=2048
cargo +nightly fuzz run i18n_locale -- -max_total_time=60 -max_len=512 -rss_limit_mb=2048
```

List targets or compile all harnesses without running:

```bash
cargo +nightly fuzz list
cargo +nightly fuzz build
```

## Seeds, Crashes & Regression Tips

- **Seed corpora:** Place realistic sample inputs (EIP-55 addresses, Base58Check TRON addresses, TON `EQ`/`UQ` addresses, `Accept-Encoding: br;q=1.0, gzip;q=0.8`, OFAC/Spamhaus feed lines) in `fuzz/corpus/<target>/` before long runs to accelerate branch coverage.
- **Reproducing a crash:** libFuzzer saves failing inputs under `fuzz/artifacts/<target>/crash-<hash>`. Replay deterministically:

```bash
cargo +nightly fuzz run chain_and_risk_parsers fuzz/artifacts/chain_and_risk_parsers/crash-<hash>
```

- **Minimizing a crash input:** Shrink the reproducer before turning it into a regression test:

```bash
cargo +nightly fuzz tmin chain_and_risk_parsers fuzz/artifacts/chain_and_risk_parsers/crash-<hash>
```

- **Locking in regressions:** Once minimized, copy the exact byte vector into a standard `#[test]` inside the owning crate (`cryptopay-types`, `cryptopay-risk`, `cryptopay-crypto`, or `cryptopay-server`) so `cargo test --workspace` guards it on every PR.

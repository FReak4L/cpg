# Contributing to `cpg`

Thank you for helping make `cpg` safer, faster, and cleaner.

## Hard Engineering Rules

1. **Conventional Commits:** Use `feat:`, `fix:`, `perf:`, `security:`, `refactor:`, `test:`, `docs:`, `ci:`, or `chore:` (with optional crate scope, e.g. `fix(cryptopay-chains): ...`). Release automation (`release-please`) derives versions and `CHANGELOG.md` from commit titles.
2. **Rust Safety Floor:**
   - `#![forbid(unsafe_code)]` — no `unsafe` blocks anywhere in the workspace.
   - `#![deny(clippy::float_arithmetic)]` — all monetary, FX, slippage, and fee calculations MUST use checked integer arithmetic (`u64`/`u128`/`i64`).
   - `cargo clippy --workspace --all-targets -- -D warnings` MUST pass with zero warnings.
3. **Frozen `v1` Bridge Contract:**
   - Do **not** alter or remove existing fields, paths, or cryptographic domain separators tested in `crates/cryptopay-server/tests/bridge_contract_v1_golden.rs`.
   - New fields may be added additively; breaking protocol changes require a versioned `/v2/` path.
4. **Embedded WebUI Budget & CSP:**
   - Raw combined size of `checkout.html + admin.html + link.html` MUST stay strictly `< 64 KiB` (`65,536` bytes).
   - Zero external `http://` or `https://` URLs (zero-CDN rule).
   - Zero inline `onclick=`/`onerror=`/`style=` attributes (strict SHA-256 CSP).
5. **No Secrets or Private Domains:** Use RFC 2606 example domains (`merchant.example`, `shop.example`) and synthetic test seeds only.

## Local Verification Checklist

Before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --lib --bins
cargo test -p cryptopay-server --test bridge_contract_v1_golden
cargo test -p cryptopay-chains --test adversarial_12_vectors --test phase1_phase2_integration_e2e --test ton_native_and_reorg
cargo test -p cryptopay-risk --test adversarial_v54_audit
```

When changing database queries, routes, or WebUI behavior, also run the PostgreSQL E2E tests:

```bash
DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/cryptopay_e2e" \
  cargo test -p cryptopay-server --test server_e2e --test v54_security_e2e -- --ignored --test-threads=1
```

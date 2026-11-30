## Summary
<!-- Briefly describe what this PR changes and why. -->

## Type of Change
- [ ] `feat` (new feature)
- [ ] `fix` (bug fix)
- [ ] `security` (security hardening)
- [ ] `perf` / `refactor`
- [ ] `docs` / `test` / `ci`

## Security & Contract Checklist
- [ ] No `unsafe` code and no floating-point monetary arithmetic introduced.
- [ ] Frozen `v1` bridge contract intact (`cargo test -p cryptopay-server --test bridge_contract_v1_golden` passes).
- [ ] If WebUI changed: raw size `< 64 KiB`, zero external URLs, zero inline `style=`/`onclick=`, verified under SHA-256 CSP.
- [ ] No real secrets, keys, private domains, or server IPs committed (`gitleaks` clean).
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly.

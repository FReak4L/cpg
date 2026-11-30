# Security Policy

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report suspected vulnerabilities privately using **GitHub Private Vulnerability Reporting** under the **Security -> Advisories** tab of `FReak4L/cpg`.

Include in your report:
- Affected crate, file, or endpoint (e.g. `cryptopay-crypto`, `cryptopay-risk`, `/v1/invoices`, `/pay/{id}`, `/admin`).
- Reproduction steps or proof-of-concept test vector.
- Impact assessment (fund loss, signature bypass, replay, SSRF, CSP/XSS bypass, host-lock bypass, DoS).

We aim to acknowledge reports within **48 hours** and issue a coordinated fix & advisory as rapidly as verified.

---

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (`main`) | Yes |

---

## Security Architecture Invariants

Every pull request must preserve the following hard invariants:

1. **Memory & Arithmetic Safety:** `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` across all workspace crates.
2. **Offline Custody Boundary:** Private spending keys and `root.ed25519.key` MUST NEVER be read, stored, or accepted by `cryptopay-server`. `cryptopay-offline-keygen` MUST NEVER be built into the runtime container image.
3. **Cryptographic Domain Separation:** Distinct domain tags for wallet manifests (`cryptopay-wallets-manifest-v1:\n`), HTTP bridge/webhooks (`cryptopay-bridge-http-v1:\n`), create attestations (`cryptopay:create_attest:v1`), payment receipts (`cryptopay-receipt-v1`), admin sessions (`cryptopay-admin-session-v1`), and sweep manifests (`cryptopay:sweep_manifest:v1`).
4. **Fail-Closed Verification:** 2-of-N RPC quorum, post-DNS SSRF blocking, bounded anti-replay nonce caches, and strict `allowed_return_hosts` anti-phishing validation all fail closed.
5. **Strict WebUI Sandbox:** Embedded HTML pages (`checkout.html`, `admin.html`, `link.html`) must remain `< 64 KiB` raw total, contain zero external `http(s)://` URLs, and pass SHA-256 CSP with zero inline event handlers or `style=` attributes.
6. **Zero Secret Leaks:** All commits and PRs are scanned by `gitleaks`, GitHub Secret Scanning, `cargo-audit`, `cargo-deny`, CodeQL (Rust), and OpenSSF Scorecard.

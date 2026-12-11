[← Workspace README](../../../README.md) · [← `cryptopay-server`](../README.md)

# Embedded Swiss Clearinghouse WebUI (`webui/`)

Zero-CDN, non-iOS architectural ledger frontend baked straight into the `cryptopay-server` binary. No npm, no webpack, no third-party fonts, no analytics, and zero runtime compression overhead.

## Design System & Visual Rules

- **Swiss Clearinghouse Aesthetic:** Tabular numbers, flat grid structure, crisp borders, and clear hierarchy built for payment verification rather than glossy consumer app chrome.
- **Manual Light/Dark Themes:** All three surfaces (`checkout.html`, `link.html`, `admin.html`) ship a Light default and manual Dark mode toggled via `[data-t=d]` with WCAG AA contrast ratios.
- **Zero External Assets:** Merchant product thumbnails pass strict URL validation (`validate_safe_image_url_syntax` in `routes.rs`) so untrusted schemes (`javascript:`, `data:image/svg+xml`, foreign hosts) are blocked before reaching the DOM.

## Surfaces & Wire Budgets

`crates/cryptopay-server/build.rs` precompresses every HTML page with **Brotli-11** (`br`) and **Gzip-9** (`gzip`) at compile time. `routes.rs` serves those static `&'static [u8]` slices directly with `Vary: Accept-Encoding`, zero heap allocations, and zero compression crates in the live runtime binary.

| File | Route | Raw Size | Gzip-9 | Brotli-11 & Notes |
| --- | --- | --- | --- | --- |
| `checkout.html` | `GET /pay/{id}` | `49,124 B` (`48.0 KiB`) | `18,168 B` (`17.7 KiB`) | Precompressed `br`; 13-locale SPA + live SSE + QR + AML prescreen |
| `link.html` | `GET /l/{id}` | `5,881 B` (`5.7 KiB`) | `3,163 B` (`3.1 KiB`) | `< 2.7 KiB` Brotli-11; compact voucher + hollow-coin SVG + MIT ALTCHA PoW |
| `admin.html` | `GET /admin` | `29,312 B` (`28.6 KiB`) | `10,557 B` (`10.3 KiB`) | Precompressed `br`; 7-view Argon2id + TOTP 2FA console |
| `IRANYekanXVF.woff2` | `GET /assets/font.woff2` | `95,404 B` (`93.2 KiB`) | n/a (WOFF2) | Self-hosted variable font; `Cache-Control: public, max-age=31536000, immutable` |

Total raw HTML across all three pages is `84,317 B` (`82.3 KiB`), and precompressed Gzip-9 totals `31,888 B` (`31.1 KiB`) with Brotli-11 smaller still. Current `webui_csp_tests` hard-cap raw HTML below `96 KiB`, while the WebUI size guideline targets `< 64 KiB` combined WebUI payload. All precompressed assets are 100% static public markup with zero embedded secrets or CSRF tokens, keeping them immune to BREACH compression attacks.

## Request & Strict SHA-256 CSP Flow

```mermaid
flowchart LR
    B["Browser (Accept-Encoding: br, gzip)"] -->|"GET /pay/{id} or /l/{id} or /admin"| HL["host_lock_middleware (421 on bad Host)"]
    HL --> SH["security_headers_middleware (nosniff, DENY, no-referrer)"]
    SH --> H["html_with_cached_csp"]
    H -->|"Pick static .br / .gz / raw"| BODY["Static Precompressed HTML (0 alloc)"]
    H -->|"Cached LazyLock SHA-256 hashes"| CSP["Strict CSP Header (no unsafe-inline)"]
    B -->|"GET /v1/i18n/{lang}"| I18N["Isolated GCRA Limiter (240/60) -> Minified .br/.gz JSON"]
    B -->|"GET /assets/font.woff2"| FONT["Embedded IRANYekanXVF.woff2 (immutable)"]
```

## Security Invariants (Test-Enforced)

Every build verifies these rules in `webui_csp_tests`:
- **Strict SHA-256 CSP:** `default-src 'none'; script-src 'sha256-...'; style-src 'sha256-...'; img-src 'self' data: https:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`.
- **Zero `unsafe-inline`:** Each HTML file has exactly one `<style>` block and one `<script>` block hashed into the CSP header via `LazyLock`.
- **Zero CDN & Zero XSS Sinks:** No `http://` or `https://` URLs in any HTML file, zero `innerHTML`, zero inline `style=` attributes, and zero inline `onclick=` handlers.
- **Hardened Response Headers:** `security_headers_middleware` applies `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, and `X-Robots-Tag: noindex, nofollow`.

## 13-Locale Modular i18n

Locale bundles live in [`../i18n/locales/`](../i18n/locales/) and are minified and precompressed by `build.rs` for `GET /v1/i18n/{lang}`:

- **10 LTR locales:** `en`, `zh`, `hi`, `es`, `bn`, `ru`, `id`, `vi`, `tl`, `th`
- **3 RTL locales:** `ur`, `fa`, `bal`

Each JSON file follows `LocaleBundle` (`code`, `name`, `dir`, `flag`, `st`, `t`). Adding a language requires one new JSON file plus registering its code in `build.rs` (`LOCALE_CODES`) and `src/i18n.rs` (`Locale`). `/v1/i18n/{lang}` uses its own bounded GCRA rate limiter (`240` rpm / `60` burst) so locale traffic cannot evict checkout buckets from `public_limiter`.

## 7-View Admin Console (`/admin`)

Protected by Argon2id password + RFC 6238 TOTP 2FA -> `__Host-cp_admin` `HttpOnly` PASETO v4 cookie:

| # | View | Purpose |
| --- | --- | --- |
| 1 | `Overview` | 24h KPIs, live rail fees & congestion, raw diagnostics |
| 2 | `Invoices` | Filterable ledger (up to `200` rows via `status`/`q`/`limit`), inspector drawer, CSV export |
| 3 | `Airlock & Gas` | Mode A/B status, zero-float Gas Tank balances, `sweep_jobs` counts, Clean-Sweep manifest |
| 4 | `AML Quarantine` | Triage hold queue with `approve_clean` and `confirm_burned` decisions |
| 5 | `Payment Links` | Create shareable links and trigger instant-revoke kill-switch |
| 6 | `Webhooks & DLQ` | Delivery status counts (`delivered`, `pending`, `dead_letter`) and one-click replay |
| 7 | `Keys & Settings` | Watch-only key fingerprints and runtime profile |

## Editing Workflow & Guardrails

`build.rs` emits `cargo:rerun-if-changed` directives for all three HTML files and all 13 `i18n/locales/*.json` files, so any edit automatically regenerates the `.br` and `.gz` artifacts on the next `cargo build` or `cargo test`.

Before committing UI edits, keep these hard rules intact:
- Keep all CSS inside the single `<style>` tag and all JS inside the single `<script>` tag.
- Use `document.createElement` + `textContent` for dynamic rendering (never `innerHTML`, `style=`, or `onclick=`).
- Keep combined WebUI payload strictly below `64 KiB` (review policy target; `webui_csp_tests` currently caps raw HTML below `96 KiB` for the existing 3-page bundle).
- Check both Light default and Dark (`[data-t=d]`) plus RTL (`fa`, `ur`, `bal`) layout directions.

## Verification

```bash
# Runs raw size budget, WOFF2 magic check, zero-CDN, zero inline style/onclick, and SHA-256 CSP assertions
cargo test -p cryptopay-server --lib webui_csp_tests
```

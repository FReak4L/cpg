[Back to `cpg` Root README](../../../README.md) · [WebUI README](../webui/README.md)

# `cryptopay-server/i18n`

Compile-time localized copy for `/pay/{id}` and `/l/{id}`, served at `GET /v1/i18n/{locale}` with precompressed Brotli + Gzip built by [`../build.rs`](../build.rs).

## Supported Locales (`13` total)

| Code | Language | Direction | File |
| --- | --- | --- | --- |
| `en` | English | LTR | [`locales/en.json`](locales/en.json) |
| `fa` | Persian (Farsi) | RTL | [`locales/fa.json`](locales/fa.json) |
| `ur` | Urdu | RTL | [`locales/ur.json`](locales/ur.json) |
| `bal` | Balochi | RTL | [`locales/bal.json`](locales/bal.json) |
| `zh` | Chinese | LTR | [`locales/zh.json`](locales/zh.json) |
| `hi` | Hindi | LTR | [`locales/hi.json`](locales/hi.json) |
| `es` | Spanish | LTR | [`locales/es.json`](locales/es.json) |
| `bn` | Bengali | LTR | [`locales/bn.json`](locales/bn.json) |
| `ru` | Russian | LTR | [`locales/ru.json`](locales/ru.json) |
| `id` | Indonesian | LTR | [`locales/id.json`](locales/id.json) |
| `vi` | Vietnamese | LTR | [`locales/vi.json`](locales/vi.json) |
| `tl` | Tagalog | LTR | [`locales/tl.json`](locales/tl.json) |
| `th` | Thai | LTR | [`locales/th.json`](locales/th.json) |

## Schema & Wire Rules

- Each JSON file defines `code`, `name`, `dir` (`ltr` or `rtl`), `flag` (inline SVG symbol ref), `st` (invoice state labels), and `t` (UI copy tokens).
- `build.rs` embeds and precompresses all 13 bundles at compile time: zero disk I/O per request and zero CDN calls.
- Locale parsing is fuzz-tested by [`../../../fuzz/fuzz_targets/i18n_locale.rs`](../../../fuzz/fuzz_targets/i18n_locale.rs).

## Verify

```bash
cargo test -p cryptopay-server --lib i18n::tests
cargo test -p cryptopay-server --lib webui
```

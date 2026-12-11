# `deploy/`: Runtime Container, Host-Lock & Email Receipt Relay

Deployment assets and production guardrails for running `cryptopay-server` behind a TLS reverse proxy plus the optional Cloudflare Email Receipt Worker.

Full deployment walkthrough: [`../docs/02-deploy-and-accsell-wiring.md`](../docs/02-deploy-and-accsell-wiring.md) and [`../docs/CLOUDFLARE_EMAIL_SECURITY.md`](../docs/CLOUDFLARE_EMAIL_SECURITY.md).

## Request & Email Receipt Flow

```mermaid
flowchart LR
    U["Customer Browser"] -->|"HTTPS /pay/{id}\nHost: pay.example.com"| RP["Reverse Proxy\n(Traefik / Caddy TLS)"]
    RP -->|"Blocks /healthz & /metrics\nForwards Host header"| CP["cryptopay-server :8090\n(UID 10001, RO /config)"]
    M["Merchant Backend"] -->|"Internal HTTP :8090\nHost: cryptopay"| CP
    CP -->|"Public HTTPS Webhook\n(Post-DNS SSRF Checked)"| M
    CP -->|"HTTPS POST + HMAC-SHA256\n(X-CryptoPay-Signature)"| CF["Cloudflare Worker\n(workers_dev = false)"]
    CF -->|"POST api.resend.com/emails\n(Idempotency-Key)"| RS["Resend API"]
```

## 1. Docker Build & Run (`../Dockerfile`)

The root [`Dockerfile`](../Dockerfile) compiles **strictly** `cryptopay-server` (`cargo build --release --locked -p cryptopay-server --bin cryptopay-server`) on `rust:1-bookworm` and copies it into `debian:bookworm-slim` running as non-root `cryptopay` (`UID 10001:10001`).

- **Binary isolation (verified in CI):** Neither `cryptopay-offline-keygen` nor `cryptopay-signer` exists in the runtime image.
- **Single replica:** Run `1` replica because background workers (oracle refresh, outbox, expiry sweeper, demand watcher, reorg monitor, threat-feed sync) run in-process.
- **Read-only manifest mount:** Mount `wallets.toml` and `wallets.toml.sig` read-only at `/config/` (`chmod 0444`).

```bash
docker build -t cpg:local .

docker run -d --name cryptopay-server \
  --restart unless-stopped \
  --env-file .env \
  -p 127.0.0.1:8090:8090 \
  -v /etc/cryptopay/wallets.toml:/config/wallets.toml:ro \
  -v /etc/cryptopay/wallets.toml.sig:/config/wallets.toml.sig:ro \
  cpg:local
```

## 2. Reverse Proxy Host-Lock Checklist

- [ ] **Allow BOTH public and internal hosts:** `CRYPTOPAY_ALLOWED_HOSTS` must list your public checkout domain AND the internal Docker/service hostname used by your merchant backend (e.g. `pay.example.com,cryptopay`). Unlisted `Host` headers get `421 Misdirected Request`.
- [ ] **Block internal probes at the edge:** Restrict `/healthz` and `/metrics` from public traffic (e.g. Traefik rule ``Host(`pay.example.com`) && !Path(`/healthz`) && !Path(`/metrics`)``).
- [ ] **Use public HTTPS for `CRYPTOPAY_WEBHOOK_URL`:** `outbox.rs` enforces post-DNS SSRF blocking (`ssrf.rs`), rejecting loopback, link-local, and RFC 1918 targets.
- [ ] **Configure `[airlock]` per chain in `wallets.toml`:** `deposit_pool_for_chain` falls back to `[active]` (`static_pool`) if `[airlock]` is omitted for a chain.

## 3. Cloudflare Email Receipt Worker (`cloudflare-email-worker/`)

Files: [`cloudflare-email-worker/worker.js`](cloudflare-email-worker/worker.js) and [`cloudflare-email-worker/wrangler.toml`](cloudflare-email-worker/wrangler.toml).

`worker.js` verifies constant-time WebCrypto HMAC-SHA256 (`X-CryptoPay-Signature: v1=<hex>` over `${timestamp}.${rawBody}`), enforces a `+/-60s` clock skew window (`X-CryptoPay-Timestamp`), caps payloads at `8 KiB`, pins `canonical_origin` against `ALLOWED_CANONICAL_ORIGIN`, derives `Idempotency-Key: receipt:${invoiceId}`, and sends a fixed server-authored EN/FA receipt via Resend (`https://api.resend.com/emails`).

### Required Worker Config & Secrets

| Key | Type | Where to set | Purpose |
| --- | --- | --- | --- |
| `ALLOWED_CANONICAL_ORIGIN` | Plain var | `wrangler.toml` `[vars]` | Exact `https://` checkout origin (mismatches fail `403 origin_mismatch`) |
| `MAIL_FROM` | Plain var | `wrangler.toml` `[vars]` | Authenticated sender address on your domain (`receipts@yourdomain.com`) |
| `CRYPTOPAY_EMAIL_HMAC_SECRET` | Secret | `wrangler secret put` | `>= 64` hex chars (`>= 32` bytes), identical to `cryptopay-server` env |
| `MAIL_API_KEY` | Secret | `wrangler secret put` | Scoped send-only Resend API key |

### Deploy Commands

```bash
cd deploy/cloudflare-email-worker

# 1. Create a proxied DNS record (orange-cloud Proxied, e.g. AAAA 100::) for mail-relay.yourdomain.com
#    in Cloudflare DNS if it does not already exist (Worker [[routes]] do not create DNS records).
# 2. Edit wrangler.toml: set ALLOWED_CANONICAL_ORIGIN, MAIL_FROM, and add a [[routes]] binding
#    for your custom hostname (e.g. pattern = "mail-relay.yourdomain.com/receipt", zone_name = "yourdomain.com")
#    or bind the route in the Cloudflare Dashboard (workers_dev = false disables *.workers.dev!)
# 3. Push secrets (never commit them)
npx wrangler secret put CRYPTOPAY_EMAIL_HMAC_SECRET
npx wrangler secret put MAIL_API_KEY

# 4. Deploy to your configured Cloudflare Worker route
npx wrangler deploy
```

Then set on `cryptopay-server`:

```env
CRYPTOPAY_EMAIL_WEBHOOK_URL=https://mail-relay.yourdomain.com/receipt
CRYPTOPAY_EMAIL_HMAC_SECRET=<same-64+-hex-secret>
```

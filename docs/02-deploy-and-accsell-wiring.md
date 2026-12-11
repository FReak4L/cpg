# 02 — Production Deployment & Accsell Wiring

This guide covers deploying `cryptopay-server` alongside `Accsell.Api`, `web`, and `Accsell.Bot`, including every verified environment variable, Traefik rule, Admin 2FA bootstrap, and post-deploy check.

## 1. Dedicated Non-Superuser PostgreSQL 16/18 Database

Give `cryptopay-server` its own isolated database and non-superuser login role (matching the role isolation in `docs/runbooks/backend-deploy.md`). Never share `accsell` or `accsell_api` credentials with `cryptopay-server`.

Generate a hex password locally (`openssl rand -hex 24`) and run as the Postgres superuser:

```sql
CREATE ROLE cryptopay_app LOGIN;
\password cryptopay_app
CREATE DATABASE cryptopay OWNER cryptopay_app;
REVOKE CONNECT, TEMPORARY ON DATABASE cryptopay FROM PUBLIC;
```

- `cryptopay-server` applies `migrations/0001_init.sql` and `migrations/0002_v54_airlock_risk_antiphishing.sql` idempotently via `repo::ensure_schema` at startup (and during `seed-admin`).
- Add `cryptopay` to your nightly encrypted backups alongside `accsell` and `accsell_bot`.

## 2. Container Image & Deployment Topology

`crypto-gateway/Dockerfile` builds a minimal non-root (`uid 10001`) Debian-slim image with **`crypto-gateway/` as the Docker context** (matching `web/Dockerfile`, with `crypto-gateway/.dockerignore` excluding `target/`, `.env*`, `*.key`, and local manifests) and compiles **only** `cryptopay-server`:

```bash
docker build -f crypto-gateway/Dockerfile -t accsell-cryptopay:latest crypto-gateway
```

- **Container port:** `8090` (`CRYPTOPAY_BIND=0.0.0.0:8090`).
- **Replicas:** **1 replica** (background loops — oracle refresh every `45s`, webhook outbox every `5s`, expiry sweeper every `15s`, demand poller every `12s`, reorg monitor every `60s`, threat-feed sync every `6h` — run inside the process).
- **Read-only config mount:** Mount `wallets.toml` and `wallets.toml.sig` read-only at `/config/wallets.toml` and `/config/wallets.toml.sig` (mode `0444`, owned by `root`).
- **Optional systemd profile (bare-metal VPS):** Pin `MemoryMax=96M`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`.

### Traefik Public Router Rule

Expose `pay.<domain>` over HTTPS via Traefik, **excluding** internal operational routes `/healthz` and `/metrics`:

```text
Host(`pay.<domain>`) && !Path(`/healthz`) && !Path(`/metrics`)
```

> Re-apply this rule whenever the domain is edited in Dokploy, just like `docs/runbooks/backend-deploy.md` does for `api.<domain>`.

**Required when Traefik connects over a non-loopback Docker network (`dokploy-network`):** set `CRYPTOPAY_TRUSTED_PROXY_CIDRS` to Traefik's container IP or narrowest Docker bridge subnet (for example `172.18.0.0/16` from `docker network inspect dokploy-network --format '{{(index .IPAM.Config 0).Subnet}}'`). By default `cryptopay-server` trusts only loopback (`127.0.0.0/8`, `::1`) to prevent CWE-348 `X-Forwarded-For` spoofing; without `CRYPTOPAY_TRUSTED_PROXY_CIDRS`, every customer inherits Traefik's IP and shares a single rate-limit bucket, causing HTTP `429` responses under normal checkout load. Only enable `CRYPTOPAY_TRUST_CF_HEADER=true` if Cloudflare sits in front of that trusted proxy.

## 3. Critical Production Networking Traps (Read Before Starting!)

1. **`CRYPTOPAY_ALLOWED_HOSTS` MUST include BOTH the public domain AND the internal Docker hostname:**
   `host_lock_middleware` (`crates/cryptopay-server/src/routes_v54.rs`) rejects any request whose `Host` header is not in `CRYPTOPAY_ALLOWED_HOSTS` with `421 Misdirected Request`. Because `Accsell.Api` calls `http://<cryptopay-app-name>:8090` on `dokploy-network` (note: Dokploy may append a suffix to your app name), set:
   ```env
   CRYPTOPAY_ALLOWED_HOSTS=pay.<domain>,<cryptopay-app-name>
   ```
   Omitting `<cryptopay-app-name>` causes every `Accsell.Api` invoice creation to fail with HTTP `421`!
2. **`CRYPTOPAY_WEBHOOK_URL` MUST be public HTTPS (never internal Docker IP/hostname):**
   `outbox.rs` uses `build_safe_http_client()` (`crates/cryptopay-chains/src/ssrf.rs`), which blocks loopback, link-local, and RFC 1918 private IPs after DNS resolution. Always set:
   ```env
   CRYPTOPAY_WEBHOOK_URL=https://api.<domain>/payments/crypto/webhook
   ```
3. **`CRYPTOPAY_TRUSTED_PROXY_CIDRS` MUST allowlist non-loopback Traefik/Docker proxies:**
   `resolve_client_ip` (`crates/cryptopay-server/src/routes.rs`) trusts only loopback peers unless `CRYPTOPAY_TRUSTED_PROXY_CIDRS` lists your reverse proxy's IP or CIDR (comma-separated IPv4/IPv6 IPs or CIDRs). When Traefik runs on a Docker network, inspect the exact subnet (`docker network inspect dokploy-network --format '{{(index .IPAM.Config 0).Subnet}}'`) and set the narrowest range:
   ```env
   CRYPTOPAY_TRUSTED_PROXY_CIDRS=<traefik-ip-or-docker-subnet-cidr>
   ```
   Without this variable, all customers share Traefik's IP for rate limiting and checkout traffic can hit HTTP `429`. Leave `CRYPTOPAY_TRUST_CF_HEADER=false` unless traffic arrives strictly via Cloudflare -> your trusted proxy.
4. **`Accsell.Api` `Crypto__BaseUrl` uses port `8090` (NOT `8080`) and `Crypto__CallbackUrl` hits `api.<domain>`:**
   - `Crypto__BaseUrl=http://cryptopay:8090` (matching `CRYPTOPAY_BIND=0.0.0.0:8090`; `8080` is `Accsell.Api` itself).
   - `Crypto__CallbackUrl=https://api.<domain>/payments/crypto/callback` (hitting `Accsell.Api`'s `cryptoCallback` route, which verifies and redirects the browser to `https://<domain>/pay/callback?payment={id}&key={readKey}`).

## 4. Complete Environment Variable Matrices

### A. `cryptopay-server` (`crypto-gateway/.env.example`, verified against `crates/cryptopay-server/src/main.rs`)

| Variable | Required | Production Example | Purpose |
| --- | --- | --- | --- |
| `CRYPTOPAY_BIND` | No (default `127.0.0.1:8090`) | `0.0.0.0:8090` | Listen socket inside container |
| `DATABASE_URL` | **Yes** | `postgres://cryptopay_app:<hex>@<pg-host>:5432/cryptopay` | Dedicated non-superuser Postgres role |
| `CRYPTOPAY_WALLETS_TOML` | No (default `wallets.toml`) | `/config/wallets.toml` | Read-only signed wallet manifest |
| `CRYPTOPAY_WALLETS_SIG` | No (default `wallets.toml.sig`) | `/config/wallets.toml.sig` | Read-only Ed25519 manifest signature |
| `CRYPTOPAY_PUBLIC_BASE_URL` | **Yes** | `https://pay.<domain>` | Canonical public URL returned in `checkout_url` & signed checkout envelopes |
| `CRYPTOPAY_ALLOWED_HOSTS` | **Yes (Prod)** | `pay.<domain>,cryptopay` | Comma-separated canonical `Host` allowlist (`421` on mismatch; empty disables check in local tests) |
| `CRYPTOPAY_TRUSTED_PROXY_CIDRS` | **Yes (Docker/Traefik)** | `172.18.0.0/16` | Comma-separated trusted reverse-proxy IPv4/IPv6 IPs or CIDRs (`X-Forwarded-For` rightmost untrusted hop; default trusts loopback only) |
| `CRYPTOPAY_TRUST_CF_HEADER` | Optional (`false`) | `true` (Cloudflare only) | Trust `CF-Connecting-IP` from trusted proxy peers (`1`/`true`/`yes`); keep `false` when not behind Cloudflare |
| `CRYPTOPAY_WEBHOOK_URL` | **Yes (Accsell)** | `https://api.<domain>/payments/crypto/webhook` | Public HTTPS Ed25519 push webhook target |
| `CRYPTOPAY_MERCHANT_ROOT_PUBKEY_HEX` | **Yes** | `<64 hex from init-root>` | Verifies `wallets.toml.sig`; echoed & pinned by `Accsell.Api` |
| `CRYPTOPAY_BRIDGE_VERIFYING_PUBKEY_HEX` | **Yes** | `<64 hex from gen-ed25519 bridge>` | Verifies inbound `Accsell.Api` Ed25519 bridge calls |
| `CRYPTOPAY_SERVER_ED25519_SEED_HEX` | **Yes** | `<64 hex from gen-ed25519 server>` | Signs webhooks, `create_attest:v1`, checkout envelopes, `PASETO v4` receipts/sessions & sweep manifests |
| `CRYPTOPAY_KEK_SHARE_A` | **Yes** | `$(openssl rand -hex 32)` | Split Master KEK Share A (`>= 16` bytes, distinct from Share B) |
| `CRYPTOPAY_KEK_SHARE_B` | **Yes** | `$(openssl rand -hex 32)` | Split Master KEK Share B (keep separate from Share A where possible) |
| `CRYPTOPAY_POW_HMAC_SECRET_HEX` | Optional | `<64 hex>` | Dedicated ALTCHA PoW HMAC key (if omitted, derived via SHA-256 from server seed) |
| `CRYPTOPAY_KYT_PROVIDER` | Optional (`$0` off) | `amlbot` or `misttrack` | Enables optional commercial KYT plugin; omit for `$0/month` free on-chain screening |
| `CRYPTOPAY_KYT_ENDPOINT_URL` | If KYT set | `https://api.amlbot.com/v2/screen` | Validated via `validate_public_url` |
| `CRYPTOPAY_KYT_API_KEY` | If KYT set | `<provider key>` | Zeroized in RAM (`Zeroizing<String>`) |
| `CRYPTOPAY_KYT_MIN_USD_CENTS` | Optional | `10000` (`$100`) | Minimum invoice USD cents before calling paid KYT |
| `CRYPTOPAY_KYT_SKIP_VERIFIED_CEX` | Optional | `true` | Skip paid KYT when sender is in `cex_allowlist` |

### B. `Accsell.Api` (`backend/Accsell.Api/Payments/PaymentAvailability.cs` & `CryptoGateway.cs`)

Leaving these blank keeps `PaymentMethod.Crypto` cleanly disabled (`PaymentAvailability.Configured == false`). Setting all required keys activates it:

| Variable | Production Value | Must Match |
| --- | --- | --- |
| `Crypto__BaseUrl` | `http://<cryptopay-service>:8090` | Internal Dokploy service name + `CRYPTOPAY_BIND` port (`8090`) |
| `Crypto__PublicBaseUrl` | `https://pay.<domain>` | Exact origin of `CRYPTOPAY_PUBLIC_BASE_URL` (`IsPinnedCheckoutUrl` checks scheme+host+port+`/pay/inv_`) |
| `Crypto__CallbackUrl` | `https://api.<domain>/payments/crypto/callback` | Public `Accsell.Api` callback endpoint |
| `Crypto__BridgePrivateKeyHex` | `<BRIDGE_PRIVATE_SEED_HEX>` | Public pair in `CRYPTOPAY_BRIDGE_VERIFYING_PUBKEY_HEX` |
| `Crypto__ServerPublicKeyHex` | `<SERVER_PUBLIC_KEY_HEX>` | Private pair in `CRYPTOPAY_SERVER_ED25519_SEED_HEX` |
| `Crypto__MerchantRootPublicKeyHex` | `<OFFLINE_ROOT_ED25519_PUBKEY_HEX>` | Exact value of `CRYPTOPAY_MERCHANT_ROOT_PUBKEY_HEX` |
| `Crypto__TimeoutSeconds` | `20` | HTTP timeout per bridge call (default `20`) |

### C. `web` & `Accsell.Bot`

| Service | Variable | Value | Purpose |
| --- | --- | --- | --- |
| `web` | `NEXT_PUBLIC_CRYPTO_GATEWAY_HOST` | `pay.<domain>` | Set in `web` Environment Variables (read server-side by `web/src/proxy.ts` -> `origin.ts` `GATEWAY_HOSTS`) so returning from `pay.<domain>` never overwrites marketing `Origin` attribution |
| `bot` | `Web__BaseUrl` | `https://<domain>` | Already required; `PayMessage.IsSafePaymentUrl` pins Telegram pay buttons strictly to HTTPS + `Web:BaseUrl` host/port + `/pay/launch` |

## 5. Day-1 Admin Console 2FA Bootstrap (`seed-admin`)

The standalone Admin Console (`https://pay.<domain>/admin`) enforces Argon2id + mandatory RFC 6238 TOTP 2FA. Create the initial operator account once inside the running container (password is read via stdin or `CRYPTOPAY_ADMIN_PASSWORD`, **never** CLI arguments, and must be `12..=128` chars):

```bash
docker exec -i <cryptopay-container> /app/cryptopay-server seed-admin --username ops_admin <<'EOF'
<paste-strong-16+-char-password-here>
EOF
```

Expected output:

```text
ADMIN_SEEDED status=ok
TOTP_SECRET_BASE32=<32-char RFC 4648 Base32 secret>
TOTP_OTPAUTH_URI=otpauth://totp/CryptoPay:ops_admin?secret=...&issuer=CryptoPay&algorithm=SHA1&digits=6&period=30
```

1. Immediately import `TOTP_SECRET_BASE32` (or scan a QR generated locally from `TOTP_OTPAUTH_URI`) into **Ente Auth**, **2FAS**, or **Google Authenticator**.
2. Clear your terminal history (`history -c` if env var was used) and verify login at `https://pay.<domain>/admin`.

## 6. Accsell Admin StoreSettings Setup

`CryptoGateway` prices Rial orders into USD cents using `StoreSettings.UsdtRials` (preferred) or `StoreSettings.UsdRials` (`CryptoGateway.ActiveUsdRate`), rounding **UP (ceiling)** so dust never shorts the merchant.

1. Open Accsell Admin -> **Settings** (`/admin/settings`).
2. Configure **USDT/Rial exchange rate** (`UsdtRials > 0`). Without a positive `UsdtRials` or `UsdRials`, crypto checkout refuses to create invoices.
3. Enable **Crypto** in the Payment Gateways toggle (storefront and/or bot).
4. Effective minimum crypto payment in Rials is automatically `max(100_000, ActiveUsdRate)` (`>= $1.00 USD`).

## 7. Live Post-Deploy Verification Checklist

Run these checks from the VPS after deploying:

```bash
# 1. Internal health check (on dokploy-network, using allowed internal host)
docker run --rm --network dokploy-network curlimages/curl:8.12.1 \
  -fsS -H "Host: cryptopay" http://cryptopay:8090/healthz
# Expected: {"db":true,"oracle_assets":...,"sse_connections":0,"status":"ok"}
# Note: Wait ~15s after first boot for Chainlink + TON dual-DEX oracle_assets >= 4.

# 2. Public /healthz and /metrics MUST be blocked by Traefik (404)
curl -i https://pay.<domain>/healthz | head -n 5
curl -i https://pay.<domain>/metrics | head -n 5

# 3. Host-Lock anti-phishing MUST return 421 Misdirected Request on foreign Host
docker run --rm --network dokploy-network curlimages/curl:8.12.1 \
  -s -o /dev/null -w "%{http_code}\n" -H "Host: evil-mirror.example" http://cryptopay:8090/pay/inv_probe
# Expected: 421

# 4. Strict SHA-256 CSP (zero unsafe-inline) + security headers on checkout SPA
curl -sI https://pay.<domain>/pay/inv_probe | grep -iE 'content-security-policy|x-frame-options|referrer-policy|cache-control'

# 5. Anti-leak headers on Accsell Web /pay/launch and /pay/callback
curl -sI "https://<domain>/pay/launch"   | grep -iE 'cache-control|x-frame-options'
curl -sI "https://<domain>/pay/callback" | grep -iE 'referrer-policy|cache-control'
```

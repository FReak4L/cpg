# Cloudflare Secure Email Receipt Architecture & DNS Hardening

This guide pairs `POST /v1/checkout/{id}/email-receipt` with a Cloudflare-managed domain so buyers can receive cryptographic **PASETO v4** payment receipts with zero email bombing, zero spoofing, zero phishing injection, and zero PII persistence.

## 1. Seven-Layer Defense-in-Depth

1. **Payment-Gated Dispatch (Zero Unpaid Email Bombing):** Entering an email before confirmation arms an in-memory `Zeroizing<String>` entry only — **zero emails leave the server until on-chain confirmation occurs**. Plaintext emails are never written to PostgreSQL or logs.
2. **Hard Per-Invoice Cap:** Maximum **1** receipt email per invoice forever.
3. **Blinded Global Recipient Cooldown:** Keyed by `HMAC-SHA256(secret, lowercase_email)` — max **1 email / 5 min** and **3 emails / hour** globally across all invoices.
4. **Dedicated Per-IP GCRA Limiter:** Isolated from `public_limiter` (`2/min`, burst `3`).
5. **Mandatory Scoped Single-Use MIT ALTCHA PoW:** Every request must solve `GET /v1/pow/challenge?scope=email:{invoice_id}` and passes through a bounded single-use replay cache.
6. **Origin & CSRF Lock:** Rejects cross-site `Sec-Fetch-Site` and mismatched `Origin` headers.
7. **Post-DNS SSRF Blocker + HMAC-SHA256 Signed Cloudflare Worker:** Outbound calls require `https://`, pass `SsrfSafeDnsResolver`, and sign `{timestamp}.{body}` with `±60s` replay protection. Buyers never control subject, sender, links, or body.

## 2. Mandatory Cloudflare DNS Records (Anti-Spoofing & Anti-Phishing)

Configure these DNS records on Cloudflare (DNS-only / gray cloud for mail records):

| Type | Name | Value | Purpose |
| :--- | :--- | :--- | :--- |
| `TXT` | `@` (or `mail`) | `v=spf1 include:_spf.resend.com -all` | Hard-fail (`-all`) unauthorized senders |
| `TXT` | `resend._domainkey` | *(2048-bit DKIM public key from provider)* | Cryptographic message integrity |
| `TXT` | `_dmarc` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; fo=1; rua=mailto:dmarc@yourdomain.com` | Strict alignment (`s`) + reject spoofed mail & subdomains |
| `TXT` | `_mta-sts` | `v=STSv1; id=2026120101` | Enforces TLS transport encryption (pair with `https://mta-sts.yourdomain.com/.well-known/mta-sts.txt`) |
| `TXT` | `_smtp._tls` | `v=TLSRPTv1; rua=mailto:tlsrpt@yourdomain.com` | TLS delivery failure reporting |
| `CAA` | `@` | `0 issue "letsencrypt.org"` / `0 issue "pki.goog"` | Restricts certificate issuance |

> Enable **DNSSEC** in Cloudflare Dashboard → DNS → Settings to protect SPF/DKIM/DMARC/CAA records against DNS cache poisoning.

## 3. Cloudflare WAF & Worker Deployment

1. Deploy `deploy/cloudflare-email-worker/` on a dedicated route (e.g. `https://mail-relay.yourdomain.com/receipt`) with `workers_dev = false`.
2. Set secrets via `wrangler secret put CRYPTOPAY_EMAIL_HMAC_SECRET` and `wrangler secret put MAIL_API_KEY`.
3. Add a Cloudflare WAF Custom Rule on `mail-relay.yourdomain.com` allowing **only** your CryptoPay server egress IP(s) and blocking all other traffic with `403`.
4. Add a Cloudflare Rate Limiting Rule on `POST /v1/checkout/*/email-receipt` (`5 requests / 10 min / IP`).
5. Set on `cryptopay-server`:
   ```bash
   CRYPTOPAY_EMAIL_WEBHOOK_URL=https://mail-relay.yourdomain.com/receipt
   CRYPTOPAY_EMAIL_HMAC_SECRET=<64-hex-char-random-secret>
   CRYPTOPAY_EMAIL_FROM=receipts@yourdomain.com
   ```

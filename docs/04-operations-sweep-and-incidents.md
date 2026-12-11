# 04 — Day-2 Operations: Clean Sweep, AML Quarantine, Rotation & Incidents

Actionable operational playbooks for running CryptoPay safely in production.

## 1. Airlock-to-Cold-Vault Clean-Sweep Playbook (Mode A Default)

> **Optional Mode B Auto-Sweep:** Mode A offline signed manifests remain the default (`CRYPTOPAY_AUTO_SWEEP_ENABLED=false`). For opt-in Mode B pre-sweep queue workers, isolated loopback `cryptopay-signer`, and pure-integer Gas Station operations, see [`docs/06-mode-b-auto-sweep-and-signer.md`](06-mode-b-auto-sweep-and-signer.md).

Untrusted customer deposits arrive on `[airlock]` addresses. **Never** manually sweep Airlock addresses without verifying the signed Clean-Sweep Manifest offline first — doing so risks merging a quarantined/OFAC address into your clean `[active]` Cold Vault!

### Step 1: Authenticate to Admin API & Export Signed Manifest

```bash
# Login (stores __Host-cp_admin PASETO v4 cookie in a temporary 0600 jar)
umask 077
curl -fsS -c /tmp/cp_admin.jar -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"ops_admin","password":"<PASSWORD>","totp_code":"<6-DIGIT-TOTP>"}' \
  https://pay.<domain>/admin/login

# Export strictly clean_ready_to_sweep candidates (Ed25519-signed by server)
curl -fsS -b /tmp/cp_admin.jar \
  https://pay.<domain>/admin/api/sweep-manifest \
  -o sweep-manifest.json
```

`GET /admin/api/sweep-manifest` strictly queries `airlock_status = 'clean_ready_to_sweep' AND status IN ('confirmed', 'overpaid')`. PostgreSQL's `invoices_quarantine_never_sweepable_check` makes it mathematically impossible for a `quarantined_aml_hold` invoice to appear here.

### Step 2: Verify Manifest Strictly Offline (Before Signing Any Sweep TX!)

Transfer `sweep-manifest.json` to your offline machine and run `cryptopay-offline-keygen verify-sweep-manifest` against your **pinned** `SERVER_PUBLIC_KEY_HEX` and offline Airlock `xpub`s:

```powershell
.\cryptopay-offline-keygen.exe verify-sweep-manifest `
  --server-pubkey-hex "<SERVER_PUBLIC_KEY_HEX>" `
  --manifest E:\sweep\sweep-manifest.json `
  --airlock-evm-xpub "xpub6..." `
  --airlock-tron-xpub "xpub6..."
```

This offline command enforces 4 hard checks before printing each sweepable item:
1. Matches `server_pubkey_hex` against your pinned key and verifies the Ed25519 signature (`cryptopay:sweep_manifest:v1`).
2. Rejects any item whose `airlock_status != "clean_ready_to_sweep"`.
3. Rejects any item with `risk_score >= 60`.
4. Re-derives each HD child address offline (`m/44'/60'/0'/0/{i}` for EVM, `m/44'/195'/0'/0/{i}` for TRON) and aborts if a single character differs!

### Step 3: Sweep on Hardware Wallet & Confirm in Admin API

1. Using your Airlock hardware wallet / offline signer, sweep **only** the `CLEAN_SWEEP_ITEM` paths printed above to your `[active]` Cold Vault address.
2. Once the sweep transaction is broadcast and confirmed on-chain, record `sweep_tx_hash` (length `>= 16` enforced by DB constraint `invoices_swept_requires_tx_hash_check`):

```bash
curl -fsS -b /tmp/cp_admin.jar -X POST \
  -H "Content-Type: application/json" \
  -d '{"invoice_ids":["inv_...","inv_..."],"sweep_tx_hash":"0x..."}' \
  https://pay.<domain>/admin/api/sweep-manifest/confirm

rm -f /tmp/cp_admin.jar
```

## 2. AML Quarantine Triage (`quarantined_aml_hold`)

When a deposit scores `>= 60` (`Orange`/`Red`) or triggers a Hard Veto (`OFAC`, frozen USDT/USDC, TON scam):
- `cryptopay-server` sets `status = 'quarantined_aml_hold'`, credits `aml_quarantine_escrow` (never `merchant_cold_treasury`), and fires `invoice.quarantined_aml`.
- `Accsell.Api` receives `AccsellGatewayOutcome::Unresolved` -> **order stays pending and is NOT delivered**.

### Review & Disposition

```bash
# 1. Inspect quarantined invoices and full immutable risk_assessments evidence
curl -fsS -b /tmp/cp_admin.jar https://pay.<domain>/admin/api/quarantine

# 2a. FALSE POSITIVE ONLY (verified clean after manual review):
#     Transitions invoice -> confirmed/overpaid, marks airlock clean_ready_to_sweep,
#     issues PASETO v4 receipt, and delivers webhook so Accsell fulfills the order!
curl -fsS -b /tmp/cp_admin.jar -X POST \
  -H "Content-Type: application/json" \
  -d '{"decision":"approve_clean","note":"Verified clean exchange withdrawal ticket #1234"}' \
  https://pay.<domain>/admin/api/quarantine/<invoice_id>/decision

# 2b. CONFIRMED TAINTED / SANCTIONED / SCAM FUNDS:
#     Permanently locks airlock_status = 'quarantined_burned'.
#     NEVER sweep this child address into your Clean Cold Vault!
curl -fsS -b /tmp/cp_admin.jar -X POST \
  -H "Content-Type: application/json" \
  -d '{"decision":"confirm_burned","note":"Confirmed OFAC/drainer hit; address permanently burned"}' \
  https://pay.<domain>/admin/api/quarantine/<invoice_id>/decision
```

## 3. Payment Link Kill-Switch & Financial Ledger Export

- **Instant Link Revoke (if a shareable `/l/{id}` link is leaked or abused):**
  ```bash
  curl -fsS -b /tmp/cp_admin.jar -X POST https://pay.<domain>/admin/api/links/<link_id>/revoke
  ```
- **Double-Entry Financial Ledger CSV Export:**
  ```bash
  curl -fsS -b /tmp/cp_admin.jar https://pay.<domain>/admin/api/ledger.csv -o cryptopay-ledger.csv
  ```

## 4. Zero-Downtime Wallet Rotation

1. On your offline machine, move outgoing deposit addresses from `[airlock]` (or `[active]`) into `[retired_watch_only]` and add the new addresses/`xpub`s.
2. Re-sign offline with `cryptopay-offline-keygen sign-wallets` and verify with `verify-wallets`.
3. Atomically replace `/config/wallets.toml` and `/config/wallets.toml.sig` on the VPS and restart `cryptopay-server`.
4. Keep outgoing addresses in `[retired_watch_only]` for at least **24 hours** (covering the 24h CEX late-payment grace window) before removing them in the next signed manifest.

## 5. Key Rotation & Incident Response Playbooks

### Rotating Keys

| Key | Procedure |
| --- | --- |
| **Admin Password / Lost 2FA Phone** | Run `cryptopay-server seed-admin --username <user>` inside the container (upserts new Argon2id PHC + encrypted TOTP secret) and re-enroll Authenticator app. |
| **Bridge Ed25519 Keypair** | Run `gen-ed25519 --label bridge` offline -> update `CRYPTOPAY_BRIDGE_VERIFYING_PUBKEY_HEX` on `cryptopay-server` and `Crypto__BridgePrivateKeyHex` on `Accsell.Api` together -> redeploy both. Note: rotating `BridgePrivateKeyHex` immediately invalidates any in-flight `/pay/launch` capability tokens (`CryptoLaunchToken`), which is desired during incident containment. |
| **Server Ed25519 Keypair** | Run `gen-ed25519 --label server` offline -> first settle/sweep pending receipts -> update `CRYPTOPAY_SERVER_ED25519_SEED_HEX` on `cryptopay-server` and `Crypto__ServerPublicKeyHex` on `Accsell.Api` -> redeploy both. (Invalidates active `__Host-cp_admin` cookies.) |
| **Split Master KEK (`SHARE_A` / `SHARE_B`)** | **Warning:** `admin_users.totp_secret_encrypted` is encrypted with `SplitMasterKek`. After changing Share A or Share B, immediately re-run `seed-admin` for every admin user so TOTP secrets are re-encrypted under the new KEK! |
| **Offline Root Ed25519 Key** | Only needed if the offline vault was compromised: run `init-root` on a fresh air-gapped machine, re-sign `wallets.toml`, and update `CRYPTOPAY_MERCHANT_ROOT_PUBKEY_HEX` + `Crypto__MerchantRootPublicKeyHex` simultaneously. |

### Common Operational Incidents

- **Surge of HTTP `421 Misdirected Request`:** Either an attacker pointed a phishing mirror domain at your IP (working as designed — Host-Lock blocked it!) or `CRYPTOPAY_ALLOWED_HOSTS` is missing your internal Docker hostname (`cryptopay`). Verify `CRYPTOPAY_ALLOWED_HOSTS=pay.<domain>,cryptopay`.
- **`webhook_outbox` rows stuck in `pending` / `dead_letter`:** Inspect `SELECT id, invoice_id, event_type, attempts, last_http_status, last_error FROM webhook_outbox WHERE status <> 'delivered' ORDER BY id DESC LIMIT 20;`.
  - If `last_error = 'transport_or_ssrf_blocked'`: `CRYPTOPAY_WEBHOOK_URL` was mistakenly set to an internal/RFC 1918 address — change to `https://api.<domain>/payments/crypto/webhook`.
  - Even if webhooks fail, `Accsell.Api`'s periodic verify-retry loop (`Payments__VerifyRetryMinutes=5`) polls `GET /v1/invoices/recover` and settles paid orders automatically!
- **Customer underpaid due to CEX withdrawal fee:** `cryptopay-server` marks the invoice `underpaid` (`AccsellGatewayOutcome::AmountMismatch`) and creates a linked delta top-up child invoice (`delta_topup_invoice_id`) so the customer pays only the remaining difference without losing their initial deposit.
- **Customer's exchange withdrawal arrived after the 15-minute checkout window:** Invoices retain a **24-hour late-payment grace window** (`late_grace_until`). During those 24h, `status = 'expired'` maps to `CurrentlyUnpaid` (never `CannotCollect`), so `Accsell.Api` keeps the payment recoverable; when funds land, the FSM transitions `expired -> late_payment_detected -> confirmed` and credits the order/wallet cleanly.
- **Invoice in `reorged_hold`:** Triggered only if a `>= $500` payment disappears from canonical blocks within 15 minutes of confirmation. Inspect the `chain_txs` hash on independent block explorers before taking manual action.
- **Suspected VPS Compromise:**
  1. **Funds on `[active]` Cold Vault are safe** (no spending keys on VPS).
  2. Immediately stop `cryptopay-server`, revoke exposed API/Bridge/Server keys, and verify `wallets.toml` + `wallets.toml.sig` against your offline `OFFLINE_ROOT_ED25519_PUBKEY_HEX`.
  3. Rebuild the VPS cleanly, rotate `Bridge`, `Server`, Postgres `cryptopay_app`, and `SplitMasterKek` shares, and re-seed Admin 2FA.

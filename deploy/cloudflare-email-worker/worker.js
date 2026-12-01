/**
 * CryptoPay Gateway — Hardened Cloudflare Worker Email Receipt Relay
 *
 * Security invariants:
 * - Constant-time WebCrypto HMAC-SHA256 verification (`X-CryptoPay-Signature: v1=<hex>`)
 * - Strict +/-60s timestamp replay window (`X-CryptoPay-Timestamp`)
 * - Strict 8 KiB body cap, strict bare addr-spec validation, zero CRLF/HTML injection
 * - Pinned `ALLOWED_CANONICAL_ORIGIN` check (prevents cross-domain phishing)
 * - Fixed server-authored template (zero buyer-controlled text)
 * - Supports Resend (`MAIL_PROVIDER=resend`) or Postmark (`MAIL_PROVIDER=postmark`) over TLS 1.3
 */

const MAX_BODY_BYTES = 8192;
const MAX_SKEW_SECS = 60;
const STRICT_EMAIL_RE = /^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}$/;
const STRICT_PASETO_RE = /^v4\.public\.[A-Za-z0-9_-]{40,2048}(?:\.[A-Za-z0-9_-]{1,512})?$/;
const STRICT_IDEM_RE = /^[A-Za-z0-9:_-]{4,128}$/;

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
};

function jsonResp(status, body) {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function sanitizeLine(value, maxLen = 128) {
  return String(value ?? "")
    .replace(/[\r\n\t\0<>]/g, "")
    .trim()
    .slice(0, maxLen);
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function verifyHmac(secretHex, timestamp, rawBody, sigHeader) {
  if (!sigHeader || !sigHeader.startsWith("v1=")) return false;
  const sigBytes = hexToBytes(sigHeader.slice(3).trim());
  const keyBytes = hexToBytes((secretHex || "").trim());
  if (!sigBytes || !keyBytes || keyBytes.length < 32) return false;

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const data = new TextEncoder().encode(`${timestamp}.${rawBody}`);
  return crypto.subtle.verify("HMAC", key, sigBytes, data);
}

function buildReceiptEmail(payload, pinnedOrigin, paseto) {
  const merchant = sanitizeLine(payload.merchant_name, 80) || "Merchant";
  const invoiceId = sanitizeLine(payload.invoice_id, 64);
  const amount = sanitizeLine(payload.display_amount, 48);
  const chain = sanitizeLine(payload.chain, 32).toUpperCase();
  const asset = sanitizeLine(payload.asset, 16).toUpperCase();
  const confirmedAt = sanitizeLine(payload.confirmed_at, 40);
  const isFa = payload.lang === "fa";

  const subject = isFa
    ? `رسید تاییدشده پرداخت ${invoiceId} | ${merchant}`
    : `Verified Payment Receipt ${invoiceId} | ${merchant}`;

  const text = isFa
    ? [
        `رسید رمزنگاری‌شده پرداخت — ${merchant}`,
        "",
        `شناسه فاکتور: ${invoiceId}`,
        `مبلغ تاییدشده: ${amount} (${asset} / ${chain})`,
        `زمان تایید (UTC): ${confirmedAt}`,
        `دامنه رسمی: ${pinnedOrigin}`,
        "",
        `توکن رسید PASETO v4:`,
        paseto,
        "",
        `هشدار ضد فیشینگ: این ایمیل صرفاً رسید پرداخت تاییدشده است.`,
        `هرگز به آدرس‌های ارسال‌شده در ایمیل وجهی واریز نکنید و همیشه آدرس ${pinnedOrigin} را بررسی کنید.`,
      ].join("\n")
    : [
        `Cryptographic Payment Receipt — ${merchant}`,
        "",
        `Invoice ID: ${invoiceId}`,
        `Confirmed Amount: ${amount} (${asset} / ${chain})`,
        `Confirmed At (UTC): ${confirmedAt}`,
        `Official Origin: ${pinnedOrigin}`,
        "",
        `PASETO v4 Signed Receipt:`,
        paseto,
        "",
        `Anti-Phishing Notice: This email is a read-only receipt for a confirmed payment.`,
        `Never send funds to addresses received by email, and always verify ${pinnedOrigin}.`,
      ].join("\n");

  const dir = isFa ? "rtl" : "ltr";
  const html = `<!doctype html><html dir="${dir}"><body style="margin:0;padding:20px;background:#f4f6f9;font-family:system-ui,-apple-system,sans-serif;color:#111827"><div style="max-width:520px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px"><h2 style="margin:0 0 12px;font-size:16px">${escapeHtml(subject)}</h2><p style="margin:6px 0;font-size:13px"><b>${isFa ? "شناسه فاکتور" : "Invoice"}:</b> <code>${escapeHtml(invoiceId)}</code></p><p style="margin:6px 0;font-size:13px"><b>${isFa ? "مبلغ" : "Amount"}:</b> ${escapeHtml(amount)} (${escapeHtml(asset)} / ${escapeHtml(chain)})</p><p style="margin:6px 0;font-size:13px"><b>${isFa ? "زمان تایید" : "Confirmed"}:</b> ${escapeHtml(confirmedAt)}</p><p style="margin:6px 0;font-size:13px"><b>${isFa ? "دامنه رسمی" : "Official Domain"}:</b> ${escapeHtml(pinnedOrigin)}</p><div style="margin:14px 0;padding:10px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;font:11px/1.4 monospace;word-break:break-all">${escapeHtml(paseto)}</div><p style="margin:12px 0 0;font-size:11px;color:#4b5563">${escapeHtml(isFa ? `هشدار ضد فیشینگ: این ایمیل فقط رسید است. هرگز به آدرس ولت درون ایمیل واریز نکنید و فقط از ${pinnedOrigin} استفاده کنید.` : `Anti-Phishing: Read-only receipt. Never pay wallet addresses received by email; verify ${pinnedOrigin}.`)}</p></div></body></html>`;

  return { subject, text, html };
}

async function sendViaProvider(env, { from, to, subject, text, html, idempotencyKey }) {
  const provider = (env.MAIL_PROVIDER || "resend").toLowerCase();
  const signal = AbortSignal.timeout(7000);
  if (provider === "postmark") {
    return fetch("https://api.postmarkapp.com/email", {
      method: "POST",
      signal,
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Postmark-Server-Token": env.MAIL_API_KEY,
      },
      body: JSON.stringify({
        From: from,
        To: to,
        Subject: subject,
        TextBody: text,
        HtmlBody: html,
        MessageStream: "outbound",
      }),
    });
  }
  // Default: Resend transactional API (DKIM/SPF/DMARC verified on Cloudflare DNS)
  const headers = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${env.MAIL_API_KEY}`,
  };
  if (idempotencyKey) {
    headers["Idempotency-Key"] = idempotencyKey;
  }
  return fetch("https://api.resend.com/emails", {
    method: "POST",
    signal,
    headers,
    body: JSON.stringify({ from, to: [to], subject, text, html }),
  });
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return jsonResp(405, { error: "method_not_allowed" });
    }
    const contentLength = Number(request.headers.get("content-length") || "0");
    if (contentLength > MAX_BODY_BYTES) {
      return jsonResp(413, { error: "payload_too_large" });
    }
    const rawBody = await request.text();
    if (new TextEncoder().encode(rawBody).byteLength > MAX_BODY_BYTES) {
      return jsonResp(413, { error: "payload_too_large" });
    }

    const tsRaw = request.headers.get("X-CryptoPay-Timestamp") || "";
    const sig = request.headers.get("X-CryptoPay-Signature") || "";
    const ts = Number.parseInt(tsRaw, 10);
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(ts) || Math.abs(now - ts) > MAX_SKEW_SECS) {
      return jsonResp(401, { error: "timestamp_expired" });
    }

    const valid = await verifyHmac(env.CRYPTOPAY_EMAIL_HMAC_SECRET, tsRaw, rawBody, sig);
    if (!valid) {
      return jsonResp(401, { error: "invalid_signature" });
    }

    let payload;
    try {
      payload = JSON.parse(rawBody);
    } catch {
      return jsonResp(400, { error: "invalid_json" });
    }

    if (!payload || payload.schema_version !== 1) {
      return jsonResp(400, { error: "unsupported_schema" });
    }
    const to = typeof payload.to === "string" ? payload.to.trim() : "";
    if (to.length < 6 || to.length > 254 || !STRICT_EMAIL_RE.test(to) || to.includes("..")) {
      return jsonResp(400, { error: "invalid_recipient" });
    }

    const pinnedOrigin = String(env.ALLOWED_CANONICAL_ORIGIN || "").trim().replace(/\/+$/, "");
    const gotOrigin = String(payload.canonical_origin || "").trim().replace(/\/+$/, "");
    if (!pinnedOrigin.startsWith("https://") || gotOrigin.toLowerCase() !== pinnedOrigin.toLowerCase()) {
      return jsonResp(403, { error: "origin_mismatch" });
    }

    const from = String(env.MAIL_FROM || "").trim();
    if (!STRICT_EMAIL_RE.test(from) || !String(env.MAIL_API_KEY || "").trim()) {
      return jsonResp(500, { error: "relay_misconfigured" });
    }

    const pasetoRaw = typeof payload.paseto_receipt === "string" ? payload.paseto_receipt.trim() : "";
    if (!STRICT_PASETO_RE.test(pasetoRaw)) {
      return jsonResp(400, { error: "invalid_paseto_receipt" });
    }

    const rawIdem = (request.headers.get("X-CryptoPay-Idempotency-Key") || "").trim();
    const idempotencyKey = STRICT_IDEM_RE.test(rawIdem) ? rawIdem : "";

    const email = buildReceiptEmail(payload, pinnedOrigin, pasetoRaw);
    const upstream = await sendViaProvider(env, { from, to, idempotencyKey, ...email });
    if (!upstream.ok) {
      return jsonResp(502, { error: "upstream_mail_error" });
    }
    return jsonResp(200, { ok: true });
  },
};

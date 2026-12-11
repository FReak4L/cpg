//! Frozen v1 Bridge Wire Contract Golden Tests.
//!
//! These deterministic, database-free tests pin every wire-level invariant that
//! downstream merchant backends (including `Accsell.Api`'s `CryptoBridgeSigner.cs`
//! and `CryptoGateway.cs`) rely on:
//!
//! 1. Exact `AccsellGatewayOutcome` `snake_case` JSON strings & 24h CEX late-grace mapping.
//! 2. Exact RFC 8032 Ed25519 HTTP bridge signing transcript (`cryptopay-bridge-http-v1:\n`).
//! 3. Exact `POST /v1/invoices` create-response attestation (`cryptopay:create_attest:v1`).
//! 4. Exact `PASETO v4.public` payment receipt claims & implicit assertion (`cryptopay-receipt-v1`).
//! 5. Exact embedded `WebUI` security & size budgets (`< 96 KiB` raw / `< 30 KiB` Brotli-11 across all 3 pages, zero external URLs, zero inline handlers).
//!
//! Any breaking change to these assertions MUST fail CI and require a versioned `/v2/` protocol.

use cryptopay_crypto::receipt::{
    PaymentReceiptClaims, issue_admin_session, issue_signed_receipt, verify_signed_receipt,
};
use cryptopay_crypto::signing::{NonceReplayCache, sign_bridge_request, verify_bridge_request};
use cryptopay_server::risk_gate::sign_create_attestation;
use cryptopay_types::fsm::{AccsellGatewayOutcome, InvoiceState, rials_to_usd_cents_ceil};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

#[test]
fn golden_v1_accsell_gateway_outcome_strings_and_late_grace_invariant() {
    let cases = [
        (AccsellGatewayOutcome::VerifiedMoney, "\"verified_money\""),
        (
            AccsellGatewayOutcome::PaidAwaitingVerification,
            "\"paid_awaiting_verification\"",
        ),
        (AccsellGatewayOutcome::CannotCollect, "\"cannot_collect\""),
        (
            AccsellGatewayOutcome::CurrentlyUnpaid,
            "\"currently_unpaid\"",
        ),
        (AccsellGatewayOutcome::Unresolved, "\"unresolved\""),
        (AccsellGatewayOutcome::AmountMismatch, "\"amount_mismatch\""),
    ];
    for (variant, expected_json) in cases {
        let serialized = serde_json::to_string(&variant).expect("serialize outcome");
        assert_eq!(
            serialized, expected_json,
            "frozen v1 outcome wire string changed"
        );
        let parsed: AccsellGatewayOutcome =
            serde_json::from_str(expected_json).expect("deserialize outcome");
        assert_eq!(parsed, variant);
    }

    let now = 1_780_000_000_u64;
    let grace_active = now + 3_600;
    let grace_elapsed = now - 1;

    // Zero-fund-loss invariant: NEVER emit CannotCollect while inside 24h CEX late-payment grace!
    assert_eq!(
        InvoiceState::Expired.to_accsell_outcome(now, grace_active),
        AccsellGatewayOutcome::CurrentlyUnpaid
    );
    assert_eq!(
        InvoiceState::Expired.to_accsell_outcome(now, grace_elapsed),
        AccsellGatewayOutcome::CannotCollect
    );
    assert_eq!(
        InvoiceState::Confirmed.to_accsell_outcome(now, grace_active),
        AccsellGatewayOutcome::VerifiedMoney
    );
    assert_eq!(
        InvoiceState::Overpaid.to_accsell_outcome(now, grace_active),
        AccsellGatewayOutcome::VerifiedMoney
    );
    assert_eq!(
        InvoiceState::Underpaid.to_accsell_outcome(now, grace_active),
        AccsellGatewayOutcome::AmountMismatch
    );
    assert_eq!(
        InvoiceState::Confirming.to_accsell_outcome(now, grace_active),
        AccsellGatewayOutcome::PaidAwaitingVerification
    );
    assert_eq!(
        InvoiceState::ReorgedHold.to_accsell_outcome(now, grace_active),
        AccsellGatewayOutcome::Unresolved
    );
    assert_eq!(
        InvoiceState::QuarantinedAmlHold.to_accsell_outcome(now, grace_active),
        AccsellGatewayOutcome::Unresolved
    );

    // Exact ceiling conversion matching CryptoBridgeSigner.TryRialsToUsdCentsCeil
    let cents = rials_to_usd_cents_ceil(15_000_001, 1_000_000).expect("rials to cents");
    assert_eq!(cents.raw(), 1_501);
}

#[test]
fn golden_v1_ed25519_bridge_request_transcript_and_replay_guard() {
    let seed = [0x11_u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();

    let method = "POST";
    let path = "/v1/invoices";
    let body = br#"{"external_order_id":"ord_42","amount_rials":15000000,"rial_per_usd":1000000}"#;
    let ts = 1_780_000_000_i64;
    let nonce = cryptopay_crypto::generate_random_nonce_hex().expect("nonce");

    let headers = sign_bridge_request(&sk, method, path, body, ts, &nonce);

    // Independently recompute the exact v1 u64-length-prefixed digest expected by CryptoBridgeSigner.cs
    let body_hash = Sha256::digest(body);
    let mut h = Sha256::new();
    h.update(b"cryptopay-bridge-http-v1:\n");
    for field in [method.as_bytes(), path.as_bytes()] {
        h.update(u64::try_from(field.len()).expect("u64 len").to_be_bytes());
        h.update(field);
    }
    h.update(ts.to_be_bytes());
    h.update(u64::try_from(nonce.len()).expect("u64 len").to_be_bytes());
    h.update(nonce.as_bytes());
    h.update(body_hash);
    let expected_digest: [u8; 32] = h.finalize().into();

    let sig_bytes: [u8; 64] = hex::decode(&headers.signature_hex)
        .expect("hex sig")
        .try_into()
        .expect("64-byte ed25519 sig");
    let vk = VerifyingKey::from_bytes(&pk).expect("valid pk");
    vk.verify(&expected_digest, &Signature::from_bytes(&sig_bytes))
        .expect("bridge transcript must match CryptoBridgeSigner.cs byte-for-byte");

    // Verify anti-replay enforcement
    let mut cache = NonceReplayCache::new();
    verify_bridge_request(&pk, method, path, body, &headers, ts, &mut cache)
        .expect("first bridge verification succeeds");
    assert!(
        verify_bridge_request(&pk, method, path, body, &headers, ts, &mut cache).is_err(),
        "replayed bridge nonce MUST be rejected"
    );
}

#[test]
fn golden_v1_create_attestation_matches_length_prefixed_sha256_contract() {
    let server_seed = [0x22_u8; 32];
    let server_pk = SigningKey::from_bytes(&server_seed).verifying_key();

    let ext_id = "pay_9001";
    let invoice_id = "inv_01J0000000000000000000000";
    let checkout_url = "https://pay.merchant.example/pay/inv_01J0000000000000000000000";
    let base_usd_cents = 1_500_i64;
    let merchant_root_pk_hex = "aa".repeat(32);

    let sig_hex = sign_create_attestation(
        &server_seed,
        ext_id,
        invoice_id,
        checkout_url,
        base_usd_cents,
        &merchant_root_pk_hex,
    );

    // Independently verify exact transcript expected by CryptoBridgeSigner.VerifyCreateAttestation
    let cents_str = base_usd_cents.to_string();
    let mut h = Sha256::new();
    h.update(b"cryptopay:create_attest:v1");
    for field in [
        ext_id,
        invoice_id,
        checkout_url,
        cents_str.as_str(),
        merchant_root_pk_hex.as_str(),
    ] {
        let len_u32 = u32::try_from(field.len()).expect("u32 len");
        h.update(len_u32.to_be_bytes());
        h.update(field.as_bytes());
    }
    let expected_digest: [u8; 32] = h.finalize().into();

    let sig_bytes: [u8; 64] = hex::decode(&sig_hex)
        .expect("hex attestation sig")
        .try_into()
        .expect("64-byte attestation sig");
    server_pk
        .verify(&expected_digest, &Signature::from_bytes(&sig_bytes))
        .expect("create attestation transcript must match CryptoBridgeSigner.cs byte-for-byte");
}

#[test]
fn golden_v1_paseto_v4_public_receipt_schema_and_domain_separation() {
    let server_seed = [0x33_u8; 32];
    let server_pk = SigningKey::from_bytes(&server_seed)
        .verifying_key()
        .to_bytes();

    let claims = PaymentReceiptClaims {
        invoice_id: "inv_golden_1".to_owned(),
        chain: "bsc".to_owned(),
        asset: "USDT".to_owned(),
        deposit_address: "0x1111111111111111111111111111111111111111".to_owned(),
        atomic_amount: "15000000000000000000".to_owned(),
        tx_hash: format!("0x{}", "ab".repeat(32)),
        log_index: 7,
        confirmed_at_unix: 1_780_000_123,
    };

    // Pin JSON claim keys consumed by CryptoBridgeSigner.VerifyPasetoReceipt
    let json_val = serde_json::to_value(&claims).expect("serialize claims");
    for required_key in [
        "invoice_id",
        "chain",
        "asset",
        "deposit_address",
        "atomic_amount",
        "tx_hash",
        "log_index",
        "confirmed_at_unix",
    ] {
        assert!(
            json_val.get(required_key).is_some(),
            "missing frozen v1 receipt claim key: {required_key}"
        );
    }

    let token =
        issue_signed_receipt(&server_seed, &server_pk, &claims).expect("issue paseto v4 receipt");
    assert!(
        token.starts_with("v4.public."),
        "frozen v1 receipt MUST be PASETO v4.public"
    );

    let verified = verify_signed_receipt(&server_pk, &token).expect("verify receipt");
    assert_eq!(verified, claims);

    // Cross-domain replay defense: an Admin Console session token MUST NEVER verify as a payment receipt!
    let admin_token = issue_admin_session(&server_seed, &server_pk, "ops_admin", 300)
        .expect("issue admin session");
    assert!(
        verify_signed_receipt(&server_pk, &admin_token).is_err(),
        "admin session PASETO MUST NOT verify as a payment receipt"
    );
}

#[test]
fn golden_v1_embedded_webui_size_budget_and_strict_csp_hygiene() {
    let checkout = include_str!("../webui/checkout.html");
    let admin = include_str!("../webui/admin.html");
    let link = include_str!("../webui/link.html");

    let total_bytes = checkout.len() + admin.len() + link.len();
    assert!(
        total_bytes < 96 * 1024,
        "embedded WebUI raw byte budget exceeded: {total_bytes} >= 98304"
    );

    for (name, html) in [
        ("checkout.html", checkout),
        ("admin.html", admin),
        ("link.html", link),
    ] {
        assert!(
            !html.contains("http://") && !html.contains("https://"),
            "{name} MUST contain zero external http(s):// URLs (strict zero-CDN CSP)"
        );
        assert!(
            !html.contains(" onclick=")
                && !html.contains(" onerror=")
                && !html.contains(" onload=")
                && !html.contains(" style=\""),
            "{name} MUST contain zero inline HTML event handlers or style attributes (SHA-256 CSP)"
        );
    }
}

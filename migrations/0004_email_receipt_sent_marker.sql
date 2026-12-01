-- ============================================================================
-- CryptoPay Gateway — Migration 0004: Durable Zero-PII Email Receipt Marker
-- Records ONLY a timestamp marker (never an email address) so confirmed
-- invoices enforce a durable, restart-safe, once-per-invoice receipt cap.
-- ============================================================================

ALTER TABLE invoices
    ADD COLUMN IF NOT EXISTS email_receipt_sent_at TIMESTAMPTZ;

INSERT INTO schema_migrations (version)
VALUES ('0004_email_receipt_sent_marker')
ON CONFLICT (version) DO NOTHING;

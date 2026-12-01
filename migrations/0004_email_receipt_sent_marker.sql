-- ============================================================================
-- CryptoPay Gateway — Migration 0004: Durable Zero-PII Email Receipt Lease & Marker
-- Records ONLY timestamps (never email addresses):
--   - email_receipt_claimed_at: recoverable 120s in-progress dispatch lease
--   - email_receipt_sent_at: finalized durable once-per-invoice delivery marker
-- ============================================================================

ALTER TABLE invoices
    ADD COLUMN IF NOT EXISTS email_receipt_claimed_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS email_receipt_sent_at TIMESTAMPTZ;

INSERT INTO schema_migrations (version)
VALUES ('0004_email_receipt_sent_marker')
ON CONFLICT (version) DO NOTHING;

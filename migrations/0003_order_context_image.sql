-- ============================================================================
-- Accsell Self-Hosted Crypto Gateway — Migration 0003: Order Context Image URL
-- Additive, idempotent migration storing an optional validated product
-- thumbnail URL for the checkout Order Context card.
-- ============================================================================

ALTER TABLE invoices
    ADD COLUMN IF NOT EXISTS order_context_image_url TEXT
        CHECK (order_context_image_url IS NULL OR char_length(order_context_image_url) <= 512);

INSERT INTO schema_migrations (version)
VALUES ('0003_order_context_image')
ON CONFLICT (version) DO NOTHING;

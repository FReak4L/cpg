-- Migration 0005: sub-cent micro-slots, live network fee accounting, renewal bounds, and 7-chain scan cursors.

BEGIN;

ALTER TABLE invoices
    DROP CONSTRAINT IF EXISTS invoices_rail_switch_count_check;

ALTER TABLE invoices
    ADD CONSTRAINT invoices_rail_switch_count_check
    CHECK (rail_switch_count BETWEEN 0 AND 15) NOT VALID;

ALTER TABLE invoices
    ADD COLUMN IF NOT EXISTS renew_count SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS network_fee_usd_cents BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS network_fee_atomic NUMERIC(38, 0) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS fee_source TEXT;

ALTER TABLE invoices
    DROP CONSTRAINT IF EXISTS invoices_renew_count_check,
    DROP CONSTRAINT IF EXISTS invoices_network_fee_usd_cents_check,
    DROP CONSTRAINT IF EXISTS invoices_network_fee_atomic_check,
    DROP CONSTRAINT IF EXISTS invoices_fee_source_check;

ALTER TABLE invoices
    ADD CONSTRAINT invoices_renew_count_check CHECK (renew_count BETWEEN 0 AND 10) NOT VALID,
    ADD CONSTRAINT invoices_network_fee_usd_cents_check CHECK (network_fee_usd_cents >= 0) NOT VALID,
    ADD CONSTRAINT invoices_network_fee_atomic_check CHECK (network_fee_atomic >= 0) NOT VALID,
    ADD CONSTRAINT invoices_fee_source_check CHECK (fee_source IS NULL OR fee_source IN ('live_rpc', 'fallback_estimate')) NOT VALID;

ALTER TABLE ledger_entries
    DROP CONSTRAINT IF EXISTS ledger_entries_account_check;

ALTER TABLE ledger_entries
    ADD CONSTRAINT ledger_entries_account_check CHECK (account IN (
        'customer_receivable',
        'merchant_cold_treasury',
        'tolerance_dust_adjustment',
        'overpaid_credit_due',
        'reorg_suspense',
        'aml_quarantine_escrow',
        'aml_burned_loss',
        'network_fee_reserve'
    )) NOT VALID;

CREATE TABLE IF NOT EXISTS chain_scan_cursors (
    chain               TEXT NOT NULL CHECK (chain IN ('tron','ton','bsc','arbitrum','base','polygon','ethereum')),
    deposit_address     TEXT NOT NULL,
    last_block          BIGINT NOT NULL DEFAULT 0 CHECK (last_block >= 0),
    last_ton_lt         BIGINT NOT NULL DEFAULT 0 CHECK (last_ton_lt >= 0),
    last_tron_ts_ms     BIGINT NOT NULL DEFAULT 0 CHECK (last_tron_ts_ms >= 0),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (chain, deposit_address)
);

INSERT INTO schema_migrations (version)
VALUES ('0005_v014_micro_slots_and_cursors')
ON CONFLICT (version) DO NOTHING;

COMMIT;

-- Validate constraints in a separate statement after releasing the ALTER TABLE ACCESS EXCLUSIVE lock.
ALTER TABLE invoices
    VALIDATE CONSTRAINT invoices_rail_switch_count_check,
    VALIDATE CONSTRAINT invoices_renew_count_check,
    VALIDATE CONSTRAINT invoices_network_fee_usd_cents_check,
    VALIDATE CONSTRAINT invoices_network_fee_atomic_check,
    VALIDATE CONSTRAINT invoices_fee_source_check;

ALTER TABLE ledger_entries
    VALIDATE CONSTRAINT ledger_entries_account_check;

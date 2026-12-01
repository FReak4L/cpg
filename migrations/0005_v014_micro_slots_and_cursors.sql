-- CryptoPay v0.1.4 Hardening Migration:
-- 1. Persistent per-address blockchain scan cursors (`chain_scan_cursors`) covering all 7 chains
--    (immune to sub-second Base 0.20s / BSC 0.44s block times and >25 active invoice bursts).
-- 2. Bounded invoice renewals (`renew_count <= 3` in app logic) preventing HD gap-limit / slot abuse.
-- 3. Raised pre-payment rail switch ceiling (`0..=15`) matching `MAX_RAIL_SWITCHES`.

BEGIN;

ALTER TABLE invoices
    DROP CONSTRAINT IF EXISTS invoices_rail_switch_count_check;

ALTER TABLE invoices
    ADD CONSTRAINT invoices_rail_switch_count_check
    CHECK (rail_switch_count BETWEEN 0 AND 15);

ALTER TABLE invoices
    ADD COLUMN IF NOT EXISTS renew_count SMALLINT NOT NULL DEFAULT 0
    CHECK (renew_count BETWEEN 0 AND 10);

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

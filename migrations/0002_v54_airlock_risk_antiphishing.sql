-- Accsell Standalone Zero-CEX Crypto Payment Gateway — v5.4 Additive Migration
-- Clean-Funds Airlock HD Isolation, Immutable Risk Assessments, Local Threat-Intel Tables,
-- Verified CEX Hot-Wallet Allowlist, Two-Way Anti-Phishing & Hardened Payment Links.

BEGIN;

-- 0. Migration ledger (idempotent tracking)
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     TEXT PRIMARY KEY,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1. Extend invoices FSM & Airlock/Risk/Anti-Phishing columns
ALTER TABLE invoices DROP CONSTRAINT IF EXISTS invoices_status_check;
ALTER TABLE invoices ADD CONSTRAINT invoices_status_check CHECK (status IN (
    'created',
    'awaiting_payment',
    'detected_unconfirmed',
    'confirming',
    'confirmed',
    'underpaid',
    'overpaid',
    'expired',
    'late_payment_detected',
    'reorged_hold',
    'quarantined_aml_hold'
));

ALTER TABLE invoices
    ADD COLUMN IF NOT EXISTS airlock_mode TEXT NOT NULL DEFAULT 'static_pool'
        CHECK (airlock_mode IN ('hd_per_invoice', 'airlock_pool', 'static_pool')),
    ADD COLUMN IF NOT EXISTS airlock_status TEXT NOT NULL DEFAULT 'pending_screening'
        CHECK (airlock_status IN ('pending_screening', 'clean_ready_to_sweep', 'quarantined_burned', 'swept_to_cold')),
    ADD COLUMN IF NOT EXISTS risk_score SMALLINT
        CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
    ADD COLUMN IF NOT EXISTS order_context_title TEXT
        CHECK (order_context_title IS NULL OR char_length(order_context_title) <= 160),
    ADD COLUMN IF NOT EXISTS masked_buyer_hint TEXT
        CHECK (masked_buyer_hint IS NULL OR char_length(masked_buyer_hint) <= 64),
    ADD COLUMN IF NOT EXISTS creator_ip_hash TEXT,
    ADD COLUMN IF NOT EXISTS sweep_tx_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_invoices_airlock_sweep
    ON invoices (airlock_status, chain, asset)
    WHERE airlock_status = 'clean_ready_to_sweep' AND status IN ('confirmed', 'overpaid');

CREATE INDEX IF NOT EXISTS idx_invoices_quarantine
    ON invoices (created_at DESC)
    WHERE status = 'quarantined_aml_hold';

-- Mathematical DB-level Zero-Contamination Guards:
-- 1) No two `hd_per_invoice` Airlock invoices can EVER share the same deposit address
--    (lowercased for EVM cross-chain isolation, case-preserving for TRON Base58 / TON Base64).
CREATE UNIQUE INDEX IF NOT EXISTS idx_invoices_airlock_hd_address_unique
    ON invoices ((CASE WHEN chain IN ('tron', 'ton') THEN deposit_address ELSE lower(deposit_address) END))
    WHERE airlock_mode = 'hd_per_invoice' AND deposit_address IS NOT NULL;

-- 2) A quarantined AML invoice can NEVER simultaneously be marked clean_ready_to_sweep or swept_to_cold.
ALTER TABLE invoices DROP CONSTRAINT IF EXISTS invoices_quarantine_never_sweepable_check;
ALTER TABLE invoices ADD CONSTRAINT invoices_quarantine_never_sweepable_check CHECK (
    status <> 'quarantined_aml_hold'
    OR airlock_status IN ('pending_screening', 'quarantined_burned')
);

-- 3) Marking an Airlock address swept_to_cold REQUIRES a recorded on-chain sweep_tx_hash.
ALTER TABLE invoices DROP CONSTRAINT IF EXISTS invoices_swept_requires_tx_hash_check;
ALTER TABLE invoices ADD CONSTRAINT invoices_swept_requires_tx_hash_check CHECK (
    airlock_status <> 'swept_to_cold'
    OR (sweep_tx_hash IS NOT NULL AND char_length(sweep_tx_hash) >= 16)
);

-- 1b. Extend append-only ledger_entries account CHECK with isolated aml_quarantine_escrow
--     so quarantined deposits NEVER credit merchant_cold_treasury!
ALTER TABLE ledger_entries DROP CONSTRAINT IF EXISTS ledger_entries_account_check;
ALTER TABLE ledger_entries ADD CONSTRAINT ledger_entries_account_check CHECK (account IN (
    'customer_receivable',
    'merchant_cold_treasury',
    'tolerance_dust_adjustment',
    'overpaid_credit_due',
    'reorg_suspense',
    'aml_quarantine_escrow'
));

-- 2. Extend webhook_outbox event types for AML Quarantine alerts
ALTER TABLE webhook_outbox DROP CONSTRAINT IF EXISTS webhook_outbox_event_type_check;
ALTER TABLE webhook_outbox ADD CONSTRAINT webhook_outbox_event_type_check CHECK (event_type IN (
    'invoice.detected',
    'invoice.confirmed',
    'invoice.underpaid',
    'invoice.overpaid',
    'invoice.expired',
    'invoice.late_payment',
    'invoice.reorged_hold',
    'invoice.quarantined_aml'
));

-- 3. Harden payment_links (paid_uses separation, amount bounds, allowed rails, instant revoke kill-switch)
ALTER TABLE payment_links
    ADD COLUMN IF NOT EXISTS min_usd_cents BIGINT NOT NULL DEFAULT 100
        CHECK (min_usd_cents BETWEEN 100 AND 100000000),
    ADD COLUMN IF NOT EXISTS max_usd_cents BIGINT NOT NULL DEFAULT 10000000
        CHECK (max_usd_cents BETWEEN 100 AND 100000000),
    ADD COLUMN IF NOT EXISTS paid_uses INTEGER NOT NULL DEFAULT 0
        CHECK (paid_uses >= 0),
    ADD COLUMN IF NOT EXISTS max_active_unpaid INTEGER NOT NULL DEFAULT 3
        CHECK (max_active_unpaid BETWEEN 1 AND 50),
    ADD COLUMN IF NOT EXISTS allowed_rails TEXT[],
    ADD COLUMN IF NOT EXISTS require_pre_screen BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

ALTER TABLE payment_links DROP CONSTRAINT IF EXISTS payment_links_min_max_check;
ALTER TABLE payment_links ADD CONSTRAINT payment_links_min_max_check
    CHECK (max_usd_cents >= min_usd_cents);

-- Replace v5.3 `used_count <= max_uses` check with `paid_uses <= max_uses` so unpaid link opens
-- never exhaust `max_uses`, while PostgreSQL still enforces the strict settled-payment cap!
ALTER TABLE payment_links DROP CONSTRAINT IF EXISTS payment_links_check;
ALTER TABLE payment_links DROP CONSTRAINT IF EXISTS payment_links_paid_uses_cap_check;
ALTER TABLE payment_links ADD CONSTRAINT payment_links_paid_uses_cap_check
    CHECK (max_uses IS NULL OR paid_uses <= max_uses);

-- 4. Atomic watch-only HD derivation counters (EVM m/44'/60'/0'/0/i, TRON m/44'/195'/0'/0/i, TON subwallet_id)
CREATE TABLE IF NOT EXISTS hd_derivation_counters (
    chain_family    TEXT PRIMARY KEY CHECK (chain_family IN ('evm', 'tron', 'ton')),
    next_index      INTEGER NOT NULL DEFAULT 0 CHECK (next_index >= 0),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO hd_derivation_counters (chain_family, next_index)
VALUES ('evm', 0), ('tron', 0), ('ton', 1)
ON CONFLICT (chain_family) DO NOTHING;

-- 5. Append-only immutable Risk Assessments ledger (forensic audit trail of every 0..=100 score!)
CREATE TABLE IF NOT EXISTS risk_assessments (
    id              BIGSERIAL PRIMARY KEY,
    invoice_id      TEXT REFERENCES invoices(id) ON DELETE RESTRICT,
    phase           TEXT NOT NULL CHECK (phase IN ('pre_screen', 'post_deposit', 'manual_review')),
    chain           TEXT NOT NULL CHECK (chain IN ('tron', 'ton', 'bsc', 'arbitrum', 'base', 'polygon', 'ethereum')),
    sender_address  TEXT,
    score           SMALLINT NOT NULL CHECK (score BETWEEN 0 AND 100),
    band            TEXT NOT NULL CHECK (band IN ('green', 'yellow', 'orange', 'red')),
    hard_veto       BOOLEAN NOT NULL DEFAULT FALSE,
    reasons_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
    sources_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS trg_risk_assessments_immutable ON risk_assessments;
CREATE TRIGGER trg_risk_assessments_immutable
    BEFORE UPDATE OR DELETE ON risk_assessments
    FOR EACH ROW EXECUTE FUNCTION forbid_immutable_mutation();

CREATE INDEX IF NOT EXISTS idx_risk_assessments_invoice
    ON risk_assessments (invoice_id, created_at DESC);

-- 6. Local PG16 Threat-Intel Tables (backed by 256 KiB in-RAM ArcSwap Bloom Filter!)
CREATE TABLE IF NOT EXISTS threat_addresses (
    chain_family    TEXT NOT NULL CHECK (chain_family IN ('evm', 'tron', 'ton')),
    address_norm    TEXT NOT NULL,
    category        TEXT NOT NULL CHECK (category IN ('ofac', 'frozen', 'scam', 'drainer', 'mixer', 'hack', 'ransomware')),
    source          TEXT NOT NULL,
    confidence      SMALLINT NOT NULL DEFAULT 100 CHECK (confidence BETWEEN 1 AND 100),
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (chain_family, address_norm, source)
);

CREATE INDEX IF NOT EXISTS idx_threat_addresses_lookup
    ON threat_addresses (chain_family, address_norm);

CREATE TABLE IF NOT EXISTS threat_domains (
    domain_norm     TEXT NOT NULL,
    category        TEXT NOT NULL CHECK (category IN ('phishing', 'drainer', 'malware')),
    source          TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (domain_norm, source)
);

CREATE INDEX IF NOT EXISTS idx_threat_domains_lookup
    ON threat_domains (domain_norm);

CREATE TABLE IF NOT EXISTS threat_ip_cidrs (
    cidr            INET NOT NULL,
    category        TEXT NOT NULL CHECK (category IN ('malicious', 'spamhaus_drop', 'tor_exit', 'proxy')),
    source          TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (cidr, source)
);

CREATE INDEX IF NOT EXISTS idx_threat_ip_cidrs_gist
    ON threat_ip_cidrs USING GIST (cidr inet_ops);

-- 7. Verified CEX Hot-Wallet Allowlist (prevents false-positive blocking of Nobitex/Binance/OKX buyers!)
CREATE TABLE IF NOT EXISTS cex_allowlist (
    chain_family    TEXT NOT NULL CHECK (chain_family IN ('evm', 'tron', 'ton')),
    address_norm    TEXT NOT NULL,
    exchange_name   TEXT NOT NULL,
    source          TEXT NOT NULL,
    verified        BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (chain_family, address_norm)
);

-- 8. Threat Feed Sync State & Optional Encrypted Commercial KYT Providers
CREATE TABLE IF NOT EXISTS threat_feed_sync_state (
    feed_name       TEXT PRIMARY KEY,
    source_url      TEXT NOT NULL CHECK (source_url LIKE 'https://%'),
    license_tag     TEXT NOT NULL,
    record_count    INTEGER NOT NULL DEFAULT 0 CHECK (record_count >= 0),
    last_etag       TEXT,
    last_synced_at  TIMESTAMPTZ,
    last_error      TEXT
);

CREATE TABLE IF NOT EXISTS kyt_providers (
    provider_name       TEXT PRIMARY KEY CHECK (provider_name IN ('amlbot', 'misttrack', 'goplus')),
    enabled             BOOLEAN NOT NULL DEFAULT FALSE,
    min_usd_cents       BIGINT NOT NULL DEFAULT 10000 CHECK (min_usd_cents >= 0),
    api_endpoint        TEXT NOT NULL CHECK (api_endpoint LIKE 'https://%'),
    api_key_encrypted   BYTEA,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO schema_migrations (version)
VALUES ('0001_init'), ('0002_v54_airlock_risk_antiphishing')
ON CONFLICT (version) DO NOTHING;

COMMIT;

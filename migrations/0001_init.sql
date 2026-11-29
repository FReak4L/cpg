-- Accsell Standalone Zero-CEX Crypto Payment Gateway — PostgreSQL 16 Schema (v5.3)
-- Enforces:
--   1. Race-free active unique-amount slots (idx_active_amount_slot)
--   2. Exchange batch-safe replay protection: UNIQUE(chain, tx_hash, log_index) & TON (lt, msg_hash)
--   3. Append-only Double-Entry Financial Ledger (immutable via DB trigger)
--   4. Transactional Webhook Outbox (zero lost callbacks on crash)
--   5. Append-only Hash-Chained Audit Log (immutable via DB trigger)

BEGIN;

-- Helper trigger blocking UPDATE/DELETE on immutable financial & audit tables
CREATE OR REPLACE FUNCTION forbid_immutable_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'table % is append-only; UPDATE and DELETE are forbidden', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

-- 1. Standalone Shareable Payment Links (/l/{id})
CREATE TABLE payment_links (
    id                      TEXT PRIMARY KEY,              -- 128-bit CSPRNG: lnk_...
    merchant_id             TEXT NOT NULL,
    title                   TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 160),
    description             TEXT,
    fixed_usd_cents         BIGINT CHECK (fixed_usd_cents IS NULL OR fixed_usd_cents BETWEEN 100 AND 100000000),
    require_customer_note   BOOLEAN NOT NULL DEFAULT FALSE,
    customer_note_label     TEXT,
    active                  BOOLEAN NOT NULL DEFAULT TRUE,
    max_uses                INTEGER CHECK (max_uses IS NULL OR max_uses > 0),
    used_count              INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    CHECK (max_uses IS NULL OR used_count <= max_uses),
    expires_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Invoices (Core FSM + Active Amount-Slot Ownership + E2E Encrypted Customer Metadata)
CREATE TABLE invoices (
    id                          TEXT PRIMARY KEY,          -- 128-bit CSPRNG: inv_...
    merchant_id                 TEXT NOT NULL,
    external_order_id           TEXT,                      -- Idempotent key from Accsell or external caller
    payment_link_id             TEXT REFERENCES payment_links(id) ON DELETE SET NULL,
    parent_invoice_id           TEXT REFERENCES invoices(id) ON DELETE RESTRICT, -- For CEX Delta Top-Up sub-slots!
    status                      TEXT NOT NULL CHECK (status IN (
                                    'created',
                                    'awaiting_payment',
                                    'detected_unconfirmed',
                                    'confirming',
                                    'confirmed',
                                    'underpaid',
                                    'overpaid',
                                    'expired',
                                    'late_payment_detected',
                                    'reorged_hold'
                                )),
    base_usd_cents              BIGINT NOT NULL CHECK (base_usd_cents BETWEEN 1 AND 100000000),
    quoted_usd_cents            BIGINT NOT NULL CHECK (quoted_usd_cents BETWEEN 1 AND 100000000),
    CHECK (parent_invoice_id IS NOT NULL OR base_usd_cents >= 100),
    CHECK (quoted_usd_cents >= base_usd_cents),
    tolerance_cents             BIGINT NOT NULL DEFAULT 2 CHECK (tolerance_cents BETWEEN 0 AND 100),
    chain                       TEXT CHECK (chain IN ('tron','ton','bsc','arbitrum','base','polygon','ethereum')),
    asset                       TEXT CHECK (asset IN ('USDT','USDC','TRX','TON','BNB','ETH')),
    deposit_address             TEXT,
    ton_memo                    TEXT,
    hd_derivation_index         INTEGER CHECK (hd_derivation_index IS NULL OR hd_derivation_index >= 0),
    expected_atomic             NUMERIC(38, 0) CHECK (expected_atomic IS NULL OR expected_atomic > 0),
    received_atomic             NUMERIC(38, 0) NOT NULL DEFAULT 0 CHECK (received_atomic >= 0),
    oracle_price_usd_micros     BIGINT CHECK (oracle_price_usd_micros IS NULL OR oracle_price_usd_micros > 0),
    rail_switch_count           SMALLINT NOT NULL DEFAULT 0 CHECK (rail_switch_count BETWEEN 0 AND 5),
    -- E2E encrypted customer metadata (browser X25519+AES-256-GCM to merchant offline pubkey; opaque to server!)
    customer_metadata_envelope  JSONB,
    signed_receipt_paseto       TEXT,
    return_url                  TEXT,
    expires_at                  TIMESTAMPTZ NOT NULL,
    late_grace_until            TIMESTAMPTZ NOT NULL,
    CHECK (late_grace_until >= expires_at),
    confirmed_at                TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        status IN ('created', 'expired')
        OR (chain IS NOT NULL AND asset IS NOT NULL AND deposit_address IS NOT NULL AND expected_atomic IS NOT NULL)
    )
);

-- Idempotent invoice creation per merchant external order_id
CREATE UNIQUE INDEX idx_invoices_merchant_external_order
    ON invoices (merchant_id, external_order_id)
    WHERE external_order_id IS NOT NULL;

-- CRITICAL CONCURRENCY GUARD: Impossible for 2 concurrent active invoices on the same
-- (chain, asset, deposit_address) to ever lock the same expected_atomic amount!
CREATE UNIQUE INDEX idx_active_amount_slot
    ON invoices (chain, asset, deposit_address, expected_atomic)
    WHERE status IN ('awaiting_payment', 'detected_unconfirmed', 'confirming')
      AND chain IS NOT NULL
      AND asset IS NOT NULL
      AND deposit_address IS NOT NULL
      AND expected_atomic IS NOT NULL;

CREATE INDEX idx_invoices_active_watcher
    ON invoices (chain, status, expires_at)
    WHERE status IN ('awaiting_payment', 'detected_unconfirmed', 'confirming', 'underpaid', 'expired');

-- 3. Verified On-Chain Transactions (CEX Batch-Safe Replay Protection!)
CREATE TABLE chain_txs (
    id                  BIGSERIAL PRIMARY KEY,
    invoice_id          TEXT NOT NULL REFERENCES invoices(id) ON DELETE RESTRICT,
    chain               TEXT NOT NULL CHECK (chain IN ('tron','ton','bsc','arbitrum','base','polygon','ethereum')),
    asset               TEXT NOT NULL CHECK (asset IN ('USDT','USDC','TRX','TON','BNB','ETH')),
    tx_hash             TEXT NOT NULL,
    log_index           INTEGER NOT NULL DEFAULT 0 CHECK (log_index >= 0),
    ton_lt              BIGINT,
    ton_msg_hash        TEXT,
    block_number        BIGINT NOT NULL CHECK (block_number >= 0),
    block_hash          TEXT NOT NULL,
    block_timestamp     TIMESTAMPTZ NOT NULL,
    from_address        TEXT,
    to_address          TEXT NOT NULL,
    contract_address    TEXT,
    amount_atomic       NUMERIC(38, 0) NOT NULL CHECK (amount_atomic > 0),
    quorum_providers    TEXT[] NOT NULL CHECK (array_length(quorum_providers, 1) >= 1),
    finalized           BOOLEAN NOT NULL DEFAULT FALSE,
    reorged             BOOLEAN NOT NULL DEFAULT FALSE,
    detected_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finalized_at        TIMESTAMPTZ,
    CHECK (chain <> 'ton' OR (ton_lt IS NOT NULL AND ton_msg_hash IS NOT NULL)),
    CHECK (NOT (finalized AND reorged))
);

-- EVM & TRON: CEX batch withdrawals emit multiple Transfer logs in 1 tx_hash -> unique per (chain, tx_hash, log_index)!
CREATE UNIQUE INDEX idx_chain_txs_evm_tron_replay
    ON chain_txs (chain, tx_hash, log_index)
    WHERE chain <> 'ton';

-- TON: unique per (chain, tx_hash, ton_lt, ton_msg_hash)!
CREATE UNIQUE INDEX idx_chain_txs_ton_replay
    ON chain_txs (chain, tx_hash, ton_lt, ton_msg_hash)
    WHERE chain = 'ton' AND ton_lt IS NOT NULL AND ton_msg_hash IS NOT NULL;

CREATE INDEX idx_chain_txs_invoice ON chain_txs (invoice_id);

-- 4. Append-Only Double-Entry Financial Ledger (Immutable)
CREATE TABLE ledger_entries (
    id                  BIGSERIAL PRIMARY KEY,
    tx_group_id         UUID NOT NULL,                     -- Pairs balanced debit + credit rows
    invoice_id          TEXT NOT NULL REFERENCES invoices(id) ON DELETE RESTRICT,
    chain_tx_id         BIGINT REFERENCES chain_txs(id) ON DELETE RESTRICT,
    account             TEXT NOT NULL CHECK (account IN (
                            'customer_receivable',
                            'merchant_cold_treasury',
                            'tolerance_dust_adjustment',
                            'overpaid_credit_due',
                            'reorg_suspense'
                        )),
    direction           TEXT NOT NULL CHECK (direction IN ('debit', 'credit')),
    asset               TEXT NOT NULL CHECK (asset IN ('USDT','USDC','TRX','TON','BNB','ETH')),
    amount_atomic       NUMERIC(38, 0) NOT NULL CHECK (amount_atomic > 0),
    memo                TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TRIGGER trg_ledger_entries_immutable
    BEFORE UPDATE OR DELETE ON ledger_entries
    FOR EACH ROW EXECUTE FUNCTION forbid_immutable_mutation();

CREATE INDEX idx_ledger_invoice ON ledger_entries (invoice_id, created_at);
CREATE INDEX idx_ledger_tx_group ON ledger_entries (tx_group_id);

-- 5. Transactional Webhook Outbox (Committed Atomically With Invoice Settlement)
CREATE TABLE webhook_outbox (
    id                  BIGSERIAL PRIMARY KEY,
    event_id            TEXT NOT NULL UNIQUE,
    invoice_id          TEXT NOT NULL REFERENCES invoices(id) ON DELETE RESTRICT,
    event_type          TEXT NOT NULL CHECK (event_type IN (
                            'invoice.detected',
                            'invoice.confirmed',
                            'invoice.underpaid',
                            'invoice.overpaid',
                            'invoice.expired',
                            'invoice.late_payment',
                            'invoice.reorged_hold'
                        )),
    target_url          TEXT NOT NULL,
    payload_json        JSONB NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    attempts            INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_http_status    INTEGER,
    last_error          TEXT,
    delivered_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_webhook_outbox_due
    ON webhook_outbox (next_attempt_at)
    WHERE status = 'pending';

-- 6. Chain Finality & Crash-Recovery Checkpoints
CREATE TABLE chain_checkpoints (
    chain                   TEXT PRIMARY KEY CHECK (chain IN ('tron','ton','bsc','arbitrum','base','polygon','ethereum')),
    last_finalized_block    BIGINT NOT NULL DEFAULT 0,
    last_finalized_hash     TEXT NOT NULL DEFAULT '',
    last_ton_lt             BIGINT,
    healthy_rpc_count       SMALLINT NOT NULL DEFAULT 0,
    circuit_open            BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Append-Only Hash-Chained Security Audit Log (Immutable)
CREATE TABLE audit_log (
    id                  BIGSERIAL PRIMARY KEY,
    actor               TEXT NOT NULL,
    action              TEXT NOT NULL,
    target              TEXT NOT NULL,
    detail_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash_hex       TEXT NOT NULL,
    entry_hash_hex      TEXT NOT NULL UNIQUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TRIGGER trg_audit_log_immutable
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION forbid_immutable_mutation();

-- 8. Persisted Bridge/Webhook Replay Nonces (Survives Restarts)
CREATE TABLE replay_nonces (
    nonce_hex           TEXT PRIMARY KEY,
    expires_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_replay_nonces_expires ON replay_nonces (expires_at);

-- 9. Standalone Admin Accounts (Argon2id + XChaCha20-Poly1305 Encrypted TOTP Secret)
CREATE TABLE admin_users (
    id                      BIGSERIAL PRIMARY KEY,
    username                TEXT NOT NULL UNIQUE,
    password_argon2_phc     TEXT NOT NULL,
    totp_secret_encrypted   BYTEA NOT NULL,                -- XChaCha20-Poly1305 encrypted with SplitMasterKek
    totp_enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. Admin-Configurable RPC Endpoints (API Keys Encrypted With XChaCha20-Poly1305)
CREATE TABLE encrypted_rpc_endpoints (
    id                      BIGSERIAL PRIMARY KEY,
    chain                   TEXT NOT NULL CHECK (chain IN ('tron','ton','bsc','arbitrum','base','polygon','ethereum')),
    provider_name           TEXT NOT NULL,
    endpoint_url            TEXT NOT NULL CHECK (endpoint_url LIKE 'https://%' OR endpoint_url LIKE 'wss://%'),
    api_key_encrypted       BYTEA,                         -- XChaCha20-Poly1305 encrypted with SplitMasterKek
    priority                SMALLINT NOT NULL DEFAULT 10,
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (chain, provider_name)
);

COMMIT;

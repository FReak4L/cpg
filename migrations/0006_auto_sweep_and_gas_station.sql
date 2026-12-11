-- Migration 0006: Gateway-Managed Airlock Auto-Sweep & Gas Station (Mode B opt-in)
-- Strictly additive; Mode A (offline signed sweep manifest) remains default & 100% preserved.
-- Enforces DB-level Zero-Taint, Source/Rail Binding, Canonical TON/TRON/EVM Identity, and
-- Serializable Concurrent Quarantine Disarm invariants.

BEGIN;

-- 0. Chain-aware canonical address helper for SQL equality & self-sweep checks:
--    - EVM chains: case-insensitive lowercase hex
--    - TRON: exact case-preserving Base58Check
--    - TON: canonical `<workchain>:<64-lowercase-hex>` so EQ..., UQ..., and 0:... of the same
--      account compare identically (blocks EQ->UQ self-sweep loops!).
CREATE OR REPLACE FUNCTION canonical_sweep_address(p_chain TEXT, p_addr TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    trimmed TEXT := btrim(p_addr);
    raw_b   BYTEA;
    wc_byte INTEGER;
    wc_i32  INTEGER;
BEGIN
    IF p_chain IN ('ethereum', 'arbitrum', 'base', 'bsc', 'polygon') THEN
        RETURN lower(trimmed);
    ELSIF p_chain = 'tron' THEN
        RETURN trimmed;
    ELSIF p_chain = 'ton' THEN
        IF position(':' IN trimmed) > 0 THEN
            RETURN lower(trimmed);
        ELSIF char_length(trimmed) = 48 THEN
            BEGIN
                raw_b := decode(translate(trimmed, '-_', '+/'), 'base64');
                IF octet_length(raw_b) = 36 THEN
                    wc_byte := get_byte(raw_b, 1);
                    wc_i32 := CASE WHEN wc_byte >= 128 THEN wc_byte - 256 ELSE wc_byte END;
                    RETURN wc_i32::text || ':' || encode(substring(raw_b FROM 3 FOR 32), 'hex');
                END IF;
            EXCEPTION WHEN others THEN
                RETURN trimmed;
            END;
        END IF;
        RETURN trimmed;
    END IF;
    RETURN trimmed;
END;
$$;

-- 1. Dedicated per-chain Gas Tank wallets (separate from Airlock deposit addresses & Cold Vault)
CREATE TABLE IF NOT EXISTS gas_tank_wallets (
    id                  BIGSERIAL PRIMARY KEY,
    chain               TEXT NOT NULL UNIQUE
                            CHECK (chain IN ('tron', 'ton', 'bsc', 'arbitrum', 'base', 'polygon', 'ethereum')),
    address             TEXT NOT NULL CHECK (char_length(address) BETWEEN 20 AND 128),
    min_balance_atomic  NUMERIC(38, 0) NOT NULL DEFAULT 0 CHECK (min_balance_atomic >= 0),
    last_balance_atomic NUMERIC(38, 0) NOT NULL DEFAULT 0 CHECK (last_balance_atomic >= 0),
    status              TEXT NOT NULL DEFAULT 'healthy'
                            CHECK (status IN ('healthy', 'low_gas', 'depleted', 'paused')),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Logical sweep batches grouping clean Airlock invoices swept to Cold Vault
CREATE TABLE IF NOT EXISTS sweep_batches (
    id                  TEXT PRIMARY KEY CHECK (char_length(id) BETWEEN 8 AND 64),
    chain               TEXT NOT NULL
                            CHECK (chain IN ('tron', 'ton', 'bsc', 'arbitrum', 'base', 'polygon', 'ethereum')),
    asset               TEXT NOT NULL
                            CHECK (asset IN ('USDT', 'USDC', 'ETH', 'BNB', 'TRX', 'TON', 'POL')),
    destination_address TEXT NOT NULL CHECK (char_length(destination_address) BETWEEN 20 AND 128),
    status              TEXT NOT NULL DEFAULT 'open'
                            CHECK (status IN ('open', 'broadcast', 'confirmed', 'partial_failure', 'aborted')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at        TIMESTAMPTZ
);

-- 3. Persisted Saga queue for individual invoice auto-sweeps (SKIP LOCKED worker claims)
CREATE TABLE IF NOT EXISTS sweep_jobs (
    id                      BIGSERIAL PRIMARY KEY,
    batch_id                TEXT REFERENCES sweep_batches(id) ON DELETE SET NULL,
    invoice_id              TEXT NOT NULL UNIQUE REFERENCES invoices(id) ON DELETE RESTRICT,
    chain                   TEXT NOT NULL
                                CHECK (chain IN ('tron', 'ton', 'bsc', 'arbitrum', 'base', 'polygon', 'ethereum')),
    asset                   TEXT NOT NULL
                                CHECK (asset IN ('USDT', 'USDC', 'ETH', 'BNB', 'TRX', 'TON', 'POL')),
    source_address          TEXT NOT NULL CHECK (char_length(source_address) BETWEEN 20 AND 128),
    destination_address     TEXT NOT NULL CHECK (char_length(destination_address) BETWEEN 20 AND 128),
    derivation_index        INTEGER CHECK (derivation_index IS NULL OR derivation_index >= 0),
    amount_atomic           NUMERIC(38, 0) NOT NULL CHECK (amount_atomic > 0),
    estimated_gas_atomic    NUMERIC(38, 0) NOT NULL DEFAULT 0 CHECK (estimated_gas_atomic >= 0),
    gas_bps                 INTEGER NOT NULL DEFAULT 0 CHECK (gas_bps BETWEEN 0 AND 10000),
    status                  TEXT NOT NULL DEFAULT 'queued'
                                CHECK (status IN (
                                    'queued',
                                    'prescreening',
                                    'gas_funding',
                                    'signing',
                                    'broadcast',
                                    'confirmed',
                                    'cancelled_reorg',
                                    'aborted_quarantine',
                                    'failed'
                                )),
    sender_nonce            BIGINT CHECK (sender_nonce IS NULL OR sender_nonce >= 0),
    tx_hash                 TEXT,
    rbf_bumps               SMALLINT NOT NULL DEFAULT 0 CHECK (rbf_bumps BETWEEN 0 AND 10),
    last_error              TEXT,
    soak_until              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    next_retry_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT sweep_jobs_no_self_sweep_check
        CHECK (canonical_sweep_address(chain, source_address) <> canonical_sweep_address(chain, destination_address)),
    CONSTRAINT sweep_jobs_confirmed_requires_tx_hash_check
        CHECK (status <> 'confirmed' OR (tx_hash IS NOT NULL AND char_length(tx_hash) >= 16))
);

CREATE INDEX IF NOT EXISTS idx_sweep_jobs_runnable
    ON sweep_jobs (status, soak_until, next_retry_at)
    WHERE status IN ('queued', 'prescreening', 'gas_funding', 'signing', 'broadcast');

CREATE INDEX IF NOT EXISTS idx_sweep_jobs_chain_status
    ON sweep_jobs (chain, status, updated_at DESC);

-- 4. Write-ahead attempt log (persisted BEFORE invoking isolated cryptopay-signer for crash/RBF safety)
CREATE TABLE IF NOT EXISTS sweep_attempts (
    id              BIGSERIAL PRIMARY KEY,
    sweep_job_id    BIGINT NOT NULL REFERENCES sweep_jobs(id) ON DELETE CASCADE,
    attempt_no      SMALLINT NOT NULL CHECK (attempt_no >= 1),
    nonce           BIGINT CHECK (nonce IS NULL OR nonce >= 0),
    max_fee_per_gas NUMERIC(38, 0) CHECK (max_fee_per_gas IS NULL OR max_fee_per_gas >= 0),
    tx_hash         TEXT,
    status          TEXT NOT NULL
                        CHECK (status IN ('intent_recorded', 'signed', 'broadcast', 'confirmed', 'replaced_rbf', 'failed')),
    error           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (sweep_job_id, attempt_no)
);

-- 5. Estimated vs actual gas telemetry (pure atomic integers, zero floats)
CREATE TABLE IF NOT EXISTS sweep_fee_variance (
    id                      BIGSERIAL PRIMARY KEY,
    sweep_job_id            BIGINT NOT NULL UNIQUE REFERENCES sweep_jobs(id) ON DELETE CASCADE,
    estimated_gas_atomic    NUMERIC(38, 0) NOT NULL CHECK (estimated_gas_atomic >= 0),
    actual_gas_atomic       NUMERIC(38, 0) NOT NULL CHECK (actual_gas_atomic >= 0),
    recorded_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. DB-Level Zero-Taint, Source/Rail Binding & Row-Locking Trigger on sweep_jobs:
--    Locks the referenced `invoices` row with `FOR KEY SHARE` (serializing against concurrent
--    quarantine/reorg `UPDATE invoices`!), verifies chain/asset/deposit_address/derivation_index
--    match the invoice (blocking source-address substitution!), and blocks any quarantined,
--    burned, pending-screening, or unsettled invoice from entering an active sweep state.
CREATE OR REPLACE FUNCTION forbid_quarantined_sweep_job()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    inv_status          TEXT;
    inv_airlock_status  TEXT;
    inv_chain           TEXT;
    inv_asset           TEXT;
    inv_deposit_address TEXT;
    inv_hd_index        INTEGER;
BEGIN
    -- Terminal abort/cancel/fail transitions are always allowed so reorg or late-KYT
    -- revocation can safely disarm an in-flight sweep job.
    IF NEW.status IN ('cancelled_reorg', 'aborted_quarantine', 'failed') THEN
        RETURN NEW;
    END IF;

    SELECT status, airlock_status, chain, asset, deposit_address, hd_derivation_index
      INTO inv_status, inv_airlock_status, inv_chain, inv_asset, inv_deposit_address, inv_hd_index
      FROM invoices
     WHERE id = NEW.invoice_id
       FOR KEY SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'sweep_jobs zero-taint violation: invoice % not found', NEW.invoice_id;
    END IF;

    IF inv_status = 'quarantined_aml_hold' OR inv_airlock_status = 'quarantined_burned' THEN
        RAISE EXCEPTION 'sweep_jobs zero-taint violation: quarantined/burned invoice % cannot enter sweep status %',
            NEW.invoice_id, NEW.status;
    END IF;

    IF inv_status NOT IN ('confirmed', 'overpaid') THEN
        RAISE EXCEPTION 'sweep_jobs zero-taint violation: unsettled invoice % (status=%) cannot enter sweep status %',
            NEW.invoice_id, inv_status, NEW.status;
    END IF;

    IF NEW.status = 'confirmed' THEN
        IF inv_airlock_status NOT IN ('clean_ready_to_sweep', 'swept_to_cold') THEN
            RAISE EXCEPTION 'sweep_jobs zero-taint violation: invoice % has airlock_status=% on sweep confirmation',
                NEW.invoice_id, inv_airlock_status;
        END IF;
    ELSE
        IF inv_airlock_status <> 'clean_ready_to_sweep' THEN
            RAISE EXCEPTION 'sweep_jobs zero-taint violation: invoice % must be clean_ready_to_sweep (got %)',
                NEW.invoice_id, inv_airlock_status;
        END IF;
    END IF;

    IF inv_chain IS DISTINCT FROM NEW.chain OR inv_asset IS DISTINCT FROM NEW.asset THEN
        RAISE EXCEPTION 'sweep_jobs rail-binding violation: invoice % rail (% / %) does not match job (% / %)',
            NEW.invoice_id, inv_chain, inv_asset, NEW.chain, NEW.asset;
    END IF;

    IF inv_deposit_address IS NULL
       OR canonical_sweep_address(NEW.chain, NEW.source_address)
          <> canonical_sweep_address(inv_chain, inv_deposit_address)
    THEN
        RAISE EXCEPTION 'sweep_jobs source-binding violation: job source_address % does not match invoice % deposit_address %',
            NEW.source_address, NEW.invoice_id, inv_deposit_address;
    END IF;

    IF NEW.derivation_index IS DISTINCT FROM inv_hd_index THEN
        RAISE EXCEPTION 'sweep_jobs derivation-binding violation: job derivation_index % does not match invoice % hd_derivation_index %',
            NEW.derivation_index, NEW.invoice_id, inv_hd_index;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_forbid_quarantined_sweep_job ON sweep_jobs;
CREATE TRIGGER trg_forbid_quarantined_sweep_job
    BEFORE INSERT OR UPDATE OF invoice_id, chain, asset, source_address, destination_address, derivation_index, status
    ON sweep_jobs
    FOR EACH ROW
    EXECUTE FUNCTION forbid_quarantined_sweep_job();

-- 7. DB-Level Automatic Sweep Disarm Trigger on `invoices`:
--    Paired with `FOR KEY SHARE` above, guarantees that regardless of concurrent commit order,
--    quarantining, burning, or reorg-holding an invoice atomically disarms any pre-broadcast
--    `sweep_jobs` row in the exact same transaction!
CREATE OR REPLACE FUNCTION abort_sweep_jobs_on_invoice_hold()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status = 'quarantined_aml_hold' OR NEW.airlock_status = 'quarantined_burned' THEN
        UPDATE sweep_jobs
           SET status = 'aborted_quarantine',
               last_error = COALESCE(last_error, 'invoice quarantined/burned'),
               updated_at = NOW()
         WHERE invoice_id = NEW.id
           AND status IN ('queued', 'prescreening', 'gas_funding', 'signing');
    ELSIF NEW.status = 'reorged_hold' THEN
        UPDATE sweep_jobs
           SET status = 'cancelled_reorg',
               last_error = COALESCE(last_error, 'invoice reorged_hold'),
               updated_at = NOW()
         WHERE invoice_id = NEW.id
           AND status IN ('queued', 'prescreening', 'gas_funding', 'signing');
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_abort_sweep_jobs_on_invoice_hold ON invoices;
CREATE TRIGGER trg_abort_sweep_jobs_on_invoice_hold
    AFTER UPDATE OF status, airlock_status
    ON invoices
    FOR EACH ROW
    WHEN (
        NEW.status IN ('quarantined_aml_hold', 'reorged_hold')
        OR NEW.airlock_status = 'quarantined_burned'
    )
    EXECUTE FUNCTION abort_sweep_jobs_on_invoice_hold();

INSERT INTO schema_migrations (version)
VALUES ('0006_auto_sweep_and_gas_station')
ON CONFLICT (version) DO NOTHING;

COMMIT;

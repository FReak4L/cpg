-- Migration 0007: Airlock Zero-Taint Concurrency Hardening & Missing FK Indexes
-- Strictly additive & idempotent.
-- Closes the PG16 `FOR KEY SHARE` vs `FOR NO KEY UPDATE` lock non-conflict window by upgrading
-- `forbid_quarantined_sweep_job()` to `FOR SHARE`, enforces active sweep-job zero-taint invariants
-- (blocks static_pool, risk_score >= 30, tainted parent/child, and tainted shared canonical address),
-- and adds 5 missing FK indexes plus a partial tainted-address index.

BEGIN;

-- 0. Add audited manual override columns and rolling velocity reservation timestamp to `sweep_jobs`
--    so explicitly approved Yellow (30..=59, non-hard-veto) invoices can be released into active
--    sweep states without lowering `risk_score`, and released jobs count against today's 24h cap.
ALTER TABLE sweep_jobs
    ADD COLUMN IF NOT EXISTS manual_override_approved BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS manual_override_by TEXT,
    ADD COLUMN IF NOT EXISTS manual_override_note TEXT,
    ADD COLUMN IF NOT EXISTS reserved_at TIMESTAMPTZ;

-- 1. Upgrade `forbid_quarantined_sweep_job()` to lock `invoices` with `FOR SHARE` and enforce
--    full Airlock Zero-Taint invariants on every active `sweep_jobs` INSERT/UPDATE.
CREATE OR REPLACE FUNCTION forbid_quarantined_sweep_job()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    inv_status          TEXT;
    inv_airlock_mode    TEXT;
    inv_airlock_status  TEXT;
    inv_risk_score      SMALLINT;
    inv_parent_id       TEXT;
    inv_chain           TEXT;
    inv_asset           TEXT;
    inv_deposit_address TEXT;
    inv_hd_index        INTEGER;
    has_hard_veto       BOOLEAN;
    has_tainted_rel     BOOLEAN;
    has_tainted_addr    BOOLEAN;
BEGIN
    -- Terminal abort/cancel/fail transitions are always allowed so reorg or late-KYT
    -- revocation can safely disarm an in-flight sweep job.
    IF NEW.status IN ('cancelled_reorg', 'aborted_quarantine', 'failed') THEN
        RETURN NEW;
    END IF;

    -- Lock referenced `invoices` row with `FOR SHARE` (strictly conflicts with `FOR NO KEY UPDATE`
    -- acquired by concurrent `UPDATE invoices SET status = 'quarantined_aml_hold' | 'reorged_hold'`,
    -- guaranteeing serializable zero-taint arbitration with `trg_abort_sweep_jobs_on_invoice_hold`!).
    SELECT status, airlock_mode, airlock_status, risk_score, parent_invoice_id,
           chain, asset, deposit_address, hd_derivation_index
      INTO inv_status, inv_airlock_mode, inv_airlock_status, inv_risk_score, inv_parent_id,
           inv_chain, inv_asset, inv_deposit_address, inv_hd_index
      FROM invoices
     WHERE id = NEW.invoice_id
       FOR SHARE;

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

        IF inv_airlock_mode = 'static_pool' THEN
            RAISE EXCEPTION 'sweep_jobs zero-taint violation: static_pool invoice % cannot enter active sweep status %',
                NEW.invoice_id, NEW.status;
        END IF;

        IF COALESCE(inv_risk_score, 0) >= 60 THEN
            RAISE EXCEPTION 'sweep_jobs zero-taint violation: invoice % risk_score=% (>=60) cannot enter active sweep status %',
                NEW.invoice_id, inv_risk_score, NEW.status;
        ELSIF COALESCE(inv_risk_score, 0) >= 30 THEN
            IF NOT (
                NEW.manual_override_approved = TRUE
                AND NEW.manual_override_by IS NOT NULL
                AND btrim(NEW.manual_override_by) <> ''
                AND NEW.manual_override_note IS NOT NULL
                AND btrim(NEW.manual_override_note) <> ''
            ) THEN
                RAISE EXCEPTION 'sweep_jobs zero-taint violation: invoice % risk_score=% (>=30) cannot enter active sweep status % without audited manual override',
                    NEW.invoice_id, inv_risk_score, NEW.status;
            END IF;
        END IF;

        -- Reject if the invoice (or its parent / Delta Top-Up children) has any deposit-backed
        -- hard_veto assessment, even when manual_override_approved = TRUE.
        -- Advisory unauthenticated `pre_screen` rows are preserved for audit but excluded so a
        -- public prescreen call cannot DoS sweeping of a cleanly funded invoice (CWE-345).
        SELECT EXISTS (
            SELECT 1
              FROM risk_assessments ra
             WHERE ra.invoice_id IN (
                       SELECT NEW.invoice_id
                       UNION ALL
                       SELECT inv_parent_id WHERE inv_parent_id IS NOT NULL
                       UNION ALL
                       SELECT child.id FROM invoices child WHERE child.parent_invoice_id = NEW.invoice_id
                   )
               AND ra.phase <> 'pre_screen'
               AND ra.hard_veto = TRUE
        ) INTO has_hard_veto;

        IF has_hard_veto THEN
            RAISE EXCEPTION 'sweep_jobs zero-taint violation: invoice % has hard_veto risk assessment and cannot enter active sweep status %',
                NEW.invoice_id, NEW.status;
        END IF;

        -- Reject if parent invoice or any Delta Top-Up child invoice is quarantined, burned, or reorged.
        SELECT EXISTS (
            SELECT 1
              FROM invoices rel
             WHERE (
                       (inv_parent_id IS NOT NULL AND rel.id = inv_parent_id)
                       OR rel.parent_invoice_id = NEW.invoice_id
                   )
               AND (
                       rel.status IN ('quarantined_aml_hold', 'reorged_hold')
                       OR rel.airlock_status = 'quarantined_burned'
                   )
        ) INTO has_tainted_rel;

        IF has_tainted_rel THEN
            RAISE EXCEPTION 'sweep_jobs zero-taint violation: invoice % has quarantined/burned/reorged parent or child invoice',
                NEW.invoice_id;
        END IF;

        -- Reject if any other invoice sharing the same canonical deposit_address on the same chain
        -- is quarantined, burned, or reorged.
        IF inv_chain IS NOT NULL AND inv_deposit_address IS NOT NULL THEN
            SELECT EXISTS (
                SELECT 1
                  FROM invoices other
                 WHERE other.id <> NEW.invoice_id
                   AND other.chain = inv_chain
                   AND other.deposit_address IS NOT NULL
                   AND canonical_sweep_address(other.chain, other.deposit_address)
                       = canonical_sweep_address(inv_chain, inv_deposit_address)
                   AND (
                           other.status IN ('quarantined_aml_hold', 'reorged_hold')
                           OR other.airlock_status = 'quarantined_burned'
                       )
            ) INTO has_tainted_addr;

            IF has_tainted_addr THEN
                RAISE EXCEPTION 'sweep_jobs zero-taint violation: invoice % shares deposit_address with a quarantined/burned/reorged invoice on chain %',
                    NEW.invoice_id, inv_chain;
            END IF;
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
    BEFORE INSERT OR UPDATE OF invoice_id, chain, asset, source_address, destination_address, derivation_index, status,
        manual_override_approved, manual_override_by, manual_override_note
    ON sweep_jobs
    FOR EACH ROW
    EXECUTE FUNCTION forbid_quarantined_sweep_job();

-- 2. Add 5 missing Foreign Key indexes + partial tainted-address index for O(log N) trigger checks.
CREATE INDEX IF NOT EXISTS idx_invoices_payment_link_id
    ON invoices (payment_link_id);

CREATE INDEX IF NOT EXISTS idx_invoices_parent_invoice_id
    ON invoices (parent_invoice_id);

CREATE INDEX IF NOT EXISTS idx_ledger_entries_chain_tx_id
    ON ledger_entries (chain_tx_id);

CREATE INDEX IF NOT EXISTS idx_webhook_outbox_invoice_id
    ON webhook_outbox (invoice_id);

CREATE INDEX IF NOT EXISTS idx_sweep_jobs_batch_id
    ON sweep_jobs (batch_id);

CREATE INDEX IF NOT EXISTS idx_invoices_tainted_canonical_addr
    ON invoices (chain, canonical_sweep_address(chain, deposit_address))
    WHERE deposit_address IS NOT NULL
      AND (status IN ('quarantined_aml_hold', 'reorged_hold') OR airlock_status = 'quarantined_burned');

INSERT INTO schema_migrations (version)
VALUES ('0007_airlock_zero_taint_hardening')
ON CONFLICT (version) DO NOTHING;

COMMIT;

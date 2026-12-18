-- Migration 0009: Race-Free Global Queue Capacity Counter & Cross-Tenant Trigger (W05.2–W05.3)
-- Enforces SDE MAX_QUEUED = 50 atomically across ALL tenants without exposing cross-tenant run rows under RLS.

SET LOCAL ROLE vs_schema_owner;

CREATE TABLE verifystack.queue_capacity (
    id            INT2 PRIMARY KEY CHECK (id = 1),
    queued_count  INT4 NOT NULL DEFAULT 0 CHECK (queued_count BETWEEN 0 AND 50)
);

INSERT INTO verifystack.queue_capacity (id, queued_count)
VALUES (1, 0)
ON CONFLICT (id) DO NOTHING;

CREATE OR REPLACE FUNCTION verifystack.sync_global_queue_capacity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
DECLARE
    current_q INT4;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state = 'QUEUED' THEN
            SELECT queued_count INTO current_q
            FROM verifystack.queue_capacity
            WHERE id = 1
            FOR UPDATE;

            IF current_q >= 50 THEN
                RAISE EXCEPTION 'maximum global queued runs (50) exceeded'
                    USING ERRCODE = '53400';
            END IF;

            UPDATE verifystack.queue_capacity
            SET queued_count = queued_count + 1
            WHERE id = 1;
        END IF;
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        IF OLD.state = 'QUEUED' AND NEW.state <> 'QUEUED' THEN
            UPDATE verifystack.queue_capacity
            SET queued_count = GREATEST(queued_count - 1, 0)
            WHERE id = 1;
        ELSIF OLD.state <> 'QUEUED' AND NEW.state = 'QUEUED' THEN
            RAISE EXCEPTION 'cannot transition non-QUEUED run back to QUEUED'
                USING ERRCODE = '22023';
        END IF;
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        IF OLD.state = 'QUEUED' THEN
            UPDATE verifystack.queue_capacity
            SET queued_count = GREATEST(queued_count - 1, 0)
            WHERE id = 1;
        END IF;
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_sync_global_queue_capacity
    AFTER INSERT OR UPDATE OF state OR DELETE ON verifystack.runs
    FOR EACH ROW EXECUTE FUNCTION verifystack.sync_global_queue_capacity();

REVOKE ALL ON TABLE verifystack.queue_capacity FROM PUBLIC;
GRANT SELECT ON TABLE verifystack.queue_capacity TO vs_api_runtime, vs_scheduler, vs_readonly;

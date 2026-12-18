-- Migration 0006: Immutability Enforcement & Strictly Validated Run State Machine (W05.1–W05.3)

SET LOCAL ROLE vs_schema_owner;

-- Blocks UPDATE and ordinary DELETE on historical immutable artifacts.
-- Deletion is permitted ONLY for `vs_retention` / explicit retention session flag (`verifystack.allow_retention = 'on'`).
CREATE OR REPLACE FUNCTION verifystack.enforce_immutable_row()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, verifystack
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'historical table %.% is immutable; updates are prohibited', TG_TABLE_SCHEMA, TG_TABLE_NAME
            USING ERRCODE = '42501';
    ELSIF TG_OP = 'DELETE' THEN
        IF current_user = 'vs_retention'
           OR pg_catalog.current_setting('verifystack.allow_retention', true) = 'on' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'historical table %.% is immutable; deletes require authorized retention role', TG_TABLE_SCHEMA, TG_TABLE_NAME
            USING ERRCODE = '42501';
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_immutable_target_versions
    BEFORE UPDATE OR DELETE ON verifystack.target_versions
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();

CREATE TRIGGER trg_immutable_actor_versions
    BEFORE UPDATE OR DELETE ON verifystack.actor_versions
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();

CREATE TRIGGER trg_immutable_rule_versions
    BEFORE UPDATE OR DELETE ON verifystack.rule_versions
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();

CREATE TRIGGER trg_immutable_deployments
    BEFORE UPDATE OR DELETE ON verifystack.deployments
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();

CREATE TRIGGER trg_immutable_probe_observations
    BEFORE UPDATE OR DELETE ON verifystack.probe_observations
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();

CREATE TRIGGER trg_immutable_run_results
    BEFORE UPDATE OR DELETE ON verifystack.run_results
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();

CREATE TRIGGER trg_immutable_evidence_signatures
    BEFORE UPDATE OR DELETE ON verifystack.evidence_signatures
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();

CREATE TRIGGER trg_immutable_audit_events
    BEFORE UPDATE OR DELETE ON verifystack.audit_events
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();

-- Strictly validates allowed `runs` state machine and prevents mutation of queued bindings or terminal states.
CREATE OR REPLACE FUNCTION verifystack.enforce_run_state_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, verifystack
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_user = 'vs_retention'
           OR pg_catalog.current_setting('verifystack.allow_retention', true) = 'on' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'runs rows cannot be deleted outside retention procedures'
            USING ERRCODE = '42501';
    END IF;

    -- Immutable binding fields set at run creation.
    IF NEW.id <> OLD.id
       OR NEW.project_id <> OLD.project_id
       OR NEW.org_id <> OLD.org_id
       OR NEW.rule_version_id <> OLD.rule_version_id
       OR NEW.target_version_id <> OLD.target_version_id
       OR NEW.owner_actor_version_id <> OLD.owner_actor_version_id
       OR NEW.challenger_actor_version_id <> OLD.challenger_actor_version_id
       OR NEW.deployment_id <> OLD.deployment_id
       OR NEW.concurrency_target_key <> OLD.concurrency_target_key
       OR NEW.plan_hash <> OLD.plan_hash
       OR NEW.request_hash <> OLD.request_hash
       OR NEW.idempotency_key <> OLD.idempotency_key
       OR NEW.queue_expires_at <> OLD.queue_expires_at
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'immutable run creation fields cannot be modified'
            USING ERRCODE = '22023';
    END IF;

    IF OLD.state IN ('PASS', 'FAIL', 'INCONCLUSIVE', 'ERROR') THEN
        RAISE EXCEPTION 'terminal run state % is immutable (cannot transition to %)', OLD.state, NEW.state
            USING ERRCODE = '22023';
    END IF;

    IF OLD.state = 'QUEUED' THEN
        IF NEW.state NOT IN ('RUNNING', 'ERROR') THEN
            RAISE EXCEPTION 'invalid run transition QUEUED -> %', NEW.state
                USING ERRCODE = '22023';
        END IF;
    ELSIF OLD.state = 'RUNNING' THEN
        IF NEW.state = 'RUNNING' THEN
            -- Lease heartbeat only: worker_id, attempt_id, claimed_at, deadline_at MUST NOT change.
            IF NEW.worker_id IS DISTINCT FROM OLD.worker_id
               OR NEW.attempt_id IS DISTINCT FROM OLD.attempt_id
               OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at
               OR NEW.deadline_at IS DISTINCT FROM OLD.deadline_at THEN
                RAISE EXCEPTION 'cannot alter runner assignment or deadline during RUNNING heartbeat'
                    USING ERRCODE = '22023';
            END IF;
        ELSIF NEW.state NOT IN ('PASS', 'FAIL', 'INCONCLUSIVE', 'ERROR') THEN
            RAISE EXCEPTION 'invalid run transition RUNNING -> %', NEW.state
                USING ERRCODE = '22023';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_runs_state_machine
    BEFORE UPDATE OR DELETE ON verifystack.runs
    FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_run_state_transition();

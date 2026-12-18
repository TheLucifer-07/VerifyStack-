-- Migration 0001: VerifyStack Application Schema & Foundational Types (W05.1)
-- Ensures all objects are owned by `vs_schema_owner` when executed by `vs_migrator` or bootstrap admin.

SET LOCAL ROLE vs_schema_owner;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'verifystack') THEN
        CREATE SCHEMA verifystack AUTHORIZATION vs_schema_owner;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'verifystack' AND t.typname = 'record_status'
    ) THEN
        CREATE TYPE verifystack.record_status AS ENUM ('active', 'revoked');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'verifystack' AND t.typname = 'principal_role'
    ) THEN
        CREATE TYPE verifystack.principal_role AS ENUM ('admin', 'developer', 'viewer');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'verifystack' AND t.typname = 'ci_op_scope'
    ) THEN
        CREATE TYPE verifystack.ci_op_scope AS ENUM ('trigger_verification', 'read_authorized_results');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'verifystack' AND t.typname = 'runner_op_scope'
    ) THEN
        CREATE TYPE verifystack.runner_op_scope AS ENUM (
            'claim_execution_jobs',
            'heartbeat_execution',
            'submit_execution_observations'
        );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'verifystack' AND t.typname = 'provenance_status'
    ) THEN
        CREATE TYPE verifystack.provenance_status AS ENUM ('trusted_controller', 'caller_declared', 'local_untrusted');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'verifystack' AND t.typname = 'run_state'
    ) THEN
        CREATE TYPE verifystack.run_state AS ENUM ('QUEUED', 'RUNNING', 'PASS', 'FAIL', 'INCONCLUSIVE', 'ERROR');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'verifystack' AND t.typname = 'verification_outcome'
    ) THEN
        CREATE TYPE verifystack.verification_outcome AS ENUM ('PASS', 'FAIL', 'INCONCLUSIVE', 'ERROR');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'verifystack' AND t.typname = 'signing_status'
    ) THEN
        CREATE TYPE verifystack.signing_status AS ENUM ('unsigned', 'signed', 'signature_failed');
    END IF;
END
$$;

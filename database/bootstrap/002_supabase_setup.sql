-- VerifyStack Supabase Development Profile Bootstrap (W05 Section 05 & 06)
-- Run ONLY once as Supabase privileged SQL Editor / `postgres` bootstrap connection.
-- Keeps `verifystack` completely outside exposed Data API schemas (`public` / PostgREST).
-- Do NOT embed passwords in SQL; set role passwords separately via SQL Editor or CLI:
--   ALTER ROLE vs_migrator WITH PASSWORD '<unique-high-entropy-secret>';
--   ALTER ROLE vs_api_runtime WITH PASSWORD '<unique-high-entropy-secret>';

-- Ensure restricted VerifyStack roles exist cleanly on Supabase without SUPERUSER.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_schema_owner') THEN
        CREATE ROLE vs_schema_owner NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_migrator') THEN
        CREATE ROLE vs_migrator LOGIN INHERIT;
    END IF;
    GRANT vs_schema_owner TO vs_migrator;

    -- On Supabase managed Postgres, `postgres` is a non-superuser admin (`pg_monitor` etc.),
    -- so granting `vs_schema_owner` to `postgres` lets `postgres` execute bootstrap if needed.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'postgres') THEN
        GRANT vs_schema_owner TO postgres;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_api_runtime') THEN
        CREATE ROLE vs_api_runtime LOGIN NOBYPASSRLS NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_scheduler') THEN
        CREATE ROLE vs_scheduler LOGIN NOBYPASSRLS NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_retention') THEN
        CREATE ROLE vs_retention LOGIN NOBYPASSRLS NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_readonly') THEN
        CREATE ROLE vs_readonly LOGIN NOBYPASSRLS NOINHERIT;
    END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS verifystack AUTHORIZATION vs_schema_owner;
REVOKE ALL ON SCHEMA verifystack FROM PUBLIC;
GRANT USAGE ON SCHEMA verifystack TO vs_migrator, vs_api_runtime, vs_scheduler, vs_retention, vs_readonly;

-- Defense in depth: revoke all access from Supabase Data API roles if present.
DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON SCHEMA verifystack FROM %I', api_role);
            EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA verifystack FROM %I', api_role);
            EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA verifystack FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;

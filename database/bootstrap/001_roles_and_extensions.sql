-- VerifyStack PostgreSQL Role & Schema Bootstrap (W05.1)
-- Execute with an authorized cluster admin / bootstrap role.
-- Passwords MUST NEVER be hardcoded in source-controlled SQL; set passwords externally via
-- psql variables (-v runtime_pw=... -v migrator_pw=...) or ALTER ROLE after creation.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_schema_owner') THEN
        CREATE ROLE vs_schema_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_migrator') THEN
        CREATE ROLE vs_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT;
    END IF;
    GRANT vs_schema_owner TO vs_migrator;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_api_runtime') THEN
        CREATE ROLE vs_api_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_scheduler') THEN
        CREATE ROLE vs_scheduler LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_retention') THEN
        CREATE ROLE vs_retention LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vs_readonly') THEN
        CREATE ROLE vs_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;
END
$$;

-- Revoke permissive PUBLIC defaults on public schema and current database.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
DO $$
DECLARE
    db_name TEXT := current_database();
BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', db_name);
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO vs_migrator, vs_api_runtime, vs_scheduler, vs_retention, vs_readonly', db_name);
END
$$;

CREATE SCHEMA IF NOT EXISTS verifystack AUTHORIZATION vs_schema_owner;
REVOKE ALL ON SCHEMA verifystack FROM PUBLIC;
GRANT USAGE ON SCHEMA verifystack TO vs_migrator, vs_api_runtime, vs_scheduler, vs_retention, vs_readonly;

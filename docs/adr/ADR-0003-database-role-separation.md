# ADR-0003: Least-Privilege PostgreSQL Role Separation

- **Status:** Accepted (W05)
- **Date:** 2026-12-18
- **Related Requirements:** W05.1, SDE Sec 8 / Sec 11, NFR-01

## Context

Running application queries under `postgres` or Supabase's privileged `postgres`/`service_role` bypasses Row-Level Security (`BYPASSRLS` / `SUPERUSER`), grants DDL/truncate privileges to runtime SQL paths, and violates least-privilege defense-in-depth.

## Decision

Split database responsibilities into six explicit PostgreSQL roles (`database/bootstrap/001_roles_and_extensions.sql` & `002_supabase_setup.sql`):

- `vs_schema_owner` (`NOLOGIN`): owns schema `verifystack` and all tables/types/functions/sequences.
- `vs_migrator` (`LOGIN`, inherits `vs_schema_owner`): executes version-controlled migrations (`SET LOCAL ROLE vs_schema_owner;`). Never used at API runtime.
- `vs_api_runtime` (`LOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`, `NOINHERIT`): least-privilege runtime role with `SELECT`/`INSERT`/`UPDATE` strictly on allowed tables; ZERO `TRUNCATE`, ZERO `DDL`, ZERO `DELETE` on historical evidence/audit tables.
- `vs_scheduler` (`LOGIN`, `NOBYPASSRLS`): scoped solely to lease/queue expiry sweeping (`runs`, `execution_slots`, `active_target_slots`, `run_results`, `audit_events`).
- `vs_retention` (`LOGIN`, `NOBYPASSRLS`): scoped to authorized historical retention cleanup when `verifystack.allow_retention = 'on'`.
- `vs_readonly` (`LOGIN`, `NOBYPASSRLS`): read-only reporting/inspection role.

Revoke `CREATE ON SCHEMA public FROM PUBLIC`, revoke `ALL ON DATABASE ... FROM PUBLIC`, and in Supabase bootstrap revoke access on schema `verifystack` from `anon`, `authenticated`, and `service_role`.

## Consequences

- **Positive:** `vs_api_runtime` cannot alter schemas, drop/truncate tables, mutate immutable evidence rows, or bypass RLS.
- **Constraint:** Every migration opens with `SET LOCAL ROLE vs_schema_owner;` inside the transaction so objects remain cleanly owned regardless of whether bootstrap or `vs_migrator` ran them.

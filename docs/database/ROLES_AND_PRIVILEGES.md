# VerifyStack PostgreSQL Roles & Least-Privilege Grants (W05.1)

- **Bootstrap Scripts:** [`001_roles_and_extensions.sql`](file:///D:/Verify-Stack/VerifyStack-/database/bootstrap/001_roles_and_extensions.sql), [`002_supabase_setup.sql`](file:///D:/Verify-Stack/VerifyStack-/database/bootstrap/002_supabase_setup.sql)
- **Grants Migration:** [`0007_rls_and_grants.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0007_rls_and_grants.sql)

## Role Matrix

| Role | Attributes | Purpose | Permitted Privileges | Explicitly Denied |
|---|---|---|---|---|
| `vs_schema_owner` | `NOLOGIN NOSUPERUSER` | Owns schema `verifystack` & all DDL objects | Schema ownership | Direct login |
| `vs_migrator` | `LOGIN INHERIT` (member of `vs_schema_owner`) | Applies migrations `0001`–`0008` via `SET LOCAL ROLE vs_schema_owner` | DDL inside `verifystack` | API runtime queries |
| `vs_api_runtime` | `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT` | Sole runtime identity used by `vs-api` | `SELECT`/`INSERT` on immutable tables, `SELECT`/`INSERT`/`UPDATE` on mutable state tables, `DELETE` only on `active_target_slots` | `SUPERUSER`, `BYPASSRLS`, `DDL`, `TRUNCATE`, `DELETE` on runs/results/observations/audit |
| `vs_scheduler` | `LOGIN NOBYPASSRLS NOINHERIT` | Sweeps expired `QUEUED` & stale `RUNNING` runs | `SELECT`/`UPDATE` on `runs`/`execution_slots`, `SELECT`/`DELETE` on `active_target_slots`, `INSERT` on `run_results`/`audit_events` | Any write on users/orgs/projects/rules/targets/tokens |
| `vs_retention` | `LOGIN NOBYPASSRLS NOINHERIT` | Scheduled archival cleanup (`>= 90d` / `180d`) | `SELECT`/`DELETE` on historical evidence & `audit_events` (RLS policy + trigger scoped to `vs_retention`) | Runtime queue mutation |
| `vs_readonly` | `LOGIN NOBYPASSRLS NOINHERIT` | Read-only inspection/reporting | `SELECT` on schema tables (subject to RLS) | All writes & DDL |

## Public & Provider Hardening
- `REVOKE CREATE ON SCHEMA public FROM PUBLIC;`
- `REVOKE ALL ON DATABASE ... FROM PUBLIC;`
- `REVOKE ALL ON ALL TABLES/SEQUENCES IN SCHEMA verifystack FROM PUBLIC;`
- In `002_supabase_setup.sql`: explicitly revokes `verifystack` schema/table/routine privileges from Supabase `anon`, `authenticated`, and `service_role`.

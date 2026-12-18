# ADR-0002: Early Row-Level Security (RLS) with Transaction-Local Context

- **Status:** Accepted (W05 — Founder-Requested Addition Preserving Original SDE)
- **Date:** 2026-12-18
- **Related Requirements:** W05.1, SDE Sec 8 / Sec 15, FR-02, FR-06, NFR-01

## Context

The authoritative SDE (`docs/VerifyStack_SDE_v2.0.md`) locks multi-tenant isolation boundaries in Rust (`Authorizer`, project-scoped foreign keys) and specifies PostgreSQL persistence. For defense-in-depth across local, Supabase, and future RDS environments, the founder explicitly requested PostgreSQL Row-Level Security (RLS) in W05 alongside Supabase connectivity.

Because VerifyStack uses Amazon Cognito (`HumanPrincipal`), HMAC/SHA-256 project tokens (`CiPrincipal`), and internal runner secrets (`RunnerPrincipal`) rather than Supabase Auth (`auth.uid()`), standard `auth.uid()` policies do not apply and would fail closed or misauthorize.

## Decision

1. **Preserve the SDE unmodified** (`docs/VerifyStack_SDE_v2.0.md` remains untouched) and record RLS as defense-in-depth via this ADR.
2. Enable `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on all 23 tenant/operational tables in schema `verifystack`.
3. Install transaction-local context strictly via parameterized `pg_catalog.set_config('verifystack.*', ..., true)` (`is_local = true`) at the start of every SQLx transaction (`auth_lookup`, `tenant_op`, `worker_claim`, `sweeper`). Never use session-global `SET` across pooled connections and never interpolate caller strings into SQL.
4. Keep the RLS policy DAG strictly acyclic (`users`, `memberships`, `project_members`, `organizations`, `projects`, `ci_tokens`, `runner_*`) so `FORCE ROW LEVEL SECURITY` under non-superuser table owner `vs_schema_owner` never triggers infinite recursion.
5. Treat RLS as **defense-in-depth**, complementary to Rust application authorization (`Authorizer`) and composite project-scoped foreign keys (`(org_id, project_id)`, `(project_id, id)`). RLS transaction settings do not replace network isolation or defend against arbitrary raw SQL injection if the runtime role were compromised.

## Consequences

- **Positive:** Any query missing transaction-local context returns zero rows fail-closed under `vs_api_runtime`.
- **Positive:** Pooled connections cannot leak tenant context across requests because `is_local = true` resets automatically at `COMMIT`/`ROLLBACK`.
- **Constraint:** Privileged initial seeding or cross-tenant maintenance requires an explicitly authorized `BYPASSRLS` bootstrap / retention path outside `vs_api_runtime`.

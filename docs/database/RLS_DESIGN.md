# VerifyStack Row-Level Security (RLS) Design (W05.1)

- **Migration:** [`database/migrations/0007_rls_and_grants.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0007_rls_and_grants.sql)
- **ADR:** [ADR-0002](file:///D:/Verify-Stack/VerifyStack-/docs/adr/ADR-0002-early-rls-and-tx-context.md)

## Design Summary

1. **Forced Coverage:** `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` are enabled on all 23 tenant and operational tables in schema `verifystack` (zero table-owner exemption under `vs_schema_owner` or `vs_api_runtime`).
2. **Transaction-Local Context (`is_local = true`):** Every `vs-api` transaction installs scope parameters via parameterized `pg_catalog.set_config('verifystack.*', $1, true)` inside `PgTxContext`:
   - `verifystack.tx_scope`: `'auth_lookup' | 'tenant_op' | 'worker_claim' | 'sweeper'`
   - `verifystack.principal_kind`: `'human' | 'ci' | 'runner'`
   - `verifystack.org_id`, `verifystack.project_id`, `verifystack.user_id`, `verifystack.ci_token_id`, `verifystack.runner_id`, plus single-key `lookup_*` scopes during pre-authentication credential verification.
   - Because `is_local = true`, settings automatically clear on `COMMIT` or `ROLLBACK`, preventing pooled connection cross-talk.
3. **Acyclic Policy DAG:** Leaf/identity tables (`users`, `memberships`, `project_members`, `runner_principals`, `runner_assignments`, `organizations`, `projects`, `ci_tokens`) evaluate non-recursively without circular function dependencies, allowing `SECURITY DEFINER` membership verifiers (`has_active_project_access`, `has_active_ci_access`, `has_active_runner_access`, `is_org_member` with `SET search_path = pg_catalog, verifystack`) to execute safely under `FORCE ROW LEVEL SECURITY`.
4. **Fail-Closed Without Context:** Unconfigured transactions (`current_setting(..., true)` NULL/empty) match `0` rows on `SELECT` and reject `INSERT`/`UPDATE`/`DELETE`.

## Known Scope & Limitations
- Transaction-local `set_config` defends against missing context, cross-tenant SQL bugs, and cross-request pool leakage; it is **not** a defense against arbitrary raw SQL injection by an attacker who already controls SQL statements inside an active DB session (`Authorizer` + parameterized SQLx + network isolation remain mandatory layers).

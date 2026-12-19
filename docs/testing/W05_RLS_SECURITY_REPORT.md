# VerifyStack W05.EXT — Multi-Tenant RLS, Role Isolation & Persistence Report

- **Branch / Commit Reviewed:** `W-05` (`d38cd25affb5a3a243488acd0d4ab683b9581b7a` + W05.EXT changes)
- **Test Suites:**
  - [`apps/api/tests/database_integrity.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/database_integrity.rs)
  - [`apps/api/tests/rls_isolation.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/rls_isolation.rs)
  - [`apps/api/tests/database_performance.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/database_performance.rs)
  - Retained W05 suites: [`postgres_schema_and_rls.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/postgres_schema_and_rls.rs), [`postgres_queue_and_concurrency.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/postgres_queue_and_concurrency.rs)

---

## 1. Security Invariants Verified Under Restricted Role `vs_api_runtime`

All negative isolation assertions execute through the restricted `vs_api_runtime` role (`NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEROLE`, `NOCREATEDB`, `NOINHERIT`), **never** via a database owner or Supabase `service_role` key.

| Control / Threat Scenario | Verified Behavior | Evidence Location |
|---|---|---|
| Unset RLS context on `vs_api_runtime` | Returns `0` rows on `projects`, `runs`, `target_versions`, `rule_versions`, `audit_events`; `ALTER TABLE ... DISABLE ROW LEVEL SECURITY` fails with `PermissionDenied` (`42501`) | `rls_isolation.rs`, `postgres_schema_and_rls.rs` |
| Org A reading/modifying Org B | Org A `tenant_op` query against Org B `projects` returns `0` rows; `UPDATE verifystack.projects` fails `PermissionDenied`; cross-tenant `UPDATE verifystack.runs` affects `0` rows | `rls_isolation.rs` |
| Connection pool context leakage | `max_connections = 1` pool: checkout 1 runs Org A `tenant_op` -> commit -> immediate checkout 2 without context returns `0` rows -> immediate checkout 3 as Org B sees strictly Org B | `rls_isolation.rs`, `postgres_schema_and_rls.rs` |
| Composite cross-project FK bypass | Inserting a `runs` row in `proj_a1` referencing `proj_b1`'s `target_version_id` or `rule_version_id` fails with `IntegrityViolation` (`23503`) even as superuser | `rls_isolation.rs`, `postgres_schema_and_rls.rs` |
| Developer RBAC privilege escalation | PostgreSQL blocks direct `INSERT INTO verifystack.organizations` (`PermissionDenied`), and `PgAuthorizationBackend::authorize_project_action` rejects `developer` on `ApproveTarget`, `ApproveReleaseRule`, `ManageMemberships`, `ConfigureActorReferences`, `ManageCiCredentials` | `rls_isolation.rs` |
| CI credential config & org isolation | CI token (`ReadAuthorizedResults`) rejected `401` on human-only `/v1/orgs/{org_id}/projects`, rejected `403/404` on sibling project `proj_a2` | `rls_isolation.rs` |
| Unauthenticated & unknown project routes | All `/v1/orgs/*`, `/v1/projects/*/summary`, `/v1/projects/*/audit-events`, `/v1/runs/*/evidence` return `401` without auth; unknown UUID returns `404` | `rls_isolation.rs` |
| Synthetic isolation & non-signing | `ck_synthetic_never_signed` rejects inserting signed synthetic results (`IntegrityViolation`); immutability trigger blocks updates (`PermissionDenied`); `claim_next_job` skips all synthetic queued runs; public routes default `include_synthetic = false` | `database_integrity.rs` |

---

## 2. RLS & Architecture Defects Discovered and Remediated During Audit

1. **Defect W05.EXT-01 (`authorize_org_read` Blocked by `FORCE RLS`):** `PgAuthorizationBackend::authorize_org_read` initially queried `organizations`/`memberships` under `PgTxScope::AuthLookup` where `rls_orgs_select` blocked access. **Remediation:** Added `rls_orgs_org_read`, `rls_users_org_read`, `rls_memberships_org_read`, and `rls_project_members_org_read` in [`0010_w05_ext_synthetic_isolation.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0010_w05_ext_synthetic_isolation.sql) and switched `authorize_org_read` in [`pg_auth.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/src/pg_auth.rs) to `PgTxScope::OrgRead` using `verifystack.is_org_member(o.id, $2)`.
2. **Defect W05.EXT-02 (Policy Recursion Risk, Row-by-Row `has_active_project_access` Stall & `vs_scheduler` Policy Reference Leak):** `has_active_project_access` queries `projects`, so calling it inside `rls_projects_org_read` risked recursive evaluation, and calling it per-row in `rls_runs_org_read` caused `5,000 ms` timeouts at `50/100` concurrency. An intermediate inline `EXISTS (SELECT 1 FROM verifystack.projects ...)` resolved the `vs_api_runtime` stall but caused `sweep_expired_runs` (`vs_scheduler`, which intentionally lacks `SELECT` on `projects`) to fail with `PermissionDenied`. **Remediation:** Replaced `has_active_project_access` in `rls_projects_org_read` with a direct non-recursive join check, wrapped `org_read` policies with `CASE WHEN ... THEN ... ELSE false END` short-circuiting, and introduced `verifystack.org_accessible_project_ids(UUID, UUID)` (`STABLE SECURITY DEFINER`, `EXECUTE` granted only to `vs_api_runtime` and `vs_scheduler`) for `rls_{runs,run_results,audit_events}_org_read`.
3. **Architecture Boundary Clarification (`RBAC` in PostgreSQL vs `PgAuthorizationBackend`):** PostgreSQL grants `INSERT` on project configuration tables (`target_versions`, `actor_versions`, `rules`, `rule_versions`) to `vs_api_runtime` gated by `has_active_project_access` (tenant/project membership), while role-level action enforcement (`admin` vs `developer` vs `viewer` vs `ci`) is performed at `PgAuthorizationBackend::authorize_project_action` before opening `TenantOp`. Direct SQL access bypassing `vs-api` is prevented because only `vs-api` holds `vs_api_runtime` credentials (`apps/runner` has zero `sqlx` dependencies, and the future W07 React frontend has no direct DB access).

---

## 3. Persistence, Crash Recovery & Backup/Restore Validation

Verified end-to-end in [`apps/api/tests/database_performance.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/database_performance.rs) against `10,000` seeded synthetic records (`Dev`):
- **Server Stop/Restart Persistence:** Stopped PostgreSQL cleanly (`pg_ctl -m immediate stop`), restarted on the same data directory, and verified `validate_synthetic_integrity` still reported `10,000` primary records and `0` orphan FKs.
- **Stale Lease & Interrupted Run Sweeper:** Executed `sweep_expired_runs(&scheduler_pool, 200)` under `vs_scheduler`; verified stale/expired leases transition safely without ever becoming `PASS` (`0` rows with `state = 'PASS' AND terminal_at IS NULL`).
- **Custom Backup & Restore (`pg_dump` / `pg_restore`):** Dumped `--schema=verifystack --format=custom`, restored into a fresh database `verifystack_restored`, ran `ANALYZE;`, verified `10,000` primary records and `0` orphan FKs, and verified `vs_api_runtime` still enforces `FORCE ROW LEVEL SECURITY` (`0` rows returned on `verifystack.runs` without context).

---

## 4. Supply-Chain Audit (`cargo audit`)

- Command: `cargo audit --no-fetch`
- Result: `Loaded 1662 security advisories ... Scanning Cargo.lock for vulnerabilities (333 crate dependencies)` -> **Exit 0, 0 vulnerabilities reported**.

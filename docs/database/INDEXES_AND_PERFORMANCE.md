# VerifyStack Database Indexes & Bounded Query Strategy (W05)

- **Migration:** [`0008_indexes.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0008_indexes.sql)

## Index Inventory & Query Alignment

| Index | Columns / Predicate | Supported Query Path |
|---|---|---|
| `idx_runs_queued_fifo` | `(created_at ASC, id ASC) WHERE state = 'QUEUED'` | `claim_next_job` FIFO selection & `sweep_expired_runs` queued expiry |
| `idx_runs_running_lease_deadline` | `(lease_expires_at ASC, deadline_at ASC) WHERE state = 'RUNNING'` | `sweep_expired_runs` stale-lease / deadline recovery |
| `idx_runs_queue_expiry` | `(queue_expires_at ASC) WHERE state = 'QUEUED'` | Expired queued-run detection |
| `idx_runs_project_history_cursor` | `(project_id, created_at DESC, id DESC)` | Cursor-paginated `list_project_runs` (`MAX_PAGE_LIMIT = 100`) |
| `idx_audit_events_project_ts` | `(org_id, project_id, created_at DESC)` | Scoped audit trail inspection |
| `idx_target_approvals_active` | `(project_id, target_version_id, expires_at DESC) WHERE revoked_at IS NULL` | Fast active approval validation |
| `idx_rule_approvals_active` | `(project_id, rule_version_id, approved_at DESC) WHERE revoked_at IS NULL` | Active release-rule lookup |
| `idx_runner_assignments_active` | `(runner_id, org_id, project_id, target_version_id, expires_at) WHERE active = true AND revoked_at IS NULL` | Runner authorization & `claim_next_job` join |

## Timeout Guardrails
Every SQLx runtime connection installs session bounds inside `after_connect`:
- `statement_timeout = 5000ms` (configurable `100..=60000ms`)
- `lock_timeout = 2000ms` (configurable `50..=30000ms`)
- `idle_in_transaction_session_timeout = 10000ms` (configurable `100..=60000ms`)

## W05.EXT Scalability Indexes & RLS Semi-Join Optimization (`0010` + `0011`)

- **Migrations:** [`0010_w05_ext_synthetic_isolation.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0010_w05_ext_synthetic_isolation.sql), [`0011_w05_ext_scalability_indexes.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0011_w05_ext_scalability_indexes.sql)

| Index | Columns / Predicate | Impact Measured at 1M Scale |
|---|---|---|
| `idx_projects_org_created` | `(org_id, created_at DESC, id DESC)` | Org project keyset pagination (`72.22 ms` p95 at 100c) |
| `idx_runs_project_state_history` | `(project_id, state, created_at DESC, id DESC) INCLUDE (is_synthetic)` | Unlocks filtered state pagination (`state = $2::verifystack.run_state` in `queue.rs`) |
| `idx_runs_org_synth_state` | `(org_id, is_synthetic, state, created_at DESC) INCLUDE (project_id)` | Switches org summary from 19,341-buffer `Seq Scan` to 28-buffer `Bitmap Index Scan` |
| `idx_runs_live_queue_fifo` | `(created_at, id) WHERE state = 'QUEUED' AND is_synthetic = false` | Immune to 120k synthetic history (`0.046 ms`–`0.650 ms`, `1` buffer hit) |
| `idx_run_results_project_outcome` | `(project_id, outcome, created_at DESC, run_id DESC)` | `Index Only Scan` (`Heap Fetches: 0`) |
| `idx_rule_versions_project_sha256` | `(project_id, sha256)` | Scoped rule digest lookup |
| `idx_rule_versions_project_rule_ver` | `(project_id, rule_id, version DESC)` | Latest rule version lookup per rule |
| `idx_audit_events_project_only_history` | `(project_id, created_at DESC, id DESC) WHERE project_id IS NOT NULL` | **122x faster** audit pagination (`1,799.3 ms` -> `14.77 ms`), eliminates all `mixed_read_write_org_concurrent` timeouts |
| `idx_*_created_at` / `idx_runs_synthetic_cleanup` | Retention & partial `(project_id, id) WHERE is_synthetic = true` | Fast window retention & 21.90s atomic 1M synthetic cleanup |

### RLS Optimization Applied (`0010`)
- Replaced per-row `SECURITY DEFINER` `has_active_project_access` calls inside `rls_runs_org_read`, `rls_run_results_org_read`, and `rls_audit_events_org_read` with `CASE WHEN tx_scope = 'org_read' ... THEN col IN (SELECT project_id FROM verifystack.org_accessible_project_ids(...))` (`STABLE SECURITY DEFINER` helper) so PostgreSQL computes a hashed semi-join `SubPlan` once instead of ~4,132 per-row invocations while keeping `vs_scheduler` cleanly isolated from `verifystack.projects` (`dashboard_summary_org` p95 improved from `3.77 s` / 100% timeouts at `c=50` to `268.79 ms` at `c=10` and `0` failures at `c=50/100`).
- Detailed latency & `EXPLAIN (ANALYZE, BUFFERS)` benchmarks: [`W05_DATABASE_BENCHMARK.md`](file:///D:/Verify-Stack/VerifyStack-/docs/testing/W05_DATABASE_BENCHMARK.md).

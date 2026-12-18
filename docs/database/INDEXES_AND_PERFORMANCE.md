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

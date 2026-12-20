# VerifyStack Synthetic Data Cleanup & Retention Procedures (W05.EXT)

## 1. Safe Synthetic Data Cleanup (`is_synthetic = true`)

Synthetic datasets seeded via `seed_mock_data` are isolated across `organizations`, `users`, `projects`, `deployments`, `runs`, `run_results`, and `audit_events` using `is_synthetic = true`.

### Mandatory Safety Checks Before Deletion
`cleanup_synthetic_data` (`apps/api/src/synthetic.rs`) enforces all of the following before executing any `DELETE`:
1. `APP_ENV` must be `local` (refuses `demo`, `pilot`).
2. Database host must NOT be `*.rds.amazonaws.com`.
3. Non-loopback remote development targets require explicit `--allow-remote-dev`.
4. Explicit synthetic affirmation (`--allow-synthetic` or `VERIFYSTACK_SYNTHETIC_ENV=1`) is required.
5. Explicit destructive confirmation (`--confirm-cleanup` or `VERIFYSTACK_CONFIRM_CLEANUP=YES`) is required.

### Execution Command
```bash
# Via wrapper script (requires MIGRATION_DATABASE_URL / SEED_DATABASE_URL)
./scripts/reset-mock-data.sh

# Or direct CLI binary
cargo run --release -p vs-api --bin seed_mock_data -- --cleanup --confirm-cleanup --allow-synthetic
```

### Dependency-Safe Deletion Order
Inside a single PostgreSQL transaction with `verifystack.allow_retention = 'on'` (required by the immutability triggers in `0006_immutability_and_state_triggers.sql`) and `statement_timeout = '300000'` (`300s`):
1. `probe_observations` & `evidence_signatures` referencing synthetic `runs`
2. `run_results` (`is_synthetic = true`)
3. Clear `execution_slots.assigned_run_id` and remove `active_target_slots` for synthetic `runs`
4. `runs` (`is_synthetic = true`)
5. `audit_events` where `is_synthetic = true` **or** `org_id` / `project_id` belongs to a synthetic organization/project
6. `deployments`, `ci_tokens`, `rule_version_approvals`, `rule_versions`, `rules`, `actor_versions`, `target_approvals`, `runner_assignments`, synthetic runner `syn-runner-disabled-01`, `target_versions`, `project_members`, `projects`
7. `memberships`, `users` (`is_synthetic = true`), `organizations` (`is_synthetic = true`)

At the `1,000,000`-record scale (`D:\` local PostgreSQL `18.6`), safe cleanup deleted `120,000` runs, `600,000` probe observations, `119,970` run results, `132,829` audit events, and `100` synthetic organizations in **`21.90s`** while preserving non-synthetic rows (`remaining_non_synthetic_orgs` & `remaining_non_synthetic_runs` verified).

After large `1M+` synthetic cleanups, run `VACUUM ANALYZE;` (or `VACUUM FULL;` when reclaiming OS disk space in local benchmark environments).

---

## 2. Production Retention Separation
- Normal runtime role `vs_api_runtime` cannot bypass immutability triggers or delete historical `run_results`, `probe_observations`, or `audit_events`.
- Scheduled historical retention belongs strictly to the dedicated `vs_retention` role inside bounded `retention_policies` windows (see `0007_rls_and_grants.sql`).

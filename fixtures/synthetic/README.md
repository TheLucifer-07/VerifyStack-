# VerifyStack W05.EXT Synthetic Dataset Fixtures

This directory holds the deterministic configuration and safety contract for VerifyStack's synthetic scale dataset (`W05.EXT`).

## Safety Guarantees

1. **Zero Real Customer Data or Secrets:** All organizations, users, emails, target origins (`https://*.example.test`), actor credentials (`local-dummy://...`), and CI token digests are synthetic and non-functional.
2. **Environment Isolation:** `seed_mock_data` and `benchmark_database` refuse to execute when `APP_ENV` is `demo`, `pilot`, or `prod`, or when the database URL targets Amazon RDS (`*.rds.amazonaws.com`) or lacks `--allow-synthetic` / `VERIFYSTACK_SYNTHETIC_ENV=1`.
3. **Database-Level Synthetic Isolation (`0010_w05_ext_synthetic_isolation.sql`):**
   - Organizations, users, projects, deployments, runs, run results, and audit events carry `is_synthetic BOOLEAN NOT NULL DEFAULT false`.
   - `ck_synthetic_never_signed` forbids signing synthetic `run_results`.
   - Live worker job claim (`claim_next_job_once`) filters `AND r.is_synthetic = false` so synthetic queued runs or stale leases can never trigger real outbound probes.
   - Public production queries (`list_org_projects`, `list_project_runs`, dashboard summaries, evidence endpoints) default `include_synthetic = false` so synthetic metrics cannot pollute real release decisions or analytics.

## Scale Presets

| Preset | Total Primary Records | Orgs | Users | Projects | Runs | Probe Observations | Run Results | Audit Events |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `small` | 1,000 | 2 | 20 | 10 | 96 | 460 | 92 | 86 |
| `dev` | 10,000 | 5 | 50 | 25 | 1,200 | 5,520 | 1,190 | 1,205 |
| `integration` | 100,000 | 20 | 400 | 200 | 12,000 | 56,000 | 11,980 | 12,020 |
| `scale` | 1,000,000 | 100 | 2,000 | 1,000 | 120,000 | 600,000 | 119,970 | 120,030 |
| `stress` | 5,000,000 | 500 | 10,000 | 5,000 | 600,000 | 3,000,000 | 599,970 | 600,030 |

Note: `target_approvals` and `rule_version_approvals` are generated as auxiliary relational records matching each synthetic target/rule version so all foreign-key and release-approval invariants hold without inflating the primary 1,000,000-record table budget.

## Usage

```bash
# Dry-run safety + distribution validation
cargo run -p vs-api --bin seed_mock_data -- --config fixtures/synthetic/dataset_config.toml --size scale --dry-run --allow-synthetic

# Seed 1M records into local synthetic PostgreSQL
./scripts/seed-mock-data.sh scale

# Benchmark 10/50/100 concurrent clients + EXPLAIN (ANALYZE, BUFFERS) under restricted vs_api_runtime
./scripts/benchmark-db.sh

# Clean ONLY synthetic rows (`is_synthetic = true`) without affecting non-synthetic rows
./scripts/reset-mock-data.sh
```

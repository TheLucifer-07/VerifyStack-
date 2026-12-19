# VerifyStack W05.EXT — Synthetic Data Generation & Integrity Report

- **Branch / Commit Reviewed:** `W-05` (`d38cd25affb5a3a243488acd0d4ab683b9581b7a` + uncommitted W05.EXT workspace changes)
- **Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- **Database Engines:** Local isolated PostgreSQL `18.6` (on `D:\`, `shared_buffers=256MB`, `max_connections=200`); Supabase PostgreSQL `17.12` (checked read-only for schema/quota compatibility)
- **Authoritative SDE:** [`docs/VerifyStack_SDE_v2.0.md`](file:///D:/Verify-Stack/VerifyStack-/docs/VerifyStack_SDE_v2.0.md) (preserved unmodified)

---

## 1. Implementation Summary

The W05.EXT synthetic data system is implemented in [`apps/api/src/synthetic.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/src/synthetic.rs) with CLI entrypoint [`apps/api/src/bin/seed_mock_data.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/src/bin/seed_mock_data.rs), TOML fixture [`fixtures/synthetic/dataset_config.toml`](file:///D:/Verify-Stack/VerifyStack-/fixtures/synthetic/dataset_config.toml), and wrapper scripts under [`scripts/`](file:///D:/Verify-Stack/VerifyStack-/scripts/).

### Core Design & Safety Controls
1. **Deterministic Generation:** Uses `SplitMix64` (`DEFAULT_SEED = 0x5EED_57AC_0005_0001` = `6840219022645067777`) and deterministic namespace-tagged UUIDv4-formatted identifiers (`det_uuid(seed, table_tag, index)`).
2. **Verifier Alignment (`vs_core::evaluate`):** `OutcomeArchetypes::build()` compiles a canonical `TenantIsolationRule` (`TI-SYN-001`, RFC 8785 JCS + SHA-256), validates a five-probe `ExecutionPlan`, and executes `vs_core::evaluate` across `PASS`, `FAIL`, `INCONCLUSIVE`, full-5 `ERROR`, and partial-3 `ERROR` probe bundles. A `PASS` run never contains `observed_violation = true` or incomplete inspection.
3. **Bounded-Memory `COPY` Ingestion:** Streams batched RFC-4180 CSV via `PgConnection::copy_in_raw` (`batch_size` clamped `100..=25_000`, default `10,000`) in strict topological FK order, followed by `ANALYZE` across all 17 populated tables and integrity validation queries.
4. **Release & Production Safety Guards:**
   - Refuses execution unless `--allow-synthetic` or `VERIFYSTACK_SYNTHETIC_ENV=1` is explicitly supplied.
   - Refuses `APP_ENV=demo` or `APP_ENV=pilot`, and refuses any `*.rds.amazonaws.com` hostname even with explicit flags.
   - Requires explicit `--allow-remote-dev` for non-loopback development databases.
   - Migration [`0010_w05_ext_synthetic_isolation.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0010_w05_ext_synthetic_isolation.sql) marks `organizations`, `users`, `projects`, `deployments`, `runs`, `run_results`, and `audit_events` with `is_synthetic BOOLEAN NOT NULL DEFAULT false`, enforces `ck_synthetic_never_signed` (`NOT is_synthetic OR signing_status = 'unsigned'`), excludes synthetic `QUEUED` jobs in `claim_next_job_once` (`AND r.is_synthetic = false`), and defaults all production read endpoints in [`queue.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/src/queue.rs) to `include_synthetic = false`.
   - Zero real PII or functional credentials: uses `https://*.example.test`, `local-dummy://...`, revoked `syn-runner-disabled-01`, and non-functional SHA-256 digests.

---

## 2. Dataset Distribution Presets (`1,000,000` Scale Baseline)

| Entity | `small` | `dev` | `integration` | `scale` (`1M`) | `stress` (Configured Preset) |
|---|---:|---:|---:|---:|---:|
| Organizations | 2 | 5 | 20 | 100 | 500 |
| Users | 20 | 50 | 400 | 2,000 | 10,000 |
| Organization memberships | 25 | 65 | 500 | 2,500 | 12,500 |
| Projects | 10 | 25 | 200 | 1,000 | 5,000 |
| Project memberships | 30 | 120 | 1,000 | 5,000 | 25,000 |
| Target versions | 20 | 50 | 400 | 2,000 | 10,000 |
| Actor configurations | 40 | 100 | 800 | 4,000 | 20,000 |
| Verification rules | 25 | 100 | 1,000 | 5,000 | 25,000 |
| Rule versions | 50 | 200 | 2,000 | 10,000 | 50,000 |
| Deployments | 40 | 160 | 1,600 | 8,000 | 40,000 |
| Runs | 96 | 1,200 | 12,000 | 120,000 | 600,000 |
| Probe observations | 460 | 5,520 | 56,000 | 600,000 | 3,000,000 |
| Run results | 92 | 1,190 | 11,980 | 119,970 | 599,970 |
| Audit events | 86 | 1,205 | 12,020 | 120,030 | 600,030 |
| CI token records | 4 | 10 | 80 | 400 | 2,000 |
| **Total Primary Records** | **1,000** | **10,000** | **100,000** | **1,000,000** | **5,000,000** |
| Auxiliary `target_approvals` | 20 | 50 | 400 | 2,000 | 10,000 |
| Auxiliary `rule_version_approvals` | 50 | 200 | 2,000 | 10,000 | 50,000 |

Note: `target_approvals` and `rule_version_approvals` are populated alongside versioned targets/rules so relational release-approval foreign keys remain 100% valid without counting against the 1,000,000 primary distribution target. `stress` (`5,000,000`) is implemented as a preset and verified via `DatasetCounts::total_primary()` unit assertions; live 5M ingestion was **NOT EXECUTED** (scoped as future stress tier).

---

## 3. Measured Ingestion & Integrity Results (PostgreSQL 18.6, Local `D:\`)

| Preset | Primary Observed | Ingestion Duration (ms) | Throughput (rec/s) | DB Size (MiB) | Table Size (MiB) | Index Size (MiB) | Failed Inserts | Orphan FKs | PASS + Violation | Signed Synthetic | Outcomes (`P / F / I / E`) | Edge Runs (`Q / R`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| `small` | 1,000 | 110.4 | 9,060.4 | 10.59 | 0.84 | 1.02 | 0 | 0 | 0 | 0 | `64 / 13 / 9 / 6` | `2 / 2` |
| `dev` | 10,000 | 630.9 | 15,851.0 | 16.32 | 5.59 | 2.79 | 0 | 0 | 0 | 0 | `833 / 178 / 119 / 60` | `5 / 5` |
| `integration` | 100,000 | 5,283.6 | 18,926.7 | 70.13 | 41.35 | 20.85 | 0 | 0 | 0 | 0 | `8,386 / 1,797 / 1,198 / 599` | `10 / 10` |
| `scale` (`0001`–`0010`) | 1,000,000 | 68,681.3 | 14,560.0 | 534.19 | 398.93 | 126.45 | 0 | 0 | 0 | 0 | `83,979 / 17,995 / 11,997 / 5,999` | `15 / 15` |
| `scale` (after `0011` + bench) | 1,000,000 | — | — | 595.77 | 401.14 | 185.44 | 0 | 0 | 0 | 0 | `83,979 / 17,995 / 11,997 / 5,999` | `15 / 15` |

### Observations & Defects Found During Implementation
1. **Dev Count Calibration:** Initial `Self::Dev` `audit_events` count was `1,210` (`10,005` total); corrected to `1,205` (`10,000` exact) and verified in [`apps/api/tests/database_integrity.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/database_integrity.rs).
2. **`COPY FROM` RLS Role Precedence:** `seed_mock_data.rs` originally overrode only `DATABASE_URL` when `SEED_DATABASE_URL` was set, causing `connect_migration_pool()` to use `MIGRATION_DATABASE_URL` (`vs_migrator`, `NOBYPASSRLS`) and fail with `COPY FROM not supported with row-level security`. Fixed in `seed_mock_data.rs` so `SEED_DATABASE_URL` overrides `MIGRATION_DATABASE_URL` cleanly while runtime queries still use restricted `vs_api_runtime`.
3. **1M Cleanup Timeout & Audit FK:** Deleting `1,000,000` synthetic rows initially exceeded the default 5-second interactive `statement_timeout` and hit `fk_audit_project_same_org` when runtime audit rows referenced synthetic projects (`is_synthetic = false` default on runtime `audit_events`). Fixed in `cleanup_synthetic_data()` with transaction-local `statement_timeout = '300000'` and `WHERE is_synthetic = true OR org_id IN (...) OR project_id IN (...)`. Re-tested end-to-end on the 1M database: **deleted `120,000` runs, `600,000` probe observations, `119,970` run results, `132,829` audit events, and `100` orgs in `21.90s`** with `0` errors and `0` non-synthetic rows touched.
4. **Supabase Free-Tier Quota Boundary:** Read-only inspection of the live Supabase project (`aws-0-eu-west-1.pooler.supabase.com:5432`, PostgreSQL `17.12`) measured `12,801,715` bytes (`12 MB`) used against the `500 MB` Free Tier limit (`25` `verifystack` tables present from `0001`–`0009`). Since the 1M dataset consumes `534.19 MiB`–`595.77 MiB`, it cannot fit in Supabase Free Tier; full-scale testing remains local on `D:\` per W05.EXT Section 10.

# VerifyStack W05 Requirements Traceability Matrix

- **Scope:** `W05.1`–`W05.4`, `FR-01`–`FR-03`, `FR-06`, `FR-09`, `NFR-01`, `NFR-06`, `NFR-07`, `NFR-09`, `NFR-11`, `F35`–`F46`, `T19`–`T31`, `T45`, `T46`
- **Authoritative Reference:** [VerifyStack_SDE_v2.0.md](file:///D:/Verify-Stack/VerifyStack-/docs/VerifyStack_SDE_v2.0.md) (unmodified)

---

## 1. Work Package Decomposition (`W05.1`–`W05.4`)

| Subtask | Implementation Artifacts | Verification Evidence | Status |
|---|---|---|---|
| `W05.1` PostgreSQL schema, composite FKs, immutability triggers, separated roles, `FORCE RLS`, interchangeable DB profiles | `database/bootstrap/{001,002}*.sql`, `database/migrations/0001`–`0009`, `database/seeds/001_local_synthetic_seed.sql`, `apps/api/src/{db.rs, pg_auth.rs, config.rs, error.rs}` | Live Supabase `17.12` (`002_supabase_setup`, `0001`–`0009`, `001_local_synthetic_seed`, `vs_api_runtime`/`vs_migrator` pooler auth, RLS & revokes, `vs-api.exe` `exit 0`), `postgres_schema_and_rls.rs`, `property_and_fuzz.rs`, live `vs-api.exe` (`4x` `exit 13`) | Complete (`Supabase` live verified; `RDS` `W09`) |
| `W05.2` Persistent W04 repos, idempotent run creation, global queue cap (`50`), cursor pagination | `apps/api/src/{pg_auth.rs, queue.rs}`, `database/migrations/0009_global_queue_cap.sql` | `w05_idempotency_queue_capacity_50_and_cursor_pagination_hold`, `w05_pg_router_readyz_and_persistent_revocation_fail_closed_across_outage`, `pg_auth` mutants (`38/38` viable caught) | Complete |
| `W05.3` `SKIP LOCKED` claim, global/per-target concurrency slots, heartbeat, `attempt_id` fencing, sweeper & atomic `vs_core::evaluate` completion | `apps/api/src/{queue.rs, sweeper.rs, pg_router.rs}` | `w05_slots_per_target_exclusion_restart_persistence_fencing_sweeper_and_completion`, `5/5` `--release` repeats, `sweeper` + `complete_job` mutants (`23/23` viable caught) | Complete |
| `W05.4` Crash/restart persistence, DB outage fail-closed `/readyz`, persistent revocation, backup/restore, ADRs & W05 docs | `apps/api/tests/postgres_*.rs`, `docs/adr/ADR-0001`..`0007.md`, `docs/database/*.md`, `docs/audits/w05/*` | `pg_dump`/`pg_restore` RLS restoration, PG stop/start persistence, mid-run revocation `PASS` block retaining `FAIL` violation, canary redaction & `llvm-cov` | Complete |

---

## 2. Failure Register & Requirement Mapping (`F35`–`F46`, `NFR-06`–`NFR-11`)

| ID | Description | Enforced Controls | Verification Evidence | Status |
|---|---|---|---|---|
| `FR-06` | Durable PostgreSQL storage of projects, configs, runs, slots, observations, results, audit logs | `0001`–`0009`, `PgQueueService`, `PgAuthorizationBackend` | `postgres_schema_and_rls.rs`, `postgres_queue_and_concurrency.rs` | Satisfied |
| `F35` / `T30` | Cross-tenant reference between runs & rules/targets/actors/deployments | Composite `(project_id, entity_id)` FKs + `(org_id, project_id)` FK (`SQLSTATE 23503`) + `FORCE RLS` | `w05_schema_migrations_role_privileges_composite_fks_immutability_and_rls_hold` | Satisfied |
| `F36` / `T24` | Historical config/result mutation or wrong hash vector | Immutability triggers on `rule_versions`, `target_versions`, `actor_versions`, `deployments`, `probe_observations`, `run_results`, `evidence_signatures`, `audit_events` + RFC 8785 hash (`TI-001`) | `w05_schema_migrations...`, `complete_job` canonical digest | Satisfied |
| `F37`–`F38` | Missing DB context / privileged bypass / pool leak | `FORCE ROW LEVEL SECURITY` on all 24 tables, transaction-local `set_config(..., true)`, `vs_api_runtime` zero DDL/bypass | `w05_schema_migrations...` (zero-context returns 0 rows, pool isolation verified) | Satisfied |
| `F39` / `T25` | Duplicate trigger retries or mismatched body idempotency bypass | `UNIQUE (project_id, idempotency_key)` + request SHA-256 comparison (`409 Conflict`) | `w05_idempotency_queue_capacity_50_and_cursor_pagination_hold` | Satisfied |
| `F40` / `F42` / `T26` | Excess active runs or simultaneous runs on same target | `execution_slots` (`MAX_ACTIVE_RUNS = 2`), `active_target_slots` (`MAX_ACTIVE_PER_TARGET = 1`), `ClaimAttempt` contention retry | `w05_slots_per_target_exclusion...`, `5/5` `--release` repeats | Satisfied |
| `F41` / `T27` | Crashed worker or expired lease/deadline hanging slot forever | `15 s` lease, `45 s` run deadline, `vs_scheduler` `sweep_expired_runs` releasing both slot tables & writing `ERROR` result | `w05_slots_per_target_exclusion...`, `sweeper` mutants (`6/6` caught) | Satisfied |
| `F43` / `T28` | Stale/late worker completing or heartbeating fenced run | `attempt_id` & `worker_id` equality + lease/deadline expiry checks returning `409 Conflict` | `w05_slots_per_target_exclusion...`, `complete_job` mutants (`17/17` viable caught) | Satisfied |
| `F44` / `T45` | Cross-tenant queue flooding (`> 50` queued) | `queue_capacity` (`0009`) + `SECURITY DEFINER` trigger returning `429 Too Many Requests` before probe scheduling | `w05_idempotency_queue_capacity_50_and_cursor_pagination_hold` | Satisfied |
| `F45` / `T29` | DB failure mid-finalization leaving partial `PASS` or leaking SQL/secrets | Single ACID SQLx commit in `complete_job` + `/readyz` `503` + sanitized `DatabaseError` / `SecretDbUrl` | `w05_pg_router_readyz...`, `postgres_queue_and_concurrency.rs`, `fuzz_db_url...` | Satisfied |
| `F46` / `T31` | Raw credentials, DB password, or bodies stored in DB or returned in errors | `secret_ref`/32-byte digest checks, regex trigger/check blocks on bearer/canary prefixes, redacted `SecretDbUrl` | `postgres_schema_and_rls.rs`, `property_and_fuzz.rs`, live `vs-api.exe`, `git grep` | Satisfied |
| `NFR-06`–`NFR-11` | Bounded queries/pagination (`<= 100`), TLS `verify-full`, audit trail, backup/restore | `list_project_runs` cursor (`limit <= 100`), `DbSslMode::VerifyFull` (`openssl` SAN test), `pg_dump`/`pg_restore` | `postgres_schema_and_rls.rs`, `postgres_queue_and_concurrency.rs` | Satisfied (RDS `W09`) |

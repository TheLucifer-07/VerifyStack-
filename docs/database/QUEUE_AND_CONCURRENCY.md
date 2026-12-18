# VerifyStack Durable Job Queue, Concurrency & Recovery Design (W05.3–W05.4)

- **Schema:** [`0004_deployments_runs_slots.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0004_deployments_runs_slots.sql), [`0005_observations_results_audit.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0005_observations_results_audit.sql), [`0006_immutability_and_state_triggers.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0006_immutability_and_state_triggers.sql)
- **ADRs:** [ADR-0004](file:///D:/Verify-Stack/VerifyStack-/docs/adr/ADR-0004-postgresql-job-queue-and-slots.md), [ADR-0005](file:///D:/Verify-Stack/VerifyStack-/docs/adr/ADR-0005-lease-fencing-and-sweeper.md), [ADR-0006](file:///D:/Verify-Stack/VerifyStack-/docs/adr/ADR-0006-atomic-result-persistence.md)

## Execution Limits (SDE Defaults)

| Parameter | Default | Enforcement Point |
|---|---:|---|
| `MAX_QUEUED` | `50` | Transaction check inside `create_verification_run` (`429 Too Many Requests`) |
| `MAX_ACTIVE_RUNS` | `2` | Fixed 2 seeded rows in `verifystack.execution_slots (slot_id IN (1, 2))` |
| `MAX_ACTIVE_PER_TARGET` | `1` | `verifystack.active_target_slots (concurrency_target_key PRIMARY KEY)` |
| `QUEUE_TIMEOUT_SECONDS` | `120` | `runs.queue_expires_at` + Sweeper transition `QUEUED -> ERROR` |
| `LEASE_SECONDS` | `15` | `runs.lease_expires_at` initialized on claim, renewed via fenced heartbeat |
| `RUN_TIMEOUT_SECONDS` | `45` | `runs.deadline_at = claimed_at + 45s` bounding heartbeats & completion |
| `MAX_PAGE_LIMIT` | `100` | Keyset cursor pagination `(created_at DESC, id DESC)` on `list_project_runs` |

## Deadlock-Free Lock Acquisition Order

All multi-row scheduler operations follow one strict resource ordering:
1. `execution_slots` (`ORDER BY slot_id FOR UPDATE SKIP LOCKED`)
2. `runs` (`FOR UPDATE [OF r SKIP LOCKED]`)
3. `active_target_slots` (`INSERT ... ON CONFLICT DO NOTHING` / `DELETE WHERE run_id = ...`)
4. Append-only child records (`probe_observations`, `run_results`, `audit_events`)

No database transaction or connection is held across HTTP network probe execution.

## Terminal Integrity & Verdict Authority

`vs-runner` submits sanitized `ProbeObservation` records bound to `(run_id, attempt_id)`. `vs-api` validates exact structural, ordinal (`1..=5`), planned-probe, and active-approval preconditions inside `complete_job`, recomputes the authoritative outcome through `vs_core::evaluate(&plan, &observations)`, hashes sanitized evidence through `vs_evidence::canonical_sha256_hex`, persists `probe_observations` + `run_results` + `runs` + slot release + `audit_events` atomically in a single SQLx transaction, and rejects stale/fenced attempts with `409 Conflict`.

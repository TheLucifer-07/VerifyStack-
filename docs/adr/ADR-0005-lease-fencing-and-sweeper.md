# ADR-0005: Attempt-Scoped Leases, Fencing Tokens, and Bounded Expiry Sweeper

- **Status:** Accepted (W05)
- **Date:** 2026-12-18
- **Related Requirements:** W05.3, SDE Sec 7 / Sec 17, NFR-09, F39–F44

## Context

Workers can crash, stall, lose connectivity, or experience GC/network partitions mid-run. Without fencing tokens and lease timeouts, a stale worker could overwrite results or free slots owned by another attempt, or hang global execution slots indefinitely.

## Decision

1. Every transition `QUEUED -> RUNNING` generates a fresh UUIDv4 **`attempt_id`** acting as a fencing token bound to `(run_id, worker_id, attempt_id)`.
2. Default execution budgets match SDE Section 2.3/11.2:
   - Queue expiration (`queue_expires_at`): `created_at + 120s`.
   - Worker lease (`lease_expires_at`): `created_at/claimed_at + 15s` (bounded by `deadline_at`).
   - Run execution deadline (`deadline_at`): `claimed_at + 45s`.
3. `heartbeat_job` verifies `state = 'RUNNING'`, exact `(worker_id, attempt_id)`, unexpired `lease_expires_at` and `deadline_at`, and active runner authorization, extending `lease_expires_at = LEAST(now() + 15s, deadline_at)`. PostgreSQL trigger `trg_runs_state_machine` forbids modifying `worker_id`, `attempt_id`, `claimed_at`, or `deadline_at` during `RUNNING -> RUNNING`.
4. A bounded recovery sweeper (`sweep_expired_runs` under `tx_scope = 'sweeper'`) transitions expired `QUEUED` runs (`queue_expires_at <= now()`) and expired/stale `RUNNING` runs (`lease_expires_at <= now() OR deadline_at <= now()`) to terminal `ERROR`, writes synthetic `ERROR` `run_results`, releases `execution_slots` and `active_target_slots`, and records `audit_events`.
5. No automatic run re-queue on stale lease; failing closed to terminal `ERROR` preserves target-safety and W02 deterministic failure semantics.

## Consequences

- **Positive:** Stale workers cannot overwrite a swept or re-attempted run; leaked slots recover deterministically within lease/deadline bounds.

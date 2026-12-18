# ADR-0004: PostgreSQL Durable Job Queue and Deterministic Two-Tier Slot Locking

- **Status:** Accepted (W05)
- **Date:** 2026-12-18
- **Related Requirements:** W05.3, SDE Sec 7 / Sec 17, NFR-06, NFR-09

## Context

VerifyStack MVP enforces strict concurrency limits without external message brokers (no Redis, SQS, or Kafka):
- Maximum 50 queued runs (`MAX_QUEUED = 50`).
- Maximum 2 globally active runs (`MAX_ACTIVE_RUNS = 2`).
- Maximum 1 concurrently executing run per underlying approved target (`MAX_ACTIVE_PER_TARGET = 1`, even across target versions or projects pointing to the same synthetic target).

Concurrent runner claims and run creation transactions must not race, double-claim, oversubscribe slots, or deadlock on lock acquisition order.

## Decision

1. Implement durable job scheduling inside PostgreSQL using `verifystack.runs`, two seeded slot rows in `verifystack.execution_slots (slot_id IN (1, 2))`, and a unique-keyed table `verifystack.active_target_slots (concurrency_target_key PRIMARY KEY)`.
2. Enforce a **canonical deadlock-free lock ordering** inside `claim_next_job`:
   1) Lock a free global slot (`SELECT slot_id FROM verifystack.execution_slots WHERE assigned_run_id IS NULL ORDER BY slot_id FOR UPDATE SKIP LOCKED LIMIT 1`).
   2) Lock one eligible `QUEUED` run authorized for the calling runner (`WHERE state = 'QUEUED' AND queue_expires_at > now() AND NOT EXISTS (SELECT 1 FROM verifystack.active_target_slots ...) ORDER BY created_at ASC, id ASC FOR UPDATE OF r SKIP LOCKED LIMIT 1`).
   3) Acquire per-target exclusivity (`INSERT INTO verifystack.active_target_slots ... ON CONFLICT DO NOTHING`).
   4) Update `runs` to `RUNNING` with a fresh `attempt_id`, assign `execution_slots.assigned_run_id`, emit `audit_events`, and `COMMIT` before any HTTP probe begins.
3. Never hold a database transaction or connection open during remote probe execution.

## Consequences

- **Positive:** Eliminates external broker operational surface while guaranteeing ACID slot invariants and crash-safe worker contention.
- **Limitation:** Polling/claiming throughput is intentionally bounded to MVP scale (`MAX_ACTIVE_RUNS = 2`).

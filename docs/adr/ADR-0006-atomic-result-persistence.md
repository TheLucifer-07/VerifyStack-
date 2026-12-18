# ADR-0006: Atomic Result Persistence and Authoritative Core Verdict Recomputation

- **Status:** Accepted (W05)
- **Date:** 2026-12-18
- **Related Requirements:** W05.4, SDE Sec 5.4 / Sec 7 / Sec 17, FR-05, F42–F46

## Context

`apps/runner` executes HTTP probes in an untrusted execution boundary and submits `ProbeObservation` payloads to `apps/api`. If `vs-api` trusted a runner-supplied `PASS` string, skipped validation against the planned probes, or updated `runs` before saving `probe_observations` and `run_results`, partial failures or compromised workers could violate the central security invariant.

## Decision

1. **Runner never decides `PASS` or `FAIL`.** `complete_job` validates the active attempt/lease/deadline/target approval/rule approval/authorization, parses the planned `Rule` & `ExecutionPlan`, checks exact 5-probe structural and identity consistency against `ExecutionPlan`, and **recomputes the authoritative outcome via `vs_core::evaluate(&plan, &observations)`** inside `vs-api`.
2. **Evidence Integrity:** `vs-api` computes the canonical RFC 8785 hash via `vs_evidence::canonical_sha256_hex` over sanitized non-secret evidence metadata (never storing raw credentials, cookies, authorization headers, or target response bodies).
3. **Single ACID Transaction (`complete_job`):** Inserts 5 `probe_observations`, inserts `run_results`, updates `runs` to the computed terminal state, releases `execution_slots` and `active_target_slots`, writes `audit_events`, and `COMMIT`s atomically. On any error, the entire transaction rolls back cleanly.
4. PostgreSQL `trg_immutable_*` triggers prohibit `UPDATE` and non-retention `DELETE` on `probe_observations`, `run_results`, `evidence_signatures`, and `audit_events`.

## Consequences

- **Positive:** Partial DB outages never leave a run terminal without `run_results`/`probe_observations`, or leave slots leaked on terminal completion.

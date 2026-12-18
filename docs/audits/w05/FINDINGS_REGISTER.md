# VerifyStack W05 Findings Register

- **Audit Scope:** VerifyStack `W05.1`–`W05.4` (`FR-01`–`FR-03`, `FR-06`, `FR-09`, `NFR-01`, `NFR-06`, `NFR-07`, `NFR-09`, `NFR-11`, `F35`–`F46`, `T19`–`T31`, `T45`, `T46`)
- **Base Commit:** `f8bcc739811ce6e65097ac289af661992e491024` + W05 implementation, remediation & audit diffs
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), pinned `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`, local PostgreSQL `18.6`

---

## Summary Table

| ID | Severity | Classification | Source Location | Status |
|---|---|---|---|---|
| `FND-W05-001` | Medium | Confirmed SQL Role-Check Bug (`pg_catalog.current_user` Invalid Qualification) | `database/migrations/0006_immutability_and_state_triggers.sql` | Remediated & Retested |
| `FND-W05-002` | High | Confirmed RLS Mutual Recursion, `NULLIF` Syntax, Missing `auth_lookup`, & Sweeper `FOR UPDATE` Visibility Bugs | `database/migrations/0007_rls_and_grants.sql` | Remediated & Retested |
| `FND-W05-003` | High | Confirmed RLS Cross-Tenant Global Queue-Cap Visibility Gap (`MAX_QUEUED = 50`) | `database/migrations/0009_global_queue_cap.sql`, `apps/api/src/queue.rs` | Remediated & Retested |
| `FND-W05-004` | Medium | Confirmed PostgreSQL Built-In Keyword Qualification & Local Port Leak (`GREATEST`/`LEAST`, port `0`) | `apps/api/src/queue.rs`, `apps/api/src/db.rs` | Remediated & Retested |
| `FND-W05-005` | High | Confirmed Mid-Run Approval Revocation Must Invalidate `PASS` While Preserving `FAIL` Violations | `apps/api/src/queue.rs` (`complete_job`) | Remediated & Retested |
| `FND-W05-006` | Medium | Confirmed Concurrent `SKIP LOCKED` Sibling-Target Contention Returning False Empty Claim | `apps/api/src/queue.rs` (`claim_next_job`) | Remediated & Retested |
| `FND-W05-007` | Low | Confirmed Windows Ephemeral `initdb` Pipe Deadlock & `.expect_err` Lint Failures in Test Harness | `apps/api/tests/postgres_common/mod.rs`, `postgres_*.rs` | Remediated & Retested |
| `FND-W05-008` | Informational | Deferred External / Cloud Provisioning & Windows Platform Boundaries (`W09` AWS RDS & `W08` Linux `libFuzzer`) | `.env.example`, `.secrets/supabase-prod-ca.crt`, `docs/database/*` | Documented (Supabase Live Passed; `W09` RDS Gate Preserved) |

---

## Detailed Findings

### `FND-W05-001` — Invalid Schema Qualification of SQL Keyword `current_user` in Retention Guard
- **Severity:** Medium
- **Status:** Remediated & Retested
- **Source File & Line:** `database/migrations/0006_immutability_and_state_triggers.sql`
- **Affected Requirements:** `W05.1`, `NFR-09`, `F36`
- **Description:** PostgreSQL rejected `pg_catalog.current_user` inside the immutable audit/retention trigger because `CURRENT_USER` is a built-in SQL keyword rather than a normal `pg_catalog` function.
- **Root Cause:** Defensive schema qualification was applied uniformly to built-in SQL special-syntax expressions.
- **Security/Engineering Impact:** Migration `0006` failed cleanly on live PostgreSQL `18.6` until corrected, blocking database initialization.
- **Recommended Remediation:** Use unqualified `current_user = 'vs_retention'` inside `SECURITY INVOKER` trigger functions whose `search_path` stays explicit, keeping standard functions qualified (`pg_catalog.now()`).
- **Implemented Correction:** Updated `database/migrations/0006_immutability_and_state_triggers.sql` and verified migration + retention rejection tests.
- **Regression Test:** `apps/api/tests/postgres_schema_and_rls.rs::w05_schema_migrations_role_privileges_composite_fks_immutability_and_rls_hold`.
- **Retest Result:** **PASS**.
- **Remaining Risk:** None.

---

### `FND-W05-002` — RLS Policy Recursion, `auth_lookup` Gaps & Sweeper `ERROR` Row Visibility
- **Severity:** High
- **Status:** Remediated & Retested
- **Source File & Line:** `database/migrations/0007_rls_and_grants.sql` (lines `410–455`, `540–620`)
- **Affected Requirements:** `W05.1`, `W05.3`, `F37`, `F38`, `F41`
- **Description:** Live PostgreSQL testing uncovered four RLS defects in the initial policy draft:
  1. `pg_catalog.nullif(...)` is invalid SQL syntax in PostgreSQL (`NULLIF` is a SQL keyword).
  2. Cross-table RLS subqueries between `projects`, `memberships`, and `project_members` risked cyclic recursion under `FORCE ROW LEVEL SECURITY`.
  3. `PgTxScope::AuthLookup` required read policies on tenant-scoped run lookup paths (`runs`) without exposing tenant rows under empty context.
  4. During `vs_scheduler` sweeper updates, PostgreSQL re-evaluates row-level `SELECT` / `UPDATE` visibility on `FOR UPDATE` rows and newly transitioned `state = 'ERROR'` rows (`terminal_at >= pg_catalog.now() - interval '1 minute'`), failing unless sweeper `SELECT` / `WITH CHECK` policies cover both expired source rows and just-terminated `ERROR` rows.
- **Root Cause:** Policy subqueries mixed direct self-referencing joins and omitted PostgreSQL `UPDATE` visibility rules for state transitions under `FORCE ROW LEVEL SECURITY`.
- **Security/Engineering Impact:** Without fixes, pooled `tenant_op`, `auth_lookup`, `worker_claim`, and `sweeper` operations either errored (`SQLSTATE 42P17` / `42501`) or failed to reclaim expired leases.
- **Recommended Remediation:** Construct an acyclic helper DAG (`SECURITY DEFINER` membership predicates with pinned `search_path = pg_catalog, verifystack`, revoked from `PUBLIC`), use bare `NULLIF`, grant minimal `auth_lookup` read visibility strictly for authenticated lookup transactions, and scope sweeper `SELECT`/`UPDATE` policies cleanly to expired `QUEUED`/`RUNNING` runs and `state = 'ERROR'` runs terminated within `1 minute`.
- **Implemented Correction:** Updated `database/migrations/0007_rls_and_grants.sql` and verified against live PostgreSQL `18.6`.
- **Regression Test:** `apps/api/tests/postgres_schema_and_rls.rs`, `apps/api/tests/postgres_queue_and_concurrency.rs`.
- **Retest Result:** **PASS**.
- **Remaining Risk:** None.

---

### `FND-W05-003` — Cross-Tenant `MAX_QUEUED = 50` Enforcement Bypass Under Row-Level Security
- **Severity:** High
- **Status:** Remediated & Retested
- **Source File & Line:** `database/migrations/0009_global_queue_cap.sql` (lines `1–68`), `apps/api/src/queue.rs`
- **Affected Requirements:** `W05.2`, `NFR-06`, `F44`, `T26`, `T45`
- **Description:** Under `FORCE ROW LEVEL SECURITY`, `SELECT count(*) FROM verifystack.runs WHERE state = 'QUEUED'` executed by `vs_api_runtime` inside `TenantOp` returns only the calling tenant's queued count, allowing two tenants (`Org A` and `Org B`) to exceed the SDE global `MAX_QUEUED = 50` queue ceiling without detecting each other's rows.
- **Root Cause:** Global capacity counting queried an RLS-filtered table (`runs`) rather than an atomic cluster-wide counter.
- **Security/Engineering Impact:** Multi-tenant queue flooding could exceed `50` queued jobs globally (`F44` / `T45`).
- **Recommended Remediation:** Add a single-row counter table `verifystack.queue_capacity` (`id = 1`, `CHECK (queued_count BETWEEN 0 AND 50)`) updated exclusively by a `SECURITY DEFINER` `AFTER INSERT OR UPDATE OF state OR DELETE` trigger (`sync_global_queue_capacity` with `FOR UPDATE` row lock and pinned `search_path`). Keep `queue_capacity` read-only (`SELECT`) to `vs_api_runtime` without revealing any tenant IDs or payloads.
- **Implemented Correction:** Added `database/migrations/0009_global_queue_cap.sql` and verified in `create_verification_run` across Org A + Org B (`50` total queued -> `51st` rejected with HTTP `429`).
- **Regression Test:** `apps/api/tests/postgres_queue_and_concurrency.rs::w05_idempotency_queue_capacity_50_and_cursor_pagination_hold`.
- **Retest Result:** **PASS**.
- **Remaining Risk:** None.

---

### `FND-W05-004` — Built-In Keyword Qualification (`GREATEST`/`LEAST`) & Port-Zero URL Validation Edge
- **Severity:** Medium
- **Status:** Remediated & Retested
- **Source File & Line:** `apps/api/src/queue.rs` (`heartbeat_job`), `apps/api/src/db.rs`
- **Affected Requirements:** `W05.1`, `W05.3`
- **Description:** `pg_catalog.least(...)` in `heartbeat_job` failed PostgreSQL SQL parsing because `LEAST` and `GREATEST` are SQL special syntactic constructs, not catalog functions. Additionally, `DbConfig::validate` ensured strict port checks for database URLs.
- **Implemented Correction:** Replaced qualified `pg_catalog.least`/`pg_catalog.greatest` with SQL keywords `LEAST`/`GREATEST` across `apps/api/src/queue.rs` and `database/migrations/0009_global_queue_cap.sql`.
- **Regression Test:** `apps/api/tests/postgres_queue_and_concurrency.rs`, `apps/api/tests/postgres_schema_and_rls.rs::w05_db_config_enforces_hosted_fail_closed_and_ssl_downgrade_prevention`.
- **Retest Result:** **PASS**.
- **Remaining Risk:** None.

---

### `FND-W05-005` — Mid-Run Target/Rule Approval Revocation Must Block `PASS` While Preserving `FAIL` Violations
- **Severity:** High
- **Status:** Remediated & Retested
- **Source File & Line:** `apps/api/src/queue.rs` (`complete_job`, lines `1217–1265`)
- **Affected Requirements:** `FR-03`, `FR-09`, `NFR-01`, `T22`, `T46`
- **Description:** If a target approval or rule-version approval is revoked while an execution attempt is `RUNNING`, trusting stale approvals at `complete_job` could finalize `PASS`, whereas failing the HTTP request with `403` before persistence would discard observed `P3` cross-tenant `FAIL` violations (`F08` / `T46`).
- **Root Cause:** Mid-run revocation affects context trustworthiness (`post`), not whether a confirmed authorization breach occurred during `P3`.
- **Implemented Correction:** Inside `complete_job`, re-verify `target_approvals` and `rule_version_approvals` inside the finalizing transaction (`approvals_still_active`); when revoked mid-run (`!approvals_still_active`), clear `eval_obs.context.post = None` before calling `vs_core::evaluate(&plan, &eval_obs)`. Per SDE Section 5.4 precedence, a confirmed `P3` leak still evaluates to `FAIL` with `observed_violation = true`, while an otherwise clean run degrades safely to `INCONCLUSIVE` (`POSTCONDITION_FAILED`) and never commits `PASS`.
- **Regression Test:** `apps/api/tests/postgres_queue_and_concurrency.rs::w05_slots_per_target_exclusion_restart_persistence_fencing_sweeper_and_completion`.
- **Retest Result:** **PASS**.
- **Remaining Risk:** None.

---

### `FND-W05-006` — Concurrent `SKIP LOCKED` Sibling-Target Contention Causing False Empty Claim
- **Severity:** Medium
- **Status:** Remediated & Retested
- **Source File & Line:** `apps/api/src/queue.rs` (`claim_next_job`, lines `655–960`)
- **Affected Requirements:** `W05.2`, `W05.3`, `NFR-06`, `T26`
- **Description:** Repeated release stress runs of `postgres_queue_and_concurrency` surfaced an intermittent panic (`c2 expected job`, `rc=101`) when two runners (`r1`, `r2`) called `claim_next_job` concurrently via `tokio::join!` with two queued runs for `target_a1` ahead of runs for `target_t2` / `target_t3`.
- **Root Cause:** While `r1` held a `FOR UPDATE` row lock on the first `target_a1` run prior to committing `INSERT INTO active_target_slots`, `r2` skipped the locked row (`SKIP LOCKED`), observed an empty `active_target_slots` snapshot, selected the *second* queued `target_a1` run, blocked on `ON CONFLICT DO NOTHING` until `r1` committed, received `target_locked = None`, rolled back, and immediately returned `Ok(None)` even though `target_t2` and `target_t3` were waiting with a free global slot.
- **Security/Engineering Impact:** Concurrent runners suffered spurious empty claims (`204 No Content`) whenever queued batches started with multiple jobs for the same target, hurting scheduler reliability under `tokio::join!` / multi-runner concurrency. No safety violation occurred (mutual exclusion held), but eligible non-conflicting jobs were missed on that poll cycle.
- **Recommended Remediation:** Extract `claim_next_job_once` returning `ClaimAttempt::{Claimed(Box<ClaimedJob>), Empty, TargetSlotContended}` and retry up to `MAX_CLAIM_CONTENTION_RETRIES` (`16`) strictly when `TargetSlotContended` occurs; the next `READ COMMITTED` transaction sees the committed `active_target_slots` row and cleanly selects the distinct-target run.
- **Implemented Correction:** Refactored `apps/api/src/queue.rs` (`ClaimAttempt`, `claim_next_job`, `claim_next_job_once`).
- **Regression Test:** `apps/api/tests/postgres_queue_and_concurrency.rs` executed **5/5 consecutive `--release` runs** (`rc=0`) without recurrence.
- **Retest Result:** **PASS** (`5/5` release repeats + workspace debug/release pass).
- **Remaining Risk:** None.

---

### `FND-W05-007` — Ephemeral Windows `initdb` Pipe Deadlock & `.expect_err` Lint Failures in Test Harness
- **Severity:** Low
- **Status:** Remediated & Retested
- **Source File & Line:** `apps/api/tests/postgres_common/mod.rs` (lines `102–135`), `postgres_schema_and_rls.rs`, `postgres_queue_and_concurrency.rs`
- **Affected Requirements:** Engineering QA reliability (`NFR-11`)
- **Description:** `Command::new("initdb").output()` hung intermittently on Windows `x86_64-pc-windows-msvc` due to anonymous stdout/stderr pipe inheritance across `initdb` -> `cmd.exe` -> `postgres --single`, and workspace lints (`clippy::expect_used = "warn"`) flagged `.expect_err` calls in new test files.
- **Implemented Correction:** Redirected `initdb` stdin/stdout/stderr to `Stdio::null()` / `initdb.log` with `--no-sync` in `EphemeralPostgres::start`, and routed error assertions through `postgres_common::must_err`.
- **Retest Result:** **PASS** across debug, release, `llvm-cov`, and `cargo-mutants` sweeps.

---

### `FND-W05-008` — Deferred External Cloud Provisioning & Windows Platform Boundaries
- **Severity:** Informational
- **Status:** Documented (Supabase Live Validated; `W09` & `W08` Gates Preserved)
- **Source File & Line:** `.env.example`, `.secrets/supabase-prod-ca.crt`, `docs/database/{SUPABASE_SETUP,RDS_SETUP,CLOUDFLARE_INTEGRATION}.md`
- **Description:**
  1. **Live Supabase Verification Completed:** Connected cleanly over `verify-full` TLS (`.secrets/supabase-prod-ca.crt`) to `aws-0-eu-west-1.pooler.supabase.com:5432` (`PostgreSQL 17.12`), applied `002_supabase_setup.sql`, `0001`–`0009`, and `001_local_synthetic_seed.sql`, registered restricted runtime (`vs_api_runtime`) & migrator (`vs_migrator`) passwords in untracked `.env`, verified pooler logins, `FORCE RLS` (`0` rows without context / `1` row with `TenantOp`), Data API role revocations (`anon`/`authenticated`/`service_role` all `f`), and `vs-api.exe` live startup (`exit 0`, `db=supabase`). Additionally removed the `APP_ENV=local` no-DB fallback from `ApiFullStartupConfig`/`main.rs` and switched the unset `DB_PROFILE` default to `DbProfile::Supabase`.
  2. **Amazon RDS & Cloud Deployment (`W09`):** `DbProfile::Rds` configuration, `verify-full` CA checks, downgrade rejection, and operational guides are implemented; AWS RDS provisioning and IAM roles remain deferred to `W09`.
  3. **Linux Coverage-Guided `libFuzzer` (`W08`) & Controlled Pilot (`UD-07`):** Carried forward unchanged from W03/W04 acceptance gates.

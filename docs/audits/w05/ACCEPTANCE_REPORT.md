# VerifyStack W05 Engineering Acceptance Report

- **Package:** `W05` — PostgreSQL Persistence, Database Security, Row-Level Security, Transactional Queue, Worker Recovery, Cloud Connectivity & Audits (`W05.1`–`W05.4`)
- **Base Commit Reviewed:** `f8bcc739811ce6e65097ac289af661992e491024` + audited W05 implementation & audit diffs (`feature/w05-postgres-persistence`)
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), pinned `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`, local PostgreSQL `18.6`

---

## 1. W05 Gate Checklist

| Category | Gate Criterion | Status | Verified Evidence |
|---|---|---|---|
| **Architecture & Boundaries** | `W05.1`–`W05.4` complete inside locked workspace (`sqlx 0.9.1` in `vs-api` only; `vs-runner` zero `sqlx`; `vs-core` pure) | **PASS** | `cargo +1.100.1 tree -p vs-runner --locked` (`0` hits), `cargo tree -p vs-api -i sqlx-sqlite` (empty), `vs_core::evaluate` called inside `complete_job` |
| **Schema, Roles & RLS** | 9 idempotent migrations (`0001`–`0009`), composite `(project_id, entity_id)` FKs (`23503`), immutability/canary triggers, 6 separated roles, `FORCE RLS` + tx-local `set_config` | **PASS** | `w05_schema_migrations_role_privileges_composite_fks_immutability_and_rls_hold`, `pg_dump`/`pg_restore` RLS preservation |
| **Queue, Slots, Fencing & Recovery** | Idempotency (`409` on mismatch), `MAX_QUEUED = 50` (`429`), `MAX_ACTIVE_RUNS = 2`, `MAX_ACTIVE_PER_TARGET = 1`, `attempt_id` fencing (`409`), `15 s` leases, `45 s` deadline, `vs_scheduler` sweeper, atomic `PASS`/`FAIL`/mid-run revocation `INCONCLUSIVE` | **PASS** | `postgres_queue_and_concurrency.rs` (`5/5` `--release` repeats + debug/release pass), `queue.rs` `ClaimAttempt` concurrency fix (`FND-W05-006`) |
| **TLS, Profiles & Outage Fail-Closed** | `Supabase` default under `APP_ENV=local` (`Local` override only for explicit local/Docker DB, zero `"none (local-only)"` no-DB fallback); hosted `vs-api.exe` exits `13` on unsafe/missing DB config; `/readyz` returns `503` cleanly during PG outage | **PASS** | `w05_db_config_enforces_hosted_fail_closed...`, `w05_tls_verify_full_accepts_trusted_san...`, live `vs-api.exe` (`4x` `exit 13` incl. missing `DATABASE_URL` locally), `/readyz` outage test |
| **Cloud Connectivity** | **Live Supabase PostgreSQL `17.12`** verified via Supavisor Session Pooler (`aws-0-eu-west-1.pooler.supabase.com:5432`) with `verify-full` + `.secrets/supabase-prod-ca.crt`; **Amazon RDS** documented (`W09`) | **PASS (Supabase Live; RDS `W09`)** | Executed `002_supabase_setup.sql`, `0001`–`0009`, `001_local_synthetic_seed.sql`; verified `vs_api_runtime` & `vs_migrator` pooler auth, RLS (`0`->`1` rows), Data API revokes (`f`/`f`/`f`), and live `vs-api.exe` `exit 0` (`db=supabase`); RDS provisioning deferred to `W09` |
| **Quality, Coverage & Mutations** | `fmt`, `clippy -D warnings`, debug (`120/120`), release (`120/120`), `llvm-cov` (`84.87%` workspace prior to small `db.rs`/`main.rs` Supabase-default edit), targeted `cargo-mutants` (`83/83` viable caught), `cargo-audit` / `cargo-deny` (`0` advisories), zero canary leaks | **PASS** | `fmt_rc=0`, `clippy_rc=0`, `test_ws_rc=0`, `release_test_rc=0`, `release_build_rc=0`, `5/5` `--release` concurrency repeats; Linux `libFuzzer` stays deferred to `W08` (`DL-015`) |

---

## 2. Final W05 Go / No-Go Decision

### **Decision: CONDITIONAL (APPROVED FOR W06 CODE PROGRESSION; SUPABASE LIVE VALIDATION PASSED, AWS RDS GATED AT W09)**

- **Meaning:** All **W05.1–W05.4** schema integrity, composite FKs, immutability triggers, separated roles, acyclic `FORCE ROW LEVEL SECURITY`, transactional concurrency slots, fencing, sweeper recovery, atomic `vs_core::evaluate` result commits, local `verify-full` TLS, **live Supabase PostgreSQL `17.12` bootstrap/migrations/seed/pooler RLS**, persistent revocation, backup/restore, and `T24`–`T31`, `T45`, `T46` acceptance tests are **implemented and independently validated with zero unresolved Critical or High defects**. Furthermore, `vs-api` now defaults `APP_ENV=local` directly to `DbProfile::Supabase` with zero local-only no-DB fallback. **W06** (canonical evidence export, deployment registry & freshness/coverage release policy) is unblocked in-tree.
- **Explicit Conditions Carried Forward (Non-Production Safeguards):**
  1. **`W09` Amazon RDS & VPC/IAM Gate (`FND-W04-005` / `FND-W05-008`):** Real AWS RDS provisioning, private VPC routing, IAM database/Secrets Manager isolation, and live Cognito user pool integration remain gated on `W09`.
  2. **Carried Forward (`UD-07` & `DL-015`):** `ExecutionProfile::ControlledPilot` stays fail-closed disabled until `UD-07` resolves pre-parse `16,384`-byte HTTP/1.1 header limits; continuous LLVM `libFuzzer` runs on Linux CI in `W08`.

---

## 3. Recommended Next Action

1. Review the W05 diffs, `database/migrations/0001`–`0009`, `docs/adr/ADR-0001`–`ADR-0007`, `docs/database/*`, and `docs/audits/w05/*` before committing/opening a PR on `feature/w05-postgres-persistence` (keeping gitignored `.env` & `.secrets/` untracked).
2. Advance to **W06** only upon explicit founder approval (never proceed to W06 or W09 automatically).

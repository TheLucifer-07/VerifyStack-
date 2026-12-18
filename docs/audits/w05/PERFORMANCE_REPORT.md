# VerifyStack W05 Performance & Reliability Report

- **Base Commit:** `f8bcc739811ce6e65097ac289af661992e491024` + audited W05 workspace diffs (`feature/w05-postgres-persistence`)
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), pinned `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`, local PostgreSQL `18.6`
- **Built Release Binaries (`cargo +1.100.1 build --workspace --release --locked -j 1`):**
  - `verifystack.exe`: `6,516,736` bytes
  - `demo-api.exe`: `3,044,864` bytes
  - `vs-api.exe`: `1,618,432` bytes
  - `vs-runner.exe`: `128,000` bytes
- **Methodology Notice:** All persistence, TLS, backup/restore, and queue concurrency timings were measured against local isolated PostgreSQL `18.6` instances on loopback (`127.0.0.1`). These numbers validate bounded local latency, lock-free contention convergence, and fail-closed startup/outage guarantees; they do **not** claim Amazon RDS or Supabase multi-region SLA benchmarks.

---

## 1. Live `vs-api.exe` Fail-Closed Startup Gate (`T23` — Release Binary)

| Scenario | Expected Exit | Observed Exit | Verified Error Message / Behavior |
|---|---:|---:|---|
| `APP_ENV=demo` + `PERSISTENT_AUTH_BACKEND=postgres` + missing `DATABASE_URL` | `13` | **`13`** | `vs-api startup failed closed: hosted startup requires persistent authorization and revocation backends` |
| `APP_ENV=demo` + `DB_PROFILE=local` + `DATABASE_URL` | `13` | **`13`** | `vs-api startup failed closed: invalid database startup configuration: database configuration invalid: DB_PROFILE=local is forbidden when APP_ENV is hosted` |
| `APP_ENV=demo` + `DB_PROFILE=rds` + `DB_SSL_MODE=require` | `13` | **`13`** | `vs-api startup failed closed: invalid database startup configuration: database configuration invalid: supabase and rds profiles require DB_SSL_MODE=verify-full` |

---

## 2. Measured `--release` Persistence, Queue & Security Suite Timings

Measured directly against the compiled `--release` test executables in `target\release\build\vs-api`:

| Suite / Scenario | Exact Result | Measured Wall Time | Notes |
|---|---|---:|---|
| `postgres_queue_and_concurrency` (`cargo test --release`) | **2/2 PASS** (`exit 0`) | `13.32 s` | Includes `initdb`, 9 migrations, `50`-run global queue cap, cursor pagination, concurrent `r1`/`r2` claims, PG stop/restart, fencing, sweeper & `PASS`/`FAIL`/mid-run revocation -> `INCONCLUSIVE` |
| `postgres_schema_and_rls` (`cargo test --release`) | **4/4 PASS** (`exit 0`) | `32.39 s` | Includes `2` TLS `initdb` clusters (`openssl` X.509 CA/SAN `verify-full`), `9` migrations, role/RLS checks, composite FKs, triggers, rollback, `pg_dump`/`pg_restore`, persistent revocation & `/readyz` outage |
| `cognito_and_jwks` (`--release` standalone) | **2/2 PASS** (`exit 0`) | `92.07 ms` | 22 Cognito/JWKS & hosted config edge cases |
| `property_and_fuzz` (`--release` standalone) | **7/7 PASS** (`exit 0`) | `318.12 ms` | Proptests + `10,000` deterministic fuzz iterations (`db_url`, `complete_job`, JWKS/JWT) |
| `rbac_ci_runner_axum` (`--release` standalone) | **2/2 PASS** (`exit 0`) | `56.66 ms` | Full 60-cell RBAC + Axum principal isolation |

---

## 3. Consecutive Release Queue Concurrency Stress Repeats (`postgres_queue_and_concurrency`)

Executed **5 consecutive `--release` runs** (`--test-threads=1`) after fixing `FND-W05-006` (`ClaimAttempt` contention retry in `apps/api/src/queue.rs`):

| Run | Exit Code | Wall Time (ms) | Outcome |
|---|---:|---:|---|
| Repeat 1 | `0` | `13,364.11` | **PASS** (`2/2`) |
| Repeat 2 | `0` | `13,541.78` | **PASS** (`2/2`) |
| Repeat 3 | `0` | `13,992.73` | **PASS** (`2/2`) |
| Repeat 4 | `0` | `18,194.47` | **PASS** (`2/2`) |
| Repeat 5 | `0` | `17,735.16` | **PASS** (`2/2`) |

**Bounded Resource Limits Enforced in W05:**
- `MAX_QUEUED = 50` (cross-tenant `queue_capacity` row + `429`), `MAX_ACTIVE_RUNS = 2` (`execution_slots`), `MAX_ACTIVE_PER_TARGET = 1` (`active_target_slots`), `MAX_CLAIM_CONTENTION_RETRIES = 16`, cursor `list_project_runs` `limit <= 100`, `MAX_OBSERVATION_BYTES <= 8,192`, `MAX_EVIDENCE_BYTES <= 65,536`, `DEFAULT_LEASE_SECONDS = 15`, `DEFAULT_RUN_TIMEOUT_SECONDS = 45`, DB pool `statement_timeout_ms = 5,000` / `lock_timeout_ms = 2,000` / `idle_in_transaction_timeout_ms = 10,000`.

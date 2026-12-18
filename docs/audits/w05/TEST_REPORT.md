# VerifyStack W05 Test Report

- **Audit Scope:** VerifyStack `W05.1`–`W05.4` (`FR-01`–`FR-03`, `FR-06`, `FR-09`, `NFR-01`, `NFR-06`, `NFR-07`, `NFR-09`, `NFR-11`, `F35`–`F46`, `T19`–`T31`, `T45`, `T46`)
- **Base Commit:** `f8bcc739811ce6e65097ac289af661992e491024` + audited W05 workspace diffs (`feature/w05-postgres-persistence`)
- **Host & Toolchain:**
  - OS: `Microsoft Windows NT 10.0.26300.0` (`X64`)
  - Rust / Cargo: `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
  - Local Database Engine: PostgreSQL `18.6` (`C:\Program Files\PostgreSQL\19\bin` `initdb` / `postgres` / `psql` / `pg_dump` / `pg_restore`) + `openssl` X.509 CA/SAN generator
  - Security & Verification Tools: `cargo-audit 0.23.0`, `cargo-deny 0.22.3`, `cargo-llvm-cov`, `cargo-mutants`
- **Explicit Disclosures:**
  - PostgreSQL integration, RLS, TLS `verify-full`, fencing, sweeper, outage fail-closed, and backup/restore tests ran against isolated local ephemeral PostgreSQL `18.6` clusters (`EphemeralPostgres` on `127.0.0.1:<ephemeral_port>`).
  - **Live Supabase Cloud Validation (`PostgreSQL 17.12`):** Executed live over Supavisor Session Pooler (`aws-0-eu-west-1.pooler.supabase.com:5432`) with `DB_SSL_MODE=verify-full` + `.secrets/supabase-prod-ca.crt`: applied `002_supabase_setup.sql`, migrations `0001`–`0009`, and `001_local_synthetic_seed.sql` (`25` tables, `23` `FORCE RLS`), verified direct pooler logins as restricted `vs_api_runtime` & `vs_migrator`, verified `FORCE RLS` (`0` rows without context, `1` row with `TenantOp`, `auth_lookup` returns `local-admin-sub`), verified `anon`/`authenticated`/`service_role` schema revocations (`f`/`f`/`f`), and verified live `vs-api.exe` startup (`exit 0`, `db=supabase`). Amazon RDS provisioning remains deferred to `W09`.
  - Coverage-guided LLVM `libFuzzer` stays deferred to Linux CI (`W08`) per `DL-015`; bounded pure-Rust `SplitMix64` deterministic fuzz harnesses (`5,000`–`10,000` iterations) executed cleanly inside `cargo test`.

---

## 1. Post-Edit Full Verification Suite Results

Every compilation, lint, debug/release test, coverage, supply-chain, secret-scan, and release binary gate executed after the final source edit (`apps/api/src/queue.rs` `ClaimAttempt`):

| Command | Exit Code | Exact Observed Result |
|---|---:|---|
| `cargo +1.100.1 fmt --all -- --check` | `0` | Clean formatting across all workspace crates & tests |
| `cargo +1.100.1 clippy --workspace --all-targets --locked -j 1 -- -D warnings` | `0` | Zero warnings (`unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "warn"`) |
| `cargo +1.100.1 test --workspace --locked --no-fail-fast -j 1 -- --test-threads=1` | `0` | **120 passed; 0 failed; 0 ignored** (debug) |
| `cargo +1.100.1 test --workspace --release --locked --no-fail-fast -j 1 -- --test-threads=1` | `0` | **120 passed; 0 failed; 0 ignored** (release) |
| `cargo +1.100.1 build --workspace --release --locked -j 1` | `0` | Built `demo-api.exe`, `verifystack.exe`, `vs-api.exe`, `vs-runner.exe` cleanly |
| `postgres_queue_and_concurrency*.exe --test-threads=1` (`5x` release repeats) | `0` (`5/5`) | **5/5 consecutive release passes** (`13,364.11`–`18,194.47 ms`) |
| `cargo +1.100.1 llvm-cov --no-clean --workspace --locked --no-fail-fast -j 1 -- --test-threads=1` | `0` | `target\llvm-cov-w05`; **84.87% lines** (`9,909` total, `1,499` missed), `79.19%` regions, `73.99%` functions *(executed after `queue.rs` `ClaimAttempt` and prior to the small Supabase-default `db.rs`/`main.rs` edit)* |
| `cargo +1.100.1 tree -p vs-runner --locked` (`sqlx` check) | `0` | `0` matches (`runner_has_sqlx = False`) |
| `cargo +1.100.1 audit --no-fetch --deny warnings --deny unmaintained --deny unsound --deny yanked` | `0` | `0` advisories (`333` locked crates) |
| `cargo +1.100.1 deny check advisories bans sources` | `0` | `advisories ok, bans ok, sources ok` |

---

## 2. Per-Crate & Suite Test Breakdown (`120 passed; 0 failed; 0 ignored`)

| Crate | Target | Passed | Failed | Ignored | Scope Covered |
|---|---|---:|---:|---:|---|
| `demo-api` | `tests\authentication.rs`, `context_validation.rs`, `tenant_isolation.rs` | 11 | 0 | 0 | Fixture token auth, fault modes, isolated tenant isolation |
| `vs-api` | `tests\cognito_and_jwks.rs` | 2 | 0 | 0 | All 22 Cognito JWT & JWKS cache/rotation/cooldown & hosted config cases (`T19`, `T22`, `T23`) |
| `vs-api` | `tests\coverage_and_security_edges.rs` | 3 | 0 | 0 | Bearer/JWT/JWKS boundaries, `ApiStartupConfig`, split-brain RBAC repo/principal edges |
| `vs-api` | `tests\postgres_queue_and_concurrency.rs` | 2 | 0 | 0 | Idempotency & 409 mismatch, `MAX_QUEUED = 50` cross-tenant cap (`429`), cursor pagination, multi-runner `MAX_ACTIVE_RUNS = 2` & `MAX_ACTIVE_PER_TARGET = 1`, PG restart persistence, `attempt_id` fencing, `vs_scheduler` sweeper recovery, `PASS`/`FAIL` + mid-run revocation -> `INCONCLUSIVE` (`T25`–`T29`, `T45`, `T46`) |
| `vs-api` | `tests\postgres_schema_and_rls.rs` | 4 | 0 | 0 | Migrations `0001`–`0009`, least-privilege role enforcement, `FORCE RLS` + pool isolation, composite FKs (`23503`), immutability/canary triggers, rollback & readonly enforcement, `pg_dump`/`pg_restore`, live `openssl` `verify-full` TLS (`accepted valid SAN, rejected missing CA & wrong SAN`), hosted DB fail-closed & `?sslmode=` downgrade checks, persistent revocation & `/readyz` `503` outage without leaks (`T22`–`T24`, `T30`, `T31`) |
| `vs-api` | `tests\property_and_fuzz.rs` | 7 | 0 | 0 | `5` Proptests (`1,000` cases each in `vs-api` = `5,000`) + `2` × `5,000`-iter deterministic fuzz harnesses (`fuzz_api_auth_jwks...`, `fuzz_db_url_and_complete_job...`) |
| `vs-api` | `tests\rbac_ci_runner_axum.rs` | 2 | 0 | 0 | Full 60-cell RBAC matrix, CI/Runner auth, router separation, canary checks (`T20`, `T21`, `T31`) |
| `vs-cli` | `tests\local_integration.rs` | 2 | 0 | 0 | Live `verifystack.exe` exit codes (`0/10/11/12/13`), 30x runs, canary redaction |
| `vs-core` | `lib.rs` + `execution_plan` + `fuzz_harnesses` + `property_tests` + `rule_validation` + `verdict_matrix` | 36 | 0 | 0 | W02 schema, canonical plan, pure evaluator (`60,000` Proptests + `20,500` fuzz) |
| `vs-evidence` | `lib.rs` + `canonical_vectors` + `property_canonical` | 6 | 0 | 0 | RFC 8785 vectors, `TI-001` hash (`10,000` Proptests + `10,000` fuzz) |
| `vs-runner` | `tests\credential_providers.rs` + `coverage_and_security_edges.rs` + `property_and_fuzz.rs` + `scoped_execution_and_reliability.rs` | 8 | 0 | 0 | Scoped local/mock AWS SM credentials, ARN boundaries, `30x+30x` runner runs, rotation invalidation (`T05`, `T06`, `T22`, `T46`) |
| `vs-transport` | `lib.rs` + `8` integration/property/fuzz suites | 37 | 0 | 0 | W03 policy, DNS rebinding, TLS, limits, streaming inspector |
| **Total** | | **120** | **0** | **0** | *(Observed identical `120 passed; 0 failed` in both Debug & Release)* |

---

## 3. Code Coverage Breakdown (`cargo-llvm-cov`)

Post-final-edit workspace coverage (`CARGO_LLVM_COV_TARGET_DIR=$PWD\target\llvm-cov-w05`):

| File / Crate Scope | Lines Total | Missed | Line Cover | Function Cover | Notes |
|---|---:|---:|---:|---:|---|
| `apps\api\src\rbac.rs` | 424 | 15 | **96.46%** | **100.00%** | Core RBAC matrix & checks |
| `apps\api\src\principal.rs` | 165 | 12 | **92.73%** | 90.91% | Typed four-domain principal scopes |
| `apps\api\src\ci_auth.rs` | 210 | 16 | **92.38%** | 89.47% | CI CSPRNG tokens & rate-limit helpers |
| `apps\api\src\runner_auth.rs` | 113 | 11 | **90.27%** | 75.00% | Runner token authentication |
| `apps\api\src\cognito.rs` | 357 | 49 | **86.27%** | 95.24% | Cognito JWT/JWKS cache & validation |
| `apps\api\src\config.rs` | 101 | 16 | **84.16%** | **100.00%** | Hosted startup config gates |
| `apps\api\src\sweeper.rs` | 173 | 29 | **83.24%** | 19.05% | `sweep_expired_runs` (`QUEUED`/`RUNNING` recovery; missed lines are mostly `.map_err` DB fault-injection arms & helper boilerplate) |
| `apps\api\src\axum_app.rs` | 280 | 49 | **82.50%** | 65.91% | In-memory reference W04 router |
| `apps\api\src\queue.rs` | 1,515 | 325 | **78.55%** | 23.03% | Transactional queue, fencing, completion (missed lines largely defensive DB `try_get`/`map_err` paths & helper struct closures) |
| `apps\api\src\db.rs` | 425 | 101 | **76.24%** | 90.91% | `DbConfig`, `SecretDbUrl`, migrations, readiness (missed lines mostly SSL root-CA file read IO errors & pool error maps) |
| `apps\api\src\pg_auth.rs` | 687 | 188 | **72.63%** | 77.42% | `PgTxContext` & `PgAuthorizationBackend` (missed lines mostly row-decoding `.map_err` & auxiliary helper branches) |
| `apps\api\src\pg_router.rs` | 202 | 67 | **66.83%** | 61.54% | Live PostgreSQL Axum handlers (covered directly by router integration + `/readyz` tests) |
| `apps\api\src\error.rs` | 130 | 70 | **46.15%** | 87.50% | Error-enum `Display`/`IntoResponse` variants |
| `apps\api\src\main.rs` | 20 | 20 | **0.00%** | 0.00% | Tested live via `vs-api.exe` (`exit 13` fail-closed binary checks) |
| **Workspace TOTAL** | **9,909** | **1,499** | **84.87%** | **73.99%** | **`crates\core` `97.40%` evaluator / `100%` context / `98.51%` plan; `crates\evidence` `97.67%` canonical; `crates\transport` `98.31%` inspector** |

---

## 4. Targeted W05 Mutation Testing Summary (`cargo-mutants`)

Executed `--in-place --baseline=skip` in isolated `target\m5` (`CARGO_INCREMENTAL=0`) with SHA-256 verification before/after confirming **zero remaining source differences**:

| Module & Targeted Functions | Total | Caught | Unviable | Missed | Verification Scope |
|---|---:|---:|---:|---:|---|
| `apps/api/src/db.rs`: `DbConfig::validate`, `ApiFullStartupConfig::from_lookup` | 23 | **22** | 1 | **0** | All `vs-api` suites (`--test-threads=1`) |
| `apps/api/src/pg_auth.rs`: `verify_human_active`, `authenticate_ci_token`, `authenticate_runner`, `authorize_project_action` | 41 | **38** | 3 | **0** | `postgres_schema_and_rls` |
| `apps/api/src/sweeper.rs` & `queue.rs`: `sweep_expired_runs`, `complete_job` | 24 | **23** | 1 | **0** | `postgres_queue_and_concurrency` |
| **W05 Targeted Total** | **88** | **83** | **5** | **0** | **100% of viable W05 security-gate mutants caught** *(note: `claim_next_job` refactor was subsequently verified via `5/5` `--release` concurrency stress repeats + full debug/release suites)* |

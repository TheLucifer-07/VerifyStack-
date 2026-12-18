# VerifyStack W05 Security Review

- **Audit Scope:** VerifyStack `W05.1`–`W05.4` (`FR-01`–`FR-03`, `FR-06`, `FR-09`, `NFR-01`, `NFR-06`, `NFR-07`, `NFR-09`, `NFR-11`, `F35`–`F46`, `T19`–`T31`, `T45`, `T46`)
- **Base Commit:** `f8bcc739811ce6e65097ac289af661992e491024` + audited W05 implementation & remediation diffs
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), pinned `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`, local PostgreSQL `18.6`
- **Authoritative Spec Status:** [VerifyStack_SDE_v2.0.md](file:///D:/Verify-Stack/VerifyStack-/docs/VerifyStack_SDE_v2.0.md) verified unmodified (`0` diff lines)

---

## 1. Executive Security Summary

`W05` delivers durable PostgreSQL persistence, Row-Level Security (`FORCE ROW LEVEL SECURITY`), transactional job scheduling/fencing/sweeper recovery, and atomic verdict persistence inside `vs-api` (`apps/api`) and `database/` while preserving every `W02`–`W04` isolation invariant:

1. **Separated Database Roles & Zero Privilege Escalation (`database/bootstrap/001_roles_and_extensions.sql`, `002_supabase_setup.sql`, `database/migrations/0007_rls_and_grants.sql`):**
   - Establishes six explicit PostgreSQL roles (`vs_schema_owner`, `vs_migrator`, `vs_api_runtime`, `vs_scheduler`, `vs_retention`, `vs_readonly`), revokes `PUBLIC` and Supabase Data API (`anon`, `authenticated`, `service_role`) access from `verifystack`, and ensures `vs_api_runtime` holds zero `SUPERUSER`, `BYPASSRLS`, `CREATEDB`, `CREATEROLE`, `TRUNCATE`, or DDL ownership privileges.
2. **Acyclic `FORCE ROW LEVEL SECURITY` with Transaction-Local Context (`apps/api/src/pg_auth.rs`, `0007_rls_and_grants.sql`):**
   - Replaces Supabase-only `auth.uid()` assumptions with Cognito/W04 transaction-local parameterized `set_config(..., ..., true)` scopes (`auth_lookup`, `tenant_op`, `worker_claim`, `sweeper`). Zero pooled connection context returns `0` rows (`assert_eq!(no_ctx, 0)`), eliminating session-global leaks across pool reuse.
   - `SECURITY DEFINER` helpers use minimal scope, pinned `search_path = pg_catalog, verifystack`, and explicit `REVOKE ALL ... FROM PUBLIC`.
3. **Cross-Tenant Composite Relational Integrity & Immutability (`database/migrations/0003`–`0006`, `0009`):**
   - Composite `(project_id, entity_id)` foreign keys and `(org_id, project_id)` checks block cross-project runs/rules/targets/actors/deployments inside PostgreSQL (`SQLSTATE 23503`) independently of application authorization.
   - Triggers reject `UPDATE`/`DELETE` on `rule_versions`, `target_versions`, `actor_versions`, `deployments`, `probe_observations`, `run_results`, `evidence_signatures`, and `audit_events` (`vs_retention` purge only), and reject invalid `runs` transitions or raw secret patterns.
   - `database/migrations/0009_global_queue_cap.sql` enforces `MAX_QUEUED = 50` across tenants safely under RLS using single-row `verifystack.queue_capacity`.
4. **Fail-Closed Hosted DB Profile, `verify-full` TLS & Error Redaction (`apps/api/src/db.rs`, `error.rs`, `config.rs`, `main.rs`):**
   - Supports `DbProfile::{Local, Supabase, Rds}` and enforces `DB_SSL_MODE=verify-full` for remote/hosted connections, rejects URL query `?sslmode=` overrides, rejects `DB_PROFILE=local` in hosted environments, and wraps passwords in `SecretDbUrl` (always `"[REDACTED]"` in `Debug`/`Display`). Verified live `vs-api.exe` exits `13` on missing DB config, hosted `DB_PROFILE=local`, and weak `DB_SSL_MODE=require`.
   - `/readyz` checks live DB connectivity and returns `503` without leaking SQL, query text, connection strings, or passwords during database outages.
5. **Transactional Concurrency, Fencing, Sweeper & Sole Evaluator Authority (`apps/api/src/queue.rs`, `sweeper.rs`):**
   - Enforces deadlock-free claim lock ordering (`execution_slots -> runs -> active_target_slots`), bounded contention retry on sibling-target `SKIP LOCKED` races (`FND-W05-006`), global `MAX_ACTIVE_RUNS = 2`, per-target `MAX_ACTIVE_PER_TARGET = 1`, unique `attempt_id` fencing (`409`), `15 s` leases bounded by `45 s` monotonic run deadlines, `vs_scheduler` crash/expiry sweepers, and server-side recomputation of every terminal verdict exclusively via `vs_core::evaluate` and RFC 8785 `vs_evidence::sha256_hex`. Mid-run approval revocation invalidates `post` context (`INCONCLUSIVE`) while keeping confirmed `P3` leaks as `FAIL` (`FND-W05-005`).

---

## 2. Architecture, Dependency & Supply-Chain Integrity

- **Architectural Boundaries (`cargo +1.100.1 tree -p vs-runner --locked`):** `vs-runner` has **zero `sqlx`** or database crate dependencies; `vs-api` never depends on `vs-transport`; `vs-core` remains zero-I/O; zero `sqlx-sqlite` dependencies exist.
- **SQL Injection & SQLx Safety:** Zero string interpolation into SQL statements; embedded migrations execute static `'static str` SQL literals, and every runtime query binds arguments via `$1..$N`. `unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, zero compiler/clippy warnings (`-D warnings`).
- **Supply Chain (`cargo audit` & `cargo deny`):**
  - `cargo +1.100.1 audit --no-fetch --deny warnings --deny unmaintained --deny unsound --deny yanked`: `0` advisories across `333` lockfile crates (`1,659`+ advisory DB).
  - `cargo +1.100.1 deny check advisories bans sources`: `advisories ok, bans ok, sources ok` (two previously reviewed inherited duplicate warnings: `syn` `2.0.119`/`3.0.10`, `untrusted` `0.7.1`/`0.9.0`).
- **Tracked Secret Scan (`git grep`):** Zero credentials, database passwords, private keys, or live tokens in tracked repository files; `.env` and `.secrets/supabase-prod-ca.crt` remain excluded via `.gitignore`.

---

## 3. Explicit Residual Risks & Non-Claims

- **Live Supabase Cloud Validation:** `rustls` / `libpq` `verify-full` TLS handshake against `aws-0-eu-west-1.pooler.supabase.com:5432` with `.secrets/supabase-prod-ca.crt` succeeded (`PostgreSQL 17.12`). Applied `002_supabase_setup.sql`, migrations `0001`–`0009`, and `001_local_synthetic_seed.sql`, provisioned restricted passwords for `vs_api_runtime` and `vs_migrator` into untracked `.env`, verified pooler logins directly as `vs_api_runtime` (`FORCE RLS`: `0` rows without context, `1` row with `TenantOp`, `auth_lookup` returns `local-admin-sub`), confirmed Supabase Data API revokes (`has_schema_privilege('anon'|'authenticated'|'service_role', 'verifystack', 'USAGE') = false`), and confirmed live `vs-api.exe` startup (`exit 0`, `db=supabase`, password redacted). Note: `retention_policies` (global config) and `queue_capacity` (`0009` `SECURITY DEFINER`-managed counter) are the only `2` of `25` `verifystack` tables intentionally without per-tenant RLS (`23/23` tenant/auth/run tables enforce `FORCE ROW LEVEL SECURITY`).
- **RLS Trust Boundary:** Transaction-local RLS (`set_config`) adds defense-in-depth inside SQLx transactions rather than substituting for DB-credential compromise resistance if a runtime secret itself is leaked outside PostgreSQL.
- **RDS & Cloud Network Isolation (`W09`):** Private VPC security groups, AWS RDS provisioning, and live IAM/Secrets Manager/Cognito policies remain out of scope until `W09`.

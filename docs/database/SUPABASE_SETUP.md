# VerifyStack Supabase PostgreSQL Setup Guide (W05 — Profile B)

This guide covers connecting the persistent VerifyStack control plane (`vs-api`) to a dedicated **Supabase PostgreSQL** development database via **SQLx** with TLS verification (`verify-full`), separated migration/runtime roles, and Row-Level Security (RLS).

> [!IMPORTANT]
> **Security Boundaries (SDE & ADR-0001/0002/0003):**
> - **Do NOT** replace Amazon Cognito with Supabase Auth (`auth.uid()` is never used).
> - **Do NOT** use Supabase `service_role` or `anon` API keys or PostgREST/Data API for VerifyStack persistence.
> - **Do NOT** run `vs-api` using the privileged `postgres` role or disable TLS verification (`DB_SSL_MODE=verify-full` is mandatory for `DB_PROFILE=supabase`).
> - **Never** paste real passwords, connection strings, or CA private keys into source code, documentation, or `.env.example`.

---

## Step-by-Step Setup & Verification

### 1. Create a Dedicated Development Project in Supabase
1. Sign in to Supabase and create a dedicated project solely for VerifyStack development (e.g., `verifystack-dev`).
2. Generate and store the database administrator password in a local password manager / secrets store (never commit it).

### 2. Select Region and Review Plan Limits
1. Choose a region geographically close to your development environment (matching AWS region proximity such as `us-east-1` when evaluating RDS parity).
2. Review free/pro tier limits (direct connection limits, pooler `max_client_conn`, storage quota, and compute idle behavior) before sizing `DB_MAX_CONNECTIONS`.

### 3. Open Database Connection Configuration
1. Open **Project Settings -> Database -> Connection Info** in the Supabase dashboard.
2. Note both:
   - **Direct connection host** (`db.<project-ref>.supabase.co`, port `5432`)
   - **Session-mode Supavisor pooler** (`aws-0-<region>.pooler.supabase.com`, port `5432`, username format `<role>.<project-ref>`)

### 4. Choose Direct vs Session-Pooler Mode
- Prefer **Direct PostgreSQL** (`5432`) when your network supports IPv6 (or Supabase IPv4 add-on is enabled).
- Use the **Session-mode pooler** (`5432`) when constrained to IPv4-only networks.
- **Do NOT** use Transaction-mode pooler (`6543`) for `vs_migrator` or unvalidated SQLx prepared-statement workloads (`SET LOCAL ROLE` / prepared statements / advisory locks require session-level consistency unless explicitly audited and configured with `statement_cache_capacity(0)`).

### 5. Verify Network & DNS Compatibility
1. Verify DNS and TCP reachability from your development host on port `5432` before testing migrations.
2. Ensure outbound firewall rules allow TLS on TCP port `5432` without MITM proxy interception.

### 6. Configure Trusted TLS Certificate Verification
1. Download the official Supabase Root CA certificate bundle (`prod-ca-2021.crt`) from the Supabase dashboard into an untracked local path outside Git (for example `.secrets/supabase-ca.crt` or system path).
2. Configure:
   ```dotenv
   DB_PROFILE=supabase
   DB_SSL_MODE=verify-full
   DB_SSL_ROOT_CERT_PATH=C:/path/to/untracked/prod-ca-2021.crt
   ```
3. `vs-api` rejects `DB_SSL_MODE=disable`, `allow`, `prefer`, or `require` when `DB_PROFILE=supabase`. Hostname + CA chain verification (`verify-full`) is strictly enforced by SQLx + `rustls`.

### 7. Provision Migration and Restricted Runtime Roles
Using the administrative `postgres` connection (`psql`), execute `database/bootstrap/002_supabase_setup.sql`:
```powershell
psql "host=db.<project-ref>.supabase.co port=5432 dbname=postgres user=postgres sslmode=verify-full sslrootcert=prod-ca-2021.crt" `
  -v ON_ERROR_STOP=1 -f database/bootstrap/002_supabase_setup.sql
```
Then assign unique strong passwords outside source control via `psql` interactive `\password` or parameterized session commands:
- `vs_migrator` (runs migrations `0001`..`0008`, inherits `vs_schema_owner`)
- `vs_api_runtime` (`NOSUPERUSER NOBYPASSRLS NOINHERIT`, application runtime ONLY)
- `vs_scheduler`, `vs_retention`, `vs_readonly`

### 8. Verify Dedicated VerifyStack Schema & Disable Public Data API Exposure
- `002_supabase_setup.sql` creates schema `verifystack` owned by `vs_schema_owner` and explicitly revokes schema `verifystack` privileges from `PUBLIC`, `anon`, `authenticated`, and `service_role`.
- In Supabase **Settings -> API -> Exposed schemas**, confirm `verifystack` is **NOT** exposed via PostgREST/Data API (keep exposed schemas limited or disabled for VerifyStack tables).

### 9. Apply Version-Controlled Migrations
Set `MIGRATION_DATABASE_URL` in local `.env` (using `vs_migrator` or `vs_migrator.<project-ref>` for session pooler) and apply `database/migrations/0001_*.sql` through `0008_*.sql` sequentially inside transactions (`psql -1 -v ON_ERROR_STOP=1` or `vs-api --migrate`).

### 10. Enable and Verify RLS Policies
`0007_rls_and_grants.sql` enables `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on all 23 tables in `verifystack`. Verify that running `SELECT count(*) FROM verifystack.projects;` as `vs_api_runtime` without transaction-local `set_config` returns `0` rows.

### 11. Confirm Runtime-Role Access Restrictions
Verify as `vs_api_runtime`:
- Attempting `CREATE TABLE verifystack.evil (id INT);` fails with `permission denied`.
- Attempting `TRUNCATE verifystack.audit_events;` fails with `permission denied`.
- Attempting `UPDATE verifystack.run_results SET outcome = 'PASS';` fails with `immutable` trigger error (`42501`).

### 12. Configure SQLx Connection Pooling
Example local `.env` values (placeholders only — tune pool sizes against Supabase plan limits and total API replica count):
```dotenv
APP_ENV=local
DB_PROFILE=supabase

DATABASE_URL=postgres://vs_api_runtime@db.<project-ref>.supabase.co:5432/postgres
MIGRATION_DATABASE_URL=postgres://vs_migrator@db.<project-ref>.supabase.co:5432/postgres
DB_SSL_MODE=verify-full
DB_SSL_ROOT_CERT_PATH=/path/to/supabase-prod-ca.crt

DB_MAX_CONNECTIONS=5
DB_MIN_CONNECTIONS=0
DB_ACQUIRE_TIMEOUT_SECONDS=5
DB_CONNECT_TIMEOUT_SECONDS=5
```
Provide the password via URL-encoded local untracked `.env` or environment secret injection (`DATABASE_URL`), never committed files.

### 13. Execute Database Integration and Tenant-Isolation Tests
Run the `vs-api` integration tests against a dedicated test schema/database to validate RLS isolation, composite foreign keys, idempotency, slot locking, and crash recovery. Never point destructive test harnesses at a shared production-like project.

### 14. Verify Persistence Across Backend Restart
Create a queued or completed synthetic run through `vs-api`, stop the `vs-api` process, restart `vs-api`, and confirm `GET /v1/runs/{run_id}` and `/v1/projects/{project_id}/runs` still return the persisted run state, canonical evidence hash, and sanitized observations.

### 15. Backup, Restore, and Project Teardown
- Export logically via `pg_dump --schema=verifystack --format=custom` (or use Supabase scheduled daily logical backups on paid tiers) and test restoration into a fresh verification database.
- When development is complete, pause or delete the Supabase project from **Project Settings -> General -> Delete project** and securely wipe any local `.env` / CA artifacts if no longer needed.

---

## Troubleshooting Reference

| Symptom | Likely Cause | Safe Resolution (Never Disable TLS) |
|---|---|---|
| Network unreachable / timeout to `db.<ref>.supabase.co` | Host lacks IPv6 connectivity | Switch `DATABASE_URL` to Supabase IPv4 **Session-mode pooler** (`5432`) with username `vs_api_runtime.<ref>`. |
| Authentication failed on pooler | Missing `.<project-ref>` suffix in username | Format pooler username as `vs_api_runtime.<project-ref>`. |
| Certificate verify failed | Missing or wrong CA file in `DB_SSL_ROOT_CERT_PATH` | Download Supabase Root CA (`prod-ca-2021.crt`) and configure `DB_SSL_ROOT_CERT_PATH`; keep `verify-full`. |
| Pooler error on prepared statements | Connected to Transaction pooler (`6543`) | Switch to Direct (`5432`) or Session-mode pooler (`5432`). |
| `connection pool timed out` | `DB_MAX_CONNECTIONS` exceeds Supabase tier limit or leaked tx | Keep `DB_MAX_CONNECTIONS` bounded and never hold DB tx open during HTTP probe execution. |

---

## W05.EXT Synthetic Dataset & Quota Guidance

- **Free Tier Quota Check (Measured):** Inspecting the live Supabase project (`aws-0-eu-west-1.pooler.supabase.com:5432`, PostgreSQL `17.12`) reported `12,801,715` bytes (`12 MB`) used against Supabase Free Tier's `500 MB` database size cap (`25` `verifystack` tables deployed).
- **Scale Placement Rule:** Because the full `1,000,000`-record synthetic dataset (`scale`) consumes `534.19 MiB`–`595.77 MiB` on disk, **keep `integration` (`73.38 MiB`) and `scale` (`595.77 MiB`) strictly on local PostgreSQL** unless running on a sized paid instance.
- **Optional Small Hosted Synthetic Seed:** Only `small` (`14.59 MiB`, `1,000` rows) or `dev` (`20.08 MiB`, `10,000` rows) fit comfortably inside Supabase Free Tier, and require explicit opt-in flags:
  ```bash
  export VERIFYSTACK_SYNTHETIC_ENV=1
  cargo run --release -p vs-api --bin seed_mock_data -- --size small --allow-synthetic --allow-remote-dev
  # Safe removal of synthetic-only rows (`is_synthetic = true`):
  cargo run --release -p vs-api --bin seed_mock_data -- --cleanup --confirm-cleanup --allow-synthetic --allow-remote-dev
  ```
- See [`CLEANUP_AND_RETENTION.md`](file:///D:/Verify-Stack/VerifyStack-/docs/database/CLEANUP_AND_RETENTION.md) for the exact transactional cleanup guarantees.

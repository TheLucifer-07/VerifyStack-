# VerifyStack PostgreSQL Environment Comparison Matrix (W05)

| Dimension | Profile A: Local PostgreSQL | Profile B: Supabase PostgreSQL | Profile C: Amazon RDS PostgreSQL (W09) |
|---|---|---|---|
| **Env Selector** | `APP_ENV=local`, explicit `DB_PROFILE=local` *(test/Docker override only; no in-memory/no-DB server fallback)* | `APP_ENV=local` (**default** when `DB_PROFILE` unset) or `DB_PROFILE=supabase` | `APP_ENV=demo \| pilot`, `DB_PROFILE=rds` (or explicit `DB_PROFILE=supabase`) |
| **Deployment Runtime** | Docker Compose (`postgres:17-alpine`) or local PostgreSQL `18.6` loopback | Managed Supabase Dev Project (`db.<ref>.supabase.co:5432` or Session Pooler `aws-0-eu-west-1.pooler.supabase.com:5432`) | Private-subnet Amazon RDS PostgreSQL (provisioned W09) |
| **TLS Enforcement** | `disable` allowed only on loopback (`127.0.0.1`, `localhost`, `::1`); `verify-full` tested locally with CA | **Mandatory `verify-full`** (`DB_SSL_ROOT_CERT_PATH=.secrets/supabase-prod-ca.crt`); rejects `disable`/`require` | **Mandatory `verify-full`** (`global-bundle.pem` CA + `rds.force_ssl=1`); rejects non-verify-full |
| **Pooling Mode** | Direct TCP / SQLx `PgPool` | Direct (`5432`) or Session-mode Supavisor (`5432`). Transaction pooler (`6543`) unsupported | Direct private VPC or RDS Proxy Session mode (if enabled in W09) |
| **Auth Integration** | VerifyStack Cognito + CI/Runner digests | VerifyStack Cognito + CI/Runner digests (never Supabase Auth) | VerifyStack Cognito + CI/Runner digests + AWS Secrets Manager |
| **Role Separation** | `vs_migrator` + `vs_api_runtime` + `vs_scheduler` + `vs_retention` + `vs_readonly` | Same roles; revokes `verifystack` schema from `anon`, `authenticated`, `service_role` | Same roles via Secrets Manager rotation |
| **RLS Enforcement** | `FORCE ROW LEVEL SECURITY` on all 24 tables (`set_config` `is_local=true`) | Identical policies (`auth.uid()` never used) | Identical policies |
| **W05 Verification Status** | **Executed & Verified Live (PostgreSQL 18.6 test harness)** | **Default Runtime Target; Executed & Verified Live (`PostgreSQL 17.12`, `verify-full`, `002_supabase_setup`, `0001`–`0009`, restricted `vs_api_runtime`/`vs_migrator` pooler roles, `FORCE RLS`, `vs-api.exe` `exit 0`)** | **Adapter & Contract Implemented; Cloud Provisioning Deferred to W09** |

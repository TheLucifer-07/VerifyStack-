# Amazon RDS PostgreSQL Production-Path Configuration (W05 Design — Profile C)

> [!NOTE]
> **Deferred Provisioning Notice:** Per SDE & W05 boundaries, **no AWS RDS instances, VPCs, or Secrets Manager entries are provisioned in W05**. Actual Terraform/OpenTofu RDS provisioning occurs in **W09**. This document defines how the existing W05 schema, roles, and SQLx configuration deploy identically onto Amazon RDS PostgreSQL.

## 1. Compatibility & Engine Alignment

- **Engine Target:** PostgreSQL 16.x / 17.x / 18.x (migrated schema uses standard PostgreSQL SQL, PL/pgSQL triggers, `pg_catalog.set_config`, and `BYTEA`/`JSONB`/`TIMESTAMPTZ` with zero provider-specific extensions).
- **Same SQLx Repository:** `vs-api` uses `DB_PROFILE=rds` with identical queries, migrations (`0001`..`0008`), triggers, and `FORCE ROW LEVEL SECURITY` policies.

## 2. Network, TLS & Secret Integration

1. **Private Network Placement (W09):** RDS PostgreSQL resides in private database subnets (`publicly_accessible = false`) reachable solely from the `vs-api` security group on TCP `5432`. `vs-runner` security groups have **zero** route or SG rule to RDS.
2. **Mandatory Verified TLS:**
   - `DB_PROFILE=rds` enforces `DB_SSL_MODE=verify-full` and rejects `disable`, `allow`, `prefer`, or `require`.
   - `DB_SSL_ROOT_CERT_PATH` points to the official AWS RDS Regional Certificate Authority bundle (`global-bundle.pem`).
   - Parameter group enforces `rds.force_ssl = 1`.
3. **Secrets Management (W09 + W04):**
   - Master / bootstrap admin secret managed outside ECS runtime task roles.
   - `vs_api_runtime`, `vs_scheduler`, and `vs_retention` credentials stored as separate AWS Secrets Manager entries retrieved by `vs-api` / scheduled tasks at startup (never mounted in `vs-runner` task definitions or frontend builds).

## 3. Roles & Connection Pool Sizing

- Bootstrap admin runs `database/bootstrap/001_roles_and_extensions.sql` cleanly (`NOSUPERUSER` compatible with RDS `rds_superuser` — note `001` creates only standard `NOSUPERUSER` roles and standard schema objects without cluster superuser-only syntax).
- CI/CD migration job uses `vs_migrator` (`MIGRATION_DATABASE_URL`); runtime ECS tasks use `vs_api_runtime` (`DATABASE_URL`).
- Pool sizing formula:
  `max_api_replicas * DB_MAX_CONNECTIONS + scheduler_conns + migration_headroom <= rds_max_connections - reserved_admin_conns`.
- Backup & Restore (W09): Automated encrypted RDS snapshots (`30–35` day PITR retention), deletion protection enabled, plus periodic `pg_dump` / snapshot restore verification drills in staging.

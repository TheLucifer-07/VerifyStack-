# VerifyStack Backup & Recovery Procedure (W05)

## Logical Backup & Restore (`pg_dump` / `pg_restore`)

1. **Logical Export (Schema + Data + RLS + Triggers + Grants):**
   ```powershell
   pg_dump -h 127.0.0.1 -p 5432 -U postgres -d verifystack --schema=verifystack --format=custom -f verifystack_backup.dump
   ```
2. **Pre-Restore Target Provisioning:**
   Ensure cluster roles (`vs_schema_owner`, `vs_migrator`, `vs_api_runtime`, `vs_scheduler`, `vs_retention`, `vs_readonly`) exist cleanly on the target instance and `PUBLIC` privileges on `public` schema and target DB are revoked.
3. **Restore Verification:**
   ```powershell
   pg_restore -h 127.0.0.1 -p 5432 -U postgres -d verifystack_restored --exit-on-error verifystack_backup.dump
   ```
4. **Post-Restore Security Validation Checklist:**
   - Verify `verifystack.schema_migrations` checksums match repository migrations (`0001`–`0009`).
   - Verify `FORCE ROW LEVEL SECURITY` remains enabled on all 23 tables (`vs_api_runtime` sees `0` rows without context).
   - Verify canonical `rule_versions.sha256` and `run_results.evidence_hash` match pre-backup values.
   - Verify immutability triggers (`trg_immutable_*`) still block updates on historical tables.
   - Run `ANALYZE;` on the restored database immediately after `pg_restore` so PostgreSQL planner statistics reflect table cardinalities under `FORCE ROW LEVEL SECURITY`.

## Local Automated Verification
Executed automatically inside [`apps/api/tests/postgres_schema_and_rls.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/postgres_schema_and_rls.rs) (`w05_schema_migrations_role_privileges_composite_fks_immutability_and_rls_hold`) and at 10,000-record `Dev` scale inside [`apps/api/tests/database_performance.rs`](file:///D:/Verify-Stack/VerifyStack-/apps/api/tests/database_performance.rs) (`w05_ext_concurrent_rls_queries_backup_restore_and_stale_lease_recovery`) against live PostgreSQL `18.6`, verifying both immediate stop/start persistence and fresh `pg_dump`/`pg_restore` RLS + FK integrity.

# VerifyStack Database (`database/`)

Implements VerifyStack **W05 (`W05.1`–`W05.4`)** PostgreSQL schema, restricted role bootstrap, forward SQL migrations, Row-Level Security (RLS), transactional job queuing, and synthetic local seed fixtures.

## Directory Layout

- `bootstrap/` — Privileged one-time role & schema bootstrap (`001_roles_and_extensions.sql`, `002_supabase_setup.sql`). **Never embeds real passwords.**
- `migrations/` — Ordered SQLx forward migrations (`0001`–`0008`) defining schema `verifystack`, composite project-scoped FKs, immutability & state triggers, forced RLS policies, and indexes.
- `seeds/` — Synthetic-only local seed fixture (`001_local_synthetic_seed.sql`) matching `rules/TI-001.json` (no real secrets).
- `tests/` — Documentation of real PostgreSQL integration, RLS, concurrency, and backup/restore tests (`apps/api/tests/postgres_*.rs`).

## Role Separation

1. `vs_schema_owner` (`NOLOGIN`) — Owns schema `verifystack` and all tables/types/functions so runtime roles cannot bypass `FORCE ROW LEVEL SECURITY`.
2. `vs_migrator` — Member of `vs_schema_owner`; executes version-controlled SQLx migrations only from a controlled migration step.
3. `vs_api_runtime` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) — Restricted runtime role used by `vs-api`; cannot run DDL, bypass RLS, truncate tables, or mutate immutable historical records.
4. `vs_scheduler` (`NOSUPERUSER NOBYPASSRLS`) — Optional separated role for internal queue sweeping if split from runtime pool; shares minimal non-owner grants cleanly.
5. `vs_retention` — Restricted retention cleanup role permitted bounded historical deletes strictly per retention policy.
6. `vs_readonly` — Optional read-only inspection role.

See [docs/database/LOCAL_SETUP.md](../docs/database/LOCAL_SETUP.md) and [docs/database/SUPABASE_SETUP.md](../docs/database/SUPABASE_SETUP.md) for full startup, role-password injection, migration, and backup/restore workflows.

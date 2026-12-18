# ADR-0001: Single PostgreSQL Persistence Model Across Local, Supabase, and Amazon RDS

- **Status:** Accepted (W05)
- **Date:** 2026-12-18
- **Related Requirements:** W05.1, FR-06, NFR-07, DL-001, DL-019

## Context

VerifyStack requires persistent multi-tenant storage across three environments:
1. Local isolated development and integration testing (`APP_ENV=local`).
2. Optional shared remote PostgreSQL development via Supabase (`DB_PROFILE=supabase`).
3. Planned AWS hosted deployments (`APP_ENV=demo`, `APP_ENV=pilot`) using Amazon RDS PostgreSQL (`DB_PROFILE=rds`).

Maintaining separate storage implementations, ORMs, or provider-specific query layers (for example Supabase PostgREST/SDK queries in dev and SQLx in hosted environments) would create schema drift, divergent tenant-isolation enforcement, and non-portable security bugs.

## Decision

VerifyStack uses **one PostgreSQL persistence implementation in `apps/api` (`vs-api`) built on SQLx (`sqlx::PgPool`)** with standard PostgreSQL SQL/DDL (`database/migrations/0001..0008.sql`) across all three profiles (`local`, `supabase`, `rds`).

- `apps/api` (`vs-api`) is the sole crate permitted to depend on `sqlx` and hold PostgreSQL connections.
- `crates/core` remains pure deterministic Rust with zero database/network I/O.
- `apps/runner` (`vs-runner`) remains strictly isolated from PostgreSQL and receives zero `DATABASE_URL` access.
- Profile differences are strictly confined to connection/TLS configuration (`DbProfile::{Local, Supabase, Rds}`) and external bootstrap role scripts (`database/bootstrap/`).
- No provider-specific extensions or Supabase Data APIs (`PostgREST`, `Realtime`, `Storage`, `Supabase Auth`) are used; VerifyStack retains Amazon Cognito for human auth and custom domain-separated CI/runner tokens.

## Consequences

- **Positive:** Identical SQL queries, constraints, triggers, and RLS semantics execute in local CI, Supabase dev, and Amazon RDS.
- **Positive:** Clean migration path from local Docker/PostgreSQL to Supabase dev and RDS without rewriting repository logic.
- **Trade-off / Constraint:** Remote connections (`supabase`, `rds`) require verified TLS (`verify-full` / verified CA) and must avoid PgBouncer transaction-pooling quirks unless prepared statements and session semantics are explicitly validated (Direct or Session pooler only in W05).

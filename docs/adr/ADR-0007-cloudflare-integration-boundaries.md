# ADR-0007: Cloudflare Edge Boundaries and Direct PostgreSQL Connectivity

- **Status:** Accepted (W05)
- **Date:** 2026-12-18
- **Related Requirements:** W05 Spec Sec 03 / Sec 07, SDE Sec 11

## Context

While evaluating Supabase PostgreSQL for shared development and considering future edge delivery/WAF, it is necessary to define explicit architectural boundaries around Cloudflare services so future edge additions do not undermine SQLx transaction semantics, database security, or internal runner isolation.

## Decision

1. Keep the W05 persistence path strictly **Rust Axum (`vs-api`) -> SQLx (`tls-rustls`) -> PostgreSQL** (local PostgreSQL, Supabase PostgreSQL, or future Amazon RDS PostgreSQL).
2. Do **not** introduce Cloudflare D1, Cloudflare Workers DB adapters, Hyperdrive, KV, or Durable Objects into W05.
3. Cloudflare may optionally front public DNS/HTTPS edge routing or future static frontend hosting, subject to strict rules:
   - Never cache tenant-scoped API responses (`runs`, `results`, `audit_events`) or authorization decisions at the edge.
   - Never expose `/internal/v1/*` runner endpoints through public Cloudflare routes.
   - Hyperdrive transaction-pooling mode is NOT approved for SQLx prepared statements or `set_config(..., true)` RLS context unless separately audited and enabled explicitly.
4. No Cloudflare cloud resources are provisioned during W05.

## Consequences

- **Positive:** Retains AWS primary deployment architecture cleanly without introducing split-brain edge state or Hyperdrive pooling hazards.

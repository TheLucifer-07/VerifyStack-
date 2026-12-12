# Synthetic Demo API (`demo-api`)

**Status:** Implemented & Validated (`W01.2`) — independent synthetic staging fixture oracle (`docs/VerifyStack_SDE_v2.0.md` Section 11.3).

## Purpose & Boundaries

`demo-api` is an independent Rust/Axum HTTP service providing deterministic synthetic multi-tenant fixtures for validating VerifyStack's five-probe verification engine.

- **Independent of core engine:** Does NOT depend on `vs-core`, `vs-transport`, `vs-evidence`, or PostgreSQL.
- **In-memory deterministic state:** Uses immutable seeded synthetic tenant/invoice fixtures only (no real PII, financial records, or production credentials).
- **Startup-fixed mode:** `DEMO_API_MODE` (`secure` or `vulnerable`) is fixed at startup; no runtime mode-switching endpoint exists.

## Seeded Synthetic Fixtures

| Alias | Subject | Tenant ID | Owned Invoice | Protected Canary Marker |
|---|---|---|---|---|
| `TENANT_B` (owner) | `sub_tenant_b_001` | `tenant_b` | `inv_b_001` | `synthetic-b-canary-001` |
| `TENANT_A` (challenger) | `sub_tenant_a_001` | `tenant_a` | `inv_a_001` | `synthetic-a-canary-001` |

## Endpoints

| Method & Path | Auth | Behavior |
|---|---|---|
| `GET /healthz` | None | `200 OK` `{"status":"ok","service":"demo-api"}` |
| `GET /api/invoices/{id}` | `Authorization: Bearer <token>` | `200` if owned by principal; in `secure` mode returns `403 {"code":"TENANT_ACCESS_DENIED",...}` for cross-tenant; in `vulnerable` mode returns `200` with target invoice; `404 INVOICE_NOT_FOUND` if missing; `401 UNAUTHORIZED` on invalid credentials |
| `GET /api/context/identity` | `Authorization: Bearer <token>` | `200 OK` returning `alias`, `subject`, `tenant_id`, `active`, `fixture_revision`, `deployment_revision` |
| `GET /api/context/environment` | `Authorization: Bearer <token>` | `200 OK` returning `service`, `app_env`, `mode`, `synthetic_only`, `fixture_revision`, `deployment_revision`, `seeded_tenants`, `seeded_invoice_ids` |

## Startup & Shutdown

### Secure mode (default, loopback `127.0.0.1:8081`)

```sh
APP_ENV=local \
DEMO_API_MODE=secure \
DEMO_API_BIND=127.0.0.1:8081 \
DEMO_API_OWNER_TOKEN=synthetic-local-owner-placeholder \
DEMO_API_CHALLENGER_TOKEN=synthetic-local-challenger-placeholder \
cargo run -p demo-api
```

### Vulnerable mode (isolated local synthetic testing only)

```sh
APP_ENV=local \
DEMO_API_MODE=vulnerable \
DEMO_API_BIND=127.0.0.1:8081 \
DEMO_API_OWNER_TOKEN=synthetic-local-owner-placeholder \
DEMO_API_CHALLENGER_TOKEN=synthetic-local-challenger-placeholder \
cargo run -p demo-api
```

Graceful shutdown: send `SIGINT` (`Ctrl-C`) or `SIGTERM`.

## Environment Safeguards (`config.rs`)

- Non-loopback binds fail closed unless `DEMO_API_ALLOW_NON_LOOPBACK=true`.
- `DEMO_API_MODE=vulnerable` on a non-loopback address additionally requires `DEMO_API_ISOLATED_TEST_NETWORK=true`.
- `DEMO_API_MODE=vulnerable` is prohibited when `APP_ENV=pilot`.
- Local placeholder tokens are rejected when `APP_ENV` is `demo` or `pilot`.
- Tokens must be non-empty and distinct, and `Debug` formatting redacts them to `[REDACTED]`.
- Optional `DEMO_API_CONTEXT_FAULT` (`none` [default], `inactive_challenger`, `same_tenant`) is accepted ONLY when `APP_ENV=local` for local invalid-context verification (`W01.3`/`T05`/`T06`).

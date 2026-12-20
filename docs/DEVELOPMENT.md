# Development Guide — VerifyStack

This guide reflects the **verified development environment** on `W01`–`W05` (update `.env` safely from `.env.example`; never commit secrets or `.secrets/`).

## 1. Prerequisites (SDE Section 4 & 11.1)

| Tool | Required By SDE | Local Machine Status | Notes |
|---|---|---|---|
| Git | Required | **Installed** | Tracked on `feature/w05-postgres-persistence` (`eol=lf` enforced via `.gitattributes`) |
| Rust (`rustup`, `rustc`, `cargo`) | Required (backend, core, runner, CLI) | **Pinned `1.100.1`** | `rust-toolchain.toml` + `Cargo.lock` locked (`--locked` builds verified) |
| Node.js & npm | Required (`frontend/`) | **Installed** | Node.js 22.12+ for the React and Vite dashboard |
| Docker & Docker Compose | Optional (`compose.yaml` local PG) | **Configured** (`compose.yaml`) | Pins `postgres:17.2-alpine` on `127.0.0.1:5432` |
| PostgreSQL (`psql`, `initdb`, `pg_dump`, `pg_restore`) | Required (`database/migrations/`, `W05`) | **Installed (`18.6` at `C:\Program Files\PostgreSQL\19\bin`)** | Runs isolated ephemeral `initdb` test harnesses (`VERIFYSTACK_PG_BIN` override) |
| OpenTofu (`tofu`) | Required for `W09` AWS IaC | **Pending `W09`** | Deferred until `W09` |

## 2. Environment Setup

1. Copy `.env.example` to `.env` for local or Supabase development (never commit `.env` or `.secrets/`):
   ```sh
   cp .env.example .env
   ```
2. Default `.env.example` targets `DB_PROFILE=supabase` with `DB_SSL_MODE=verify-full` and `DB_SSL_ROOT_CERT_PATH=.secrets/supabase-prod-ca.crt` (download the Supabase Root CA `prod-ca-2021.crt` into untracked `.secrets/`). See [`docs/database/SUPABASE_SETUP.md`](database/SUPABASE_SETUP.md) for pooler details and [`docker-compose.yml`](../docker-compose.yml) for local PostgreSQL.
3. Ensure `APP_ENV=local` and loopback bindings (`127.0.0.1`) remain set locally; hosted builds (`demo`/`pilot`) reject `APP_ENV=local`, `DB_PROFILE=local`, missing `DATABASE_URL`, and TLS `< verify-full` with exit code `13` (`T23`).
4. Do not store real AWS credentials, database passwords, production secrets, or live tokens in `.env`, documentation, or `fixtures/`.

## 3. Verification & Workspace Checks

```sh
cargo +1.100.1 fmt --all -- --check
cargo +1.100.1 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.100.1 test --workspace --locked -- --test-threads=1
```

## 4. Workspace Layout

- `crates/core` (`vs-core`) — pure domain core
- `crates/transport` (`vs-transport`) — safe probe transport & inspection
- `crates/evidence` (`vs-evidence`) — canonical JSON & SHA-256 evidence
- `apps/api` (`vs-api`) — control plane API (`Cognito`/`CI`/`Runner` auth, RBAC, PostgreSQL persistence, RLS, job queue, sweeper)
- `apps/runner` (`vs-runner`) — execution plane runner (zero DB access; zero `sqlx`)
- `apps/cli` (`vs-cli` -> `verifystack`) — CLI tool (`validate`, `verify --local`)
- `database/bootstrap/`, `database/migrations/` (`0001`–`0009`), `database/seeds/` — PostgreSQL schema, roles, RLS, indexes, queue triggers, synthetic seeds
- `demo-api/`, `fixtures/`, `rules/`, `contracts/`, `docs/adr/`, `docs/database/`, `docs/audits/` — synthetic A/B oracle, schemas, ADRs, audits (`W02`–`W05`)
- `frontend/` — [sample dashboard, local setup and browser checks](../frontend/README.md). No database or AWS credentials required.
- `infra/aws/`, `scripts/`, `.github/` — scaffolded for `W07`–`W11`

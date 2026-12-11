# Development Guide — VerifyStack

This guide reflects the **actual inspected environment** and foundational repository state at Phase 0 (`W01.1`).

## 1. Prerequisites (SDE Section 4 & 11.1)

| Tool | Required By SDE | Local Machine Status (2026-12-11) | Notes |
|---|---|---|---|
| Git | Required | **Installed** (`git 2.50.0`) | Initialized on `main` |
| Rust (`rustup`, `rustc`, `cargo`) | Required (backend, core, runner, CLI) | **Not installed** | Blocked: install stable Rust via `rustup` before W01 compatibility spike |
| Node.js & npm | Required (`frontend/`, optional `demo-api/`) | **Installed** (`node v24.20.0`, `npm 11.19.0`) | Ready for W01.2/W07 |
| Docker & Docker Compose | Required (local PostgreSQL/fixture stack) | **Installed, daemon stopped** (`Docker 29.8.0`, `Compose v5.5.1`) | Start Docker Desktop/daemon before container runs |
| PostgreSQL 17 (`psql`) | Required (`database/migrations/`, W05) | **Installed** (`psql 17.11` via Homebrew) | Matches SDE Section 4 proposed PostgreSQL 17 |
| OpenTofu (`tofu`) | Required for W09 AWS IaC | **Not installed** | Deferred until W09; not needed for Phase 0 |

## 2. Environment Setup

1. Copy `.env.example` to `.env` for local development (never commit `.env`):
   ```sh
   cp .env.example .env
   ```
2. Ensure `APP_ENV=local` and loopback bindings (`127.0.0.1`) remain set locally. Hosted builds reject `APP_ENV=local` (`T23`, `F24`).
3. Do not store real AWS credentials, production secrets, or live tokens in `.env` or `fixtures/`.

## 3. Rust Toolchain & Compatibility Spike (Pending)

Per `docs/VerifyStack_SDE_v2.0.md` Section 4 and Section 19.2:
- `rust-toolchain.toml` and `Cargo.lock` are **not yet committed** because `rustc`/`cargo`/`rustup` are not installed on this machine and no third-party crates have been compatibility-tested yet.
- Once Rust is installed, run the W01 compatibility spike:
  ```sh
  rustup show
  cargo metadata --format-version 1 --no-deps
  cargo fmt --check
  cargo check --workspace --all-targets
  cargo test --workspace
  ```
- Only after verifying dependency compatibility (especially `axum`, `tokio`, `reqwest` with `rustls`, `sqlx` against PostgreSQL 17, `clap`, and `serde` on Apple Silicon `arm64` and Linux target containers) should `rust-toolchain.toml`, `Cargo.lock`, and pinned dependency versions be added.

## 4. Workspace Layout

- `crates/core` (`vs-core`) — pure domain core
- `crates/transport` (`vs-transport`) — safe probe transport & inspection
- `crates/evidence` (`vs-evidence`) — canonical JSON & SHA-256 evidence
- `apps/api` (`vs-api`) — control plane API
- `apps/runner` (`vs-runner`) — execution plane runner (no DB access)
- `apps/cli` (`vs-cli` -> `verifystack`) — CLI tool
- `frontend/`, `contracts/`, `database/migrations/`, `demo-api/`, `fixtures/`, `rules/`, `tests/`, `infra/aws/`, `scripts/`, `.github/`

## 5. Planned Commands (Not Yet Functional at W01.1)

Application servers, database migrations, Compose services, and frontend bundles are **not implemented** in W01.1. Target commands such as `cargo run -p vs-api`, `cargo run -p vs-runner`, and `npm run dev` in `frontend/` will become active across W01.2–W07.

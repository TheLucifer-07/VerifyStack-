# VerifyStack

**VerifyStack** is a continuous application authorization guarantee verification platform that turns explicit cross-tenant authorization contracts into deterministic, context-validated, release-bound verification evidence.

> **Project status:** `W01`–`W05` (`W05.1`–`W05.4`) are implemented and validated against both **live Supabase PostgreSQL `17.12`** (Session Pooler `verify-full` TLS, custom least-privilege `vs_api_runtime` / `vs_migrator` roles, migrations `0001`–`0009`, `FORCE RLS`, and seed data applied) and isolated local PostgreSQL `18.6` (`pg_dump`/`pg_restore`, failover/concurrency stress). Pure verification core (`vs-core`), RFC 8785 rule canonicalization/hashing (`vs-evidence`), restricted local/hosted transport (`vs-transport`), `verifystack` local CLI, synthetic fixture oracle (`demo-api`), Cognito/CI/Runner auth (`vs-api` + `vs-runner`), and PostgreSQL persistence (`vs-api`, defaulting to Supabase with zero local-only fallback) are operational. Evidence export/signing (`W06`/`W11`), live dashboard integration (`W07`), CI gates (`W08`), and AWS RDS/IaC (`W09`) remain **pending**.

## Explore the dashboard

The React dashboard runs locally with synthetic data. You can inspect a failed verification, follow its five probes, compare release decisions and review sample evidence without starting the backend. **Sample results cannot authorize a release.**

![VerifyStack sample dashboard showing verification history, a blocked release and four rules](docs/images/dashboard.png)

[Dark mode](docs/images/dashboard-dark.png) · [Mobile layout](docs/images/dashboard-mobile.png) · [Interface and motion](frontend/README.md#interface-and-motion)

With Node.js 22.12+ and npm, run these commands from the repository root.

```sh
cd frontend
npm ci
npm run dev
```

Open the URL printed by Vite, usually [localhost:5173](http://localhost:5173/). See the [dashboard guide](frontend/README.md) for a walkthrough, metric definitions and browser checks. The [interaction guide](frontend/README.md#explore-the-interactions) covers Back navigation, chart keyboard shortcuts, filtering and reduced motion.

## Quick Local CLI Usage (`W02.4`)

1. Start the synthetic fixture in one terminal:
   ```sh
   APP_ENV=local DEMO_API_MODE=secure DEMO_API_BIND=127.0.0.1:8081 cargo run -p demo-api
   ```
2. Validate a rule contract and inspect its canonical SHA-256 hash:
   ```sh
   cargo run -p vs-cli -- validate --rule rules/TI-001.json
   ```
3. Run five-probe local verification against the synthetic fixture (local untrusted provenance; unsuitable for hosted promotion):
   ```sh
   cargo run -p vs-cli -- verify --local --rule rules/TI-001.json
   ```

## Synthetic Scale Dataset, Benchmarks & RLS Validation (`W05.EXT`)

VerifyStack includes a deterministic PostgreSQL `COPY` synthetic generator and multi-client RLS benchmark suite (`apps/api/src/synthetic.rs`, `seed_mock_data`, `benchmark_database`) targeting isolated local PostgreSQL (`small`: 1k, `dev`: 10k, `integration`: 100k, `scale`: 1M, `stress`: 5M preset). Safety controls block production/RDS hosts (`APP_ENV=demo|pilot`, `*.rds.amazonaws.com`), isolate synthetic runs via `is_synthetic = true` + `ck_synthetic_never_signed` + `r.is_synthetic = false` runner exclusion, and require `--allow-synthetic` + `--confirm-cleanup` for cleanup.

```sh
# Dry-run 1M distribution check (zero DB changes)
cargo run -p vs-api --bin seed_mock_data -- --config fixtures/synthetic/dataset_config.toml --size scale --dry-run --allow-synthetic

# Seed local isolated synthetic DB (`SEED_DATABASE_URL` / `MIGRATION_DATABASE_URL`), benchmark 10/50/100 clients (`DATABASE_URL`), and clean synthetic rows only
./scripts/seed-mock-data.sh scale
./scripts/benchmark-db.sh 10,50,100 10
./scripts/reset-mock-data.sh
```

See [W05 Synthetic Data Report](file:///D:/Verify-Stack/VerifyStack-/docs/testing/W05_SYNTHETIC_DATA_REPORT.md), [W05 Database Benchmark Report](file:///D:/Verify-Stack/VerifyStack-/docs/testing/W05_DATABASE_BENCHMARK.md), and [W05 RLS Security Report](file:///D:/Verify-Stack/VerifyStack-/docs/testing/W05_RLS_SECURITY_REPORT.md).

## Architecture Overview

VerifyStack separates the **control plane**, **execution plane**, **domain core**, and **client interfaces**:

- `crates/core` (`vs-core`) — Deterministic rule validation, plan compilation, observation validation, verdict evaluation, and typed reason codes. Zero HTTP, SQL, AWS SDK, or UI dependencies.
- `crates/transport` (`vs-transport`) — Safe HTTP probe transport, approved-target policy, bounded response inspection, and credential/context adapter boundaries.
- `crates/evidence` (`vs-evidence`) — RFC 8785 canonical JSON representation, SHA-256 digesting, redacted export, and pilot KMS signing interface.
- `apps/api` (`vs-api`) — Axum control plane API (auth, authorization, queue/leases, verdict recomputation, PostgreSQL persistence).
- `apps/runner` (`vs-runner`) — Execution plane worker polling internal job APIs and executing bounded probes. **No direct database access.**
- `apps/cli` (`vs-cli`, binary `verifystack`) — Local verification CLI, hosted run trigger/poll, and evidence verification.
- `frontend/` — React (JavaScript/JSX) + Vite web dashboard.
- `demo-api/`, `fixtures/`, `rules/` — Controlled synthetic A/B staging fixtures and `tenant_isolation_get` rules.
- `contracts/`, `database/migrations/`, `tests/`, `infra/aws/`, `scripts/` — API/JSON contracts, PostgreSQL 17 migrations, verification suites, OpenTofu AWS IaC, and developer tooling.

## Scope & Product Boundaries

VerifyStack v2.0 MVP targets **authorized synthetic staging environments only**, **HTTP `GET` only**, and a single rule kind (`tenant_isolation_get`). It does not perform production scanning, mutation testing, arbitrary URL discovery, credential guessing, or AI-based verdicts. All non-`PASS` outcomes (`FAIL`, `INCONCLUSIVE`, `ERROR`) block release promotion.

## Documentation

- Authoritative Specification: [docs/VerifyStack_SDE_v2.0.md](docs/VerifyStack_SDE_v2.0.md)
- Agent & Engineering Constraints: [AGENTS.md](AGENTS.md)
- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Development Setup: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)
- Implementation Plan (`W01`–`W11`, `F01`–`F98`, `T01`–`T48`): [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md)
- Threat Model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- Decision Log & Unresolved Questions: [docs/DECISION_LOG.md](docs/DECISION_LOG.md)
- Implementation Progress: [docs/PROGRESS.md](docs/PROGRESS.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security Policy: [SECURITY.md](SECURITY.md)

## Licensing

License selection is **pending founder approval** (see [docs/DECISION_LOG.md](docs/DECISION_LOG.md) and SDE Section 19.2). No software license has been applied yet.

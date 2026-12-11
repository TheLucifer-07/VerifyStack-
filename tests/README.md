# Test Suites (`tests/`)

Status: **Scaffolded (W01.1)** — test suites populate across **W02–W11** (`T01`–`T48`).

Subdirectories (`docs/VerifyStack_SDE_v2.0.md` Section 4 & Section 14):
- `tests/integration/` — PostgreSQL transaction, queue, and fixture HTTP tests
- `tests/security/` — isolated SSRF/egress, authz, canary redaction, and boundary regression tests
- `tests/failure-injection/` — worker crash, lease expiry, DB outage, and transport timeout drills
- `tests/benchmarks/` — repeatable fixture runs and competing baseline measurements

# API and JSON Contracts (`contracts/`)

Status: **`rule.schema.json` Implemented (`W02.1`)** — `result.schema.json` (`W06.1`) and `openapi.yaml` (`W07.1`) remain pending.

Contracts (`docs/VerifyStack_SDE_v2.0.md` Section 4, 5, 8, 9):
- `rule.schema.json` — strict JSON Schema Draft 2020-12 for `tenant_isolation_get` v2 rules (implemented in `W02.1`; see schema description for runtime constraints enforced by `vs-core` beyond JSON Schema)
- `result.schema.json` — canonical sanitized evidence manifest schema (`W06.1`, pending)
- `openapi.yaml` — frozen public and internal REST API contract (`W07.1`, pending)

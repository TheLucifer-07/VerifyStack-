# `verifystack` CLI (`apps/cli`)

**Status:** `validate` and `verify --local` Implemented & Validated (`W02.4` core + `W03` centralized `vs-transport` hardening); hosted `run` and `evidence export/verify` deferred to `W06`–`W07`. `ExecutionProfile::ControlledPilot` remains fail-closed disabled pending `UD-07` and `W09`/`W11`.

## Commands

```sh
# Validate rule schema & print RFC 8785 SHA-256 hash (exit 0 = valid schema only, never gate approval)
cargo run -p vs-cli -- validate --rule rules/TI-001.json

# Run five-probe local verification against demo-api (local_untrusted provenance)
cargo run -p vs-cli -- verify --local --rule rules/TI-001.json [--fixture-origin http://127.0.0.1:8081]
```

## Environment Variables (Never Pass Secrets as CLI Flags)

- `LOCAL_FIXTURE_ORIGIN` (optional, default `http://127.0.0.1:8081`)
- `DEMO_API_OWNER_TOKEN` / `FIXTURE_OWNER_ACTOR_SECRET`
- `DEMO_API_CHALLENGER_TOKEN` / `FIXTURE_CHALLENGER_ACTOR_SECRET`
- `APP_ENV` (must be `local` or unset for `verify --local`)

## Exit Codes (SDE Section 10.2)

- `0`: Valid `PASS` (or `validate` schema success; `gate_approval: false`)
- `10`: `FAIL`
- `11`: `INCONCLUSIVE`
- `12`: `ERROR` or timeout
- `13`: Invalid invocation, rule validation failure, or invalid configuration
- `14`: Invalid evidence or release binding (reserved for `W06`+)

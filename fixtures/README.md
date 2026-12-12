# Synthetic Fixtures (`fixtures/`)

Status: **Implemented (`W02.1` rule fixtures)** — deterministic synthetic rule test fixtures.

- `fixtures/rules/valid_404_denial.json` — valid `tenant_isolation_get` rule using approved `404` denial contract
- `fixtures/rules/invalid_cross_path.json` — invalid rule containing disallowed `cross_path` field
- `fixtures/rules/invalid_duplicate_key.json` — invalid rule containing duplicate `rule_key` JSON members
- `fixtures/rules/invalid_absolute_url.json` — invalid rule containing an absolute URL + query string in `owner_path`

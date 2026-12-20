#!/usr/bin/env bash
set -euo pipefail

# Seeds deterministic W05.EXT synthetic records into an isolated PostgreSQL instance.
# Requires MIGRATION_DATABASE_URL (or SEED_DATABASE_URL) in the environment; never embeds secrets.

SIZE="${1:-scale}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

export VERIFYSTACK_SYNTHETIC_ENV=1

cargo run --release -p vs-api --bin seed_mock_data -- \
  --config fixtures/synthetic/dataset_config.toml \
  --size "${SIZE}" \
  --migrate \
  --allow-synthetic

#!/usr/bin/env bash
set -euo pipefail

# Safely removes ONLY `is_synthetic = true` records from the isolated synthetic PostgreSQL DB.
# Leaves non-synthetic organization, project, run, and audit rows untouched.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

export VERIFYSTACK_SYNTHETIC_ENV=1

cargo run --release -p vs-api --bin seed_mock_data -- \
  --cleanup \
  --confirm-cleanup \
  --allow-synthetic

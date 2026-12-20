#!/usr/bin/env bash
set -euo pipefail

# Runs multi-client (10, 50, 100) RLS-enforced database benchmarks and EXPLAIN (ANALYZE, BUFFERS)
# using the restricted `vs_api_runtime` role via DATABASE_URL.

CONCURRENCY="${1:-10,50,100}"
ITERATIONS="${2:-10}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

export VERIFYSTACK_SYNTHETIC_ENV=1

cargo run --release -p vs-api --bin benchmark_database -- \
  --concurrency "${CONCURRENCY}" \
  --iterations "${ITERATIONS}" \
  --explain \
  --allow-synthetic

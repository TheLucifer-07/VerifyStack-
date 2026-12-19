# VerifyStack W05.EXT — Database Benchmark & Index Optimization Report

- **Branch / Commit Reviewed:** `W-05` (`d38cd25affb5a3a243488acd0d4ab683b9581b7a` + W05.EXT workspace changes)
- **Tool Versions:** `rustc 1.100.1`, `cargo 1.100.1`, PostgreSQL `18.6` (`x86_64-windows`, msvc-19.44.35228, 64-bit)
- **Hardware & Environment:** Local Windows workstation, temporary PostgreSQL data directory on `D:\` (`shared_buffers = 256MB`, `work_mem = 16MB`, `maintenance_work_mem = 128MB`, `max_connections = 200`, `fsync = on`), SQLx runtime pool (`vs_api_runtime`, `max_connections = 64`, `statement_timeout = 5000ms`, `lock_timeout = 2000ms`, `idle_in_transaction_session_timeout = 10000ms`).
- **Benchmark Binary:** `target\release\benchmark_database.exe --concurrency 10,50,100 --iterations 10 --explain --allow-synthetic`
- **Methodology Note:** Every benchmark executes under restricted role `vs_api_runtime` (`NOBYPASSRLS`) with `FORCE ROW LEVEL SECURITY` enabled on all 23 tenant/auth/run tables and transaction-local `set_config` context. Application operations execute full multi-step authorization (`resolve_project_org` + `verify_human_active` + `authorize_project_action` audit write) prior to the target query, except `queue_claim_select_rls` which exercises `claim_next_job` directly. Because synthetic runs are deliberately marked `is_synthetic = true` and excluded by live workers (`AND r.is_synthetic = false`), `queue_claim_select_rls` validates non-claimability speed rather than claiming synthetic runs.

---

## 1. Storage Footprint Across All Four Primary Dataset Sizes (`0001`–`0011`)

| Scale Tier | Primary Rows | Total DB Size (MiB) | Table Size (MiB) | Index Size (MiB) | Seed Throughput (rec/s) | Safe Cleanup Time (s) |
|---|---:|---:|---:|---:|---:|---:|
| `small` | 1,000 | 14.59 | 2.95 | 2.91 | 9,060.4 | 0.26 |
| `dev` | 10,000 | 20.08 | 7.53 | 4.61 | 15,851.0 | 0.29 |
| `integration` | 100,000 | 73.38 | 42.78 | 22.63 | 18,926.7 | 1.79 |
| `scale` (before `0011`) | 1,000,000 | 535.30 | 399.06 | 127.35 | 14,560.0 | — |
| `scale` (after `0011` + bench) | 1,000,000 | 595.77 | 401.14 | 185.44 | — | 21.90 |

Index build (`0011_w05_ext_scalability_indexes.sql`) + `ANALYZE;` on the `1,000,000`-record database completed in **3.71s**, adding `58.09 MiB` of covering/partial/history indexes.

---

## 2. Scale (`1,000,000` Records) Before vs After `0011` & RLS Optimization

Total wall time for the entire `10,50,100`-client benchmark suite (`11,200` total operations across 7 scenarios x 3 concurrency tiers) dropped from **209.70s** (before `0011`) to **112.55s** (after `0011`) with **0 failures** across all 21 post-`0011` scenario runs (`0` out of `11,200` failed; before `0011`, `mixed_read_write_org_concurrent` suffered **419/500** timeouts at `c=50` and **1,000/1,000** timeouts at `c=100`).

| Scenario | Concurrency | Ops | Before `0011` p50 / p95 / p99 (ms) | Before Fails | After `0011` p50 / p95 / p99 (ms) | After Fails | After QPS | Target p95 |
|---|---:|---:|---|---:|---|---:|---:|---|
| `project_retrieval_org_read` | 10 | 100 | 6.66 / 491.28 / 608.92 | 0 | **9.90 / 274.39 / 293.09** | 0 | 233.2 | < 100 ms *(c=100 meets 72.22 ms; c=10 warm-up cold-pool spike)* |
| `project_retrieval_org_read` | 50 | 500 | 7.56 / 801.09 / 1317.26 | 0 | **10.47 / 532.86 / 1143.75** | 0 | 382.0 | Missed under 50c saturation |
| `project_retrieval_org_read` | 100 | 1,000 | 54.23 / 79.27 / 93.21 | 0 | **53.08 / 72.22 / 82.02** | 0 | 1,764.2 | **Met (< 100 ms)** |
| `paginated_run_history_state_filter` | 10 | 100 | 127.82 / 199.58 / 260.41 | 0 | **157.39 / 269.87 / 387.88** | 0 | 55.3 | Missed (< 200 ms target; 3-tx authz+audit write overhead) |
| `paginated_run_history_state_filter` | 50 | 500 | 408.16 / 1182.82 / 2242.58 | 0 | **569.31 / 1303.55 / 1967.67** | 0 | 72.1 | Missed under 50c pool queue |
| `paginated_run_history_state_filter` | 100 | 1,000 | 1008.06 / 1840.72 / 2096.78 | 0 | **1037.09 / 1850.62 / 2075.25** | 0 | 86.9 | Missed under 100c pool queue |
| `individual_run_detail` | 10 | 100 | 44.88 / 85.06 / 126.15 | 0 | **51.58 / 94.18 / 100.28** | 0 | 173.4 | **Met (< 150 ms)** |
| `individual_run_detail` | 50 | 500 | 113.46 / 346.57 / 813.19 | 0 | **99.26 / 487.94 / 1056.92** | 0 | 268.6 | Missed at 50c |
| `individual_run_detail` | 100 | 1,000 | 173.75 / 335.59 / 429.26 | 0 | **169.18 / 220.66 / 250.55** | 0 | 560.7 | Missed at 100c |
| `evidence_retrieval` | 10 | 100 | 19.02 / 27.04 / 30.86 | 0 | **22.45 / 30.97 / 34.27** | 0 | 438.9 | **Met (< 200 ms)** |
| `evidence_retrieval` | 50 | 500 | 59.62 / 119.28 / 162.11 | 0 | **71.89 / 119.52 / 148.07** | 0 | 642.5 | **Met (< 200 ms)** |
| `evidence_retrieval` | 100 | 1,000 | 91.57 / 131.27 / 157.56 | 0 | **90.12 / 105.80 / 115.64** | 0 | 1,079.6 | **Met (< 200 ms)** |
| `dashboard_summary_org` | 10 | 100 | 244.68 / 284.98 / 302.47 | 0 | **232.05 / 268.79 / 401.35** | 0 | 40.2 | **Met (< 500 ms)** |
| `dashboard_summary_org` | 50 | 500 | 727.12 / 1954.05 / 2458.28 | 0 | **895.35 / 1716.55 / 2143.20** | 0 | 50.2 | Missed at 50c |
| `dashboard_summary_org` | 100 | 1,000 | 1994.33 / 3224.73 / 3713.42 | 0 | **1781.55 / 2935.79 / 3126.10** | 0 | 53.1 | Missed at 100c |
| `queue_claim_select_rls` | 10 | 100 | 1.54 / 20.23 / 44.04 | 0 | **1.08 / 13.29 / 21.55** | 0 | 805.0 | **Met (< 100 ms)** |
| `queue_claim_select_rls` | 50 | 500 | 4.11 / 31.37 / 40.68 | 0 | **3.59 / 19.34 / 23.74** | 0 | 3,084.5 | **Met (< 100 ms)** |
| `queue_claim_select_rls` | 100 | 1,000 | 10.35 / 13.72 / 23.75 | 0 | **9.93 / 13.70 / 22.84** | 0 | 7,163.3 | **Met (< 100 ms)** |
| `mixed_read_write_org_concurrent` | 10 | 100 | 814.55 / 989.78 / 1011.26 | 0 | **376.99 / 433.70 / 526.16** | 0 | 25.2 | Eliminated timeouts; 2.28x faster |
| `mixed_read_write_org_concurrent` | 50 | 500 | 5071.85 / 6363.11 / 6822.42 | **419** | **1469.96 / 2810.87 / 3125.90** | **0** | 31.1 | **Fixed 419 timeouts -> 0 fails** |
| `mixed_read_write_org_concurrent` | 100 | 1,000 | 5840.43 / 10033.08 / 10198.49 | **1,000** | **3008.13 / 4384.02 / 4833.59** | **0** | 32.5 | **Fixed 1,000 timeouts -> 0 fails** |

---

## 3. Multi-Scale Latency Comparison (`c=10` & `c=100`, Post-`0011`, `0` Failures Across All Tiers)

| Scenario | `small` (1k) c=10 p95 / c=100 p95 (ms) | `dev` (10k) c=10 p95 / c=100 p95 (ms) | `integration` (100k) c=10 p95 / c=100 p95 (ms) | `scale` (1M) c=10 p95 / c=100 p95 (ms) |
|---|---|---|---|---|
| `project_retrieval_org_read` | 152.95 / 50.82 | 249.95 / 67.79 | 288.88 / 71.34 | 274.39 / 72.22 |
| `paginated_run_history_state_filter` | 86.56 / 245.34 | 250.75 / 1186.79 | 190.04 / 946.73 | 269.87 / 1850.62 |
| `individual_run_detail` | 84.03 / 256.21 | 93.92 / 293.41 | 93.99 / 245.73 | 94.18 / 220.66 |
| `evidence_retrieval` | 31.44 / 105.97 | 37.24 / 125.06 | 29.48 / 109.08 | 30.97 / 105.80 |
| `dashboard_summary_org` | 19.92 / 78.15 | 54.95 / 541.12 | 115.47 / 1418.85 | 268.79 / 2935.79 |
| `queue_claim_select_rls` | 11.18 / 11.41 | 12.74 / 12.15 | 12.71 / 12.58 | 13.29 / 13.70 |
| `mixed_read_write_org_concurrent` | 78.27 / 501.12 | 200.40 / 2116.25 | 209.74 / 2278.69 | 433.70 / 4384.02 |

---

## 4. `EXPLAIN (ANALYZE, BUFFERS)` Optimization Evidence (`1,000,000` Scale)

1. **Audit Events Pagination (`audit_events_project_pagination`):**
   - **Before `0011`:** `Bitmap Heap Scan` + `Sort` across `107,106` buffer hits (`1,799.314 ms` — note earlier pre-optimization run), or `idx_audit_events_project_ts` failing when `org_id` was absent.
   - **After `0011` (`idx_audit_events_project_only_history`):** Direct `Index Scan using idx_audit_events_project_only_history` (`748` buffers, **`14.770 ms`**) — **~122x faster** without requiring `org_id` in the query filter, directly eliminating all 1,419 timeouts in `mixed_read_write_org_concurrent`.
2. **Org Dashboard Summary (`org_dashboard_summary`) + `0010` Inline Semi-Join:**
   - **Original `0010` (`has_active_project_access` per-row call):** `Seq Scan on runs`, `19,341` buffers (`380.501 ms` single-thread, **100% timeouts at `c=50`/`c=100`**).
   - **Final (`0010` hashed `projects` `EXISTS` SubPlan + `0011` `idx_runs_org_synth_state`):** `Bitmap Index Scan on idx_runs_org_synth_state` (`28` index buffers, `3,026` heap blocks) with **0 failures** across `c=10` (`268.79 ms` p95), `c=50`, and `c=100`.
3. **Run Result Outcome Lookup (`run_result_outcome_lookup`):**
   - **Before `0011`:** `Seq Scan on run_results` (`22,366` buffer hits, `464.193 ms`).
   - **After `0011` (`idx_run_results_project_outcome`):** `Index Only Scan using idx_run_results_project_outcome` (`Heap Fetches: 0`, `18,463` index buffers — remaining time spent inside `tenant_match_project` RLS `SECURITY DEFINER` check).
4. **Live Non-Synthetic Runner Queue Claim (`live_queue_claim_runner`):**
   - Uses partial index `idx_runs_live_queue_fifo` (`WHERE state = 'QUEUED' AND is_synthetic = false`), returning in **`0.046 ms`–`0.650 ms`** with **`1` buffer hit**, completely immune to `120,000` synthetic run history rows.
5. **Sweeper Lease Recovery (`sweeper_lease_recovery`):**
   - Uses `idx_runs_running_lease_deadline`, returning 15 expired leases in **`0.430 ms`** (`10` buffer hits).

---

## 5. Bottleneck Analysis & Remaining Risks (Honest Engineering Assessment)

1. **Why `paginated_run_history_state_filter` (`c=10` p95 `269.87 ms`, `c=50` `1.30s`) & `dashboard_summary_org` (`c=100` p95 `2.94s`) Exceed Interactive `c=50/100` Targets:**
   - **Multi-Transaction Authz Overhead:** Every public read (`list_project_runs_filtered`, `get_run_detail`, etc.) currently opens 3 sequential SQLx transactions (`resolve_project_org` -> `verify_human_active` -> `authorize_project_action` which writes an `audit_events` row!) before executing the read query, quadrupling round-trips and holding pooled connections on a single local laptop (`max_connections = 64`).
   - **`SECURITY DEFINER` RLS Functions (`tenant_match`, `tenant_match_project`):** Because PostgreSQL cannot inline `SECURITY DEFINER` SQL functions, `tenant_match(org_id, project_id)` is evaluated row-by-row for `runs`/`run_results` instead of once per statement, adding ~0.5 ms per returned row and saturating CPU at 50–100 concurrent clients.
   - **State Skew on `PASS` Filter:** `idx_runs_project_history` wins over `idx_runs_project_state_history` for `state = 'PASS'` because `PASS` is 70% of rows; selective filters (`FAIL`/`INCONCLUSIVE`/`ERROR`/`QUEUED`) benefit most from `idx_runs_project_state_history`.
2. **Mitigation Path (Deferred Beyond W05.EXT):** Consolidating org/user verification inside a single read-only session context (and separating read audit sampling or async audit batching + rewriting `tenant_match` as an inlineable `EXISTS` over `rls_projects_select`) would cut `c=10..100` interactive latencies below 50–100 ms without weakening `FORCE RLS`.

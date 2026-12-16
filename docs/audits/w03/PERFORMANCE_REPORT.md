# VerifyStack W03 Performance & Reliability Report

- **Commit Reviewed:** `ec47add8fd8224b045efff940f838f404b78fcad` + final W03 diffs
- **Host:** `Microsoft Windows NT 10.0.26300.0` (`X64`)
- **Binaries Built (`cargo +1.100.1 build --workspace --release --locked`):**
  - `target\release\verifystack.exe`: `6,508,544` bytes
  - `target\release\demo-api.exe`: `3,032,064` bytes
- **Notice:** All latency and memory figures below reflect bounded isolated loopback execution on Windows developer hardware against `demo-api.exe`. They must **not** be extrapolated as cloud scalability or production SLA guarantees.

---

## 1. Live Release CLI (`verifystack.exe`) Reliability & Latency (`30x + 30x` + Negative Scenarios)

Executed sequentially against dedicated `demo-api.exe` loopback instances (`127.0.0.1:4191`–`4194`) using `rules\TI-001.json` and distinct canary bearer tokens:

| Scenario | Repeats | Expected Exit / Outcome | Observed Pass | Min (ms) | Median / p50 (ms) | p95 (ms) | Max (ms) | Canary Leaks |
|---|---:|---|---|---:|---:|---:|---:|---:|
| Secure fixture (`secure`, `none`) | 30 | `0` (`PASS`) | **30/30** | `32.61` | `52.01` | `182.10` | `807.04` | **0** |
| Vulnerable fixture (`vulnerable`, `none`) | 30 | `10` (`FAIL`) | **30/30** | `31.93` | `44.05` | `200.16` | `212.73` | **0** |
| Inactive challenger (`inactive_challenger`) | 1 | `11` (`INCONCLUSIVE`) | **1/1** | `34.57` | — | — | — | **0** |
| Same-tenant actors (`same_tenant`) | 1 | `11` (`INCONCLUSIVE`) | **1/1** | `34.41` | — | — | — | **0** |
| Unavailable fixture (`127.0.0.1:4199`) | 1 | `12` (`ERROR`) | **1/1** | `2035.82` | — | — | — | **0** |
| Hosted `T23` guard (`APP_ENV=pilot` + `--local`) | 1 | `13` (`INVALID_CONFIG`) | **1/1** | `135.36` | — | — | — | **0** |
| Unapproved external origin (`https://example.com`) | 1 | `13` (`INVALID_CONFIG`) | **1/1** | `25.95` | — | — | — | **0** |

### Resource & Boundedness Observations
- **Target Connect Timeout Verification:** Unavailable fixture aborted right after the configured `2 s` connect timeout (`2,035.82 ms` total process runtime).
- **`demo-api.exe` Peak Working Set:** `7,084 KiB` (secure fixture instance across 30+ runs), `7,092 KiB` (vulnerable fixture instance across 30 runs).
- **Centralized In-Process Repeat Verification (`deadline_cancellation_and_reliability.rs`):** Verified exact `5` HTTP requests per complete run (`30 × 5 = 150` requests for secure, `30 × 5 = 150` for vulnerable), `0` unexpected retries, and `0` skipped cleanup paths.
- **Bounded Streaming Memory:** `ExecutionLimits::default().max_body_bytes` caps buffered response bytes at `65,536` B; pre-allocated `Vec::with_capacity` is bounded by `min(declared_content_length, 65_536)` to prevent allocation spikes from spoofed `Content-Length` headers (`response_inspection.rs`).
- **Task Growth:** `ProbeTransport::execute_verified_run` runs sequentially on the caller's Tokio task without background fan-out or spawned retry loops; cooperative `CancellationToken` drops future probes cleanly upon signal.

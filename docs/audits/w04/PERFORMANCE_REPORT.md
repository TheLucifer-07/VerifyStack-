# VerifyStack W04 Performance & Reliability Report

- **Commit Reviewed:** `d9be3cf4a0c526370f17c648cddce82a7c372967` + audited W04 diffs
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- **Built Release Binaries (`cargo +1.100.1 build --workspace --release --locked -j 1`):**
  - `verifystack.exe`: `6,516,736` bytes
  - `demo-api.exe`: `3,035,136` bytes
  - `vs-api.exe`: `1,587,200` bytes
- **Methodology Notice:** All latency and memory figures reflect isolated Windows loopback execution (`demo-api.exe` + in-memory ECDSA P-256 JWT/JWKS + `MockSecretsManagerBackend`). They do **not** represent cloud RDS, remote Cognito network latency, or production SLA throughput.

---

## 1. Live Release CLI (`verifystack.exe`) & Control API Startup Validation

Executed against dedicated `demo-api.exe` loopback listeners (`127.0.0.1:4291`–`4294`) using `rules/TI-001.json` and canary tokens `CANARY_OWNER_W04_9911` / `CANARY_CHALLENGER_W04_8822`:

| Scenario | Repeats | Expected Exit / Verdict | Observed Result | Min (ms) | Median / p50 (ms) | p95 (ms) | Max (ms) | Canary Leaks |
|---|---:|---|---|---:|---:|---:|---:|---:|
| Secure fixture (`secure`, `none`) | 30 | `0` (`PASS`) | **30/30** | `21.97` | `28.79` | `70.22` | `71.15` | **0** |
| Vulnerable fixture (`vulnerable`, `none`) | 30 | `10` (`FAIL`) | **30/30** | `24.99` | `33.02` | `59.80` | `63.81` | **0** |
| Inactive challenger (`inactive_challenger`) | 1 | `11` (`INCONCLUSIVE`) | **1/1** | `15.90` | — | — | — | **0** |
| Same-tenant actors (`same_tenant`) | 1 | `11` (`INCONCLUSIVE`) | **1/1** | `27.60` | — | — | — | **0** |
| Unavailable fixture (`127.0.0.1:4299`) | 1 | `12` (`ERROR`) | **1/1** | `2019.95` | — | — | — | **0** |
| Hosted `T23` guard (`APP_ENV=pilot` + `--local`) | 1 | `13` (`INVALID_CONFIG`) | **1/1** | `13.26` | — | — | — | **0** |
| Unapproved external origin (`https://example.com`) | 1 | `13` (`INVALID_CONFIG`) | **1/1** | `12.46` | — | — | — | **0** |

### Live `vs-api.exe` Binary Startup Gate Results (`T23`)

| Scenario | Expected Exit | Observed Exit | Verified Behavior |
|---|---:|---:|---|
| `APP_ENV=demo` (missing HTTPS Cognito) | `13` | **`13`** | Failed closed (`hosted startup requires valid HTTPS Cognito issuer and non-placeholder client_id`) |
| `APP_ENV=pilot` (missing HTTPS Cognito) | `13` | **`13`** | Failed closed |
| `APP_ENV=demo` + `ALLOW_LOCAL_AUTH_BYPASS=true` | `13` | **`13`** | Failed closed (`local authentication bypass cannot be enabled when APP_ENV is demo`) |
| `APP_ENV=pilot` + `ALLOW_LOCAL_AUTH_BYPASS=true` | `13` | **`13`** | Failed closed (`local authentication bypass cannot be enabled when APP_ENV is pilot`) |
| `APP_ENV=demo` + HTTPS Cognito + SM ARN + `InMemoryTestOnly` default | `13` | **`13`** | Failed closed (`hosted startup requires persistent authorization and revocation backends`) |
| `APP_ENV=local` (`ALLOW_LOCAL_AUTH_BYPASS=true`, loopback binds) | `0` | **`0`** | Initialized local startup diagnostics cleanly |

---

## 2. Measured W04 Release Integration Suite Wall-Clock Latency & Bounds

Measured by executing compiled `--release` test executables directly (`target\m2\release\build\`):

| Release Test Executable | Scenarios Covered | Exit Code | Wall Time (ms) | Bounded Resource Notes |
|---|---|---:|---:|---|
| `rbac_ci_runner_axum` | 60 RBAC cells + Axum router isolation + CI issuance/rotation + rate limiter + canary checks | `0` | **`56.65`** | Bounded failed-attempt rate map (`MAX_TRACKED_RATE_ENTRIES = 256`) |
| `cognito_and_jwks` | 22 Cognito JWT + JWKS cache/rotation/cooldown + hosted startup cases (with in-memory ECDSA P-256 verification) | `0` | **`74.87`** | Singleflight refresh lock; JWKS `65,536` B body cap, `32` key cap, `128` unknown-`kid` cap |
| `credential_providers` | 22 local + mock AWS Secrets Manager resolution, JSON bounds, version matching, rotation & expiry | `0` | **`138.68`** | `5 s` SM timeout, `16,384` B secret JSON cap, zero mid-run fallback |
| `scoped_execution_and_reliability` | Runner pre-checks, `30/30` secure + `30/30` vulnerable loopback runs through `ProbeTransport` + `demo-api`, mid-run rotation, revoked runner | `0` | **`763.93`** | ~`12 ms/run` end-to-end runner verification across `60+` HTTP fixture runs (`7,060 KiB`–`7,120 KiB` `demo-api.exe` working set) |

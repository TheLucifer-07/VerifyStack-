# VerifyStack W03 Security Review

- **Audit Scope:** VerifyStack `W03.1`–`W03.4` (`FR-01`, relevant `FR-04`/`FR-05`, `NFR-01`–`NFR-06`, `F13`–`F24`, `T14`–`T18`, `T23`, plus `T09`–`T13` and `T31` regressions)
- **Repository Commit Baseline:** `ec47add8fd8224b045efff940f838f404b78fcad` (branch `audit/w02-security-remediation`, plus audited W03 implementation & remediation diffs)
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), pinned `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- **Authoritative Spec Status:** [VerifyStack_SDE_v2.0.md](file:///c:/Users/user/Desktop/Verify-Stack/VerifyStack-/docs/VerifyStack_SDE_v2.0.md) verified unmodified

---

## 1. Executive Security Summary

`W03` replaces the monolithic W02 local HTTP runner in `crates/transport` with a centralized, fail-closed transport and strict bounded response-inspection subsystem (`vs-transport`). All outbound HTTP probes now traverse `ProbeTransport` (`crates/transport/src/client.rs`), enforcing:

1. **Centralized Target Approval & Destination Policy (`W03.1`):** Raw rule strings and URLs cannot reach the HTTP client. Only `TransportPolicy` -> `ApprovedTarget` -> `ApprovedRequestTarget` (with exact origin, scheme, host, port, path allowlist matching, approval ID/version, non-expired `ApprovalState::Approved` check, and `RevocationChecker`) and `PolicyValidatingResolver` -> `DestinationPolicy` can authorize a probe destination.
2. **Hardened HTTP, TLS & Connection-Coupled Transport (`W03.2`):** `ProbeTransport` locks `ProbeMethod::Get` (no arbitrary methods/headers), sets `.redirect(Policy::none())`, `.no_proxy()`, `.retry(reqwest::retry::never())`, `.pool_max_idle_per_host(0)`, disables automatic decompression (`.no_gzip().no_brotli().no_deflate().no_zstd()`), omits `cookies` feature support in `reqwest 0.13.5`, configures `rustls` TLS >= 1.2 with `tls_sni(true)` and strict certificate verification (`TlsTrustConfig::StandardWebPki` or explicit `CustomTestRoots`), and couples DNS resolution to outgoing connects via `PolicyValidatingResolver` (rejecting special-use/private/IMDS IPs and cross-probe DNS rebinding before TCP connect).
3. **Strict Execution Profiles & Fail-Closed Hosted Gates (`T23` / `SC-002` / `UD-07`):**
   - `ExecutionProfile::Local` permits only explicit loopback fixture origins (`127.0.0.1`, `::1`, `localhost`) and rejects external/IMDS destinations or non-`local` `APP_ENV`.
   - `ExecutionProfile::AwsDemo` requires `https://` (`StandardWebPki` TLS), rejects loopback exceptions, and supports private routing strictly through explicit bounded `PrivateFixtureCidr` (prefix `16..=32` IPv4 / `64..=128` IPv6, excluding IMDS/loopback/multicast).
   - `ExecutionProfile::ControlledPilot` remains **disabled fail-closed** at runtime (`PolicyViolation::HostedProfileDisabled`) because `reqwest 0.13.5` / `hyper-util 0.1.22` does not expose `hyper::client::conn::http1::Builder::max_header_size(16_384)` for pre-parse HTTP/1.1 wire header caps (`SC-002` / `UD-07`), and cloud VPC/IAM egress isolation belongs to `W09`/`W11`.
4. **Bounded Streaming & Pure Response Inspector (`W03.3`):** Single shared monotonic `RunDeadline` (2s connect, 5s per-probe across headers+chunks, 45s run deadline) and `CancellationToken` (`tokio::select!`). Uncompressed `identity` streaming capped at `65,536` actual bytes read (ignoring inaccurate `Content-Length`), followed by pure JSON validation (`32` max depth, duplicate JSON key rejection including `\uXXXX` escapes, RFC 6901 pointer lookup, recursive synthetic marker scanning).
5. **Independent Audit & Defect Remediation:** All 5 W03 implementation/review findings (`FND-W03-001`–`FND-W03-005`) discovered during code review and mutation testing were remediated and covered by independent regression tests (`92/92` workspace tests, `80,000` W03 Proptest cases, `15,500` deterministic fuzz cases, and `0` unexplained surviving mutants across targeted W03 security predicates).

**Boundary Disclosure:** W03 application-level transport hardening is **not** production or pilot deployment approval and does **not** substitute for AWS VPC/security-group egress enforcement (`W09`) or independent pilot review (`W11`).

---

## 2. End-to-End Trace & Architectural Boundary Verification

Verified via source inspection and `cargo +1.100.1 tree --workspace --locked --depth 1`:

```
TenantIsolationRule (vs-core)
  -> ExecutionPlan (P1..P5, cross_path == owner_path, vs-core)
  -> TargetApproval::validate() + RevocationChecker + ApprovedTarget::authorize_request_target()
  -> TransportPolicy::validate_runtime_gate(app_env)         [Local | AwsDemo | Pilot fail-closed]
  -> PolicyValidatingResolver (DestinationPolicy + rebinding lock, Arc<Mutex<...>>)
  -> ProbeTransport (GET-only, rustls, no redirect/proxy/cookies/retries, RunDeadline + CancellationToken)
  -> Bounded chunk stream (<= 65,536 B) -> inspector.rs (headers, identity, JSON depth<=32, dup keys, pointers, markers)
  -> Sanitized ProbeObservation / RunObservations (zero raw secrets, zero raw untrusted bodies)
  -> vs_core::evaluate(&plan, &observations)                  [sole authoritative verdict evaluator]
```

- **`vs-core` Isolation:** Zero HTTP/network/database dependencies (`serde`, `serde_json`, `thiserror` only). `vs-transport` never computes final `PASS`/`FAIL`.
- **`apps/cli` Single Client Path:** `verifystack` delegates through `LocalFixtureRunner` (`crates/transport/src/local_fixture.rs`), which wraps `ProbeTransport::execute_verified_run`. No alternate `reqwest::Client` exists anywhere in the repository (`Select-String` verified).
- **`demo-api` Independence:** Standalone Axum synthetic fixture with zero imports from `vs-core`, `vs-evidence`, or `vs-transport`.
- **Workspace Safety Lints:** `unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "warn"` enforced and clean under `cargo clippy --workspace --all-targets --locked -- -D warnings`.

---

## 3. Transport, Network & Dependency Security Analysis

### 3.1 Verified `reqwest 0.13.5` Features & Transitive Graph
Enabled `[dependencies]` features on `vs-transport` (`cargo +1.100.1 tree -e features --locked`):
- `reqwest`: `["http2", "rustls"]` ONLY (`default-features = false`). `cookies`, `gzip`, `brotli`, `deflate`, `zstd`, `system-proxy`, `charset`, and `blocking` are **not enabled**.
- `rustls 0.23.49` + `aws-lc-rs 1.20.0` + `rustls-webpki 0.103.17` + `rustls-platform-verifier 0.7.1`.
- Zero-trust dev PKI (`crates/transport/tests/common/mod.rs`): Uses `aws-lc-rs` ECDSA P-256 to generate ephemeral X.509 v3 certificates strictly in memory during TLS tests — zero private keys stored in Git.
- Dependency advisories (`cargo-audit 0.23.0` / `cargo-deny 0.22.3`): **0** security advisories, **0** yanked/unsound/unmaintained crates across `239` `Cargo.lock` entries (`1641` RustSec advisories loaded). Inherited `syn` `2.0.119` (`jni` via `rustls-platform-verifier` / `tracing-attributes`) + `3.0.10` (`serde`/`clap`/`thiserror`) duplicate warning reviewed (`syn` is build/proc-macro only).

### 3.2 `unwrap` / `expect` / `panic` / `unsafe` Audit (`crates/transport/src/`)
- **`unsafe`:** Zero occurrences across the entire workspace (`unsafe_code = "forbid"`).
- **`unwrap()` / `panic!()`:** Zero occurrences in `crates/transport/src/` production code.
- **`expect()`:** Inspected single `clippy` / error handling sites — internal `Mutex` lock recovery (`crates/transport/src/resolver.rs`, `policy.rs`) handles poisoned locks defensively via `into_inner()` or explicit error conversion without panicking on attacker-controlled input; one documented unreachable fallback check in `client.rs` (if any) — verified zero `expect` warnings under Clippy.
- **`RunDeadline` & Cancellation Safety:** `tokio::select!` in `CancellationToken::run_cancellable` stops awaiting on cancellation without spawning orphan background tasks (`verified_run` executes sequentially across bounded context + P1–P5 operations within one caller task). Note honestly: cancelling the local client drops the socket and prevents subsequent probes (`P2..P5`), though HTTP bytes already transmitted on TCP cannot be recalled on the remote target (`client.rs` / `cancellation.rs` documented contract).

### 3.3 HTTP/1.1 vs HTTP/2 Header Budget Finding (`SC-002` / `UD-07`)
Direct registry inspection of `reqwest 0.13.5` and `hyper-util 0.1.22` confirmed:
- HTTP/2 enforces the `16,384`-byte wire header list limit directly via `ClientBuilder::http2_max_header_list_size(16_384)`.
- HTTP/1.1 enforces header count via `http1_max_headers(64)`, while `hyper 1.13.1` defaults its internal H1 parse buffer to ~400 KiB and `reqwest 0.13.5` does not expose `hyper::client::conn::http1::Builder::max_header_size(usize)`. Therefore, `inspector::estimate_header_bytes` enforces the exact `16,384`-byte budget immediately post-parse (`HeaderBudgetSupport::Http2WireAndHttp1PostParse`).
- In accordance with SDE Section 19.2 and prompt Sections 08 & 13, `ExecutionProfile::ControlledPilot` stays **disabled fail-closed** until `UD-07` selects H2-only pilot targets or a lower-layer custom `hyper` H1 connector.

---

## 4. Credential & Information-Disclosure Audit

- **Secret Wrappers (`crates/transport/src/error.rs`):** `LocalSecret` omits `Serialize` and outputs `"[REDACTED]"` in `fmt::Debug`. `ActorCredentials` wraps both actor tokens as `LocalSecret`.
- **Origin Redaction (`redact_origin_for_error`):** Strips userinfo (`[REDACTED]@`), query strings (`?[REDACTED]`), and fragments (`#[REDACTED]`) before any error string construction.
- **Zero-Canary Tests:** Tested distinct synthetic canaries across `http_policy_and_tls.rs`, `edge_cases.rs`, `local_integration.rs`, live release `verifystack.exe` (`30x+30x` + 5 negative scenarios), and `git grep` secret scan — **0 raw canary occurrences** in stdout, stderr, structured observation JSON, or tracked files.

---

## 5. Remaining Risks & Deployment-Dependent Controls (`W04`–`W11`)

1. **`UD-07` H1 Wire Header Cap:** Post-parse enforcement on HTTP/1.1 (`~400 KiB` Hyper parser floor); `ControlledPilot` blocked until resolved.
2. **Application-Layer Transport vs Cloud Network Egress (`W09`/`W11`):** `DestinationPolicy` + `PolicyValidatingResolver` defend against SSRF, IMDS, RFC 1918, IPv6 transitional ranges (`::ffff:0:0/96`, `64:ff9b::/96`, `2002::/16`), and DNS rebinding at the Rust layer, **but** do not replace OS firewall rules, AWS security groups, private VPC endpoints, or IAM role scoping required in `W09`/`W11`.
3. **Windows MSVC `libFuzzer` CI Gap (`DL-015`):** Coverage-guided LLVM fuzzing must run on Linux CI in `W08`.
4. **Control-Plane Auth & DB Queues (`W04`–`W06`):** Real project/target approval persistence, JWT validation, Cognito integration, and global DB concurrency quotas (`NFR-06`: global <= 2, per target <= 1, queue <= 50) belong to `W04`/`W05` and remain intentionally unimplemented in W03.

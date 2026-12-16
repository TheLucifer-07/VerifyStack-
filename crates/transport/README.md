# `vs-transport` — VerifyStack W03 Centralized Secure HTTP Transport

`vs-transport` (`crates/transport`) implements the single centralized verification transport, target-approval policy boundary, connection-coupled destination validation, bounded streaming, and strict response inspection layer for VerifyStack (`docs/VerifyStack_SDE_v2.0.md` Section 6, Section 11.2, `W03.1`–`W03.4`, `FR-01`, `NFR-01`–`NFR-06`).

`vs-transport` **never** independently assigns `PASS` or `FAIL` verdicts; it emits sanitized, typed observations consumed exclusively by `vs-core::evaluate`.

---

## Module Architecture

- `target.rs` — Proof-carrying target contracts (`ExecutionProfile`, `TargetOrigin`, `AllowedPath`, `TargetVersion`, `TargetApprovalId`, `ApprovalState`, `TargetApproval`, `ApprovedTarget`, `ApprovedRequestTarget`). Raw strings or untrusted URLs cannot construct executable HTTP requests.
- `policy.rs` — Runtime profile gating (`AppEnvironment`, `TargetApprovalMode`), `TransportPolicy`, `RevocationChecker` interface, and `InMemoryApprovalRegistry` supporting expiry and immediate revocation. Rejects local loopback exceptions in hosted profiles (`T23`) and fails closed on `ExecutionProfile::ControlledPilot` until W09/W11 network egress controls and `UD-07` are resolved.
- `destination.rs` — Explicit IPv4/IPv6 special-use destination classifier (`classify_ip`) covering RFC 1918, loopback, link-local / cloud IMDS (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, benchmarking, documentation, reserved/broadcast, ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), IPv4-mapped IPv6 (`::ffff:0:0/96`), and IPv4-compatible IPv6 (`::/96`), plus `DestinationPolicy` and narrowly scoped `PrivateFixtureCidr` support for reviewed `AwsDemo` synthetic fixtures.
- `resolver.rs` — Connection-coupled `PolicyValidatingResolver` wired into `reqwest::ClientBuilder::dns_resolver` with `SystemDnsLookup` and deterministic `StaticDnsLookup` (offline testing). Validates every returned socket address fail-closed (rejecting empty and mixed public+private sets) and detects cross-probe DNS rebinding (`InconsistentDnsAnswers`).
- `client.rs` — Single centralized `ProbeTransport` over `reqwest 0.13.5` + `rustls 0.23.49` + `tokio 1.54.1`:
  - `GET`-only (`ProbeMethod::Get`)
  - Redirect following disabled (`RedirectPolicy::none()`) without contacting redirect targets
  - Inherited system proxy disabled (`.no_proxy()`)
  - Automatic retries disabled (`.retry(reqwest::retry::never())` and `.pool_max_idle_per_host(0)`)
  - Automatic decompression disabled (`.no_gzip().no_brotli().no_deflate().no_zstd()` + explicit `Accept-Encoding: identity`)
  - Cookie persistence disabled (`cookies` feature excluded at compile time)
  - Verified TLS (`TlsTrustConfig::StandardWebPki`, minimum TLS 1.2, SNI enabled, `https_only(true)` for hosted profiles; isolated `TlsTrustConfig::CustomTestRoots` for local test suites only)
  - Origin-bound `Authorization: Bearer ...` injection + post-connect `response.remote_addr()` verification before reading body bytes
- `deadline.rs` — Monotonic `RunDeadline` shared across pre-context, `P1..P5`, response streaming, inspection, and post-context (`min(now + probe_timeout, run_deadline)`).
- `cancellation.rs` — Cooperative `CancellationSource` / `CancellationToken` stopping subsequent probes and dropping in-flight request futures safely.
- `limits.rs` — Authoritative SDE bounds (`2s` connect, `5s` per-probe, `45s` run deadline, `65,536` B body cap, `16,384` B header cap, `64` max HTTP/1.1 headers, `32` JSON depth, `512` B request-target cap).
- `inspector.rs` — Pure strict response inspector enforcing `Content-Encoding: identity`, unique JSON `Content-Type`, strict `Content-Length` consistency, valid UTF-8, `vs_core::parse_strict_json_value` (no duplicate keys, depth `<= 32`), positive-control matching, denial-code verification, and recursive synthetic marker search. Incomplete/malformed/unsupported responses never assert absence of protected data.
- `observation.rs` — Sanitized `ProbeObservation` and `RunObservations` builders guaranteeing raw bearer tokens, headers, cookies, and response bodies never leak.
- `error.rs` — Typed `PolicyViolation`, `TransportError`, `TransportConfigError`, `LocalSecret` (`Debug` redacted), and `redact_origin_for_error`.
- `local_fixture.rs` — W02-compatible `LocalFixtureRunner` / `LocalTransportConfig` / `LocalFixtureCredentials` wrapper delegating 100% of probe execution to `ProbeTransport`.

---

## Verified Limitations & Later-Phase Boundaries (`UD-07`, `W09`/`W11`)

1. **HTTP/1.1 Pre-Parse Header Budget (`SC-002` / `UD-07`):** Pinned `reqwest 0.13.5` (and `hyper-util 0.1.22` legacy client) enforces the `16 KiB` wire header limit on HTTP/2 (`http2_max_header_list_size`) and caps HTTP/1.1 header count (`http1_max_headers(64)`), **but does not expose `hyper::client::conn::http1::Builder::max_header_size`**. The `16,384`-byte HTTP/1.1 check runs post-parse inside `inspector::estimate_header_bytes` after `hyper`'s internal buffer (~400 KiB default). `ExecutionProfile::ControlledPilot` therefore remains disabled fail-closed until `UD-07` lower-layer `hyper` framing or HTTP/2-only enforcement and `W09`/`W11` controls are reviewed.
2. **Application-Layer Destination Enforcement:** `PolicyValidatingResolver` + post-connect `remote_addr()` checking prevents SSRF within VerifyStack's HTTP transport, **but does not replace VPC security groups, egress firewalls, IAM boundaries, or IMDSv2/metadata isolation required in W09/W11**.
3. **Database Persistence & Scheduling (`W05`):** Persistent target approvals, database-backed revocation stores, and distributed job leases are defined only via clean trait interfaces (`RevocationChecker`) and deferred to `W05`.

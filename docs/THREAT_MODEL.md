# Threat Model — VerifyStack

This threat model translates the trust boundaries (Section 3.3), security controls (Sections 6, 8, 9, 12, 13), and failure scenarios (`F01`–`F98`, Section 16) from [docs/VerifyStack_SDE_v2.0.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/docs/VerifyStack_SDE_v2.0.md) into concrete engineering controls.

## 1. Assets to Protect

1. **Verdict & Release-Gate Integrity:** Ensuring no broken, incomplete, expired, or unverified authorization check ever produces `PASS` or promotes an unverified artifact (`NFR-01`).
2. **Synthetic & Pilot Credentials:** Runner auth secrets, DB credentials, CI tokens, Cognito JWTs, and target actor tokens (`NFR-03`, `F29`, `F31`, `F32`).
3. **Network & Infrastructure Perimeter:** Preventing VerifyStack's runner from becoming an SSRF pivot into VPC internals, IMDS/link-local addresses, RDS, or arbitrary third-party hosts (`NFR-02`, `F14`–`F16`).
4. **Evidence & Audit Trail:** Immutable historical configuration versions, canonical evidence digests, and pilot signatures (`F36`–`F38`, `F47`–`F56`).

## 2. Trust Boundaries & Mitigations

| Boundary | Threat / Failure IDs | Enforced Controls | Acceptance Cases |
|---|---|---|---|
| Browser -> Control API | `F25`, `F26`, `F27`, `F32`, `F34` | HTTPS, Cognito PKCE + JWKS signature/issuer/`token_use=access`/scope verification, server-side project membership checks, strict CORS, CSP, no secrets in SPA | `T19`, `T20`, `T21`, `T33` |
| CI -> Control API | `F28`, `F39`, `F57`–`F66` | High-entropy opaque project-scoped CI token (constant-time digest check), idempotency key + request hash, separate deployment registration identity, non-zero exit on any non-`PASS` | `T21`, `T25`, `T34`–`T38` |
| Runner -> Control API | `F22`, `F40`–`F43` | Private listener inaccessible from public ALB, distinct per-runner secret, `attempt_id` fencing, lease/deadline validation, server-side verdict recomputation | `T21`, `T26`–`T28` |
| Runner -> Approved Target | `F13`–`F24` | Operator-approved HTTPS origin + `[A-Za-z0-9_-]+` path allowlist, connection-coupled DNS/IP check (block private/link-local/IMDS), no redirects, no proxy env inheritance, verified `rustls` TLS, 16 KiB header / 64 KiB body limits, identity-only encoding, strict JSON depth/duplicate-key rejection | `T13`–`T18`, `T23` |
| Runner -> Secrets Provider | `F30`, `F31`, `F33` | Per-project scoped IAM policy; single-snapshot fetch per run; expiry checked against remaining budget; rotation invalidates stale context | `T05`, `T21`, `T22`, `T31`, `T46` |
| Control API -> PostgreSQL | `F35`–`F46` | Interchangeable `Local`/`Supabase`/`Rds` SQLx pool (`Supabase` default locally, zero no-DB server fallback) enforcing `verify-full` + URL query downgrade rejection, least-privilege roles (`vs_api_runtime` no DDL/bypass), `FORCE ROW LEVEL SECURITY` with transaction-local `set_config`, composite `(project_id, id)` FKs, immutable version/evidence triggers, `queue_capacity` (`50`), `SKIP LOCKED` + global/target slots, attempt fencing, sweeper recovery, atomic terminal commit | `T24`–`T31`, `T45` *(live Supabase PostgreSQL 17.12 + pooler RLS/TLS verified; local PG 18.6 concurrency/failover verified; AWS RDS W09 pending)* |
| Evidence Consumer | `F47`–`F56` | Fixed-schema sanitized observations only, RFC 8785 canonical JSON + SHA-256, outer envelope signature via AWS KMS (pilot), deployment digest + 15-min freshness binding | `T24`, `T36`, `T37`, `T43`, `T44`, `T48` |

## 3. Explicit Residual Risks & Non-Claims

- **No remote attestation:** A compromised runner process could fabricate sanitized observations sent to the control API (SDE Section 3.2). Mitigated via least-privilege IAM, immutable non-root container digests, network isolation, and no runner DB access.
- **No production certification:** VerifyStack proves only the tested synthetic `GET` contract on the approved staging fixture at a point in time (`F53`, `F95`).
- **Transient deployment drift:** Revision snapshots before/after probes cannot rule out transient mid-probe code changes unless deployment serialization is enforced by the release controller (`F09`, SDE Section 5.2).
- **W03 Transport Spike Outcome (`DL-017` / `UD-07`):** Verified against `reqwest 0.13.5` + `hyper 1.13.1` (`crates/transport`):
  - **Implemented & Verified:** Centralized `ProbeTransport` (`rustls` TLS >= 1.2 + SNI, GET-only, no redirects/proxies/cookies/retries/decompression), `TargetApproval` & `AllowedPath` boundaries (`F13`, `F17`), IPv4/IPv6 special-use/IMDS filtering + `PolicyValidatingResolver` DNS rebinding lock (`F14`, `F15`), `65,536` B streaming cap + strict JSON/encoding inspection (`F19`, `F23`), single shared monotonic `RunDeadline` (`F20`), and fail-closed `APP_ENV` runtime gate (`F24`).
  - **Open Gate (`UD-07` & `W09`/`W11`):** `reqwest 0.13.5` enforces `16,384` B headers on HTTP/2 (`http2_max_header_list_size`) and `64` headers on HTTP/1.1 (`http1_max_headers`), but cannot cap HTTP/1.1 header bytes pre-parse below Hyper's parser buffer (checked post-parse via `estimate_header_bytes`). Accordingly, `ExecutionProfile::ControlledPilot` stays fail-closed disabled (`PolicyViolation::HostedProfileDisabled`) until `UD-07` selects H2-only pilot targets or a custom `hyper` H1 connector AND `W09`/`W11` establish AWS VPC/IAM egress isolation.
- **W04–W05 Identity, Persistence & RLS Boundaries (`DL-019`–`DL-030`, `ADR-0001`–`ADR-0007`):**
  - **Enforced in `vs-api` & `vs-runner`:** Four-domain principal isolation, Cognito `token_use=access` + bounded `rustls` JWKS cache/cooldown, CSPRNG CI/runner secrets stored as SHA-256 digests (`subtle::ConstantTimeEq`), PostgreSQL-backed authorization/revocation (`PgAuthorizationBackend`) and transactional queue/fencing/sweeper (`PgQueueService`), fail-closed `ApiFullStartupConfig` (`exit 13` without `DATABASE_URL` or `verify-full`), closed `ApprovedLocalEnvSlot` / strict AWS SM ARN checks, `ExpectedIdentityPair` pre-probe binding, and mid-run rotation/revocation invalidation.
  - **Open Non-Claims Carried to `W08`/`W09`/`W11`:** Transaction-local RLS (`set_config`) guards against bugs above SQLx queries rather than an already-compromised runtime DB credential; live AWS Cognito/Secrets Manager/RDS IAM & VPC network isolation await `W09`/`W11`; `postgres` bootstrap password remains on Supabase solely for administrative DDL/reset while runtime `.env` uses restricted `vs_api_runtime`.

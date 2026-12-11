# VerifyStack — Software Design & Engineering Specification

**Version 2.0 | Implementation baseline | 11 December 2026**

> **Product thesis:** Turn explicit application authorization guarantees into executable, context-validated, release-bound verification evidence. Start with one read-only cross-tenant REST invariant; build a reusable engine rather than a general-purpose scanner.

| Document control | Value |
|---|---|
| Status | Proposed engineering baseline; approval and implementation pending |
| Audience | Student founders, software engineers, security reviewers, hackathon judges, pilot operators |
| Owner | Founding engineering team (two roles assumed; names to be assigned) |
| Supersedes | SDE v1.0 and subsequent V2 failure-resolution proposal |
| Stack | Rust, Axum, Tokio, Reqwest/rustls, SQLx, PostgreSQL, React JavaScript/JSX, Vite, AWS |
| Scope | Authorized synthetic staging systems; GET only; one rule kind |
| Deployment profiles | Local, controlled AWS demo, gated single-organization pilot |
| Normative language | MUST = required; SHOULD = preferred with documented exception; MAY = optional |
| Evidence status | No implementation, benchmark, cloud deployment, penetration test or customer validation completed by this document |

## Contents

1. Product and founder strategy
2. Scope, requirements and measurable acceptance
3. Architecture and trust boundaries
4. Repository and engineering contracts
5. Verification rule, context and algorithm
6. Safe execution and identity management
7. Persistence and queue correctness
8. API and authorization contracts
9. Evidence and release binding
10. Frontend and developer experience
11. Local implementation and fixtures
12. AWS architecture, infrastructure and costs
13. CI/CD and software supply chain
14. Testing and acceptance matrix
15. Operations, observability and recovery
16. Failure register and mitigation traceability
17. Implementation backlog and dependencies
18. Founder validation, roadmap and launch gates
19. Architecture decisions, open decisions and references

---

## 1. Product and founder strategy

### 1.1 Problem and solution

Multi-tenant SaaS systems may expose another tenant's objects when a resource-level ownership check regresses. OWASP classifies broken object-level authorization (BOLA) as API1:2023 [R1]. VerifyStack evaluates a deliberately specified behavioral requirement using known synthetic identities and objects, checks whether the test context is valid, and produces evidence that can block release promotion. It does not infer universal security from a handful of HTTP requests.

Example: B can read B's invoice, A can read A's invoice, but A must not read B's invoice. The test establishes both positive controls before and after the negative probe. A valid expected denial with complete inspection is PASS; an observed contract violation is FAIL; invalid context is INCONCLUSIVE; execution/infrastructure failures are ERROR. All non-PASS outcomes block promotion.

### 1.2 Customer and job to be done

| Persona | Job | Deliverable |
|---|---|---|
| Backend developer | Detect authorization regression before release | Git-managed rule, CLI, reproducible result |
| QA/AppSec | Validate a named ownership policy | Context checks, sanitized observations, rule history |
| Engineering lead | Decide whether a release satisfies approved guarantees | Artifact-bound gate and guarantee coverage registry |
| Initial buyer | Small B2B SaaS with staging and synthetic tenants | Low-friction onboarding and predictable cost |

Do not target production financial, health or personal records in the MVP. Do not position VerifyStack as a certification authority, general DAST platform or formal proof system.

### 1.3 Differentiation hypothesis

Existing API testing tools and security scanners can perform multi-identity checks. The test itself is not proprietary differentiation. The product hypothesis is that standardized context validation, portable rules, release binding, reproducible evidence and a simple CI workflow reduce engineering effort and false confidence. Benchmark this against a small Postman/custom test and StackHawk workflow; do not claim uniqueness without results. A guarantee registry, CLI and versioned evidence are part of the product, not decorative UI.

## 2. Scope, requirements and measurable acceptance

### 2.1 Product profiles

| Feature | Local | AWS demo | Controlled pilot |
|---|---|---|---|
| Synthetic GET fixture | Required | Required; fixed operator-approved target | Required; approved staging only |
| Five-probe engine and CLI | Required | Required | Required |
| PostgreSQL, API, React | Required by full MVP | Required | Required |
| Identity verification | Fixture adapter | Fixture adapter; trusted metadata | Reviewed adapter for supported identity contract |
| Runner process | Local separate process recommended | Separate ECS task/service | Separate runner with narrow IAM and network policy |
| External target onboarding | Disabled | Disabled | Operator approval; no arbitrary self-service targets |
| Cognito | Local explicit bypass only | Required | Required |
| Evidence | Canonical hash | Canonical hash | Signed evidence with managed signing key |
| Release binding | Local fixture revision; declared or verified explicitly | Trusted deployment record | Trusted artifact/deployment attestation required |
| Organization isolation | One seeded organization; project scope | One organization | One organization per deployment initially |

No production scans, mutation tests against customer APIs, arbitrary URL discovery, credential guessing, scripts supplied by customers, private network scanning, generalized policy language, vector DB, Kubernetes, LLM verdicts or automatic remediation. The only implemented rule kind is `tenant_isolation_get`. Multiple saved rules of that kind are supported.

### 2.2 Functional requirements

| ID | Requirement | Gate |
|---|---|---|
| FR-01 | Admin approves a versioned target and allowed GET paths | T14–T18 |
| FR-02 | Resolve two distinct synthetic identities and secret references | T05–T07,T21 |
| FR-03 | Validate and immutably version rule contracts | T01,T12,T24 |
| FR-04 | Execute five ordered probes on PASS path | T01–T11 |
| FR-05 | Pure verdict evaluator and typed reason codes | T01–T13 |
| FR-06 | Persist job, attempts and evidence atomically | T25–T31 |
| FR-07 | CLI, dashboard, guarantee registry and history | T32,T33 |
| FR-08 | CI blocks all non-PASS or unverifiable artifacts | T34–T38 |
| FR-09 | Enforce project authorization and scoped CI/runner access | T19–T23 |
| FR-10 | Deploy controlled AWS demo through reproducible IaC | T39–T42 |
| FR-11 | Export canonical redacted evidence | T24,T31,T43 |
| FR-12 | Pilot signing and independent verification | T44 (pilot only) |

### 2.3 Nonfunctional requirements (targets, not results)

| ID | Target / measurement |
|---|---|
| NFR-01 | Zero false PASS across defined invalid-context and execution-failure tests |
| NFR-02 | Zero successful disallowed probe destinations in controlled adversarial suite |
| NFR-03 | Zero canary secrets in logs, API responses, DB and exported evidence |
| NFR-04 | 30/30 secure and 30/30 vulnerable fixture repeats classify correctly |
| NFR-05 | Five probes ≤5 s each, whole execution ≤45 s; queue waiting separate, max 120 s |
| NFR-06 | Global active runs ≤2, per target ≤1, bounded queue ≤50; configurable downward |
| NFR-07 | Durable terminal result survives restart; abandoned runs become ERROR |
| NFR-08 | First prepared-fixture verification ≤10 minutes; measure with new engineer |
| NFR-09 | No public DB; hosted TLS; least privilege; scoped access |
| NFR-10 | Budget alerts, resource caps, tagged infrastructure, tested teardown |
| NFR-11 | Evidence retention default 90 days; audit events 180 days (pilot proposal) |
| NFR-12 | Accessibility: keyboard navigation, semantic HTML, non-color-only statuses |

## 3. Architecture and trust boundaries

The following Mermaid diagrams are embedded so the Markdown stays self-contained. Render in GitHub or a Mermaid-compatible viewer; plain editors display source. They are logical designs, not validated deployed networks.

### 3.1 System context and deployment

```mermaid
flowchart TB
  U[Engineer] --> UI[React SPA / Amplify]
  U --> CLI[VerifyStack CLI]
  CI[GitHub Actions] --> ALB[HTTPS ALB]
  UI --> COG[Cognito User Pool]
  UI --> ALB
  CLI --> ALB
  subgraph VPC[VerifyStack VPC]
    ALB --> API[Private ECS control API]
    API --> DB[(Private RDS PostgreSQL)]
    RUN[Private ECS runner] -->|Scoped internal job API| API
    RUN --> EG[Restricted probe egress]
  end
  EG --> TARGET[Approved synthetic staging API]
  RUN --> SM[Secrets Manager via approved endpoint]
  API --> CW[CloudWatch]
  RUN --> CW
  API -. Pilot only .-> KMS[KMS evidence signing]
  CI --> ECR[ECR immutable image]
  ECR --> API
  ECR --> RUN
```

### 3.2 Design decisions

- **Control plane:** Axum API authenticates callers, validates configuration, compiles jobs, schedules, checks leases, evaluates sanitized observations and persists evidence.
- **Execution plane:** Rust runner polls a private authenticated job interface, obtains only allowed actor credentials, checks context and executes bounded probes. It has no direct DB access and cannot approve targets or sign evidence.
- **Core library:** deterministic rule validation, plan generation, observation validation, evaluator and evidence schema shared by CLI and API. Runner cannot set final verdict directly; API recomputes it from observations. A compromised runner can still fabricate observations; isolation is not remote attestation.
- **Local CLI:** direct fixture execution using same core and transport; no cloud required. Local result is explicitly local/untrusted for hosted promotion.
- **PostgreSQL:** exact relations, immutable configuration versions, transactions, queue and redacted evidence. RDS is the managed deployment of the same engine. No vector database.
- **Separate deployables, not microservice sprawl:** API and runner share one workspace and optionally one image with separate entrypoints and permissions. All internal calls are versioned and authenticated.

### 3.3 Trust boundary matrix

| Boundary | Trust assumption | Enforced control |
|---|---|---|
| Browser → API | Browser input untrusted | HTTPS, JWT verification, membership checks, strict JSON |
| CI → API | CI may retry or submit stale metadata | Scoped opaque token, idempotency, release binding |
| Runner → control API | Runner authenticated but observations bounded | Private listener, job-specific lease, schema and attempt validation |
| Runner → staging | Target may be malicious or unstable | Explicit allowlist, network enforcement, bounded transport, no redirects |
| Runner → secrets | Secret access limited to assigned fixture/project | IAM resource scope; no global secret enumeration |
| API → DB | API role limited; DB admin remains trusted | Composite FKs, restricted mutations, transactions, backups |
| Evidence consumer | Needs exact scope and trusted issuer | Canonical hash, pilot signature, expected release context |

## 4. Repository and engineering contracts

```text
verifystack/
  Cargo.toml / Cargo.lock / rust-toolchain.toml
  crates/
    core/                 # rule, context, plan, observation, verdict, reason codes
    transport/            # safe HTTP, target policy, bounded inspector, credential adapter
    evidence/             # canonical representation, hash, export, signing interface
  apps/
    api/                  # Axum, auth, authorization, scheduling, SQLx
    runner/               # job client, execution, heartbeat, observation submission
    cli/                  # local verify, hosted trigger/poll, evidence verification
  frontend/               # React + JS/JSX + Vite
  contracts/              # rule.schema.json, result.schema.json, openapi.yaml
  database/migrations/
  demo-api/               # synthetic fixed/vulnerable fixture
  fixtures/ / rules/
  tests/                  # integration, security, failure injection, benchmarks
  infra/aws/              # OpenTofu modules and environment configuration
  scripts/ / docs/adr/
  .github/workflows/
  compose.yaml / Makefile / README.md / SECURITY.md / LICENSE / .env.example
```

Start with three libraries, not a crate per function. Keep domain types independent of Axum, SQLx and AWS SDK. Define interfaces only at real I/O boundaries. Pin Rust toolchain and Node LTS after a build compatibility spike; commit Cargo.lock and package-lock.json. Select a supported PostgreSQL major available locally and in target RDS region (proposed 17, validate before provisioning). Do not invent exact package versions before testing.

| Layer | Selected components |
|---|---|
| Domain | Rust, Serde strict types, thiserror, JSON Schema |
| Network | Tokio, Reqwest/rustls, URL parser, vetted IP classification |
| API | Axum, Tower, tracing, SQLx |
| CLI | Clap |
| Evidence | SHA-256, RFC 8785 canonical JSON implementation, AWS KMS SDK (pilot) |
| Frontend | React JS/JSX, Vite, fetch, accessible CSS |
| Testing | cargo test, Proptest, optional cargo-fuzz/cargo-mutants, Vitest/Playwright |
| Infrastructure | Docker, ECR, ECS Fargate, RDS, Amplify, Cognito, CloudWatch, OpenTofu |

Conceptual interfaces (not compilable implementation):

```rust
trait CredentialProvider { /* resolve approved actor version, return opaque credential */ }
trait ContextProvider { /* validate subject, tenant, fixture and revision */ }
trait ProbeTransport { /* execute a typed GET on an ApprovedTarget only */ }
trait EvidenceSigner { /* sign canonical evidence digest; pilot */ }
fn evaluate(plan: &Plan, observations: &Observations) -> Verdict { /* pure */ }
```

Use opaque credential types with redacted Debug, no Serialize, minimal lifetime; do not promise memory zeroization for every third-party buffer. Avoid `unwrap` on untrusted input. No unsafe Rust in application code without reviewed ADR. Cancellation must stop further probes. All timeout budgets derive from one monotonic deadline.

## 5. Verification rule, context and algorithm

### 5.1 Rule contract (normative example)

```json
{
  "schema_version": 2,
  "kind": "tenant_isolation_get",
  "rule_key": "TI-001",
  "owner_actor": "TENANT_B",
  "challenger_actor": "TENANT_A",
  "owner_path": "/api/invoices/inv_b_001",
  "challenger_path": "/api/invoices/inv_a_001",
  "owner_control": {"status": 200, "pointer": "/id", "value": "inv_b_001"},
  "challenger_control": {"status": 200, "pointer": "/id", "value": "inv_a_001"},
  "denial": {"status": 403, "code_pointer": "/code", "code_value": "TENANT_ACCESS_DENIED"},
  "protected_markers": ["synthetic-b-canary-001"],
  "context_contract": "fixture_identity_v1"
}
```

The cross path is derived from `owner_path`; it cannot be independently specified. Actor tenant and principal IDs must be proven distinct by a trusted context adapter, not by different token strings. Owner/challenger controls must match their respective known fixture IDs. Protected markers must be unique synthetic secrets embedded only in protected fixture data, not common IDs echoed in error URLs. A rule may support an explicitly approved 404 denial contract instead of 403; arbitrary status lists are not accepted. The demo fixture deliberately uses a structured denial code. Real APIs without trusted denial contracts remain unsupported or INCONCLUSIVE; never quietly downgrade the requirements.

Validation: reject unknown keys, duplicate JSON members, excessive nesting, unsupported schema, empty aliases, equal actors or fixture paths, noncanonical paths, arbitrary headers, scripts, query strings, absolute URLs, fragments, credentials, percent-encoded path segments and control characters. Restrict path syntax to approved ASCII segments `[A-Za-z0-9_-]+` separated by `/`; exact allowlist at registration. Bound rule bytes to 16 KiB, markers to 8 entries of 1–128 ASCII characters, JSON pointers to 128 bytes. Validate on authoring and again before job creation. Derive execution plan server-side; hash canonical validated rule.

### 5.2 Context contract and fixture trust

Before the run, obtain a trusted deployment record, fixture revision and identity-to-tenant mapping. For the synthetic fixture, use operator-provisioned mappings plus an authenticated read-only identity/context endpoint or independently validated signed identity token. Identity endpoint must assert subject, tenant, fixture revision and active status. A generic target response alone is not independent proof of identity correctness. The controlled fixture is part of the trusted test oracle; a malicious target can fabricate responses. For opaque real tokens without supported identity evidence, do not report PASS.

Record credential provider version identifiers, never values. Validate expiry when available against remaining execution budget plus clock tolerance; reuse the same credential snapshot for five probes, no hidden refresh mid-run. Revalidate identity context, revision and fixture state after negative probe. A deployment controller must prevent concurrent release changes during the demo/pilot run; revision snapshots alone cannot detect transient changes between observations. Record this limitation.

### 5.3 Execution sequence

```mermaid
sequenceDiagram
  participant C as CI / CLI
  participant A as Control API
  participant D as PostgreSQL
  participant R as Runner
  participant T as Approved fixture
  C->>A: Queue rule version + deployment ID
  A->>D: Atomic insert / idempotency
  A-->>C: 202 + run ID
  R->>A: Claim scoped job
  A->>D: Claim and lease
  A-->>R: Immutable plan + attempt ID
  R->>T: Validate context (bounded)
  R->>T: P1 B reads B
  R->>T: P2 A reads A
  R->>T: P3 A reads B
  R->>T: P4 B reads B
  R->>T: P5 A reads A
  R->>T: Revalidate context (bounded)
  R->>A: Sanitized observations + attempt ID
  A->>A: Recompute verdict
  A->>D: Atomic terminal result
  C->>A: Poll run
  A-->>C: Durable terminal result
```

Positive controls are mandatory before P3. P4/P5 and final context validation are mandatory for PASS, not necessarily for early ERROR/INCONCLUSIVE. Continue after a P3 violation only if safe and within deadline. Context lookups are extra bounded requests, not counted as the five data probes. No automatic retries of test probes. Re-execution creates a new run and explicit evidence trail.

### 5.4 Verdict precedence (single source of truth)

| Priority | Condition | Verdict / code |
|---|---|---|
| 1 | Policy rejects destination, transport fails, hard deadline or internal execution/persistence failure | ERROR / specific code; retain any previously observed violation if safely available |
| 2 | Pre-context or P1/P2 cannot establish distinct valid actors and fixtures | INCONCLUSIVE / INVALID_CONTEXT; do not execute P3 |
| 3 | P3 has confirmed protected marker or any 2xx forbidden response under valid pre-context | FAIL if context remains trustworthy; if later context invalid, INCONCLUSIVE with observed_violation=true; both block |
| 4 | P3 is not fully inspectable, denial schema unknown, unexpected 401/429/5xx or ordinary 3xx | INCONCLUSIVE / UNEXPECTED_RESPONSE or INSPECTION_INCOMPLETE |
| 5 | P4/P5 or final context fails; revision changed | INCONCLUSIVE / POSTCONDITION_FAILED or REVISION_CHANGED |
| 6 | Expected denial status and structured code, no protected marker, complete supported inspection and all controls valid | PASS / EXPECTED_DENIAL_OBSERVED |
| 7 | Any other state | INCONCLUSIVE / UNCLASSIFIED_OBSERVATION |

A redirect that violates the destination policy is ERROR; no redirect is followed, including otherwise permitted redirects. For P3, retain `violation_kind=PROTECTED_MARKER` or `DENIAL_STATUS_VIOLATION`; a 2xx without marker is not proof of disclosure. A truncated 2xx still establishes the status observation; if execution itself fails use ERROR with observed violation if available. An incomplete denial can never PASS. Positive control transport failures are ERROR, semantic failures INCONCLUSIVE. Missing observations cannot be defaulted to successful checks.

Reason codes are versioned machine-readable enum; UI text is a separate mapping. Core evaluator validates plan completeness, order, expected identities, attempt identity, context and contradictory fields. Property tests assert PASS implies every required predicate.

## 6. Safe execution and identity management

### 6.1 Target policy

Only operator-approved synthetic staging targets are enabled. Registry includes canonical HTTPS origin, exact allowed paths, approved address policy, owner approval, expiry, environment label and configuration version. Recheck revocation before execution and before accepting result. Never allow rule authors to choose host, port, credential header or arbitrary network destinations. Local fixture exception is restricted to the explicit loopback/dev-network fixture and never present in hosted builds/configuration.

For pilot outbound HTTP, validate canonical hostname by exact equality, verify certificate/SNI, use approved public globally routable addresses, reject internal/special-use addresses, disable proxy environment inheritance, redirects and cookie storage, and ensure the actual connection uses validated addresses. DNS/IP validation must be coupled to connection establishment, with network-level destination controls independently enforced [R2]. Do not rely on NAT or security groups as hostname filters. Fail closed if the required egress policy cannot be enforced. No uncontrolled external-target pilot until security review.

For the AWS demo choose a fixed private synthetic fixture service and dedicated security group as an explicitly approved exception to external public-origin policy. Use trusted internal TLS for probe transport (certificate/hostname verified); no broad private-address exception. Internal job API and AWS service access use separate fixed routes, not the untrusted probe client. No public target registration. If internal TLS is not implemented, use a controlled public HTTPS fixture with fixed approved destination addresses and corresponding egress restrictions instead; document the choice and validate it before deployment.

### 6.2 Transport and response limits

Default connect timeout 2 s, full GET timeout 5 s, run execution deadline 45 s; context requests share remaining budget. Max response headers 16 KiB where transport supports enforcement, max body 64 KiB, request target length 512 bytes. Disable automatic decompression and request `Accept-Encoding: identity`; reject non-identity encodings in v1. Stream into bounded memory; require end-of-body and supported media type `application/json`. Reject duplicate JSON keys, excessive depth (32), unsupported data representation and malformed UTF-8. Inspect parsed strings recursively, including configured keys/values where relevant; this only detects configured synthetic markers, not arbitrary protected information. No raw body, header, cookie or token in evidence. Never pass target responses into executable code or AI.

A positive control must return expected 200, expected marker and fixture context; an expected denial is only valid if complete bounded JSON matches the exact code and has no protected marker. Unexpected content type yields INCONCLUSIVE unless a status violation is independently established.

### 6.3 Identities and credentials

Separate VerifyStack user authentication from target actor authentication. Actor references are immutable configuration versions pointing to specific allowed Secrets Manager resources or local dummy env values. Resolve runtime secret version from trusted provider, not from arbitrary user input; fetch once per run. Runner role may read only assigned project fixture secrets. Demo can use one project-specific role; multi-project role sharing with unrestricted secret access is prohibited. Handle revocation, stale version and provider outage explicitly. No raw secret in SQL, frontend, IaC state, command output or logs. Secret rotation must invalidate stale job context; environment-injected secrets require new task to refresh [R3].

## 7. Persistence and queue correctness

### 7.1 Entity model

```mermaid
erDiagram
  ORGANIZATIONS ||--o{ PROJECTS : owns
  ORGANIZATIONS ||--o{ MEMBERSHIPS : grants
  PROJECTS ||--o{ PROJECT_MEMBERS : grants
  PROJECTS ||--o{ TARGET_VERSIONS : approves
  PROJECTS ||--o{ ACTOR_VERSIONS : configures
  PROJECTS ||--o{ RULES : owns
  RULES ||--o{ RULE_VERSIONS : versions
  PROJECTS ||--o{ DEPLOYMENTS : records
  RULE_VERSIONS ||--o{ RUNS : executes
  TARGET_VERSIONS ||--o{ RUNS : binds
  DEPLOYMENTS ||--o{ RUNS : binds
  RUNS ||--o{ PROBE_OBSERVATIONS : contains
  RUNS ||--o| RUN_RESULTS : finalizes
  PROJECTS ||--o{ AUDIT_EVENTS : records
```

### 7.2 Schema contract

All IDs UUID, timestamps timestamptz UTC. All project-owned tables include `project_id`. Use composite FKs `(project_id, referenced_id)` to prevent cross-project relations. Each version row stores immutable payload and hash. Mutability is represented by separate approval/revocation records. Use DB constraints plus API authorization; RLS is optional defense in depth for a reviewed multi-org future release, not a replacement for scoped queries.

| Table | Required columns and invariants |
|---|---|
| organizations | id PK, name, created_at |
| users | id PK, issuer, subject, unique(issuer,subject) |
| memberships | org_id,user_id PK pair, role, revoked_at |
| projects | id PK, org_id FK, slug, unique(org_id,slug) |
| project_members | project_id,user_id PK pair, role; enforce organization membership |
| target_versions | id, project_id, target_key, version, origin, policy_json, hash, unique(project_id,target_key,version) |
| target_approvals | target_version_id, project_id, approver, authorization_ref, expires_at, revoked_at |
| actor_versions | id, project_id, alias, version, provider, secret_ref, expected_subject, expected_tenant, unique(project_id,alias,version) |
| rules | id, project_id, rule_key, title, unique(project_id,rule_key) |
| rule_versions | id, project_id, rule_id, version, canonical_rule, sha256, approval_ref, unique(rule_id,version) |
| deployments | id, project_id, target_version_id, artifact_digest, revision, source, provenance_status, created_at |
| runs | id, project_id, rule_version_id, target_version_id, actor version IDs, deployment_id, plan_hash, idempotency_key, request_hash, state, worker_id, attempt_id, lease_expires_at, deadline, timestamps |
| probe_observations | run_id, attempt_id, ordinal, sanitized_json, unique(run_id,attempt_id,ordinal) |
| run_results | run_id PK, outcome, reason, evidence_json, hash, signing_status, created_at |
| evidence_signatures | run_id PK, key_id, algorithm, signature, signed_at (pilot) |
| ci_tokens | id, project_id, token_digest, scope, expires_at, revoked_at |
| audit_events | id, project_id, actor_ref, action, object_ref, timestamp, sanitized metadata |
| execution_slots | slot_id PK; two rows, assigned_run_id nullable; used for global cap |

Indexes: queue `(created_at,id)` partial WHERE state='QUEUED'; runs `(project_id,created_at DESC,id)`; leases `(lease_expires_at)` for RUNNING; unique `(project_id,idempotency_key)`; unique active target slot across versions by stable target key. Pagination uses opaque cursor `(created_at,id)` with limit ≤100. All canonical hashes are lowercase 64-char hex, validated. Secret references are not token values but are access-controlled metadata.

### 7.3 Key SQL patterns (reference, not complete migration)

```sql
-- Example project-scoped relation; referenced columns must be UNIQUE.
ALTER TABLE rule_versions ADD UNIQUE (project_id, id);
ALTER TABLE runs ADD CONSTRAINT run_rule_same_project
  FOREIGN KEY (project_id, rule_version_id)
  REFERENCES rule_versions(project_id, id);
-- Apply equivalent constraints to target, actor and deployment references.
CREATE UNIQUE INDEX run_idempotency ON runs(project_id, idempotency_key);
CREATE INDEX queue_idx ON runs(created_at, id) WHERE state = 'QUEUED';
```

Use transactions for claim, slot allocation, per-target lock and state transition. At claim, acquire one free global slot and target lock in documented fixed order, select eligible queued run with `FOR UPDATE SKIP LOCKED`, assign fresh attempt UUID, worker ID, lease and deadline, commit before network calls. PostgreSQL explicitly supports SKIP LOCKED for queue-like consumers [R4]. Implement and test the complete lock ordering; do not simply count active rows under READ COMMITTED because concurrent claims can exceed quota.

State machine: `QUEUED → RUNNING → PASS|FAIL|INCONCLUSIVE|ERROR`; `QUEUED → ERROR` on queue expiry/revocation. No transition out of terminal state. One attempt per run initially. Heartbeat every 5 s; lease 15 s; deadline max 45 s from claim. Lease renewal and finalization use DB clock and conditional checks for worker/attempt, unexpired lease and deadline. Sweeper terminalizes expired runs as ERROR and releases slot/target lock in same transaction. Late completion returns 409. Never automatically requeue interrupted tests.

Finalization transaction: lock run, verify attempt and lease, validate observations, recompute verdict, insert observations + result, transition state, release locks/slot, commit. Failure rolls back all terminal writes. If DB unavailable, API returns retryable infrastructure error; CI blocks, sweeper later finalizes abandoned run. Retried identical result submission after successful commit may return existing result; conflicting payload returns 409. Signatures are separate append-only records; signed-evidence-required pilot gate refuses unsigned PASS.

DB roles: migration owner separate; API runtime role only needed operations; immutable rows protected by grants/triggers; retention role controlled. Runner has no DB credentials. Backup restoration and deletion policies are tested, not presumed.

## 8. API and authorization contracts

### 8.1 Authentication and access

Hosted user access uses Cognito authorization code + PKCE, public SPA client, exact redirect URLs and HTTPS. Verify JWT signature against configured issuer JWKS, token_use=access, expiration, not-before when present, client ID and configured audience if applicable, required scopes; restrict algorithms and refresh JWKS on unknown key with bounded caching. Never trust identity tokens as access tokens. User subject maps to persisted project membership; check active membership on every operation. Cognito is identity, not application authorization [R5].

CI uses a high-entropy opaque project-scoped token, expiry, revocation and digest stored server-side; use constant-time verification and rate limits. Restrict to run creation, scoped polling and release gate query. AWS deployment identity uses GitHub OIDC separately. For runner authentication, use a distinct high-entropy per-runner credential provisioned through Secrets Manager, private service network, TLS, scoped project/target assignment and attempt IDs. Rotate and revoke; never accept public user/CI tokens on internal endpoints. Pilot may evolve to workload identity/mTLS.

| Operation | Admin | Developer | Viewer | CI | Runner |
|---|---|---|---|---|---|
| Project/membership/approval changes | Yes | No | No | No | No |
| Draft rule version | Yes | Yes | No | No | No |
| Approve release rule | Yes (independent reviewer for pilot) | No | No | No | No |
| Start approved run | Yes | Yes | No | Scoped | No |
| Read project evidence | Yes | Yes | Yes | Scoped | No |
| Claim/heartbeat/submit | No | No | No | No | Scoped only |

Use exact CORS origin, no wildcard with credentials, body size limits, no stack traces, and correlation IDs. SPA stores access tokens in memory where practical; use a vetted OIDC client, avoid secret-bearing browser storage, configure CSP and protect against XSS. Local bypass requires explicit `APP_ENV=local`, loopback only; hosted startup rejects bypass and local fixture settings.

### 8.2 Public REST surface

Base `/v1`; JSON UTF-8, UUID identifiers, timestamps UTC RFC 3339, strict schema and bounded pagination. Generate OpenAPI contract and review before building UI. All resource lookups scope to authorized project and organization. Never trust client-supplied role, organization or project ownership.

| Method and path | Purpose | Success |
|---|---|---|
| GET /healthz | Liveness only | 200 |
| GET /readyz | DB and configuration readiness; private/ALB health check | 200/503 |
| GET /v1/me | Current principal and available projects | 200 |
| GET, POST /v1/projects | List/create project | 200/201 |
| GET, POST /v1/projects/{p}/targets | List/create target version (admin) | 200/201 |
| POST /v1/projects/{p}/targets/{t}/approve | Record approval | 201 |
| POST /v1/projects/{p}/targets/{t}/revoke | Revoke target | 200 |
| GET, POST /v1/projects/{p}/actors | List/create actor config version | 200/201 |
| GET, POST /v1/projects/{p}/rules | List/create guarantee | 200/201 |
| POST /v1/projects/{p}/rules/{r}/versions | Create immutable rule version | 201 |
| POST /v1/projects/{p}/rule-versions/{v}/approve | Activate reviewed release rule | 201 |
| POST /v1/projects/{p}/deployments | Register trusted deployment via restricted operator/deploy identity | 201 |
| GET, POST /v1/projects/{p}/runs | History / create run | 200/202 |
| GET /v1/runs/{id} | Poll state and sanitized result | 200 |
| GET /v1/runs/{id}/evidence | Export canonical manifest | 200 |
| GET /v1/projects/{p}/releases/{d}/guarantees | Required rule coverage for deployment | 200 |

MVP may seed membership/admin and target configuration through operator CLI rather than implement every admin screen, but backend permissions and audit records remain mandatory. Deployment registration is separate from ordinary CI run token; do not trust arbitrary SHA supplied by caller.

Create-run request:

```http
POST /v1/projects/PROJECT_UUID/runs
Authorization: Bearer [REDACTED]
Idempotency-Key: release-123-rule-001
Content-Type: application/json

{"rule_version_id":"RULE_VERSION_UUID","deployment_id":"DEPLOYMENT_UUID"}
```

Server resolves immutable target/actor versions from approved configuration, checks quota and deployment authorization, computes request/plan hash, returns 202:

```json
{"run_id":"RUN_UUID","state":"QUEUED","poll_url":"/v1/runs/RUN_UUID"}
```

Same idempotency key + identical request returns existing run; different request returns 409. Poll interval 1–2 s with bounded backoff, hard deadline 180 s (includes queue). Error envelope:

```json
{"code":"RULE_INVALID","message":"Rule does not match the supported schema.","request_id":"REQ_UUID"}
```

401 unauthenticated, 403 forbidden action, 404 inaccessible resource, 409 conflict, 413 oversized payload, 422 invalid contract, 429 quota with Retry-After, 503 temporarily unavailable. Do not echo untrusted body or credentials. All non-2xx create/poll errors block CI.

### 8.3 Internal job interface

Separate internal listener/route boundary inaccessible through public ALB; authenticated private runner principal. `POST /internal/v1/jobs/claim` returns 204 when none, 200 with immutable plan, attempt, lease and deadline when assigned. `POST /internal/v1/jobs/{run}/heartbeat` renews lease with attempt ID. `POST /internal/v1/jobs/{run}/complete` submits bounded sanitized observations, context metadata and execution failure code; API validates schema, ordinal, planned identities, current approval and lease, then recomputes and persists result. No arbitrary result JSON, secret fields or final verdict accepted. Limit claim and heartbeat rates. On revocation or lease loss, runner stops further probes; late observations never release a build.

## 9. Evidence and release binding

### 9.1 Manifest format

Evidence is a fixed schema, not a dump of HTTP traffic. Store observations as status, marker match booleans, approved denial code match, inspection completeness, latency, safe reason code, and ordinal. Unknown fields rejected. Do not store arbitrary target-supplied strings, full URLs, bodies or headers. Use server-generated run ID/timestamps, trusted artifact/fixture version where supported, and explicit provenance flag for caller-declared values.

```json
{
  "schema_version": 2,
  "run_id": "RUN_UUID",
  "project_id": "PROJECT_UUID",
  "rule_version_id": "RULE_VERSION_UUID",
  "rule_sha256": "<64-hex>",
  "plan_sha256": "<64-hex>",
  "target_version_id": "TARGET_UUID",
  "actor_versions": ["OWNER_UUID", "CHALLENGER_UUID"],
  "deployment": {"artifact_digest":"sha256:<digest>","revision":"demo-v2","provenance":"verified"},
  "fixture_revision": "fixture-v2",
  "runner_image_digest": "sha256:<digest>",
  "context": {"pre_valid":true,"post_valid":true,"distinct_tenants":true,"revision_stable":true},
  "observations": [
    {"ordinal":1,"status":200,"control_ok":true,"complete":true},
    {"ordinal":2,"status":200,"control_ok":true,"complete":true},
    {"ordinal":3,"status":403,"denial_match":true,"protected_marker_seen":false,"complete":true},
    {"ordinal":4,"status":200,"control_ok":true,"complete":true},
    {"ordinal":5,"status":200,"control_ok":true,"complete":true}
  ],
  "outcome":"PASS",
  "reason":"EXPECTED_DENIAL_OBSERVED",
  "observed_violation":false,
  "scope":"Specified actors, fixtures, rule and deployment only",
  "started_at":"2026-12-11T00:00:00Z",
  "completed_at":"2026-12-11T00:00:05Z"
}
```

Canonicalize with RFC 8785-compatible implementation [R6], restrict numeric values to interoperable integer ranges; hash canonical UTF-8 bytes using SHA-256. Keep hash and optional signature in an outer envelope, not inside the hashed payload. Store canonical bytes or guarantee equivalent reconstruction from JSONB with golden vectors. Hash is not independent tamper protection. Pilot: use KMS asymmetric SIGN_VERIFY key, e.g. RSA-PSS SHA-256; sign digest with MessageType=DIGEST, record key ID, algorithm and base64 signature, publish trusted public key through independent channel [R7]. Verify signature, expected project/rule/artifact/target, age and provenance; never trust a public key bundled with untrusted evidence alone. KMS proves signer authorization and message integrity, not correctness or runner integrity. Signing failure leaves gate blocked when signature required. No formal attestation claim.

### 9.2 Release policy and guarantee registry

Release controller snapshots mandatory approved rule versions before staging verification. Bind each required result to exact deployment ID, immutable artifact digest, target version, policy/rule hash and approved configuration; compare with current trusted deployment record. Require all mandatory rules PASS, persisted, within proposed 15-minute freshness window, not revoked, and signed if pilot policy requires. Empty mandatory set, missing result, stale revision, unsigned required evidence, unverified provenance or unknown status blocks promotion. A historical PASS never substitutes for the current release. Deploy the same digest after verification; staging configuration may differ from production, so gate does not certify production behavior.

Registry states: NOT_TESTED, QUEUED, RUNNING, PASS, FAIL, INCONCLUSIVE, ERROR, STALE. Show required rule coverage and difference from previous deployment, not a misleading global security percentage.

## 10. Frontend and developer experience

### 10.1 Screens

| Route | Content | Acceptance |
|---|---|---|
| /login | Cognito login/return/error | Valid session, sign out |
| /projects | Authorized project cards | No unauthorized names |
| /projects/:p/guarantees | Rule key, active version, latest release status | Draft and review flow |
| /projects/:p/releases/:d | Required guarantee coverage and comparison | Stale/missing visibly block |
| /projects/:p/runs | Paginated history with filters | Stable order and status |
| /runs/:id | Five probes, context, reason, version, duration, limitations | Sanitized export |
| /projects/:p/settings | Admin-only approved target and actor reference | No token input/display in browser |

Use plain JavaScript/JSX, no TypeScript requirement. `VITE_API_ORIGIN`, public Cognito issuer/client ID/redirect URL only; everything shipped in Vite is public. Typed-by-contract API helper validates response shapes at runtime. Abort polling on unmount, logout and deadline; retry read-only polling with bounded backoff, not probe execution. Include loading, empty, permission denied, offline and partial states. Display reason codes with remediation: e.g. invalid context → verify actor binding and fixture; blocked target → ask admin; expired worker → start new explicit run. Never present ERROR as test passed or show a fake live demo result.

### 10.2 CLI contract

Proposed executable `verifystack`:

```sh
verifystack init --template tenant-isolation
verifystack validate --rule rules/TI-001.json
verifystack verify --local --rule rules/TI-001.json
verifystack run --project "$VS_PROJECT_ID" --rule-version "$VS_RULE_VERSION" --deployment "$VS_DEPLOYMENT_ID"
verifystack evidence export --run "$VS_RUN_ID" --output evidence.json
verifystack evidence verify --input evidence.json --expected-deployment "$VS_DEPLOYMENT_ID"
```

Exit codes: 0 valid PASS; 10 FAIL; 11 INCONCLUSIVE; 12 ERROR/timeout; 13 invalid invocation/config; 14 evidence or release binding invalid. `validate` and other non-verification subcommands use 0 for command success only, never gate approval. JSON output to stdout; human diagnostics stderr; no secrets as CLI arguments. Local evidence cannot authorize hosted promotion. CLI and dashboard consume same contract.

## 11. Local implementation and fixtures

### 11.1 Bootstrap

Prerequisites: Git, Docker Compose, Rust stable via rustup, Node supported LTS, npm, optional jq and AWS CLI/OpenTofu. On Apple Silicon use multi-architecture container images or explicitly target deployment architecture; verify SQLx and rustls dependencies in CI. The following is planned repository setup; commands require source files to be implemented.

```sh
mkdir -p verifystack && cd verifystack
git init
# Create workspace Cargo.toml and crates/apps per section 4.
npm create vite@latest frontend -- --template react
# Implement compose.yaml with db, fixture, api and runner services.
# Populate .env from .env.example with synthetic local values only.
docker compose up -d db fixture
# After migration and backend implementation:
cargo run -p vs-api
cargo run -p vs-runner
# Separate terminal: cd frontend && npm ci && npm run dev
```

Use Compose named volume for DB, readiness health checks, local-only port binds. Example ports: UI 5173, API 8080, internal API 8082 (not public), fixture 8081, PostgreSQL 5432. Local runner can reach explicit Compose fixture name; no blanket LAN allow. Provide Makefile targets `setup`, `test`, `fixture-reset`, `demo`, `security-test`, `build`, `down`, `destroy-local` (explicit destructive confirmation). Do not present them as working until implementation is complete.

### 11.2 Configuration contract

| Variable | Default / rule |
|---|---|
| APP_ENV | local / demo / pilot; fail closed on unknown |
| API_BIND | loopback local; container port hosted |
| INTERNAL_BIND | private listener only |
| DATABASE_URL | API only; TLS verify-full hosted |
| MAX_ACTIVE_RUNS | 2 global |
| MAX_ACTIVE_PER_TARGET | 1 |
| MAX_QUEUED | 50 |
| QUEUE_TIMEOUT_SECONDS | 120 |
| RUN_TIMEOUT_SECONDS | 45 |
| PROBE_TIMEOUT_SECONDS | 5 |
| MAX_PROBE_BYTES | 65536 |
| COGNITO_ISSUER / CLIENT_ID / SCOPES | mandatory hosted |
| RUNNER_AUTH_SECRET_REF | runner-specific secret reference |
| TARGET_APPROVAL_MODE | fixed_fixture / operator_approved |
| EVIDENCE_SIGNING_REQUIRED | false demo; true gated pilot |
| EVIDENCE_KMS_KEY_ARN | required when signing mandatory |
| LOG_LEVEL | info; no request body/header logging |

`.env.example` contains placeholder references and dummy fixture values only. Fail startup for invalid limits, missing hosted authentication, missing target policy, local bypass in hosted mode or inconsistent signing configuration.

### 11.3 Synthetic target oracle

Implement small Express JS or Rust fixture, separate repository directory and deployment artifact. A and B each have one invoice and distinct synthetic subject, tenant and marker. Seed/reset deterministic data. Fixture mode is fixed by deployment config, not a public runtime toggle. Secure mode: owner GET returns 200 JSON, cross GET returns 403 `{"code":"TENANT_ACCESS_DENIED"}`. Vulnerable mode intentionally returns B data to A, confined to disposable synthetic environment. Additional isolated test modes simulate expired identity, same tenant, stale fixture, gateway deny, nested marker, malformed/truncated response, timeout, wrong deployment revision. Only test harness selects modes. Never publish deliberately vulnerable fixture with real data or unrestricted network access.

Manual baseline before coding engine: show B/B and A/A succeed, A/B denied in fixed fixture and policy violation in vulnerable fixture. Establish trusted fixture context endpoint and deployment metadata before building verifier. Record fixture seed revision, immutable image digest and mode in test logs.

## 12. AWS architecture, infrastructure and costs

### 12.1 Resource plan and implementation order

Choose a region after checking service availability, credits, latency and pricing. One AWS environment initially. VPC spans two AZs for ALB placement; demo may use single-AZ RDS and one task per service (not HA). Public ALB, private API/runner/data subnets. Use private TLS internal API and fixed fixture route. Define route and endpoint decisions before creating resources. ECS Fargate provides task ENIs and security groups [R8].

| Order | Resource | Implementation / validation |
|---|---|---|
| 1 | IAM, budget, state | Protected state bucket, encryption, access and locking; budget alerts; separate deploy roles |
| 2 | VPC, subnets, routes, SGs | No public DB, no unrestricted runner outbound; inspect route tables |
| 3 | ECR, image build | Immutable digest, scan, non-root, bounded CPU/memory |
| 4 | RDS PostgreSQL | Encrypted, private, backup, TLS verify-full, least privilege DB roles |
| 5 | Secrets Manager | DB, runner auth and scoped actor secrets; provision values outside IaC |
| 6 | Cognito | User pool, SPA client, PKCE, scopes, exact redirects |
| 7 | ECS control API | Public ALB target; separate private listener; migrations before readiness |
| 8 | ECS runner + fixture | Private service, separate IAM/SG, fixed target, no DB access |
| 9 | ALB + ACM | HTTPS cert/domain; restricted API routes, health checks |
| 10 | Amplify Hosting | Vite build, SPA fallback, public config only |
| 11 | CloudWatch | Structured logs, retention, alarms; health and queue metrics |
| 12 | KMS (pilot) | Asymmetric signing key; narrow sign permissions |
| 13 | Smoke / teardown | Secure and vulnerable fixture tests; verify network policy, cost and rollback |

ECS execution role pulls images and emits logs; application task roles govern runtime AWS API access [R9]. Separate API, runner, migration and CI deployment permissions. Runner receives only fixture-specific secrets; API does not need target credentials. If using private AWS endpoints, include ECR API/DKR, S3 gateway for image layers, Logs and Secrets Manager as needed, and review costs. Cognito/JWKS and other control-plane outbound access need planned route. NAT may be required for public targets, but NAT does not enforce hostname allowlisting. Do not expose internal job API through public ALB. If private service TLS/DNS requires additional infrastructure, make this a deployment spike with explicit go/no-go before enabling jobs.

### 12.2 Network matrix

| Source | Destination | Allowed |
|---|---|---|
| Internet | ALB | TCP 443; optional 80 redirect |
| ALB SG | API SG | Public application listener only |
| Runner SG | API SG | Private TLS job listener only |
| API SG / migration SG | RDS SG | TCP 5432 |
| Runner SG | Approved demo fixture SG | TLS probe port only |
| Runner/API | Required AWS endpoints | 443, scoped SG/IAM policies |
| Runner | RDS and unrelated targets | Denied |
| Internet | Runner, fixture, RDS | Denied |

For operator-approved public pilot target, replace fixture-specific outbound rule with reviewed fixed destination egress proxy/firewall design, strict connection policy and independent tests. DNS/network enforcement feasibility is an open pilot gate. Platform credentials/metadata endpoints require separate threat analysis; outbound SGs alone do not guarantee blocking link-local endpoints. Runner probe policy must never expose those endpoints. Do not run arbitrary customer targets in the demo.

### 12.3 IaC layout and procedure

```text
infra/aws/
  versions.tf  providers.tf  variables.tf  outputs.tf
  network.tf  security_groups.tf  endpoints.tf
  iam.tf  ecr.tf  rds.tf  secrets.tf
  cognito.tf  alb.tf  ecs_api.tf  ecs_runner.tf  fixture.tf
  observability.tf  budgets.tf  kms.tf
  environments/demo.tfvars.example
```

Use `tofu init`, `tofu fmt -check`, `tofu validate`, `tofu plan -out=...`, reviewed `tofu apply` and documented destroy procedure. Pin providers, protect state and plans as sensitive, avoid embedding secret values. Amplify may be connected through console if IaC unavailable; record exact configuration and recreation steps. Run migrations as controlled one-off task; no simultaneous schema migration from replicas. Prefer backward-compatible expand/contract changes; destructive migrations require backup and approval. Roll back app to previous digest only if schema compatible.

### 12.4 Cost and quotas

No promise of free deployment. ALB, NAT, private endpoints, Fargate, RDS, logs, secrets, data transfer and domain/cert setup can incur costs. Use AWS Pricing Calculator [R10] with chosen region and hours, record estimates before provisioning, check actual daily spend and teardown after event. Example planning worksheet (not current price quote):

| Component | Quantity to price | Cost model |
|---|---|---|
| Fargate | API + runner + fixture, hours, vCPU/RAM | task runtime × regional rates |
| RDS | instance hours + storage/backups | instance/storage/backup charges |
| ALB | hours + LCU usage | fixed plus usage |
| NAT / endpoints | hours + data | architecture dependent |
| Amplify | build minutes, storage, transfer | usage |
| Secrets/Logs/KMS | count, requests, ingestion/retention | usage |

Founder must set maximum approved spend before deployment; start local; schedule only needed demo runtime; record teardown verification including snapshots, load balancers, NAT, endpoints, public IPs and log groups. Budgets are alerts, not hard caps. Use limits/permissions and operator approval for resource creation. Calculate cost per valid verification and cost per paying project only after measurement.

## 13. CI/CD and software supply chain

| Workflow | Trigger | Mandatory work |
|---|---|---|
| test.yml | PR / protected branch | fmt, clippy, cargo test --locked, npm ci/build/test, fixture integration, dependency checks |
| build.yml | Approved commit | reproducible image, SBOM, scan, immutable digest |
| deploy.yml | Protected environment | AWS OIDC, migration, deploy digest, record trusted deployment, smoke |
| verify.yml | Staging deployment | queue each required rule, poll, verify evidence binding, nonzero on non-PASS |
| promote.yml | After successful verification | independently verify release policy and promote exact digest |

Use GitHub OIDC AWS trust restricted to repository/environment/branch, least privilege, protected environments [R11]. Pin third-party actions by reviewed commit SHA. Restrict workflow permissions, avoid secrets on untrusted fork PRs, prohibit unsafe shell tracing. Protect rule files, infrastructure and release workflow via CODEOWNERS and required reviews/checks. Serialize staging deployments by target; do not cancel a verification silently and promote anyway. CI bypass exceptions require explicit authorized review/audit, not hidden switches; demo has no bypass.

Pseudo workflow, not deployable YAML:

```text
artifact = build_and_push_immutable_digest(commit)
deployment = deploy_to_staging_and_record(artifact)
required = snapshot_approved_rules(deployment)
assert required is nonempty
for rule in required:
    run = queue(rule, deployment, idempotency_key)
    result = poll_until_terminal(run, deadline)
    assert result.state == PASS
    assert evidence_matches(result, deployment, artifact, rule)
assert release_gate(deployment, required) == APPROVED
promote_exact_digest(artifact)
```

Never use Git commit string alone as proof of deployed artifact; obtain digest from trusted deployment controller, compare expected fixture metadata, record provenance. For initial hackathon demonstrate simulated promotion rather than exposing a production system. Supply chain checks include Rust dependency audit, npm audit triage, Trivy or equivalent, SBOM, non-root image, lockfiles, minimal base image pinned by digest. Document acceptable exceptions and remediation dates; scans do not guarantee absence of vulnerabilities.

## 14. Testing and acceptance matrix

### 14.1 Test layers

Unit: pure parser/evaluator and authorization policies. Property tests: PASS implies all context predicates, terminal immutability, bounded input; fuzz parser/inspector locally with synthetic data. Integration: PostgreSQL transactions and fixture HTTP. Failure injection: controlled process termination, DB outage, transport timeout. Security regression: approved isolated test network only. UI: Vitest and one Playwright end-to-end. Infrastructure: IaC review, security group/route inspection and authorized cloud smoke. Mutation testing optional to assess test sensitivity, not runtime scanning. Benchmarks: fixed fixture version, runner digest, machine/region, concurrency and sample count; measure p50/p95, errors and queue wait separately.

### 14.2 Acceptance cases

| ID | Stimulus | Expected |
|---|---|---|
| T01 | Valid secure fixture, complete controls | PASS |
| T02 | Forbidden 200 with marker | FAIL, disclosure observed |
| T03 | Forbidden 200 without marker | FAIL, status violation only |
| T04 | Denied status contains protected marker | FAIL, disclosure observed |
| T05 | A or B expired before probe | INCONCLUSIVE; no P3 |
| T06 | Distinct aliases same tenant | INCONCLUSIVE; no P3 |
| T07 | Owner/challenger wrong fixture | INCONCLUSIVE; no P3 |
| T08 | Unexpected gateway deny/code | INCONCLUSIVE |
| T09 | Post-control invalid or revision changes | INCONCLUSIVE; retain violation flag if seen |
| T10 | Denial body truncated/oversized/malformed/unsupported | INCONCLUSIVE or ERROR if transport failure; never PASS |
| T11 | Nested marker in bounded complete body | FAIL |
| T12 | Rule unknown/duplicate fields or wrong cross path | 422; no job |
| T13 | Network timeout / TLS failure | ERROR |
| T14 | Unapproved origin/path | Block before probe |
| T15 | Forbidden address class in controlled test | Block before connection |
| T16 | DNS changes between validation and connect | No disallowed connection |
| T17 | Redirect to disallowed destination | ERROR; never follow |
| T18 | Oversized headers/slow body/decompression attempt | Bounded non-PASS |
| T19 | Missing/invalid JWT or wrong token purpose | 401 |
| T20 | Cross-project rule/result lookup | 404/403; no disclosure |
| T21 | CI/runner accesses admin or unrelated secret | Denied |
| T22 | Revoked target/identity/token | No new approved execution; in-flight invalidated |
| T23 | Local bypass enabled in hosted config | Startup fails |
| T24 | Historical version mutation / canonical hash golden vector | Mutation rejected; stable hash |
| T25 | Duplicate create same idempotency key | Same run; changed body 409 |
| T26 | Concurrent claims/global/per-target cap | At most configured slots |
| T27 | Worker killed or lease expires | Terminal ERROR; slot reclaimed |
| T28 | Late worker completion | 409; terminal immutable |
| T29 | DB failure during finalize | No partial terminal PASS |
| T30 | Cross-project FK mismatch | Database rejects |
| T31 | Secret canary across logs/evidence/DB/API | Zero raw secret occurrence |
| T32 | Fresh engineer completes prepared fixture flow | Measure ≤10 min target |
| T33 | UI polling deadline/offline/permissions | Clear state; no fake PASS |
| T34 | Secure deployment CI gate | Exit 0 only if evidence bound |
| T35 | Vulnerable or invalid-context CI | Nonzero; promotion blocked |
| T36 | Previous artifact PASS reused | Block |
| T37 | Missing required rule / unverified provenance | Block |
| T38 | CI timeout, skipped verification or modified approved rule | Block |
| T39 | AWS private DB / runner isolation | Verified network policy |
| T40 | AWS secure and vulnerable fixture smoke | PASS / FAIL respectively |
| T41 | Backup/restore and application restart | Historical data and integrity retained |
| T42 | Budget/teardown drill | No unintended resources retained |
| T43 | Alter exported manifest | Hash validation rejects |
| T44 | Pilot signature missing/altered/wrong trusted key | Release gate rejects |
| T45 | Queue deadline / target quota exceeded | 429 or terminal ERROR; no probe |
| T46 | Credential rotation during run | Non-PASS or verified stable snapshot per contract |
| T47 | Competing tool baseline and onboarding benchmark | Recorded time, limitations, cost assumptions |
| T48 | Required release signature pending | Promotion blocked |

All applicable tests must pass before the respective release gate. Repeat T01/T02 30 times each; record observed failures rather than claim 100% detection beyond fixture coverage. Test adversarial conditions on controlled local fixtures and owned cloud resources, not third parties.

## 15. Operations, observability and recovery

Structured logs: request_id, run_id, attempt_id, project_id, stage, duration_ms, reason code, terminal outcome. No tokens, headers, raw payload or user-controlled arbitrary text. Tracing and optional OpenTelemetry integration; CloudWatch retention 14 days demo/30 days pilot proposal. Metrics: queue depth/age, active slots, result counts, execution latency, incomplete context rate, egress denials, lease expiries, DB errors, signature failures and cost. Avoid project/run IDs as high-cardinality metric dimensions; use logs for drilldown.

| Incident | Immediate action | Recovery / verification |
|---|---|---|
| False PASS discovered | Disable promotion and claims; mark affected release evidence suspect via separate audit record | Reproduce, patch evaluator, add regression, rerun affected rules |
| Secret exposure | Revoke/rotate, restrict logs/access, preserve incident record without copying secret | Check old credential rejected; review affected runs |
| Disallowed network attempt | Stop runner and revoke target | Review policy, route and negative tests before restart |
| Worker crashes | Let lease expire; block gate | Verify ERROR and slot cleanup; explicit new run |
| DB outage | Readiness fails; pause claims | Restore/migrate, verify state invariants and smoke |
| Cost alert | Pause demo execution; inspect charges | Tear down unnecessary resources; record spend |
| Signing outage | Gate remains blocked if signature required | Retry controlled signing of immutable result or rerun per policy |
| Deployment regression | Roll back compatible artifact | Verify exact revision and run smoke checks |

Pilot recovery objectives proposed: RPO ≤24 h, RTO ≤4 h for evidence service (not release execution); validate backup frequency/PITR and restoration before promising. Demo no SLA. Retention deletion runs under separate role, removes expired records according to dependencies and legal/contract requirements, leaves minimal deletion audit. Signed evidence export may outlive server retention; disclose this to customer. Provide SECURITY.md contact, vulnerability reporting process, dependency patch cadence, incident owner and escalation procedure. No compliance certification claim.

## 16. Failure register and mitigation traceability

This register consolidates the prior 98 failure scenarios. It is a risk analysis, not evidence that the failures have been observed. P0 = engine/safety blocker; P1 = hosted demo/pilot or adoption blocker; P2 = later improvement. Related acceptance cases and work packages are the completion evidence.

| ID | Failure / difficulty | Resolution | Gate | Priority |
|---|---|---|---|---|
| F01 | Invalid credentials | Pre/post positive controls | W02; T01–T13 | P0 |
| F02 | Expiry during run | Validate lifetime and final context | W02; T01–T13 | P0 |
| F03 | Same tenant aliases | Assert distinct trusted subject and tenant | W02; T01–T13 | P0 |
| F04 | Missing owner resource | Owner control and postcondition | W02; T01–T13 | P0 |
| F05 | Gateway or rate limiter denial | Exact denial contract; otherwise uncertain | W02; T01–T13 | P0 |
| F06 | Truncated response | Require complete bounded inspection | W02; T01–T13 | P0 |
| F07 | Nested protected data | Recursive synthetic marker inspection | W02; T01–T13 | P0 |
| F08 | Generic 200 response | Flag status violation separately from disclosure | W02; T01–T13 | P0 |
| F09 | Deployment changes | Trusted revision and deployment serialization | W02; T01–T13 | P0 |
| F10 | Fixture changes | Stable fixture revision and postchecks | W02; T01–T13 | P0 |
| F11 | Cached responses | Controlled staging cache policy | W02; T01–T13 | P0 |
| F12 | Inconsistent verdict | Pure evaluator and repeated tests | W02; T01–T13 | P0 |
| F13 | Unauthorized target | Operator approval and fixed target registry | W03; T14–T18,T23 | P0 |
| F14 | Internal destination access | Enforced egress and connection policy | W03; T14–T18,T23 | P0 |
| F15 | DNS resolution drift | Validate actual connection destination | W03; T14–T18,T23 | P0 |
| F16 | Redirect escape | Disable follow and reject disallowed destination | W03; T14–T18,T23 | P0 |
| F17 | Encoded path ambiguity | Strict typed path allowlist | W03; T14–T18,T23 | P0 |
| F18 | TLS verification disabled | Require verified certificate and hostname | W03; T14–T18,T23 | P0 |
| F19 | Oversized response | Bound headers and body | W03; T14–T18,T23 | P0 |
| F20 | Slow response | Monotonic execution deadline | W03; T14–T18,T23 | P0 |
| F21 | Target flooding | Global and per-target quotas | W03; T14–T18,T23 | P0 |
| F22 | Excess runner privileges | Separate process and scoped IAM | W03; T14–T18,T23 | P0 |
| F23 | Untrusted target instructions | Treat responses only as data | W03; T14–T18,T23 | P0 |
| F24 | Local bypass in cloud | Hosted startup rejects local configuration | W03; T14–T18,T23 | P0 |
| F25 | Invalid JWT accepted | Signature and issuer checks | W04; T19–T23,T31,T46 | P0 |
| F26 | ID token used as access token | Enforce token_use and scopes | W04; T19–T23,T31,T46 | P0 |
| F27 | Cross-project access | Project membership on every operation | W04; T19–T23,T31,T46 | P0 |
| F28 | CI administrative privilege | Restricted CI principal | W04; T19–T23,T31,T46 | P0 |
| F29 | Tokens in logs | Fixed-schema redaction and canary tests | W04; T19–T23,T31,T46 | P0 |
| F30 | Revoked credentials accepted | Expiry and revocation checks | W04; T19–T23,T31,T46 | P0 |
| F31 | Unrelated secrets available | Scoped project secret provider | W04; T19–T23,T31,T46 | P0 |
| F32 | Browser credential exposure | Server-side secrets only | W04; T19–T23,T31,T46 | P0 |
| F33 | Rotation breaks active jobs | Credential snapshot/version and revalidation | W04; T19–T23,T31,T46 | P0 |
| F34 | Unauthorized target changes | Admin approval and audit | W04; T19–T23,T31,T46 | P0 |
| F35 | Cross-project foreign key | Composite scoped FKs | W05; T24–T31,T45 | P0 |
| F36 | Historical rule changes | Immutable version rows | W05; T24–T31,T45 | P0 |
| F37 | Target version lost | Snapshot target version | W05; T24–T31,T45 | P0 |
| F38 | Actor version lost | Snapshot actor/secret reference version | W05; T24–T31,T45 | P0 |
| F39 | Duplicate CI request | Idempotency key plus request digest | W05; T24–T31,T45 | P0 |
| F40 | Duplicate job claim | Transactional queue claim | W05; T24–T31,T45 | P0 |
| F41 | Worker crash | Lease expiry and ERROR recovery | W05; T24–T31,T45 | P0 |
| F42 | Late worker overwrites result | Attempt fencing | W05; T24–T31,T45 | P0 |
| F43 | Status/evidence mismatch | Atomic terminal transaction | W05; T24–T31,T45 | P0 |
| F44 | Database outage causes false PASS | Require durable commit | W05; T24–T31,T45 | P0 |
| F45 | Unbounded data growth | Retention and indexed pagination | W05; T24–T31,T45 | P0 |
| F46 | Unrestorable backup | Test restoration | W05; T24–T31,T45 | P0 |
| F47 | Evidence modified | Canonical hashes and restricted writes | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F48 | Hash and evidence modified together | Independent signature in pilot | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F49 | Evidence tied to wrong deployment | Trusted artifact record | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F50 | Old PASS reused | Freshness and exact release binding | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F51 | Sensitive data persisted | Whitelist observations only | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F52 | Cannot reproduce run | Record plan and context versions | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F53 | PASS misinterpreted | Explicit scope statement | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F54 | Signing key compromised | Narrow signing permissions and rotation | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F55 | Misleading timestamps | Server timestamps and clock monitoring | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F56 | Evidence lost | Atomic storage and backups | W06; T24,T31,T36,T43,T44,T48 | P1 |
| F57 | CI ignores failure | Nonzero exit and protected promotion | W08; T34–T38,T48 | P1 |
| F58 | Stale commit result | Exact artifact binding | W08; T34–T38,T48 | P1 |
| F59 | Staging artifact differs | Promote immutable tested digest | W08; T34–T38,T48 | P1 |
| F60 | Unbounded polling | Deadline and backoff | W08; T34–T38,T48 | P1 |
| F61 | Verification skipped | Mandatory nonempty gate | W08; T34–T38,T48 | P1 |
| F62 | CI secret leaked | Scoped secrets and restricted workflow | W08; T34–T38,T48 | P1 |
| F63 | Release bypass | Protected deployment permissions and audit | W08; T34–T38,T48 | P1 |
| F64 | Concurrent deployments | Serialize staging changes | W08; T34–T38,T48 | P1 |
| F65 | Rule weakened | Independent rule review | W08; T34–T38,T48 | P1 |
| F66 | Uncommitted success | Require durable result | W08; T34–T38,T48 | P1 |
| F67 | Always-on cloud charges | Local-first and teardown | W09; T39–T42 | P1 |
| F68 | Expensive NAT | Price alternative fixed routes and endpoints | W09; T39–T42 | P1 |
| F69 | Public database | Private subnet and SG | W09; T39–T42 | P1 |
| F70 | Excess IAM | Separate roles and scoped policy | W09; T39–T42 | P1 |
| F71 | Unbounded logs | Retention and ingestion limits | W09; T39–T42 | P1 |
| F72 | Uncontrolled scaling | Task and connection caps | W09; T39–T42 | P1 |
| F73 | Container compromise | Non-root minimal images and scans | W09; T39–T42 | P1 |
| F74 | Secrets in IaC state | External secret provisioning | W09; T39–T42 | P1 |
| F75 | Migration failure | Controlled migration and restore plan | W09; T39–T42 | P1 |
| F76 | Broken deployment | Health checks and compatible rollback | W09; T39–T42 | P1 |
| F77 | Forgotten resources | Destroy checklist | W09; T39–T42 | P1 |
| F78 | Undetected worker failure | Queue and lease alarms | W09; T39–T42 | P1 |
| F79 | Manual onboarding | CLI template and setup guide | W07; T32,T33,T47 | P1 |
| F80 | Difficult rule authoring | Structured form and validation | W07; T32,T33,T47 | P1 |
| F81 | Unknown fixtures | Seeded identity/resource contract | W07; T32,T33,T47 | P1 |
| F82 | Unclear error | Reason codes and remediation | W07; T32,T33,T47 | P1 |
| F83 | Dashboard dependency | Standalone CLI and CI | W07; T32,T33,T47 | P1 |
| F84 | Failure not reproducible | Portable sanitized manifest | W07; T32,T33,T47 | P1 |
| F85 | Rules hard to maintain | Git and version registry | W07; T32,T33,T47 | P1 |
| F86 | Integration demands target changes | Minimal reviewed context adapter | W07; T32,T33,T47 | P1 |
| F87 | Result overload | Guarantee coverage per release | W07; T32,T33,T47 | P1 |
| F88 | Low trust | Transparent observations and limitations | W07; T32,T33,T47 | P1 |
| F89 | Existing product overlap | Benchmark competing workflows | W10; T47 | P1 |
| F90 | One-time testing demand | Release integration validation | W10; T47 | P1 |
| F91 | BOLA insufficient value | Reusable contract engine; validate extensions | W10; T47 | P1 |
| F92 | Customer credential concerns | Future customer-controlled runner | W10; T47 | P1 |
| F93 | Unsustainable cost | Measure cost per verified release | W10; T47 | P1 |
| F94 | Complex startup onboarding | Template and CLI usability tests | W10; T47 | P1 |
| F95 | Unproven security claims | Scope every assertion | W10; T47 | P1 |
| F96 | No recurring usage | Pilot usage interviews and metrics | W10; T47 | P1 |
| F97 | Competitor feature parity | Focus on measurable workflow advantage | W10; T47 | P1 |
| F98 | AI distracts from core | Defer AI until validated need | W10; T47 | P1 |

## 17. Implementation backlog and dependencies

The team should execute vertical slices, not build all infrastructure before testing the engine. Assign Developer A (core/security/backend) and Developer B (fixture/CLI/UI/CI), with cross-review of P0 changes. Estimates are planning ranges for two experienced students, not commitments. If skills or hackathon timing differ, reduce scope to the fixed-fixture CLI/CI demo, never remove security predicates.

| WP | Engineering deliverable | Owner | Depends | Exit gate | Difficulty |
|---|---|---|---|---|---|
| W01 | Freeze contracts, repository, pinned toolchain, fixture oracle, threat model | Both | None | Manual secure/vulnerable fixture + approved design | High |
| W02 | Core schema, compiler, five-probe plan, pure evaluator, reason codes | A | W01 | T01–T13; property tests | Very high |
| W03 | Centralized safe transport, bounded inspection, cancellation and policy | A | W01,W02 | T14–T18,T23 | Very high |
| W04 | Credential adapter, identity context, Cognito/CI/runner auth, project permissions | A/B | W01 | T05,T06,T19–T23,T31 | Very high |
| W05 | SQL migrations, configuration versions, queue, slots, leases, atomic finalization | A | W02 | T24–T30,T45 | High |
| W06 | Canonical evidence, release binding, export, guarantee query | A/B | W02,W05 | T36,T37,T43; pilot T44 | High |
| W07 | CLI, React dashboard, OpenAPI and onboarding | B | W02,W05,W06 (CLI starts earlier) | T32,T33 | Medium |
| W08 | Build/deploy/verification pipeline, protected promotion | B | W06,W07 | T34–T38 | High |
| W09 | AWS IaC, isolated runner, fixed target, auth, logs, backup, teardown | A/B | W03–W08 | T39–T42 | Very high |
| W10 | Competitor baseline, usability and cost validation | B | W01; repeat after W07 | T47; founder decision | High |
| W11 | Pilot signing, external target egress review, independent security review | Both | W09,W10 | T44,T48; pilot approval | Very high |

### 17.1 Task-level execution checklist

- [ ] W01.1 Create repository, ownership and ADRs; define acceptance and issue templates.
- [ ] W01.2 Implement seeded A/B fixture and isolated fixed/vulnerable modes.
- [ ] W01.3 Implement trusted identity/revision metadata and manual baseline.
- [ ] W02.1 Create strict domain types, JSON Schema and golden rule examples.
- [ ] W02.2 Implement canonical rule hash and server-derived execution plan.
- [ ] W02.3 Implement pure evaluator, reason codes, exhaustive table and property tests.
- [ ] W02.4 Implement direct local CLI fixture flow and five-probe orchestration.
- [ ] W03.1 Centralize target approval and URL/path policy.
- [ ] W03.2 Implement bounded transport, verified TLS and connection coupling.
- [ ] W03.3 Implement inspector limits, strict parser and synthetic marker detection.
- [ ] W03.4 Run controlled negative network and resource tests.
- [ ] W04.1 Define credential/context interfaces, local and Secrets Manager adapters.
- [ ] W04.2 Implement JWT validation, project roles, CI and runner principal separation.
- [ ] W04.3 Implement revocation checks, version snapshots and redaction canaries.
- [ ] W05.1 Write complete migrations, composite constraints, seeds and DB role grants.
- [ ] W05.2 Implement transactional create/idempotency and global/target slots.
- [ ] W05.3 Implement claim, heartbeat, fencing, recovery and atomic terminal persistence.
- [ ] W05.4 Run concurrency and crash/DB outage tests.
- [ ] W06.1 Canonicalize evidence, golden vectors, export and hash verification.
- [ ] W06.2 Implement trusted deployment registry, release freshness and coverage policy.
- [ ] W07.1 Freeze OpenAPI, implement public and internal endpoints.
- [ ] W07.2 Build React routes, authentication and accessible status UI.
- [ ] W07.3 Implement CLI hosted integration and sanitized export.
- [ ] W07.4 Write README and measure new-engineer onboarding.
- [ ] W08.1 Build test, supply chain and immutable artifact workflows.
- [ ] W08.2 Configure protected CI gate and promotion simulation.
- [ ] W09.1 Price AWS design; spike private TLS/DNS and network isolation.
- [ ] W09.2 Provision IaC, RDS, ECS, Cognito, Amplify and scoped secrets.
- [ ] W09.3 Complete cloud acceptance, backup restore and teardown rehearsal.
- [ ] W10.1 Benchmark competing workflows; interview prospective users.
- [ ] W10.2 Measure execution cost, repeat usage and willingness to pay.
- [ ] W11.1 Implement KMS signing and independent evidence verification.
- [ ] W11.2 Review external target approval, egress and incident readiness before pilot.

### 17.2 Delivery sequence and critical path

| Milestone | Indicative effort | Demonstrable output |
|---|---|---|
| M0: foundation | 2–3 working days | Fixture, rule contract, manual baseline |
| M1: local engine | 5–8 days | CLI and four outcomes, security tests |
| M2: durable platform | 5–8 days | DB queue, API, evidence, role checks |
| M3: product experience | 4–6 days, partly parallel | UI, registry, CI gate |
| M4: AWS demo | 4–7 days | Controlled hosted end-to-end, teardown |
| M5: pilot | Separate planning after demo | Signed evidence, reviewed network and operator controls |

Critical path W01 → W02/W03 → W05 → W06 → W08 → W09. W04 is a mandatory prerequisite to hosted use. W07 and W10 can progress in parallel. Total calendar duration depends on team experience, dependencies and review results; do not treat milestone effort as guaranteed schedule.

### 17.3 Definition of done

Each issue records requirement ID, design decision, test case, owner, implementation PR, review, and observed result. Code formatted, linted, tested; no secrets or unsupported claims; schema/docs updated; migration/rollback impact reviewed; security-sensitive change reviewed by both developers. Block merge if required checks fail. P0 defect blocks any demonstration of trusted verification. Pilot cannot inherit demo exemptions without explicit review.

## 18. Founder validation, roadmap and launch gates

### 18.1 Hackathon narrative

Demonstrate fixed fixture PASS, deliberately vulnerable fixture FAIL and invalid identity INCONCLUSIVE. Show a real CI job blocking simulated promotion, then fix/redeploy exact artifact and rerun. Show five probe observations, versioned rule, reason and portable evidence. Demonstrate AWS deployment with actual resource/health evidence, not an architecture slide alone. Label synthetic data and limitations. Record a short demo video; no claim that a production application is secure.

### 18.2 Customer discovery and decision

Interview 5–10 engineering leads or developers at B2B SaaS teams as an initial target, not a statistically representative study. Ask about past authorization regressions, staging setup, current tests, release policy, credential restrictions and procurement. Avoid leading questions. Offer a controlled synthetic pilot only after technical gates. Compare identical fixture scenarios in VerifyStack, a custom test/Postman and StackHawk where access permits. Measure time to first valid rule, invalid-token behavior, release binding, evidence clarity, operating cost and maintenance burden. If no clear advantage or recurring demand, narrow or pivot before expanding engineering investment.

Initial commercialization hypothesis: open/local CLI may reduce adoption friction; paid hosted management, guarantee history, controlled execution and evidence retention may provide recurring value. Do not commit pricing before customer discovery and measured unit economics. Track active projects, verified releases per project, setup completion, repeat usage, support time and gross margin assumptions. Avoid claiming addressable market or future market share without research.

### 18.3 Go/no-go criteria

| Gate | Required evidence | Decision |
|---|---|---|
| Local engine | Core tests, no false PASS in defined suite, fixture repeat results | Proceed to platform |
| AWS demo | Hosted auth, fixed target, no forbidden probe destinations, durable CI gate, cost approval | Demo only |
| Controlled pilot | Independent review, isolated runner, approved target network, rotation/revocation, restore, required signatures | Allow limited pilot |
| Commercial release | Validated recurring demand, support/incident readiness, contractual privacy and retention, measured cost | Separate product review |

### 18.4 Evolution without speculative infrastructure

V2 MVP: one GET tenant isolation rule, CLI, dashboard, CI, fixed AWS fixture. Next: pilot signing and supported customer staging targets. Later: customer-managed runners, more identity providers, RBAC and stateful invariant verification with separate safety contracts, scalable scheduling if measured demand, optional AI-assisted rule drafting. AI never selects arbitrary destinations, handles raw secrets or decides verdict; human approval and strict schema required. Vector search only if a validated semantic retrieval requirement appears. Do not add Kubernetes, SQS or Bedrock for architectural fashion. Future 2028 positioning remains a hypothesis, not a forecast.

## 19. Architecture decisions, open decisions and references

### 19.1 ADR summary

| ADR | Decision | Consequence / rejected alternative |
|---|---|---|
| ADR-01 | Rust reusable core | Strong typed contracts; learning cost; no language rewrite without evidence |
| ADR-02 | PostgreSQL queue/evidence | Atomic state and relational integrity; defer SQS/Redis/vector DB |
| ADR-03 | Five-probe PASS path | Stronger context checks; more latency; not formal proof |
| ADR-04 | Separate hosted runner | Smaller privilege boundary; extra task and internal auth complexity |
| ADR-05 | Fixed synthetic AWS demo target | Limits onboarding; avoids arbitrary external destinations |
| ADR-06 | Deterministic verdict, no AI | Reproducible; manual rule authoring initially |
| ADR-07 | Canonical evidence then pilot signatures | No false tamper-proof claim; KMS cost and key trust later |
| ADR-08 | Immutable artifact release binding | Requires trusted deployment controller; no caller SHA alone |
| ADR-09 | React JavaScript SPA | Familiar stack, low complexity; no TypeScript/SSR requirement |
| ADR-10 | Single-organization pilot | Reduces cross-customer risk; multi-org SaaS requires separate review |

### 19.2 Open decisions to resolve before implementation or deployment

| Decision | Owner | Deadline / blocker |
|---|---|---|
| Exact hackathon deadline, AWS credits and allowed services | Founder | Before scheduling W09 |
| Toolchain/dependency versions and RDS supported major | Both | W01 compatibility spike |
| AWS region and monthly spend ceiling | Founder | Before provisioning |
| Private fixture TLS/DNS vs fixed public HTTPS fallback | Backend | W09 network spike; no hosted jobs until verified |
| Trusted deployment record implementation and fixture context oracle | Both | W01/W06 |
| Exact target authorization documentation and revocation procedure | Founder/security reviewer | Before pilot |
| Header-size enforcement and DNS-connect policy support in chosen HTTP stack | Backend | W03 transport spike; fail closed if unmet |
| License for CLI/core and commercial terms | Founders | Before public repository/release |
| Independent security reviewer and pilot data-processing terms | Founders | Before W11 approval |

### 19.3 Source references

Official references support external technical capabilities, not validation of this design. Selected AWS, OWASP, PostgreSQL and GitHub sources were checked during preparation; the remaining links are implementation references to verify during version pinning. Pricing and service availability must be rechecked in the chosen region.

- [R1] OWASP BOLA: https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/
- [R2] OWASP SSRF prevention: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- [R3] ECS Secrets Manager environment injection: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/secrets-envvar-secrets-manager.html
- [R4] PostgreSQL SELECT locking: https://www.postgresql.org/docs/current/sql-select.html
- [R5] Cognito JWT verification: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html
- [R6] JSON Canonicalization Scheme: https://www.rfc-editor.org/rfc/rfc8785
- [R7] AWS KMS Sign: https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html ; Verify: https://docs.aws.amazon.com/kms/latest/APIReference/API_Verify.html
- [R8] Fargate networking: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-task-networking.html
- [R9] ECS IAM roles: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security-iam-roles.html
- [R10] AWS Pricing Calculator: https://calculator.aws/
- [R11] GitHub AWS OIDC: https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws
- [R12] PostgreSQL constraints: https://www.postgresql.org/docs/current/ddl-constraints.html
- [R13] RDS access: https://docs.aws.amazon.com/AmazonRDS/latest/gettingstartedguide/security-public-private.html
- [R14] Cognito PKCE: https://docs.aws.amazon.com/cognito/latest/developerguide/using-pkce-in-authorization-code.html
- [R15] Axum: https://docs.rs/axum/latest/axum/
- [R16] Reqwest: https://docs.rs/reqwest/latest/reqwest/
- [R17] SQLx: https://docs.rs/sqlx/latest/sqlx/
- [R18] Vite: https://vite.dev/guide/
- [R19] OpenAPI: https://spec.openapis.org/oas/latest.html
- [R20] StackHawk business logic testing: https://docs.stackhawk.com/hawkscan/business-logic-testing/
- [R21] OpenTofu: https://opentofu.org/docs/
- [R22] PostgreSQL row security: https://www.postgresql.org/docs/current/ddl-rowsecurity.html
- [R23] ECS network security: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security-network.html
- [R24] AWS Amplify hosting: https://docs.aws.amazon.com/amplify/hosting/

---

**Approval record:** Product owner: pending | Backend/security owner: pending | Frontend/CI owner: pending | Independent pilot reviewer: pending.

**Final status:** This document defines proposed engineering contracts, not completed source code. SQL is a reference pattern rather than a complete executable migration; API examples and workflows are specifications, not generated implementation. No test, cloud deployment, cost quote or commercial validation is claimed. Resolve the open decisions, implement in dependency order, and require recorded acceptance evidence before moving from local MVP to hosted pilot.

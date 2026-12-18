# VerifyStack W05 End-to-End Architecture & Database Data Flows

> **Scope:** Authoritative W05 persistence, RLS context installation, two-tier slot scheduling, lease fencing, atomic result persistence, failure handling, and database isolation flows.

---

## 1. End-to-End VerifyStack Control Plane & Persistence Architecture

```mermaid
flowchart LR
    H["Human Principal (Cognito JWT)"] -->|Public HTTPS| PUB["vs-api Public Router :8080"]
    CI["CI Principal (vs_ci_...)"] -->|Public HTTPS| PUB
    PUB --> AUTH["W04 AuthN + Authorizer"]
    AUTH --> SVC["Run & Project Service"]
    SVC --> TX["PgTxContext (set_config is_local=true)"]
    TX -->|SQLx PgPool (verify-full TLS)| PG[(PostgreSQL / verifystack schema)]
    PG -->|FORCE RLS + Composite FKs + Triggers| PG

    RUN["vs-runner (Zero DB Access)"] -->|Internal Bind :8082 (vs_run_...)| INT["vs-api Internal Router :8082"]
    INT --> AUTH
    RUN -->|W03 Centralized HTTP Client| TGT["Approved Local Synthetic Fixture"]
```

## 2. Database Role Separation & Privileges

```mermaid
flowchart TD
    ADM["Bootstrap Admin (postgres / rds_superuser)"] -->|001/002 Bootstrap Only| SCH[(Schema verifystack)]
    MIG["vs_migrator (INHERIT vs_schema_owner)"] -->|SET LOCAL ROLE vs_schema_owner| DDL["Migrations 0001..0008"]
    OWN["vs_schema_owner (NOLOGIN)"] -->|Owns Tables, Functions, Triggers| SCH
    API["vs_api_runtime (NOBYPASSRLS, NOINHERIT)"] -->|SELECT/INSERT/UPDATE + FORCE RLS| DATA["Operational Tables"]
    SCHD["vs_scheduler (NOBYPASSRLS)"] -->|Sweeper ERROR Transitions + Slot Release| EXP["Expired QUEUED / RUNNING Runs"]
    RET["vs_retention (allow_retention=on)"] -->|DELETE >= 90d / 180d| HIST["Immutable History Tables"]
    RO["vs_readonly (NOBYPASSRLS)"] -->|SELECT Only| READ["Reporting Queries"]
```

## 3. PostgreSQL Environment Portability (Local / Supabase / RDS)

```mermaid
flowchart LR
    CFG["DbConfig::from_lookup (DB_PROFILE)"] -->|local| LOC["Local PostgreSQL (127.0.0.1 / Docker / Ephemeral)"]
    CFG -->|supabase + verify-full CA| SUP["Supabase PostgreSQL (Direct 5432 or Session Pooler 5432)"]
    CFG -->|rds + verify-full CA| RDS["Amazon RDS PostgreSQL (Private VPC - W09)"]
    LOC & SUP & RDS -->|Single Repository Layer| SQLX["sqlx::PgPool (vs-api only)"]
```

## 4. Authenticated Principal Resolution (`auth_lookup` TxScope)

```mermaid
sequenceDiagram
    participant C as Client / CI / Runner
    participant API as vs-api Extractor
    participant CTX as PgTxContext (auth_lookup)
    participant PG as PostgreSQL (FORCE RLS)

    C->>API: Request + Authorization / Internal Secret
    API->>CTX: BEGIN + set_config(tx_scope='auth_lookup', lookup_key, true)
    CTX->>PG: SELECT revoked_tokens / users / ci_tokens / runner_principals
    Note over PG: RLS limits visibility strictly to single lookup key
    PG-->>CTX: RecordStatus + Digest / User ID
    CTX->>API: COMMIT (tx-local config cleared automatically)
    API->>API: Constant-time digest or JWT signature check -> Principal
```

## 5. Transaction-Local RLS Context Lifecycle (Zero Pool Leakage)

```mermaid
sequenceDiagram
    participant Pool as sqlx::PgPool
    participant TxA as Request A Tx (Project A)
    participant TxB as Request B Tx (No Context)

    Pool->>TxA: Checkout Connection #1 -> BEGIN
    TxA->>TxA: set_config('verifystack.tx_scope','tenant_op',true)<br/>set_config('verifystack.project_id',ProjA,true)
    TxA->>TxA: Query runs/results -> Sees Project A Only
    TxA->>Pool: COMMIT (is_local=true settings wiped automatically)
    Pool->>TxB: Reuse Same Connection #1 -> BEGIN (no set_config)
    TxB->>TxB: SELECT * FROM verifystack.runs -> 0 Rows (Fail-Closed!)
```

## 6. Idempotent Run Creation (`POST /v1/projects/{p}/runs`)

```mermaid
sequenceDiagram
    participant U as Human Admin/Dev or CI
    participant API as vs-api (PgQueueService)
    participant PG as PostgreSQL

    U->>API: POST /runs (rule_version_id, target_version_id, actors, deployment, idempotency_key)
    API->>PG: BEGIN + set_config(tx_scope='tenant_op', principal/org/project)
    API->>PG: Re-verify active project/org/user/CI status & revoked_tokens
    API->>PG: Verify approved rule_version, unexpired target_approval, distinct actors, deployment
    API->>PG: Count active QUEUED runs (reject 429 if >= 50)
    API->>API: Compute canonical request_hash & plan_hash
    API->>PG: INSERT INTO runs ... ON CONFLICT (project_id, idempotency_key) DO NOTHING
    alt Existing idempotency_key with SAME request_hash
        PG-->>API: Return existing RunSummary (200/201)
    else Existing idempotency_key with DIFFERENT request_hash
        API-->>U: 409 CONFLICT (IDEMPOTENCY_CONFLICT)
    else Inserted QUEUED
        API->>PG: INSERT audit_events -> COMMIT
        API-->>U: 201 CREATED (RunSummary, state=QUEUED)
    end
```

## 7. Deadlock-Free Job Claim & Two-Tier Slot Locking (`claim_next_job`)

```mermaid
flowchart TD
    S0["POST /internal/v1/jobs/claim (RunnerOnly)"] --> S1["1. BEGIN + set_config(worker_claim, runner_id)"]
    S1 --> S2["2. Verify runner active + unexpired runner_assignments"]
    S2 --> S3["3. SELECT slot_id FROM execution_slots WHERE assigned_run_id IS NULL ORDER BY slot_id FOR UPDATE SKIP LOCKED LIMIT 1"]
    S3 -->|None Free| EMPTY["ROLLBACK -> 204 No Job"]
    S3 -->|Slot Acquired| S4["4. SELECT oldest QUEUED run WHERE queue_expires_at > now() AND runner assigned AND target not in active_target_slots FOR UPDATE OF r SKIP LOCKED LIMIT 1"]
    S4 -->|None Eligible| EMPTY
    S4 -->|Run Locked| S5["5. INSERT INTO active_target_slots (concurrency_target_key, run_id) ON CONFLICT DO NOTHING"]
    S5 -->|0 Rows (Race)| EMPTY
    S5 -->|Target Locked| S6["6. UPDATE runs SET state='RUNNING', attempt_id=uuid_v4(), lease=now+15s, deadline=now+45s"]
    S6 --> S7["7. UPDATE execution_slots SET assigned_run_id = run_id + INSERT audit_events + COMMIT"]
    S7 --> OK["Return ClaimedJob (before ANY probe network I/O!)"]
```

## 8. Cross-Project Same-Target Mutual Exclusion

```mermaid
flowchart LR
    P1["Project A Target v1 (origin=http://127.0.0.1:8081)"] --> K["concurrency_target_key = 'local:http://127.0.0.1:8081'"]
    P2["Project B Target v2 (origin=http://127.0.0.1:8081)"] --> K
    K --> ATS["active_target_slots (PRIMARY KEY concurrency_target_key)"]
    ATS -->|Max 1 Active Globally| R["Blocks Concurrent Project B Claim While Project A Runs"]
```

## 9. Runner Execution Boundary (DB-Free Worker)

```mermaid
sequenceDiagram
    participant R as vs-runner (No DB / No SQLx)
    participant API as vs-api Internal Listener :8082
    participant T as Target Synthetic Fixture

    R->>API: POST /internal/v1/jobs/claim
    API-->>R: Run ID + Attempt ID (Fencing Token) + Target Policy + Actor Secret Refs + Deadline (45s)
    Note over R: Resolve Actor A & B secrets locally (W04 Provider)
    R->>T: Execute W03 5-Probe Sequence (P1..P5) under single deadline
    opt Mid-run Lease Renewal
        R->>API: POST /internal/v1/jobs/{run_id}/heartbeat (worker_id, attempt_id)
        API-->>R: Updated lease_expires_at (LEAST(now+15s, deadline_at))
    end
    R->>API: POST /internal/v1/jobs/{run_id}/complete (observations[1..5], NO PASS/FAIL trust)
```

## 10. Heartbeat Fencing & Deadline Bounding

```mermaid
flowchart TD
    HB["POST /internal/v1/jobs/{run}/heartbeat"] --> CHK{"Check active runner + state='RUNNING' + worker_id match + attempt_id match"}
    CHK -->|Mismatch / Not RUNNING| FENCE["409 CONFLICT (FENCED_OR_NOT_RUNNING)"]
    CHK -->|Valid| EXP{"now() < lease_expires_at AND now() < deadline_at?"}
    EXP -->|Expired| EXPERR["409 CONFLICT (LEASE_OR_DEADLINE_EXPIRED)"]
    EXP -->|Valid| UPD["UPDATE runs SET lease_expires_at = LEAST(now() + 15s, deadline_at)"]
```

## 11. Atomic Result Persistence & Authoritative Verdict Evaluation (`complete_job`)

```mermaid
flowchart TD
    REQ["POST /internal/v1/jobs/{run}/complete"] --> TX["BEGIN + set_config(worker_claim, runner_id, org, project)"]
    TX --> LOCK["SELECT run FOR UPDATE (verify state='RUNNING', worker_id, attempt_id, unexpired lease/deadline)"]
    LOCK -->|Already completed with same attempt_id & hash| IDEM["Idempotent 200 OK (Return existing RunResultSummary)"]
    LOCK -->|Stale attempt / different payload| REJ["409 CONFLICT (Reject cleanly)"]
    LOCK -->|Valid RUNNING attempt| AUTHZ["Re-check runner assignment, target_approval, rule_version_approval & validate exact 5 observations vs ExecutionPlan"]
    AUTHZ --> EVAL["Recompute verdict strictly via vs_core::evaluate(&plan, &obs)"]
    EVAL --> HASH["Compute canonical evidence SHA-256 via vs_evidence::canonical_sha256_hex"]
    HASH --> WRITE["INSERT 5 probe_observations -> INSERT run_results -> UPDATE runs (terminal) -> FREE execution_slots & active_target_slots -> INSERT audit_events"]
    WRITE --> COMMIT["COMMIT Atomically (Partial write rolls back cleanly on any failure)"]
```

## 12. Sweeper Recovery for Stale Leases & Expired Queues

```mermaid
sequenceDiagram
    participant S as Sweeper Job (vs_scheduler / tx_scope='sweeper')
    participant PG as PostgreSQL

    S->>PG: BEGIN + set_config('verifystack.tx_scope','sweeper',true)
    S->>PG: SELECT expired QUEUED (queue_expires_at <= now()) FOR UPDATE SKIP LOCKED
    S->>PG: UPDATE runs -> state='ERROR', terminal_reason='QUEUE_EXPIRED' + INSERT ERROR run_results + audit_events
    S->>PG: SELECT stale RUNNING (lease_expires_at <= now() OR deadline_at <= now()) FOR UPDATE SKIP LOCKED
    S->>PG: UPDATE runs -> state='ERROR', terminal_reason='LEASE_OR_DEADLINE_EXPIRED' + INSERT ERROR run_results
    S->>PG: Release execution_slots (assigned_run_id = NULL) & DELETE active_target_slots
    S->>PG: COMMIT
```

## 13. Run State Transition Guard (`trg_runs_state_machine`)

```mermaid
stateDiagram-v2
    [*] --> QUEUED: Create Run (idempotency_key)
    QUEUED --> RUNNING: claim_next_job (sets worker_id, attempt_id, lease, deadline)
    QUEUED --> ERROR: queue_expires_at <= now() (Sweeper)
    RUNNING --> RUNNING: heartbeat (lease_expires_at only; worker/attempt/deadline immutable)
    RUNNING --> PASS: complete_job + vs_core::evaluate() == PASS (releases slots)
    RUNNING --> FAIL: complete_job + vs_core::evaluate() == FAIL (releases slots)
    RUNNING --> INCONCLUSIVE: complete_job + vs_core::evaluate() == INCONCLUSIVE (releases slots)
    RUNNING --> ERROR: complete_job == ERROR OR lease/deadline expired (releases slots)
```

## 14. Fail-Closed Readiness & Partial Database Outage Handling

```mermaid
flowchart LR
    H["GET /healthz"] --> ALIVE["200 OK (Process Liveness Only)"]
    R["GET /readyz"] --> MODE{"DB Pool Configured?"}
    MODE -->|InMemoryLocalTest| READY["200 OK"]
    MODE -->|PgPool Present| PING["SELECT 1 (acquire <= DB_ACQUIRE_TIMEOUT_SECONDS)"]
    PING -->|Ok| READY
    PING -->|Err / Timeout| UNREADY["503 SERVICE_UNAVAILABLE (Sanitized Error, Zero Credentials)"]
```

## 15. Secret & Response Containment Across DB & API Boundaries

```mermaid
flowchart TD
    SEC["Raw Tokens / Target Bodies / Auth Headers"] -->|W04/W05 Secret Guards| BLOCKED["NEVER Stored in PostgreSQL or Logs"]
    CI["CI / Runner Tokens"] -->|SHA-256 Digest| DB1["ci_tokens.token_digest / runner_principals.secret_digest (32B BYTEA)"]
    ACT["Actor Credentials"] -->|Opaque Ref Only| DB2["actor_versions.secret_ref (Checked Against Bearer/Token Prefix Regex)"]
    OBS["Target Probe Results"] -->|Boolean/Code/Status Metadata Only| DB3["probe_observations & run_results (CHECK <= 8KiB/64KiB + Canary Regex)"]
```

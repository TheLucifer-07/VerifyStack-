# `vs-runner` — VerifyStack Execution Plane & Credential Providers (W04)

`vs-runner` (`apps/runner`) implements scoped target-actor credential acquisition, rotation/revocation detection, and bound verification execution through `vs-transport` and `vs-core` while remaining strictly isolated from PostgreSQL/SQLx.

## Security Boundaries & Responsibilities

1. **Strict Credential Referencing (`src/credentials.rs`):**
   - Untrusted rules, HTTP request bodies, and CLI arguments cannot specify arbitrary environment variable names or AWS Secrets Manager ARNs.
   - `CredentialReference::LocalSynthetic(ApprovedLocalEnvSlot)` uses a closed enum (`TenantACredential`, `TenantBCredential`).
   - `CredentialReference::AwsSecretsManager` enforces strict `arn:aws:secretsmanager:<region>:<12-digit-account>:secret:<name>` validation, expected account/region binding, and non-wildcard project naming.
   - `ActorCredentialSnapshot` omits `Serialize`, hides secret bytes behind `SecretValue` (`ZeroizeOnDrop` with `[REDACTED]` `Debug`/`Display`), and pairs owner + challenger credentials via `RunCredentialBundle` (enforcing distinct actors, distinct expected subjects, distinct expected tenants, matching org/project/target/origin/assignment, and remaining expiry budget).
2. **Local & AWS Secrets Manager Providers (`src/local_provider.rs`, `src/aws_sm_provider.rs`, `src/mock_provider.rs`):**
   - `LocalSyntheticCredentialProvider` executes **only** under `ExecutionProfile::Local` / `APP_ENV=local` and fails closed under hosted profiles.
   - `AwsSecretsManagerCredentialProvider` resolves secrets via `aws-sdk-secretsmanager` + `aws-config` (without `sso` or `credentials-process` features), enforces a `5 s` timeout, cooperative cancellation, `16,384`-byte maximum payload size, duplicate-key/depth-bounded JSON parsing (`vs_core::parse_strict_json_value`), explicit `version_id` matching / `AWSCURRENT` staging check (forbidding `AWSPREVIOUS` fallback), and `revalidate_snapshot` rotation detection.
3. **Bound Verification Execution (`src/execution.rs`):**
   - `execute_scoped_verification` checks runner assignment/target/org/project context, acquires pre-run credential snapshots, validates `RunCredentialBundle`, binds `ExpectedIdentityPair` into `ProbeTransport::execute_verified_run_bound` (`crates/transport/src/client.rs`), and revalidates credential snapshots **before** accepting `PASS` — retaining any observed `P3` violation if mid-run rotation forces `INCONCLUSIVE`.

## Non-Claims & Pending Phases

- AWS IAM least-privilege policies and VPC private-link / NAT egress isolation are validated during **W09** (`deploy/iam`, OpenTofu) and **W11**; W04 validates AWS SDK deserialization, versioning, error redaction, and boundary checks against controlled in-memory mocks (`MockSecretsManagerBackend`).
- `SecretValue` uses `zeroize::ZeroizeOnDrop` on wrapper buffers; as documented in `src/error.rs`, OS allocator copies or HTTP stack buffers outside Rust `ZeroizeOnDrop` wrappers cannot be guaranteed erased by Rust alone.
- `vs-runner` never accesses PostgreSQL/SQLx directly and never chooses the authoritative final `PASS`/`FAIL` verdict independently of `vs_core::evaluate`.

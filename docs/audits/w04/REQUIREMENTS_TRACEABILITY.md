# VerifyStack W04 Requirements Traceability Matrix

- **Scope:** `W04.1`–`W04.3`, `FR-02`, `FR-09`, `NFR-01`, `NFR-03`, `F25`–`F34`, `T05`–`T06`, `T19`–`T23`, `T31`, `T46` (plus W02/W03 regression guarantees)
- **Authoritative Reference:** [VerifyStack_SDE_v2.0.md](file:///c:/Users/user/Desktop/Verify-Stack/VerifyStack-/docs/VerifyStack_SDE_v2.0.md) (unmodified)

---

## 1. Work Package Decomposition (`W04.1`–`W04.3`)

| Subtask | Implementation Artifacts | Verification Evidence | Status |
|---|---|---|---|
| `W04.1` Credential provider interfaces, local & AWS Secrets Manager adapters, snapshot & rotation binding | `apps/runner/src/{credentials.rs, local_provider.rs, aws_sm_provider.rs, mock_provider.rs, execution.rs, error.rs}`, `crates/transport/src/client.rs` (`ExpectedIdentityPair`, `execute_verified_run_bound`) | `credential_providers.rs` (22 cases), `scoped_execution_and_reliability.rs`, `coverage_and_security_edges.rs`, `property_and_fuzz.rs`, `validate_aws_sm_arn` mutation check | Complete (live AWS IAM verified in `W09`) |
| `W04.2` Cognito JWT/JWKS verifier, bounded cache, CI/runner auth & project RBAC + Axum integration | `apps/api/src/{principal.rs, cognito.rs, ci_auth.rs, runner_auth.rs, rbac.rs, axum_app.rs, config.rs, error.rs}` | `cognito_and_jwks.rs` (22 cases), `rbac_ci_runner_axum.rs` (60-cell matrix + Axum router isolation), `coverage_and_security_edges.rs`, `property_and_fuzz.rs`, live `vs-api.exe` startup checks | Complete (`W05` PostgreSQL repo swap pending `AuthPersistenceMode::PersistentDatabaseBacked`) |
| `W04.3` Revocation checks, snapshot pinning, canary redaction & fail-closed hosted gate | `Authorizer`, `CognitoJwtVerifier` cache cooldown (`128`-entry cap), `CiTokenAuthenticator` rate limiter, `revalidate_snapshot`, `SecretValue` / `OpaqueApiSecret` / `ApiError::into_response` | Zero canary assertions across `vs-api` & `vs-runner` suites, live `verifystack.exe` `30x+30x` (`leaks=0`), `git grep` secret scan (`0` matches) | Complete (durable revocation tables in `W05`) |

---

## 2. Functional, Nonfunctional & Failure Mapping (`FR-02`, `FR-09`, `F25`–`F34`)

| ID | Description | Implementation | Test / Validation Evidence | Status |
|---|---|---|---|---|
| `FR-02` | Cognito PKCE access-token & project-scoped RBAC; distinct CI/Runner auth | `cognito.rs`, `principal.rs`, `ci_auth.rs`, `runner_auth.rs`, `rbac.rs`, `axum_app.rs` | `cognito_and_jwks.rs`, `rbac_ci_runner_axum.rs`, `coverage_and_security_edges.rs` | Satisfied (in-memory repo for W04; PostgreSQL in `W05`) |
| `FR-09` | Scoped credential providers (local + AWS Secrets Manager), rotation/revocation invalidation | `credentials.rs`, `local_provider.rs`, `aws_sm_provider.rs`, `execution.rs` | `credential_providers.rs`, `scoped_execution_and_reliability.rs` | Satisfied (mock SM backend in W04; live IAM in `W09`) |
| `NFR-01` | Zero false `PASS` on invalid/rotated/mismatched identity context | `RunCredentialBundle::build_validated_transport_credentials`, `execute_scoped_verification`, `vs_core::evaluate` | `scoped_execution_and_reliability.rs`, `property_and_fuzz.rs` (`30,000` Proptests in `vs-runner`) | Satisfied |
| `NFR-03` | Zero credential/JWT/canary leakage in logs, errors, `Debug`, API JSON, or repo | `SecretValue`, `OpaqueApiSecret`, `IssuedCiToken`, `IssuedRunnerToken`, `ApiError::into_response` | All W04 integration canary tests, live CLI (`leaks=0`), `git grep` | Satisfied |
| `F25`–`F27` | Unverified/expired/`id`-token JWT, forged `kid`/`jku`/`x5u`/`jwk`, JWKS rotation outage | `CognitoJwtVerifier`, `parse_and_validate_jwks`, singleflight + `128`-cap unknown-`kid` cooldown | `cognito_and_jwks.rs`, `coverage_and_security_edges.rs`, `property_and_fuzz.rs` | Satisfied |
| `F28` | Privilege confusion across Human / CI / Runner / Target Actor | `AuthenticatedPrincipal`, `human_role_allows`, `CiTokenAuthenticator`, `RunnerAuthenticator`, `SYNTHETIC_TARGET_TOKEN_PREFIX` rejection | `rbac_ci_runner_axum.rs`, `coverage_and_security_edges.rs`, `property_and_fuzz.rs` | Satisfied |
| `F29`–`F33` | Local creds in hosted, arbitrary secret ARN/env selection, plaintext CI/runner tokens, mid-run secret rotation | `ApprovedLocalEnvSlot`, `validate_aws_sm_arn`, `ApiStartupConfig::validate`, SHA-256 `ct_eq` digests, `revalidate_snapshot` | `credential_providers.rs`, `scoped_execution_and_reliability.rs`, live `vs-api.exe` (`exit=13`) | Satisfied (W05 persists digests/revocation) |
| `F34` | Unauth/forbidden error oracle & target enumeration | `AuthorizationError::ResourceNotFoundOrForbidden` (`404`), sanitized `ApiError::into_response` | `rbac_ci_runner_axum.rs`, `cognito_and_jwks.rs` | Satisfied |

---

## 3. Acceptance Tests (`T05`–`T06`, `T19`–`T23`, `T31`, `T46` + W02/W03 Regressions)

| Test ID | Expected Behavior | W04 Verification Evidence | Outcome |
|---|---|---|---|
| `T05` | Inactive/untrusted/revoked challenger or actor credential -> `INCONCLUSIVE` | `scoped_execution_and_reliability.rs`, live CLI `inactive_challenger` (`exit=11`) | **Validated** |
| `T06` | Identical tenant/subject on distinct bearer tokens -> `INCONCLUSIVE` | `RunCredentialBundle::build_validated_transport_credentials`, `scoped_execution_and_reliability.rs`, live CLI `same_tenant` (`exit=11`) | **Validated** |
| `T19` | Expired, wrong `iss`/`client_id`/`token_use=id`, bad sig, `alg:none`, `jku`/`x5u` -> `401` | `cognito_and_jwks.rs` (22 cases), `property_and_fuzz.rs` (`30,000` cases), `coverage_and_security_edges.rs` | **Validated** |
| `T20` | Cross-org/cross-project lookup / resource mismatch -> `403` / `404` | `rbac_ci_runner_axum.rs` (60-cell matrix), `coverage_and_security_edges.rs` | **Validated** |
| `T21` | CI/runner cannot perform admin ops, mutate rules, or read unrelated secrets; target actor tokens -> `401` | `rbac_ci_runner_axum.rs`, `axum_app.rs` (`synthetic-local-*` -> `401`), `scoped_execution_and_reliability.rs` | **Validated** |
| `T22` | Revoked target/user/CI/runner/snapshot blocked (`401`/`403` or `INCONCLUSIVE`) | `cognito_and_jwks.rs`, `rbac_ci_runner_axum.rs`, `credential_providers.rs`, `coverage_and_security_edges.rs` | **Validated** *(in-memory repo; durable W05 pending)* |
| `T23` | `APP_ENV != local` rejects local auth bypass & `InMemoryTestOnly` persistence fail-closed | `cognito_and_jwks.rs`, `credential_providers.rs`, live `vs-api.exe` (`exit=13`) & `verifystack.exe` (`exit=13`) | **Validated** |
| `T31` | Zero credential/JWT canary strings in stdout, stderr, errors, `Debug`, API JSON, or tracked repo | `rbac_ci_runner_axum.rs`, `credential_providers.rs`, `cognito_and_jwks.rs`, live CLI (`leaks=0`), `git grep` (`0` hits) | **Validated** *(DB/exported bundle W05/W06 pending)* |
| `T46` | Mid-run credential rotation invalidates `PASS` (`INCONCLUSIVE`) while preserving observed `P3` violation | `scoped_execution_and_reliability.rs` (secure & vulnerable mid-run rotation cases), `credential_providers.rs` | **Validated** |
| `T01`–`T04`, `T07`–`T18` | W02 & W03 full workspace + live release CLI regressions | Workspace debug & release (`111/111`), live `verifystack.exe` (`30/30` `PASS`, `30/30` `FAIL`, negative exits `11/12/13`) | **Validated** |

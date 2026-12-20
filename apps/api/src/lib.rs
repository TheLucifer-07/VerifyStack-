//! VerifyStack W04 control plane API (`vs-api`).
//!
//! Owns platform authentication (Cognito JWT/JWKS, CI tokens, internal runner auth),
//! project-scoped RBAC authorization, and separated public/internal Axum integration.
//! Must NOT depend on `vs-transport` or execute HTTP probes against targets.

pub mod axum_app;
pub mod ci_auth;
pub mod cognito;
pub mod config;
pub mod db;
pub mod error;
pub mod pg_auth;
pub mod pg_router;
pub mod principal;
pub mod queue;
pub mod rbac;
pub mod runner_auth;
pub mod sweeper;
pub mod synthetic;
pub mod w06_w09_control;

pub use axum_app::{
    build_internal_router, build_public_router, ApiAppState, HumanOnly, HumanOrCi, RunnerOnly,
    SYNTHETIC_TARGET_TOKEN_PREFIX,
};
pub use ci_auth::{
    compute_ci_token_digest, generate_ci_token, rotate_ci_token, CiTokenAuthenticator,
    IssuedCiToken, CI_TOKEN_PREFIX,
};
pub use cognito::{
    parse_and_validate_jwks, CognitoAuthConfig, CognitoJwtVerifier, HttpsJwksSource, JwksBoxFuture,
    JwksSource, MAX_BEARER_TOKEN_BYTES, MAX_JWKS_BODY_BYTES, MAX_JWKS_KEYS,
};
pub use config::{ApiAppEnv, ApiStartupConfig, AuthPersistenceMode};
pub use db::{
    check_database_readiness, run_embedded_migrations, sanitize_sqlx_error, ApiFullStartupConfig,
    DbConfig, DbProfile, DbSslMode, SecretDbUrl, EMBEDDED_MIGRATIONS,
};
pub use error::{
    ApiError, AuthenticationError, AuthorizationError, DatabaseError, OpaqueApiSecret,
    StartupConfigError,
};
pub use pg_auth::{
    human_revocation_key, insert_audit_event, AuthorizedTenantContext, PgAuthorizationBackend,
    PgTxContext, PgTxScope,
};
pub use pg_router::{
    build_pg_internal_router, build_pg_public_router, CreateRunHttpRequest, CursorQuery,
    ListRunsQuery, LocalSessionIssuer, LocalSessionToken, PgApiState, PgHumanOnly, PgHumanOrCi,
    PgRunnerOnly,
};
pub use principal::{
    ApprovalContext, AttemptScope, AuthenticatedPrincipal, CiOperationScope, CiPrincipal,
    HumanPrincipal, OrganizationScope, Permission, ProjectScope, Role, RunnerId,
    RunnerOperationScope, RunnerPrincipal, TargetId,
};
pub use queue::{
    AuditEventItem, AuditListPage, ClaimedJob, CompleteJobRequest, CompleteJobResponse,
    CreateRunRequest, DashboardSummary, HeartbeatRequest, HeartbeatResponse, PgQueueService,
    ProjectListItem, ProjectListPage, RunDetail, RunListPage, RunResultSummary, RunSummary,
    DEFAULT_LEASE_SECONDS, DEFAULT_QUEUE_TIMEOUT_SECS, DEFAULT_RUN_TIMEOUT_SECONDS, MAX_PAGE_LIMIT,
    MAX_QUEUED_RUNS,
};
pub use rbac::{
    human_role_allows, AuthorizationRepository, Authorizer, CiTokenAuthRecord,
    InMemoryAuthRepository, OrgMembershipRecord, ProjectMembershipRecord, ProjectService,
    RecordStatus, ResourceOwnershipRecord, RunnerAuthRecord, SanitizedAuditEvent,
    TargetApprovalRecord, UserRecord,
};
pub use runner_auth::{
    compute_runner_token_digest, generate_runner_token, IssuedRunnerToken, RunnerAuthenticator,
    RUNNER_TOKEN_PREFIX,
};
pub use sweeper::{sweep_expired_runs, SweeperReport};

/// Architectural boundary marker for `vs-api`.
pub const CRATE_ROLE: &str = "control_plane_auth_rbac_and_api";

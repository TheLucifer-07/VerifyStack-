//! VerifyStack W04 control plane API (`vs-api`).
//!
//! Owns platform authentication (Cognito JWT/JWKS, CI tokens, internal runner auth),
//! project-scoped RBAC authorization, and separated public/internal Axum integration.
//! Must NOT depend on `vs-transport` or execute HTTP probes against targets.

pub mod axum_app;
pub mod ci_auth;
pub mod cognito;
pub mod config;
pub mod error;
pub mod principal;
pub mod rbac;
pub mod runner_auth;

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
pub use error::{
    ApiError, AuthenticationError, AuthorizationError, OpaqueApiSecret, StartupConfigError,
};
pub use principal::{
    ApprovalContext, AttemptScope, AuthenticatedPrincipal, CiOperationScope, CiPrincipal,
    HumanPrincipal, OrganizationScope, Permission, ProjectScope, Role, RunnerId,
    RunnerOperationScope, RunnerPrincipal, TargetId,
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

/// Architectural boundary marker for `vs-api`.
pub const CRATE_ROLE: &str = "control_plane_auth_rbac_and_api";

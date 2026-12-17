use std::sync::Arc;

use axum::extract::{FromRequestParts, Path as AxumPath, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::HeaderValue;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::ci_auth::{CiTokenAuthenticator, CI_TOKEN_PREFIX};
use crate::cognito::CognitoJwtVerifier;
use crate::error::{ApiError, AuthenticationError, AuthorizationError};
use crate::principal::{
    ApprovalContext, AttemptScope, AuthenticatedPrincipal, OrganizationScope, Permission,
    ProjectScope, TargetId,
};
use crate::rbac::{AuthorizationRepository, Authorizer, ProjectService};
use crate::runner_auth::{RunnerAuthenticator, RUNNER_TOKEN_PREFIX};

/// Prefix identifying synthetic application target tokens that MUST NEVER authenticate against
/// VerifyStack's control or internal APIs (`F25`, `T21`, W04 Section 06).
pub const SYNTHETIC_TARGET_TOKEN_PREFIX: &str = "synthetic-local-";

/// Shared application state wired into Axum public and internal routers.
#[derive(Clone)]
pub struct ApiAppState {
    pub cognito: Arc<CognitoJwtVerifier>,
    pub ci_auth: Arc<CiTokenAuthenticator>,
    pub runner_auth: Arc<RunnerAuthenticator>,
    pub repo: Arc<dyn AuthorizationRepository>,
    /// Clock injection hook (`now_epoch_secs`) allowing deterministic expiration testing.
    pub now_epoch_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Explicit local-bypass flag (always `false` in hosted startups via `ApiStartupConfig`).
    pub readiness_ready: bool,
}

impl ApiAppState {
    pub fn current_epoch_secs(&self) -> u64 {
        (self.now_epoch_fn)()
    }
}

/// Typed extractor for Public Human Cognito principals ONLY.
pub struct HumanOnly(pub crate::principal::HumanPrincipal);

impl FromRequestParts<ApiAppState> for HumanOnly {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiAppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_strict(parts)?;
        reject_target_actor_token(token)?;
        if token.starts_with(CI_TOKEN_PREFIX) || token.starts_with(RUNNER_TOKEN_PREFIX) {
            return Err(ApiError::Unauthenticated(
                AuthenticationError::WrongTokenPurpose,
            ));
        }
        let now = state.current_epoch_secs();
        let human = state.cognito.verify_access_token(token, now).await?;
        Ok(Self(human))
    }
}

/// Typed extractor for Public endpoints accepting Human Cognito JWT OR scoped Project CI token
/// (strictly rejecting Runner tokens and Target actor tokens).
pub struct HumanOrCi(pub AuthenticatedPrincipal);

impl FromRequestParts<ApiAppState> for HumanOrCi {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiAppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_strict(parts)?;
        reject_target_actor_token(token)?;
        if token.starts_with(RUNNER_TOKEN_PREFIX) {
            return Err(ApiError::Unauthenticated(
                AuthenticationError::WrongTokenPurpose,
            ));
        }
        let now = state.current_epoch_secs();
        if token.starts_with(CI_TOKEN_PREFIX) {
            let ci = state
                .ci_auth
                .authenticate(token, state.repo.as_ref(), now)?;
            return Ok(Self(AuthenticatedPrincipal::Ci(ci)));
        }
        let human = state.cognito.verify_access_token(token, now).await?;
        Ok(Self(AuthenticatedPrincipal::Human(human)))
    }
}

/// Typed extractor for Internal Runner endpoints (`/internal/v1/*`) accepting ONLY Runner credentials.
pub struct RunnerOnly(pub crate::principal::RunnerPrincipal);

impl FromRequestParts<ApiAppState> for RunnerOnly {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiAppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_strict(parts)?;
        reject_target_actor_token(token)?;
        if !token.starts_with(RUNNER_TOKEN_PREFIX) {
            return Err(ApiError::Unauthenticated(
                AuthenticationError::WrongTokenPurpose,
            ));
        }
        let runner = state.runner_auth.authenticate(token, state.repo.as_ref())?;
        Ok(Self(runner))
    }
}

fn reject_target_actor_token(token: &str) -> Result<(), ApiError> {
    if token.starts_with(SYNTHETIC_TARGET_TOKEN_PREFIX) {
        return Err(ApiError::Unauthenticated(
            AuthenticationError::TargetActorRejected,
        ));
    }
    Ok(())
}

fn extract_bearer_strict(parts: &Parts) -> Result<&str, ApiError> {
    let values: Vec<&HeaderValue> = parts.headers.get_all(AUTHORIZATION).iter().collect();
    let slices: Vec<&[u8]> = values.iter().map(|v| v.as_bytes()).collect();
    CognitoJwtVerifier::extract_bearer_token(&slices).map_err(ApiError::Unauthenticated)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Serialize)]
struct MeResponse {
    principal_type: &'static str,
    subject: String,
    issuer: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectScopeQuery {
    pub org_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerRunRequest {
    pub org_id: String,
    pub target_id: String,
    pub rule_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalRunnerRequest {
    pub org_id: String,
    pub project_id: String,
    pub target_id: String,
    pub attempt_id: String,
}

#[derive(Serialize)]
struct ActionResponse {
    status: &'static str,
    project_id: String,
}

/// Builds the **public** API router (`/healthz`, `/readyz`, `/v1/*`) strictly separate from internal runner routes.
pub fn build_public_router(state: ApiAppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/me", get(get_me))
        .route(
            "/v1/projects/{project_id}/targets/approve",
            post(post_approve_target),
        )
        .route(
            "/v1/projects/{project_id}/runs",
            post(post_trigger_verification),
        )
        .route(
            "/v1/projects/{project_id}/results/{result_id}",
            get(get_authorized_result),
        )
        .with_state(state)
}

/// Builds the **private internal** runner API router (`/internal/v1/*`) bound strictly to `INTERNAL_BIND`.
pub fn build_internal_router(state: ApiAppState) -> Router {
    Router::new()
        .route(
            "/internal/v1/runner/observations",
            post(post_runner_observations),
        )
        .route("/internal/v1/runner/claim", post(post_runner_claim))
        .with_state(state)
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn readyz(State(state): State<ApiAppState>) -> Result<Json<HealthResponse>, ApiError> {
    if !state.readiness_ready {
        return Err(ApiError::Unauthorized(
            AuthorizationError::RepositoryUnavailable,
        ));
    }
    Ok(Json(HealthResponse { status: "ready" }))
}

async fn get_me(HumanOnly(human): HumanOnly) -> Json<MeResponse> {
    Json(MeResponse {
        principal_type: "human",
        subject: human.subject().to_owned(),
        issuer: human.issuer().to_owned(),
    })
}

async fn post_approve_target(
    State(state): State<ApiAppState>,
    HumanOnly(human): HumanOnly,
    AxumPath(project_id_raw): AxumPath<String>,
    Json(payload): Json<TriggerRunRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let org_id = OrganizationScope::parse(&payload.org_id)
        .map_err(|_| ApiError::BadRequest("invalid org_id"))?;
    let project_id = ProjectScope::parse(&project_id_raw)
        .map_err(|_| ApiError::BadRequest("invalid project_id"))?;
    let target_id = TargetId::parse(&payload.target_id)
        .map_err(|_| ApiError::BadRequest("invalid target_id"))?;

    let ctx = ApprovalContext {
        org_id,
        project_id: project_id.clone(),
        resource_id: Some(payload.rule_id),
        target_id: Some(target_id),
        attempt_id: None,
        now_epoch_secs: state.current_epoch_secs(),
    };
    let svc = ProjectService::new(state.repo.as_ref());
    let principal = AuthenticatedPrincipal::Human(human);
    let status = svc.approve_target(&principal, &ctx)?;
    Ok(Json(ActionResponse {
        status,
        project_id: project_id.as_str().to_owned(),
    }))
}

async fn post_trigger_verification(
    State(state): State<ApiAppState>,
    HumanOrCi(principal): HumanOrCi,
    AxumPath(project_id_raw): AxumPath<String>,
    Json(payload): Json<TriggerRunRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let org_id = OrganizationScope::parse(&payload.org_id)
        .map_err(|_| ApiError::BadRequest("invalid org_id"))?;
    let project_id = ProjectScope::parse(&project_id_raw)
        .map_err(|_| ApiError::BadRequest("invalid project_id"))?;
    let target_id = TargetId::parse(&payload.target_id)
        .map_err(|_| ApiError::BadRequest("invalid target_id"))?;

    let ctx = ApprovalContext {
        org_id,
        project_id: project_id.clone(),
        resource_id: Some(payload.rule_id),
        target_id: Some(target_id),
        attempt_id: None,
        now_epoch_secs: state.current_epoch_secs(),
    };
    let svc = ProjectService::new(state.repo.as_ref());
    let status = svc.trigger_verification(&principal, &ctx)?;
    Ok(Json(ActionResponse {
        status,
        project_id: project_id.as_str().to_owned(),
    }))
}

async fn get_authorized_result(
    State(state): State<ApiAppState>,
    HumanOrCi(principal): HumanOrCi,
    AxumPath((project_id_raw, result_id)): AxumPath<(String, String)>,
    axum::extract::Query(query): axum::extract::Query<ProjectScopeQuery>,
) -> Result<Json<ActionResponse>, ApiError> {
    let org_id = OrganizationScope::parse(&query.org_id)
        .map_err(|_| ApiError::BadRequest("invalid org_id"))?;
    let project_id = ProjectScope::parse(&project_id_raw)
        .map_err(|_| ApiError::BadRequest("invalid project_id"))?;

    let ctx = ApprovalContext {
        org_id,
        project_id: project_id.clone(),
        resource_id: Some(result_id),
        target_id: None,
        attempt_id: None,
        now_epoch_secs: state.current_epoch_secs(),
    };
    let svc = ProjectService::new(state.repo.as_ref());
    let status = svc.read_authorized_results(&principal, &ctx)?;
    Ok(Json(ActionResponse {
        status,
        project_id: project_id.as_str().to_owned(),
    }))
}

async fn post_runner_claim(
    State(state): State<ApiAppState>,
    RunnerOnly(runner): RunnerOnly,
    Json(payload): Json<InternalRunnerRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let org_id = OrganizationScope::parse(&payload.org_id)
        .map_err(|_| ApiError::BadRequest("invalid org_id"))?;
    let project_id = ProjectScope::parse(&payload.project_id)
        .map_err(|_| ApiError::BadRequest("invalid project_id"))?;
    let target_id = TargetId::parse(&payload.target_id)
        .map_err(|_| ApiError::BadRequest("invalid target_id"))?;
    let attempt_id = AttemptScope::parse(&payload.attempt_id)
        .map_err(|_| ApiError::BadRequest("invalid attempt_id"))?;

    let ctx = ApprovalContext {
        org_id,
        project_id: project_id.clone(),
        resource_id: None,
        target_id: Some(target_id),
        attempt_id: Some(attempt_id),
        now_epoch_secs: state.current_epoch_secs(),
    };
    let auth = Authorizer::new(state.repo.as_ref());
    auth.authorize(
        &AuthenticatedPrincipal::Runner(runner),
        Permission::ClaimExecutionJobs,
        &ctx,
    )?;
    Ok(Json(ActionResponse {
        status: "job_claimed",
        project_id: project_id.as_str().to_owned(),
    }))
}

async fn post_runner_observations(
    State(state): State<ApiAppState>,
    RunnerOnly(runner): RunnerOnly,
    Json(payload): Json<InternalRunnerRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let org_id = OrganizationScope::parse(&payload.org_id)
        .map_err(|_| ApiError::BadRequest("invalid org_id"))?;
    let project_id = ProjectScope::parse(&payload.project_id)
        .map_err(|_| ApiError::BadRequest("invalid project_id"))?;
    let target_id = TargetId::parse(&payload.target_id)
        .map_err(|_| ApiError::BadRequest("invalid target_id"))?;
    let attempt_id = AttemptScope::parse(&payload.attempt_id)
        .map_err(|_| ApiError::BadRequest("invalid attempt_id"))?;

    let ctx = ApprovalContext {
        org_id,
        project_id: project_id.clone(),
        resource_id: None,
        target_id: Some(target_id),
        attempt_id: Some(attempt_id),
        now_epoch_secs: state.current_epoch_secs(),
    };
    let svc = ProjectService::new(state.repo.as_ref());
    let status = svc.submit_runner_observations(&AuthenticatedPrincipal::Runner(runner), &ctx)?;
    Ok(Json(ActionResponse {
        status,
        project_id: project_id.as_str().to_owned(),
    }))
}

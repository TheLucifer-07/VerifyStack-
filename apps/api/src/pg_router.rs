use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::ci_auth::{CiTokenAuthenticator, CI_TOKEN_PREFIX};
use crate::cognito::CognitoJwtVerifier;
use crate::db::check_database_readiness;
use crate::error::{ApiError, AuthenticationError};
use crate::pg_auth::PgAuthorizationBackend;
use crate::principal::{AuthenticatedPrincipal, HumanPrincipal, RunnerPrincipal};
use crate::queue::{
    AuditListPage, ClaimedJob, CompleteJobRequest, CompleteJobResponse, CreateRunRequest,
    DashboardSummary, HeartbeatRequest, HeartbeatResponse, PgQueueService, ProjectListPage,
    RunDetail, RunListPage, RunResultSummary, RunSummary,
};
use crate::runner_auth::RUNNER_TOKEN_PREFIX;

/// Shared PostgreSQL-backed Axum application state (`W05`).
#[derive(Clone)]
pub struct PgApiState {
    pub pool: PgPool,
    pub cognito: Arc<CognitoJwtVerifier>,
    pub ci_auth: Arc<CiTokenAuthenticator>,
    pub pg_auth: PgAuthorizationBackend,
    pub queue: PgQueueService,
    pub now_epoch_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub readiness_ready: bool,
}

impl PgApiState {
    pub fn new(
        pool: PgPool,
        cognito: Arc<CognitoJwtVerifier>,
        now_epoch_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        let pg_auth = PgAuthorizationBackend::new(pool.clone());
        let queue = PgQueueService::new(pool.clone());
        Self {
            pool,
            cognito,
            ci_auth: Arc::new(CiTokenAuthenticator::default()),
            pg_auth,
            queue,
            now_epoch_fn,
            readiness_ready: true,
        }
    }
}

/// Authenticated Human principal checked against Cognito JWT + PostgreSQL revocation/users (`W05`).
#[derive(Debug, Clone)]
pub struct PgHumanOnly(pub HumanPrincipal);

/// Authenticated Human or CI principal for public `/v1/*` verification endpoints.
#[derive(Debug, Clone)]
pub struct PgHumanOrCi(pub AuthenticatedPrincipal);

/// Authenticated internal runner principal for `/internal/v1/*` endpoints.
#[derive(Debug, Clone)]
pub struct PgRunnerOnly(pub RunnerPrincipal);

impl FromRequestParts<PgApiState> for PgHumanOnly {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &PgApiState,
    ) -> Result<Self, Self::Rejection> {
        let raw = extract_bearer_token(parts)?;
        if raw.starts_with(CI_TOKEN_PREFIX) || raw.starts_with(RUNNER_TOKEN_PREFIX) {
            return Err(AuthenticationError::WrongTokenPurpose.into());
        }
        let now = (state.now_epoch_fn)();
        let human = state.cognito.verify_access_token(raw, now).await?;
        let _uid = state.pg_auth.verify_human_active(&human).await?;
        Ok(Self(human))
    }
}

impl FromRequestParts<PgApiState> for PgHumanOrCi {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &PgApiState,
    ) -> Result<Self, Self::Rejection> {
        let raw = extract_bearer_token(parts)?;
        let now = (state.now_epoch_fn)();
        if raw.starts_with(RUNNER_TOKEN_PREFIX) {
            return Err(AuthenticationError::WrongTokenPurpose.into());
        }
        if raw.starts_with(CI_TOKEN_PREFIX) {
            let ci = state
                .pg_auth
                .authenticate_ci_token(&state.ci_auth, raw, now)
                .await?;
            return Ok(Self(AuthenticatedPrincipal::Ci(ci)));
        }
        let human = state.cognito.verify_access_token(raw, now).await?;
        let _uid = state.pg_auth.verify_human_active(&human).await?;
        Ok(Self(AuthenticatedPrincipal::Human(human)))
    }
}

impl FromRequestParts<PgApiState> for PgRunnerOnly {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &PgApiState,
    ) -> Result<Self, Self::Rejection> {
        let raw = extract_bearer_token(parts)?;
        if !raw.starts_with(RUNNER_TOKEN_PREFIX) {
            return Err(AuthenticationError::WrongTokenPurpose.into());
        }
        let runner = state.pg_auth.authenticate_runner(raw).await?;
        Ok(Self(runner))
    }
}

#[derive(Debug, Serialize)]
struct PgHealthResponse {
    status: &'static str,
    database: &'static str,
}

#[derive(Debug, Deserialize)]
pub struct ListRunsQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    pub state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CursorQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
}

/// Public control-plane Axum router backed by PostgreSQL + RLS (`healthz`, `readyz`, `/v1/*`).
pub fn build_pg_public_router(state: PgApiState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/orgs/{org_id}/projects", get(list_org_projects_handler))
        .route("/v1/orgs/{org_id}/summary", get(org_summary_handler))
        .route(
            "/v1/projects/{project_id}/runs",
            post(create_run_handler).get(list_runs_handler),
        )
        .route(
            "/v1/projects/{project_id}/summary",
            get(project_summary_handler),
        )
        .route(
            "/v1/projects/{project_id}/audit-events",
            get(list_audit_events_handler),
        )
        .route("/v1/runs/{run_id}", get(get_run_handler))
        .route("/v1/runs/{run_id}/evidence", get(get_run_evidence_handler))
        .with_state(state)
}

/// Dedicated internal runner Axum router (`INTERNAL_BIND`), physically separate from `/v1/*`.
pub fn build_pg_internal_router(state: PgApiState) -> Router {
    Router::new()
        .route("/internal/v1/jobs/claim", post(claim_job_handler))
        .route(
            "/internal/v1/jobs/{run_id}/heartbeat",
            post(heartbeat_job_handler),
        )
        .route(
            "/internal/v1/jobs/{run_id}/complete",
            post(complete_job_handler),
        )
        .with_state(state)
}

async fn healthz() -> Json<PgHealthResponse> {
    Json(PgHealthResponse {
        status: "ok",
        database: "not_checked_on_liveness",
    })
}

async fn readyz(State(state): State<PgApiState>) -> Result<Json<PgHealthResponse>, ApiError> {
    if !state.readiness_ready {
        return Err(ApiError::Database(crate::error::DatabaseError::Unavailable));
    }
    check_database_readiness(&state.pool).await?;
    Ok(Json(PgHealthResponse {
        status: "ready",
        database: "ok",
    }))
}

async fn create_run_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
    Json(req): Json<CreateRunRequest>,
) -> Result<(StatusCode, Json<RunSummary>), ApiError> {
    let now = (state.now_epoch_fn)();
    let (summary, created) = state
        .queue
        .create_verification_run(&principal, project_id, &req, now)
        .await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(summary)))
}

async fn list_runs_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
    Query(query): Query<ListRunsQuery>,
) -> Result<Json<RunListPage>, ApiError> {
    let now = (state.now_epoch_fn)();
    let page = state
        .queue
        .list_project_runs_filtered(
            &principal,
            project_id,
            query.state.as_deref(),
            query.cursor.as_deref(),
            query.limit,
            false,
            now,
        )
        .await?;
    Ok(Json(page))
}

async fn get_run_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(run_id): Path<Uuid>,
) -> Result<Json<RunDetail>, ApiError> {
    let now = (state.now_epoch_fn)();
    let detail = state.queue.get_run_detail(&principal, run_id, now).await?;
    Ok(Json(detail))
}

async fn get_run_evidence_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(run_id): Path<Uuid>,
) -> Result<Json<RunResultSummary>, ApiError> {
    let now = (state.now_epoch_fn)();
    let ev = state
        .queue
        .get_run_evidence(&principal, run_id, false, now)
        .await?;
    Ok(Json(ev))
}

async fn project_summary_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
) -> Result<Json<DashboardSummary>, ApiError> {
    let now = (state.now_epoch_fn)();
    let summary = state
        .queue
        .get_project_dashboard_summary(&principal, project_id, false, now)
        .await?;
    Ok(Json(summary))
}

async fn list_audit_events_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
    Query(query): Query<CursorQuery>,
) -> Result<Json<AuditListPage>, ApiError> {
    let now = (state.now_epoch_fn)();
    let page = state
        .queue
        .list_project_audit_events(
            &principal,
            project_id,
            query.cursor.as_deref(),
            query.limit,
            false,
            now,
        )
        .await?;
    Ok(Json(page))
}

async fn org_summary_handler(
    State(state): State<PgApiState>,
    PgHumanOnly(human): PgHumanOnly,
    Path(org_id): Path<Uuid>,
) -> Result<Json<DashboardSummary>, ApiError> {
    let summary = state
        .queue
        .get_org_dashboard_summary(&AuthenticatedPrincipal::Human(human), org_id, false)
        .await?;
    Ok(Json(summary))
}

async fn list_org_projects_handler(
    State(state): State<PgApiState>,
    PgHumanOnly(human): PgHumanOnly,
    Path(org_id): Path<Uuid>,
    Query(query): Query<CursorQuery>,
) -> Result<Json<ProjectListPage>, ApiError> {
    let page = state
        .queue
        .list_org_projects(
            &AuthenticatedPrincipal::Human(human),
            org_id,
            query.cursor.as_deref(),
            query.limit,
            false,
        )
        .await?;
    Ok(Json(page))
}

async fn claim_job_handler(
    State(state): State<PgApiState>,
    PgRunnerOnly(runner): PgRunnerOnly,
) -> Result<Result<Json<ClaimedJob>, StatusCode>, ApiError> {
    match state.queue.claim_next_job(&runner).await? {
        Some(job) => Ok(Ok(Json(job))),
        None => Ok(Err(StatusCode::NO_CONTENT)),
    }
}

async fn heartbeat_job_handler(
    State(state): State<PgApiState>,
    PgRunnerOnly(runner): PgRunnerOnly,
    Path(run_id): Path<Uuid>,
    Json(req): Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, ApiError> {
    let resp = state.queue.heartbeat_job(&runner, run_id, &req).await?;
    Ok(Json(resp))
}

async fn complete_job_handler(
    State(state): State<PgApiState>,
    PgRunnerOnly(runner): PgRunnerOnly,
    Path(run_id): Path<Uuid>,
    Json(req): Json<CompleteJobRequest>,
) -> Result<Json<CompleteJobResponse>, ApiError> {
    let resp = state.queue.complete_job(&runner, run_id, &req).await?;
    Ok(Json(resp))
}

fn extract_bearer_token(parts: &Parts) -> Result<&str, AuthenticationError> {
    let mut auth_headers = parts.headers.get_all(AUTHORIZATION).iter();
    let Some(first) = auth_headers.next() else {
        return Err(AuthenticationError::MissingOrAmbiguousHeader);
    };
    if auth_headers.next().is_some() {
        return Err(AuthenticationError::MissingOrAmbiguousHeader);
    }
    let header_str = first
        .to_str()
        .map_err(|_| AuthenticationError::MalformedCredentials)?;
    let Some(rest) = header_str.strip_prefix("Bearer ") else {
        return Err(AuthenticationError::MalformedCredentials);
    };
    if rest.is_empty() || rest.trim() != rest || rest.chars().any(char::is_control) {
        return Err(AuthenticationError::MalformedCredentials);
    }
    if rest.starts_with(crate::axum_app::SYNTHETIC_TARGET_TOKEN_PREFIX) {
        return Err(AuthenticationError::TargetActorRejected);
    }
    Ok(rest)
}

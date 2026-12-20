use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
use crate::w06_w09_control::{
    approve_rule_version, create_project_cedar_policy, create_project_deployment,
    create_project_rule, get_me_profile, get_release_guarantees, list_accessible_projects,
    list_project_actors, list_project_cedar_policies, list_project_deployments,
    list_project_evidence, list_project_rules, list_project_runners, list_project_targets,
    ApproveRuleVersionRequest, CreateCedarPolicyRequest, CreateDeploymentRequest,
    MeProfileResponse, ReleaseGateApiResponse, RuleItem,
};

#[derive(Debug, Clone, Serialize)]
pub struct LocalSessionToken {
    pub access_token: String,
    pub expires_in: u64,
    pub org_id: Option<Uuid>,
    pub principal: Value,
    pub projects: Vec<crate::w06_w09_control::AccessibleProjectItem>,
}

/// Strictly local-only (`APP_ENV=local` + loopback + `ALLOW_LOCAL_AUTH_BYPASS=true`) session issuer.
pub trait LocalSessionIssuer: Send + Sync {
    fn issue_local_access_token(
        &self,
        subject: &str,
        now_epoch_secs: u64,
    ) -> Result<String, ApiError>;
}

/// Shared PostgreSQL-backed Axum application state (`W05`–`W09`).
#[derive(Clone)]
pub struct PgApiState {
    pub pool: PgPool,
    pub cognito: Arc<CognitoJwtVerifier>,
    pub ci_auth: Arc<CiTokenAuthenticator>,
    pub pg_auth: PgAuthorizationBackend,
    pub queue: PgQueueService,
    pub now_epoch_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub readiness_ready: bool,
    pub local_session_issuer: Option<Arc<dyn LocalSessionIssuer>>,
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
            local_session_issuer: None,
        }
    }

    pub fn with_local_session_issuer(mut self, issuer: Arc<dyn LocalSessionIssuer>) -> Self {
        self.local_session_issuer = Some(issuer);
        self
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSessionRequest {
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRunHttpRequest {
    pub org_id: Uuid,
    pub rule_version_id: Uuid,
    pub target_version_id: Uuid,
    pub owner_actor_version_id: Uuid,
    pub challenger_actor_version_id: Uuid,
    pub deployment_id: Uuid,
    pub idempotency_key: String,
    #[serde(default)]
    pub cedar_policy_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct RunDetailHttpResponse {
    pub run: RunSummary,
    pub result: Option<RunResultSummary>,
    pub observations: Vec<vs_core::ProbeObservation>,
    pub cedar_evaluation: Option<Value>,
}

#[derive(Debug, Serialize)]
struct ItemsEnvelope<T> {
    items: Vec<T>,
}

/// Public control-plane Axum router backed by PostgreSQL + RLS (`healthz`, `readyz`, `/v1/*`).
pub fn build_pg_public_router(state: PgApiState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/auth/local-session", post(local_session_handler))
        .route("/v1/me", get(get_me_handler))
        .route("/v1/projects", get(list_projects_handler))
        .route("/v1/orgs/{org_id}/projects", get(list_org_projects_handler))
        .route("/v1/orgs/{org_id}/summary", get(org_summary_handler))
        .route(
            "/v1/projects/{project_id}/rules",
            get(list_rules_handler).post(create_rule_handler),
        )
        .route(
            "/v1/projects/{project_id}/rule-versions/{version_id}/approve",
            post(approve_rule_version_handler),
        )
        .route(
            "/v1/projects/{project_id}/targets",
            get(list_targets_handler),
        )
        .route("/v1/projects/{project_id}/actors", get(list_actors_handler))
        .route(
            "/v1/projects/{project_id}/runners",
            get(list_runners_handler),
        )
        .route(
            "/v1/projects/{project_id}/deployments",
            get(list_deployments_handler).post(create_deployment_handler),
        )
        .route(
            "/v1/projects/{project_id}/releases/{deployment_id}/guarantees",
            get(get_release_guarantees_handler),
        )
        .route(
            "/v1/projects/{project_id}/evidence",
            get(list_project_evidence_handler),
        )
        .route(
            "/v1/projects/{project_id}/cedar-policies",
            get(list_cedar_policies_handler).post(create_cedar_policy_handler),
        )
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

async fn local_session_handler(
    State(state): State<PgApiState>,
    Json(req): Json<LocalSessionRequest>,
) -> Result<Json<LocalSessionToken>, ApiError> {
    let Some(issuer) = &state.local_session_issuer else {
        return Err(ApiError::Unauthenticated(
            AuthenticationError::LocalBypassDisabled,
        ));
    };
    let subject = match req.email.as_deref().map(str::trim) {
        Some("dev@local.verifystack.test") | Some("developer") => "local-dev-sub",
        _ => "local-admin-sub",
    };
    let now = (state.now_epoch_fn)();
    let token = issuer.issue_local_access_token(subject, now)?;
    let human = state.cognito.verify_access_token(&token, now).await?;
    let me = get_me_profile(
        &state.pool,
        &state.pg_auth,
        &AuthenticatedPrincipal::Human(human),
    )
    .await?;
    Ok(Json(LocalSessionToken {
        access_token: token,
        expires_in: 3600,
        org_id: me.active_org_id,
        principal: serde_json::json!({
            "principal_type": me.principal_type,
            "subject": me.subject,
            "issuer": me.issuer,
            "display_name": req.email.as_deref().unwrap_or(subject),
        }),
        projects: me.projects,
    }))
}

async fn get_me_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
) -> Result<Json<MeProfileResponse>, ApiError> {
    let me = get_me_profile(&state.pool, &state.pg_auth, &principal).await?;
    Ok(Json(me))
}

async fn list_projects_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
) -> Result<Json<ProjectListPage>, ApiError> {
    let items = list_accessible_projects(&state.pool, &state.pg_auth, &principal).await?;
    Ok(Json(ProjectListPage {
        items,
        next_cursor: None,
    }))
}

async fn list_rules_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
) -> Result<Json<ItemsEnvelope<RuleItem>>, ApiError> {
    let now = (state.now_epoch_fn)();
    let items =
        list_project_rules(&state.pool, &state.pg_auth, &principal, project_id, now).await?;
    Ok(Json(ItemsEnvelope { items }))
}

async fn create_rule_handler(
    State(state): State<PgApiState>,
    PgHumanOnly(human): PgHumanOnly,
    Path(project_id): Path<Uuid>,
    body: Bytes,
) -> Result<(StatusCode, Json<RuleItem>), ApiError> {
    let now = (state.now_epoch_fn)();
    let item = create_project_rule(
        &state.pool,
        &state.pg_auth,
        &AuthenticatedPrincipal::Human(human),
        project_id,
        &body,
        now,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(item)))
}

async fn approve_rule_version_handler(
    State(state): State<PgApiState>,
    PgHumanOnly(human): PgHumanOnly,
    Path((project_id, version_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ApproveRuleVersionRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let now = (state.now_epoch_fn)();
    let out = approve_rule_version(
        &state.pool,
        &state.pg_auth,
        &AuthenticatedPrincipal::Human(human),
        project_id,
        version_id,
        &req.approval_ref,
        now,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(out)))
}

async fn list_targets_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let now = (state.now_epoch_fn)();
    let items =
        list_project_targets(&state.pool, &state.pg_auth, &principal, project_id, now).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn list_actors_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let now = (state.now_epoch_fn)();
    let items =
        list_project_actors(&state.pool, &state.pg_auth, &principal, project_id, now).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn list_runners_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let now = (state.now_epoch_fn)();
    let items =
        list_project_runners(&state.pool, &state.pg_auth, &principal, project_id, now).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn list_deployments_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let now = (state.now_epoch_fn)();
    let items =
        list_project_deployments(&state.pool, &state.pg_auth, &principal, project_id, now).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn create_deployment_handler(
    State(state): State<PgApiState>,
    PgHumanOnly(human): PgHumanOnly,
    Path(project_id): Path<Uuid>,
    Json(req): Json<CreateDeploymentRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let now = (state.now_epoch_fn)();
    let item = create_project_deployment(
        &state.pool,
        &state.pg_auth,
        &AuthenticatedPrincipal::Human(human),
        project_id,
        &req,
        now,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!(item))))
}

async fn get_release_guarantees_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path((project_id, deployment_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<ReleaseGateApiResponse>, ApiError> {
    let now = (state.now_epoch_fn)();
    let resp = get_release_guarantees(
        &state.pool,
        &state.pg_auth,
        &principal,
        project_id,
        deployment_id,
        now,
    )
    .await?;
    Ok(Json(resp))
}

async fn list_project_evidence_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let now = (state.now_epoch_fn)();
    let items =
        list_project_evidence(&state.pool, &state.pg_auth, &principal, project_id, now).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn list_cedar_policies_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let now = (state.now_epoch_fn)();
    let items =
        list_project_cedar_policies(&state.pool, &state.pg_auth, &principal, project_id, now)
            .await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn create_cedar_policy_handler(
    State(state): State<PgApiState>,
    PgHumanOnly(human): PgHumanOnly,
    Path(project_id): Path<Uuid>,
    Json(req): Json<CreateCedarPolicyRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let now = (state.now_epoch_fn)();
    let item = create_project_cedar_policy(
        &state.pool,
        &state.pg_auth,
        &AuthenticatedPrincipal::Human(human),
        project_id,
        &req,
        now,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!(item))))
}

async fn create_run_handler(
    State(state): State<PgApiState>,
    PgHumanOrCi(principal): PgHumanOrCi,
    Path(project_id): Path<Uuid>,
    Json(req): Json<CreateRunHttpRequest>,
) -> Result<(StatusCode, Json<RunSummary>), ApiError> {
    let now = (state.now_epoch_fn)();
    let core_req = CreateRunRequest {
        org_id: req.org_id,
        rule_version_id: req.rule_version_id,
        target_version_id: req.target_version_id,
        owner_actor_version_id: req.owner_actor_version_id,
        challenger_actor_version_id: req.challenger_actor_version_id,
        deployment_id: req.deployment_id,
        idempotency_key: req.idempotency_key,
    };
    let (summary, created) = state
        .queue
        .create_verification_run_with_cedar(
            &principal,
            project_id,
            &core_req,
            req.cedar_policy_id,
            now,
        )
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
) -> Result<Json<RunDetailHttpResponse>, ApiError> {
    let now = (state.now_epoch_fn)();
    let detail: RunDetail = state.queue.get_run_detail(&principal, run_id, now).await?;
    let cedar_evaluation = detail
        .result
        .as_ref()
        .and_then(|r| r.evidence_json.get("cedar").cloned());
    Ok(Json(RunDetailHttpResponse {
        run: detail.run,
        result: detail.result,
        observations: detail.observations,
        cedar_evaluation,
    }))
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

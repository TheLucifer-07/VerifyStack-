use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use vs_core::{
    cedar_policy_sha256, compare_cedar_with_observed, evaluate, evaluate_tenant_isolation_policy,
    CedarActorMetadata, CedarDecision, CedarEntityInput, CedarPolicyPackage, CedarResourceMetadata,
    ExecutionPlan, ProbeObservation, ReasonCode, RunObservations, TenantIsolationRule,
    VerificationOutcome, VerificationResult, DEFAULT_TENANT_ISOLATION_POLICY,
    DEFAULT_TENANT_ISOLATION_SCHEMA_JSON,
};
use vs_evidence::{
    canonical_rule_and_hash, canonicalize_serializable, sha256_hex, CedarEvidenceBinding,
    DeploymentEvidenceMeta, EvidenceContextSummary, EvidenceEnvelope, EvidenceManifestV2,
    EvidenceObservationEntry, ProvenanceKind,
};

use crate::db::sanitize_sqlx_error;
use crate::error::{ApiError, AuthorizationError, DatabaseError};
use crate::pg_auth::{insert_audit_event, PgAuthorizationBackend, PgTxContext, PgTxScope};
use crate::principal::{
    ApprovalContext, AuthenticatedPrincipal, OrganizationScope, Permission, ProjectScope,
    RunnerOperationScope, RunnerPrincipal,
};

pub const MAX_QUEUED_RUNS: i64 = 50;
pub const DEFAULT_QUEUE_TIMEOUT_SECS: i64 = 120;
pub const DEFAULT_LEASE_SECONDS: i64 = 15;
pub const DEFAULT_RUN_TIMEOUT_SECONDS: i64 = 45;
pub const MAX_PAGE_LIMIT: i64 = 100;
const MAX_OBSERVATION_JSON_BYTES: usize = 8192;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRunRequest {
    pub org_id: Uuid,
    pub rule_version_id: Uuid,
    pub target_version_id: Uuid,
    pub owner_actor_version_id: Uuid,
    pub challenger_actor_version_id: Uuid,
    pub deployment_id: Uuid,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunSummary {
    pub run_id: Uuid,
    pub org_id: Uuid,
    pub project_id: Uuid,
    pub rule_version_id: Uuid,
    pub target_version_id: Uuid,
    pub deployment_id: Uuid,
    pub state: String,
    pub attempt_id: Option<Uuid>,
    pub terminal_reason: Option<String>,
    pub created_at: OffsetDateTime,
    pub queue_expires_at: OffsetDateTime,
    pub lease_expires_at: Option<OffsetDateTime>,
    pub deadline_at: Option<OffsetDateTime>,
    pub terminal_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunResultSummary {
    pub run_id: Uuid,
    pub attempt_id: Option<Uuid>,
    pub outcome: String,
    pub reason: String,
    pub observed_violation: bool,
    pub evidence_hash: String,
    pub signing_status: String,
    pub evidence_json: Value,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunDetail {
    pub run: RunSummary,
    pub result: Option<RunResultSummary>,
    pub observations: Vec<ProbeObservation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunListPage {
    pub items: Vec<RunSummary>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectListItem {
    pub project_id: Uuid,
    pub org_id: Uuid,
    pub slug: String,
    pub name: String,
    pub status: String,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectListPage {
    pub items: Vec<ProjectListItem>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardSummary {
    pub scope_id: Uuid,
    pub total_runs: i64,
    pub pass_count: i64,
    pub fail_count: i64,
    pub inconclusive_count: i64,
    pub error_count: i64,
    pub queued_count: i64,
    pub running_count: i64,
    pub last_run_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventItem {
    pub id: Uuid,
    pub org_id: Uuid,
    pub project_id: Option<Uuid>,
    pub actor_ref: String,
    pub action: String,
    pub object_ref: String,
    pub metadata_json: Value,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditListPage {
    pub items: Vec<AuditEventItem>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimedJob {
    pub run_id: Uuid,
    pub org_id: Uuid,
    pub project_id: Uuid,
    pub attempt_id: Uuid,
    pub slot_id: i16,
    pub target_version_id: Uuid,
    pub target_profile: String,
    pub target_origin: String,
    pub target_policy_json: Value,
    pub owner_actor_secret_ref: String,
    pub owner_expected_subject: String,
    pub owner_expected_tenant: String,
    pub challenger_actor_secret_ref: String,
    pub challenger_expected_subject: String,
    pub challenger_expected_tenant: String,
    pub rule_json: Value,
    pub rule_sha256: String,
    pub plan_hash: String,
    pub expected_deployment_revision: String,
    pub lease_expires_at: OffsetDateTime,
    pub deadline_at: OffsetDateTime,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub attempt_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub run_id: Uuid,
    pub attempt_id: Uuid,
    pub lease_expires_at: OffsetDateTime,
    pub deadline_at: OffsetDateTime,
}

/// Observation submission from runner. Intentionally omits any verdict choice field:
/// `vs-api` unconditionally recomputes the authoritative outcome via `vs_core::evaluate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteJobRequest {
    pub attempt_id: Uuid,
    pub observations: RunObservations,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteJobResponse {
    pub run_id: Uuid,
    pub attempt_id: Uuid,
    pub outcome: String,
    pub reason: String,
    pub observed_violation: bool,
    pub evidence_hash: String,
    pub idempotent_replay: bool,
}

enum ClaimAttempt {
    Claimed(Box<ClaimedJob>),
    Empty,
    TargetSlotContended,
}

/// Persistent durable job queue, slot scheduler, and atomic completion service (`W05.2–W05.4`).
#[derive(Debug, Clone)]
pub struct PgQueueService {
    pool: PgPool,
    auth: PgAuthorizationBackend,
}

impl PgQueueService {
    pub fn new(pool: PgPool) -> Self {
        let auth = PgAuthorizationBackend::new(pool.clone());
        Self { pool, auth }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Creates a new verification run idempotently under active membership, target approval,
    /// release-rule approval, distinct actors, and bounded queue capacity (`MAX_QUEUED = 50`).
    pub async fn create_verification_run(
        &self,
        principal: &AuthenticatedPrincipal,
        project_id: Uuid,
        req: &CreateRunRequest,
        now_epoch_secs: u64,
    ) -> Result<(RunSummary, bool), ApiError> {
        self.create_verification_run_with_cedar(principal, project_id, req, None, now_epoch_secs)
            .await
    }

    /// Creates a new verification run idempotently under active membership, target approval,
    /// release-rule approval, optional project-scoped Cedar policy, distinct actors, and bounded queue capacity (`MAX_QUEUED = 50`).
    pub async fn create_verification_run_with_cedar(
        &self,
        principal: &AuthenticatedPrincipal,
        project_id: Uuid,
        req: &CreateRunRequest,
        cedar_policy_id: Option<Uuid>,
        now_epoch_secs: u64,
    ) -> Result<(RunSummary, bool), ApiError> {
        validate_idempotency_key(&req.idempotency_key)?;
        if req.owner_actor_version_id == req.challenger_actor_version_id {
            return Err(ApiError::Unprocessable(
                "owner_actor_version_id and challenger_actor_version_id must differ",
            ));
        }

        let org_scope = OrganizationScope::parse(&req.org_id.to_string())
            .map_err(|_| ApiError::BadRequest("invalid org_id"))?;
        let project_scope = ProjectScope::parse(&project_id.to_string())
            .map_err(|_| ApiError::BadRequest("invalid project_id"))?;

        let authz_ctx = self
            .auth
            .authorize_project_action(
                principal,
                Permission::TriggerVerification,
                &ApprovalContext {
                    org_id: org_scope,
                    project_id: project_scope,
                    resource_id: None,
                    target_id: None,
                    attempt_id: None,
                    now_epoch_secs,
                },
            )
            .await?;

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::TenantOp {
                principal,
                org_id: authz_ctx.org_id,
                project_id: authz_ctx.project_id,
                user_id: authz_ctx.user_id,
            },
        )
        .await?;

        // Validate approved rule version & canonical plan.
        let rule_row = sqlx::query(
            "SELECT rv.rule_json, rv.sha256
             FROM verifystack.rule_versions rv
             JOIN verifystack.rule_version_approvals rva
               ON rva.project_id = rv.project_id
              AND rva.rule_version_id = rv.id
             WHERE rv.project_id = $1
               AND rv.id = $2
               AND rva.revoked_at IS NULL
             ORDER BY rva.approved_at DESC
             LIMIT 1",
        )
        .bind(project_id)
        .bind(req.rule_version_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
        .ok_or(ApiError::Unprocessable(
            "approved active rule_version not found",
        ))?;

        let rule_json: Value = rule_row
            .try_get("rule_json")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let rule_sha256: String = rule_row
            .try_get("sha256")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        let rule_bytes = serde_json::to_vec(&rule_json)
            .map_err(|_| ApiError::Unprocessable("invalid rule JSON"))?;
        let rule = TenantIsolationRule::from_json_bytes(&rule_bytes)
            .map_err(|_| ApiError::Unprocessable("rule failed domain validation"))?;
        let (_, computed_rule_sha) = canonical_rule_and_hash(&rule)
            .map_err(|_| ApiError::Unprocessable("rule canonicalization failed"))?;
        if computed_rule_sha != rule_sha256 {
            return Err(ApiError::Unprocessable("rule digest mismatch"));
        }
        let plan = ExecutionPlan::from_rule(&rule)
            .and_then(|p| p.with_rule_sha256(computed_rule_sha.clone()))
            .map_err(|_| ApiError::Unprocessable("execution plan build failed"))?;
        let plan_canon = canonicalize_serializable(&plan)
            .map_err(|_| ApiError::Unprocessable("plan canonicalization failed"))?;
        let plan_hash = sha256_hex(plan_canon.as_bytes());

        // Validate active unexpired target approval & read stable concurrency key.
        let target_row = sqlx::query(
            "SELECT tv.concurrency_target_key
             FROM verifystack.target_versions tv
             JOIN verifystack.target_approvals ta
               ON ta.project_id = tv.project_id
              AND ta.target_version_id = tv.id
             WHERE tv.project_id = $1
               AND tv.id = $2
               AND ta.revoked_at IS NULL
               AND ta.expires_at > pg_catalog.now()
             ORDER BY ta.approved_at DESC
             LIMIT 1",
        )
        .bind(project_id)
        .bind(req.target_version_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
        .ok_or(ApiError::Unprocessable(
            "active unexpired target approval not found",
        ))?;
        let concurrency_target_key: String = target_row
            .try_get("concurrency_target_key")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        // Validate distinct active actors bound to rule owner/challenger aliases.
        let owner_alias: String = sqlx::query_scalar(
            "SELECT alias FROM verifystack.actor_versions
             WHERE project_id = $1 AND id = $2 AND status = 'active'",
        )
        .bind(project_id)
        .bind(req.owner_actor_version_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
        .ok_or(ApiError::Unprocessable(
            "active owner actor version not found",
        ))?;

        let challenger_alias: String = sqlx::query_scalar(
            "SELECT alias FROM verifystack.actor_versions
             WHERE project_id = $1 AND id = $2 AND status = 'active'",
        )
        .bind(project_id)
        .bind(req.challenger_actor_version_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
        .ok_or(ApiError::Unprocessable(
            "active challenger actor version not found",
        ))?;

        if owner_alias == challenger_alias
            || owner_alias != rule.owner_actor.as_str()
            || challenger_alias != rule.challenger_actor.as_str()
        {
            return Err(ApiError::Unprocessable(
                "actor aliases do not match approved rule contract",
            ));
        }

        // Validate deployment belongs to same project & target version.
        let deploy_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM verifystack.deployments
                WHERE project_id = $1 AND id = $2 AND target_version_id = $3
            )",
        )
        .bind(project_id)
        .bind(req.deployment_id)
        .bind(req.target_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;
        if !deploy_ok {
            return Err(ApiError::Unprocessable(
                "deployment record does not match project and target version",
            ));
        }

        // Validate optional project-scoped Cedar policy version & integrity before queueing.
        if let Some(cp_id) = cedar_policy_id {
            let cp_row = sqlx::query(
                "SELECT policy_key, version, policy_text, schema_json, sha256
                 FROM verifystack.cedar_policies
                 WHERE project_id = $1 AND id = $2",
            )
            .bind(project_id)
            .bind(cp_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?
            .ok_or(ApiError::Unprocessable(
                "cedar_policy_id does not belong to this project or was not found",
            ))?;

            let policy_text: String = cp_row
                .try_get("policy_text")
                .map_err(|e| sanitize_sqlx_error(&e))?;
            let schema_json: Value = cp_row
                .try_get("schema_json")
                .map_err(|e| sanitize_sqlx_error(&e))?;
            let stored_sha: String = cp_row
                .try_get("sha256")
                .map_err(|e| sanitize_sqlx_error(&e))?;
            if cedar_policy_sha256(&policy_text, &schema_json) != stored_sha {
                return Err(ApiError::Unprocessable("cedar policy digest mismatch"));
            }
            vs_core::validate_cedar_policy_and_schema(&policy_text, &schema_json)
                .map_err(|_| ApiError::Unprocessable("cedar policy failed schema validation"))?;
        }

        let request_hash =
            compute_request_hash_with_cedar(project_id, req, &plan_hash, cedar_policy_id)?;

        // Check idempotency BEFORE global queue capacity so retries succeed even at 50 queued runs.
        if let Some((existing_req_hash, summary)) =
            fetch_run_by_idempotency(&mut tx, project_id, &req.idempotency_key).await?
        {
            let _ = tx.commit().await;
            if existing_req_hash == request_hash {
                return Ok((summary, false));
            }
            return Err(ApiError::Conflict(
                "idempotency key already used with different request payload",
            ));
        }

        let run_id = Uuid::new_v4();
        let inserted = sqlx::query(
            "INSERT INTO verifystack.runs (
                id, project_id, org_id, rule_version_id, target_version_id,
                owner_actor_version_id, challenger_actor_version_id, deployment_id,
                concurrency_target_key, plan_hash, request_hash, idempotency_key,
                state, queue_expires_at, cedar_policy_id
            )
            VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8,
                $9, $10, $11, $12,
                'QUEUED', pg_catalog.now() + ($13::int8 * interval '1 second'), $14
            )
            ON CONFLICT (project_id, idempotency_key) DO NOTHING
            RETURNING id",
        )
        .bind(run_id)
        .bind(project_id)
        .bind(authz_ctx.org_id)
        .bind(req.rule_version_id)
        .bind(req.target_version_id)
        .bind(req.owner_actor_version_id)
        .bind(req.challenger_actor_version_id)
        .bind(req.deployment_id)
        .bind(&concurrency_target_key)
        .bind(&plan_hash)
        .bind(&request_hash)
        .bind(&req.idempotency_key)
        .bind(DEFAULT_QUEUE_TIMEOUT_SECS)
        .bind(cedar_policy_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_queue_insert_error(&e))?;

        if inserted.is_none() {
            // Concurrent idempotent race: inspect winning row.
            let _ = tx.rollback().await;
            let mut retry_tx = PgTxContext::begin(
                &self.pool,
                PgTxScope::TenantOp {
                    principal,
                    org_id: authz_ctx.org_id,
                    project_id: authz_ctx.project_id,
                    user_id: authz_ctx.user_id,
                },
            )
            .await?;
            let Some((existing_req_hash, summary)) =
                fetch_run_by_idempotency(&mut retry_tx, project_id, &req.idempotency_key).await?
            else {
                return Err(ApiError::Database(DatabaseError::Unavailable));
            };
            let _ = retry_tx.commit().await;
            if existing_req_hash == request_hash {
                return Ok((summary, false));
            }
            return Err(ApiError::Conflict(
                "idempotency key already used with different request payload",
            ));
        }

        insert_audit_event(
            &mut tx,
            authz_ctx.org_id,
            Some(project_id),
            &principal.audit_actor_ref(),
            "run.created",
            &format!("run:{run_id}"),
            json!({
                "state": "QUEUED",
                "target_version_id": req.target_version_id,
                "rule_version_id": req.rule_version_id,
            }),
        )
        .await?;

        let (_, summary) = fetch_run_by_idempotency(&mut tx, project_id, &req.idempotency_key)
            .await?
            .ok_or(DatabaseError::Unavailable)?;

        tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;
        Ok((summary, true))
    }

    /// Cursor-paginated project run history (`(created_at DESC, id DESC)`, bounded `limit <= 100`).
    /// Excludes synthetic runs (`is_synthetic = false`) from default production queries.
    pub async fn list_project_runs(
        &self,
        principal: &AuthenticatedPrincipal,
        project_id: Uuid,
        cursor: Option<&str>,
        limit: Option<i64>,
        now_epoch_secs: u64,
    ) -> Result<RunListPage, ApiError> {
        self.list_project_runs_filtered(
            principal,
            project_id,
            None,
            cursor,
            limit,
            false,
            now_epoch_secs,
        )
        .await
    }

    /// Cursor-paginated project run history with optional state filter and explicit synthetic flag.
    #[allow(clippy::too_many_arguments)]
    pub async fn list_project_runs_filtered(
        &self,
        principal: &AuthenticatedPrincipal,
        project_id: Uuid,
        state_filter: Option<&str>,
        cursor: Option<&str>,
        limit: Option<i64>,
        include_synthetic: bool,
        now_epoch_secs: u64,
    ) -> Result<RunListPage, ApiError> {
        let org_uuid = self
            .auth
            .resolve_project_org(project_id)
            .await?
            .ok_or(ApiError::NotFound)?;

        let org_scope =
            OrganizationScope::parse(&org_uuid.to_string()).map_err(|_| ApiError::NotFound)?;
        let project_scope =
            ProjectScope::parse(&project_id.to_string()).map_err(|_| ApiError::NotFound)?;

        let authz = self
            .auth
            .authorize_project_action(
                principal,
                Permission::ReadAuthorizedResults,
                &ApprovalContext {
                    org_id: org_scope,
                    project_id: project_scope,
                    resource_id: None,
                    target_id: None,
                    attempt_id: None,
                    now_epoch_secs,
                },
            )
            .await?;

        let state_norm = match state_filter {
            Some(s) if !s.trim().is_empty() => {
                let up = s.trim().to_ascii_uppercase();
                match up.as_str() {
                    "QUEUED" | "RUNNING" | "PASS" | "FAIL" | "INCONCLUSIVE" | "ERROR" => Some(up),
                    _ => return Err(ApiError::BadRequest("unsupported state filter")),
                }
            }
            _ => None,
        };

        let bounded_limit = limit.unwrap_or(20).clamp(1, MAX_PAGE_LIMIT);
        let parsed_cursor = match cursor {
            Some(c) if !c.trim().is_empty() => Some(decode_cursor(c)?),
            _ => None,
        };

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::TenantOp {
                principal,
                org_id: authz.org_id,
                project_id: authz.project_id,
                user_id: authz.user_id,
            },
        )
        .await?;

        let rows = match (parsed_cursor, state_norm) {
            (Some((cursor_ts, cursor_id)), Some(st)) => {
                sqlx::query(
                    "SELECT id, org_id, project_id, rule_version_id, target_version_id,
                            deployment_id, state::text AS state, attempt_id, terminal_reason,
                            created_at, queue_expires_at, lease_expires_at, deadline_at, terminal_at
                     FROM verifystack.runs
                     WHERE project_id = $1
                       AND state = $2::verifystack.run_state
                       AND ($3 OR is_synthetic = false)
                       AND (created_at, id) < ($4, $5)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $6",
                )
                .bind(project_id)
                .bind(st)
                .bind(include_synthetic)
                .bind(cursor_ts)
                .bind(cursor_id)
                .bind(bounded_limit + 1)
                .fetch_all(&mut *tx)
                .await
            }
            (None, Some(st)) => {
                sqlx::query(
                    "SELECT id, org_id, project_id, rule_version_id, target_version_id,
                            deployment_id, state::text AS state, attempt_id, terminal_reason,
                            created_at, queue_expires_at, lease_expires_at, deadline_at, terminal_at
                     FROM verifystack.runs
                     WHERE project_id = $1
                       AND state = $2::verifystack.run_state
                       AND ($3 OR is_synthetic = false)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $4",
                )
                .bind(project_id)
                .bind(st)
                .bind(include_synthetic)
                .bind(bounded_limit + 1)
                .fetch_all(&mut *tx)
                .await
            }
            (Some((cursor_ts, cursor_id)), None) => {
                sqlx::query(
                    "SELECT id, org_id, project_id, rule_version_id, target_version_id,
                            deployment_id, state::text AS state, attempt_id, terminal_reason,
                            created_at, queue_expires_at, lease_expires_at, deadline_at, terminal_at
                     FROM verifystack.runs
                     WHERE project_id = $1
                       AND ($2 OR is_synthetic = false)
                       AND (created_at, id) < ($3, $4)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $5",
                )
                .bind(project_id)
                .bind(include_synthetic)
                .bind(cursor_ts)
                .bind(cursor_id)
                .bind(bounded_limit + 1)
                .fetch_all(&mut *tx)
                .await
            }
            (None, None) => {
                sqlx::query(
                    "SELECT id, org_id, project_id, rule_version_id, target_version_id,
                            deployment_id, state::text AS state, attempt_id, terminal_reason,
                            created_at, queue_expires_at, lease_expires_at, deadline_at, terminal_at
                     FROM verifystack.runs
                     WHERE project_id = $1
                       AND ($2 OR is_synthetic = false)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $3",
                )
                .bind(project_id)
                .bind(include_synthetic)
                .bind(bounded_limit + 1)
                .fetch_all(&mut *tx)
                .await
            }
        }
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let _ = tx.commit().await;

        let mut items: Vec<RunSummary> = Vec::with_capacity(rows.len().min(bounded_limit as usize));
        let mut next_cursor = None;
        for (idx, row) in rows.into_iter().enumerate() {
            let summary = row_to_run_summary(&row)?;
            if idx == bounded_limit as usize {
                if let Some(prev) = items.last() {
                    next_cursor = Some(encode_cursor(prev.created_at, prev.run_id));
                }
                break;
            }
            items.push(summary);
        }

        Ok(RunListPage { items, next_cursor })
    }

    /// Reads authorized project-scoped run detail + result + sanitized observations.
    pub async fn get_run_detail(
        &self,
        principal: &AuthenticatedPrincipal,
        run_id: Uuid,
        now_epoch_secs: u64,
    ) -> Result<RunDetail, ApiError> {
        let meta = self
            .resolve_run_scope(run_id)
            .await?
            .ok_or(ApiError::NotFound)?;

        let org_scope =
            OrganizationScope::parse(&meta.0.to_string()).map_err(|_| ApiError::NotFound)?;
        let project_scope =
            ProjectScope::parse(&meta.1.to_string()).map_err(|_| ApiError::NotFound)?;

        let authz = self
            .auth
            .authorize_project_action(
                principal,
                Permission::ReadAuthorizedResults,
                &ApprovalContext {
                    org_id: org_scope,
                    project_id: project_scope,
                    resource_id: None,
                    target_id: None,
                    attempt_id: None,
                    now_epoch_secs,
                },
            )
            .await?;

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::TenantOp {
                principal,
                org_id: authz.org_id,
                project_id: authz.project_id,
                user_id: authz.user_id,
            },
        )
        .await?;

        let run_row = sqlx::query(
            "SELECT id, org_id, project_id, rule_version_id, target_version_id,
                    deployment_id, state::text AS state, attempt_id, terminal_reason,
                    created_at, queue_expires_at, lease_expires_at, deadline_at, terminal_at
             FROM verifystack.runs
             WHERE id = $1 AND project_id = $2",
        )
        .bind(run_id)
        .bind(authz.project_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
        .ok_or(ApiError::NotFound)?;
        let run = row_to_run_summary(&run_row)?;

        let result_opt = sqlx::query(
            "SELECT run_id, attempt_id, outcome::text AS outcome, reason,
                    observed_violation, evidence_hash, signing_status::text AS signing_status,
                    evidence_json, created_at
             FROM verifystack.run_results
             WHERE run_id = $1 AND project_id = $2",
        )
        .bind(run_id)
        .bind(authz.project_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let result = match result_opt {
            Some(row) => Some(row_to_run_result_summary(&row)?),
            None => None,
        };

        let obs_rows = if let Some(att_id) = run.attempt_id {
            sqlx::query(
                "SELECT sanitized_json
                 FROM verifystack.probe_observations
                 WHERE run_id = $1 AND project_id = $2 AND attempt_id = $3
                 ORDER BY ordinal ASC",
            )
            .bind(run_id)
            .bind(authz.project_id)
            .bind(att_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?
        } else {
            Vec::new()
        };

        let mut observations = Vec::with_capacity(obs_rows.len());
        for row in obs_rows {
            let val: Value = row
                .try_get("sanitized_json")
                .map_err(|e| sanitize_sqlx_error(&e))?;
            let obs: ProbeObservation = serde_json::from_value(val)
                .map_err(|_| ApiError::Database(DatabaseError::Unavailable))?;
            observations.push(obs);
        }

        let _ = tx.commit().await;
        Ok(RunDetail {
            run,
            result,
            observations,
        })
    }

    /// Reads bounded evidence record (`run_results`) for an authorized run.
    pub async fn get_run_evidence(
        &self,
        principal: &AuthenticatedPrincipal,
        run_id: Uuid,
        include_synthetic: bool,
        now_epoch_secs: u64,
    ) -> Result<RunResultSummary, ApiError> {
        let meta = self
            .resolve_run_scope(run_id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let org_scope =
            OrganizationScope::parse(&meta.0.to_string()).map_err(|_| ApiError::NotFound)?;
        let project_scope =
            ProjectScope::parse(&meta.1.to_string()).map_err(|_| ApiError::NotFound)?;

        let authz = self
            .auth
            .authorize_project_action(
                principal,
                Permission::ReadAuthorizedResults,
                &ApprovalContext {
                    org_id: org_scope,
                    project_id: project_scope,
                    resource_id: None,
                    target_id: None,
                    attempt_id: None,
                    now_epoch_secs,
                },
            )
            .await?;

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::TenantOp {
                principal,
                org_id: authz.org_id,
                project_id: authz.project_id,
                user_id: authz.user_id,
            },
        )
        .await?;

        let row = sqlx::query(
            "SELECT run_id, attempt_id, outcome::text AS outcome, reason,
                    observed_violation, evidence_hash, signing_status::text AS signing_status,
                    evidence_json, created_at
             FROM verifystack.run_results
             WHERE run_id = $1 AND project_id = $2 AND ($3 OR is_synthetic = false)",
        )
        .bind(run_id)
        .bind(authz.project_id)
        .bind(include_synthetic)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
        .ok_or(ApiError::NotFound)?;
        let _ = tx.commit().await;

        row_to_run_result_summary(&row)
    }

    /// Computes server-side project summary counts (`PASS`, `FAIL`, `INCONCLUSIVE`, `ERROR`, active queue).
    pub async fn get_project_dashboard_summary(
        &self,
        principal: &AuthenticatedPrincipal,
        project_id: Uuid,
        include_synthetic: bool,
        now_epoch_secs: u64,
    ) -> Result<DashboardSummary, ApiError> {
        let org_uuid = self
            .auth
            .resolve_project_org(project_id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let org_scope =
            OrganizationScope::parse(&org_uuid.to_string()).map_err(|_| ApiError::NotFound)?;
        let project_scope =
            ProjectScope::parse(&project_id.to_string()).map_err(|_| ApiError::NotFound)?;

        let authz = self
            .auth
            .authorize_project_action(
                principal,
                Permission::ReadAuthorizedResults,
                &ApprovalContext {
                    org_id: org_scope,
                    project_id: project_scope,
                    resource_id: None,
                    target_id: None,
                    attempt_id: None,
                    now_epoch_secs,
                },
            )
            .await?;

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::TenantOp {
                principal,
                org_id: authz.org_id,
                project_id: authz.project_id,
                user_id: authz.user_id,
            },
        )
        .await?;

        let row = sqlx::query(
            "SELECT
                COUNT(*)::int8 AS total_runs,
                COUNT(*) FILTER (WHERE state = 'PASS')::int8 AS pass_count,
                COUNT(*) FILTER (WHERE state = 'FAIL')::int8 AS fail_count,
                COUNT(*) FILTER (WHERE state = 'INCONCLUSIVE')::int8 AS inconclusive_count,
                COUNT(*) FILTER (WHERE state = 'ERROR')::int8 AS error_count,
                COUNT(*) FILTER (WHERE state = 'QUEUED')::int8 AS queued_count,
                COUNT(*) FILTER (WHERE state = 'RUNNING')::int8 AS running_count,
                MAX(created_at) AS last_run_at
             FROM verifystack.runs
             WHERE project_id = $1 AND ($2 OR is_synthetic = false)",
        )
        .bind(project_id)
        .bind(include_synthetic)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;
        let _ = tx.commit().await;

        row_to_dashboard_summary(project_id, &row)
    }

    /// Computes organization-scoped aggregate dashboard metrics across active member projects (`OrgRead` RLS).
    pub async fn get_org_dashboard_summary(
        &self,
        principal: &AuthenticatedPrincipal,
        org_id: Uuid,
        include_synthetic: bool,
    ) -> Result<DashboardSummary, ApiError> {
        let user_id = self.auth.authorize_org_read(principal, org_id).await?;
        let mut tx = PgTxContext::begin(&self.pool, PgTxScope::OrgRead { org_id, user_id }).await?;

        let row = if include_synthetic {
            sqlx::query(
                "SELECT
                    COUNT(*)::int8 AS total_runs,
                    COUNT(*) FILTER (WHERE state = 'PASS')::int8 AS pass_count,
                    COUNT(*) FILTER (WHERE state = 'FAIL')::int8 AS fail_count,
                    COUNT(*) FILTER (WHERE state = 'INCONCLUSIVE')::int8 AS inconclusive_count,
                    COUNT(*) FILTER (WHERE state = 'ERROR')::int8 AS error_count,
                    COUNT(*) FILTER (WHERE state = 'QUEUED')::int8 AS queued_count,
                    COUNT(*) FILTER (WHERE state = 'RUNNING')::int8 AS running_count,
                    MAX(created_at) AS last_run_at
                 FROM verifystack.runs
                 WHERE org_id = $1",
            )
            .bind(org_id)
            .fetch_one(&mut *tx)
            .await
        } else {
            sqlx::query(
                "SELECT
                    COUNT(*)::int8 AS total_runs,
                    COUNT(*) FILTER (WHERE state = 'PASS')::int8 AS pass_count,
                    COUNT(*) FILTER (WHERE state = 'FAIL')::int8 AS fail_count,
                    COUNT(*) FILTER (WHERE state = 'INCONCLUSIVE')::int8 AS inconclusive_count,
                    COUNT(*) FILTER (WHERE state = 'ERROR')::int8 AS error_count,
                    COUNT(*) FILTER (WHERE state = 'QUEUED')::int8 AS queued_count,
                    COUNT(*) FILTER (WHERE state = 'RUNNING')::int8 AS running_count,
                    MAX(created_at) AS last_run_at
                 FROM verifystack.runs
                 WHERE org_id = $1 AND is_synthetic = false",
            )
            .bind(org_id)
            .fetch_one(&mut *tx)
            .await
        }
        .map_err(|e| sanitize_sqlx_error(&e))?;
        let _ = tx.commit().await;

        row_to_dashboard_summary(org_id, &row)
    }

    /// Lists bounded organization projects visible to the authenticated human principal (`limit <= 100`).
    pub async fn list_org_projects(
        &self,
        principal: &AuthenticatedPrincipal,
        org_id: Uuid,
        cursor: Option<&str>,
        limit: Option<i64>,
        include_synthetic: bool,
    ) -> Result<ProjectListPage, ApiError> {
        let user_id = self.auth.authorize_org_read(principal, org_id).await?;
        let bounded_limit = limit.unwrap_or(20).clamp(1, MAX_PAGE_LIMIT);
        let parsed_cursor = match cursor {
            Some(c) if !c.trim().is_empty() => Some(decode_cursor(c)?),
            _ => None,
        };

        let mut tx = PgTxContext::begin(&self.pool, PgTxScope::OrgRead { org_id, user_id }).await?;
        let rows = match parsed_cursor {
            Some((cts, cid)) => {
                sqlx::query(
                    "SELECT id, org_id, slug, name, status::text AS status, created_at
                     FROM verifystack.projects
                     WHERE org_id = $1
                       AND ($2 OR is_synthetic = false)
                       AND (created_at, id) < ($3, $4)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $5",
                )
                .bind(org_id)
                .bind(include_synthetic)
                .bind(cts)
                .bind(cid)
                .bind(bounded_limit + 1)
                .fetch_all(&mut *tx)
                .await
            }
            None => {
                sqlx::query(
                    "SELECT id, org_id, slug, name, status::text AS status, created_at
                     FROM verifystack.projects
                     WHERE org_id = $1
                       AND ($2 OR is_synthetic = false)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $3",
                )
                .bind(org_id)
                .bind(include_synthetic)
                .bind(bounded_limit + 1)
                .fetch_all(&mut *tx)
                .await
            }
        }
        .map_err(|e| sanitize_sqlx_error(&e))?;
        let _ = tx.commit().await;

        let mut items: Vec<ProjectListItem> =
            Vec::with_capacity(rows.len().min(bounded_limit as usize));
        let mut next_cursor = None;
        for (idx, row) in rows.into_iter().enumerate() {
            let item = ProjectListItem {
                project_id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
                org_id: row.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?,
                slug: row.try_get("slug").map_err(|e| sanitize_sqlx_error(&e))?,
                name: row.try_get("name").map_err(|e| sanitize_sqlx_error(&e))?,
                status: row.try_get("status").map_err(|e| sanitize_sqlx_error(&e))?,
                created_at: row
                    .try_get("created_at")
                    .map_err(|e| sanitize_sqlx_error(&e))?,
            };
            if idx == bounded_limit as usize {
                if let Some(prev) = items.last() {
                    next_cursor = Some(encode_cursor(prev.created_at, prev.project_id));
                }
                break;
            }
            items.push(item);
        }

        Ok(ProjectListPage { items, next_cursor })
    }

    /// Keyset-paginated project audit event retrieval (`limit <= 100`).
    pub async fn list_project_audit_events(
        &self,
        principal: &AuthenticatedPrincipal,
        project_id: Uuid,
        cursor: Option<&str>,
        limit: Option<i64>,
        include_synthetic: bool,
        now_epoch_secs: u64,
    ) -> Result<AuditListPage, ApiError> {
        let org_uuid = self
            .auth
            .resolve_project_org(project_id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let org_scope =
            OrganizationScope::parse(&org_uuid.to_string()).map_err(|_| ApiError::NotFound)?;
        let project_scope =
            ProjectScope::parse(&project_id.to_string()).map_err(|_| ApiError::NotFound)?;

        let authz = self
            .auth
            .authorize_project_action(
                principal,
                Permission::ReadAuthorizedResults,
                &ApprovalContext {
                    org_id: org_scope,
                    project_id: project_scope,
                    resource_id: None,
                    target_id: None,
                    attempt_id: None,
                    now_epoch_secs,
                },
            )
            .await?;

        let bounded_limit = limit.unwrap_or(20).clamp(1, MAX_PAGE_LIMIT);
        let parsed_cursor = match cursor {
            Some(c) if !c.trim().is_empty() => Some(decode_cursor(c)?),
            _ => None,
        };

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::TenantOp {
                principal,
                org_id: authz.org_id,
                project_id: authz.project_id,
                user_id: authz.user_id,
            },
        )
        .await?;

        let rows = match parsed_cursor {
            Some((cts, cid)) => {
                sqlx::query(
                    "SELECT id, org_id, project_id, actor_ref, action, object_ref, metadata_json, created_at
                     FROM verifystack.audit_events
                     WHERE project_id = $1
                       AND ($2 OR is_synthetic = false)
                       AND (created_at, id) < ($3, $4)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $5",
                )
                .bind(project_id)
                .bind(include_synthetic)
                .bind(cts)
                .bind(cid)
                .bind(bounded_limit + 1)
                .fetch_all(&mut *tx)
                .await
            }
            None => {
                sqlx::query(
                    "SELECT id, org_id, project_id, actor_ref, action, object_ref, metadata_json, created_at
                     FROM verifystack.audit_events
                     WHERE project_id = $1
                       AND ($2 OR is_synthetic = false)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $3",
                )
                .bind(project_id)
                .bind(include_synthetic)
                .bind(bounded_limit + 1)
                .fetch_all(&mut *tx)
                .await
            }
        }
        .map_err(|e| sanitize_sqlx_error(&e))?;
        let _ = tx.commit().await;

        let mut items: Vec<AuditEventItem> =
            Vec::with_capacity(rows.len().min(bounded_limit as usize));
        let mut next_cursor = None;
        for (idx, row) in rows.into_iter().enumerate() {
            let item = AuditEventItem {
                id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
                org_id: row.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?,
                project_id: row
                    .try_get("project_id")
                    .map_err(|e| sanitize_sqlx_error(&e))?,
                actor_ref: row
                    .try_get("actor_ref")
                    .map_err(|e| sanitize_sqlx_error(&e))?,
                action: row.try_get("action").map_err(|e| sanitize_sqlx_error(&e))?,
                object_ref: row
                    .try_get("object_ref")
                    .map_err(|e| sanitize_sqlx_error(&e))?,
                metadata_json: row
                    .try_get("metadata_json")
                    .map_err(|e| sanitize_sqlx_error(&e))?,
                created_at: row
                    .try_get("created_at")
                    .map_err(|e| sanitize_sqlx_error(&e))?,
            };
            if idx == bounded_limit as usize {
                if let Some(prev) = items.last() {
                    next_cursor = Some(encode_cursor(prev.created_at, prev.id));
                }
                break;
            }
            items.push(item);
        }

        Ok(AuditListPage { items, next_cursor })
    }

    /// Deadlock-free atomic job claim (`execution_slots` -> `runs` -> `active_target_slots`),
    /// retrying cleanly under bounded contention when a concurrent worker locks a sibling run for
    /// the same `concurrency_target_key` before `active_target_slots` commits.
    pub async fn claim_next_job(
        &self,
        runner: &RunnerPrincipal,
    ) -> Result<Option<ClaimedJob>, ApiError> {
        const MAX_CLAIM_CONTENTION_RETRIES: usize = 16;

        if !runner.allows(RunnerOperationScope::ClaimExecutionJobs) {
            return Err(ApiError::Unauthorized(AuthorizationError::Forbidden));
        }

        for _ in 0..MAX_CLAIM_CONTENTION_RETRIES {
            match self.claim_next_job_once(runner).await? {
                ClaimAttempt::Claimed(job) => return Ok(Some(*job)),
                ClaimAttempt::Empty => return Ok(None),
                ClaimAttempt::TargetSlotContended => continue,
            }
        }
        Ok(None)
    }

    async fn claim_next_job_once(
        &self,
        runner: &RunnerPrincipal,
    ) -> Result<ClaimAttempt, ApiError> {
        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::WorkerClaim {
                runner_id: runner.runner_id().as_str(),
                org_id: None,
                project_id: None,
            },
        )
        .await?;

        // Canonical lock step 1: acquire free global execution slot (`slot_id IN (1, 2)`).
        let slot_opt: Option<i16> = sqlx::query_scalar(
            "SELECT slot_id
             FROM verifystack.execution_slots
             WHERE assigned_run_id IS NULL
             ORDER BY slot_id ASC
             FOR UPDATE SKIP LOCKED
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let Some(slot_id) = slot_opt else {
            let _ = tx.rollback().await;
            return Ok(ClaimAttempt::Empty);
        };

        // Canonical lock step 2: select oldest eligible QUEUED run authorized for this runner.
        let run_opt = sqlx::query(
            "SELECT r.id, r.org_id, r.project_id, r.rule_version_id, r.target_version_id,
                    r.owner_actor_version_id, r.challenger_actor_version_id, r.deployment_id,
                    r.concurrency_target_key, r.plan_hash
             FROM verifystack.runs r
             JOIN verifystack.runner_assignments ra
               ON ra.runner_id = $1
              AND ra.org_id = r.org_id
              AND ra.project_id = r.project_id
              AND ra.target_version_id = r.target_version_id
             WHERE r.state = 'QUEUED'
               AND r.is_synthetic = false
               AND r.queue_expires_at > pg_catalog.now()
               AND ra.active = true
               AND ra.revoked_at IS NULL
               AND ra.expires_at > pg_catalog.now()
               AND EXISTS (
                   SELECT 1 FROM verifystack.target_approvals ta
                   WHERE ta.project_id = r.project_id
                     AND ta.target_version_id = r.target_version_id
                     AND ta.revoked_at IS NULL
                     AND ta.expires_at > pg_catalog.now()
               )
               AND EXISTS (
                   SELECT 1 FROM verifystack.rule_version_approvals rva
                   WHERE rva.project_id = r.project_id
                     AND rva.rule_version_id = r.rule_version_id
                     AND rva.revoked_at IS NULL
               )
               AND NOT EXISTS (
                   SELECT 1 FROM verifystack.active_target_slots ats
                   WHERE ats.concurrency_target_key = r.concurrency_target_key
               )
             ORDER BY r.created_at ASC, r.id ASC
             FOR UPDATE OF r SKIP LOCKED
             LIMIT 1",
        )
        .bind(runner.runner_id().as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let Some(run_row) = run_opt else {
            let _ = tx.rollback().await;
            return Ok(ClaimAttempt::Empty);
        };

        let run_id: Uuid = run_row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?;
        let org_id: Uuid = run_row
            .try_get("org_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let project_id: Uuid = run_row
            .try_get("project_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let rule_version_id: Uuid = run_row
            .try_get("rule_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let target_version_id: Uuid = run_row
            .try_get("target_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let owner_actor_id: Uuid = run_row
            .try_get("owner_actor_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let challenger_actor_id: Uuid = run_row
            .try_get("challenger_actor_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let deployment_id: Uuid = run_row
            .try_get("deployment_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let concurrency_target_key: String = run_row
            .try_get("concurrency_target_key")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let plan_hash: String = run_row
            .try_get("plan_hash")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        // Canonical lock step 3: acquire global per-target lock (`MAX_ACTIVE_PER_TARGET = 1`).
        let target_locked: Option<String> = sqlx::query_scalar(
            "INSERT INTO verifystack.active_target_slots (concurrency_target_key, run_id)
             VALUES ($1, $2)
             ON CONFLICT (concurrency_target_key) DO NOTHING
             RETURNING concurrency_target_key",
        )
        .bind(&concurrency_target_key)
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        if target_locked.is_none() {
            let _ = tx.rollback().await;
            return Ok(ClaimAttempt::TargetSlotContended);
        }

        let attempt_id = Uuid::new_v4();
        let timing_row = sqlx::query(
            "UPDATE verifystack.runs
             SET state = 'RUNNING',
                 worker_id = $2,
                 attempt_id = $3,
                 claimed_at = pg_catalog.now(),
                 lease_expires_at = pg_catalog.now() + ($4::int8 * interval '1 second'),
                 deadline_at = pg_catalog.now() + ($5::int8 * interval '1 second')
             WHERE id = $1 AND state = 'QUEUED'
             RETURNING lease_expires_at, deadline_at",
        )
        .bind(run_id)
        .bind(runner.runner_id().as_str())
        .bind(attempt_id)
        .bind(DEFAULT_LEASE_SECONDS)
        .bind(DEFAULT_RUN_TIMEOUT_SECONDS)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let lease_expires_at: OffsetDateTime = timing_row
            .try_get("lease_expires_at")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let deadline_at: OffsetDateTime = timing_row
            .try_get("deadline_at")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        sqlx::query(
            "UPDATE verifystack.execution_slots
             SET assigned_run_id = $2
             WHERE slot_id = $1 AND assigned_run_id IS NULL",
        )
        .bind(slot_id)
        .bind(run_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let tgt_row = sqlx::query(
            "SELECT profile, origin, policy_json
             FROM verifystack.target_versions
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(target_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let owner_row = sqlx::query(
            "SELECT secret_ref, expected_subject, expected_tenant
             FROM verifystack.actor_versions
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(owner_actor_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let chall_row = sqlx::query(
            "SELECT secret_ref, expected_subject, expected_tenant
             FROM verifystack.actor_versions
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(challenger_actor_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let rule_row = sqlx::query(
            "SELECT rule_json, sha256
             FROM verifystack.rule_versions
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(rule_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let expected_deployment_revision: String = sqlx::query_scalar(
            "SELECT revision FROM verifystack.deployments WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(deployment_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        insert_audit_event(
            &mut tx,
            org_id,
            Some(project_id),
            runner.runner_id().as_str(),
            "run.claimed",
            &format!("run:{run_id}"),
            json!({
                "attempt_id": attempt_id,
                "slot_id": slot_id,
            }),
        )
        .await?;

        tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;

        Ok(ClaimAttempt::Claimed(Box::new(ClaimedJob {
            run_id,
            org_id,
            project_id,
            attempt_id,
            slot_id,
            target_version_id,
            target_profile: tgt_row
                .try_get("profile")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            target_origin: tgt_row
                .try_get("origin")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            target_policy_json: tgt_row
                .try_get("policy_json")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            owner_actor_secret_ref: owner_row
                .try_get("secret_ref")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            owner_expected_subject: owner_row
                .try_get("expected_subject")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            owner_expected_tenant: owner_row
                .try_get("expected_tenant")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            challenger_actor_secret_ref: chall_row
                .try_get("secret_ref")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            challenger_expected_subject: chall_row
                .try_get("expected_subject")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            challenger_expected_tenant: chall_row
                .try_get("expected_tenant")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_json: rule_row
                .try_get("rule_json")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_sha256: rule_row
                .try_get("sha256")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            plan_hash,
            expected_deployment_revision,
            lease_expires_at,
            deadline_at,
        })))
    }

    /// Renews a `RUNNING` attempt's lease (`LEAST(now + 15s, deadline_at)`) under fencing checks.
    pub async fn heartbeat_job(
        &self,
        runner: &RunnerPrincipal,
        run_id: Uuid,
        req: &HeartbeatRequest,
    ) -> Result<HeartbeatResponse, ApiError> {
        if !runner.allows(RunnerOperationScope::HeartbeatExecution) {
            return Err(ApiError::Unauthorized(AuthorizationError::Forbidden));
        }

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::WorkerClaim {
                runner_id: runner.runner_id().as_str(),
                org_id: None,
                project_id: None,
            },
        )
        .await?;

        let row = sqlx::query(
            "SELECT org_id, project_id, target_version_id, state::text AS state,
                    worker_id, attempt_id, lease_expires_at, deadline_at,
                    pg_catalog.now() AS db_now
             FROM verifystack.runs
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
        .ok_or(ApiError::NotFound)?;

        let org_id: Uuid = row.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?;
        let project_id: Uuid = row
            .try_get("project_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let target_version_id: Uuid = row
            .try_get("target_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let state: String = row.try_get("state").map_err(|e| sanitize_sqlx_error(&e))?;
        let worker_id: Option<String> = row
            .try_get("worker_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let attempt_id: Option<Uuid> = row
            .try_get("attempt_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let lease_expires_at: Option<OffsetDateTime> = row
            .try_get("lease_expires_at")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let deadline_at: Option<OffsetDateTime> = row
            .try_get("deadline_at")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let db_now: OffsetDateTime = row.try_get("db_now").map_err(|e| sanitize_sqlx_error(&e))?;

        let (Some(lease_exp), Some(deadline)) = (lease_expires_at, deadline_at) else {
            return Err(ApiError::Conflict("run does not hold active lease"));
        };
        if state != "RUNNING"
            || worker_id.as_deref() != Some(runner.runner_id().as_str())
            || attempt_id != Some(req.attempt_id)
        {
            return Err(ApiError::Conflict(
                "heartbeat rejected due to attempt fencing or non-running state",
            ));
        }
        if db_now >= lease_exp || db_now >= deadline {
            return Err(ApiError::Conflict("run lease or deadline has expired"));
        }

        let active_runner: bool = sqlx::query_scalar(
            "SELECT verifystack.has_active_runner_access($1, $2, $3) AND EXISTS(
                SELECT 1 FROM verifystack.runner_assignments
                WHERE runner_id = $3 AND org_id = $1 AND project_id = $2
                  AND target_version_id = $4 AND active = true
                  AND revoked_at IS NULL AND expires_at > pg_catalog.now()
            )",
        )
        .bind(org_id)
        .bind(project_id)
        .bind(runner.runner_id().as_str())
        .bind(target_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        if !active_runner {
            return Err(ApiError::Unauthorized(AuthorizationError::Forbidden));
        }

        let new_lease: OffsetDateTime = sqlx::query_scalar(
            "UPDATE verifystack.runs
             SET lease_expires_at = LEAST(
                 pg_catalog.now() + ($2::int8 * interval '1 second'),
                 deadline_at
             )
             WHERE id = $1 AND state = 'RUNNING' AND attempt_id = $3
             RETURNING lease_expires_at",
        )
        .bind(run_id)
        .bind(DEFAULT_LEASE_SECONDS)
        .bind(req.attempt_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;

        Ok(HeartbeatResponse {
            run_id,
            attempt_id: req.attempt_id,
            lease_expires_at: new_lease,
            deadline_at: deadline,
        })
    }

    /// Atomically persists observations, recomputes verdict via `vs_core::evaluate`, writes
    /// `run_results` + canonical evidence hash, updates `runs`, releases global & target slots,
    /// and emits an audit event in ONE SQLx transaction (`W05.4`).
    pub async fn complete_job(
        &self,
        runner: &RunnerPrincipal,
        run_id: Uuid,
        req: &CompleteJobRequest,
    ) -> Result<CompleteJobResponse, ApiError> {
        if !runner.allows(RunnerOperationScope::SubmitExecutionObservations) {
            return Err(ApiError::Unauthorized(AuthorizationError::Forbidden));
        }

        validate_observation_submission(req)?;

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::WorkerClaim {
                runner_id: runner.runner_id().as_str(),
                org_id: None,
                project_id: None,
            },
        )
        .await?;

        // Lock run row FOR UPDATE first inside worker_claim scope.
        let run_row = sqlx::query(
            "SELECT org_id, project_id, rule_version_id, target_version_id,
                    owner_actor_version_id, challenger_actor_version_id, deployment_id,
                    cedar_policy_id, plan_hash, state::text AS state, worker_id, attempt_id,
                    claimed_at, created_at, lease_expires_at, deadline_at, pg_catalog.now() AS db_now
             FROM verifystack.runs
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(run_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
        .ok_or(ApiError::NotFound)?;

        let org_id: Uuid = run_row
            .try_get("org_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let project_id: Uuid = run_row
            .try_get("project_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let rule_version_id: Uuid = run_row
            .try_get("rule_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let target_version_id: Uuid = run_row
            .try_get("target_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let owner_actor_version_id: Uuid = run_row
            .try_get("owner_actor_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let challenger_actor_version_id: Uuid = run_row
            .try_get("challenger_actor_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let deployment_id: Uuid = run_row
            .try_get("deployment_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let cedar_policy_id: Option<Uuid> = run_row
            .try_get("cedar_policy_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let plan_hash: String = run_row
            .try_get("plan_hash")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let state: String = run_row
            .try_get("state")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let worker_id: Option<String> = run_row
            .try_get("worker_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let attempt_id: Option<Uuid> = run_row
            .try_get("attempt_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let claimed_at: Option<OffsetDateTime> = row_opt_ts(&run_row, "claimed_at")?;
        let created_at: OffsetDateTime = run_row
            .try_get("created_at")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let lease_expires_at: Option<OffsetDateTime> = row_opt_ts(&run_row, "lease_expires_at")?;
        let deadline_at: Option<OffsetDateTime> = row_opt_ts(&run_row, "deadline_at")?;
        let db_now: OffsetDateTime = run_row
            .try_get("db_now")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        let obs_digest = compute_observations_digest(&req.observations)?;
        let req_probes_canon = canonicalize_serializable(&req.observations.probes)
            .map_err(|_| ApiError::Unprocessable("probe observations cannot be canonicalized"))?;
        let req_probes_hash = sha256_hex(req_probes_canon.as_bytes());

        // Idempotent duplicate completion vs stale fencing check.
        if state != "RUNNING" {
            if attempt_id == Some(req.attempt_id)
                && worker_id.as_deref() == Some(runner.runner_id().as_str())
            {
                if let Some(existing) = fetch_existing_completion(
                    &mut tx,
                    run_id,
                    project_id,
                    req.attempt_id,
                    &obs_digest,
                    &req_probes_hash,
                )
                .await?
                {
                    let _ = tx.commit().await;
                    return Ok(existing);
                }
            }
            return Err(ApiError::Conflict(
                "run is not in RUNNING state or completion attempt conflicts",
            ));
        }

        if worker_id.as_deref() != Some(runner.runner_id().as_str())
            || attempt_id != Some(req.attempt_id)
        {
            return Err(ApiError::Conflict(
                "fenced attempt_id or mismatched runner identity",
            ));
        }

        let (Some(lease_exp), Some(deadline)) = (lease_expires_at, deadline_at) else {
            return Err(ApiError::Conflict("active lease metadata missing"));
        };
        if db_now >= lease_exp || db_now >= deadline {
            return Err(ApiError::Conflict(
                "lease or execution deadline already expired",
            ));
        }

        // Load approved rule & plan to verify probe identities and recompute verdict authoritatively.
        let rule_row = sqlx::query(
            "SELECT rule_json, sha256 FROM verifystack.rule_versions WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(rule_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;
        let rule_json: Value = rule_row
            .try_get("rule_json")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let rule_sha256: String = rule_row
            .try_get("sha256")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let rule_bytes = serde_json::to_vec(&rule_json)
            .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;
        let rule = TenantIsolationRule::from_json_bytes(&rule_bytes)
            .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;
        let plan = ExecutionPlan::from_rule(&rule)
            .and_then(|p| p.with_rule_sha256(rule_sha256.clone()))
            .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;

        validate_probes_against_plan(&plan, &req.observations)?;

        // Re-check runner assignment, target approval, and rule approval before trusting non-failing context.
        let runner_ok: bool = sqlx::query_scalar(
            "SELECT verifystack.has_active_runner_access($1, $2, $3) AND EXISTS(
                SELECT 1 FROM verifystack.runner_assignments
                WHERE runner_id = $3 AND org_id = $1 AND project_id = $2
                  AND target_version_id = $4 AND active = true
                  AND revoked_at IS NULL AND expires_at > pg_catalog.now()
            )",
        )
        .bind(org_id)
        .bind(project_id)
        .bind(runner.runner_id().as_str())
        .bind(target_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        if !runner_ok {
            return Err(ApiError::Unauthorized(AuthorizationError::Forbidden));
        }

        let approvals_still_active: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM verifystack.target_approvals
                WHERE project_id = $1 AND target_version_id = $2
                  AND revoked_at IS NULL AND expires_at > pg_catalog.now()
            ) AND EXISTS(
                SELECT 1 FROM verifystack.rule_version_approvals
                WHERE project_id = $1 AND rule_version_id = $3 AND revoked_at IS NULL
            )",
        )
        .bind(project_id)
        .bind(target_version_id)
        .bind(rule_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        let mut eval_obs = req.observations.clone();
        if !approvals_still_active {
            // Post-run approval/trust invalidation MUST prevent PASS while preserving observed P3 violations (`T46`).
            eval_obs.context.post = None;
        }

        // Authoritative deterministic verdict computation (`vs-runner` NEVER chooses PASS/FAIL).
        let mut verdict: VerificationResult = evaluate(&plan, &eval_obs);

        // Load deployment metadata + trusted actors + project Cedar policy for W06/W09 binding.
        let deploy_row = sqlx::query(
            "SELECT artifact_digest, revision, provenance_status::text AS provenance_status
             FROM verifystack.deployments
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(deployment_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;
        let dep_digest: String = deploy_row
            .try_get("artifact_digest")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let dep_revision: String = deploy_row
            .try_get("revision")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let dep_prov_raw: String = deploy_row
            .try_get("provenance_status")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let dep_provenance = match dep_prov_raw.as_str() {
            "trusted_controller" | "verified" => ProvenanceKind::Verified,
            "caller_declared" => ProvenanceKind::CallerDeclared,
            _ => ProvenanceKind::LocalUntrusted,
        };

        let owner_actor_row = sqlx::query(
            "SELECT expected_subject, expected_tenant
             FROM verifystack.actor_versions
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(owner_actor_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;
        let owner_subject: String = owner_actor_row
            .try_get("expected_subject")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let owner_tenant: String = owner_actor_row
            .try_get("expected_tenant")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        let chall_actor_row = sqlx::query(
            "SELECT expected_subject, expected_tenant
             FROM verifystack.actor_versions
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(challenger_actor_version_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;
        let chall_subject: String = chall_actor_row
            .try_get("expected_subject")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let chall_tenant: String = chall_actor_row
            .try_get("expected_tenant")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        let cedar_pkg = load_cedar_policy_for_run(&mut tx, project_id, cedar_policy_id).await?;
        let expected_cedar_sha =
            cedar_policy_sha256(&cedar_pkg.policy_text, &cedar_pkg.schema_json);
        let cedar_entity_input = CedarEntityInput {
            owner_actor: CedarActorMetadata {
                tenant_id: owner_tenant,
                subject: owner_subject.clone(),
                active: true,
            },
            challenger_actor: CedarActorMetadata {
                tenant_id: chall_tenant,
                subject: chall_subject.clone(),
                active: true,
            },
            owner_resource: CedarResourceMetadata {
                tenant_id: eval_obs
                    .context
                    .pre
                    .as_ref()
                    .map(|p| p.owner.tenant_id.clone())
                    .unwrap_or_else(|| "tenant_b".to_owned()),
                owner_subject,
                resource_id: rule.owner_path.as_str().to_owned(),
            },
            challenger_resource: CedarResourceMetadata {
                tenant_id: eval_obs
                    .context
                    .pre
                    .as_ref()
                    .map(|p| p.challenger.tenant_id.clone())
                    .unwrap_or_else(|| "tenant_a".to_owned()),
                owner_subject: chall_subject,
                resource_id: rule.challenger_path.as_str().to_owned(),
            },
        };

        let cedar_binding = match evaluate_tenant_isolation_policy(
            &cedar_pkg,
            project_id,
            Some(cedar_pkg.version),
            Some(&expected_cedar_sha),
            &cedar_entity_input,
        ) {
            Ok(report) => {
                if !report.expected_matches_isolation {
                    verdict.outcome = VerificationOutcome::Error;
                    verdict.reason = ReasonCode::InvalidContext;
                    verdict.blocks_release = true;
                } else if verdict.outcome == VerificationOutcome::Pass {
                    let p1_status = eval_obs.probes.first().and_then(|p| p.status).unwrap_or(0);
                    let p2_status = eval_obs.probes.get(1).and_then(|p| p.status).unwrap_or(0);
                    let p3_status = eval_obs.probes.get(2).and_then(|p| p.status).unwrap_or(0);
                    let p3_marker = eval_obs
                        .probes
                        .get(2)
                        .and_then(|p| p.protected_marker_seen)
                        .unwrap_or(false);
                    if !compare_cedar_with_observed(
                        &report, p1_status, p2_status, p3_status, p3_marker,
                    ) {
                        verdict.outcome = VerificationOutcome::Inconclusive;
                        verdict.reason = ReasonCode::InvalidContext;
                        verdict.blocks_release = true;
                    }
                }
                CedarEvidenceBinding {
                    policy_id: Some(cedar_pkg.policy_id),
                    policy_key: report.policy_key,
                    policy_version: report.policy_version,
                    policy_sha256: report.policy_sha256,
                    owner_decision: report.scenario.owner_own.as_str().to_owned(),
                    challenger_own_decision: report.scenario.challenger_own.as_str().to_owned(),
                    cross_tenant_decision: report.scenario.cross_tenant.as_str().to_owned(),
                    diagnostics_clean: report.diagnostics.is_empty() && report.schema_valid,
                }
            }
            Err(_) => {
                // Fail closed: Cedar evaluation/validation error MUST NEVER produce PASS.
                if verdict.outcome == VerificationOutcome::Pass {
                    verdict.outcome = VerificationOutcome::Error;
                    verdict.reason = ReasonCode::InvalidContext;
                    verdict.blocks_release = true;
                }
                CedarEvidenceBinding {
                    policy_id: Some(cedar_pkg.policy_id),
                    policy_key: cedar_pkg.policy_key.clone(),
                    policy_version: cedar_pkg.version,
                    policy_sha256: cedar_pkg.sha256.clone(),
                    owner_decision: CedarDecision::Deny.as_str().to_owned(),
                    challenger_own_decision: CedarDecision::Deny.as_str().to_owned(),
                    cross_tenant_decision: CedarDecision::Deny.as_str().to_owned(),
                    diagnostics_clean: false,
                }
            }
        };

        let outcome_str = verdict.outcome.as_str();
        let reason_str = verdict.reason.as_str().to_owned();

        // Insert sanitized probe observations (1..=5).
        for obs in &eval_obs.probes {
            let obs_val = serde_json::to_value(obs)
                .map_err(|_| ApiError::Unprocessable("observation serialization failed"))?;
            let obs_bytes = obs_val.to_string();
            if obs_bytes.len() > MAX_OBSERVATION_JSON_BYTES || contains_canary_pattern(&obs_bytes) {
                return Err(ApiError::PayloadTooLarge(
                    "probe observation exceeds 8192B or contains forbidden secret patterns",
                ));
            }
            sqlx::query(
                "INSERT INTO verifystack.probe_observations
                    (id, project_id, run_id, attempt_id, ordinal, sanitized_json)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(Uuid::new_v4())
            .bind(project_id)
            .bind(run_id)
            .bind(req.attempt_id)
            .bind(i16::from(obs.ordinal))
            .bind(obs_val)
            .execute(&mut *tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?;
        }

        let started_ts = claimed_at.unwrap_or(created_at);
        let started_at_str = started_ts
            .format(&Rfc3339)
            .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;
        let completed_at_str = if db_now >= started_ts {
            db_now
        } else {
            started_ts
        }
        .format(&Rfc3339)
        .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;

        let fixture_revision = eval_obs
            .context
            .pre
            .as_ref()
            .map(|c| c.owner.fixture_revision.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "fixture-v2".to_owned());

        let obs_entries: Vec<EvidenceObservationEntry> = eval_obs
            .probes
            .iter()
            .map(|p| EvidenceObservationEntry {
                ordinal: p.ordinal,
                status: p.status.unwrap_or(0),
                control_ok: p.control_ok,
                denial_match: p.denial_match,
                protected_marker_seen: p.protected_marker_seen,
                complete: p.inspection_complete,
                latency_ms: p.latency_ms,
                failure_kind: p.transport_error.map(|e| format!("{e:?}")),
            })
            .collect();

        let manifest = EvidenceManifestV2 {
            schema_version: 2,
            run_id,
            project_id,
            rule_version_id,
            rule_sha256: rule_sha256.clone(),
            plan_sha256: plan_hash.clone(),
            target_version_id,
            actor_versions: [owner_actor_version_id, challenger_actor_version_id],
            deployment: DeploymentEvidenceMeta {
                deployment_id: Some(deployment_id),
                artifact_digest: dep_digest,
                revision: dep_revision,
                provenance: dep_provenance,
            },
            fixture_revision,
            runner_image_digest:
                "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
            cedar: Some(cedar_binding),
            context: EvidenceContextSummary {
                pre_valid: verdict.context_pre_valid,
                post_valid: verdict.context_post_valid,
                distinct_tenants: verdict.distinct_tenants,
                revision_stable: verdict.revision_stable,
            },
            observations: obs_entries,
            outcome: verdict.outcome,
            reason: verdict.reason,
            observed_violation: verdict.observed_violation,
            scope: "Specified actors, fixtures, rule and deployment only".to_owned(),
            started_at: started_at_str,
            completed_at: completed_at_str,
        };
        let envelope = EvidenceEnvelope::seal(manifest)
            .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;
        let evidence_json = serde_json::to_value(&envelope.manifest)
            .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;
        let evidence_hash = envelope.evidence_hash;

        sqlx::query(
            "INSERT INTO verifystack.run_results
                (run_id, project_id, attempt_id, outcome, reason, observed_violation,
                 evidence_json, evidence_hash, signing_status)
             VALUES ($1, $2, $3, $4::verifystack.verification_outcome, $5, $6, $7, $8, 'unsigned')",
        )
        .bind(run_id)
        .bind(project_id)
        .bind(req.attempt_id)
        .bind(outcome_str)
        .bind(&reason_str)
        .bind(verdict.observed_violation)
        .bind(&evidence_json)
        .bind(&evidence_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        sqlx::query(
            "UPDATE verifystack.runs
             SET state = $2::verifystack.run_state,
                 terminal_reason = $3,
                 terminal_at = pg_catalog.now()
             WHERE id = $1 AND state = 'RUNNING' AND attempt_id = $4",
        )
        .bind(run_id)
        .bind(outcome_str)
        .bind(&reason_str)
        .bind(req.attempt_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        release_slots_in_tx(&mut tx, run_id).await?;

        insert_audit_event(
            &mut tx,
            org_id,
            Some(project_id),
            runner.runner_id().as_str(),
            "run.completed",
            &format!("run:{run_id}"),
            json!({
                "attempt_id": req.attempt_id,
                "outcome": outcome_str,
                "reason": reason_str,
                "observed_violation": verdict.observed_violation,
                "evidence_hash": evidence_hash,
            }),
        )
        .await?;

        tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;

        Ok(CompleteJobResponse {
            run_id,
            attempt_id: req.attempt_id,
            outcome: outcome_str.to_owned(),
            reason: reason_str,
            observed_violation: verdict.observed_violation,
            evidence_hash,
            idempotent_replay: false,
        })
    }

    async fn resolve_run_scope(&self, run_id: Uuid) -> Result<Option<(Uuid, Uuid)>, ApiError> {
        // Resolve run ownership in narrow single-row `auth_lookup` scope; caller authorization
        // is immediately enforced via `authorize_project_action` before any run data is returned.
        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::AuthLookup {
                lookup_issuer: None,
                lookup_subject: None,
                lookup_revoked_key: None,
                lookup_ci_token_id: None,
                lookup_runner_id: None,
                lookup_target_id: None,
                lookup_run_id: Some(run_id),
                org_id: None,
                project_id: None,
                user_id: None,
            },
        )
        .await?;
        let row_opt = sqlx::query("SELECT org_id, project_id FROM verifystack.runs WHERE id = $1")
            .bind(run_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let _ = tx.commit().await;
        match row_opt {
            Some(r) => {
                let org_id: Uuid = r.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?;
                let project_id: Uuid = r
                    .try_get("project_id")
                    .map_err(|e| sanitize_sqlx_error(&e))?;
                Ok(Some((org_id, project_id)))
            }
            None => Ok(None),
        }
    }
}

pub(crate) async fn release_slots_in_tx(
    tx: &mut Transaction<'static, Postgres>,
    run_id: Uuid,
) -> Result<(), DatabaseError> {
    sqlx::query(
        "UPDATE verifystack.execution_slots
         SET assigned_run_id = NULL
         WHERE assigned_run_id = $1",
    )
    .bind(run_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    sqlx::query("DELETE FROM verifystack.active_target_slots WHERE run_id = $1")
        .bind(run_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

    Ok(())
}

async fn fetch_existing_completion(
    tx: &mut Transaction<'static, Postgres>,
    run_id: Uuid,
    project_id: Uuid,
    attempt_id: Uuid,
    obs_digest: &str,
    req_probes_hash: &str,
) -> Result<Option<CompleteJobResponse>, ApiError> {
    let row_opt = sqlx::query(
        "SELECT outcome::text AS outcome, reason, observed_violation, evidence_hash, evidence_json
         FROM verifystack.run_results
         WHERE run_id = $1 AND project_id = $2 AND attempt_id = $3",
    )
    .bind(run_id)
    .bind(project_id)
    .bind(attempt_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    let Some(row) = row_opt else {
        return Ok(None);
    };
    let evidence_json: Value = row
        .try_get("evidence_json")
        .map_err(|e| sanitize_sqlx_error(&e))?;

    // Compare against stored probe_observations rows first (ManifestV2 omits observations_digest),
    // falling back to legacy `observations_digest` if present.
    let obs_rows = sqlx::query(
        "SELECT sanitized_json
         FROM verifystack.probe_observations
         WHERE run_id = $1 AND project_id = $2 AND attempt_id = $3
         ORDER BY ordinal ASC",
    )
    .bind(run_id)
    .bind(project_id)
    .bind(attempt_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    let matches_stored = if !obs_rows.is_empty() {
        let mut stored_probes = Vec::with_capacity(obs_rows.len());
        for obs_row in obs_rows {
            let val: Value = obs_row
                .try_get("sanitized_json")
                .map_err(|e| sanitize_sqlx_error(&e))?;
            let probe: ProbeObservation = serde_json::from_value(val)
                .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;
            stored_probes.push(probe);
        }
        let stored_canon = canonicalize_serializable(&stored_probes)
            .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;
        let stored_probe_hash = sha256_hex(stored_canon.as_bytes());
        stored_probe_hash == req_probes_hash
    } else {
        let existing_digest = evidence_json
            .get("observations_digest")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        existing_digest == obs_digest
    };

    if !matches_stored {
        return Err(ApiError::Conflict(
            "idempotent completion rejected: observations differ from recorded terminal result",
        ));
    }

    Ok(Some(CompleteJobResponse {
        run_id,
        attempt_id,
        outcome: row
            .try_get("outcome")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        reason: row.try_get("reason").map_err(|e| sanitize_sqlx_error(&e))?,
        observed_violation: row
            .try_get("observed_violation")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        evidence_hash: row
            .try_get("evidence_hash")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        idempotent_replay: true,
    }))
}

async fn fetch_run_by_idempotency(
    tx: &mut Transaction<'static, Postgres>,
    project_id: Uuid,
    idempotency_key: &str,
) -> Result<Option<(String, RunSummary)>, ApiError> {
    let row_opt = sqlx::query(
        "SELECT id, org_id, project_id, rule_version_id, target_version_id, deployment_id,
                request_hash, state::text AS state, attempt_id, terminal_reason,
                created_at, queue_expires_at, lease_expires_at, deadline_at, terminal_at
         FROM verifystack.runs
         WHERE project_id = $1 AND idempotency_key = $2",
    )
    .bind(project_id)
    .bind(idempotency_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    let Some(row) = row_opt else {
        return Ok(None);
    };
    let req_hash: String = row
        .try_get("request_hash")
        .map_err(|e| sanitize_sqlx_error(&e))?;
    let summary = row_to_run_summary(&row)?;
    Ok(Some((req_hash, summary)))
}

fn validate_idempotency_key(key: &str) -> Result<(), ApiError> {
    if key.is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "idempotency_key must be 1..=128 non-control characters",
        ));
    }
    Ok(())
}

fn compute_request_hash_with_cedar(
    project_id: Uuid,
    req: &CreateRunRequest,
    plan_hash: &str,
    cedar_policy_id: Option<Uuid>,
) -> Result<String, ApiError> {
    let payload = if let Some(cp_id) = cedar_policy_id {
        json!({
            "project_id": project_id,
            "org_id": req.org_id,
            "rule_version_id": req.rule_version_id,
            "target_version_id": req.target_version_id,
            "owner_actor_version_id": req.owner_actor_version_id,
            "challenger_actor_version_id": req.challenger_actor_version_id,
            "deployment_id": req.deployment_id,
            "plan_hash": plan_hash,
            "cedar_policy_id": cp_id,
        })
    } else {
        json!({
            "project_id": project_id,
            "org_id": req.org_id,
            "rule_version_id": req.rule_version_id,
            "target_version_id": req.target_version_id,
            "owner_actor_version_id": req.owner_actor_version_id,
            "challenger_actor_version_id": req.challenger_actor_version_id,
            "deployment_id": req.deployment_id,
            "plan_hash": plan_hash,
        })
    };
    let canon = canonicalize_serializable(&payload)
        .map_err(|_| ApiError::Unprocessable("failed to canonicalize run request"))?;
    Ok(sha256_hex(canon.as_bytes()))
}

async fn load_cedar_policy_for_run(
    tx: &mut Transaction<'static, Postgres>,
    project_id: Uuid,
    cedar_policy_id: Option<Uuid>,
) -> Result<CedarPolicyPackage, ApiError> {
    let row_opt = if let Some(cp_id) = cedar_policy_id {
        Some(
            sqlx::query(
                "SELECT id, project_id, policy_key, version, policy_text, schema_json, sha256
                 FROM verifystack.cedar_policies
                 WHERE project_id = $1 AND id = $2",
            )
            .bind(project_id)
            .bind(cp_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?
            .ok_or(ApiError::Unprocessable(
                "bound cedar_policy_id not found in project",
            ))?,
        )
    } else {
        sqlx::query(
            "SELECT id, project_id, policy_key, version, policy_text, schema_json, sha256
             FROM verifystack.cedar_policies
             WHERE project_id = $1
             ORDER BY created_at DESC, version DESC
             LIMIT 1",
        )
        .bind(project_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?
    };

    if let Some(row) = row_opt {
        return Ok(CedarPolicyPackage {
            policy_id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
            project_id: row
                .try_get("project_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            policy_key: row
                .try_get("policy_key")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            version: row
                .try_get("version")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            policy_text: row
                .try_get("policy_text")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            schema_json: row
                .try_get("schema_json")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            sha256: row.try_get("sha256").map_err(|e| sanitize_sqlx_error(&e))?,
        });
    }

    let schema_json: Value = serde_json::from_str(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON)
        .map_err(|_| ApiError::Database(DatabaseError::IntegrityViolation))?;
    let sha256 = cedar_policy_sha256(DEFAULT_TENANT_ISOLATION_POLICY, &schema_json);
    Ok(CedarPolicyPackage {
        policy_id: Uuid::nil(),
        project_id,
        policy_key: "default-tenant-isolation".to_owned(),
        version: 1,
        policy_text: DEFAULT_TENANT_ISOLATION_POLICY.to_owned(),
        schema_json,
        sha256,
    })
}

fn validate_observation_submission(req: &CompleteJobRequest) -> Result<(), ApiError> {
    if req.observations.attempt_id.as_deref() != Some(&req.attempt_id.to_string()) {
        return Err(ApiError::Unprocessable(
            "observations.attempt_id must match request attempt_id",
        ));
    }
    if req.observations.probes.len() > 5 {
        return Err(ApiError::Unprocessable(
            "at most 5 probe observations allowed",
        ));
    }
    let serialized = serde_json::to_string(&req.observations)
        .map_err(|_| ApiError::Unprocessable("invalid observation structure"))?;
    if serialized.len() > 65_536 {
        return Err(ApiError::PayloadTooLarge(
            "observation payload exceeds 64 KiB",
        ));
    }
    if contains_canary_pattern(&serialized) {
        return Err(ApiError::Unprocessable(
            "observation payload contains disallowed secret or credential patterns",
        ));
    }
    let mut seen_ordinals = BTreeSet::new();
    for probe in &req.observations.probes {
        if !(1..=5).contains(&probe.ordinal) || !seen_ordinals.insert(probe.ordinal) {
            return Err(ApiError::Unprocessable(
                "probe ordinals must be unique values in 1..=5",
            ));
        }
    }
    Ok(())
}

fn validate_probes_against_plan(
    plan: &ExecutionPlan,
    obs: &RunObservations,
) -> Result<(), ApiError> {
    for probe in &obs.probes {
        let Some(planned) = plan.probes.iter().find(|p| p.ordinal == probe.ordinal) else {
            return Err(ApiError::Unprocessable(
                "probe ordinal not in execution plan",
            ));
        };
        if probe.actor != planned.actor || probe.kind != planned.kind {
            return Err(ApiError::Unprocessable(
                "probe actor or kind does not match planned step",
            ));
        }
    }
    Ok(())
}

fn compute_observations_digest(obs: &RunObservations) -> Result<String, ApiError> {
    let canon = canonicalize_serializable(obs)
        .map_err(|_| ApiError::Unprocessable("observations cannot be canonicalized"))?;
    Ok(sha256_hex(canon.as_bytes()))
}

fn contains_canary_pattern(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("bearer ")
        || lower.contains("synthetic-local-")
        || lower.contains("vs_ci_")
        || lower.contains("vs_run_")
        || lower.contains("authorization:")
}

fn map_queue_insert_error(err: &sqlx::Error) -> ApiError {
    if let sqlx::Error::Database(db_err) = err {
        if db_err.code().as_deref() == Some("53400") {
            return ApiError::Database(DatabaseError::QueueCapacityExceeded);
        }
    }
    ApiError::Database(sanitize_sqlx_error(err))
}

fn row_to_dashboard_summary(
    scope_id: Uuid,
    row: &sqlx::postgres::PgRow,
) -> Result<DashboardSummary, ApiError> {
    Ok(DashboardSummary {
        scope_id,
        total_runs: row
            .try_get("total_runs")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        pass_count: row
            .try_get("pass_count")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        fail_count: row
            .try_get("fail_count")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        inconclusive_count: row
            .try_get("inconclusive_count")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        error_count: row
            .try_get("error_count")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        queued_count: row
            .try_get("queued_count")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        running_count: row
            .try_get("running_count")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        last_run_at: row
            .try_get("last_run_at")
            .map_err(|e| sanitize_sqlx_error(&e))?,
    })
}

fn row_opt_ts(row: &sqlx::postgres::PgRow, col: &str) -> Result<Option<OffsetDateTime>, ApiError> {
    row.try_get(col)
        .map_err(|e| ApiError::Database(sanitize_sqlx_error(&e)))
}

fn row_to_run_summary(row: &sqlx::postgres::PgRow) -> Result<RunSummary, ApiError> {
    Ok(RunSummary {
        run_id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
        org_id: row.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?,
        project_id: row
            .try_get("project_id")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        rule_version_id: row
            .try_get("rule_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        target_version_id: row
            .try_get("target_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        deployment_id: row
            .try_get("deployment_id")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        state: row.try_get("state").map_err(|e| sanitize_sqlx_error(&e))?,
        attempt_id: row
            .try_get("attempt_id")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        terminal_reason: row
            .try_get("terminal_reason")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        queue_expires_at: row
            .try_get("queue_expires_at")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        lease_expires_at: row
            .try_get("lease_expires_at")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        deadline_at: row
            .try_get("deadline_at")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        terminal_at: row
            .try_get("terminal_at")
            .map_err(|e| sanitize_sqlx_error(&e))?,
    })
}

fn row_to_run_result_summary(row: &sqlx::postgres::PgRow) -> Result<RunResultSummary, ApiError> {
    Ok(RunResultSummary {
        run_id: row.try_get("run_id").map_err(|e| sanitize_sqlx_error(&e))?,
        attempt_id: row
            .try_get("attempt_id")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        outcome: row
            .try_get("outcome")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        reason: row.try_get("reason").map_err(|e| sanitize_sqlx_error(&e))?,
        observed_violation: row
            .try_get("observed_violation")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        evidence_hash: row
            .try_get("evidence_hash")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        signing_status: row
            .try_get("signing_status")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        evidence_json: row
            .try_get("evidence_json")
            .map_err(|e| sanitize_sqlx_error(&e))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| sanitize_sqlx_error(&e))?,
    })
}

fn encode_cursor(ts: OffsetDateTime, id: Uuid) -> String {
    let nanos = ts.unix_timestamp_nanos();
    format!("{nanos}:{id}")
}

fn decode_cursor(raw: &str) -> Result<(OffsetDateTime, Uuid), ApiError> {
    let (ts_part, id_part) = raw
        .split_once(':')
        .ok_or(ApiError::BadRequest("malformed pagination cursor"))?;
    let nanos: i128 = ts_part
        .parse()
        .map_err(|_| ApiError::BadRequest("malformed cursor timestamp"))?;
    let ts = OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_| ApiError::BadRequest("cursor timestamp out of range"))?;
    let id = Uuid::parse_str(id_part).map_err(|_| ApiError::BadRequest("malformed cursor id"))?;
    Ok((ts, id))
}

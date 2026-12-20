use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use vs_core::{
    cedar_policy_sha256, validate_cedar_policy_and_schema, TenantIsolationRule, VerificationOutcome,
};
use vs_evidence::{
    canonical_rule_and_hash, evaluate_release_gate, is_valid_digest, is_valid_sha256_hex,
    EvidenceEnvelope, EvidenceManifestV2, MandatoryRuleExpectation, ProvenanceKind,
    RegistryRuleState, ReleaseDecision, ReleaseGateReport, RuleCoverageEntry,
    RuleRunEvidenceRecord,
};

use crate::db::sanitize_sqlx_error;
use crate::error::{ApiError, AuthorizationError, DatabaseError};
use crate::pg_auth::{insert_audit_event, PgAuthorizationBackend, PgTxContext, PgTxScope};
use crate::principal::{
    ApprovalContext, AuthenticatedPrincipal, OrganizationScope, Permission, ProjectScope,
};
use crate::queue::ProjectListItem;

const DEFAULT_FRESHNESS_WINDOW_SECS: i64 = 900;

#[derive(Debug, Clone, Serialize)]
pub struct AccessibleProjectItem {
    pub project_id: Uuid,
    pub org_id: Uuid,
    pub slug: String,
    pub name: String,
    pub status: String,
    pub role: String,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeProfileResponse {
    pub principal_type: &'static str,
    pub subject: String,
    pub issuer: String,
    pub user_id: Option<Uuid>,
    pub active_org_id: Option<Uuid>,
    pub active_project_id: Option<Uuid>,
    pub projects: Vec<AccessibleProjectItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleItem {
    pub rule_id: Uuid,
    pub rule_version_id: Uuid,
    pub project_id: Uuid,
    pub rule_key: String,
    pub title: String,
    pub version: i32,
    pub sha256: String,
    pub approved: bool,
    pub rule_json: Value,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetItem {
    pub target_version_id: Uuid,
    pub project_id: Uuid,
    pub target_key: String,
    pub version: i32,
    pub profile: String,
    pub origin: String,
    pub policy_json: Value,
    pub hash: String,
    pub approved: bool,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActorItem {
    pub actor_version_id: Uuid,
    pub project_id: Uuid,
    pub alias: String,
    pub version: i32,
    pub provider: String,
    pub expected_subject: String,
    pub expected_tenant: String,
    pub status: String,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunnerItem {
    pub runner_id: String,
    pub status: String,
    pub target_version_id: Uuid,
    pub expires_at: OffsetDateTime,
    pub active_run_id: Option<Uuid>,
    pub last_heartbeat_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeploymentItem {
    pub deployment_id: Uuid,
    pub project_id: Uuid,
    pub target_version_id: Uuid,
    pub artifact_digest: String,
    pub revision: String,
    pub source: String,
    pub provenance_status: String,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDeploymentRequest {
    pub target_version_id: Uuid,
    pub artifact_digest: String,
    pub revision: String,
    pub source: String,
    #[serde(default)]
    pub provenance_status: Option<String>,
    #[serde(default)]
    pub mandatory_rule_version_ids: Vec<Uuid>,
    #[serde(default)]
    pub cedar_policy_id: Option<Uuid>,
    #[serde(default)]
    pub freshness_window_seconds: Option<i32>,
    #[serde(default)]
    pub require_signature: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CedarPolicyItem {
    pub cedar_policy_id: Uuid,
    pub project_id: Uuid,
    pub policy_key: String,
    pub version: i32,
    pub policy_text: String,
    pub schema_json: Value,
    pub sha256: String,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCedarPolicyRequest {
    pub policy_key: String,
    pub policy_text: String,
    pub schema_json: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceListItem {
    pub run_id: Uuid,
    pub attempt_id: Option<Uuid>,
    pub rule_key: String,
    pub rule_sha256: String,
    pub release: String,
    pub outcome: String,
    pub reason: String,
    pub observed_violation: bool,
    pub evidence_hash: String,
    pub signing_status: String,
    pub evidence_json: Value,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseGateApiResponse {
    pub project_id: Uuid,
    pub deployment_id: Uuid,
    pub target_version_id: Uuid,
    pub revision: String,
    pub artifact_digest: String,
    pub provenance_status: String,
    pub decision: ReleaseDecision,
    pub status: &'static str,
    pub promotable: bool,
    pub mandatory_rule_count: usize,
    pub passing_rule_count: usize,
    pub blocking_reasons: Vec<String>,
    pub rules: Vec<RuleCoverageEntry>,
    pub coverage: Vec<RuleCoverageEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveRuleVersionRequest {
    pub approval_ref: String,
}

/// Resolves authenticated principal identity & accessible active projects under RLS.
pub async fn get_me_profile(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
) -> Result<MeProfileResponse, ApiError> {
    match principal {
        AuthenticatedPrincipal::Human(human) => {
            let user_id = pg_auth.verify_human_active(human).await?;
            let mut tx = PgTxContext::begin(pool, PgTxScope::UserDiscovery { user_id }).await?;

            let rows = sqlx::query(
                "SELECT project_id, org_id, slug, name, status, role, created_at
                 FROM verifystack.list_user_accessible_projects($1)",
            )
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?;
            let _ = tx.commit().await;

            let mut projects = Vec::with_capacity(rows.len());
            for row in rows {
                projects.push(AccessibleProjectItem {
                    project_id: row
                        .try_get("project_id")
                        .map_err(|e| sanitize_sqlx_error(&e))?,
                    org_id: row.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?,
                    slug: row.try_get("slug").map_err(|e| sanitize_sqlx_error(&e))?,
                    name: row.try_get("name").map_err(|e| sanitize_sqlx_error(&e))?,
                    status: row.try_get("status").map_err(|e| sanitize_sqlx_error(&e))?,
                    role: row.try_get("role").map_err(|e| sanitize_sqlx_error(&e))?,
                    created_at: row
                        .try_get("created_at")
                        .map_err(|e| sanitize_sqlx_error(&e))?,
                });
            }

            let active_org_id = projects.first().map(|p| p.org_id);
            let active_project_id = projects.first().map(|p| p.project_id);

            Ok(MeProfileResponse {
                principal_type: "human",
                subject: human.subject().to_owned(),
                issuer: human.issuer().to_owned(),
                user_id: Some(user_id),
                active_org_id,
                active_project_id,
                projects,
            })
        }
        AuthenticatedPrincipal::Ci(ci) => {
            let org_id = Uuid::parse_str(ci.org_id().as_str()).map_err(|_| ApiError::NotFound)?;
            let project_id =
                Uuid::parse_str(ci.project_id().as_str()).map_err(|_| ApiError::NotFound)?;
            let mut tx = PgTxContext::begin(
                pool,
                PgTxScope::TenantOp {
                    principal,
                    org_id,
                    project_id,
                    user_id: None,
                },
            )
            .await?;
            let row = sqlx::query(
                "SELECT id, org_id, slug, name, status::text AS status, created_at
                 FROM verifystack.projects
                 WHERE id = $1 AND org_id = $2",
            )
            .bind(project_id)
            .bind(org_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?
            .ok_or(ApiError::NotFound)?;
            let _ = tx.commit().await;

            let item = AccessibleProjectItem {
                project_id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
                org_id: row.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?,
                slug: row.try_get("slug").map_err(|e| sanitize_sqlx_error(&e))?,
                name: row.try_get("name").map_err(|e| sanitize_sqlx_error(&e))?,
                status: row.try_get("status").map_err(|e| sanitize_sqlx_error(&e))?,
                role: "ci".to_owned(),
                created_at: row
                    .try_get("created_at")
                    .map_err(|e| sanitize_sqlx_error(&e))?,
            };
            Ok(MeProfileResponse {
                principal_type: "ci",
                subject: ci.token_id().to_owned(),
                issuer: "verifystack-ci".to_owned(),
                user_id: None,
                active_org_id: Some(org_id),
                active_project_id: Some(project_id),
                projects: vec![item],
            })
        }
        AuthenticatedPrincipal::Runner(_) => {
            Err(ApiError::Unauthorized(AuthorizationError::Forbidden))
        }
    }
}

/// Lists all accessible projects across orgs for the authenticated human or CI principal.
pub async fn list_accessible_projects(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
) -> Result<Vec<ProjectListItem>, ApiError> {
    let me = get_me_profile(pool, pg_auth, principal).await?;
    Ok(me
        .projects
        .into_iter()
        .map(|p| ProjectListItem {
            project_id: p.project_id,
            org_id: p.org_id,
            slug: p.slug,
            name: p.name,
            status: p.status,
            created_at: p.created_at,
        })
        .collect())
}

async fn authorize_project(
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    perm: Permission,
    now_epoch_secs: u64,
) -> Result<crate::pg_auth::AuthorizedTenantContext, ApiError> {
    let org_uuid = pg_auth
        .resolve_project_org(project_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let org_scope =
        OrganizationScope::parse(&org_uuid.to_string()).map_err(|_| ApiError::NotFound)?;
    let project_scope =
        ProjectScope::parse(&project_id.to_string()).map_err(|_| ApiError::NotFound)?;
    pg_auth
        .authorize_project_action(
            principal,
            perm,
            &ApprovalContext {
                org_id: org_scope,
                project_id: project_scope,
                resource_id: None,
                target_id: None,
                attempt_id: None,
                now_epoch_secs,
            },
        )
        .await
        .map_err(Into::into)
}

pub async fn list_project_rules(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    now_epoch_secs: u64,
) -> Result<Vec<RuleItem>, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ReadAuthorizedResults,
        now_epoch_secs,
    )
    .await?;

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let rows = sqlx::query(
        "SELECT DISTINCT ON (r.id)
                r.id AS rule_id,
                rv.id AS rule_version_id,
                r.project_id,
                r.rule_key,
                r.title,
                rv.version,
                rv.sha256,
                rv.rule_json,
                rv.created_at,
                EXISTS (
                    SELECT 1 FROM verifystack.rule_version_approvals rva
                    WHERE rva.project_id = rv.project_id
                      AND rva.rule_version_id = rv.id
                      AND rva.revoked_at IS NULL
                ) AS approved
         FROM verifystack.rules r
         JOIN verifystack.rule_versions rv
           ON rv.project_id = r.project_id
          AND rv.rule_id = r.id
         WHERE r.project_id = $1
         ORDER BY r.id, rv.version DESC",
    )
    .bind(project_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let _ = tx.commit().await;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(RuleItem {
            rule_id: row
                .try_get("rule_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_version_id: row
                .try_get("rule_version_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            project_id: row
                .try_get("project_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_key: row
                .try_get("rule_key")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            title: row.try_get("title").map_err(|e| sanitize_sqlx_error(&e))?,
            version: row
                .try_get("version")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            sha256: row.try_get("sha256").map_err(|e| sanitize_sqlx_error(&e))?,
            approved: row
                .try_get("approved")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_json: row
                .try_get("rule_json")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            created_at: row
                .try_get("created_at")
                .map_err(|e| sanitize_sqlx_error(&e))?,
        });
    }
    Ok(out)
}

pub async fn create_project_rule(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    raw_body: &[u8],
    now_epoch_secs: u64,
) -> Result<RuleItem, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::DraftRule,
        now_epoch_secs,
    )
    .await?;

    // Accept either a raw TenantIsolationRule JSON or `{ "title": "...", "rule": { ... }, "approve": bool }`.
    let mut title_override: Option<String> = None;
    let mut approve_requested = false;
    let rule_bytes_owned: Vec<u8>;
    let rule_bytes: &[u8] = if let Ok(wrapper) = serde_json::from_slice::<Value>(raw_body) {
        if wrapper.get("rule").is_some() {
            if let Some(obj) = wrapper.as_object() {
                for key in obj.keys() {
                    if !matches!(key.as_str(), "rule" | "title" | "approve") {
                        return Err(ApiError::Unprocessable(
                            "unexpected field in rule creation envelope",
                        ));
                    }
                }
            }
            title_override = wrapper
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            approve_requested = wrapper
                .get("approve")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            rule_bytes_owned = serde_json::to_vec(wrapper.get("rule").unwrap_or(&Value::Null))
                .map_err(|_| ApiError::Unprocessable("invalid rule payload"))?;
            &rule_bytes_owned
        } else {
            raw_body
        }
    } else {
        return Err(ApiError::Unprocessable("malformed JSON rule payload"));
    };

    let rule = TenantIsolationRule::from_json_bytes(rule_bytes)
        .map_err(|_| ApiError::Unprocessable("rule does not match supported schema v2"))?;
    let (canonical_rule, sha256) = canonical_rule_and_hash(&rule)
        .map_err(|_| ApiError::Unprocessable("rule canonicalization failed"))?;
    let rule_json: Value = serde_json::from_str(&canonical_rule)
        .map_err(|_| ApiError::Unprocessable("canonical rule JSON invalid"))?;

    let title = title_override.unwrap_or_else(|| format!("Rule {}", rule.rule_key.as_str()));
    if title.len() > 256 {
        return Err(ApiError::Unprocessable("rule title exceeds 256 characters"));
    }

    if approve_requested && authz.role != Some(crate::principal::Role::Admin) {
        return Err(ApiError::Unauthorized(AuthorizationError::Forbidden));
    }

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let existing_rule_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM verifystack.rules WHERE project_id = $1 AND rule_key = $2",
    )
    .bind(project_id)
    .bind(rule.rule_key.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    let rule_id = match existing_rule_id {
        Some(id) => id,
        None => {
            let new_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO verifystack.rules (id, project_id, rule_key, title)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(new_id)
            .bind(project_id)
            .bind(rule.rule_key.as_str())
            .bind(&title)
            .execute(&mut *tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?;
            new_id
        }
    };

    let next_version: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1
         FROM verifystack.rule_versions
         WHERE project_id = $1 AND rule_id = $2",
    )
    .bind(project_id)
    .bind(rule_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    let version_id = Uuid::new_v4();
    let row = sqlx::query(
        "INSERT INTO verifystack.rule_versions
            (id, project_id, rule_id, version, canonical_rule, rule_json, sha256, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING created_at",
    )
    .bind(version_id)
    .bind(project_id)
    .bind(rule_id)
    .bind(next_version)
    .bind(canonical_rule.as_bytes())
    .bind(&rule_json)
    .bind(&sha256)
    .bind(authz.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let created_at: OffsetDateTime = row
        .try_get("created_at")
        .map_err(|e| sanitize_sqlx_error(&e))?;

    let mut approved = false;
    if approve_requested {
        if let Some(uid) = authz.user_id {
            sqlx::query(
                "INSERT INTO verifystack.rule_version_approvals
                    (id, project_id, rule_version_id, approved_by, approval_ref)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(Uuid::new_v4())
            .bind(project_id)
            .bind(version_id)
            .bind(uid)
            .bind(format!("RULE-APPROVAL-{}", version_id.simple()))
            .execute(&mut *tx)
            .await
            .map_err(|e| sanitize_sqlx_error(&e))?;
            approved = true;
        }
    }

    insert_audit_event(
        &mut tx,
        authz.org_id,
        Some(project_id),
        &principal.audit_actor_ref(),
        "rule_version.created",
        &format!("rule_version:{version_id}"),
        json!({
            "rule_key": rule.rule_key.as_str(),
            "version": next_version,
            "sha256": sha256,
            "approved": approved,
        }),
    )
    .await?;

    tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;

    Ok(RuleItem {
        rule_id,
        rule_version_id: version_id,
        project_id,
        rule_key: rule.rule_key.as_str().to_owned(),
        title,
        version: next_version,
        sha256,
        approved,
        rule_json,
        created_at,
    })
}

pub async fn approve_rule_version(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    rule_version_id: Uuid,
    approval_ref: &str,
    now_epoch_secs: u64,
) -> Result<Value, ApiError> {
    let trimmed_ref = approval_ref.trim();
    if trimmed_ref.is_empty()
        || trimmed_ref.len() > 256
        || trimmed_ref.chars().any(char::is_control)
    {
        return Err(ApiError::Unprocessable("invalid approval_ref"));
    }

    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ApproveReleaseRule,
        now_epoch_secs,
    )
    .await?;
    let approver_uid = authz
        .user_id
        .ok_or(ApiError::Unauthorized(AuthorizationError::Forbidden))?;

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: Some(approver_uid),
        },
    )
    .await?;

    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM verifystack.rule_versions WHERE project_id = $1 AND id = $2)",
    )
    .bind(project_id)
    .bind(rule_version_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    if !exists {
        return Err(ApiError::NotFound);
    }

    let approval_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO verifystack.rule_version_approvals
            (id, project_id, rule_version_id, approved_by, approval_ref)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(approval_id)
    .bind(project_id)
    .bind(rule_version_id)
    .bind(approver_uid)
    .bind(trimmed_ref)
    .execute(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    insert_audit_event(
        &mut tx,
        authz.org_id,
        Some(project_id),
        &principal.audit_actor_ref(),
        "rule_version.approved",
        &format!("rule_version:{rule_version_id}"),
        json!({ "approval_id": approval_id, "approval_ref": trimmed_ref }),
    )
    .await?;

    tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;

    Ok(json!({
        "approval_id": approval_id,
        "rule_version_id": rule_version_id,
        "project_id": project_id,
        "approval_ref": trimmed_ref,
        "approved": true
    }))
}

pub async fn list_project_targets(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    now_epoch_secs: u64,
) -> Result<Vec<TargetItem>, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ReadAuthorizedResults,
        now_epoch_secs,
    )
    .await?;

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let rows = sqlx::query(
        "SELECT tv.id, tv.project_id, tv.target_key, tv.version, tv.profile, tv.origin,
                tv.policy_json, tv.hash, tv.created_at,
                EXISTS (
                    SELECT 1 FROM verifystack.target_approvals ta
                    WHERE ta.project_id = tv.project_id
                      AND ta.target_version_id = tv.id
                      AND ta.revoked_at IS NULL
                      AND ta.expires_at > pg_catalog.now()
                ) AS approved
         FROM verifystack.target_versions tv
         WHERE tv.project_id = $1
         ORDER BY tv.created_at DESC, tv.version DESC",
    )
    .bind(project_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let _ = tx.commit().await;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(TargetItem {
            target_version_id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
            project_id: row
                .try_get("project_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            target_key: row
                .try_get("target_key")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            version: row
                .try_get("version")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            profile: row
                .try_get("profile")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            origin: row.try_get("origin").map_err(|e| sanitize_sqlx_error(&e))?,
            policy_json: row
                .try_get("policy_json")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            hash: row.try_get("hash").map_err(|e| sanitize_sqlx_error(&e))?,
            approved: row
                .try_get("approved")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            created_at: row
                .try_get("created_at")
                .map_err(|e| sanitize_sqlx_error(&e))?,
        });
    }
    Ok(out)
}

pub async fn list_project_actors(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    now_epoch_secs: u64,
) -> Result<Vec<ActorItem>, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ReadAuthorizedResults,
        now_epoch_secs,
    )
    .await?;

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    // Intentionally omits `secret_ref` from public UI API responses.
    let rows = sqlx::query(
        "SELECT id, project_id, alias, version, provider, expected_subject, expected_tenant,
                status::text AS status, created_at
         FROM verifystack.actor_versions
         WHERE project_id = $1
         ORDER BY alias ASC, version DESC",
    )
    .bind(project_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let _ = tx.commit().await;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(ActorItem {
            actor_version_id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
            project_id: row
                .try_get("project_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            alias: row.try_get("alias").map_err(|e| sanitize_sqlx_error(&e))?,
            version: row
                .try_get("version")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            provider: row
                .try_get("provider")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            expected_subject: row
                .try_get("expected_subject")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            expected_tenant: row
                .try_get("expected_tenant")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            status: row.try_get("status").map_err(|e| sanitize_sqlx_error(&e))?,
            created_at: row
                .try_get("created_at")
                .map_err(|e| sanitize_sqlx_error(&e))?,
        });
    }
    Ok(out)
}

pub async fn list_project_runners(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    now_epoch_secs: u64,
) -> Result<Vec<RunnerItem>, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ReadAuthorizedResults,
        now_epoch_secs,
    )
    .await?;

    let Some(user_id) = authz.user_id else {
        return Ok(Vec::new());
    };

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: Some(user_id),
        },
    )
    .await?;

    let rows = sqlx::query(
        "SELECT runner_id, status, target_version_id, expires_at, active_run_id, last_heartbeat_at
         FROM verifystack.list_project_runners_safe($1, $2, $3)",
    )
    .bind(authz.org_id)
    .bind(authz.project_id)
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let _ = tx.commit().await;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(RunnerItem {
            runner_id: row
                .try_get("runner_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            status: row.try_get("status").map_err(|e| sanitize_sqlx_error(&e))?,
            target_version_id: row
                .try_get("target_version_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            expires_at: row
                .try_get("expires_at")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            active_run_id: row
                .try_get("active_run_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            last_heartbeat_at: row
                .try_get("last_heartbeat_at")
                .map_err(|e| sanitize_sqlx_error(&e))?,
        });
    }
    Ok(out)
}

pub async fn list_project_deployments(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    now_epoch_secs: u64,
) -> Result<Vec<DeploymentItem>, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ReadAuthorizedResults,
        now_epoch_secs,
    )
    .await?;

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let rows = sqlx::query(
        "SELECT id, project_id, target_version_id, artifact_digest, revision, source,
                provenance_status::text AS provenance_status, created_at
         FROM verifystack.deployments
         WHERE project_id = $1 AND is_synthetic = false
         ORDER BY created_at DESC, id DESC
         LIMIT 50",
    )
    .bind(project_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let _ = tx.commit().await;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(DeploymentItem {
            deployment_id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
            project_id: row
                .try_get("project_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            target_version_id: row
                .try_get("target_version_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            artifact_digest: row
                .try_get("artifact_digest")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            revision: row
                .try_get("revision")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            source: row.try_get("source").map_err(|e| sanitize_sqlx_error(&e))?,
            provenance_status: row
                .try_get("provenance_status")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            created_at: row
                .try_get("created_at")
                .map_err(|e| sanitize_sqlx_error(&e))?,
        });
    }
    Ok(out)
}

pub async fn create_project_deployment(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    req: &CreateDeploymentRequest,
    now_epoch_secs: u64,
) -> Result<DeploymentItem, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ApproveTarget,
        now_epoch_secs,
    )
    .await?;

    let digest_hex = req
        .artifact_digest
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(req.artifact_digest.trim())
        .to_owned();
    if !is_valid_sha256_hex(&digest_hex) {
        return Err(ApiError::Unprocessable(
            "artifact_digest must be a 64-character lowercase hex SHA-256",
        ));
    }
    let revision = req.revision.trim();
    let source = req.source.trim();
    if revision.is_empty() || revision.len() > 128 || source.is_empty() || source.len() > 128 {
        return Err(ApiError::Unprocessable(
            "revision and source must be 1..=128 characters",
        ));
    }
    let provenance = match req
        .provenance_status
        .as_deref()
        .unwrap_or("trusted_controller")
        .trim()
    {
        "trusted_controller" | "verified" => "trusted_controller",
        "caller_declared" => "caller_declared",
        "local_untrusted" => "local_untrusted",
        _ => return Err(ApiError::Unprocessable("invalid provenance_status")),
    };
    let freshness = req
        .freshness_window_seconds
        .unwrap_or(900)
        .clamp(60, 86_400);
    let require_sig = req.require_signature.unwrap_or(false);

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let deployment_id = Uuid::new_v4();
    let row = sqlx::query(
        "INSERT INTO verifystack.deployments
            (id, project_id, target_version_id, artifact_digest, revision, source, provenance_status)
         VALUES ($1, $2, $3, $4, $5, $6, $7::verifystack.provenance_status)
         RETURNING created_at",
    )
    .bind(deployment_id)
    .bind(project_id)
    .bind(req.target_version_id)
    .bind(&digest_hex)
    .bind(revision)
    .bind(source)
    .bind(provenance)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let created_at: OffsetDateTime = row
        .try_get("created_at")
        .map_err(|e| sanitize_sqlx_error(&e))?;

    for rule_version_id in &req.mandatory_rule_version_ids {
        sqlx::query(
            "INSERT INTO verifystack.deployment_mandatory_rules
                (id, project_id, deployment_id, rule_version_id, cedar_policy_id, freshness_window_seconds, require_signature)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (project_id, deployment_id, rule_version_id) DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(project_id)
        .bind(deployment_id)
        .bind(*rule_version_id)
        .bind(req.cedar_policy_id)
        .bind(freshness)
        .bind(require_sig)
        .execute(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;
    }

    insert_audit_event(
        &mut tx,
        authz.org_id,
        Some(project_id),
        &principal.audit_actor_ref(),
        "deployment.registered",
        &format!("deployment:{deployment_id}"),
        json!({
            "revision": revision,
            "provenance_status": provenance,
            "mandatory_rules": req.mandatory_rule_version_ids.len(),
        }),
    )
    .await?;

    tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;

    Ok(DeploymentItem {
        deployment_id,
        project_id,
        target_version_id: req.target_version_id,
        artifact_digest: digest_hex,
        revision: revision.to_owned(),
        source: source.to_owned(),
        provenance_status: provenance.to_owned(),
        created_at,
    })
}

pub async fn list_project_cedar_policies(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    now_epoch_secs: u64,
) -> Result<Vec<CedarPolicyItem>, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ReadAuthorizedResults,
        now_epoch_secs,
    )
    .await?;

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let rows = sqlx::query(
        "SELECT id, project_id, policy_key, version, policy_text, schema_json, sha256, created_at
         FROM verifystack.cedar_policies
         WHERE project_id = $1
         ORDER BY policy_key ASC, version DESC",
    )
    .bind(project_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let _ = tx.commit().await;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(CedarPolicyItem {
            cedar_policy_id: row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?,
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
            created_at: row
                .try_get("created_at")
                .map_err(|e| sanitize_sqlx_error(&e))?,
        });
    }
    Ok(out)
}

pub async fn create_project_cedar_policy(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    req: &CreateCedarPolicyRequest,
    now_epoch_secs: u64,
) -> Result<CedarPolicyItem, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::DraftRule,
        now_epoch_secs,
    )
    .await?;

    let policy_key = req.policy_key.trim();
    if policy_key.is_empty() || policy_key.len() > 128 {
        return Err(ApiError::Unprocessable(
            "policy_key must be 1..=128 characters",
        ));
    }
    validate_cedar_policy_and_schema(&req.policy_text, &req.schema_json)
        .map_err(|_| ApiError::Unprocessable("Cedar policy or schema failed validation"))?;
    let sha256 = cedar_policy_sha256(&req.policy_text, &req.schema_json);

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let next_ver: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1
         FROM verifystack.cedar_policies
         WHERE project_id = $1 AND policy_key = $2",
    )
    .bind(project_id)
    .bind(policy_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    let policy_id = Uuid::new_v4();
    let row = sqlx::query(
        "INSERT INTO verifystack.cedar_policies
            (id, project_id, policy_key, version, policy_text, schema_json, sha256, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING created_at",
    )
    .bind(policy_id)
    .bind(project_id)
    .bind(policy_key)
    .bind(next_ver)
    .bind(&req.policy_text)
    .bind(&req.schema_json)
    .bind(&sha256)
    .bind(authz.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let created_at: OffsetDateTime = row
        .try_get("created_at")
        .map_err(|e| sanitize_sqlx_error(&e))?;

    insert_audit_event(
        &mut tx,
        authz.org_id,
        Some(project_id),
        &principal.audit_actor_ref(),
        "cedar_policy.created",
        &format!("cedar_policy:{policy_id}"),
        json!({ "policy_key": policy_key, "version": next_ver, "sha256": sha256 }),
    )
    .await?;

    tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;

    Ok(CedarPolicyItem {
        cedar_policy_id: policy_id,
        project_id,
        policy_key: policy_key.to_owned(),
        version: next_ver,
        policy_text: req.policy_text.clone(),
        schema_json: req.schema_json.clone(),
        sha256,
        created_at,
    })
}

pub async fn list_project_evidence(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    now_epoch_secs: u64,
) -> Result<Vec<EvidenceListItem>, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ReadAuthorizedResults,
        now_epoch_secs,
    )
    .await?;

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let rows = sqlx::query(
        "SELECT rr.run_id, rr.attempt_id, rr.outcome::text AS outcome, rr.reason,
                rr.observed_violation, rr.evidence_hash, rr.signing_status::text AS signing_status,
                rr.evidence_json, rr.created_at,
                rl.rule_key, rv.sha256 AS rule_sha256, d.revision AS deployment_revision
         FROM verifystack.run_results rr
         JOIN verifystack.runs r ON r.id = rr.run_id AND r.project_id = rr.project_id
         JOIN verifystack.rule_versions rv ON rv.id = r.rule_version_id AND rv.project_id = r.project_id
         JOIN verifystack.rules rl ON rl.id = rv.rule_id AND rl.project_id = rv.project_id
         JOIN verifystack.deployments d ON d.id = r.deployment_id AND d.project_id = r.project_id
         WHERE rr.project_id = $1 AND rr.is_synthetic = false
         ORDER BY rr.created_at DESC, rr.run_id DESC
         LIMIT 50",
    )
    .bind(project_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let _ = tx.commit().await;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(EvidenceListItem {
            run_id: row.try_get("run_id").map_err(|e| sanitize_sqlx_error(&e))?,
            attempt_id: row
                .try_get("attempt_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_key: row
                .try_get("rule_key")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_sha256: row
                .try_get("rule_sha256")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            release: row
                .try_get("deployment_revision")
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
        });
    }
    Ok(out)
}

/// Evaluates mandatory rule coverage and release-gate policy for a deployment (`W06.2` / `W07`).
pub async fn get_release_guarantees(
    pool: &PgPool,
    pg_auth: &PgAuthorizationBackend,
    principal: &AuthenticatedPrincipal,
    project_id: Uuid,
    deployment_id: Uuid,
    now_epoch_secs: u64,
) -> Result<ReleaseGateApiResponse, ApiError> {
    let authz = authorize_project(
        pg_auth,
        principal,
        project_id,
        Permission::ReadAuthorizedResults,
        now_epoch_secs,
    )
    .await?;

    let mut tx = PgTxContext::begin(
        pool,
        PgTxScope::TenantOp {
            principal,
            org_id: authz.org_id,
            project_id: authz.project_id,
            user_id: authz.user_id,
        },
    )
    .await?;

    let dep_row = sqlx::query(
        "SELECT d.id, d.target_version_id, d.artifact_digest, d.revision,
                d.provenance_status::text AS provenance_status, d.is_synthetic,
                EXISTS (
                    SELECT 1 FROM verifystack.target_approvals ta
                    WHERE ta.project_id = d.project_id
                      AND ta.target_version_id = d.target_version_id
                      AND ta.revoked_at IS NULL
                      AND ta.expires_at > pg_catalog.now()
                ) AS target_approved,
                pg_catalog.now() AS db_now
         FROM verifystack.deployments d
         WHERE d.project_id = $1 AND d.id = $2",
    )
    .bind(project_id)
    .bind(deployment_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?
    .ok_or(ApiError::NotFound)?;

    let target_version_id: Uuid = dep_row
        .try_get("target_version_id")
        .map_err(|e| sanitize_sqlx_error(&e))?;
    let artifact_digest: String = dep_row
        .try_get("artifact_digest")
        .map_err(|e| sanitize_sqlx_error(&e))?;
    let revision: String = dep_row
        .try_get("revision")
        .map_err(|e| sanitize_sqlx_error(&e))?;
    let prov_str: String = dep_row
        .try_get("provenance_status")
        .map_err(|e| sanitize_sqlx_error(&e))?;
    let deployment_is_synthetic: bool = dep_row
        .try_get("is_synthetic")
        .map_err(|e| sanitize_sqlx_error(&e))?;
    let target_approved: bool = dep_row
        .try_get("target_approved")
        .map_err(|e| sanitize_sqlx_error(&e))?;
    let db_now: OffsetDateTime = dep_row
        .try_get("db_now")
        .map_err(|e| sanitize_sqlx_error(&e))?;

    let deployment_provenance = match prov_str.as_str() {
        "trusted_controller" | "verified" => ProvenanceKind::Verified,
        "caller_declared" => ProvenanceKind::CallerDeclared,
        _ => ProvenanceKind::LocalUntrusted,
    };

    let mand_rows = sqlx::query(
        "SELECT dmr.rule_version_id, dmr.cedar_policy_id, dmr.freshness_window_seconds,
                dmr.require_signature, rl.rule_key, rv.sha256 AS rule_sha256,
                cp.sha256 AS cedar_sha256,
                EXISTS (
                    SELECT 1 FROM verifystack.rule_version_approvals rva
                    WHERE rva.project_id = dmr.project_id
                      AND rva.rule_version_id = dmr.rule_version_id
                      AND rva.revoked_at IS NULL
                ) AS rule_approved
         FROM verifystack.deployment_mandatory_rules dmr
         JOIN verifystack.rule_versions rv
           ON rv.project_id = dmr.project_id AND rv.id = dmr.rule_version_id
         JOIN verifystack.rules rl
           ON rl.project_id = rv.project_id AND rl.id = rv.rule_id
         LEFT JOIN verifystack.cedar_policies cp
           ON cp.project_id = dmr.project_id AND cp.id = dmr.cedar_policy_id
         WHERE dmr.project_id = $1 AND dmr.deployment_id = $2
         ORDER BY rl.rule_key ASC",
    )
    .bind(project_id)
    .bind(deployment_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    let mut mandatory_rules = Vec::with_capacity(mand_rows.len());
    let mut configured_freshness: Option<i64> = None;
    let mut require_signature = false;

    for mrow in &mand_rows {
        let fw: i32 = mrow
            .try_get("freshness_window_seconds")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let req_sig: bool = mrow
            .try_get("require_signature")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        configured_freshness = Some(
            configured_freshness.map_or(i64::from(fw), |prev| prev.min(i64::from(fw))),
        );
        require_signature |= req_sig;

        mandatory_rules.push(MandatoryRuleExpectation {
            rule_version_id: mrow
                .try_get("rule_version_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_key: mrow
                .try_get("rule_key")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_sha256: mrow
                .try_get("rule_sha256")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            rule_approved: mrow
                .try_get("rule_approved")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            expected_cedar_policy_id: mrow
                .try_get("cedar_policy_id")
                .map_err(|e| sanitize_sqlx_error(&e))?,
            expected_cedar_policy_sha256: mrow
                .try_get("cedar_sha256")
                .map_err(|e| sanitize_sqlx_error(&e))?,
        });
    }

    let run_rows = sqlx::query(
        "SELECT DISTINCT ON (r.rule_version_id)
                r.id AS run_id, r.rule_version_id, r.state::text AS state,
                r.is_synthetic AS run_is_synthetic, r.terminal_at,
                rr.evidence_hash, rr.signing_status::text AS signing_status,
                rr.evidence_json, rr.is_synthetic AS result_is_synthetic,
                es.signature IS NOT NULL AS signature_present
         FROM verifystack.runs r
         LEFT JOIN verifystack.run_results rr
           ON rr.project_id = r.project_id AND rr.run_id = r.id
         LEFT JOIN verifystack.evidence_signatures es
           ON es.project_id = r.project_id AND es.run_id = r.id
         WHERE r.project_id = $1 AND r.deployment_id = $2 AND r.is_synthetic = false
         ORDER BY r.rule_version_id, r.created_at DESC, r.id DESC",
    )
    .bind(project_id)
    .bind(deployment_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    let _ = tx.commit().await;

    let mut records = Vec::with_capacity(run_rows.len());
    for row in run_rows {
        let run_id: Uuid = row.try_get("run_id").map_err(|e| sanitize_sqlx_error(&e))?;
        let rule_version_id: Uuid = row
            .try_get("rule_version_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let state_raw: String = row.try_get("state").map_err(|e| sanitize_sqlx_error(&e))?;
        let run_synth: bool = row
            .try_get("run_is_synthetic")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let res_synth: Option<bool> = row
            .try_get("result_is_synthetic")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let terminal_at: Option<OffsetDateTime> = row
            .try_get("terminal_at")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let evidence_hash: Option<String> = row
            .try_get("evidence_hash")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let signing_status: Option<String> = row
            .try_get("signing_status")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let evidence_json: Option<Value> = row
            .try_get("evidence_json")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let signature_present: bool = row
            .try_get("signature_present")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        let state = match state_raw.as_str() {
            "QUEUED" => RegistryRuleState::Queued,
            "RUNNING" => RegistryRuleState::Running,
            "PASS" => RegistryRuleState::Pass,
            "FAIL" => RegistryRuleState::Fail,
            "INCONCLUSIVE" => RegistryRuleState::Inconclusive,
            "ERROR" => RegistryRuleState::Error,
            _ => RegistryRuleState::NotTested,
        };

        let envelope = match (evidence_json, evidence_hash) {
            (Some(val), Some(hash)) => {
                if let Ok(manifest) = serde_json::from_value::<EvidenceManifestV2>(val) {
                    Some(EvidenceEnvelope {
                        manifest,
                        evidence_hash: hash,
                        canonical_algorithm: vs_evidence::CANONICAL_ALGORITHM_RFC8785_JCS
                            .to_owned(),
                        digest_algorithm: vs_evidence::DIGEST_ALGORITHM_SHA256.to_owned(),
                        signing_status: signing_status.unwrap_or_else(|| "unsigned".to_owned()),
                    })
                } else {
                    None
                }
            }
            _ => None,
        };

        let completed_at = terminal_at.and_then(|ts| ts.format(&Rfc3339).ok());
        records.push(RuleRunEvidenceRecord {
            run_id,
            rule_version_id,
            state,
            is_synthetic: run_synth || res_synth.unwrap_or(false),
            completed_at,
            signature_present,
            signature_verified: false,
            envelope,
        });
    }

    let evaluated_at = db_now
        .format(&Rfc3339)
        .map_err(|_| ApiError::Database(DatabaseError::Unavailable))?;

    let policy_input = vs_evidence::ReleasePolicyInput {
        project_id,
        deployment_id,
        target_version_id,
        artifact_digest: artifact_digest.clone(),
        deployment_provenance,
        deployment_is_synthetic,
        target_approved,
        require_signature,
        freshness_window_secs: configured_freshness.unwrap_or(DEFAULT_FRESHNESS_WINDOW_SECS),
        evaluated_at,
        mandatory_rules,
        records,
    };

    let report: ReleaseGateReport = evaluate_release_gate(&policy_input);
    let status_label = match report.decision {
        ReleaseDecision::Promotable => "Promotable",
        ReleaseDecision::Blocked => "Blocked",
    };

    let _ = is_valid_digest(&artifact_digest);
    let _ = BTreeMap::<String, String>::new();

    Ok(ReleaseGateApiResponse {
        project_id: report.project_id,
        deployment_id: report.deployment_id,
        target_version_id: report.target_version_id,
        revision,
        artifact_digest: report.artifact_digest,
        provenance_status: prov_str,
        decision: report.decision,
        status: status_label,
        promotable: report.decision.is_promotable(),
        mandatory_rule_count: report.mandatory_rule_count,
        passing_rule_count: report.passing_rule_count,
        blocking_reasons: report.blocking_reasons,
        rules: report.coverage.clone(),
        coverage: report.coverage,
    })
}

/// Ensures `VerificationOutcome` is referenced cleanly.
pub fn is_passing_outcome(outcome: VerificationOutcome) -> bool {
    matches!(outcome, VerificationOutcome::Pass)
}

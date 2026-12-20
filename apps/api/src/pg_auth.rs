use std::collections::BTreeSet;

use serde_json::json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::ci_auth::{compute_ci_token_digest, CiTokenAuthenticator};
use crate::db::sanitize_sqlx_error;
use crate::error::{AuthenticationError, AuthorizationError, DatabaseError};
use crate::principal::{
    ApprovalContext, AuthenticatedPrincipal, CiOperationScope, CiPrincipal, HumanPrincipal,
    OrganizationScope, Permission, ProjectScope, Role, RunnerOperationScope, RunnerPrincipal,
    TargetId,
};
use crate::rbac::{human_role_allows, RecordStatus};
use crate::runner_auth::{compute_runner_token_digest, RunnerAuthenticator};

/// Supported transaction-local RLS context modes installed via parameterized `set_config`.
#[derive(Debug, Clone)]
pub enum PgTxScope<'a> {
    AuthLookup {
        lookup_issuer: Option<&'a str>,
        lookup_subject: Option<&'a str>,
        lookup_revoked_key: Option<&'a str>,
        lookup_ci_token_id: Option<&'a str>,
        lookup_runner_id: Option<&'a str>,
        lookup_target_id: Option<Uuid>,
        lookup_run_id: Option<Uuid>,
        org_id: Option<Uuid>,
        project_id: Option<Uuid>,
        user_id: Option<Uuid>,
    },
    TenantOp {
        principal: &'a AuthenticatedPrincipal,
        org_id: Uuid,
        project_id: Uuid,
        user_id: Option<Uuid>,
    },
    WorkerClaim {
        runner_id: &'a str,
        org_id: Option<Uuid>,
        project_id: Option<Uuid>,
    },
    OrgRead {
        org_id: Uuid,
        user_id: Uuid,
    },
    UserDiscovery {
        user_id: Uuid,
    },
    Sweeper,
}

/// Installs strictly transaction-local (`is_local = true`) RLS settings inside a SQLx transaction.
/// Never uses `SET` at session scope and never interpolates caller values into SQL.
pub struct PgTxContext;

impl PgTxContext {
    pub async fn begin<'a>(
        pool: &PgPool,
        scope: PgTxScope<'a>,
    ) -> Result<Transaction<'static, Postgres>, DatabaseError> {
        let mut tx = pool.begin().await.map_err(|e| sanitize_sqlx_error(&e))?;
        Self::install(&mut tx, scope).await?;
        Ok(tx)
    }

    pub async fn install<'a>(
        tx: &mut Transaction<'static, Postgres>,
        scope: PgTxScope<'a>,
    ) -> Result<(), DatabaseError> {
        let mut keys: Vec<&'static str> = Vec::with_capacity(8);
        let mut vals: Vec<String> = Vec::with_capacity(8);
        match scope {
            PgTxScope::AuthLookup {
                lookup_issuer,
                lookup_subject,
                lookup_revoked_key,
                lookup_ci_token_id,
                lookup_runner_id,
                lookup_target_id,
                lookup_run_id,
                org_id,
                project_id,
                user_id,
            } => {
                keys.push("verifystack.tx_scope");
                vals.push("auth_lookup".to_owned());
                if let Some(v) = lookup_issuer {
                    keys.push("verifystack.lookup_issuer");
                    vals.push(v.to_owned());
                }
                if let Some(v) = lookup_subject {
                    keys.push("verifystack.lookup_subject");
                    vals.push(v.to_owned());
                }
                if let Some(v) = lookup_revoked_key {
                    keys.push("verifystack.lookup_revoked_key");
                    vals.push(v.to_owned());
                }
                if let Some(v) = lookup_ci_token_id {
                    keys.push("verifystack.lookup_ci_token_id");
                    vals.push(v.to_owned());
                }
                if let Some(v) = lookup_runner_id {
                    keys.push("verifystack.lookup_runner_id");
                    vals.push(v.to_owned());
                }
                if let Some(v) = lookup_target_id {
                    keys.push("verifystack.lookup_target_id");
                    vals.push(v.to_string());
                }
                if let Some(v) = lookup_run_id {
                    keys.push("verifystack.lookup_run_id");
                    vals.push(v.to_string());
                }
                if let Some(v) = org_id {
                    keys.push("verifystack.org_id");
                    vals.push(v.to_string());
                }
                if let Some(v) = project_id {
                    keys.push("verifystack.project_id");
                    vals.push(v.to_string());
                }
                if let Some(v) = user_id {
                    keys.push("verifystack.user_id");
                    vals.push(v.to_string());
                }
            }
            PgTxScope::TenantOp {
                principal,
                org_id,
                project_id,
                user_id,
            } => {
                keys.push("verifystack.tx_scope");
                vals.push("tenant_op".to_owned());
                keys.push("verifystack.org_id");
                vals.push(org_id.to_string());
                keys.push("verifystack.project_id");
                vals.push(project_id.to_string());
                match principal {
                    AuthenticatedPrincipal::Human(_) => {
                        keys.push("verifystack.principal_kind");
                        vals.push("human".to_owned());
                        let uid = user_id.ok_or(DatabaseError::PermissionDenied)?;
                        keys.push("verifystack.user_id");
                        vals.push(uid.to_string());
                    }
                    AuthenticatedPrincipal::Ci(ci) => {
                        keys.push("verifystack.principal_kind");
                        vals.push("ci".to_owned());
                        keys.push("verifystack.ci_token_id");
                        vals.push(ci.token_id().to_owned());
                    }
                    AuthenticatedPrincipal::Runner(r) => {
                        keys.push("verifystack.principal_kind");
                        vals.push("runner".to_owned());
                        keys.push("verifystack.runner_id");
                        vals.push(r.runner_id().as_str().to_owned());
                    }
                }
            }
            PgTxScope::WorkerClaim {
                runner_id,
                org_id,
                project_id,
            } => {
                keys.push("verifystack.tx_scope");
                vals.push("worker_claim".to_owned());
                keys.push("verifystack.principal_kind");
                vals.push("runner".to_owned());
                keys.push("verifystack.runner_id");
                vals.push(runner_id.to_owned());
                if let Some(v) = org_id {
                    keys.push("verifystack.org_id");
                    vals.push(v.to_string());
                }
                if let Some(v) = project_id {
                    keys.push("verifystack.project_id");
                    vals.push(v.to_string());
                }
            }
            PgTxScope::OrgRead { org_id, user_id } => {
                keys.push("verifystack.tx_scope");
                vals.push("org_read".to_owned());
                keys.push("verifystack.principal_kind");
                vals.push("human".to_owned());
                keys.push("verifystack.org_id");
                vals.push(org_id.to_string());
                keys.push("verifystack.user_id");
                vals.push(user_id.to_string());
            }
            PgTxScope::UserDiscovery { user_id } => {
                keys.push("verifystack.tx_scope");
                vals.push("user_discovery".to_owned());
                keys.push("verifystack.principal_kind");
                vals.push("human".to_owned());
                keys.push("verifystack.user_id");
                vals.push(user_id.to_string());
            }
            PgTxScope::Sweeper => {
                keys.push("verifystack.tx_scope");
                vals.push("sweeper".to_owned());
            }
        }
        set_local_batch(tx, &keys, &vals).await
    }
}

async fn set_local_batch(
    tx: &mut Transaction<'static, Postgres>,
    keys: &[&'static str],
    vals: &[String],
) -> Result<(), DatabaseError> {
    sqlx::query(
        "SELECT pg_catalog.set_config(k, v, true)
         FROM unnest($1::text[], $2::text[]) AS t(k, v)",
    )
    .bind(keys)
    .bind(vals)
    .execute(&mut **tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    Ok(())
}

/// Resolved tenant UUID context returned upon successful authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedTenantContext {
    pub org_id: Uuid,
    pub project_id: Uuid,
    pub user_id: Option<Uuid>,
    pub role: Option<Role>,
}

/// PostgreSQL-backed authentication, revocation, RBAC, and audit persistence repository (`W05.2`).
#[derive(Debug, Clone)]
pub struct PgAuthorizationBackend {
    pool: PgPool,
}

impl PgAuthorizationBackend {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Checks durable revocation + active user account status for a verified Cognito `HumanPrincipal`.
    pub async fn verify_human_active(
        &self,
        human: &HumanPrincipal,
    ) -> Result<Uuid, AuthenticationError> {
        let rev_key = human_revocation_key(human.issuer(), human.subject());
        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::AuthLookup {
                lookup_issuer: Some(human.issuer()),
                lookup_subject: Some(human.subject()),
                lookup_revoked_key: Some(&rev_key),
                lookup_ci_token_id: None,
                lookup_runner_id: None,
                lookup_target_id: None,
                lookup_run_id: None,
                org_id: None,
                project_id: None,
                user_id: None,
            },
        )
        .await
        .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;

        let revoked_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM verifystack.revoked_tokens
                WHERE token_key = $1 AND expires_at > pg_catalog.now()
            )",
        )
        .bind(&rev_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;

        if revoked_exists {
            let _ = tx.rollback().await;
            return Err(AuthenticationError::PrincipalRevoked);
        }

        let user_row = sqlx::query(
            "SELECT id, status::text AS status
             FROM verifystack.users
             WHERE issuer = $1 AND subject = $2",
        )
        .bind(human.issuer())
        .bind(human.subject())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;

        let _ = tx.commit().await;

        let Some(row) = user_row else {
            return Err(AuthenticationError::PrincipalRevoked);
        };
        let user_id: Uuid = row
            .try_get("id")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let status_raw: String = row
            .try_get("status")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        if status_raw != "active" {
            return Err(AuthenticationError::PrincipalRevoked);
        }
        Ok(user_id)
    }

    /// Authenticates a project-scoped CI credential (`vs_ci_<id>.<secret>`) against durable digests
    /// with constant-time comparison and bounded per-token failure rate limiting.
    pub async fn authenticate_ci_token(
        &self,
        authenticator: &CiTokenAuthenticator,
        raw_token: &str,
        now_epoch_secs: u64,
    ) -> Result<CiPrincipal, AuthenticationError> {
        let token_id = authenticator.extract_and_check_rate_limit(raw_token)?;
        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::AuthLookup {
                lookup_issuer: None,
                lookup_subject: None,
                lookup_revoked_key: None,
                lookup_ci_token_id: Some(&token_id),
                lookup_runner_id: None,
                lookup_target_id: None,
                lookup_run_id: None,
                org_id: None,
                project_id: None,
                user_id: None,
            },
        )
        .await
        .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;

        let row_opt = sqlx::query(
            "SELECT id, org_id, project_id, token_digest,
                    ARRAY(SELECT unnest(allowed_ops)::text) AS allowed_ops,
                    expires_at, revoked_at
             FROM verifystack.ci_tokens
             WHERE id = $1",
        )
        .bind(&token_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;

        let _ = tx.commit().await;

        let Some(row) = row_opt else {
            authenticator.note_failure(&token_id);
            return Err(AuthenticationError::InvalidToken);
        };

        let digest_bytes: Vec<u8> = row
            .try_get("token_digest")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        if digest_bytes.len() != 32 {
            return Err(AuthenticationError::InvalidToken);
        }
        let candidate_digest = compute_ci_token_digest(&token_id, raw_token);
        let matches: bool = candidate_digest.ct_eq(&digest_bytes).into();
        if !matches {
            authenticator.note_failure(&token_id);
            return Err(AuthenticationError::InvalidToken);
        }

        let revoked_at: Option<OffsetDateTime> = row
            .try_get("revoked_at")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        if revoked_at.is_some() {
            return Err(AuthenticationError::PrincipalRevoked);
        }

        let expires_at: OffsetDateTime = row
            .try_get("expires_at")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let expires_epoch = u64::try_from(expires_at.unix_timestamp()).unwrap_or(0);
        if now_epoch_secs >= expires_epoch {
            return Err(AuthenticationError::InvalidToken);
        }

        let org_uuid: Uuid = row
            .try_get("org_id")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let project_uuid: Uuid = row
            .try_get("project_id")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let raw_ops: Vec<String> = row
            .try_get("allowed_ops")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let ops = parse_ci_ops(&raw_ops)?;

        let org_scope = OrganizationScope::parse(&org_uuid.to_string())?;
        let project_scope = ProjectScope::parse(&project_uuid.to_string())?;
        CiPrincipal::new(token_id, org_scope, project_scope, ops, expires_epoch)
    }

    /// Authenticates an internal runner credential (`vs_run_<id>.<secret>`) exclusively against
    /// `runner_principals` and active unexpired `runner_assignments`.
    pub async fn authenticate_runner(
        &self,
        raw_token: &str,
    ) -> Result<RunnerPrincipal, AuthenticationError> {
        let runner_id = RunnerAuthenticator::parse_runner_id(raw_token)?;
        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::AuthLookup {
                lookup_issuer: None,
                lookup_subject: None,
                lookup_revoked_key: None,
                lookup_ci_token_id: None,
                lookup_runner_id: Some(runner_id.as_str()),
                lookup_target_id: None,
                lookup_run_id: None,
                org_id: None,
                project_id: None,
                user_id: None,
            },
        )
        .await
        .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;

        let row_opt = sqlx::query(
            "SELECT rp.org_id, rp.secret_digest, rp.status::text AS rp_status, rp.revoked_at AS rp_revoked,
                    ra.project_id, ra.target_version_id,
                    ARRAY(SELECT unnest(ra.allowed_ops)::text) AS allowed_ops,
                    ra.active, ra.revoked_at AS ra_revoked, ra.expires_at
             FROM verifystack.runner_principals rp
             LEFT JOIN verifystack.runner_assignments ra
               ON ra.runner_id = rp.runner_id
              AND ra.org_id = rp.org_id
              AND ra.active = true
              AND ra.revoked_at IS NULL
              AND ra.expires_at > pg_catalog.now()
             WHERE rp.runner_id = $1
             ORDER BY ra.created_at DESC
             LIMIT 1",
        )
        .bind(runner_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;

        let _ = tx.commit().await;

        let Some(row) = row_opt else {
            return Err(AuthenticationError::InvalidToken);
        };

        let digest_bytes: Vec<u8> = row
            .try_get("secret_digest")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        if digest_bytes.len() != 32 {
            return Err(AuthenticationError::InvalidToken);
        }
        let candidate_digest = compute_runner_token_digest(runner_id.as_str(), raw_token);
        let matches: bool = candidate_digest.ct_eq(&digest_bytes).into();
        if !matches {
            return Err(AuthenticationError::InvalidToken);
        }

        let rp_status: String = row
            .try_get("rp_status")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let rp_revoked: Option<OffsetDateTime> = row
            .try_get("rp_revoked")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        if rp_status != "active" || rp_revoked.is_some() {
            return Err(AuthenticationError::PrincipalRevoked);
        }

        let project_opt: Option<Uuid> = row
            .try_get("project_id")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let target_opt: Option<Uuid> = row
            .try_get("target_version_id")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let (Some(project_uuid), Some(target_uuid)) = (project_opt, target_opt) else {
            return Err(AuthenticationError::PrincipalRevoked);
        };

        let org_uuid: Uuid = row
            .try_get("org_id")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let raw_ops: Vec<String> = row
            .try_get("allowed_ops")
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        let ops = parse_runner_ops(&raw_ops)?;

        let org_scope = OrganizationScope::parse(&org_uuid.to_string())?;
        let project_scope = ProjectScope::parse(&project_uuid.to_string())?;
        let target_id = TargetId::parse(&target_uuid.to_string())?;
        RunnerPrincipal::new(runner_id, org_scope, project_scope, target_id, None, ops)
    }

    /// Resolves authoritative project org ownership & checks deny-by-default authorization under RLS.
    pub async fn authorize_project_action(
        &self,
        principal: &AuthenticatedPrincipal,
        perm: Permission,
        ctx: &ApprovalContext,
    ) -> Result<AuthorizedTenantContext, AuthorizationError> {
        let org_uuid = Uuid::parse_str(ctx.org_id.as_str())
            .map_err(|_| AuthorizationError::ResourceNotFoundOrForbidden)?;
        let project_uuid = Uuid::parse_str(ctx.project_id.as_str())
            .map_err(|_| AuthorizationError::ResourceNotFoundOrForbidden)?;

        let user_uuid = match principal {
            AuthenticatedPrincipal::Human(human) => {
                if ctx.now_epoch_secs >= human.expires_at() {
                    return Err(AuthorizationError::Forbidden);
                }
                match self.verify_human_active(human).await {
                    Ok(uid) => Some(uid),
                    Err(AuthenticationError::PrincipalRevoked) => {
                        return Err(AuthorizationError::MembershipRequired);
                    }
                    Err(_) => return Err(AuthorizationError::RepositoryUnavailable),
                }
            }
            _ => None,
        };

        // Lookup project ownership in narrow auth_lookup scope (prevents fake client org claims).
        if perm != Permission::CreateProject {
            let mut lookup_tx = PgTxContext::begin(
                &self.pool,
                PgTxScope::AuthLookup {
                    lookup_issuer: None,
                    lookup_subject: None,
                    lookup_revoked_key: None,
                    lookup_ci_token_id: None,
                    lookup_runner_id: None,
                    lookup_target_id: None,
                    lookup_run_id: None,
                    org_id: None,
                    project_id: Some(project_uuid),
                    user_id: None,
                },
            )
            .await
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

            let actual = sqlx::query(
                "SELECT org_id, status::text AS status FROM verifystack.projects WHERE id = $1",
            )
            .bind(project_uuid)
            .fetch_optional(&mut *lookup_tx)
            .await
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?;
            let _ = lookup_tx.commit().await;

            let Some(row) = actual else {
                return Err(AuthorizationError::ResourceNotFoundOrForbidden);
            };
            let actual_org: Uuid = row
                .try_get("org_id")
                .map_err(|_| AuthorizationError::RepositoryUnavailable)?;
            let status: String = row
                .try_get("status")
                .map_err(|_| AuthorizationError::RepositoryUnavailable)?;
            if actual_org != org_uuid || status != "active" {
                return Err(AuthorizationError::ResourceNotFoundOrForbidden);
            }
        }

        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::TenantOp {
                principal,
                org_id: org_uuid,
                project_id: project_uuid,
                user_id: user_uuid,
            },
        )
        .await
        .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

        // Verify optional target approval belongs to this project & is active/unexpired under RLS.
        if let Some(ref target_id) = ctx.target_id {
            let target_uuid = Uuid::parse_str(target_id.as_str())
                .map_err(|_| AuthorizationError::ResourceNotFoundOrForbidden)?;
            let target_ok: Option<bool> = sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM verifystack.target_approvals
                    WHERE project_id = $1
                      AND target_version_id = $2
                      AND revoked_at IS NULL
                      AND expires_at > pg_catalog.now()
                )",
            )
            .bind(project_uuid)
            .bind(target_uuid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

            if target_ok != Some(true) {
                let _ = tx.rollback().await;
                return Err(AuthorizationError::Forbidden);
            }
        }

        let granted_role = match principal {
            AuthenticatedPrincipal::Human(_) => {
                let uid = user_uuid.ok_or(AuthorizationError::MembershipRequired)?;
                let mem_active: bool = sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM verifystack.memberships
                        WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL
                    )",
                )
                .bind(org_uuid)
                .bind(uid)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| AuthorizationError::RepositoryUnavailable)?;
                if !mem_active {
                    let _ = tx.rollback().await;
                    return Err(AuthorizationError::MembershipRequired);
                }

                let pm_role_opt: Option<String> = sqlx::query_scalar(
                    "SELECT role::text
                     FROM verifystack.project_members
                     WHERE org_id = $1 AND project_id = $2 AND user_id = $3 AND revoked_at IS NULL",
                )
                .bind(org_uuid)
                .bind(project_uuid)
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

                let Some(role_str) = pm_role_opt else {
                    let _ = tx.rollback().await;
                    return Err(AuthorizationError::MembershipRequired);
                };
                let role = parse_role(&role_str)?;
                if !human_role_allows(role, perm) {
                    let _ = insert_audit_event(
                        &mut tx,
                        org_uuid,
                        Some(project_uuid),
                        &principal.audit_actor_ref(),
                        "authz.denied",
                        &format!("project:{project_uuid}"),
                        json!({
                            "permission": permission_label(perm),
                            "allowed": false
                        }),
                    )
                    .await;
                    let _ = tx.commit().await;
                    return Err(AuthorizationError::Forbidden);
                }
                Some(role)
            }
            AuthenticatedPrincipal::Ci(ci) => {
                if ci.org_id() != &ctx.org_id || ci.project_id() != &ctx.project_id {
                    return Err(AuthorizationError::ResourceNotFoundOrForbidden);
                }
                let required_op = match perm {
                    Permission::TriggerVerification => CiOperationScope::TriggerVerification,
                    Permission::ReadAuthorizedResults => CiOperationScope::ReadAuthorizedResults,
                    _ => return Err(AuthorizationError::Forbidden),
                };
                let row_opt = sqlx::query(
                    "SELECT ARRAY(SELECT unnest(allowed_ops)::text) AS allowed_ops,
                            expires_at, revoked_at
                     FROM verifystack.ci_tokens
                     WHERE id = $1 AND org_id = $2 AND project_id = $3",
                )
                .bind(ci.token_id())
                .bind(org_uuid)
                .bind(project_uuid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

                let Some(row) = row_opt else {
                    let _ = tx.rollback().await;
                    return Err(AuthorizationError::Forbidden);
                };
                let revoked_at: Option<OffsetDateTime> = row
                    .try_get("revoked_at")
                    .map_err(|_| AuthorizationError::RepositoryUnavailable)?;
                let expires_at: OffsetDateTime = row
                    .try_get("expires_at")
                    .map_err(|_| AuthorizationError::RepositoryUnavailable)?;
                let raw_ops: Vec<String> = row
                    .try_get("allowed_ops")
                    .map_err(|_| AuthorizationError::RepositoryUnavailable)?;
                let db_ops = parse_ci_ops(&raw_ops).map_err(|_| AuthorizationError::Forbidden)?;

                if revoked_at.is_some()
                    || OffsetDateTime::now_utc() >= expires_at
                    || !ci.allows(required_op)
                    || !db_ops.contains(&required_op)
                {
                    let _ = tx.rollback().await;
                    return Err(AuthorizationError::Forbidden);
                }
                None
            }
            AuthenticatedPrincipal::Runner(runner) => {
                if runner.org_id() != &ctx.org_id || runner.assigned_project_id() != &ctx.project_id
                {
                    return Err(AuthorizationError::ResourceNotFoundOrForbidden);
                }
                let required_op = match perm {
                    Permission::ClaimExecutionJobs => RunnerOperationScope::ClaimExecutionJobs,
                    Permission::HeartbeatExecution => RunnerOperationScope::HeartbeatExecution,
                    Permission::SubmitExecutionObservations => {
                        RunnerOperationScope::SubmitExecutionObservations
                    }
                    _ => return Err(AuthorizationError::Forbidden),
                };
                let ok: bool =
                    sqlx::query_scalar("SELECT verifystack.has_active_runner_access($1, $2, $3)")
                        .bind(org_uuid)
                        .bind(project_uuid)
                        .bind(runner.runner_id().as_str())
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

                if !ok || !runner.allows(required_op) {
                    let _ = tx.rollback().await;
                    return Err(AuthorizationError::Forbidden);
                }
                None
            }
        };

        let _ = insert_audit_event(
            &mut tx,
            org_uuid,
            Some(project_uuid),
            &principal.audit_actor_ref(),
            "authz.allowed",
            &format!("project:{project_uuid}"),
            json!({
                "permission": permission_label(perm),
                "allowed": true
            }),
        )
        .await;
        tx.commit()
            .await
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

        Ok(AuthorizedTenantContext {
            org_id: org_uuid,
            project_id: project_uuid,
            user_id: user_uuid,
            role: granted_role,
        })
    }

    /// Resolves a project's organization UUID inside a narrow `auth_lookup` transaction.
    pub async fn resolve_project_org(
        &self,
        project_id: Uuid,
    ) -> Result<Option<Uuid>, AuthorizationError> {
        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::AuthLookup {
                lookup_issuer: None,
                lookup_subject: None,
                lookup_revoked_key: None,
                lookup_ci_token_id: None,
                lookup_runner_id: None,
                lookup_target_id: None,
                lookup_run_id: None,
                org_id: None,
                project_id: Some(project_id),
                user_id: None,
            },
        )
        .await
        .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

        let org_opt: Option<Uuid> = sqlx::query_scalar(
            "SELECT org_id FROM verifystack.projects WHERE id = $1 AND status = 'active'",
        )
        .bind(project_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

        let _ = tx.commit().await;
        Ok(org_opt)
    }

    /// Resolves & authorizes a human principal for read-only org-scoped queries (`OrgRead`).
    pub async fn authorize_org_read(
        &self,
        principal: &AuthenticatedPrincipal,
        org_id: Uuid,
    ) -> Result<Uuid, AuthorizationError> {
        let AuthenticatedPrincipal::Human(human) = principal else {
            return Err(AuthorizationError::Forbidden);
        };
        let user_id = self
            .verify_human_active(human)
            .await
            .map_err(|_| AuthorizationError::Forbidden)?;

        let mut tx = PgTxContext::begin(&self.pool, PgTxScope::OrgRead { org_id, user_id })
            .await
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

        let member_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1
                FROM verifystack.organizations o
                WHERE o.id = $1
                  AND o.status = 'active'
                  AND verifystack.is_org_member(o.id, $2)
            )",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| AuthorizationError::RepositoryUnavailable)?;

        let _ = tx.commit().await;
        if !member_ok {
            return Err(AuthorizationError::Forbidden);
        }
        Ok(user_id)
    }

    /// Checks whether a given user status + membership + project membership remain active.
    pub async fn is_membership_active(
        &self,
        principal: &AuthenticatedPrincipal,
        org_id: Uuid,
        project_id: Uuid,
        user_id: Uuid,
    ) -> Result<RecordStatus, DatabaseError> {
        let mut tx = PgTxContext::begin(
            &self.pool,
            PgTxScope::TenantOp {
                principal,
                org_id,
                project_id,
                user_id: Some(user_id),
            },
        )
        .await?;
        let active: bool =
            sqlx::query_scalar("SELECT verifystack.has_active_project_access($1, $2, $3)")
                .bind(org_id)
                .bind(project_id)
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| sanitize_sqlx_error(&e))?;
        let _ = tx.commit().await;
        Ok(if active {
            RecordStatus::Active
        } else {
            RecordStatus::Revoked
        })
    }
}

pub fn human_revocation_key(issuer: &str, subject: &str) -> String {
    format!("jwt:{issuer}:{subject}")
}

pub async fn insert_audit_event(
    tx: &mut Transaction<'static, Postgres>,
    org_id: Uuid,
    project_id: Option<Uuid>,
    actor_ref: &str,
    action: &str,
    object_ref: &str,
    metadata: serde_json::Value,
) -> Result<(), DatabaseError> {
    let event_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO verifystack.audit_events
            (id, org_id, project_id, actor_ref, action, object_ref, metadata_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(event_id)
    .bind(org_id)
    .bind(project_id)
    .bind(actor_ref)
    .bind(action)
    .bind(object_ref)
    .bind(metadata)
    .execute(&mut **tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    Ok(())
}

pub(crate) fn parse_role(raw: &str) -> Result<Role, AuthorizationError> {
    match raw {
        "admin" => Ok(Role::Admin),
        "developer" => Ok(Role::Developer),
        "viewer" => Ok(Role::Viewer),
        _ => Err(AuthorizationError::Forbidden),
    }
}

pub(crate) fn parse_ci_ops(
    raw: &[String],
) -> Result<BTreeSet<CiOperationScope>, AuthenticationError> {
    let mut ops = BTreeSet::new();
    for item in raw {
        match item.as_str() {
            "trigger_verification" => {
                ops.insert(CiOperationScope::TriggerVerification);
            }
            "read_authorized_results" => {
                ops.insert(CiOperationScope::ReadAuthorizedResults);
            }
            _ => return Err(AuthenticationError::InvalidToken),
        }
    }
    if ops.is_empty() {
        return Err(AuthenticationError::InsufficientScopes);
    }
    Ok(ops)
}

pub(crate) fn parse_runner_ops(
    raw: &[String],
) -> Result<BTreeSet<RunnerOperationScope>, AuthenticationError> {
    let mut ops = BTreeSet::new();
    for item in raw {
        match item.as_str() {
            "claim_execution_jobs" => {
                ops.insert(RunnerOperationScope::ClaimExecutionJobs);
            }
            "heartbeat_execution" => {
                ops.insert(RunnerOperationScope::HeartbeatExecution);
            }
            "submit_execution_observations" => {
                ops.insert(RunnerOperationScope::SubmitExecutionObservations);
            }
            _ => return Err(AuthenticationError::InvalidToken),
        }
    }
    if ops.is_empty() {
        return Err(AuthenticationError::InsufficientScopes);
    }
    Ok(ops)
}

const fn permission_label(perm: Permission) -> &'static str {
    match perm {
        Permission::CreateProject => "create_project",
        Permission::ManageMemberships => "manage_memberships",
        Permission::ApproveTarget => "approve_target",
        Permission::ConfigureActorReferences => "configure_actor_references",
        Permission::DraftRule => "draft_rule",
        Permission::ApproveReleaseRule => "approve_release_rule",
        Permission::TriggerVerification => "trigger_verification",
        Permission::ReadAuthorizedResults => "read_authorized_results",
        Permission::ManageCiCredentials => "manage_ci_credentials",
        Permission::ClaimExecutionJobs => "claim_execution_jobs",
        Permission::HeartbeatExecution => "heartbeat_execution",
        Permission::SubmitExecutionObservations => "submit_execution_observations",
    }
}

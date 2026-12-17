use std::collections::BTreeMap;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::error::AuthorizationError;
use crate::principal::{
    ApprovalContext, AttemptScope, AuthenticatedPrincipal, CiOperationScope, OrganizationScope,
    Permission, ProjectScope, Role, RunnerId, RunnerOperationScope, TargetId,
};

/// Active/revoked state tracked for users, org memberships, project memberships, targets, and runners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub user_id: String,
    pub issuer: String,
    pub subject: String,
    pub status: RecordStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgMembershipRecord {
    pub org_id: OrganizationScope,
    pub user_id: String,
    pub status: RecordStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMembershipRecord {
    pub org_id: OrganizationScope,
    pub project_id: ProjectScope,
    pub user_id: String,
    pub role: Role,
    pub status: RecordStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceOwnershipRecord {
    pub resource_id: String,
    pub org_id: OrganizationScope,
    pub project_id: ProjectScope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetApprovalRecord {
    pub org_id: OrganizationScope,
    pub project_id: ProjectScope,
    pub target_id: TargetId,
    pub expires_at: u64,
    pub status: RecordStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiTokenAuthRecord {
    pub token_id: String,
    pub org_id: OrganizationScope,
    pub project_id: ProjectScope,
    pub token_digest: [u8; 32],
    pub allowed_operations: Vec<CiOperationScope>,
    pub expires_at: u64,
    pub status: RecordStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerAuthRecord {
    pub runner_id: RunnerId,
    pub org_id: OrganizationScope,
    pub assigned_project_id: ProjectScope,
    pub assigned_target_id: TargetId,
    pub assigned_attempt_id: Option<AttemptScope>,
    pub secret_digest: [u8; 32],
    pub allowed_operations: Vec<RunnerOperationScope>,
    pub status: RecordStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedAuditEvent {
    pub actor_ref: String,
    pub action: Permission,
    pub org_id: String,
    pub project_id: String,
    pub resource_id: Option<String>,
    pub allowed: bool,
    pub timestamp_epoch_secs: u64,
}

/// Narrow authorization & revocation repository trait designed to swap from W04 test/local
/// `InMemoryAuthRepository` to W05 PostgreSQL / SQLx (`composite FKs`) cleanly without modifying RBAC logic.
pub trait AuthorizationRepository: Send + Sync + std::fmt::Debug {
    fn find_user(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserRecord>, AuthorizationError>;

    fn find_org_membership(
        &self,
        org_id: &OrganizationScope,
        user_id: &str,
    ) -> Result<Option<OrgMembershipRecord>, AuthorizationError>;

    fn find_project_membership(
        &self,
        project_id: &ProjectScope,
        user_id: &str,
    ) -> Result<Option<ProjectMembershipRecord>, AuthorizationError>;

    fn find_project_org(
        &self,
        project_id: &ProjectScope,
    ) -> Result<Option<OrganizationScope>, AuthorizationError>;

    fn find_resource_owner(
        &self,
        resource_id: &str,
    ) -> Result<Option<ResourceOwnershipRecord>, AuthorizationError>;

    fn find_target_approval(
        &self,
        target_id: &TargetId,
    ) -> Result<Option<TargetApprovalRecord>, AuthorizationError>;

    fn find_ci_token(
        &self,
        token_id: &str,
    ) -> Result<Option<CiTokenAuthRecord>, AuthorizationError>;

    fn find_runner(&self, runner_id: &str) -> Result<Option<RunnerAuthRecord>, AuthorizationError>;

    fn record_audit(&self, event: SanitizedAuditEvent) -> Result<(), AuthorizationError>;
}

/// Test and local-development-only deterministic in-memory authorization repository.
///
/// Hosted startup (`APP_ENV=demo|pilot`) rejects `InMemoryAuthRepository` via `ApiStartupConfig`.
#[derive(Debug, Default)]
pub struct InMemoryAuthRepository {
    users: RwLock<BTreeMap<(String, String), UserRecord>>,
    org_members: RwLock<BTreeMap<(String, String), OrgMembershipRecord>>,
    project_orgs: RwLock<BTreeMap<String, OrganizationScope>>,
    project_members: RwLock<BTreeMap<(String, String), ProjectMembershipRecord>>,
    resources: RwLock<BTreeMap<String, ResourceOwnershipRecord>>,
    targets: RwLock<BTreeMap<String, TargetApprovalRecord>>,
    ci_tokens: RwLock<BTreeMap<String, CiTokenAuthRecord>>,
    runners: RwLock<BTreeMap<String, RunnerAuthRecord>>,
    audit_log: RwLock<Vec<SanitizedAuditEvent>>,
    simulate_unavailable: RwLock<bool>,
}

impl InMemoryAuthRepository {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_unavailable(&self, unavailable: bool) {
        *self
            .simulate_unavailable
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = unavailable;
    }

    fn ensure_available(&self) -> Result<(), AuthorizationError> {
        if *self
            .simulate_unavailable
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Err(AuthorizationError::RepositoryUnavailable);
        }
        Ok(())
    }

    pub fn upsert_user(&self, rec: UserRecord) {
        self.users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((rec.issuer.clone(), rec.subject.clone()), rec);
    }

    pub fn set_user_status(&self, issuer: &str, subject: &str, status: RecordStatus) {
        if let Some(u) = self
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&(issuer.to_owned(), subject.to_owned()))
        {
            u.status = status;
        }
    }

    pub fn upsert_org_membership(&self, rec: OrgMembershipRecord) {
        self.org_members
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((rec.org_id.as_str().to_owned(), rec.user_id.clone()), rec);
    }

    pub fn register_project(&self, project_id: ProjectScope, org_id: OrganizationScope) {
        self.project_orgs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(project_id.as_str().to_owned(), org_id);
    }

    pub fn upsert_project_membership(&self, rec: ProjectMembershipRecord) {
        self.project_members
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                (rec.project_id.as_str().to_owned(), rec.user_id.clone()),
                rec,
            );
    }

    pub fn set_project_membership_role_and_status(
        &self,
        project_id: &ProjectScope,
        user_id: &str,
        role: Role,
        status: RecordStatus,
    ) {
        if let Some(pm) = self
            .project_members
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&(project_id.as_str().to_owned(), user_id.to_owned()))
        {
            pm.role = role;
            pm.status = status;
        }
    }

    pub fn upsert_resource(&self, rec: ResourceOwnershipRecord) {
        self.resources
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(rec.resource_id.clone(), rec);
    }

    pub fn upsert_target(&self, rec: TargetApprovalRecord) {
        self.targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(rec.target_id.as_str().to_owned(), rec);
    }

    pub fn revoke_target(&self, target_id: &TargetId) {
        if let Some(t) = self
            .targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(target_id.as_str())
        {
            t.status = RecordStatus::Revoked;
        }
    }

    pub fn upsert_ci_token(&self, rec: CiTokenAuthRecord) {
        self.ci_tokens
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(rec.token_id.clone(), rec);
    }

    pub fn revoke_ci_token(&self, token_id: &str) {
        if let Some(t) = self
            .ci_tokens
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(token_id)
        {
            t.status = RecordStatus::Revoked;
        }
    }

    pub fn upsert_runner(&self, rec: RunnerAuthRecord) {
        self.runners
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(rec.runner_id.as_str().to_owned(), rec);
    }

    pub fn revoke_runner(&self, runner_id: &RunnerId) {
        if let Some(r) = self
            .runners
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(runner_id.as_str())
        {
            r.status = RecordStatus::Revoked;
        }
    }

    pub fn audit_events(&self) -> Vec<SanitizedAuditEvent> {
        self.audit_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl AuthorizationRepository for InMemoryAuthRepository {
    fn find_user(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserRecord>, AuthorizationError> {
        self.ensure_available()?;
        Ok(self
            .users
            .read()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .get(&(issuer.to_owned(), subject.to_owned()))
            .cloned())
    }

    fn find_org_membership(
        &self,
        org_id: &OrganizationScope,
        user_id: &str,
    ) -> Result<Option<OrgMembershipRecord>, AuthorizationError> {
        self.ensure_available()?;
        Ok(self
            .org_members
            .read()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .get(&(org_id.as_str().to_owned(), user_id.to_owned()))
            .cloned())
    }

    fn find_project_membership(
        &self,
        project_id: &ProjectScope,
        user_id: &str,
    ) -> Result<Option<ProjectMembershipRecord>, AuthorizationError> {
        self.ensure_available()?;
        Ok(self
            .project_members
            .read()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .get(&(project_id.as_str().to_owned(), user_id.to_owned()))
            .cloned())
    }

    fn find_project_org(
        &self,
        project_id: &ProjectScope,
    ) -> Result<Option<OrganizationScope>, AuthorizationError> {
        self.ensure_available()?;
        Ok(self
            .project_orgs
            .read()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .get(project_id.as_str())
            .cloned())
    }

    fn find_resource_owner(
        &self,
        resource_id: &str,
    ) -> Result<Option<ResourceOwnershipRecord>, AuthorizationError> {
        self.ensure_available()?;
        Ok(self
            .resources
            .read()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .get(resource_id)
            .cloned())
    }

    fn find_target_approval(
        &self,
        target_id: &TargetId,
    ) -> Result<Option<TargetApprovalRecord>, AuthorizationError> {
        self.ensure_available()?;
        Ok(self
            .targets
            .read()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .get(target_id.as_str())
            .cloned())
    }

    fn find_ci_token(
        &self,
        token_id: &str,
    ) -> Result<Option<CiTokenAuthRecord>, AuthorizationError> {
        self.ensure_available()?;
        Ok(self
            .ci_tokens
            .read()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .get(token_id)
            .cloned())
    }

    fn find_runner(&self, runner_id: &str) -> Result<Option<RunnerAuthRecord>, AuthorizationError> {
        self.ensure_available()?;
        Ok(self
            .runners
            .read()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .get(runner_id)
            .cloned())
    }

    fn record_audit(&self, event: SanitizedAuditEvent) -> Result<(), AuthorizationError> {
        self.ensure_available()?;
        self.audit_log
            .write()
            .map_err(|_| AuthorizationError::RepositoryUnavailable)?
            .push(event);
        Ok(())
    }
}

/// Evaluates whether a human role grants `permission` per SDE Section 8.1 & W04 Section 15.
pub const fn human_role_allows(role: Role, perm: Permission) -> bool {
    matches!(
        (role, perm),
        (
            Role::Admin,
            Permission::CreateProject
                | Permission::ManageMemberships
                | Permission::ApproveTarget
                | Permission::ConfigureActorReferences
                | Permission::DraftRule
                | Permission::ApproveReleaseRule
                | Permission::TriggerVerification
                | Permission::ReadAuthorizedResults
                | Permission::ManageCiCredentials,
        ) | (
            Role::Developer,
            Permission::DraftRule
                | Permission::TriggerVerification
                | Permission::ReadAuthorizedResults,
        ) | (Role::Viewer, Permission::ReadAuthorizedResults)
    )
}

/// Service-layer deny-by-default authorization evaluator enforcing org, project, membership,
/// resource ownership, revocation, expiry, and exact role/principal separation.
#[derive(Debug)]
pub struct Authorizer<'a> {
    repo: &'a dyn AuthorizationRepository,
}

impl<'a> Authorizer<'a> {
    pub fn new(repo: &'a dyn AuthorizationRepository) -> Self {
        Self { repo }
    }

    /// Evaluates authorization and records a sanitized audit event.
    ///
    /// Rejects any attempt to supply fake client-side org/project ownership or cross-principal privilege.
    pub fn authorize(
        &self,
        principal: &AuthenticatedPrincipal,
        perm: Permission,
        ctx: &ApprovalContext,
    ) -> Result<(), AuthorizationError> {
        let decision = self.authorize_inner(principal, perm, ctx);
        let _ = self.repo.record_audit(SanitizedAuditEvent {
            actor_ref: principal.audit_actor_ref(),
            action: perm,
            org_id: ctx.org_id.as_str().to_owned(),
            project_id: ctx.project_id.as_str().to_owned(),
            resource_id: ctx.resource_id.clone(),
            allowed: decision.is_ok(),
            timestamp_epoch_secs: ctx.now_epoch_secs,
        });
        decision
    }

    fn authorize_inner(
        &self,
        principal: &AuthenticatedPrincipal,
        perm: Permission,
        ctx: &ApprovalContext,
    ) -> Result<(), AuthorizationError> {
        // Verify project belongs to the claimed organization via trusted repository (never trust caller).
        // Exception: `CreateProject` is org-level before project creation unless project is already registered.
        if perm != Permission::CreateProject {
            let actual_org = self
                .repo
                .find_project_org(&ctx.project_id)?
                .ok_or(AuthorizationError::ResourceNotFoundOrForbidden)?;
            if actual_org != ctx.org_id {
                return Err(AuthorizationError::ResourceNotFoundOrForbidden);
            }
        }

        // Verify resource ownership when a resource identifier is supplied.
        if let Some(ref res_id) = ctx.resource_id {
            let res_owner = self
                .repo
                .find_resource_owner(res_id)?
                .ok_or(AuthorizationError::ResourceNotFoundOrForbidden)?;
            if res_owner.org_id != ctx.org_id || res_owner.project_id != ctx.project_id {
                return Err(AuthorizationError::ResourceNotFoundOrForbidden);
            }
        }

        // Verify target belongs to project and is active/unexpired if target_id specified.
        if let Some(ref target_id) = ctx.target_id {
            let target = self
                .repo
                .find_target_approval(target_id)?
                .ok_or(AuthorizationError::ResourceNotFoundOrForbidden)?;
            if target.org_id != ctx.org_id
                || target.project_id != ctx.project_id
                || target.status != RecordStatus::Active
                || ctx.now_epoch_secs >= target.expires_at
            {
                return Err(AuthorizationError::Forbidden);
            }
        }

        match principal {
            AuthenticatedPrincipal::Human(human) => {
                if ctx.now_epoch_secs >= human.expires_at() {
                    return Err(AuthorizationError::Forbidden);
                }
                let user = self
                    .repo
                    .find_user(human.issuer(), human.subject())?
                    .ok_or(AuthorizationError::MembershipRequired)?;
                if user.status != RecordStatus::Active {
                    return Err(AuthorizationError::MembershipRequired);
                }
                let org_mem = self
                    .repo
                    .find_org_membership(&ctx.org_id, &user.user_id)?
                    .ok_or(AuthorizationError::MembershipRequired)?;
                if org_mem.status != RecordStatus::Active {
                    return Err(AuthorizationError::MembershipRequired);
                }
                if perm == Permission::CreateProject {
                    // Org membership active; require Admin project role in an admin project or org-level check
                    // via explicit project membership when supplied.
                    let pm = self
                        .repo
                        .find_project_membership(&ctx.project_id, &user.user_id)?
                        .ok_or(AuthorizationError::MembershipRequired)?;
                    if pm.status != RecordStatus::Active
                        || pm.org_id != ctx.org_id
                        || !human_role_allows(pm.role, perm)
                    {
                        return Err(AuthorizationError::Forbidden);
                    }
                    return Ok(());
                }
                let pm = self
                    .repo
                    .find_project_membership(&ctx.project_id, &user.user_id)?
                    .ok_or(AuthorizationError::MembershipRequired)?;
                if pm.status != RecordStatus::Active || pm.org_id != ctx.org_id {
                    return Err(AuthorizationError::MembershipRequired);
                }
                if !human_role_allows(pm.role, perm) {
                    return Err(AuthorizationError::Forbidden);
                }
                Ok(())
            }
            AuthenticatedPrincipal::Ci(ci) => {
                let ci_rec = self
                    .repo
                    .find_ci_token(ci.token_id())?
                    .ok_or(AuthorizationError::Forbidden)?;
                if ci_rec.status != RecordStatus::Active || ctx.now_epoch_secs >= ci_rec.expires_at
                {
                    return Err(AuthorizationError::Forbidden);
                }
                if ci_rec.org_id != ctx.org_id || ci_rec.project_id != ctx.project_id {
                    return Err(AuthorizationError::ResourceNotFoundOrForbidden);
                }
                if ci.org_id() != &ctx.org_id || ci.project_id() != &ctx.project_id {
                    return Err(AuthorizationError::ResourceNotFoundOrForbidden);
                }
                let required_scope = match perm {
                    Permission::TriggerVerification => CiOperationScope::TriggerVerification,
                    Permission::ReadAuthorizedResults => CiOperationScope::ReadAuthorizedResults,
                    _ => return Err(AuthorizationError::Forbidden),
                };
                if !ci.allows(required_scope)
                    || !ci_rec.allowed_operations.contains(&required_scope)
                {
                    return Err(AuthorizationError::Forbidden);
                }
                Ok(())
            }
            AuthenticatedPrincipal::Runner(runner) => {
                let rec = self
                    .repo
                    .find_runner(runner.runner_id().as_str())?
                    .ok_or(AuthorizationError::Forbidden)?;
                if rec.status != RecordStatus::Active {
                    return Err(AuthorizationError::Forbidden);
                }
                if rec.org_id != ctx.org_id || rec.assigned_project_id != ctx.project_id {
                    return Err(AuthorizationError::ResourceNotFoundOrForbidden);
                }
                if runner.org_id() != &ctx.org_id || runner.assigned_project_id() != &ctx.project_id
                {
                    return Err(AuthorizationError::ResourceNotFoundOrForbidden);
                }
                if let Some(ref target_id) = ctx.target_id {
                    if target_id != &rec.assigned_target_id
                        || target_id != runner.assigned_target_id()
                    {
                        return Err(AuthorizationError::Forbidden);
                    }
                }
                if let Some(ref attempt_id) = ctx.attempt_id {
                    if rec.assigned_attempt_id.as_ref() != Some(attempt_id)
                        || runner.assigned_attempt_id() != Some(attempt_id)
                    {
                        return Err(AuthorizationError::Forbidden);
                    }
                }
                let required_scope = match perm {
                    Permission::ClaimExecutionJobs => RunnerOperationScope::ClaimExecutionJobs,
                    Permission::HeartbeatExecution => RunnerOperationScope::HeartbeatExecution,
                    Permission::SubmitExecutionObservations => {
                        RunnerOperationScope::SubmitExecutionObservations
                    }
                    _ => return Err(AuthorizationError::Forbidden),
                };
                if !runner.allows(required_scope)
                    || !rec.allowed_operations.contains(&required_scope)
                {
                    return Err(AuthorizationError::Forbidden);
                }
                Ok(())
            }
        }
    }
}

/// Minimal service layer demonstrating non-middleware authorization enforcement on direct calls.
#[derive(Debug)]
pub struct ProjectService<'a> {
    authorizer: Authorizer<'a>,
}

impl<'a> ProjectService<'a> {
    pub fn new(repo: &'a dyn AuthorizationRepository) -> Self {
        Self {
            authorizer: Authorizer::new(repo),
        }
    }

    pub fn approve_target(
        &self,
        principal: &AuthenticatedPrincipal,
        ctx: &ApprovalContext,
    ) -> Result<&'static str, AuthorizationError> {
        self.authorizer
            .authorize(principal, Permission::ApproveTarget, ctx)?;
        Ok("target_approved")
    }

    pub fn trigger_verification(
        &self,
        principal: &AuthenticatedPrincipal,
        ctx: &ApprovalContext,
    ) -> Result<&'static str, AuthorizationError> {
        self.authorizer
            .authorize(principal, Permission::TriggerVerification, ctx)?;
        Ok("verification_triggered")
    }

    pub fn read_authorized_results(
        &self,
        principal: &AuthenticatedPrincipal,
        ctx: &ApprovalContext,
    ) -> Result<&'static str, AuthorizationError> {
        self.authorizer
            .authorize(principal, Permission::ReadAuthorizedResults, ctx)?;
        Ok("authorized_results")
    }

    pub fn submit_runner_observations(
        &self,
        principal: &AuthenticatedPrincipal,
        ctx: &ApprovalContext,
    ) -> Result<&'static str, AuthorizationError> {
        self.authorizer
            .authorize(principal, Permission::SubmitExecutionObservations, ctx)?;
        Ok("observations_accepted")
    }
}

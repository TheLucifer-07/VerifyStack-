use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::AuthenticationError;

fn validate_scope_id(raw: &str, max_len: usize) -> Result<String, AuthenticationError> {
    if raw.is_empty()
        || raw.len() > max_len
        || raw.trim() != raw
        || raw.chars().any(char::is_control)
    {
        return Err(AuthenticationError::InvalidToken);
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(AuthenticationError::InvalidToken);
    }
    Ok(raw.to_owned())
}

/// Validated organization identifier scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OrganizationScope(String);

impl OrganizationScope {
    pub fn parse(raw: &str) -> Result<Self, AuthenticationError> {
        Ok(Self(validate_scope_id(raw, 128)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated project identifier scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProjectScope(String);

impl ProjectScope {
    pub fn parse(raw: &str) -> Result<Self, AuthenticationError> {
        Ok(Self(validate_scope_id(raw, 128)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated target identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TargetId(String);

impl TargetId {
    pub fn parse(raw: &str) -> Result<Self, AuthenticationError> {
        Ok(Self(validate_scope_id(raw, 128)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated runner identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RunnerId(String);

impl RunnerId {
    pub fn parse(raw: &str) -> Result<Self, AuthenticationError> {
        Ok(Self(validate_scope_id(raw, 128)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated job attempt scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AttemptScope(String);

impl AttemptScope {
    pub fn parse(raw: &str) -> Result<Self, AuthenticationError> {
        Ok(Self(validate_scope_id(raw, 128)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Human project roles defined in SDE Section 8.1 and W04 Section 15.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Developer,
    Viewer,
}

/// Complete 12-operation permission matrix from SDE Section 8.1 and W04 Section 15.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    CreateProject,
    ManageMemberships,
    ApproveTarget,
    ConfigureActorReferences,
    DraftRule,
    ApproveReleaseRule,
    TriggerVerification,
    ReadAuthorizedResults,
    ManageCiCredentials,
    ClaimExecutionJobs,
    HeartbeatExecution,
    SubmitExecutionObservations,
}

/// Allowed scoped CI operations (explicitly bounded — never administrative or runner actions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiOperationScope {
    TriggerVerification,
    ReadAuthorizedResults,
}

/// Allowed scoped Runner internal operations (explicitly bounded — never human/admin actions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerOperationScope {
    ClaimExecutionJobs,
    HeartbeatExecution,
    SubmitExecutionObservations,
}

/// Domain 1: Human user authenticated via verified Amazon Cognito access token.
///
/// Notice Cognito supplies identity (`issuer`, `subject`, `client_id`, `scopes`) ONLY — project roles
/// and memberships are NEVER read from untrusted JWT claims and MUST be resolved from `AuthorizationRepository`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanPrincipal {
    issuer: String,
    subject: String,
    client_id: String,
    scopes: BTreeSet<String>,
    expires_at: u64,
}

impl HumanPrincipal {
    pub fn new(
        issuer: String,
        subject: String,
        client_id: String,
        scopes: BTreeSet<String>,
        expires_at: u64,
    ) -> Result<Self, AuthenticationError> {
        if issuer.trim().is_empty()
            || subject.trim().is_empty()
            || subject.len() > 256
            || subject.chars().any(char::is_control)
            || client_id.trim().is_empty()
        {
            return Err(AuthenticationError::InvalidToken);
        }
        Ok(Self {
            issuer,
            subject,
            client_id,
            scopes,
            expires_at,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn scopes(&self) -> &BTreeSet<String> {
        &self.scopes
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Domain 2: Project-scoped non-human CI identity authenticated via opaque hashed CI token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiPrincipal {
    token_id: String,
    org_id: OrganizationScope,
    project_id: ProjectScope,
    allowed_operations: BTreeSet<CiOperationScope>,
    expires_at: u64,
}

impl CiPrincipal {
    pub fn new(
        token_id: String,
        org_id: OrganizationScope,
        project_id: ProjectScope,
        allowed_operations: BTreeSet<CiOperationScope>,
        expires_at: u64,
    ) -> Result<Self, AuthenticationError> {
        let token_id = validate_scope_id(&token_id, 128)?;
        if allowed_operations.is_empty() {
            return Err(AuthenticationError::InsufficientScopes);
        }
        Ok(Self {
            token_id,
            org_id,
            project_id,
            allowed_operations,
            expires_at,
        })
    }

    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    pub fn org_id(&self) -> &OrganizationScope {
        &self.org_id
    }

    pub fn project_id(&self) -> &ProjectScope {
        &self.project_id
    }

    pub fn allows(&self, op: CiOperationScope) -> bool {
        self.allowed_operations.contains(&op)
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Domain 3: Internal execution-plane runner identity authenticated via private runner secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerPrincipal {
    runner_id: RunnerId,
    org_id: OrganizationScope,
    assigned_project_id: ProjectScope,
    assigned_target_id: TargetId,
    assigned_attempt_id: Option<AttemptScope>,
    allowed_operations: BTreeSet<RunnerOperationScope>,
}

impl RunnerPrincipal {
    pub fn new(
        runner_id: RunnerId,
        org_id: OrganizationScope,
        assigned_project_id: ProjectScope,
        assigned_target_id: TargetId,
        assigned_attempt_id: Option<AttemptScope>,
        allowed_operations: BTreeSet<RunnerOperationScope>,
    ) -> Result<Self, AuthenticationError> {
        if allowed_operations.is_empty() {
            return Err(AuthenticationError::InsufficientScopes);
        }
        Ok(Self {
            runner_id,
            org_id,
            assigned_project_id,
            assigned_target_id,
            assigned_attempt_id,
            allowed_operations,
        })
    }

    pub fn runner_id(&self) -> &RunnerId {
        &self.runner_id
    }

    pub fn org_id(&self) -> &OrganizationScope {
        &self.org_id
    }

    pub fn assigned_project_id(&self) -> &ProjectScope {
        &self.assigned_project_id
    }

    pub fn assigned_target_id(&self) -> &TargetId {
        &self.assigned_target_id
    }

    pub fn assigned_attempt_id(&self) -> Option<&AttemptScope> {
        self.assigned_attempt_id.as_ref()
    }

    pub fn allows(&self, op: RunnerOperationScope) -> bool {
        self.allowed_operations.contains(&op)
    }
}

/// Strictly separated VerifyStack API principal domains.
///
/// Target Actor identities (Domain 4: synthetic application owner/challenger credentials)
/// intentionally have NO variant here and are statically unrepresentable as API principals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticatedPrincipal {
    Human(HumanPrincipal),
    Ci(CiPrincipal),
    Runner(RunnerPrincipal),
}

impl AuthenticatedPrincipal {
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Human(_) => "human",
            Self::Ci(_) => "ci",
            Self::Runner(_) => "runner",
        }
    }

    pub fn audit_actor_ref(&self) -> String {
        match self {
            Self::Human(h) => format!("human:{}:{}", h.issuer(), h.subject()),
            Self::Ci(c) => format!("ci:{}:{}", c.project_id().as_str(), c.token_id()),
            Self::Runner(r) => format!("runner:{}", r.runner_id().as_str()),
        }
    }
}

/// Context required to evaluate an authorization check at the service boundary.
#[derive(Debug, Clone)]
pub struct ApprovalContext {
    pub org_id: OrganizationScope,
    pub project_id: ProjectScope,
    pub resource_id: Option<String>,
    pub target_id: Option<TargetId>,
    pub attempt_id: Option<AttemptScope>,
    pub now_epoch_secs: u64,
}

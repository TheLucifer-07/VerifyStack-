use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use vs_core::ActorAlias;
use vs_transport::{ActorCredentials, CancellationToken, ExecutionProfile, TargetOrigin};

use crate::error::{CredentialProviderError, SecretValue};

/// Boxed future type enabling clean `Send + Sync` object-safe async traits without extra crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Maximum accepted secret payload size returned by AWS Secrets Manager (`16 KiB`).
pub const MAX_SECRET_PAYLOAD_BYTES: usize = 16_384;

/// Supported credential provider categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    LocalSynthetic,
    AwsSecretsManager,
    ControlledMock,
}

fn parse_clean_id(
    raw: &str,
    max_len: usize,
    field: &'static str,
) -> Result<String, CredentialProviderError> {
    if raw.is_empty()
        || raw.len() > max_len
        || raw.trim() != raw
        || raw.chars().any(char::is_control)
    {
        return Err(CredentialProviderError::InvalidBinding(field));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(CredentialProviderError::InvalidBinding(field));
    }
    Ok(raw.to_owned())
}

/// Validated organization identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OrganizationId(String);

impl OrganizationId {
    pub fn parse(raw: &str) -> Result<Self, CredentialProviderError> {
        Ok(Self(parse_clean_id(raw, 128, "invalid organization_id")?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated project identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProjectId(String);

impl ProjectId {
    pub fn parse(raw: &str) -> Result<Self, CredentialProviderError> {
        Ok(Self(parse_clean_id(raw, 128, "invalid project_id")?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated approved target identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TargetId(String);

impl TargetId {
    pub fn parse(raw: &str) -> Result<Self, CredentialProviderError> {
        Ok(Self(parse_clean_id(raw, 128, "invalid target_id")?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated runner identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RunnerId(String);

impl RunnerId {
    pub fn parse(raw: &str) -> Result<Self, CredentialProviderError> {
        Ok(Self(parse_clean_id(raw, 128, "invalid runner_id")?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated execution assignment / attempt identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RunnerAssignmentId(String);

impl RunnerAssignmentId {
    pub fn parse(raw: &str) -> Result<Self, CredentialProviderError> {
        Ok(Self(parse_clean_id(raw, 128, "invalid assignment_id")?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated immutable actor configuration version identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ActorVersionId(String);

impl ActorVersionId {
    pub fn parse(raw: &str) -> Result<Self, CredentialProviderError> {
        Ok(Self(parse_clean_id(raw, 128, "invalid actor_version")?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated upstream provider secret version identifier (e.g., AWS Secrets Manager `VersionId`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProviderVersionId(String);

impl ProviderVersionId {
    pub fn parse(raw: &str) -> Result<Self, CredentialProviderError> {
        if raw.is_empty()
            || raw.len() > 256
            || raw.trim() != raw
            || raw.chars().any(char::is_control)
        {
            return Err(CredentialProviderError::VersionMismatch);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Closed enumeration of local synthetic environment slots.
///
/// Untrusted rules, HTTP requests, or CLI flags cannot supply arbitrary environment variable names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovedLocalEnvSlot {
    OwnerActor,
    ChallengerActor,
}

impl ApprovedLocalEnvSlot {
    pub const fn primary_var(self) -> &'static str {
        match self {
            Self::OwnerActor => "VERIFYSTACK_LOCAL_OWNER_TOKEN",
            Self::ChallengerActor => "VERIFYSTACK_LOCAL_CHALLENGER_TOKEN",
        }
    }

    pub const fn compat_vars(self) -> &'static [&'static str] {
        match self {
            Self::OwnerActor => &[
                "VERIFYSTACK_LOCAL_OWNER_TOKEN",
                "DEMO_API_OWNER_TOKEN",
                "FIXTURE_OWNER_ACTOR_SECRET",
            ],
            Self::ChallengerActor => &[
                "VERIFYSTACK_LOCAL_CHALLENGER_TOKEN",
                "DEMO_API_CHALLENGER_TOKEN",
                "FIXTURE_CHALLENGER_ACTOR_SECRET",
            ],
        }
    }
}

/// Strictly validated credential source reference derived solely from operator/approved config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialReference {
    /// Local synthetic fixture credential slot (allowed exclusively under `ExecutionProfile::Local`).
    LocalSynthetic {
        slot: ApprovedLocalEnvSlot,
        actor_alias: ActorAlias,
    },
    /// Scoped AWS Secrets Manager resource bound to account, region, prefix, and optional pinned version.
    AwsSecretsManager {
        arn: String,
        expected_account: String,
        expected_region: String,
        required_name_prefix: String,
        pinned_version_id: Option<ProviderVersionId>,
    },
}

impl CredentialReference {
    /// Validates and constructs an AWS Secrets Manager credential reference scoped to a specific
    /// account, region, and approved project prefix (preventing cross-project ARN substitution).
    pub fn aws_secrets_manager(
        arn: &str,
        expected_account: &str,
        expected_region: &str,
        required_name_prefix: &str,
        pinned_version_id: Option<ProviderVersionId>,
    ) -> Result<Self, CredentialProviderError> {
        validate_aws_sm_arn(arn, expected_account, expected_region, required_name_prefix)?;
        Ok(Self::AwsSecretsManager {
            arn: arn.to_owned(),
            expected_account: expected_account.to_owned(),
            expected_region: expected_region.to_owned(),
            required_name_prefix: required_name_prefix.to_owned(),
            pinned_version_id,
        })
    }
}

/// Parses and enforces strict AWS Secrets Manager ARN structure:
/// `arn:aws:secretsmanager:<region>:<12-digit-account>:secret:<name>`
pub fn validate_aws_sm_arn(
    arn: &str,
    expected_account: &str,
    expected_region: &str,
    required_name_prefix: &str,
) -> Result<(), CredentialProviderError> {
    if arn.is_empty() || arn.len() > 512 || arn.trim() != arn || arn.chars().any(char::is_control) {
        return Err(CredentialProviderError::UnauthorizedSecretReference(
            "malformed secret ARN",
        ));
    }
    if expected_account.len() != 12 || !expected_account.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CredentialProviderError::UnauthorizedSecretReference(
            "expected AWS account must be 12 ASCII digits",
        ));
    }
    if expected_region.is_empty()
        || expected_region.len() > 32
        || !expected_region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(CredentialProviderError::UnauthorizedSecretReference(
            "invalid expected AWS region",
        ));
    }
    if required_name_prefix.is_empty()
        || required_name_prefix.contains("..")
        || required_name_prefix.contains('*')
        || required_name_prefix.contains('?')
    {
        return Err(CredentialProviderError::UnauthorizedSecretReference(
            "invalid required secret prefix",
        ));
    }

    let parts: Vec<&str> = arn.split(':').collect();
    if parts.len() != 7
        || parts[0] != "arn"
        || parts[1] != "aws"
        || parts[2] != "secretsmanager"
        || parts[5] != "secret"
    {
        return Err(CredentialProviderError::UnauthorizedSecretReference(
            "ARN must match arn:aws:secretsmanager:<region>:<account>:secret:<name>",
        ));
    }
    if parts[3] != expected_region {
        return Err(CredentialProviderError::UnauthorizedSecretReference(
            "secret ARN region does not match approved region",
        ));
    }
    if parts[4] != expected_account {
        return Err(CredentialProviderError::UnauthorizedSecretReference(
            "secret ARN account does not match approved account",
        ));
    }
    let secret_name = parts[6];
    if secret_name.is_empty()
        || secret_name.contains("..")
        || secret_name.contains('*')
        || secret_name.contains('?')
        || !secret_name.starts_with(required_name_prefix)
    {
        return Err(CredentialProviderError::UnauthorizedSecretReference(
            "secret name violates approved project prefix or path boundary",
        ));
    }
    Ok(())
}

/// Complete authorization-bound actor credential contract passed into a `CredentialProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialBinding {
    pub org_id: OrganizationId,
    pub project_id: ProjectId,
    pub target_id: TargetId,
    pub target_origin: TargetOrigin,
    pub profile: ExecutionProfile,
    pub actor_alias: ActorAlias,
    pub actor_version: ActorVersionId,
    pub expected_subject: String,
    pub expected_tenant: String,
    pub assignment_id: RunnerAssignmentId,
    pub credential_ref: CredentialReference,
}

impl CredentialBinding {
    /// Validates binding invariants (clean subject/tenant, profile vs credential reference compatibility).
    pub fn validate(&self) -> Result<(), CredentialProviderError> {
        if !is_clean_non_empty(&self.expected_subject) || !is_clean_non_empty(&self.expected_tenant)
        {
            return Err(CredentialProviderError::InvalidBinding(
                "expected_subject and expected_tenant must be clean non-empty strings",
            ));
        }
        match (&self.credential_ref, self.profile) {
            (CredentialReference::LocalSynthetic { actor_alias, .. }, ExecutionProfile::Local) => {
                if actor_alias != &self.actor_alias {
                    return Err(CredentialProviderError::InvalidBinding(
                        "local credential slot alias mismatch",
                    ));
                }
            }
            (CredentialReference::LocalSynthetic { .. }, _) => {
                return Err(CredentialProviderError::LocalProviderDisabledInHostedMode);
            }
            (
                CredentialReference::AwsSecretsManager {
                    arn,
                    expected_account,
                    expected_region,
                    required_name_prefix,
                    ..
                },
                _,
            ) => {
                validate_aws_sm_arn(arn, expected_account, expected_region, required_name_prefix)?;
                let project_segment = format!("/{}/", self.project_id.as_str());
                if !required_name_prefix.contains(&project_segment)
                    && !required_name_prefix.starts_with(&format!("{}/", self.project_id.as_str()))
                {
                    return Err(CredentialProviderError::UnauthorizedSecretReference(
                        "secret prefix must scope to authorized project",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn is_clean_non_empty(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 256 && raw.trim() == raw && !raw.chars().any(char::is_control)
}

/// Non-secret metadata safe for diagnostics, logs, and evidence metadata (never contains secret tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialSnapshotMetadata {
    pub org_id: OrganizationId,
    pub project_id: ProjectId,
    pub target_id: TargetId,
    pub actor_alias: ActorAlias,
    pub actor_version: ActorVersionId,
    pub provider_kind: ProviderKind,
    pub provider_version_id: ProviderVersionId,
    pub expected_subject: String,
    pub expected_tenant: String,
    pub expires_at_epoch_secs: Option<u64>,
    pub fetched_at_epoch_secs: u64,
    pub target_origin: String,
}

/// Immutable per-run actor credential snapshot resolved prior to probe execution.
///
/// Omits `Serialize` and redacts `Debug` so raw bearer material cannot accidentally leak into
/// structured API responses or evidence manifests.
pub struct ActorCredentialSnapshot {
    secret: SecretValue,
    metadata: CredentialSnapshotMetadata,
    binding: CredentialBinding,
}

impl std::fmt::Debug for ActorCredentialSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActorCredentialSnapshot")
            .field("secret", &"[REDACTED]")
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl ActorCredentialSnapshot {
    /// Constructs a validated immutable credential snapshot.
    pub fn new(
        secret: SecretValue,
        binding: CredentialBinding,
        provider_kind: ProviderKind,
        provider_version_id: ProviderVersionId,
        expires_at_epoch_secs: Option<u64>,
        fetched_at_epoch_secs: u64,
    ) -> Result<Self, CredentialProviderError> {
        binding.validate()?;
        if let Some(exp) = expires_at_epoch_secs {
            if exp <= fetched_at_epoch_secs {
                return Err(CredentialProviderError::CredentialExpired);
            }
        }
        let metadata = CredentialSnapshotMetadata {
            org_id: binding.org_id.clone(),
            project_id: binding.project_id.clone(),
            target_id: binding.target_id.clone(),
            actor_alias: binding.actor_alias.clone(),
            actor_version: binding.actor_version.clone(),
            provider_kind,
            provider_version_id,
            expected_subject: binding.expected_subject.clone(),
            expected_tenant: binding.expected_tenant.clone(),
            expires_at_epoch_secs,
            fetched_at_epoch_secs,
            target_origin: binding.target_origin.as_str().to_owned(),
        };
        Ok(Self {
            secret,
            metadata,
            binding,
        })
    }

    pub fn metadata(&self) -> &CredentialSnapshotMetadata {
        &self.metadata
    }

    pub fn binding(&self) -> &CredentialBinding {
        &self.binding
    }

    pub fn is_expired(&self, now_epoch_secs: u64) -> bool {
        self.metadata
            .expires_at_epoch_secs
            .is_some_and(|exp| now_epoch_secs >= exp)
    }

    pub fn to_transport_secret(
        &self,
    ) -> Result<vs_transport::LocalSecret, CredentialProviderError> {
        self.secret.to_transport_secret()
    }

    pub fn expose_secret(&self) -> &str {
        self.secret.expose_secret()
    }
}

/// Paired immutable snapshots (`owner` + `challenger`) required for one verification run.
#[derive(Debug)]
pub struct RunCredentialBundle {
    pub owner: ActorCredentialSnapshot,
    pub challenger: ActorCredentialSnapshot,
}

impl RunCredentialBundle {
    /// Validates paired snapshots (same org/project/target/origin/assignment, distinct aliases,
    /// distinct subjects, distinct tenants, non-expired) and constructs `vs_transport::ActorCredentials`.
    pub fn build_validated_transport_credentials(
        &self,
        expected_owner_alias: &ActorAlias,
        expected_challenger_alias: &ActorAlias,
        now_epoch_secs: u64,
    ) -> Result<ActorCredentials, CredentialProviderError> {
        let o = self.owner.metadata();
        let c = self.challenger.metadata();

        if &o.actor_alias != expected_owner_alias || &c.actor_alias != expected_challenger_alias {
            return Err(CredentialProviderError::IdentityMismatch);
        }
        if o.actor_alias == c.actor_alias {
            return Err(CredentialProviderError::NonDistinctActorIdentities);
        }
        if o.org_id != c.org_id
            || o.project_id != c.project_id
            || o.target_id != c.target_id
            || o.target_origin != c.target_origin
            || self.owner.binding().assignment_id != self.challenger.binding().assignment_id
        {
            return Err(CredentialProviderError::InvalidBinding(
                "owner and challenger snapshots must belong to the same project, target, and assignment",
            ));
        }
        if o.expected_subject == c.expected_subject || o.expected_tenant == c.expected_tenant {
            return Err(CredentialProviderError::NonDistinctActorIdentities);
        }
        if self.owner.is_expired(now_epoch_secs) || self.challenger.is_expired(now_epoch_secs) {
            return Err(CredentialProviderError::CredentialExpired);
        }

        Ok(ActorCredentials {
            owner_token: self.owner.to_transport_secret()?,
            challenger_token: self.challenger.to_transport_secret()?,
        })
    }
}

/// Abstract credential provider implemented by Local, AWS Secrets Manager, and Controlled Mock adapters.
pub trait CredentialProvider: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> ProviderKind;

    /// Resolves a fresh immutable credential snapshot bound to `binding`.
    fn resolve_actor_credential<'a>(
        &'a self,
        binding: &'a CredentialBinding,
        now_epoch_secs: u64,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<ActorCredentialSnapshot, CredentialProviderError>>;

    /// Revalidates an active run's snapshot before accepting a final `PASS` verdict.
    ///
    /// Never swaps in a new secret version mid-run; fails closed if version rotated, expired, or revoked.
    fn revalidate_snapshot<'a>(
        &'a self,
        snapshot: &'a ActorCredentialSnapshot,
        now_epoch_secs: u64,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<(), CredentialProviderError>>;
}

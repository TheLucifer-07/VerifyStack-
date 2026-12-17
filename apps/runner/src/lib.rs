//! VerifyStack W04 execution plane runner (`vs-runner`).
//!
//! Boundary invariant (AGENTS.md & SDE Section 4):
//! - Zero direct SQLx / PostgreSQL dependencies or `DATABASE_URL` access.
//! - Zero Cognito / public user auth handling.
//! - Delegates 100% of HTTP probe execution through `vs-transport`.

pub mod aws_sm_provider;
pub mod credentials;
pub mod error;
pub mod execution;
pub mod local_provider;
pub mod mock_provider;

pub use aws_sm_provider::{
    AwsSdkSecretsManagerBackend, AwsSecretsManagerCredentialProvider, RawSecretResponse,
    SecretsManagerBackend, DEFAULT_AWS_SM_TIMEOUT,
};
pub use credentials::{
    validate_aws_sm_arn, ActorCredentialSnapshot, ActorVersionId, ApprovedLocalEnvSlot,
    CredentialBinding, CredentialProvider, CredentialReference, CredentialSnapshotMetadata,
    OrganizationId, ProjectId, ProviderKind, ProviderVersionId, RunCredentialBundle,
    RunnerAssignmentId, RunnerId, TargetId, MAX_SECRET_PAYLOAD_BYTES,
};
pub use error::{CredentialProviderError, RunnerError, SecretValue};
pub use execution::{
    evaluate_credential_preflight_failure, execute_scoped_verification, RunnerIdentityContext,
    ScopedExecutionOutput,
};
pub use local_provider::{
    LocalSyntheticCredentialProvider, LOCAL_SYNTHETIC_CHALLENGER_PLACEHOLDER,
    LOCAL_SYNTHETIC_OWNER_PLACEHOLDER,
};
pub use mock_provider::{
    ControlledMockCredentialProvider, MockActorEntry, MockSecretOutcome, MockSecretsManagerBackend,
};

/// Architectural boundary marker for `vs-runner`.
pub const CRATE_ROLE: &str = "execution_plane_scoped_credential_runner";

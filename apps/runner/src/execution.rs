use vs_core::{
    evaluate, ExecutionPlan, RelativePath, RunObservations, TransportFailureKind,
    VerificationResult,
};
use vs_transport::{
    failed_run_observations, CancellationToken, ExpectedIdentityPair, ProbeTransport,
};

use crate::credentials::{
    CredentialBinding, CredentialProvider, CredentialSnapshotMetadata, OrganizationId, ProjectId,
    RunCredentialBundle, RunnerAssignmentId, RunnerId, TargetId,
};
use crate::error::{CredentialProviderError, RunnerError, SecretValue};

/// Scoped execution-plane identity granted only for a specific project, target, and active assignment.
///
/// Runners have no direct DB access, cannot approve targets, and cannot self-assign `PASS`.
#[derive(Clone)]
pub struct RunnerIdentityContext {
    pub runner_id: RunnerId,
    pub org_id: OrganizationId,
    pub project_id: ProjectId,
    pub target_id: TargetId,
    pub assignment_id: RunnerAssignmentId,
    pub active: bool,
    runner_secret: SecretValue,
}

impl std::fmt::Debug for RunnerIdentityContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerIdentityContext")
            .field("runner_id", &self.runner_id)
            .field("org_id", &self.org_id)
            .field("project_id", &self.project_id)
            .field("target_id", &self.target_id)
            .field("assignment_id", &self.assignment_id)
            .field("active", &self.active)
            .field("runner_secret", &"[REDACTED]")
            .finish()
    }
}

impl RunnerIdentityContext {
    pub fn new(
        runner_id: RunnerId,
        org_id: OrganizationId,
        project_id: ProjectId,
        target_id: TargetId,
        assignment_id: RunnerAssignmentId,
        active: bool,
        runner_secret: SecretValue,
    ) -> Self {
        Self {
            runner_id,
            org_id,
            project_id,
            target_id,
            assignment_id,
            active,
            runner_secret,
        }
    }

    pub fn authorization_bearer(&self) -> String {
        format!("Bearer {}", self.runner_secret.expose_secret())
    }

    /// Rejects execution if the runner is revoked or the bindings belong to another project/target/assignment.
    pub fn authorize_execution(
        &self,
        owner_binding: &CredentialBinding,
        challenger_binding: &CredentialBinding,
        transport: &ProbeTransport,
    ) -> Result<(), RunnerError> {
        if !self.active {
            return Err(RunnerError::AuthorizationDenied("runner identity revoked"));
        }
        for binding in [owner_binding, challenger_binding] {
            if binding.org_id != self.org_id
                || binding.project_id != self.project_id
                || binding.target_id != self.target_id
                || binding.assignment_id != self.assignment_id
            {
                return Err(RunnerError::AuthorizationDenied(
                    "credential binding falls outside runner project/target/assignment scope",
                ));
            }
            if &binding.target_origin != transport.policy().approved_target().origin() {
                return Err(RunnerError::AuthorizationDenied(
                    "credential binding origin does not match approved transport target",
                ));
            }
        }
        Ok(())
    }
}

/// Sanitized outcome emitted by W04 scoped execution (contains zero secret values).
#[derive(Debug, Clone)]
pub struct ScopedExecutionOutput {
    pub owner_snapshot_metadata: CredentialSnapshotMetadata,
    pub challenger_snapshot_metadata: CredentialSnapshotMetadata,
    pub observations: RunObservations,
    pub verification_result: VerificationResult,
    pub revalidation_error: Option<CredentialProviderError>,
}

/// Executes a bounded five-probe verification run with W04 credential snapshot resolution,
/// pre-run identity verification against trusted metadata, frozen credentials throughout
/// P1..P5, and mandatory post-run snapshot revalidation before `PASS`.
#[allow(clippy::too_many_arguments)]
pub async fn execute_scoped_verification(
    runner: &RunnerIdentityContext,
    transport: &ProbeTransport,
    provider: &dyn CredentialProvider,
    plan: &ExecutionPlan,
    owner_binding: &CredentialBinding,
    challenger_binding: &CredentialBinding,
    identity_context_path: &RelativePath,
    now_epoch_secs: u64,
    cancel: &CancellationToken,
) -> Result<ScopedExecutionOutput, RunnerError> {
    runner.authorize_execution(owner_binding, challenger_binding, transport)?;
    plan.validate()
        .map_err(|_| RunnerError::InvalidContext("invalid execution plan"))?;

    let owner_snapshot = provider
        .resolve_actor_credential(owner_binding, now_epoch_secs, cancel)
        .await?;
    let challenger_snapshot = provider
        .resolve_actor_credential(challenger_binding, now_epoch_secs, cancel)
        .await?;

    let owner_meta = owner_snapshot.metadata().clone();
    let challenger_meta = challenger_snapshot.metadata().clone();

    let bundle = RunCredentialBundle {
        owner: owner_snapshot,
        challenger: challenger_snapshot,
    };
    let actor_creds = bundle.build_validated_transport_credentials(
        &plan.owner_actor,
        &plan.challenger_actor,
        now_epoch_secs,
    )?;

    let expected_ids = ExpectedIdentityPair {
        owner_subject: owner_meta.expected_subject.clone(),
        owner_tenant: owner_meta.expected_tenant.clone(),
        challenger_subject: challenger_meta.expected_subject.clone(),
        challenger_tenant: challenger_meta.expected_tenant.clone(),
    };

    // Execute P1..P5 strictly through W03 centralized ProbeTransport using frozen credentials.
    // ExpectedIdentityPair enforces trusted owner/challenger subjects and tenants BEFORE P1..P5 run.
    let mut observations = transport
        .execute_verified_run_bound(
            transport.policy().approved_target(),
            plan,
            &actor_creds,
            identity_context_path,
            Some(&expected_ids),
            runner.assignment_id.as_str(),
            cancel,
        )
        .await;

    if let Some(post_snap) = &observations.context.post {
        if !expected_ids.matches_snapshot(post_snap) {
            observations.context.post = None;
        }
    }

    // Post-run revalidation BEFORE accepting PASS: detects credential rotation, expiry, revocation,
    // or provider outage without ever silently refreshing credentials mid-run.
    let mut reval_err = provider
        .revalidate_snapshot(&bundle.owner, now_epoch_secs, cancel)
        .await
        .err();
    if reval_err.is_none() {
        reval_err = provider
            .revalidate_snapshot(&bundle.challenger, now_epoch_secs, cancel)
            .await
            .err();
    }

    if let Some(ref err) = reval_err {
        apply_revalidation_failure(&mut observations, err);
    }

    let verification_result = evaluate(plan, &observations);
    Ok(ScopedExecutionOutput {
        owner_snapshot_metadata: owner_meta,
        challenger_snapshot_metadata: challenger_meta,
        observations,
        verification_result,
        revalidation_error: reval_err,
    })
}

/// Maps pre-execution credential provider failures into a fail-closed `ERROR` or `INCONCLUSIVE`
/// result without contacting the target.
pub fn evaluate_credential_preflight_failure(
    plan: &ExecutionPlan,
    attempt_id: &str,
    err: &CredentialProviderError,
) -> VerificationResult {
    let obs = match err {
        CredentialProviderError::CredentialExpired
        | CredentialProviderError::CredentialRevoked
        | CredentialProviderError::IdentityMismatch
        | CredentialProviderError::NonDistinctActorIdentities
        | CredentialProviderError::RotationInvalidatedSnapshot
        | CredentialProviderError::VersionMismatch
        | CredentialProviderError::StaleVersionFallbackDisallowed => RunObservations {
            attempt_id: Some(attempt_id.to_owned()),
            context: vs_core::ContextObservation {
                pre: None,
                post: None,
                pre_error: None,
                post_error: None,
            },
            probes: Vec::new(),
            execution_error: None,
        },
        CredentialProviderError::ProviderTimeout | CredentialProviderError::Cancelled => {
            failed_run_observations(attempt_id, TransportFailureKind::Timeout)
        }
        CredentialProviderError::ProviderUnavailable
        | CredentialProviderError::ProviderNotFound => {
            failed_run_observations(attempt_id, TransportFailureKind::NetworkError)
        }
        CredentialProviderError::ProviderAccessDenied
        | CredentialProviderError::UnauthorizedSecretReference(_)
        | CredentialProviderError::InvalidBinding(_)
        | CredentialProviderError::LocalProviderDisabledInHostedMode
        | CredentialProviderError::MissingLocalCredential(_)
        | CredentialProviderError::InvalidEnvUnicode(_)
        | CredentialProviderError::EmptyOrMalformedSecret
        | CredentialProviderError::OversizedSecret
        | CredentialProviderError::MalformedSecretPayload => {
            failed_run_observations(attempt_id, TransportFailureKind::PolicyBlocked)
        }
    };
    evaluate(plan, &obs)
}

fn apply_revalidation_failure(observations: &mut RunObservations, err: &CredentialProviderError) {
    match err {
        CredentialProviderError::RotationInvalidatedSnapshot
        | CredentialProviderError::CredentialExpired
        | CredentialProviderError::CredentialRevoked
        | CredentialProviderError::IdentityMismatch
        | CredentialProviderError::VersionMismatch
        | CredentialProviderError::StaleVersionFallbackDisallowed => {
            // Invalidate post-context while preserving any P3 violation already observed (SDE 5.4 / T46).
            observations.context.post = None;
        }
        CredentialProviderError::ProviderTimeout | CredentialProviderError::Cancelled => {
            observations.execution_error = Some(TransportFailureKind::Timeout);
        }
        CredentialProviderError::ProviderUnavailable
        | CredentialProviderError::ProviderNotFound => {
            observations.execution_error = Some(TransportFailureKind::NetworkError);
        }
        CredentialProviderError::ProviderAccessDenied
        | CredentialProviderError::UnauthorizedSecretReference(_)
        | CredentialProviderError::InvalidBinding(_)
        | CredentialProviderError::LocalProviderDisabledInHostedMode
        | CredentialProviderError::MissingLocalCredential(_)
        | CredentialProviderError::InvalidEnvUnicode(_)
        | CredentialProviderError::EmptyOrMalformedSecret
        | CredentialProviderError::OversizedSecret
        | CredentialProviderError::MalformedSecretPayload
        | CredentialProviderError::NonDistinctActorIdentities => {
            observations.execution_error = Some(TransportFailureKind::PolicyBlocked);
        }
    }
}

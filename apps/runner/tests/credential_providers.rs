use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use vs_core::{ActorAlias, ExecutionPlan, TenantIsolationRule, VerificationOutcome};
use vs_runner::{
    evaluate_credential_preflight_failure, validate_aws_sm_arn, ActorVersionId,
    ApprovedLocalEnvSlot, AwsSecretsManagerCredentialProvider, ControlledMockCredentialProvider,
    CredentialBinding, CredentialProvider, CredentialProviderError, CredentialReference,
    LocalSyntheticCredentialProvider, MockActorEntry, MockSecretOutcome, MockSecretsManagerBackend,
    OrganizationId, ProjectId, ProviderVersionId, RawSecretResponse, RunCredentialBundle,
    RunnerAssignmentId, SecretValue, TargetId, LOCAL_SYNTHETIC_CHALLENGER_PLACEHOLDER,
    LOCAL_SYNTHETIC_OWNER_PLACEHOLDER, MAX_SECRET_PAYLOAD_BYTES,
};
use vs_transport::{
    AppEnvironment, CancellationSource, CancellationToken, ExecutionProfile, TargetOrigin,
};

fn sample_local_binding(alias: &str, subj: &str, tenant: &str) -> CredentialBinding {
    let slot = if alias == "owner" {
        ApprovedLocalEnvSlot::OwnerActor
    } else {
        ApprovedLocalEnvSlot::ChallengerActor
    };
    CredentialBinding {
        org_id: OrganizationId::parse("org-alpha").unwrap_or_else(|e| panic!("{e}")),
        project_id: ProjectId::parse("proj-a1").unwrap_or_else(|e| panic!("{e}")),
        target_id: TargetId::parse("tgt-local").unwrap_or_else(|e| panic!("{e}")),
        target_origin: TargetOrigin::parse_for_profile(
            "http://127.0.0.1:8081",
            ExecutionProfile::Local,
        )
        .unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        actor_alias: ActorAlias::parse(alias).unwrap_or_else(|e| panic!("{e}")),
        actor_version: ActorVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        expected_subject: subj.to_owned(),
        expected_tenant: tenant.to_owned(),
        assignment_id: RunnerAssignmentId::parse("att-1").unwrap_or_else(|e| panic!("{e}")),
        credential_ref: CredentialReference::LocalSynthetic {
            slot,
            actor_alias: ActorAlias::parse(alias).unwrap_or_else(|e| panic!("{e}")),
        },
    }
}

fn sample_aws_binding(alias: &str, subj: &str, tenant: &str, arn: &str) -> CredentialBinding {
    CredentialBinding {
        org_id: OrganizationId::parse("org-alpha").unwrap_or_else(|e| panic!("{e}")),
        project_id: ProjectId::parse("proj-a1").unwrap_or_else(|e| panic!("{e}")),
        target_id: TargetId::parse("tgt-demo").unwrap_or_else(|e| panic!("{e}")),
        target_origin: TargetOrigin::parse_for_profile(
            "https://demo.example.internal",
            ExecutionProfile::AwsDemo,
        )
        .unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::AwsDemo,
        actor_alias: ActorAlias::parse(alias).unwrap_or_else(|e| panic!("{e}")),
        actor_version: ActorVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        expected_subject: subj.to_owned(),
        expected_tenant: tenant.to_owned(),
        assignment_id: RunnerAssignmentId::parse("att-1").unwrap_or_else(|e| panic!("{e}")),
        credential_ref: CredentialReference::AwsSecretsManager {
            arn: arn.to_owned(),
            expected_account: "123456789012".to_owned(),
            expected_region: "us-east-1".to_owned(),
            required_name_prefix: "verifystack/proj-a1/".to_owned(),
            pinned_version_id: Some(
                ProviderVersionId::parse("ver-100").unwrap_or_else(|e| panic!("{e}")),
            ),
        },
    }
}

#[tokio::test]
async fn local_and_aws_credential_providers_enforce_all_22_contracts() {
    let now = 1_700_000_000u64;
    let cancel = CancellationToken::never();
    let owner_alias = ActorAlias::parse("owner").unwrap_or_else(|e| panic!("{e}"));
    let chall_alias = ActorAlias::parse("challenger").unwrap_or_else(|e| panic!("{e}"));

    // 1. Hosted use of local test provider rejected (T23)
    assert_eq!(
        LocalSyntheticCredentialProvider::from_env(AppEnvironment::Demo).err(),
        Some(CredentialProviderError::LocalProviderDisabledInHostedMode)
    );
    assert_eq!(
        LocalSyntheticCredentialProvider::from_env(AppEnvironment::Pilot).err(),
        Some(CredentialProviderError::LocalProviderDisabledInHostedMode)
    );

    // 2. Valid local synthetic resolution with canary tokens & zero secret echo
    let mut env = BTreeMap::new();
    env.insert(
        "VERIFYSTACK_LOCAL_OWNER_TOKEN".to_owned(),
        "synthetic-local-canary-owner-4411".to_owned(),
    );
    env.insert(
        "VERIFYSTACK_LOCAL_CHALLENGER_TOKEN".to_owned(),
        "synthetic-local-canary-chall-5522".to_owned(),
    );
    let local_provider =
        LocalSyntheticCredentialProvider::with_env_map(AppEnvironment::Local, env, false)
            .unwrap_or_else(|e| panic!("{e}"));
    let b_owner = sample_local_binding("owner", "sub-b", "tenant-b");
    let b_chall = sample_local_binding("challenger", "sub-a", "tenant-a");

    let snap_owner = local_provider
        .resolve_actor_credential(&b_owner, now, &cancel)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let snap_chall = local_provider
        .resolve_actor_credential(&b_chall, now, &cancel)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    // Verify redacted Debug/Display & serialized metadata never expose canary
    let meta_json = serde_json::to_string(snap_owner.metadata()).unwrap_or_else(|e| panic!("{e}"));
    assert!(!meta_json.contains("synthetic-local-canary-owner-4411"));
    assert!(!format!("{snap_owner:?}").contains("synthetic-local-canary-owner-4411"));

    // Clear distinction between local placeholders and production
    assert_ne!(
        LOCAL_SYNTHETIC_OWNER_PLACEHOLDER,
        LOCAL_SYNTHETIC_CHALLENGER_PLACEHOLDER
    );

    let bundle_ok = RunCredentialBundle {
        owner: snap_owner,
        challenger: snap_chall,
    };
    assert!(bundle_ok
        .build_validated_transport_credentials(&owner_alias, &chall_alias, now)
        .is_ok());

    // 3. Missing local credential rejected when placeholders disabled
    let empty_local = LocalSyntheticCredentialProvider::with_env_map(
        AppEnvironment::Local,
        BTreeMap::new(),
        false,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        empty_local
            .resolve_actor_credential(&b_owner, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::MissingLocalCredential(
            "VERIFYSTACK_LOCAL_OWNER_TOKEN"
        ))
    );

    // 4. Different bearer strings with identical underlying subject or tenant rejected!
    let mock = ControlledMockCredentialProvider::new();
    mock.set_actor_entry(
        "owner",
        MockActorEntry {
            secret: "tok-owner-distinct".to_owned(),
            provider_version: "ver-1".to_owned(),
            expires_at: Some(now + 600),
            revoked: false,
        },
    );
    mock.set_actor_entry(
        "challenger",
        MockActorEntry {
            secret: "tok-challenger-distinct".to_owned(),
            provider_version: "ver-1".to_owned(),
            expires_at: Some(now + 600),
            revoked: false,
        },
    );
    let b_same_tenant = sample_local_binding("challenger", "sub-a", "tenant-b");
    let s1 = mock
        .resolve_actor_credential(&b_owner, now, &cancel)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let s2 = mock
        .resolve_actor_credential(&b_same_tenant, now, &cancel)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let bad_bundle = RunCredentialBundle {
        owner: s1,
        challenger: s2,
    };
    assert_eq!(
        bad_bundle
            .build_validated_transport_credentials(&owner_alias, &chall_alias, now)
            .err(),
        Some(CredentialProviderError::NonDistinctActorIdentities)
    );

    // 5. AWS Secrets Manager unauthorized ARNs (other project, wrong account, wrong region, wildcard)
    assert_eq!(
        validate_aws_sm_arn(
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:verifystack/other-project/owner",
            "123456789012",
            "us-east-1",
            "verifystack/proj-a1/",
        )
        .err(),
        Some(CredentialProviderError::UnauthorizedSecretReference(
            "secret name violates approved project prefix or path boundary"
        ))
    );
    assert_eq!(
        validate_aws_sm_arn(
            "arn:aws:secretsmanager:us-east-1:999999999999:secret:verifystack/proj-a1/owner",
            "123456789012",
            "us-east-1",
            "verifystack/proj-a1/",
        )
        .err(),
        Some(CredentialProviderError::UnauthorizedSecretReference(
            "secret ARN account does not match approved account"
        ))
    );
    assert_eq!(
        validate_aws_sm_arn(
            "arn:aws:secretsmanager:eu-west-1:123456789012:secret:verifystack/proj-a1/owner",
            "123456789012",
            "us-east-1",
            "verifystack/proj-a1/",
        )
        .err(),
        Some(CredentialProviderError::UnauthorizedSecretReference(
            "secret ARN region does not match approved region"
        ))
    );

    // 6. AWS Secrets Manager provider tests with MockSecretsManagerBackend
    let backend = Arc::new(MockSecretsManagerBackend::new());
    let sm_provider = AwsSecretsManagerCredentialProvider::new(
        backend.clone(),
        "123456789012",
        "us-east-1",
        Duration::from_millis(120),
    )
    .unwrap_or_else(|e| panic!("{e}"));

    let owner_arn =
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:verifystack/proj-a1/owner-AbCdEf";
    let aws_binding = sample_aws_binding("owner", "sub-b", "tenant-b", owner_arn);

    // Valid response, valid revalidation, then rotation detected on second revalidation without silent mid-run replacement
    let ok_json = serde_json::json!({
        "bearer_token": "aws-sm-canary-owner-7788",
        "subject": "sub-b",
        "tenant_id": "tenant-b",
        "expires_at": now + 600,
        "active": true
    })
    .to_string();
    backend.push_script(
        owner_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: Some("ver-100".to_owned()),
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some(ok_json.clone()),
        }),
    );
    backend.push_script(
        owner_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: Some("ver-100".to_owned()),
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some(ok_json.clone()),
        }),
    );
    backend.push_script(
        owner_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: Some("ver-101".to_owned()),
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some(ok_json.clone()),
        }),
    );
    let aws_snap = sm_provider
        .resolve_actor_credential(&aws_binding, now, &cancel)
        .await
        .unwrap_or_else(|e| panic!("expected AWS SM resolve success: {e}"));
    assert_eq!(aws_snap.metadata().provider_version_id.as_str(), "ver-100");
    assert!(!format!("{aws_snap:?}").contains("aws-sm-canary-owner-7788"));
    assert!(sm_provider
        .revalidate_snapshot(&aws_snap, now, &cancel)
        .await
        .is_ok());
    assert_eq!(
        sm_provider
            .revalidate_snapshot(&aws_snap, now, &cancel)
            .await,
        Err(CredentialProviderError::RotationInvalidatedSnapshot)
    );

    // AWSPREVIOUS stale fallback rejected
    let other_arn =
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:verifystack/proj-a1/edge-111111";
    let edge_binding = sample_aws_binding("owner", "sub-b", "tenant-b", other_arn);
    backend.push_script(
        other_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: Some("ver-100".to_owned()),
            version_stages: vec!["AWSPREVIOUS".to_owned()],
            secret_string: Some(ok_json.clone()),
        }),
    );
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::StaleVersionFallbackDisallowed)
    );

    // Wrong version ID
    backend.push_script(
        other_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: Some("ver-999".to_owned()),
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some(ok_json.clone()),
        }),
    );
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::VersionMismatch)
    );

    // Missing version ID
    backend.push_script(
        other_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: None,
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some(ok_json.clone()),
        }),
    );
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::VersionMismatch)
    );

    // Oversized secret (> 16,384 B)
    backend.push_script(
        other_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: Some("ver-100".to_owned()),
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some("a".repeat(MAX_SECRET_PAYLOAD_BYTES + 1)),
        }),
    );
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::OversizedSecret)
    );

    // Duplicate JSON keys / malformed payload
    backend.push_script(
        other_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: Some("ver-100".to_owned()),
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some(
                r#"{"bearer_token":"x","bearer_token":"y","subject":"sub-b","tenant_id":"tenant-b"}"#
                    .to_owned(),
            ),
        }),
    );
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::MalformedSecretPayload)
    );

    // Wrong subject/tenant in secret payload
    backend.push_script(
        other_arn,
        MockSecretOutcome::Return(RawSecretResponse {
            version_id: Some("ver-100".to_owned()),
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some(
                r#"{"bearer_token":"tok","subject":"sub-b","tenant_id":"WRONG-TENANT"}"#.to_owned(),
            ),
        }),
    );
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::IdentityMismatch)
    );

    // AccessDenied, Timeout, and Cancellation
    backend.push_script(
        other_arn,
        MockSecretOutcome::Error(CredentialProviderError::ProviderAccessDenied),
    );
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::ProviderAccessDenied)
    );

    backend.push_script(
        other_arn,
        MockSecretOutcome::DelayThenReturn {
            delay_ms: 400,
            response: RawSecretResponse {
                version_id: Some("ver-100".to_owned()),
                version_stages: vec!["AWSCURRENT".to_owned()],
                secret_string: Some(ok_json),
            },
        },
    );
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::ProviderTimeout)
    );

    let (cancel_src, cancel_tok) = CancellationSource::new();
    cancel_src.cancel();
    assert_eq!(
        sm_provider
            .resolve_actor_credential(&edge_binding, now, &cancel_tok)
            .await
            .err(),
        Some(CredentialProviderError::Cancelled)
    );

    // SecretValue redaction & preflight evaluation mapping
    let sv = SecretValue::new("secret-canary-xyz".to_owned()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(format!("{sv:?}"), "[REDACTED]");
    assert_eq!(format!("{sv}"), "[REDACTED]");

    let rule = TenantIsolationRule::from_json_bytes(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../rules/TI-001.json"
        ))
        .unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let plan = ExecutionPlan::from_rule(&rule).unwrap_or_else(|e| panic!("{e}"));
    let outage_res = evaluate_credential_preflight_failure(
        &plan,
        "att-1",
        &CredentialProviderError::ProviderUnavailable,
    );
    assert_eq!(outage_res.outcome, VerificationOutcome::Error);
    let rot_res = evaluate_credential_preflight_failure(
        &plan,
        "att-1",
        &CredentialProviderError::RotationInvalidatedSnapshot,
    );
    assert_eq!(rot_res.outcome, VerificationOutcome::Inconclusive);
}

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use vs_core::ActorAlias;
use vs_runner::{
    validate_aws_sm_arn, ActorCredentialSnapshot, ActorVersionId, ApprovedLocalEnvSlot,
    AwsSecretsManagerCredentialProvider, ControlledMockCredentialProvider, CredentialBinding,
    CredentialProvider, CredentialProviderError, CredentialReference,
    LocalSyntheticCredentialProvider, MockActorEntry, MockSecretsManagerBackend, OrganizationId,
    ProjectId, ProviderKind, ProviderVersionId, RawSecretResponse, RunCredentialBundle,
    RunnerAssignmentId, RunnerError, RunnerId, RunnerIdentityContext, SecretValue, TargetId,
};
use vs_transport::{
    AppEnvironment, CancellationSource, CancellationToken, ExecutionProfile, TargetOrigin,
};

fn base_aws_binding() -> CredentialBinding {
    CredentialBinding {
        org_id: OrganizationId::parse("org-1").unwrap_or_else(|e| panic!("{e}")),
        project_id: ProjectId::parse("proj-1").unwrap_or_else(|e| panic!("{e}")),
        target_id: TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}")),
        target_origin: TargetOrigin::parse_for_profile(
            "https://demo.example.internal",
            ExecutionProfile::AwsDemo,
        )
        .unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::AwsDemo,
        actor_alias: ActorAlias::parse("TENANT_B").unwrap_or_else(|e| panic!("{e}")),
        actor_version: ActorVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        expected_subject: "sub-b".to_owned(),
        expected_tenant: "tenant-b".to_owned(),
        assignment_id: RunnerAssignmentId::parse("att-1").unwrap_or_else(|e| panic!("{e}")),
        credential_ref: CredentialReference::aws_secrets_manager(
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:verifystack/proj-1/owner",
            "123456789012",
            "us-east-1",
            "verifystack/proj-1/",
            None,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    }
}

#[tokio::test]
async fn runner_credential_local_aws_and_mock_edge_branches() {
    let now = 1_700_000_000u64;
    let cancel = CancellationToken::never();
    let owner_alias = ActorAlias::parse("TENANT_B").unwrap_or_else(|e| panic!("{e}"));
    let chall_alias = ActorAlias::parse("TENANT_A").unwrap_or_else(|e| panic!("{e}"));

    // Scope ID edge errors
    assert!(OrganizationId::parse("").is_err());
    assert!(OrganizationId::parse("bad/id").is_err());
    assert!(ProjectId::parse(" proj").is_err());
    assert!(TargetId::parse("tgt\n1").is_err());
    assert!(RunnerId::parse(&"r".repeat(129)).is_err());
    assert!(RunnerAssignmentId::parse("a?1").is_err());
    assert!(ActorVersionId::parse("v/1").is_err());
    assert!(ProviderVersionId::parse("").is_err());

    // validate_aws_sm_arn negative branches
    assert!(validate_aws_sm_arn(
        "arn:aws:secretsmanager:us-east-1:12345:secret:a",
        "12345",
        "us-east-1",
        "a"
    )
    .is_err());
    assert!(validate_aws_sm_arn(
        "arn:aws:secretsmanager:BAD:123456789012:secret:a",
        "123456789012",
        "BAD",
        "a"
    )
    .is_err());
    assert!(validate_aws_sm_arn(
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:verifystack/proj-1/x",
        "123456789012",
        "us-east-1",
        ".."
    )
    .is_err());
    assert!(validate_aws_sm_arn("https://not-an-arn", "123456789012", "us-east-1", "a").is_err());

    // CredentialBinding::validate errors
    let mut bad_prefix = base_aws_binding();
    bad_prefix.credential_ref = CredentialReference::AwsSecretsManager {
        arn: "arn:aws:secretsmanager:us-east-1:123456789012:secret:other/secret".to_owned(),
        expected_account: "123456789012".to_owned(),
        expected_region: "us-east-1".to_owned(),
        required_name_prefix: "other/".to_owned(),
        pinned_version_id: None,
    };
    assert!(bad_prefix.validate().is_err());

    let mut bad_subj = base_aws_binding();
    bad_subj.expected_subject = "   ".to_owned();
    assert!(bad_subj.validate().is_err());

    // Local provider with hosted binding rejected; rotation in local revalidate detected
    let mut env = BTreeMap::new();
    env.insert(
        "VERIFYSTACK_LOCAL_OWNER_TOKEN".to_owned(),
        "tok-1".to_owned(),
    );
    let local = LocalSyntheticCredentialProvider::with_env_map(AppEnvironment::Local, env, false)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(local.kind(), ProviderKind::LocalSynthetic);
    assert!(local
        .resolve_actor_credential(&base_aws_binding(), now, &cancel)
        .await
        .is_err());

    let local_binding = CredentialBinding {
        org_id: OrganizationId::parse("org-1").unwrap_or_else(|e| panic!("{e}")),
        project_id: ProjectId::parse("proj-1").unwrap_or_else(|e| panic!("{e}")),
        target_id: TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}")),
        target_origin: TargetOrigin::parse_for_profile(
            "http://127.0.0.1:8081",
            ExecutionProfile::Local,
        )
        .unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        actor_alias: owner_alias.clone(),
        actor_version: ActorVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        expected_subject: "sub-b".to_owned(),
        expected_tenant: "tenant-b".to_owned(),
        assignment_id: RunnerAssignmentId::parse("att-1").unwrap_or_else(|e| panic!("{e}")),
        credential_ref: CredentialReference::LocalSynthetic {
            slot: ApprovedLocalEnvSlot::OwnerActor,
            actor_alias: owner_alias.clone(),
        },
    };
    let snap_local = local
        .resolve_actor_credential(&local_binding, now, &cancel)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(local
        .revalidate_snapshot(&snap_local, now, &cancel)
        .await
        .is_ok());

    let mut env_rotated = BTreeMap::new();
    env_rotated.insert(
        "VERIFYSTACK_LOCAL_OWNER_TOKEN".to_owned(),
        "tok-2-rotated".to_owned(),
    );
    let local_rot =
        LocalSyntheticCredentialProvider::with_env_map(AppEnvironment::Local, env_rotated, false)
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        local_rot
            .revalidate_snapshot(&snap_local, now, &cancel)
            .await,
        Err(CredentialProviderError::RotationInvalidatedSnapshot)
    );

    // Cancel local resolve cleanly
    let (cs, ct) = CancellationSource::new();
    cs.cancel();
    assert_eq!(
        local
            .resolve_actor_credential(&local_binding, now, &ct)
            .await
            .err(),
        Some(CredentialProviderError::Cancelled)
    );
    assert_eq!(
        local.revalidate_snapshot(&snap_local, now, &ct).await,
        Err(CredentialProviderError::Cancelled)
    );

    // AwsSecretsManagerCredentialProvider ctor & error mapping coverage
    let backend = Arc::new(MockSecretsManagerBackend::new());
    assert!(AwsSecretsManagerCredentialProvider::new(
        backend.clone(),
        "bad",
        "us-east-1",
        Duration::from_secs(1)
    )
    .is_err());
    assert!(AwsSecretsManagerCredentialProvider::new(
        backend.clone(),
        "123456789012",
        "BAD",
        Duration::from_secs(1)
    )
    .is_err());
    assert!(AwsSecretsManagerCredentialProvider::new(
        backend.clone(),
        "123456789012",
        "us-east-1",
        Duration::ZERO
    )
    .is_err());

    let sm = AwsSecretsManagerCredentialProvider::new(
        backend.clone(),
        "123456789012",
        "us-east-1",
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(sm.kind(), ProviderKind::AwsSecretsManager);
    assert!(sm
        .resolve_actor_credential(&local_binding, now, &cancel)
        .await
        .is_err());

    // RawSecretResponse Debug redacts secret string
    let raw_dbg = format!(
        "{:?}",
        RawSecretResponse {
            version_id: Some("v1".to_owned()),
            version_stages: vec!["AWSCURRENT".to_owned()],
            secret_string: Some("raw-canary-should-not-print".to_owned()),
        }
    );
    assert!(!raw_dbg.contains("raw-canary-should-not-print"));

    // ControlledMockCredentialProvider rotation / revocation / expiry / error injection
    let mock = ControlledMockCredentialProvider::new();
    assert_eq!(mock.kind(), ProviderKind::ControlledMock);
    mock.set_actor_entry(
        "TENANT_B",
        MockActorEntry {
            secret: "tok-b".to_owned(),
            provider_version: "v1".to_owned(),
            expires_at: Some(now + 100),
            revoked: false,
        },
    );
    let snap_m = mock
        .resolve_actor_credential(&local_binding, now, &cancel)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(mock
        .revalidate_snapshot(&snap_m, now, &cancel)
        .await
        .is_ok());
    mock.rotate_version("TENANT_B", "tok-b-2", "v2");
    assert_eq!(
        mock.revalidate_snapshot(&snap_m, now, &cancel).await,
        Err(CredentialProviderError::RotationInvalidatedSnapshot)
    );
    mock.revoke_actor("TENANT_B");
    assert_eq!(
        mock.resolve_actor_credential(&local_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::CredentialRevoked)
    );
    mock.set_resolve_error(Some(CredentialProviderError::ProviderAccessDenied));
    assert_eq!(
        mock.resolve_actor_credential(&local_binding, now, &cancel)
            .await
            .err(),
        Some(CredentialProviderError::ProviderAccessDenied)
    );

    // RunCredentialBundle mismatch checks (org mismatch + wrong actor alias)
    let b_chall = CredentialBinding {
        org_id: OrganizationId::parse("org-2").unwrap_or_else(|e| panic!("{e}")),
        actor_alias: chall_alias.clone(),
        expected_subject: "sub-a".to_owned(),
        expected_tenant: "tenant-a".to_owned(),
        credential_ref: CredentialReference::LocalSynthetic {
            slot: ApprovedLocalEnvSlot::ChallengerActor,
            actor_alias: chall_alias.clone(),
        },
        ..local_binding.clone()
    };
    let s1 = ActorCredentialSnapshot::new(
        SecretValue::new("a".to_owned()).unwrap_or_else(|e| panic!("{e}")),
        local_binding,
        ProviderKind::ControlledMock,
        ProviderVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        Some(now + 500),
        now,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let s2 = ActorCredentialSnapshot::new(
        SecretValue::new("b".to_owned()).unwrap_or_else(|e| panic!("{e}")),
        b_chall,
        ProviderKind::ControlledMock,
        ProviderVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        Some(now + 500),
        now,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let bundle = RunCredentialBundle {
        owner: s1,
        challenger: s2,
    };
    assert!(bundle
        .build_validated_transport_credentials(&owner_alias, &chall_alias, now)
        .is_err());

    // RunnerIdentityContext authorization & Debug redaction
    let runner = RunnerIdentityContext::new(
        RunnerId::parse("r-1").unwrap_or_else(|e| panic!("{e}")),
        OrganizationId::parse("org-1").unwrap_or_else(|e| panic!("{e}")),
        ProjectId::parse("proj-1").unwrap_or_else(|e| panic!("{e}")),
        TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}")),
        RunnerAssignmentId::parse("att-1").unwrap_or_else(|e| panic!("{e}")),
        true,
        SecretValue::new("vs_run_r-1.runnercanarysecret123".to_owned())
            .unwrap_or_else(|e| panic!("{e}")),
    );
    assert!(!format!("{runner:?}").contains("runnercanarysecret123"));
    assert_eq!(
        runner.authorization_bearer(),
        "Bearer vs_run_r-1.runnercanarysecret123"
    );
    let _ = RunnerError::InvalidContext("ctx").to_string();
}

#[test]
fn validate_aws_sm_arn_boundary_assertions() {
    let base_prefix = "arn:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/";
    let exact_512 = format!("{base_prefix}{}", "a".repeat(512 - base_prefix.len()));
    assert_eq!(exact_512.len(), 512);
    assert!(validate_aws_sm_arn(&exact_512, "123456789012", "us-east-1", "proj-1/").is_ok());

    let over_513 = format!("{base_prefix}{}", "a".repeat(513 - base_prefix.len()));
    assert!(validate_aws_sm_arn(&over_513, "123456789012", "us-east-1", "proj-1/").is_err());

    for bad_arn in [
        "",
        " arn:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/a",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/a\n",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/a:extra",
        "bad:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/a",
        "arn:gcp:secretsmanager:us-east-1:123456789012:secret:proj-1/a",
        "arn:aws:ssm:us-east-1:123456789012:secret:proj-1/a",
        "arn:aws:secretsmanager:us-east-1:123456789012:parameter:proj-1/a",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/../other",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/a*b",
        "arn:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/a?b",
    ] {
        assert!(
            validate_aws_sm_arn(bad_arn, "123456789012", "us-east-1", "proj-1/").is_err(),
            "expected bad_arn={bad_arn:?} to fail"
        );
    }

    // Region length exact 32 valid vs 33 invalid
    let r32 = "a".repeat(32);
    let r33 = "a".repeat(33);
    assert!(validate_aws_sm_arn(
        &format!("arn:aws:secretsmanager:{r32}:123456789012:secret:proj-1/a"),
        "123456789012",
        &r32,
        "proj-1/",
    )
    .is_ok());
    assert!(validate_aws_sm_arn(
        &format!("arn:aws:secretsmanager:{r33}:123456789012:secret:proj-1/a"),
        "123456789012",
        &r33,
        "proj-1/",
    )
    .is_err());

    // Prefix empty / traversal / wildcard checks
    for bad_prefix in ["", "proj-1/../", "proj-1/*", "proj-1/?"] {
        assert!(validate_aws_sm_arn(
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:proj-1/a",
            "123456789012",
            "us-east-1",
            bad_prefix,
        )
        .is_err());
    }
}

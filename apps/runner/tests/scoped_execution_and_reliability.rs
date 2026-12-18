use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;

use demo_api::config::{ContextFault, FixtureMode};
use tokio::net::TcpListener;
use vs_core::{ActorAlias, ExecutionPlan, RelativePath, TenantIsolationRule, VerificationOutcome};
use vs_runner::{
    execute_scoped_verification, ActorVersionId, ApprovedLocalEnvSlot,
    ControlledMockCredentialProvider, CredentialBinding, CredentialProviderError,
    CredentialReference, LocalSyntheticCredentialProvider, MockActorEntry, OrganizationId,
    ProjectId, RunnerAssignmentId, RunnerError, RunnerId, RunnerIdentityContext, SecretValue,
    TargetId,
};
use vs_transport::{
    AppEnvironment, ApprovalState, CancellationToken, ExecutionProfile, ProbeTransport,
    ProbeTransportConfig, TargetApproval, TargetApprovalId, TargetOrigin, TargetVersion,
    TransportPolicy,
};

async fn spawn_demo(
    mode: FixtureMode,
    fault: ContextFault,
    owner_tok: &str,
    chall_tok: &str,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let cfg = demo_api::config::FixtureConfig::from_lookup(|k| match k {
        "APP_ENV" => Some("local".to_owned()),
        "DEMO_API_MODE" => Some(mode.as_str().to_owned()),
        "DEMO_API_CONTEXT_FAULT" => Some(
            match fault {
                ContextFault::None => "none",
                ContextFault::InactiveChallenger => "inactive_challenger",
                ContextFault::SameTenant => "same_tenant",
            }
            .to_owned(),
        ),
        "DEMO_API_BIND" => Some(addr.to_string()),
        "DEMO_API_OWNER_TOKEN" => Some(owner_tok.to_owned()),
        "DEMO_API_CHALLENGER_TOKEN" => Some(chall_tok.to_owned()),
        _ => None,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let router = demo_api::build_router(cfg);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

fn load_ti001_plan() -> ExecutionPlan {
    let raw = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../rules/TI-001.json"
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let rule = TenantIsolationRule::from_json_bytes(&raw).unwrap_or_else(|e| panic!("{e}"));
    ExecutionPlan::from_rule(&rule).unwrap_or_else(|e| panic!("{e}"))
}

fn build_transport_for(origin_str: &str, now: u64) -> ProbeTransport {
    let approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-local-01").unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        origin: TargetOrigin::parse_for_profile(origin_str, ExecutionProfile::Local)
            .unwrap_or_else(|e| panic!("{e}")),
        allowed_paths: [
            "/api/invoices/inv_a_001",
            "/api/invoices/inv_b_001",
            "/api/context/identity",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect::<BTreeSet<_>>(),
        expires_at_epoch_secs: now + 3600,
        state: ApprovalState::Active,
    };
    let policy = TransportPolicy::from_approval(&approval, now, None, None)
        .unwrap_or_else(|e| panic!("{e}"));
    ProbeTransport::new(ProbeTransportConfig::new(policy, AppEnvironment::Local))
        .unwrap_or_else(|e| panic!("{e}"))
}

fn make_local_runner(active: bool, target_id: &str) -> RunnerIdentityContext {
    RunnerIdentityContext::new(
        RunnerId::parse("runner-local-01").unwrap_or_else(|e| panic!("{e}")),
        OrganizationId::parse("org-alpha").unwrap_or_else(|e| panic!("{e}")),
        ProjectId::parse("proj-a1").unwrap_or_else(|e| panic!("{e}")),
        TargetId::parse(target_id).unwrap_or_else(|e| panic!("{e}")),
        RunnerAssignmentId::parse("assign-01").unwrap_or_else(|e| panic!("{e}")),
        active,
        SecretValue::new("vs_run_runner-local-01.secretmaterial".to_owned())
            .unwrap_or_else(|e| panic!("{e}")),
    )
}

fn make_binding(origin_str: &str, alias: &str, subj: &str, tenant: &str) -> CredentialBinding {
    let slot = if alias == "TENANT_B" {
        ApprovedLocalEnvSlot::OwnerActor
    } else {
        ApprovedLocalEnvSlot::ChallengerActor
    };
    CredentialBinding {
        org_id: OrganizationId::parse("org-alpha").unwrap_or_else(|e| panic!("{e}")),
        project_id: ProjectId::parse("proj-a1").unwrap_or_else(|e| panic!("{e}")),
        target_id: TargetId::parse("tgt-demo").unwrap_or_else(|e| panic!("{e}")),
        target_origin: TargetOrigin::parse_for_profile(origin_str, ExecutionProfile::Local)
            .unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        actor_alias: ActorAlias::parse(alias).unwrap_or_else(|e| panic!("{e}")),
        actor_version: ActorVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        expected_subject: subj.to_owned(),
        expected_tenant: tenant.to_owned(),
        assignment_id: RunnerAssignmentId::parse("assign-01").unwrap_or_else(|e| panic!("{e}")),
        credential_ref: CredentialReference::LocalSynthetic {
            slot,
            actor_alias: ActorAlias::parse(alias).unwrap_or_else(|e| panic!("{e}")),
        },
    }
}

#[tokio::test]
async fn w04_scoped_runner_executes_30x_secure_30x_vulnerable_and_enforces_identity_rotation() {
    let now = 1_700_000_000u64;
    let owner_canary = "synthetic-local-w04-owner-canary";
    let chall_canary = "synthetic-local-w04-chall-canary";

    let sec_addr = spawn_demo(
        FixtureMode::Secure,
        ContextFault::None,
        owner_canary,
        chall_canary,
    )
    .await;
    let vuln_addr = spawn_demo(
        FixtureMode::Vulnerable,
        ContextFault::None,
        owner_canary,
        chall_canary,
    )
    .await;
    let same_addr = spawn_demo(
        FixtureMode::Secure,
        ContextFault::SameTenant,
        owner_canary,
        chall_canary,
    )
    .await;

    let sec_origin = format!("http://{sec_addr}");
    let vuln_origin = format!("http://{vuln_addr}");
    let same_origin = format!("http://{same_addr}");

    let plan = load_ti001_plan();
    let ctx_path =
        RelativePath::parse("context", "/api/context/identity").unwrap_or_else(|e| panic!("{e}"));

    let mut env = BTreeMap::new();
    env.insert(
        "VERIFYSTACK_LOCAL_OWNER_TOKEN".to_owned(),
        owner_canary.to_owned(),
    );
    env.insert(
        "VERIFYSTACK_LOCAL_CHALLENGER_TOKEN".to_owned(),
        chall_canary.to_owned(),
    );
    let local_provider =
        LocalSyntheticCredentialProvider::with_env_map(AppEnvironment::Local, env, false)
            .unwrap_or_else(|e| panic!("{e}"));

    let runner = make_local_runner(true, "tgt-demo");
    let cancel = CancellationToken::never();

    // Exact expected synthetic identities defined by demo-api (`fixtures.rs`)
    let owner_binding = make_binding(&sec_origin, "TENANT_B", "sub_tenant_b_001", "tenant_b");
    let chall_binding = make_binding(&sec_origin, "TENANT_A", "sub_tenant_a_001", "tenant_a");

    // 30/30 secure -> PASS, zero secret leak in output
    let sec_transport = build_transport_for(&sec_origin, now);
    for _ in 0..30 {
        let out = execute_scoped_verification(
            &runner,
            &sec_transport,
            &local_provider,
            &plan,
            &owner_binding,
            &chall_binding,
            &ctx_path,
            now,
            &cancel,
        )
        .await
        .unwrap_or_else(|e| panic!("scoped secure run failed: {e}"));
        assert_eq!(out.verification_result.outcome, VerificationOutcome::Pass);
        let serialized = serde_json::to_string(&(&out.observations, &out.verification_result))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!serialized.contains(owner_canary));
        assert!(!serialized.contains(chall_canary));
    }

    // 30/30 vulnerable -> FAIL
    let vuln_transport = build_transport_for(&vuln_origin, now);
    let vuln_owner_b = make_binding(&vuln_origin, "TENANT_B", "sub_tenant_b_001", "tenant_b");
    let vuln_chall_b = make_binding(&vuln_origin, "TENANT_A", "sub_tenant_a_001", "tenant_a");
    for _ in 0..30 {
        let out = execute_scoped_verification(
            &runner,
            &vuln_transport,
            &local_provider,
            &plan,
            &vuln_owner_b,
            &vuln_chall_b,
            &ctx_path,
            now,
            &cancel,
        )
        .await
        .unwrap_or_else(|e| panic!("scoped vulnerable run failed: {e}"));
        assert_eq!(out.verification_result.outcome, VerificationOutcome::Fail);
    }

    // Same-tenant -> INCONCLUSIVE
    let same_transport = build_transport_for(&same_origin, now);
    let same_owner_b = make_binding(&same_origin, "TENANT_B", "sub_tenant_b_001", "tenant_b");
    let same_chall_b = make_binding(&same_origin, "TENANT_A", "sub_tenant_a_001", "tenant_a");
    let same_out = execute_scoped_verification(
        &runner,
        &same_transport,
        &local_provider,
        &plan,
        &same_owner_b,
        &same_chall_b,
        &ctx_path,
        now,
        &cancel,
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        same_out.verification_result.outcome,
        VerificationOutcome::Inconclusive
    );

    // Wrong expected subject/tenant aborts BEFORE P1..P5 probes execute!
    let wrong_subj_owner = make_binding(&sec_origin, "TENANT_B", "wrong_subject", "tenant_b");
    let fresh_transport = build_transport_for(&sec_origin, now);
    let mismatch_out = execute_scoped_verification(
        &runner,
        &fresh_transport,
        &local_provider,
        &plan,
        &wrong_subj_owner,
        &chall_binding,
        &ctx_path,
        now,
        &cancel,
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        mismatch_out.verification_result.outcome,
        VerificationOutcome::Inconclusive
    );
    assert!(mismatch_out.observations.probes.is_empty());

    // Mid-run credential rotation invalidates snapshot before accepting PASS -> INCONCLUSIVE (T46)
    let mock = Arc::new(ControlledMockCredentialProvider::new());
    mock.set_actor_entry(
        "TENANT_B",
        MockActorEntry {
            secret: owner_canary.to_owned(),
            provider_version: "ver-1".to_owned(),
            expires_at: Some(now + 600),
            revoked: false,
        },
    );
    mock.set_actor_entry(
        "TENANT_A",
        MockActorEntry {
            secret: chall_canary.to_owned(),
            provider_version: "ver-1".to_owned(),
            expires_at: Some(now + 600),
            revoked: false,
        },
    );
    // Simulate rotation happening between snapshot resolution and post-run revalidation by injecting Rotate error on revalidate
    mock.set_revalidate_error(Some(CredentialProviderError::RotationInvalidatedSnapshot));
    let rot_out = execute_scoped_verification(
        &runner,
        &sec_transport,
        mock.as_ref(),
        &plan,
        &owner_binding,
        &chall_binding,
        &ctx_path,
        now,
        &cancel,
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        rot_out.verification_result.outcome,
        VerificationOutcome::Inconclusive
    );
    assert_eq!(
        rot_out.revalidation_error,
        Some(CredentialProviderError::RotationInvalidatedSnapshot)
    );

    // Mid-run rotation on VULNERABLE target retains `observed_violation = true` while blocking PASS!
    let rot_vuln_out = execute_scoped_verification(
        &runner,
        &vuln_transport,
        mock.as_ref(),
        &plan,
        &vuln_owner_b,
        &vuln_chall_b,
        &ctx_path,
        now,
        &cancel,
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        rot_vuln_out.verification_result.outcome,
        VerificationOutcome::Inconclusive
    );
    assert!(rot_vuln_out.verification_result.observed_violation);

    // Revoked or mismatched runner blocked BEFORE any secret resolution or probe
    let revoked_runner = make_local_runner(false, "tgt-demo");
    assert!(matches!(
        execute_scoped_verification(
            &revoked_runner,
            &sec_transport,
            &local_provider,
            &plan,
            &owner_binding,
            &chall_binding,
            &ctx_path,
            now,
            &cancel,
        )
        .await,
        Err(RunnerError::AuthorizationDenied(_))
    ));
}

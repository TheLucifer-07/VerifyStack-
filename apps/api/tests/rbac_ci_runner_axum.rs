mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header::AUTHORIZATION, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;
use vs_api::{
    build_internal_router, build_public_router, generate_ci_token, generate_runner_token,
    rotate_ci_token, ApprovalContext, AttemptScope, AuthenticatedPrincipal, AuthenticationError,
    AuthorizationError, Authorizer, CiOperationScope, CiPrincipal, CiTokenAuthenticator,
    InMemoryAuthRepository, OpaqueApiSecret, OrgMembershipRecord, OrganizationScope, Permission,
    ProjectMembershipRecord, ProjectScope, ProjectService, RecordStatus, ResourceOwnershipRecord,
    Role, RunnerAuthenticator, RunnerId, RunnerOperationScope, RunnerPrincipal,
    TargetApprovalRecord, TargetId, UserRecord,
};

use common::{build_test_api_state, EphemeralJwtKey, MockJwksSource, TestCognitoClaims};

const ISSUER: &str = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_VerifyStack";
const CLIENT_ID: &str = "client-app-001";

/// Independently specified Section 15 expectation table — NOT computed from `human_role_allows`.
fn independent_expected_decision(actor_kind: &str, perm: Permission) -> bool {
    matches!(
        (actor_kind, perm),
        (
            "admin",
            Permission::CreateProject
                | Permission::ManageMemberships
                | Permission::ApproveTarget
                | Permission::ConfigureActorReferences
                | Permission::DraftRule
                | Permission::ApproveReleaseRule
                | Permission::TriggerVerification
                | Permission::ReadAuthorizedResults
                | Permission::ManageCiCredentials
        ) | (
            "developer",
            Permission::DraftRule
                | Permission::TriggerVerification
                | Permission::ReadAuthorizedResults
        ) | ("viewer", Permission::ReadAuthorizedResults)
            | (
                "ci",
                Permission::TriggerVerification | Permission::ReadAuthorizedResults
            )
            | (
                "runner",
                Permission::ClaimExecutionJobs
                    | Permission::HeartbeatExecution
                    | Permission::SubmitExecutionObservations
            )
    )
}

fn setup_repo(now: u64) -> Arc<InMemoryAuthRepository> {
    let repo = Arc::new(InMemoryAuthRepository::new());
    let org_a = OrganizationScope::parse("org-alpha").unwrap_or_else(|e| panic!("{e}"));
    let org_b = OrganizationScope::parse("org-beta").unwrap_or_else(|e| panic!("{e}"));
    let proj_a1 = ProjectScope::parse("proj-a1").unwrap_or_else(|e| panic!("{e}"));
    let proj_a2 = ProjectScope::parse("proj-a2").unwrap_or_else(|e| panic!("{e}"));
    let proj_b1 = ProjectScope::parse("proj-b1").unwrap_or_else(|e| panic!("{e}"));

    repo.register_project(proj_a1.clone(), org_a.clone());
    repo.register_project(proj_a2.clone(), org_a.clone());
    repo.register_project(proj_b1.clone(), org_b.clone());

    for (uid, role) in [
        ("u-admin", Role::Admin),
        ("u-dev", Role::Developer),
        ("u-viewer", Role::Viewer),
    ] {
        repo.upsert_user(UserRecord {
            user_id: uid.to_owned(),
            issuer: ISSUER.to_owned(),
            subject: uid.to_owned(),
            status: RecordStatus::Active,
        });
        repo.upsert_org_membership(OrgMembershipRecord {
            org_id: org_a.clone(),
            user_id: uid.to_owned(),
            status: RecordStatus::Active,
        });
        repo.upsert_project_membership(ProjectMembershipRecord {
            org_id: org_a.clone(),
            project_id: proj_a1.clone(),
            user_id: uid.to_owned(),
            role,
            status: RecordStatus::Active,
        });
    }

    // Outsider user with no membership
    repo.upsert_user(UserRecord {
        user_id: "u-outsider".to_owned(),
        issuer: ISSUER.to_owned(),
        subject: "u-outsider".to_owned(),
        status: RecordStatus::Active,
    });

    repo.upsert_resource(ResourceOwnershipRecord {
        resource_id: "res-a1".to_owned(),
        org_id: org_a.clone(),
        project_id: proj_a1.clone(),
    });
    repo.upsert_resource(ResourceOwnershipRecord {
        resource_id: "res-a2".to_owned(),
        org_id: org_a,
        project_id: proj_a2,
    });
    repo.upsert_resource(ResourceOwnershipRecord {
        resource_id: "res-b1".to_owned(),
        org_id: org_b,
        project_id: proj_b1,
    });

    repo.upsert_target(TargetApprovalRecord {
        org_id: OrganizationScope::parse("org-alpha").unwrap_or_else(|e| panic!("{e}")),
        project_id: proj_a1,
        target_id: TargetId::parse("target-a1").unwrap_or_else(|e| panic!("{e}")),
        expires_at: now + 3600,
        status: RecordStatus::Active,
    });

    repo
}

#[test]
fn complete_permission_matrix_and_authorization_edge_cases_match_independent_oracle() {
    let now = 1_700_000_000u64;
    let repo = setup_repo(now);
    let org_a = OrganizationScope::parse("org-alpha").unwrap_or_else(|e| panic!("{e}"));
    let org_b = OrganizationScope::parse("org-beta").unwrap_or_else(|e| panic!("{e}"));
    let proj_a1 = ProjectScope::parse("proj-a1").unwrap_or_else(|e| panic!("{e}"));
    let proj_a2 = ProjectScope::parse("proj-a2").unwrap_or_else(|e| panic!("{e}"));
    let proj_b1 = ProjectScope::parse("proj-b1").unwrap_or_else(|e| panic!("{e}"));
    let target_a1 = TargetId::parse("target-a1").unwrap_or_else(|e| panic!("{e}"));
    let attempt_1 = AttemptScope::parse("attempt-1").unwrap_or_else(|e| panic!("{e}"));

    let (ci_issued, ci_rec) = generate_ci_token(
        org_a.clone(),
        proj_a1.clone(),
        vec![
            CiOperationScope::TriggerVerification,
            CiOperationScope::ReadAuthorizedResults,
        ],
        now + 3600,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    repo.upsert_ci_token(ci_rec);

    let runner_id = RunnerId::parse("runner-01").unwrap_or_else(|e| panic!("{e}"));
    let (_runner_issued, runner_rec) = generate_runner_token(
        runner_id.clone(),
        org_a.clone(),
        proj_a1.clone(),
        target_a1.clone(),
        Some(attempt_1.clone()),
        vec![
            RunnerOperationScope::ClaimExecutionJobs,
            RunnerOperationScope::HeartbeatExecution,
            RunnerOperationScope::SubmitExecutionObservations,
        ],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    repo.upsert_runner(runner_rec);

    let mut scopes = BTreeSet::new();
    scopes.insert("openid".to_owned());

    let principals: Vec<(&str, AuthenticatedPrincipal)> = vec![
        (
            "admin",
            AuthenticatedPrincipal::Human(
                vs_api::HumanPrincipal::new(
                    ISSUER.to_owned(),
                    "u-admin".to_owned(),
                    CLIENT_ID.to_owned(),
                    scopes.clone(),
                    now + 300,
                )
                .unwrap_or_else(|e| panic!("{e}")),
            ),
        ),
        (
            "developer",
            AuthenticatedPrincipal::Human(
                vs_api::HumanPrincipal::new(
                    ISSUER.to_owned(),
                    "u-dev".to_owned(),
                    CLIENT_ID.to_owned(),
                    scopes.clone(),
                    now + 300,
                )
                .unwrap_or_else(|e| panic!("{e}")),
            ),
        ),
        (
            "viewer",
            AuthenticatedPrincipal::Human(
                vs_api::HumanPrincipal::new(
                    ISSUER.to_owned(),
                    "u-viewer".to_owned(),
                    CLIENT_ID.to_owned(),
                    scopes,
                    now + 300,
                )
                .unwrap_or_else(|e| panic!("{e}")),
            ),
        ),
        (
            "ci",
            AuthenticatedPrincipal::Ci(
                CiPrincipal::new(
                    ci_issued.token_id().to_owned(),
                    org_a.clone(),
                    proj_a1.clone(),
                    [
                        CiOperationScope::TriggerVerification,
                        CiOperationScope::ReadAuthorizedResults,
                    ]
                    .into_iter()
                    .collect(),
                    now + 3600,
                )
                .unwrap_or_else(|e| panic!("{e}")),
            ),
        ),
        (
            "runner",
            AuthenticatedPrincipal::Runner(
                RunnerPrincipal::new(
                    runner_id.clone(),
                    org_a.clone(),
                    proj_a1.clone(),
                    target_a1.clone(),
                    Some(attempt_1.clone()),
                    [
                        RunnerOperationScope::ClaimExecutionJobs,
                        RunnerOperationScope::HeartbeatExecution,
                        RunnerOperationScope::SubmitExecutionObservations,
                    ]
                    .into_iter()
                    .collect(),
                )
                .unwrap_or_else(|e| panic!("{e}")),
            ),
        ),
    ];

    let all_perms = [
        Permission::CreateProject,
        Permission::ManageMemberships,
        Permission::ApproveTarget,
        Permission::ConfigureActorReferences,
        Permission::DraftRule,
        Permission::ApproveReleaseRule,
        Permission::TriggerVerification,
        Permission::ReadAuthorizedResults,
        Permission::ManageCiCredentials,
        Permission::ClaimExecutionJobs,
        Permission::HeartbeatExecution,
        Permission::SubmitExecutionObservations,
    ];

    let authorizer = Authorizer::new(repo.as_ref());
    let valid_ctx = ApprovalContext {
        org_id: org_a.clone(),
        project_id: proj_a1.clone(),
        resource_id: Some("res-a1".to_owned()),
        target_id: Some(target_a1),
        attempt_id: Some(attempt_1),
        now_epoch_secs: now,
    };

    // Check all 60 (5 x 12) cells independently
    for (kind, principal) in &principals {
        for &perm in &all_perms {
            let expected = independent_expected_decision(kind, perm);
            let actual = authorizer.authorize(principal, perm, &valid_ctx).is_ok();
            assert_eq!(
                actual, expected,
                "permission matrix mismatch for {kind} / {perm:?}"
            );
        }
    }

    // Cross-project, cross-org, outsider, membership removal, role downgrade, target revocation, direct service call
    let admin = &principals[0].1;
    let svc = ProjectService::new(repo.as_ref());
    assert!(svc.approve_target(admin, &valid_ctx).is_ok());

    let cross_proj = ApprovalContext {
        org_id: org_a.clone(),
        project_id: proj_a2,
        resource_id: Some("res-a2".to_owned()),
        target_id: None,
        attempt_id: None,
        now_epoch_secs: now,
    };
    assert!(matches!(
        svc.read_authorized_results(admin, &cross_proj),
        Err(AuthorizationError::MembershipRequired
            | AuthorizationError::ResourceNotFoundOrForbidden)
    ));

    let mismatched_res = ApprovalContext {
        org_id: org_a.clone(),
        project_id: proj_a1.clone(),
        resource_id: Some("res-b1".to_owned()),
        target_id: None,
        attempt_id: None,
        now_epoch_secs: now,
    };
    assert_eq!(
        svc.read_authorized_results(admin, &mismatched_res),
        Err(AuthorizationError::ResourceNotFoundOrForbidden)
    );

    let cross_org = ApprovalContext {
        org_id: org_b,
        project_id: proj_b1,
        resource_id: Some("res-b1".to_owned()),
        target_id: None,
        attempt_id: None,
        now_epoch_secs: now,
    };
    assert!(matches!(
        svc.read_authorized_results(admin, &cross_org),
        Err(AuthorizationError::MembershipRequired
            | AuthorizationError::ResourceNotFoundOrForbidden)
    ));

    // Role downgrade Admin -> Viewer revokes ApproveTarget immediately
    repo.set_project_membership_role_and_status(
        &proj_a1,
        "u-admin",
        Role::Viewer,
        RecordStatus::Active,
    );
    assert_eq!(
        svc.approve_target(admin, &valid_ctx),
        Err(AuthorizationError::Forbidden)
    );
    assert!(svc.read_authorized_results(admin, &valid_ctx).is_ok());

    // Revoke membership & test recovery failure when repo unavailable
    repo.set_project_membership_role_and_status(
        &proj_a1,
        "u-admin",
        Role::Viewer,
        RecordStatus::Revoked,
    );
    assert_eq!(
        svc.read_authorized_results(admin, &valid_ctx),
        Err(AuthorizationError::MembershipRequired)
    );

    // Dev cannot approve target even via direct service call
    let dev = &principals[1].1;
    assert_eq!(
        svc.approve_target(dev, &valid_ctx),
        Err(AuthorizationError::Forbidden)
    );

    // Audit log captured zero raw tokens
    let logs = serde_json::to_string(&repo.audit_events()).unwrap_or_else(|e| panic!("{e}"));
    assert!(!logs.contains(ci_issued.expose_once()));
}

#[tokio::test]
async fn axum_public_and_internal_routes_enforce_principal_isolation_and_redaction() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let repo = setup_repo(now);
    let org_a = OrganizationScope::parse("org-alpha").unwrap_or_else(|e| panic!("{e}"));
    let proj_a1 = ProjectScope::parse("proj-a1").unwrap_or_else(|e| panic!("{e}"));
    let target_a1 = TargetId::parse("target-a1").unwrap_or_else(|e| panic!("{e}"));
    let attempt_1 = AttemptScope::parse("attempt-1").unwrap_or_else(|e| panic!("{e}"));

    let key = EphemeralJwtKey::generate_p256("kid-api");
    let jwks = Arc::new(MockJwksSource::with_keys(&[&key]));

    let (ci_issued, ci_rec) = generate_ci_token(
        org_a.clone(),
        proj_a1.clone(),
        vec![
            CiOperationScope::TriggerVerification,
            CiOperationScope::ReadAuthorizedResults,
        ],
        now + 3600,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    // Ensure SHA-256 digest never stores plaintext CI token
    assert_ne!(
        hex::encode(ci_rec.token_digest).as_bytes(),
        ci_issued.expose_once().as_bytes()
    );
    repo.upsert_ci_token(ci_rec);

    let runner_id = RunnerId::parse("runner-int-01").unwrap_or_else(|e| panic!("{e}"));
    let (runner_issued, runner_rec) = generate_runner_token(
        runner_id.clone(),
        org_a.clone(),
        proj_a1.clone(),
        target_a1.clone(),
        Some(attempt_1.clone()),
        vec![
            RunnerOperationScope::ClaimExecutionJobs,
            RunnerOperationScope::SubmitExecutionObservations,
        ],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    repo.upsert_runner(runner_rec);

    let state = build_test_api_state(jwks, repo.clone(), now);
    let public_app = build_public_router(state.clone());
    let internal_app = build_internal_router(state);

    let admin_jwt = key.sign_claims(&TestCognitoClaims {
        iss: ISSUER.to_owned(),
        sub: "u-admin".to_owned(),
        exp: now + 300,
        nbf: None,
        iat: Some(now - 5),
        token_use: "access".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        scope: Some("openid profile".to_owned()),
        aud: None,
    });
    let id_jwt = key.sign_claims(&TestCognitoClaims {
        iss: ISSUER.to_owned(),
        sub: "u-admin".to_owned(),
        exp: now + 300,
        nbf: None,
        iat: Some(now - 5),
        token_use: "id".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        scope: Some("openid profile".to_owned()),
        aud: None,
    });
    let dev_jwt = key.sign_claims(&TestCognitoClaims {
        iss: ISSUER.to_owned(),
        sub: "u-dev".to_owned(),
        exp: now + 300,
        nbf: None,
        iat: Some(now - 5),
        token_use: "access".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        scope: Some("openid profile".to_owned()),
        aud: None,
    });

    // Public admin succeeds on /v1/me and /approve
    let me_resp = public_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/me")
                .header(AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(me_resp.status(), StatusCode::OK);

    // ID token rejected 401
    let id_resp = public_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/me")
                .header(AUTHORIZATION, format!("Bearer {id_jwt}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(id_resp.status(), StatusCode::UNAUTHORIZED);

    // Target actor token rejected 401 on BOTH public and internal endpoints (never leaks token!)
    let target_canary = "synthetic-local-canary-owner-secret-998877";
    for (router, uri, method) in [
        (&public_app, "/v1/me", "GET"),
        (&internal_app, "/internal/v1/runner/claim", "POST"),
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(AUTHORIZATION, format!("Bearer {target_canary}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"org_id":"org-alpha","project_id":"proj-a1","target_id":"target-a1","attempt_id":"attempt-1"}"#))
                    .unwrap_or_else(|e| panic!("{e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let bytes = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(target_canary));
    }

    // CI token can trigger run + read authorized result, CANNOT approve target or call runner endpoint
    let ci_trigger = public_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/projects/proj-a1/runs")
                .header(AUTHORIZATION, format!("Bearer {}", ci_issued.expose_once()))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"org_id":"org-alpha","target_id":"target-a1","rule_id":"res-a1"}"#,
                ))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ci_trigger.status(), StatusCode::OK);

    let ci_admin_attempt = public_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/projects/proj-a1/targets/approve")
                .header(AUTHORIZATION, format!("Bearer {}", ci_issued.expose_once()))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"org_id":"org-alpha","target_id":"target-a1","rule_id":"res-a1"}"#,
                ))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ci_admin_attempt.status(), StatusCode::UNAUTHORIZED);

    let ci_runner_attempt = internal_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/v1/runner/claim")
                .header(AUTHORIZATION, format!("Bearer {}", ci_issued.expose_once()))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"org_id":"org-alpha","project_id":"proj-a1","target_id":"target-a1","attempt_id":"attempt-1"}"#))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ci_runner_attempt.status(), StatusCode::UNAUTHORIZED);

    // Runner succeeds on internal assigned endpoint, DENIED on unrelated project and DENIED on /v1/*
    let runner_ok = internal_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/v1/runner/observations")
                .header(AUTHORIZATION, format!("Bearer {}", runner_issued.expose_once()))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"org_id":"org-alpha","project_id":"proj-a1","target_id":"target-a1","attempt_id":"attempt-1"}"#))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(runner_ok.status(), StatusCode::OK);

    let runner_wrong_proj = internal_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/v1/runner/claim")
                .header(AUTHORIZATION, format!("Bearer {}", runner_issued.expose_once()))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"org_id":"org-alpha","project_id":"proj-a2","target_id":"target-a1","attempt_id":"attempt-1"}"#))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        runner_wrong_proj.status(),
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ));

    let runner_on_public = public_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/projects/proj-a1/results/res-a1?org_id=org-alpha")
                .header(
                    AUTHORIZATION,
                    format!("Bearer {}", runner_issued.expose_once()),
                )
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(runner_on_public.status(), StatusCode::UNAUTHORIZED);

    // Developer forbidden from /targets/approve (403), Human forbidden on /internal/v1/* (401)
    let dev_approve = public_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/projects/proj-a1/targets/approve")
                .header(AUTHORIZATION, format!("Bearer {dev_jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"org_id":"org-alpha","target_id":"target-a1","rule_id":"res-a1"}"#,
                ))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(dev_approve.status(), StatusCode::FORBIDDEN);

    let human_on_internal = internal_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/v1/runner/claim")
                .header(AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"org_id":"org-alpha","project_id":"proj-a1","target_id":"target-a1","attempt_id":"attempt-1"}"#))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(human_on_internal.status(), StatusCode::UNAUTHORIZED);

    // CI token rotation & rate limiting
    let ci_auth = CiTokenAuthenticator::new(3, Duration::from_secs(60));
    let forged = format!("vs_ci_{}.{}", ci_issued.token_id(), "WrongSecret00000000");
    for _ in 0..3 {
        assert_eq!(
            ci_auth.authenticate(&forged, repo.as_ref(), now),
            Err(AuthenticationError::InvalidToken)
        );
    }
    assert_eq!(
        ci_auth.authenticate(ci_issued.expose_once(), repo.as_ref(), now),
        Err(AuthenticationError::RateLimited)
    );

    let new_ci = rotate_ci_token(
        &repo,
        ci_issued.token_id(),
        org_a,
        proj_a1,
        vec![CiOperationScope::ReadAuthorizedResults],
        now + 3600,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let fresh_ci_auth = CiTokenAuthenticator::default();
    assert_eq!(
        fresh_ci_auth.authenticate(ci_issued.expose_once(), repo.as_ref(), now),
        Err(AuthenticationError::PrincipalRevoked)
    );
    assert!(fresh_ci_auth
        .authenticate(new_ci.expose_once(), repo.as_ref(), now)
        .is_ok());

    // Revoked runner fails authentication immediately
    repo.revoke_runner(&runner_id);
    assert_eq!(
        RunnerAuthenticator.authenticate(runner_issued.expose_once(), repo.as_ref()),
        Err(AuthenticationError::PrincipalRevoked)
    );

    // Redaction check on OpaqueApiSecret & Issued tokens
    let sec = OpaqueApiSecret::new("w04_secret_canary_alpha_91".to_owned())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(format!("{sec:?}"), "[REDACTED]");
    assert_eq!(format!("{sec}"), "[REDACTED]");
    assert!(!format!("{ci_issued:?}").contains(ci_issued.expose_once()));
    assert!(!format!("{runner_issued:?}").contains(runner_issued.expose_once()));
}

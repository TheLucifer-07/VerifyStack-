use std::collections::BTreeSet;

use jsonwebtoken::Algorithm;
use proptest::prelude::*;
use vs_api::{
    compute_ci_token_digest, parse_and_validate_jwks, ApprovalContext, AttemptScope,
    AuthenticatedPrincipal, AuthenticationError, Authorizer, CiOperationScope, CiPrincipal,
    CiTokenAuthRecord, CiTokenAuthenticator, CognitoJwtVerifier, HumanPrincipal,
    InMemoryAuthRepository, OpaqueApiSecret, OrgMembershipRecord, OrganizationScope, Permission,
    ProjectMembershipRecord, ProjectScope, RecordStatus, ResourceOwnershipRecord, Role,
    RunnerAuthRecord, RunnerAuthenticator, RunnerId, RunnerOperationScope, RunnerPrincipal,
    TargetApprovalRecord, TargetId, UserRecord, MAX_JWKS_BODY_BYTES, MAX_JWKS_KEYS,
};

fn all_perms() -> [Permission; 12] {
    [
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
    ]
}

fn perm_strategy() -> impl Strategy<Value = Permission> {
    (0usize..12).prop_map(|i| all_perms()[i])
}

fn role_strategy() -> impl Strategy<Value = Role> {
    prop_oneof![Just(Role::Admin), Just(Role::Developer), Just(Role::Viewer)]
}

fn independent_oracle_allows_human(role: Role, perm: Permission, active: bool) -> bool {
    if !active {
        return false;
    }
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
                | Permission::ManageCiCredentials
        ) | (
            Role::Developer,
            Permission::DraftRule
                | Permission::TriggerVerification
                | Permission::ReadAuthorizedResults
        ) | (Role::Viewer, Permission::ReadAuthorizedResults)
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn prop_rbac_missing_or_revoked_or_cross_project_always_denied(
        role in role_strategy(),
        perm in perm_strategy(),
        user_active in any::<bool>(),
        org_active in any::<bool>(),
        proj_active in any::<bool>(),
        same_org in any::<bool>(),
        same_proj in any::<bool>(),
    ) {
        let now = 1_700_000_000u64;
        let repo = InMemoryAuthRepository::new();
        let org1 = OrganizationScope::parse("org-1").unwrap_or_else(|e| panic!("{e}"));
        let org2 = OrganizationScope::parse("org-2").unwrap_or_else(|e| panic!("{e}"));
        let proj1 = ProjectScope::parse("proj-1").unwrap_or_else(|e| panic!("{e}"));
        let proj2 = ProjectScope::parse("proj-2").unwrap_or_else(|e| panic!("{e}"));

        repo.register_project(proj1.clone(), org1.clone());
        repo.register_project(proj2.clone(), org1.clone());

        repo.upsert_user(UserRecord {
            user_id: "usr-1".to_owned(),
            issuer: "https://cognito.example.com/pool".to_owned(),
            subject: "usr-1".to_owned(),
            status: if user_active { RecordStatus::Active } else { RecordStatus::Revoked },
        });
        repo.upsert_org_membership(OrgMembershipRecord {
            org_id: org1.clone(),
            user_id: "usr-1".to_owned(),
            status: if org_active { RecordStatus::Active } else { RecordStatus::Revoked },
        });
        repo.upsert_project_membership(ProjectMembershipRecord {
            org_id: org1.clone(),
            project_id: proj1.clone(),
            user_id: "usr-1".to_owned(),
            role,
            status: if proj_active { RecordStatus::Active } else { RecordStatus::Revoked },
        });
        repo.upsert_resource(ResourceOwnershipRecord {
            resource_id: "res-1".to_owned(),
            org_id: org1.clone(),
            project_id: proj1.clone(),
        });
        repo.upsert_target(TargetApprovalRecord {
            org_id: org1.clone(),
            project_id: proj1.clone(),
            target_id: TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}")),
            expires_at: now + 3600,
            status: RecordStatus::Active,
        });

        let principal = AuthenticatedPrincipal::Human(
            HumanPrincipal::new(
                "https://cognito.example.com/pool".to_owned(),
                "usr-1".to_owned(),
                "cid".to_owned(),
                BTreeSet::new(),
                now + 600,
            ).unwrap_or_else(|e| panic!("{e}")),
        );

        let ctx = ApprovalContext {
            org_id: if same_org { org1 } else { org2 },
            project_id: if same_proj { proj1 } else { proj2 },
            resource_id: Some("res-1".to_owned()),
            target_id: Some(TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}")),),
            attempt_id: None,
            now_epoch_secs: now,
        };

        let all_active = user_active && org_active && proj_active && same_org && same_proj;
        let expected = independent_oracle_allows_human(role, perm, all_active);
        let actual = Authorizer::new(&repo).authorize(&principal, perm, &ctx).is_ok();
        prop_assert_eq!(actual, expected);
    }

    #[test]
    fn prop_ci_and_runner_principals_never_escalate_privileges(
        perm in perm_strategy(),
        active in any::<bool>(),
    ) {
        let now = 1_700_000_000u64;
        let repo = InMemoryAuthRepository::new();
        let org1 = OrganizationScope::parse("org-1").unwrap_or_else(|e| panic!("{e}"));
        let proj1 = ProjectScope::parse("proj-1").unwrap_or_else(|e| panic!("{e}"));
        let tgt1 = TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}"));
        let att1 = AttemptScope::parse("att-1").unwrap_or_else(|e| panic!("{e}"));
        repo.register_project(proj1.clone(), org1.clone());

        let ci_tok = "vs_ci_abcdef123456.SecretMaterialLongEnoughForCheck12345";
        repo.upsert_ci_token(CiTokenAuthRecord {
            token_id: "abcdef123456".to_owned(),
            org_id: org1.clone(),
            project_id: proj1.clone(),
            token_digest: compute_ci_token_digest("abcdef123456", ci_tok),
            allowed_operations: vec![
                CiOperationScope::TriggerVerification,
                CiOperationScope::ReadAuthorizedResults,
            ],
            expires_at: now + 3600,
            status: if active { RecordStatus::Active } else { RecordStatus::Revoked },
        });

        let runner_id = RunnerId::parse("runner-prop").unwrap_or_else(|e| panic!("{e}"));
        repo.upsert_runner(RunnerAuthRecord {
            runner_id: runner_id.clone(),
            org_id: org1.clone(),
            assigned_project_id: proj1.clone(),
            assigned_target_id: tgt1.clone(),
            assigned_attempt_id: Some(att1.clone()),
            secret_digest: vs_api::compute_runner_token_digest(
                "runner-prop",
                "vs_run_runner-prop.SecretMaterialLongEnoughForCheck",
            ),
            allowed_operations: vec![
                RunnerOperationScope::ClaimExecutionJobs,
                RunnerOperationScope::HeartbeatExecution,
                RunnerOperationScope::SubmitExecutionObservations,
            ],
            status: if active { RecordStatus::Active } else { RecordStatus::Revoked },
        });

        let ci_principal = AuthenticatedPrincipal::Ci(
            CiPrincipal::new(
                "abcdef123456".to_owned(),
                org1.clone(),
                proj1.clone(),
                [
                    CiOperationScope::TriggerVerification,
                    CiOperationScope::ReadAuthorizedResults,
                ]
                .into_iter()
                .collect(),
                now + 3600,
            )
            .unwrap_or_else(|e| panic!("{e}")),
        );
        let runner_principal = AuthenticatedPrincipal::Runner(
            RunnerPrincipal::new(
                runner_id,
                org1.clone(),
                proj1.clone(),
                tgt1,
                Some(att1.clone()),
                [
                    RunnerOperationScope::ClaimExecutionJobs,
                    RunnerOperationScope::HeartbeatExecution,
                    RunnerOperationScope::SubmitExecutionObservations,
                ]
                .into_iter()
                .collect(),
            )
            .unwrap_or_else(|e| panic!("{e}")),
        );

        let ctx = ApprovalContext {
            org_id: org1,
            project_id: proj1,
            resource_id: None,
            target_id: None,
            attempt_id: Some(att1),
            now_epoch_secs: now,
        };
        let auth = Authorizer::new(&repo);

        let ci_allowed = auth.authorize(&ci_principal, perm, &ctx).is_ok();
        let ci_expected = active
            && matches!(
                perm,
                Permission::TriggerVerification | Permission::ReadAuthorizedResults
            );
        prop_assert_eq!(ci_allowed, ci_expected);

        let runner_allowed = auth.authorize(&runner_principal, perm, &ctx).is_ok();
        let runner_expected = active
            && matches!(
                perm,
                Permission::ClaimExecutionJobs
                    | Permission::HeartbeatExecution
                    | Permission::SubmitExecutionObservations
            );
        prop_assert_eq!(runner_allowed, runner_expected);
    }

    #[test]
    fn prop_redacted_api_secrets_never_reveal_canary(raw in "[A-Za-z0-9_\\-]{8,64}") {
        let canary = format!("canary_w04_{raw}");
        if let Ok(sec) = OpaqueApiSecret::new(canary.clone()) {
            let dbg = format!("{sec:?}");
            let disp = format!("{sec}");
            prop_assert!(!dbg.contains(&canary));
            prop_assert!(!disp.contains(&canary));
        }
        // Target actor prefix must always be rejected by CI & Runner authenticators
        let repo = InMemoryAuthRepository::new();
        let target_tok = format!("synthetic-local-{raw}");
        prop_assert_eq!(
            CiTokenAuthenticator::default().authenticate(&target_tok, &repo, 100),
            Err(AuthenticationError::WrongTokenPurpose)
        );
        prop_assert_eq!(
            RunnerAuthenticator.authenticate(&target_tok, &repo),
            Err(AuthenticationError::WrongTokenPurpose)
        );
    }
}

#[test]
fn fuzz_api_auth_jwks_and_token_parsers_bounded_deterministic() {
    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn bytes(&mut self, max_len: usize) -> Vec<u8> {
            let len = (self.next_u64() as usize) % (max_len + 1);
            (0..len).map(|_| self.next_u64() as u8).collect()
        }
    }

    let mut rng = SplitMix64(0x56_45_52_49_46_59_04);
    let empty_repo = InMemoryAuthRepository::new();

    for i in 0..10_000usize {
        let b = rng.bytes(512);
        let _ = CognitoJwtVerifier::extract_bearer_token(&[&b]);
        let _ = parse_and_validate_jwks(
            &b,
            MAX_JWKS_BODY_BYTES,
            MAX_JWKS_KEYS,
            &[Algorithm::RS256, Algorithm::ES256],
        );

        let s = String::from_utf8_lossy(&b);
        let _ = OrganizationScope::parse(&s);
        let _ = ProjectScope::parse(&s);
        let _ = RunnerId::parse(&s);
        let _ = CiTokenAuthenticator::default().authenticate(&s, &empty_repo, 100);
        let _ = RunnerAuthenticator.authenticate(&s, &empty_repo);

        if i % 1000 == 0 {
            assert!(i < 10_000);
        }
    }
}

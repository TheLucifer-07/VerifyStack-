use proptest::prelude::*;
use vs_core::{ActorAlias, ExecutionPlan, TenantIsolationRule, VerificationOutcome};
use vs_runner::{
    evaluate_credential_preflight_failure, validate_aws_sm_arn, ActorCredentialSnapshot,
    ActorVersionId, ApprovedLocalEnvSlot, CredentialBinding, CredentialProviderError,
    CredentialReference, OrganizationId, ProjectId, ProviderKind, ProviderVersionId,
    RunCredentialBundle, RunnerAssignmentId, SecretValue, TargetId,
};
use vs_transport::{ExecutionProfile, TargetOrigin};

fn err_strategy() -> impl Strategy<Value = CredentialProviderError> {
    prop_oneof![
        Just(CredentialProviderError::CredentialExpired),
        Just(CredentialProviderError::CredentialRevoked),
        Just(CredentialProviderError::IdentityMismatch),
        Just(CredentialProviderError::NonDistinctActorIdentities),
        Just(CredentialProviderError::RotationInvalidatedSnapshot),
        Just(CredentialProviderError::VersionMismatch),
        Just(CredentialProviderError::StaleVersionFallbackDisallowed),
        Just(CredentialProviderError::ProviderTimeout),
        Just(CredentialProviderError::Cancelled),
        Just(CredentialProviderError::ProviderUnavailable),
        Just(CredentialProviderError::ProviderNotFound),
        Just(CredentialProviderError::ProviderAccessDenied),
        Just(CredentialProviderError::UnauthorizedSecretReference(
            "scope"
        )),
        Just(CredentialProviderError::InvalidBinding("binding")),
        Just(CredentialProviderError::LocalProviderDisabledInHostedMode),
        Just(CredentialProviderError::OversizedSecret),
        Just(CredentialProviderError::MalformedSecretPayload),
    ]
}

fn load_plan() -> ExecutionPlan {
    let raw = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../rules/TI-001.json"
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let rule = TenantIsolationRule::from_json_bytes(&raw).unwrap_or_else(|e| panic!("{e}"));
    ExecutionPlan::from_rule(&rule).unwrap_or_else(|e| panic!("{e}"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn prop_preflight_credential_failures_never_produce_pass(err in err_strategy()) {
        let plan = load_plan();
        let res = evaluate_credential_preflight_failure(&plan, "att-prop", &err);
        prop_assert_ne!(res.outcome, VerificationOutcome::Pass);
        prop_assert!(res.blocks_release);
    }

    #[test]
    fn prop_non_distinct_tenants_or_expired_snapshots_cannot_build_credentials(
        mode in 0u8..3,
        secret_a in "[A-Za-z0-9_\\-]{8,40}",
        secret_b in "[A-Za-z0-9_\\-]{8,40}",
    ) {
        let same_tenant = mode == 0 || mode == 2;
        let expired = mode == 1 || mode == 2;
        let now = 1_700_000_000u64;
        let owner_alias = ActorAlias::parse("owner").unwrap_or_else(|e| panic!("{e}"));
        let chall_alias = ActorAlias::parse("challenger").unwrap_or_else(|e| panic!("{e}"));
        let origin = TargetOrigin::parse_for_profile("http://127.0.0.1:8081", ExecutionProfile::Local)
            .unwrap_or_else(|e| panic!("{e}"));

        let b_owner = CredentialBinding {
            org_id: OrganizationId::parse("org-1").unwrap_or_else(|e| panic!("{e}")),
            project_id: ProjectId::parse("proj-1").unwrap_or_else(|e| panic!("{e}")),
            target_id: TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}")),
            target_origin: origin.clone(),
            profile: ExecutionProfile::Local,
            actor_alias: owner_alias.clone(),
            actor_version: ActorVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
            expected_subject: "sub-owner".to_owned(),
            expected_tenant: "tenant-b".to_owned(),
            assignment_id: RunnerAssignmentId::parse("att-1").unwrap_or_else(|e| panic!("{e}")),
            credential_ref: CredentialReference::LocalSynthetic {
                slot: ApprovedLocalEnvSlot::OwnerActor,
                actor_alias: owner_alias.clone(),
            },
        };
        let b_chall = CredentialBinding {
            expected_subject: "sub-chall".to_owned(),
            expected_tenant: if same_tenant { "tenant-b".to_owned() } else { "tenant-a".to_owned() },
            actor_alias: chall_alias.clone(),
            credential_ref: CredentialReference::LocalSynthetic {
                slot: ApprovedLocalEnvSlot::ChallengerActor,
                actor_alias: chall_alias.clone(),
            },
            ..b_owner.clone()
        };

        let exp = if expired { Some(now + 1) } else { Some(now + 3600) };
        let eval_time = if expired { now + 10 } else { now };
        let snap1 = ActorCredentialSnapshot::new(
            SecretValue::new(secret_a).unwrap_or_else(|e| panic!("{e}")),
            b_owner,
            ProviderKind::ControlledMock,
            ProviderVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
            exp,
            now,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let snap2 = ActorCredentialSnapshot::new(
            SecretValue::new(secret_b).unwrap_or_else(|e| panic!("{e}")),
            b_chall,
            ProviderKind::ControlledMock,
            ProviderVersionId::parse("v1").unwrap_or_else(|e| panic!("{e}")),
            exp,
            now,
        )
        .unwrap_or_else(|e| panic!("{e}"));

        let bundle = RunCredentialBundle { owner: snap1, challenger: snap2 };
        prop_assert!(bundle
            .build_validated_transport_credentials(&owner_alias, &chall_alias, eval_time)
            .is_err());
    }

    #[test]
    fn prop_unapproved_aws_secret_arns_cannot_escape_project_prefix(
        account_suffix in "[0-9]{4}",
        other_proj in "[a-z0-9\\-]{3,16}",
    ) {
        prop_assume!(other_proj != "proj-a1");
        let arn = format!(
            "arn:aws:secretsmanager:us-east-1:12345678{account_suffix}:secret:verifystack/{other_proj}/owner"
        );
        prop_assert!(validate_aws_sm_arn(
            &arn,
            "123456789012",
            "us-east-1",
            "verifystack/proj-a1/"
        ).is_err());
    }
}

#[test]
fn fuzz_runner_arn_and_secret_parsers_bounded_deterministic() {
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

    let mut rng = SplitMix64(0x52_55_4E_4E_45_52_04);
    for _ in 0..10_000 {
        let raw = rng.bytes(512);
        let s = String::from_utf8_lossy(&raw);
        let _ = validate_aws_sm_arn(&s, "123456789012", "us-east-1", "verifystack/proj-a1/");
        let _ = OrganizationId::parse(&s);
        let _ = ProjectId::parse(&s);
        let _ = SecretValue::new(s.into_owned());
    }
}

use std::collections::BTreeSet;
use std::env::VarError;
use std::sync::Arc;

use vs_core::RelativePath;
use vs_transport::{
    AllowedPath, AppEnvironment, ApprovalState, ExecutionProfile, InMemoryApprovalRegistry,
    PolicyViolation, TargetApproval, TargetApprovalId, TargetApprovalMode, TargetOrigin,
    TargetVersion, TransportError, TransportPolicy,
};

fn hosted_sample_approval() -> TargetApproval {
    let mut allowed_paths = BTreeSet::new();
    allowed_paths.insert("/api/invoices/inv_b_001".to_owned());
    allowed_paths.insert("/api/invoices/inv_a_001".to_owned());
    allowed_paths.insert("/api/context/identity".to_owned());

    TargetApproval {
        approval_id: TargetApprovalId::parse("appr-demo-001").unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1.0.0").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::AwsDemo,
        origin: TargetOrigin::parse_for_profile(
            "https://fixture.example.test",
            ExecutionProfile::AwsDemo,
        )
        .unwrap_or_else(|e| panic!("{e}")),
        allowed_paths,
        expires_at_epoch_secs: 2_000_000_000,
        state: ApprovalState::Active,
    }
}

#[test]
fn target_origin_validates_schemes_ports_hosts_and_rejects_local_in_hosted() {
    assert!(
        TargetOrigin::parse_for_profile("http://127.0.0.1:8081", ExecutionProfile::Local).is_ok()
    );
    assert!(
        TargetOrigin::parse_for_profile("https://localhost:8443", ExecutionProfile::Local).is_ok()
    );
    assert!(TargetOrigin::parse_for_profile("http://[::1]:8081", ExecutionProfile::Local).is_ok());

    // Hosted profiles forbid plaintext http, localhost, 127.0.0.1, ::1, and non-HTTP schemes
    for hosted in [ExecutionProfile::AwsDemo, ExecutionProfile::ControlledPilot] {
        assert!(matches!(
            TargetOrigin::parse_for_profile("http://fixture.example.test", hosted),
            Err(TransportError::Policy(PolicyViolation::UnsupportedScheme))
        ));
        assert!(matches!(
            TargetOrigin::parse_for_profile("ftp://fixture.example.test", hosted),
            Err(TransportError::Policy(PolicyViolation::UnsupportedScheme))
        ));
        assert!(matches!(
            TargetOrigin::parse_for_profile("https://127.0.0.1:8443", hosted),
            Err(TransportError::Policy(
                PolicyViolation::LocalExceptionInHostedProfile
            ))
        ));
        assert!(matches!(
            TargetOrigin::parse_for_profile("https://[::1]:8443", hosted),
            Err(TransportError::Policy(
                PolicyViolation::LocalExceptionInHostedProfile
            ))
        ));
        assert!(matches!(
            TargetOrigin::parse_for_profile("https://localhost:8443", hosted),
            Err(TransportError::Policy(
                PolicyViolation::LocalExceptionInHostedProfile
            ))
        ));
    }

    // Invalid representations: credentials, query, fragment, base path, trailing dot, port 0
    for bad in [
        "",
        "   ",
        "https://user:secret@fixture.example.test",
        "https://fixture.example.test?token=leak",
        "https://fixture.example.test#frag",
        "https://fixture.example.test/api",
        "https://fixture.example.test.:8443",
        "https://fixture.example.test:0",
        "https://fixture.example.test/\n",
    ] {
        assert!(
            TargetOrigin::parse_for_profile(bad, ExecutionProfile::AwsDemo).is_err(),
            "origin should fail: {bad:?}"
        );
    }
}

#[test]
fn approval_lifecycle_enforces_expiry_revocation_version_and_path_allowlist() {
    let approval = hosted_sample_approval();
    let v1 = TargetVersion::parse("v1.0.0").unwrap_or_else(|e| panic!("{e}"));
    let v2 = TargetVersion::parse("v2.0.0").unwrap_or_else(|e| panic!("{e}"));

    // Valid active approval authorizes allowlisted paths
    let policy = TransportPolicy::from_approval(&approval, 1_900_000_000, Some(&v1), None)
        .unwrap_or_else(|e| panic!("{e}"));
    let allow_path =
        RelativePath::parse("path", "/api/invoices/inv_b_001").unwrap_or_else(|e| panic!("{e}"));
    let unapproved_path =
        RelativePath::parse("path", "/api/invoices/inv_other").unwrap_or_else(|e| panic!("{e}"));
    assert!(policy
        .approved_target()
        .authorize_request_target(&allow_path)
        .is_ok());
    assert_eq!(
        policy
            .approved_target()
            .authorize_request_target(&unapproved_path),
        Err(PolicyViolation::UnapprovedPath)
    );

    // Expired at exact boundary `now == expires_at_epoch_secs` and after
    assert_eq!(
        TransportPolicy::from_approval(&approval, 2_000_000_000, Some(&v1), None).err(),
        Some(PolicyViolation::ApprovalExpired)
    );
    assert_eq!(
        TransportPolicy::from_approval(&approval, 2_000_000_001, Some(&v1), None).err(),
        Some(PolicyViolation::ApprovalExpired)
    );

    // Revoked approval fails closed
    let mut revoked = approval.clone();
    revoked.state = ApprovalState::Revoked;
    assert_eq!(
        TransportPolicy::from_approval(&revoked, 1_900_000_000, Some(&v1), None).err(),
        Some(PolicyViolation::ApprovalRevoked)
    );

    // Dynamic registry revocation immediately blocks runtime gate
    let registry = Arc::new(InMemoryApprovalRegistry::new());
    registry
        .register(approval.clone())
        .unwrap_or_else(|e| panic!("{e}"));
    let policy_with_rev = TransportPolicy::from_approval(&approval, 1_900_000_000, Some(&v1), None)
        .unwrap_or_else(|e| panic!("{e}"))
        .with_revocation_checker(Arc::clone(&registry) as _);
    assert!(policy_with_rev
        .validate_runtime_gate(AppEnvironment::Demo)
        .is_ok());
    registry
        .revoke(&approval.approval_id)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        policy_with_rev.validate_runtime_gate(AppEnvironment::Demo),
        Err(PolicyViolation::ApprovalRevoked)
    );

    // Version mismatch rejected
    assert_eq!(
        TransportPolicy::from_approval(&approval, 1_900_000_000, Some(&v2), None).err(),
        Some(PolicyViolation::TargetVersionMismatch)
    );
}

#[test]
fn hosted_profile_rejects_local_exception_and_pilot_stays_disabled_fail_closed() {
    let mut local_paths = BTreeSet::new();
    local_paths.insert("/api/invoices/inv_b_001".to_owned());
    let local_approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-local").unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        origin: TargetOrigin::parse_for_profile("http://127.0.0.1:8081", ExecutionProfile::Local)
            .unwrap_or_else(|e| panic!("{e}")),
        allowed_paths: local_paths,
        expires_at_epoch_secs: u64::MAX,
        state: ApprovalState::Active,
    };

    let local_policy = TransportPolicy::from_approval(&local_approval, 1, None, None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(local_policy
        .validate_runtime_gate(AppEnvironment::Local)
        .is_ok());
    assert_eq!(
        local_policy.validate_runtime_gate(AppEnvironment::Demo),
        Err(PolicyViolation::LocalExceptionInHostedProfile)
    );
    assert_eq!(
        local_policy.validate_runtime_gate(AppEnvironment::Pilot),
        Err(PolicyViolation::LocalExceptionInHostedProfile)
    );

    // ControlledPilot fails closed across every environment until W09 egress isolation
    let mut pilot_approval = hosted_sample_approval();
    pilot_approval.profile = ExecutionProfile::ControlledPilot;
    let pilot_policy = TransportPolicy::from_approval(&pilot_approval, 1_900_000_000, None, None)
        .unwrap_or_else(|e| panic!("{e}"));
    for env in [
        AppEnvironment::Local,
        AppEnvironment::Demo,
        AppEnvironment::Pilot,
    ] {
        assert_eq!(
            pilot_policy.validate_runtime_gate(env),
            Err(PolicyViolation::HostedProfileDisabled)
        );
    }

    // Invalid paths and >512 byte targets rejected
    assert_eq!(
        AllowedPath::parse("/api/invoices/%2e%2e/secret"),
        Err(PolicyViolation::UnapprovedPath)
    );
    let oversized = format!("/{}", "a".repeat(512));
    assert_eq!(
        AllowedPath::parse(&oversized),
        Err(PolicyViolation::RequestTargetTooLong)
    );

    // Env variable parser fails closed on invalid/non-unicode inputs
    assert!(AppEnvironment::from_lookup(|_| Err(VarError::NotPresent), None).is_err());
    assert!(AppEnvironment::from_lookup(|_| Ok("staging".to_owned()), None).is_err());
    assert!(matches!(
        AppEnvironment::from_lookup(|_| Err(VarError::NotUnicode(Default::default())), None),
        Err(TransportError::InvalidEnvUnicode("APP_ENV"))
    ));
    assert_eq!(
        TargetApprovalMode::from_lookup(|_| Ok("fixed_fixture".to_owned()), None)
            .unwrap_or_else(|e| panic!("{e}")),
        TargetApprovalMode::FixedFixture
    );
    assert!(TargetApprovalMode::from_lookup(|_| Ok("wildcard".to_owned()), None).is_err());
}

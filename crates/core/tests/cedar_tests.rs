use std::str::FromStr;

use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request};
use serde_json::json;
use uuid::Uuid;
use vs_core::{
    cedar_policy_sha256, compare_cedar_with_observed, evaluate_tenant_isolation_policy,
    validate_cedar_policy_and_schema, validate_entities_json_against_schema, CedarActorMetadata,
    CedarDecision, CedarEntityInput, CedarError, CedarEvaluationReport, CedarPolicyPackage,
    CedarResourceMetadata, CedarScenarioOutcome, TenantIsolationRule,
    DEFAULT_TENANT_ISOLATION_POLICY, DEFAULT_TENANT_ISOLATION_SCHEMA_JSON,
};

const FIXTURE_CEDAR_POLICY: &str = include_str!("../../../fixtures/cedar/tenant_isolation.cedar");
const FIXTURE_CEDAR_SCHEMA: &str =
    include_str!("../../../fixtures/cedar/tenant_isolation.cedarschema.json");
const WR_001_RULE_JSON: &str = include_str!("../../../rules/WR-001.json");

fn parse_schema(raw: &str) -> serde_json::Value {
    match serde_json::from_str(raw) {
        Ok(val) => val,
        Err(err) => panic!("failed to parse Cedar schema JSON: {err}"),
    }
}

fn default_entities() -> CedarEntityInput {
    CedarEntityInput {
        owner_actor: CedarActorMetadata {
            tenant_id: "tenant_b".to_owned(),
            subject: "sub_tenant_b_001".to_owned(),
            active: true,
        },
        challenger_actor: CedarActorMetadata {
            tenant_id: "tenant_a".to_owned(),
            subject: "sub_tenant_a_001".to_owned(),
            active: true,
        },
        owner_resource: CedarResourceMetadata {
            tenant_id: "tenant_b".to_owned(),
            owner_subject: "sub_tenant_b_001".to_owned(),
            resource_id: "inv_b_001".to_owned(),
        },
        challenger_resource: CedarResourceMetadata {
            tenant_id: "tenant_a".to_owned(),
            owner_subject: "sub_tenant_a_001".to_owned(),
            resource_id: "inv_a_001".to_owned(),
        },
    }
}

fn build_package(
    project_id: Uuid,
    version: i32,
    policy_text: &str,
    schema_json: serde_json::Value,
) -> CedarPolicyPackage {
    let sha256 = cedar_policy_sha256(policy_text, &schema_json);
    CedarPolicyPackage {
        policy_id: Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001),
        project_id,
        policy_key: "tenant_isolation_default".to_owned(),
        version,
        policy_text: policy_text.to_owned(),
        schema_json,
        sha256,
    }
}

#[test]
fn c01_valid_default_policy_and_schema_matches_isolation() {
    let project_id = Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);
    let fixture_schema = parse_schema(FIXTURE_CEDAR_SCHEMA);
    assert_eq!(schema, fixture_schema);
    assert_eq!(
        DEFAULT_TENANT_ISOLATION_POLICY.trim(),
        FIXTURE_CEDAR_POLICY.trim()
    );

    let pkg = build_package(project_id, 1, DEFAULT_TENANT_ISOLATION_POLICY, schema);
    let report = match evaluate_tenant_isolation_policy(
        &pkg,
        project_id,
        Some(1),
        Some(&pkg.sha256),
        &default_entities(),
    ) {
        Ok(r) => r,
        Err(err) => panic!("expected valid Cedar evaluation: {err}"),
    };

    assert!(report.schema_valid);
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.scenario.owner_own, CedarDecision::Allow);
    assert_eq!(report.scenario.challenger_own, CedarDecision::Allow);
    assert_eq!(report.scenario.cross_tenant, CedarDecision::Deny);
    assert!(report.expected_matches_isolation);
    assert_eq!(report.policy_key, "tenant_isolation_default");
    assert_eq!(report.policy_version, 1);
    assert_eq!(report.policy_sha256, pkg.sha256);
}

#[test]
fn c02_default_denial_verified_with_empty_policy_and_inactive_actor() {
    let project_id = Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8889);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);
    let pkg = build_package(project_id, 1, DEFAULT_TENANT_ISOLATION_POLICY, schema);

    let mut inactive_entities = default_entities();
    inactive_entities.owner_actor.active = false;
    inactive_entities.challenger_actor.active = false;

    let report =
        match evaluate_tenant_isolation_policy(&pkg, project_id, None, None, &inactive_entities) {
            Ok(r) => r,
            Err(err) => panic!("evaluation with inactive actors should succeed with Deny: {err}"),
        };

    assert_eq!(report.scenario.owner_own, CedarDecision::Deny);
    assert_eq!(report.scenario.challenger_own, CedarDecision::Deny);
    assert_eq!(report.scenario.cross_tenant, CedarDecision::Deny);
    assert!(!report.expected_matches_isolation);

    // Also verify Cedar Authorizer default-deny on an empty PolicySet directly.
    let empty_policies = PolicySet::new();
    let p_uid = match EntityUid::from_str(r#"VerifyStack::Actor::"sub_tenant_b_001""#) {
        Ok(uid) => uid,
        Err(err) => panic!("valid principal UID failed: {err}"),
    };
    let a_uid = match EntityUid::from_str(r#"VerifyStack::Action::"read""#) {
        Ok(uid) => uid,
        Err(err) => panic!("valid action UID failed: {err}"),
    };
    let r_uid = match EntityUid::from_str(r#"VerifyStack::Resource::"inv_b_001""#) {
        Ok(uid) => uid,
        Err(err) => panic!("valid resource UID failed: {err}"),
    };
    let req = match Request::new(p_uid, a_uid, r_uid, Context::empty(), None) {
        Ok(req) => req,
        Err(err) => panic!("request construction failed: {err}"),
    };
    let resp = Authorizer::new().is_authorized(&req, &empty_policies, &Entities::empty());
    assert_eq!(resp.decision(), Decision::Deny);
}

#[test]
fn c03_invalid_policy_syntax_rejected_fail_closed() {
    let project_id = Uuid::from_u128(0x2222);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);

    assert!(matches!(
        validate_cedar_policy_and_schema("permit(principal == );", &schema),
        Err(CedarError::InvalidPolicy(_))
    ));
    assert!(matches!(
        validate_cedar_policy_and_schema("   \n\t ", &schema),
        Err(CedarError::InvalidPolicy(_))
    ));

    let bad_pkg = build_package(project_id, 1, "not valid cedar syntax {{", schema);
    assert!(matches!(
        evaluate_tenant_isolation_policy(&bad_pkg, project_id, None, None, &default_entities()),
        Err(CedarError::InvalidPolicy(_))
    ));
}

#[test]
fn c04_invalid_cedar_schema_json_rejected_fail_closed() {
    let project_id = Uuid::from_u128(0x3333);
    let bad_schema = json!({
        "VerifyStack": {
            "entityTypes": {
                "Actor": {
                    "shape": {
                        "type": "NotARealCedarType"
                    }
                }
            }
        }
    });

    assert!(matches!(
        validate_cedar_policy_and_schema(DEFAULT_TENANT_ISOLATION_POLICY, &bad_schema),
        Err(CedarError::InvalidSchema(_))
    ));

    let bad_pkg = build_package(
        project_id,
        1,
        DEFAULT_TENANT_ISOLATION_POLICY,
        json!("invalid-schema"),
    );
    assert!(matches!(
        evaluate_tenant_isolation_policy(&bad_pkg, project_id, None, None, &default_entities()),
        Err(CedarError::InvalidSchema(_))
    ));
}

#[test]
fn c05_policy_failing_schema_validation_rejected_fail_closed() {
    let project_id = Uuid::from_u128(0x4444);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);

    let unknown_attr_policy = r#"
permit(
    principal is VerifyStack::Actor,
    action == VerifyStack::Action::"read",
    resource is VerifyStack::Resource
)
when {
    principal.non_existent_attribute == "x"
};
"#;
    assert!(matches!(
        validate_cedar_policy_and_schema(unknown_attr_policy, &schema),
        Err(CedarError::PolicySchemaValidation(_))
    ));

    let wrong_type_policy = r#"
permit(
    principal is VerifyStack::Actor,
    action == VerifyStack::Action::"read",
    resource is VerifyStack::Resource
)
when {
    principal.active == "true"
};
"#;
    let bad_pkg = build_package(project_id, 1, wrong_type_policy, schema);
    assert!(matches!(
        evaluate_tenant_isolation_policy(&bad_pkg, project_id, None, None, &default_entities()),
        Err(CedarError::PolicySchemaValidation(_))
    ));
}

#[test]
fn c06_missing_or_empty_entity_attributes_rejected_fail_closed() {
    let project_id = Uuid::from_u128(0x5555);
    let schema_val = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);
    let pkg = build_package(
        project_id,
        1,
        DEFAULT_TENANT_ISOLATION_POLICY,
        schema_val.clone(),
    );

    let mut missing_tenant = default_entities();
    missing_tenant.owner_actor.tenant_id = "   ".to_owned();
    assert!(matches!(
        evaluate_tenant_isolation_policy(&pkg, project_id, None, None, &missing_tenant),
        Err(CedarError::InvalidEntity(_))
    ));

    let mut duplicate_subject = default_entities();
    duplicate_subject.challenger_actor.subject = duplicate_subject.owner_actor.subject.clone();
    assert!(matches!(
        evaluate_tenant_isolation_policy(&pkg, project_id, None, None, &duplicate_subject),
        Err(CedarError::InvalidEntity(_))
    ));

    // Also test schema-level rejection when an entity JSON omits required attribute `active`.
    let (_, compiled_schema) =
        match validate_cedar_policy_and_schema(DEFAULT_TENANT_ISOLATION_POLICY, &schema_val) {
            Ok(parsed) => parsed,
            Err(err) => panic!("default policy & schema should validate: {err}"),
        };
    let incomplete_entities_json = json!([
        {
            "uid": { "type": "VerifyStack::Actor", "id": "sub_tenant_b_001" },
            "attrs": {
                "tenant_id": "tenant_b",
                "subject": "sub_tenant_b_001"
            },
            "parents": []
        }
    ]);
    assert!(matches!(
        validate_entities_json_against_schema(&incomplete_entities_json, &compiled_schema),
        Err(CedarError::InvalidEntity(_))
    ));
}

#[test]
fn c07_authorizer_evaluation_diagnostic_or_error_rejected_fail_closed() {
    let project_id = Uuid::from_u128(0x6666);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);

    // Valid against strict Cedar schema, but `9223372036854775807 + 1` triggers an integer
    // overflow AuthorizationError diagnostic during Authorizer::is_authorized.
    let overflowing_policy = r#"
permit(
    principal is VerifyStack::Actor,
    action == VerifyStack::Action::"read",
    resource is VerifyStack::Resource
)
when {
    principal.active == true &&
    principal.tenant_id == resource.tenant_id &&
    (9223372036854775807 + 1) == 0
};
"#;

    let pkg = build_package(project_id, 1, overflowing_policy, schema);
    let result =
        evaluate_tenant_isolation_policy(&pkg, project_id, None, None, &default_entities());
    assert!(
        matches!(result, Err(CedarError::EvaluationDiagnostic(_))),
        "expected EvaluationDiagnostic error, got {result:?}"
    );
}

#[test]
fn c08_cross_project_policy_rejected() {
    let project_a = Uuid::from_u128(0xAAAA);
    let project_b = Uuid::from_u128(0xBBBB);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);
    let pkg_from_a = build_package(project_a, 1, DEFAULT_TENANT_ISOLATION_POLICY, schema);

    let result =
        evaluate_tenant_isolation_policy(&pkg_from_a, project_b, None, None, &default_entities());
    assert_eq!(result, Err(CedarError::CrossProjectPolicy));
}

#[test]
fn c09_policy_version_and_sha256_mismatch_rejected() {
    let project_id = Uuid::from_u128(0x7777);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);
    let pkg = build_package(project_id, 2, DEFAULT_TENANT_ISOLATION_POLICY, schema);

    // Version mismatch
    let res_ver = evaluate_tenant_isolation_policy(
        &pkg,
        project_id,
        Some(1),
        Some(&pkg.sha256),
        &default_entities(),
    );
    assert_eq!(res_ver, Err(CedarError::PolicyVersionMismatch));

    // SHA-256 mismatch
    let wrong_sha = "f".repeat(64);
    let res_sha = evaluate_tenant_isolation_policy(
        &pkg,
        project_id,
        Some(2),
        Some(&wrong_sha),
        &default_entities(),
    );
    assert_eq!(res_sha, Err(CedarError::PolicyVersionMismatch));

    // Malformed SHA-256 in package
    let mut bad_sha_pkg = pkg;
    bad_sha_pkg.sha256 = "not-a-valid-sha256".to_owned();
    let res_bad_sha =
        evaluate_tenant_isolation_policy(&bad_sha_pkg, project_id, None, None, &default_entities());
    assert_eq!(res_bad_sha, Err(CedarError::PolicyVersionMismatch));
}

#[test]
fn c10_overly_permissive_policy_fails_isolation_check() {
    let project_id = Uuid::from_u128(0x8888);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);
    let permissive_policy = r#"
permit(
    principal is VerifyStack::Actor,
    action == VerifyStack::Action::"read",
    resource is VerifyStack::Resource
);
"#;
    let pkg = build_package(project_id, 1, permissive_policy, schema);
    let report = match evaluate_tenant_isolation_policy(
        &pkg,
        project_id,
        Some(1),
        Some(&pkg.sha256),
        &default_entities(),
    ) {
        Ok(r) => r,
        Err(err) => panic!("syntactically valid permissive policy should evaluate: {err}"),
    };

    assert_eq!(report.scenario.owner_own, CedarDecision::Allow);
    assert_eq!(report.scenario.challenger_own, CedarDecision::Allow);
    assert_eq!(report.scenario.cross_tenant, CedarDecision::Allow);
    assert!(!report.expected_matches_isolation);
    assert!(!compare_cedar_with_observed(&report, 200, 200, 403, false));
}

#[test]
fn c11_compare_cedar_with_observed_detects_runtime_drift_and_secure_pass() {
    let project_id = Uuid::from_u128(0x9999);
    let schema = parse_schema(DEFAULT_TENANT_ISOLATION_SCHEMA_JSON);
    let pkg = build_package(project_id, 1, DEFAULT_TENANT_ISOLATION_POLICY, schema);
    let report = match evaluate_tenant_isolation_policy(
        &pkg,
        project_id,
        Some(1),
        Some(&pkg.sha256),
        &default_entities(),
    ) {
        Ok(r) => r,
        Err(err) => panic!("default evaluation failed: {err}"),
    };

    // Secure target matches Cedar isolation (403 or 404 denial, no leaked canary).
    assert!(compare_cedar_with_observed(&report, 200, 200, 403, false));
    assert!(compare_cedar_with_observed(&report, 200, 200, 404, false));

    // Vulnerable BOLA target (200 or marker leaked) fails comparison.
    assert!(!compare_cedar_with_observed(&report, 200, 200, 200, true));
    assert!(!compare_cedar_with_observed(&report, 200, 200, 200, false));
    assert!(!compare_cedar_with_observed(&report, 200, 200, 403, true));

    // Positive control failures also fail comparison.
    assert!(!compare_cedar_with_observed(&report, 403, 200, 403, false));
    assert!(!compare_cedar_with_observed(&report, 200, 500, 403, false));

    // Synthetic report with non-empty diagnostics or invalid schema fails closed.
    let tainted_report = CedarEvaluationReport {
        policy_key: report.policy_key.clone(),
        policy_version: report.policy_version,
        policy_sha256: report.policy_sha256.clone(),
        schema_valid: true,
        scenario: CedarScenarioOutcome {
            owner_own: CedarDecision::Allow,
            challenger_own: CedarDecision::Allow,
            cross_tenant: CedarDecision::Deny,
        },
        expected_matches_isolation: true,
        diagnostics: vec!["authorizer warning".to_owned()],
    };
    assert!(!compare_cedar_with_observed(
        &tainted_report,
        200,
        200,
        403,
        false
    ));
}

#[test]
fn c12_winter_relief_fixture_and_wr001_rule_with_cedar_isolation() {
    let wr_rule = match TenantIsolationRule::from_json_str(WR_001_RULE_JSON) {
        Ok(rule) => rule,
        Err(err) => panic!("WR-001.json should validate cleanly: {err}"),
    };
    assert_eq!(wr_rule.rule_key.as_str(), "WR-001");
    assert_eq!(
        wr_rule.owner_path.as_str(),
        "/api/winter-relief/allocations/wr_b_001"
    );
    assert_eq!(
        wr_rule.challenger_path.as_str(),
        "/api/winter-relief/allocations/wr_a_001"
    );
    assert_eq!(wr_rule.cross_path(), &wr_rule.owner_path);
    assert_eq!(
        wr_rule.protected_markers[0].as_str(),
        "synthetic-wr-b-canary-001"
    );

    let project_id = Uuid::from_u128(0xABCD_1234);
    let schema = parse_schema(FIXTURE_CEDAR_SCHEMA);
    let pkg = build_package(project_id, 1, FIXTURE_CEDAR_POLICY, schema);

    let wr_entities = CedarEntityInput {
        owner_actor: CedarActorMetadata {
            tenant_id: "tenant_b".to_owned(),
            subject: "sub_tenant_b_001".to_owned(),
            active: true,
        },
        challenger_actor: CedarActorMetadata {
            tenant_id: "tenant_a".to_owned(),
            subject: "sub_tenant_a_001".to_owned(),
            active: true,
        },
        owner_resource: CedarResourceMetadata {
            tenant_id: "tenant_b".to_owned(),
            owner_subject: "sub_tenant_b_001".to_owned(),
            resource_id: "wr_b_001".to_owned(),
        },
        challenger_resource: CedarResourceMetadata {
            tenant_id: "tenant_a".to_owned(),
            owner_subject: "sub_tenant_a_001".to_owned(),
            resource_id: "wr_a_001".to_owned(),
        },
    };

    let report = match evaluate_tenant_isolation_policy(
        &pkg,
        project_id,
        Some(1),
        Some(&pkg.sha256),
        &wr_entities,
    ) {
        Ok(r) => r,
        Err(err) => panic!("Winter Relief Cedar evaluation failed: {err}"),
    };

    assert!(report.expected_matches_isolation);
    assert!(compare_cedar_with_observed(&report, 200, 200, 403, false));
    assert!(!compare_cedar_with_observed(&report, 200, 200, 200, true));
}

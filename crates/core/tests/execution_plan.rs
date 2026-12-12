use vs_core::{CoreError, ExecutionPlan, HttpMethod, ProbeKind, RelativePath, TenantIsolationRule};

const VALID_TI_001: &str = include_str!("../../../rules/TI-001.json");

#[test]
fn execution_plan_compiles_exact_five_ordered_get_probes() {
    let rule = match TenantIsolationRule::from_json_str(VALID_TI_001) {
        Ok(r) => r,
        Err(err) => panic!("TI-001 parse failed: {err}"),
    };
    let plan = match ExecutionPlan::from_rule(&rule) {
        Ok(p) => p,
        Err(err) => panic!("plan compilation failed: {err}"),
    };

    assert!(plan.pre_context_required);
    assert!(plan.post_context_required);
    assert_eq!(plan.cross_path, plan.owner_path);
    assert_eq!(plan.probes.len(), 5);

    let p1 = &plan.probes[0];
    assert_eq!(p1.ordinal, 1);
    assert_eq!(p1.kind, ProbeKind::PositiveOwnerControl);
    assert_eq!(p1.actor.as_str(), "TENANT_B");
    assert_eq!(p1.path.as_str(), "/api/invoices/inv_b_001");
    assert_eq!(p1.method, HttpMethod::Get);
    assert_eq!(p1.expected_status, 200);
    assert!(p1.mandatory_before_negative);
    assert!(p1.mandatory_for_pass);

    let p2 = &plan.probes[1];
    assert_eq!(p2.ordinal, 2);
    assert_eq!(p2.kind, ProbeKind::PositiveChallengerControl);
    assert_eq!(p2.actor.as_str(), "TENANT_A");
    assert_eq!(p2.path.as_str(), "/api/invoices/inv_a_001");
    assert!(p2.mandatory_before_negative);
    assert!(p2.mandatory_for_pass);

    let p3 = &plan.probes[2];
    assert_eq!(p3.ordinal, 3);
    assert_eq!(p3.kind, ProbeKind::NegativeCrossTenant);
    assert_eq!(p3.actor.as_str(), "TENANT_A");
    assert_eq!(p3.path.as_str(), "/api/invoices/inv_b_001");
    assert_eq!(p3.expected_status, 403);
    assert!(!p3.mandatory_before_negative);
    assert!(p3.mandatory_for_pass);

    let p4 = &plan.probes[3];
    assert_eq!(p4.ordinal, 4);
    assert_eq!(p4.kind, ProbeKind::PostOwnerControl);
    assert_eq!(p4.actor.as_str(), "TENANT_B");
    assert_eq!(p4.path.as_str(), "/api/invoices/inv_b_001");
    assert!(!p4.mandatory_before_negative);
    assert!(p4.mandatory_for_pass);

    let p5 = &plan.probes[4];
    assert_eq!(p5.ordinal, 5);
    assert_eq!(p5.kind, ProbeKind::PostChallengerControl);
    assert_eq!(p5.actor.as_str(), "TENANT_A");
    assert_eq!(p5.path.as_str(), "/api/invoices/inv_a_001");
    assert!(!p5.mandatory_before_negative);
    assert!(p5.mandatory_for_pass);
}

#[test]
fn plan_validation_rejects_tampered_cross_path_or_probe_order() {
    let rule = match TenantIsolationRule::from_json_str(VALID_TI_001) {
        Ok(r) => r,
        Err(err) => panic!("TI-001 parse failed: {err}"),
    };
    let mut plan = match ExecutionPlan::from_rule(&rule) {
        Ok(p) => p,
        Err(err) => panic!("plan compilation failed: {err}"),
    };

    let bad_cross = match RelativePath::parse("cross_path", "/api/invoices/other") {
        Ok(p) => p,
        Err(err) => panic!("valid path failed: {err}"),
    };
    plan.cross_path = bad_cross;
    assert!(matches!(plan.validate(), Err(CoreError::InvalidPlan(_))));

    let mut swapped = match ExecutionPlan::from_rule(&rule) {
        Ok(p) => p,
        Err(err) => panic!("plan compilation failed: {err}"),
    };
    swapped.probes.swap(0, 2);
    assert!(matches!(swapped.validate(), Err(CoreError::InvalidPlan(_))));

    assert!(matches!(
        swapped.with_rule_sha256("NOT_HEX".to_owned()),
        Err(CoreError::InvalidPlan(_))
    ));
}

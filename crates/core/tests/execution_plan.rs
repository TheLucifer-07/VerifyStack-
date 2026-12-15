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

#[test]
fn probe_kind_helpers_and_404_plan_match_sde_contract() {
    assert_eq!(ProbeKind::PositiveOwnerControl.expected_ordinal(), 1);
    assert_eq!(ProbeKind::PositiveChallengerControl.expected_ordinal(), 2);
    assert_eq!(ProbeKind::NegativeCrossTenant.expected_ordinal(), 3);
    assert_eq!(ProbeKind::PostOwnerControl.expected_ordinal(), 4);
    assert_eq!(ProbeKind::PostChallengerControl.expected_ordinal(), 5);

    assert!(ProbeKind::PositiveOwnerControl.is_positive_control());
    assert!(ProbeKind::PositiveChallengerControl.is_positive_control());
    assert!(!ProbeKind::NegativeCrossTenant.is_positive_control());
    assert!(ProbeKind::PostOwnerControl.is_positive_control());
    assert!(ProbeKind::PostChallengerControl.is_positive_control());

    let rule_404_json = include_str!("../../../fixtures/rules/valid_404_denial.json");
    let rule_404 = match TenantIsolationRule::from_json_str(rule_404_json) {
        Ok(r) => r,
        Err(err) => panic!("404 rule parse failed: {err}"),
    };
    let plan_404 = match ExecutionPlan::from_rule(&rule_404) {
        Ok(p) => p,
        Err(err) => panic!("404 plan failed: {err}"),
    };
    assert_eq!(plan_404.probes[2].expected_status, 404);
    assert!(plan_404.validate().is_ok());

    let valid_digest = "a".repeat(64);
    let plan_with_hash = match plan_404.clone().with_rule_sha256(valid_digest) {
        Ok(p) => p,
        Err(err) => panic!("valid digest should attach: {err}"),
    };
    assert!(plan_with_hash.validate().is_ok());
    assert!(matches!(
        plan_404.clone().with_rule_sha256("a".repeat(63)),
        Err(CoreError::InvalidPlan(_))
    ));
    assert!(matches!(
        plan_404.clone().with_rule_sha256("A".repeat(64)),
        Err(CoreError::InvalidPlan(_))
    ));
}

#[test]
fn plan_validation_rejects_every_field_tampering_variant() {
    let rule = match TenantIsolationRule::from_json_str(VALID_TI_001) {
        Ok(r) => r,
        Err(err) => panic!("TI-001 parse failed: {err}"),
    };
    let base = match ExecutionPlan::from_rule(&rule) {
        Ok(p) => p,
        Err(err) => panic!("plan compilation failed: {err}"),
    };

    let mut bad_sha = base.clone();
    bad_sha.rule_sha256 = Some("bad".to_owned());
    assert!(matches!(bad_sha.validate(), Err(CoreError::InvalidPlan(_))));

    let mut upper_sha = base.clone();
    upper_sha.rule_sha256 = Some("A".repeat(64));
    assert!(matches!(
        upper_sha.validate(),
        Err(CoreError::InvalidPlan(_))
    ));

    let mut same_actor = base.clone();
    same_actor.challenger_actor = same_actor.owner_actor.clone();
    assert!(matches!(
        same_actor.validate(),
        Err(CoreError::IdenticalActors)
    ));

    let mut same_path = base.clone();
    same_path.challenger_path = same_path.owner_path.clone();
    assert!(matches!(
        same_path.validate(),
        Err(CoreError::IdenticalPaths)
    ));

    let mut no_pre = base.clone();
    no_pre.pre_context_required = false;
    assert!(matches!(no_pre.validate(), Err(CoreError::InvalidPlan(_))));

    let mut no_post = base.clone();
    no_post.post_context_required = false;
    assert!(matches!(no_post.validate(), Err(CoreError::InvalidPlan(_))));

    let mut empty_markers = base.clone();
    empty_markers.protected_markers.clear();
    assert!(matches!(
        empty_markers.validate(),
        Err(CoreError::InvalidProtectedMarkers(_))
    ));

    let mut bad_ctrl = base.clone();
    bad_ctrl.owner_control.status = 500;
    assert!(matches!(
        bad_ctrl.validate(),
        Err(CoreError::InvalidPositiveControl { .. })
    ));

    let mut bad_denial = base.clone();
    bad_denial.denial.code_value = "   ".to_owned();
    assert!(matches!(
        bad_denial.validate(),
        Err(CoreError::InvalidDenialContract { .. })
    ));

    let mut not_mandatory = base.clone();
    not_mandatory.probes[0].mandatory_for_pass = false;
    assert!(matches!(
        not_mandatory.validate(),
        Err(CoreError::InvalidPlan(_))
    ));

    let mut bad_ord = base.clone();
    bad_ord.probes[0].ordinal = 2;
    assert!(matches!(bad_ord.validate(), Err(CoreError::InvalidPlan(_))));

    let mut bad_kind = base.clone();
    bad_kind.probes[0].kind = ProbeKind::PostOwnerControl;
    assert!(matches!(
        bad_kind.validate(),
        Err(CoreError::InvalidPlan(_))
    ));

    let mut wrong_actor = base.clone();
    wrong_actor.probes[0].actor = wrong_actor.challenger_actor.clone();
    assert!(matches!(
        wrong_actor.validate(),
        Err(CoreError::InvalidPlan(_))
    ));

    let mut wrong_path = base.clone();
    wrong_path.probes[0].path = wrong_path.challenger_path.clone();
    assert!(matches!(
        wrong_path.validate(),
        Err(CoreError::InvalidPlan(_))
    ));

    let mut wrong_status = base.clone();
    wrong_status.probes[2].expected_status = 404;
    assert!(matches!(
        wrong_status.validate(),
        Err(CoreError::InvalidPlan(_))
    ));

    let mut wrong_pre_req = base;
    wrong_pre_req.probes[0].mandatory_before_negative = false;
    assert!(matches!(
        wrong_pre_req.validate(),
        Err(CoreError::InvalidPlan(_))
    ));
}

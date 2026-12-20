use serde_json::{json, Value};
use uuid::Uuid;
use vs_core::{ReasonCode, VerificationOutcome};
use vs_evidence::{
    evaluate_release_gate, sha256_hex, CedarEvidenceBinding, DeploymentEvidenceMeta,
    EvidenceContextSummary, EvidenceEnvelope, EvidenceManifestV2, EvidenceObservationEntry,
    MandatoryRuleExpectation, ManifestError, ProvenanceKind, RegistryRuleState, ReleaseDecision,
    ReleasePolicyInput, RuleRunEvidenceRecord, CANONICAL_ALGORITHM_RFC8785_JCS,
    DIGEST_ALGORITHM_SHA256, MAX_SAFE_CANONICAL_INT, SIGNING_STATUS_SIGNED,
    SIGNING_STATUS_UNSIGNED,
};

fn deterministic_uuid(tag: u128) -> Uuid {
    Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0000 | tag)
}

fn hex64(seed: &str) -> String {
    sha256_hex(seed.as_bytes())
}

fn sample_observations_pass() -> Vec<EvidenceObservationEntry> {
    vec![
        EvidenceObservationEntry {
            ordinal: 1,
            status: 200,
            control_ok: Some(true),
            denial_match: None,
            protected_marker_seen: None,
            complete: true,
            latency_ms: 12,
            failure_kind: None,
        },
        EvidenceObservationEntry {
            ordinal: 2,
            status: 200,
            control_ok: Some(true),
            denial_match: None,
            protected_marker_seen: None,
            complete: true,
            latency_ms: 14,
            failure_kind: None,
        },
        EvidenceObservationEntry {
            ordinal: 3,
            status: 403,
            control_ok: None,
            denial_match: Some(true),
            protected_marker_seen: Some(false),
            complete: true,
            latency_ms: 15,
            failure_kind: None,
        },
        EvidenceObservationEntry {
            ordinal: 4,
            status: 200,
            control_ok: Some(true),
            denial_match: None,
            protected_marker_seen: None,
            complete: true,
            latency_ms: 11,
            failure_kind: None,
        },
        EvidenceObservationEntry {
            ordinal: 5,
            status: 200,
            control_ok: Some(true),
            denial_match: None,
            protected_marker_seen: None,
            complete: true,
            latency_ms: 10,
            failure_kind: None,
        },
    ]
}

fn sample_cedar_binding(policy_id: Uuid) -> CedarEvidenceBinding {
    CedarEvidenceBinding {
        policy_id: Some(policy_id),
        policy_key: "ti.tenant_isolation".to_owned(),
        policy_version: 1,
        policy_sha256: hex64("cedar-policy-v1"),
        owner_decision: "Allow".to_owned(),
        challenger_own_decision: "Allow".to_owned(),
        cross_tenant_decision: "Deny".to_owned(),
        diagnostics_clean: true,
    }
}

fn sample_passing_manifest(
    project_id: Uuid,
    deployment_id: Uuid,
    target_version_id: Uuid,
    rule_version_id: Uuid,
    run_id: Uuid,
    cedar: Option<CedarEvidenceBinding>,
    completed_at: &str,
) -> EvidenceManifestV2 {
    EvidenceManifestV2 {
        schema_version: 2,
        run_id,
        project_id,
        rule_version_id,
        rule_sha256: hex64("rule-ti-001"),
        plan_sha256: hex64("plan-ti-001"),
        target_version_id,
        actor_versions: [deterministic_uuid(101), deterministic_uuid(102)],
        deployment: DeploymentEvidenceMeta {
            deployment_id: Some(deployment_id),
            artifact_digest: hex64("artifact-v1"),
            revision: "demo-v2".to_owned(),
            provenance: ProvenanceKind::Verified,
        },
        fixture_revision: "fixture-v2".to_owned(),
        runner_image_digest: format!("sha256:{}", hex64("runner-image-v2")),
        cedar,
        context: EvidenceContextSummary {
            pre_valid: true,
            post_valid: true,
            distinct_tenants: true,
            revision_stable: true,
        },
        observations: sample_observations_pass(),
        outcome: VerificationOutcome::Pass,
        reason: ReasonCode::ExpectedDenialObserved,
        observed_violation: false,
        scope: "Specified actors, fixtures, rule and deployment only".to_owned(),
        started_at: "2026-12-20T12:00:00Z".to_owned(),
        completed_at: completed_at.to_owned(),
    }
}

fn seal_ok(manifest: EvidenceManifestV2) -> EvidenceEnvelope {
    EvidenceEnvelope::seal(manifest)
        .unwrap_or_else(|err| panic!("expected valid manifest to seal: {err}"))
}

fn sample_release_policy_input() -> (ReleasePolicyInput, Uuid, Uuid) {
    let project_id = deterministic_uuid(1);
    let deployment_id = deterministic_uuid(2);
    let target_version_id = deterministic_uuid(3);
    let rule_version_id = deterministic_uuid(4);
    let run_id = deterministic_uuid(5);
    let cedar_id = deterministic_uuid(6);

    let manifest = sample_passing_manifest(
        project_id,
        deployment_id,
        target_version_id,
        rule_version_id,
        run_id,
        Some(sample_cedar_binding(cedar_id)),
        "2026-12-20T12:05:00Z",
    );
    let envelope = seal_ok(manifest);

    let input = ReleasePolicyInput {
        project_id,
        deployment_id,
        target_version_id,
        artifact_digest: hex64("artifact-v1"),
        deployment_provenance: ProvenanceKind::Verified,
        deployment_is_synthetic: false,
        target_approved: true,
        require_signature: false,
        freshness_window_secs: 900,
        evaluated_at: "2026-12-20T12:10:00Z".to_owned(),
        mandatory_rules: vec![MandatoryRuleExpectation {
            rule_version_id,
            rule_key: "TI-001".to_owned(),
            rule_sha256: hex64("rule-ti-001"),
            rule_approved: true,
            expected_cedar_policy_id: Some(cedar_id),
            expected_cedar_policy_sha256: Some(hex64("cedar-policy-v1")),
        }],
        records: vec![RuleRunEvidenceRecord {
            run_id,
            rule_version_id,
            state: RegistryRuleState::Pass,
            is_synthetic: false,
            completed_at: Some("2026-12-20T12:05:00Z".to_owned()),
            signature_present: false,
            signature_verified: false,
            envelope: Some(envelope),
        }],
    };

    (input, rule_version_id, cedar_id)
}

#[test]
fn group_d_provenance_enum_wire_serialization() {
    assert_eq!(
        serde_json::to_string(&ProvenanceKind::Verified).unwrap_or_else(|e| panic!("{e}")),
        r#""verified""#
    );
    assert_eq!(
        serde_json::to_string(&ProvenanceKind::LocalUntrusted).unwrap_or_else(|e| panic!("{e}")),
        r#""local_untrusted""#
    );
    assert_eq!(
        serde_json::to_string(&ProvenanceKind::CallerDeclared).unwrap_or_else(|e| panic!("{e}")),
        r#""caller_declared""#
    );
}

#[test]
fn group_d_canonical_seal_verify_and_order_invariance_t24() {
    let manifest = sample_passing_manifest(
        deterministic_uuid(1),
        deterministic_uuid(2),
        deterministic_uuid(3),
        deterministic_uuid(4),
        deterministic_uuid(5),
        Some(sample_cedar_binding(deterministic_uuid(6))),
        "2026-12-20T12:05:00Z",
    );

    let (canon_1, hash_1) = manifest
        .canonical_json_and_hash()
        .unwrap_or_else(|e| panic!("canonicalize failed: {e}"));
    let envelope = seal_ok(manifest.clone());
    assert_eq!(
        envelope.canonical_algorithm,
        CANONICAL_ALGORITHM_RFC8785_JCS
    );
    assert_eq!(envelope.digest_algorithm, DIGEST_ALGORITHM_SHA256);
    assert_eq!(envelope.signing_status, SIGNING_STATUS_UNSIGNED);
    assert_eq!(envelope.evidence_hash, hash_1);
    assert!(envelope.verify().is_ok());

    // Round-trip through JSON with reversed top-level field order and whitespace.
    let val: Value = serde_json::to_value(&envelope).unwrap_or_else(|e| panic!("{e}"));
    let obj = match val {
        Value::Object(map) => map,
        _ => panic!("expected object"),
    };
    let mut reversed = serde_json::Map::new();
    for (k, v) in obj.into_iter().rev() {
        reversed.insert(k, v);
    }
    let pretty_bytes =
        serde_json::to_vec_pretty(&Value::Object(reversed)).unwrap_or_else(|e| panic!("{e}"));
    let parsed_env = EvidenceEnvelope::from_json_bytes(&pretty_bytes)
        .unwrap_or_else(|e| panic!("envelope parse failed: {e}"));
    let (canon_2, hash_2) = parsed_env
        .manifest
        .canonical_json_and_hash()
        .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(canon_1, canon_2);
    assert_eq!(hash_1, hash_2);
    assert_eq!(parsed_env.evidence_hash, hash_1);
}

#[test]
fn group_d_tampered_manifest_and_envelope_rejected_t43() {
    let manifest = sample_passing_manifest(
        deterministic_uuid(1),
        deterministic_uuid(2),
        deterministic_uuid(3),
        deterministic_uuid(4),
        deterministic_uuid(5),
        None,
        "2026-12-20T12:05:00Z",
    );
    let mut tampered = seal_ok(manifest);
    tampered.manifest.scope = "Tampered scope claim".to_owned();
    assert!(matches!(
        tampered.verify(),
        Err(ManifestError::HashMismatch { .. })
    ));

    let tampered_bytes = serde_json::to_vec(&tampered).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        EvidenceEnvelope::from_json_bytes(&tampered_bytes),
        Err(ManifestError::HashMismatch { .. })
    ));

    // Tampered algorithm or signing_status must also be rejected.
    let mut bad_algo = seal_ok(sample_passing_manifest(
        deterministic_uuid(1),
        deterministic_uuid(2),
        deterministic_uuid(3),
        deterministic_uuid(4),
        deterministic_uuid(5),
        None,
        "2026-12-20T12:05:00Z",
    ));
    bad_algo.canonical_algorithm = "CUSTOM".to_owned();
    assert!(matches!(
        bad_algo.verify(),
        Err(ManifestError::UnsupportedEnvelopeAlgorithm {
            field: "canonical_algorithm",
            ..
        })
    ));

    bad_algo.canonical_algorithm = CANONICAL_ALGORITHM_RFC8785_JCS.to_owned();
    bad_algo.digest_algorithm = "SHA-512".to_owned();
    assert!(matches!(
        bad_algo.verify(),
        Err(ManifestError::UnsupportedEnvelopeAlgorithm {
            field: "digest_algorithm",
            ..
        })
    ));

    bad_algo.digest_algorithm = DIGEST_ALGORITHM_SHA256.to_owned();
    bad_algo.signing_status = "forged".to_owned();
    assert!(matches!(
        bad_algo.verify(),
        Err(ManifestError::InvalidSigningStatus(_))
    ));
}

#[test]
fn group_d_strict_json_schema_hashes_and_timestamps_rejected() {
    let manifest = sample_passing_manifest(
        deterministic_uuid(1),
        deterministic_uuid(2),
        deterministic_uuid(3),
        deterministic_uuid(4),
        deterministic_uuid(5),
        None,
        "2026-12-20T12:05:00Z",
    );
    let base_val = serde_json::to_value(&manifest).unwrap_or_else(|e| panic!("{e}"));

    // 1. Missing required field
    let mut missing = base_val.clone();
    if let Value::Object(ref mut map) = missing {
        map.remove("scope");
    }
    let missing_bytes = serde_json::to_vec(&missing).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        EvidenceManifestV2::from_json_bytes(&missing_bytes),
        Err(ManifestError::Deserialization(_))
    ));

    // 2. Unknown field
    let mut unknown = base_val.clone();
    if let Value::Object(ref mut map) = unknown {
        map.insert("extra_untrusted".to_owned(), json!("nope"));
    }
    let unknown_bytes = serde_json::to_vec(&unknown).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        EvidenceManifestV2::from_json_bytes(&unknown_bytes),
        Err(ManifestError::Deserialization(_))
    ));

    // 3. Duplicate key (escaped duplicate key must also be rejected)
    let valid_str = serde_json::to_string(&manifest).unwrap_or_else(|e| panic!("{e}"));
    let dup_json = valid_str.replacen(r#""scope":"#, r#""\u0073cope":"dup","scope":"#, 1);
    assert!(matches!(
        EvidenceManifestV2::from_json_bytes(dup_json.as_bytes()),
        Err(ManifestError::Core(_))
    ));

    // 4. Unsupported schema_version
    let mut bad_ver = manifest.clone();
    bad_ver.schema_version = 1;
    assert!(matches!(
        bad_ver.validate(),
        Err(ManifestError::UnsupportedSchemaVersion(1))
    ));

    // 5. Invalid 64-hex hashes
    let mut bad_rule_hash = manifest.clone();
    bad_rule_hash.rule_sha256 = "not-a-64-hex-hash".to_owned();
    assert!(matches!(
        bad_rule_hash.validate(),
        Err(ManifestError::InvalidSha256 {
            field: "rule_sha256"
        })
    ));

    let mut uppercase_plan_hash = manifest.clone();
    uppercase_plan_hash.plan_sha256 = manifest.plan_sha256.to_ascii_uppercase();
    assert!(matches!(
        uppercase_plan_hash.validate(),
        Err(ManifestError::InvalidSha256 {
            field: "plan_sha256"
        })
    ));

    let mut bad_artifact = manifest.clone();
    bad_artifact.deployment.artifact_digest = "sha256:short".to_owned();
    assert!(matches!(
        bad_artifact.validate(),
        Err(ManifestError::InvalidDigest {
            field: "deployment.artifact_digest"
        })
    ));

    // 6. Invalid RFC 3339 timestamps & completed_at < started_at
    let mut bad_ts = manifest.clone();
    bad_ts.started_at = "2026-12-20 12:00:00".to_owned();
    assert!(matches!(
        bad_ts.validate(),
        Err(ManifestError::InvalidTimestamp {
            field: "started_at",
            ..
        })
    ));

    let mut bad_completed = manifest.clone();
    bad_completed.completed_at = "not-a-timestamp".to_owned();
    assert!(matches!(
        bad_completed.validate(),
        Err(ManifestError::InvalidTimestamp {
            field: "completed_at",
            ..
        })
    ));

    let mut inverted_ts = manifest.clone();
    inverted_ts.started_at = "2026-12-20T12:10:00Z".to_owned();
    inverted_ts.completed_at = "2026-12-20T12:05:00Z".to_owned();
    assert!(matches!(
        inverted_ts.validate(),
        Err(ManifestError::CompletedBeforeStarted)
    ));

    // 7. Unsafe integer (> 2^53 - 1) in latency_ms rejected
    let mut unsafe_latency = manifest.clone();
    unsafe_latency.observations[0].latency_ms = (MAX_SAFE_CANONICAL_INT as u64) + 1;
    assert!(unsafe_latency.validate().is_err());

    // 8. PASS manifest invariant violations rejected
    let mut pass_with_violation = manifest.clone();
    pass_with_violation.observed_violation = true;
    assert!(matches!(
        pass_with_violation.validate(),
        Err(ManifestError::InvalidField {
            field: "observed_violation",
            ..
        })
    ));

    let mut pass_bad_ctx = manifest;
    pass_bad_ctx.context.post_valid = false;
    assert!(matches!(
        pass_bad_ctx.validate(),
        Err(ManifestError::InvalidField {
            field: "context",
            ..
        })
    ));
}

#[test]
fn group_d_secret_and_canary_patterns_rejected_t31() {
    let patterns = [
        "Authorization: secret-token",
        "Bearer eyJhbGciOiJIUzI1NiJ9",
        "token synthetic-local-owner-001",
        "leak vs_ci_live_secret",
        "leak vs_run_runner_secret",
    ];

    for pattern in patterns {
        let mut manifest = sample_passing_manifest(
            deterministic_uuid(1),
            deterministic_uuid(2),
            deterministic_uuid(3),
            deterministic_uuid(4),
            deterministic_uuid(5),
            None,
            "2026-12-20T12:05:00Z",
        );
        manifest.scope = format!("scope with {pattern}");
        assert!(
            matches!(
                manifest.validate(),
                Err(ManifestError::SecretOrCanaryPattern { .. })
            ),
            "expected pattern `{pattern}` to be rejected"
        );

        let bytes = serde_json::to_vec(&manifest).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            EvidenceManifestV2::from_json_bytes(&bytes),
            Err(ManifestError::SecretOrCanaryPattern { .. })
        ));
    }
}

#[test]
fn group_e_promotable_when_all_mandatory_rules_pass_and_fresh_t34() {
    let (input, _, _) = sample_release_policy_input();
    let report = evaluate_release_gate(&input);

    assert_eq!(report.decision, ReleaseDecision::Promotable);
    assert_eq!(report.mandatory_rule_count, 1);
    assert_eq!(report.passing_rule_count, 1);
    assert!(report.blocking_reasons.is_empty());
    assert_eq!(report.coverage.len(), 1);
    assert_eq!(report.coverage[0].state, RegistryRuleState::Pass);
    assert!(!report.coverage[0].blocks_release);
    assert_eq!(report.coverage[0].age_secs, Some(300));
}

#[test]
fn group_e_empty_mandatory_rules_and_deployment_provenance_block_t37() {
    // Empty mandatory_rules blocks release.
    let (mut empty_rules, _, _) = sample_release_policy_input();
    empty_rules.mandatory_rules.clear();
    let report = evaluate_release_gate(&empty_rules);
    assert_eq!(report.decision, ReleaseDecision::Blocked);
    assert!(!report.blocking_reasons.is_empty());

    // Synthetic deployment blocks release.
    let (mut synth_dep, _, _) = sample_release_policy_input();
    synth_dep.deployment_is_synthetic = true;
    assert_eq!(
        evaluate_release_gate(&synth_dep).decision,
        ReleaseDecision::Blocked
    );

    // Non-Verified provenance (LocalUntrusted and CallerDeclared) blocks release.
    for prov in [
        ProvenanceKind::LocalUntrusted,
        ProvenanceKind::CallerDeclared,
    ] {
        let (mut unverified_dep, _, _) = sample_release_policy_input();
        unverified_dep.deployment_provenance = prov;
        assert_eq!(
            evaluate_release_gate(&unverified_dep).decision,
            ReleaseDecision::Blocked
        );

        let (mut unverified_manifest_dep, _, _) = sample_release_policy_input();
        let mut manifest = unverified_manifest_dep.records[0]
            .envelope
            .as_ref()
            .unwrap_or_else(|| panic!("expected envelope"))
            .manifest
            .clone();
        manifest.deployment.provenance = prov;
        unverified_manifest_dep.records[0].envelope = Some(seal_ok(manifest));
        assert_eq!(
            evaluate_release_gate(&unverified_manifest_dep).decision,
            ReleaseDecision::Blocked
        );
    }
}

#[test]
fn group_e_non_passing_missing_queued_running_synthetic_states_block_t35_t37() {
    // Missing evidence
    let (mut missing, _, _) = sample_release_policy_input();
    missing.records.clear();
    let rep_missing = evaluate_release_gate(&missing);
    assert_eq!(rep_missing.decision, ReleaseDecision::Blocked);
    assert_eq!(rep_missing.coverage[0].state, RegistryRuleState::NotTested);

    // Queued, Running, Fail, Inconclusive, Error, Stale
    for state in [
        RegistryRuleState::NotTested,
        RegistryRuleState::Queued,
        RegistryRuleState::Running,
        RegistryRuleState::Fail,
        RegistryRuleState::Inconclusive,
        RegistryRuleState::Error,
        RegistryRuleState::Stale,
    ] {
        let (mut input, _, _) = sample_release_policy_input();
        input.records[0].state = state;
        if matches!(
            state,
            RegistryRuleState::NotTested | RegistryRuleState::Queued | RegistryRuleState::Running
        ) {
            input.records[0].envelope = None;
            input.records[0].completed_at = None;
        }
        let report = evaluate_release_gate(&input);
        assert_eq!(report.decision, ReleaseDecision::Blocked);
        assert_eq!(report.coverage[0].state, state);
        assert!(report.coverage[0].blocks_release);
    }

    // Synthetic evidence record
    let (mut synth_rec, _, _) = sample_release_policy_input();
    synth_rec.records[0].is_synthetic = true;
    assert_eq!(
        evaluate_release_gate(&synth_rec).decision,
        ReleaseDecision::Blocked
    );
}

#[test]
fn group_e_tampered_envelope_and_binding_mismatches_block_t36_t38_t43() {
    // Tampered envelope
    let (mut tampered, _, _) = sample_release_policy_input();
    if let Some(ref mut env) = tampered.records[0].envelope {
        env.manifest.scope = "altered after sealing".to_owned();
    }
    let rep_tampered = evaluate_release_gate(&tampered);
    assert_eq!(rep_tampered.decision, ReleaseDecision::Blocked);
    assert!(rep_tampered.coverage[0].blocks_release);

    // Project mismatch
    let (mut bad_project, _, _) = sample_release_policy_input();
    bad_project.project_id = deterministic_uuid(999);
    assert_eq!(
        evaluate_release_gate(&bad_project).decision,
        ReleaseDecision::Blocked
    );

    // Deployment ID mismatch (reusing previous deployment PASS, T36)
    let (mut bad_deployment, _, _) = sample_release_policy_input();
    bad_deployment.deployment_id = deterministic_uuid(998);
    assert_eq!(
        evaluate_release_gate(&bad_deployment).decision,
        ReleaseDecision::Blocked
    );

    // Artifact digest mismatch (previous artifact PASS reused, T36)
    let (mut bad_digest, _, _) = sample_release_policy_input();
    bad_digest.artifact_digest = hex64("artifact-v2-new");
    assert_eq!(
        evaluate_release_gate(&bad_digest).decision,
        ReleaseDecision::Blocked
    );

    // Target version mismatch
    let (mut bad_target, _, _) = sample_release_policy_input();
    bad_target.target_version_id = deterministic_uuid(997);
    assert_eq!(
        evaluate_release_gate(&bad_target).decision,
        ReleaseDecision::Blocked
    );

    // Rule SHA-256 mismatch (T38 modified rule)
    let (mut bad_rule_sha, _, _) = sample_release_policy_input();
    bad_rule_sha.mandatory_rules[0].rule_sha256 = hex64("modified-rule-ti-001");
    assert_eq!(
        evaluate_release_gate(&bad_rule_sha).decision,
        ReleaseDecision::Blocked
    );

    // Cedar policy SHA-256 mismatch
    let (mut bad_cedar_sha, _, _) = sample_release_policy_input();
    bad_cedar_sha.mandatory_rules[0].expected_cedar_policy_sha256 =
        Some(hex64("different-cedar-policy"));
    assert_eq!(
        evaluate_release_gate(&bad_cedar_sha).decision,
        ReleaseDecision::Blocked
    );

    // Cedar decision mismatch (cross_tenant_decision = Allow or diagnostics_clean = false)
    let (mut bad_cedar_decision, _, _) = sample_release_policy_input();
    let mut manifest_bad_cedar = bad_cedar_decision.records[0]
        .envelope
        .as_ref()
        .unwrap_or_else(|| panic!("expected envelope"))
        .manifest
        .clone();
    if let Some(ref mut cedar) = manifest_bad_cedar.cedar {
        cedar.cross_tenant_decision = "Allow".to_owned();
    }
    bad_cedar_decision.records[0].envelope = Some(seal_ok(manifest_bad_cedar));
    assert_eq!(
        evaluate_release_gate(&bad_cedar_decision).decision,
        ReleaseDecision::Blocked
    );

    let (mut bad_cedar_diag, _, _) = sample_release_policy_input();
    let mut manifest_bad_diag = bad_cedar_diag.records[0]
        .envelope
        .as_ref()
        .unwrap_or_else(|| panic!("expected envelope"))
        .manifest
        .clone();
    if let Some(ref mut cedar) = manifest_bad_diag.cedar {
        cedar.diagnostics_clean = false;
    }
    bad_cedar_diag.records[0].envelope = Some(seal_ok(manifest_bad_diag));
    assert_eq!(
        evaluate_release_gate(&bad_cedar_diag).decision,
        ReleaseDecision::Blocked
    );
}

#[test]
fn group_e_revoked_approvals_signatures_and_freshness_block_t44_t48() {
    // Revoked target approval
    let (mut revoked_target, _, _) = sample_release_policy_input();
    revoked_target.target_approved = false;
    assert_eq!(
        evaluate_release_gate(&revoked_target).decision,
        ReleaseDecision::Blocked
    );

    // Revoked rule approval
    let (mut revoked_rule, _, _) = sample_release_policy_input();
    revoked_rule.mandatory_rules[0].rule_approved = false;
    assert_eq!(
        evaluate_release_gate(&revoked_rule).decision,
        ReleaseDecision::Blocked
    );

    // Missing required signature (T48)
    let (mut missing_sig, _, _) = sample_release_policy_input();
    missing_sig.require_signature = true;
    assert_eq!(
        evaluate_release_gate(&missing_sig).decision,
        ReleaseDecision::Blocked
    );

    // Present but unverified signature (wrong trusted key / altered sig, T44)
    let (mut bad_sig, _, _) = sample_release_policy_input();
    bad_sig.require_signature = true;
    bad_sig.records[0].signature_present = true;
    bad_sig.records[0].signature_verified = false;
    if let Some(ref mut env) = bad_sig.records[0].envelope {
        env.signing_status = SIGNING_STATUS_SIGNED.to_owned();
    }
    assert_eq!(
        evaluate_release_gate(&bad_sig).decision,
        ReleaseDecision::Blocked
    );

    // Valid verified signature -> Promotable
    let (mut valid_sig, _, _) = sample_release_policy_input();
    valid_sig.require_signature = true;
    valid_sig.records[0].signature_present = true;
    valid_sig.records[0].signature_verified = true;
    if let Some(ref mut env) = valid_sig.records[0].envelope {
        env.signing_status = SIGNING_STATUS_SIGNED.to_owned();
    }
    assert_eq!(
        evaluate_release_gate(&valid_sig).decision,
        ReleaseDecision::Promotable
    );

    // Exact freshness boundary (900s == 900s) -> Promotable
    let (mut boundary_fresh, _, _) = sample_release_policy_input();
    boundary_fresh.evaluated_at = "2026-12-20T12:20:00Z".to_owned();
    let rep_boundary = evaluate_release_gate(&boundary_fresh);
    assert_eq!(rep_boundary.decision, ReleaseDecision::Promotable);
    assert_eq!(rep_boundary.coverage[0].age_secs, Some(900));

    // Stale evidence (901s > 900s) -> marks rule Stale and blocks
    let (mut stale, _, _) = sample_release_policy_input();
    stale.evaluated_at = "2026-12-20T12:20:01Z".to_owned();
    let rep_stale = evaluate_release_gate(&stale);
    assert_eq!(rep_stale.decision, ReleaseDecision::Blocked);
    assert_eq!(rep_stale.coverage[0].state, RegistryRuleState::Stale);
    assert!(rep_stale.coverage[0].blocks_release);

    // Negative age (completed_at in the future relative to evaluated_at) -> marks rule Stale and blocks
    let (mut future_ts, _, _) = sample_release_policy_input();
    future_ts.evaluated_at = "2026-12-20T12:04:59Z".to_owned();
    let rep_future = evaluate_release_gate(&future_ts);
    assert_eq!(rep_future.decision, ReleaseDecision::Blocked);
    assert_eq!(rep_future.coverage[0].state, RegistryRuleState::Stale);
    assert!(rep_future.coverage[0].blocks_release);

    // Invalid evaluated_at timestamp -> blocks
    let (mut bad_eval_ts, _, _) = sample_release_policy_input();
    bad_eval_ts.evaluated_at = "not-rfc3339".to_owned();
    let rep_bad_eval = evaluate_release_gate(&bad_eval_ts);
    assert_eq!(rep_bad_eval.decision, ReleaseDecision::Blocked);
    assert_eq!(rep_bad_eval.coverage[0].state, RegistryRuleState::Stale);
}

#[test]
fn group_e_multi_rule_and_deployment_record_selection() {
    let (mut input, _rule_1, cedar_id) = sample_release_policy_input();
    let rule_2 = deterministic_uuid(204);
    let run_2 = deterministic_uuid(205);

    input.mandatory_rules.push(MandatoryRuleExpectation {
        rule_version_id: rule_2,
        rule_key: "TI-002".to_owned(),
        rule_sha256: hex64("rule-ti-002"),
        rule_approved: true,
        expected_cedar_policy_id: None,
        expected_cedar_policy_sha256: None,
    });

    // Rule 2 is missing -> partial pass (1/2) must still block.
    let partial_report = evaluate_release_gate(&input);
    assert_eq!(partial_report.decision, ReleaseDecision::Blocked);
    assert_eq!(partial_report.mandatory_rule_count, 2);
    assert_eq!(partial_report.passing_rule_count, 1);

    // Add an old PASS for rule 2 on a previous deployment AND a fresh PASS for rule 2 on current deployment.
    let mut old_manifest = sample_passing_manifest(
        input.project_id,
        deterministic_uuid(9999),
        input.target_version_id,
        rule_2,
        deterministic_uuid(206),
        None,
        "2026-12-20T10:00:00Z",
    );
    old_manifest.started_at = "2026-12-20T09:59:55Z".to_owned();
    old_manifest.rule_sha256 = hex64("rule-ti-002");

    let mut current_manifest = sample_passing_manifest(
        input.project_id,
        input.deployment_id,
        input.target_version_id,
        rule_2,
        run_2,
        Some(sample_cedar_binding(cedar_id)),
        "2026-12-20T12:08:00Z",
    );
    current_manifest.rule_sha256 = hex64("rule-ti-002");

    input.records.push(RuleRunEvidenceRecord {
        run_id: deterministic_uuid(206),
        rule_version_id: rule_2,
        state: RegistryRuleState::Pass,
        is_synthetic: false,
        completed_at: Some("2026-12-20T10:00:00Z".to_owned()),
        signature_present: false,
        signature_verified: false,
        envelope: Some(seal_ok(old_manifest)),
    });
    input.records.push(RuleRunEvidenceRecord {
        run_id: run_2,
        rule_version_id: rule_2,
        state: RegistryRuleState::Pass,
        is_synthetic: false,
        completed_at: Some("2026-12-20T12:08:00Z".to_owned()),
        signature_present: false,
        signature_verified: false,
        envelope: Some(seal_ok(current_manifest)),
    });

    let full_report = evaluate_release_gate(&input);
    assert_eq!(full_report.decision, ReleaseDecision::Promotable);
    assert_eq!(full_report.mandatory_rule_count, 2);
    assert_eq!(full_report.passing_rule_count, 2);
    assert!(full_report.blocking_reasons.is_empty());
}

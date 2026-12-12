use vs_core::{
    contains_any_protected_marker, extract_json_pointer_string, parse_strict_json_value, CoreError,
    JsonPointer, SyntheticMarker, TenantIsolationRule, MAX_JSON_DEPTH, MAX_RULE_BYTES,
};

const VALID_TI_001: &str = include_str!("../../../rules/TI-001.json");
const VALID_404_RULE: &str = include_str!("../../../fixtures/rules/valid_404_denial.json");
const INVALID_CROSS_PATH: &str = include_str!("../../../fixtures/rules/invalid_cross_path.json");
const INVALID_DUPLICATE_KEY: &str =
    include_str!("../../../fixtures/rules/invalid_duplicate_key.json");
const INVALID_ABSOLUTE_URL: &str =
    include_str!("../../../fixtures/rules/invalid_absolute_url.json");

#[test]
fn golden_rules_parse_and_derive_cross_path_from_owner_path() {
    let rule = match TenantIsolationRule::from_json_str(VALID_TI_001) {
        Ok(r) => r,
        Err(err) => panic!("TI-001 should parse cleanly: {err}"),
    };
    assert_eq!(rule.rule_key.as_str(), "TI-001");
    assert_eq!(rule.cross_path(), &rule.owner_path);
    assert_eq!(rule.cross_path().as_str(), "/api/invoices/inv_b_001");

    let rule_404 = match TenantIsolationRule::from_json_str(VALID_404_RULE) {
        Ok(r) => r,
        Err(err) => panic!("404 rule should parse cleanly: {err}"),
    };
    assert_eq!(rule_404.denial.status.as_u16(), 404);
    assert_eq!(rule_404.cross_path(), &rule_404.owner_path);
}

#[test]
fn rejects_checked_in_invalid_rule_fixtures() {
    assert!(matches!(
        TenantIsolationRule::from_json_str(INVALID_CROSS_PATH),
        Err(CoreError::SchemaViolation(_))
    ));
    assert!(matches!(
        TenantIsolationRule::from_json_str(INVALID_DUPLICATE_KEY),
        Err(CoreError::DuplicateJsonKey { ref key }) if key == "rule_key"
    ));
    assert!(matches!(
        TenantIsolationRule::from_json_str(INVALID_ABSOLUTE_URL),
        Err(CoreError::SchemaViolation(_))
    ));
}

#[test]
fn rejects_unicode_escaped_duplicate_json_members() {
    let escaped_dup = VALID_TI_001.replace(
        "\"rule_key\": \"TI-001\",",
        "\"rule_key\": \"TI-001\",\n  \"\\u0072ule_key\": \"TI-002\",",
    );
    assert!(matches!(
        TenantIsolationRule::from_json_str(&escaped_dup),
        Err(CoreError::DuplicateJsonKey { ref key }) if key == "rule_key"
    ));

    let nested_dup =
        VALID_TI_001.replace("\"status\": 403,", "\"status\": 403,\n    \"status\": 404,");
    assert!(matches!(
        TenantIsolationRule::from_json_str(&nested_dup),
        Err(CoreError::DuplicateJsonKey { ref key }) if key == "status"
    ));
}

#[test]
fn rejects_unsupported_version_kind_denial_and_context_contract() {
    let bad_version = VALID_TI_001.replace("\"schema_version\": 2", "\"schema_version\": 1");
    assert!(TenantIsolationRule::from_json_str(&bad_version).is_err());

    let bad_kind = VALID_TI_001.replace("tenant_isolation_get", "arbitrary_post");
    assert!(TenantIsolationRule::from_json_str(&bad_kind).is_err());

    let bad_denial = VALID_TI_001.replace("\"status\": 403", "\"status\": 200");
    assert!(TenantIsolationRule::from_json_str(&bad_denial).is_err());

    let bad_context = VALID_TI_001.replace("fixture_identity_v1", "opaque_prod_jwt");
    assert!(TenantIsolationRule::from_json_str(&bad_context).is_err());
}

#[test]
fn rejects_unknown_headers_scripts_and_semantic_duplicates() {
    let with_headers = VALID_TI_001.replace(
        "\"context_contract\": \"fixture_identity_v1\"",
        "\"context_contract\": \"fixture_identity_v1\",\n  \"headers\": {\"Authorization\": \"Bearer x\"}",
    );
    assert!(TenantIsolationRule::from_json_str(&with_headers).is_err());

    let same_actor = VALID_TI_001.replace("\"TENANT_A\"", "\"TENANT_B\"");
    assert!(matches!(
        TenantIsolationRule::from_json_str(&same_actor),
        Err(CoreError::IdenticalActors)
    ));

    let same_path = VALID_TI_001.replace("/api/invoices/inv_a_001", "/api/invoices/inv_b_001");
    assert!(matches!(
        TenantIsolationRule::from_json_str(&same_path),
        Err(CoreError::IdenticalPaths)
    ));
}

#[test]
fn rejects_malformed_paths_and_embedded_credentials() {
    for bad_path in [
        "api/invoices/inv_b_001",
        "http://127.0.0.1:8081/api/invoices/inv_b_001",
        "/api/invoices/inv_b_001?admin=true",
        "/api/invoices/inv_b_001#frag",
        "/api/invoices/inv_b_001%2fsecret",
        "/api/invoices//inv_b_001",
        "/api/invoices/inv_b_001/",
        "/api/user:pass@invoices/inv_b_001",
        "/api/invoices/../inv_a_001",
        "/api/invoices/inv b",
    ] {
        let mutated = VALID_TI_001.replace("/api/invoices/inv_b_001", bad_path);
        assert!(
            TenantIsolationRule::from_json_str(&mutated).is_err(),
            "bad path `{bad_path}` should be rejected"
        );
    }
}

#[test]
fn rejects_oversized_rules_deep_nesting_and_excess_markers() {
    let padding = "x".repeat(MAX_RULE_BYTES + 1);
    let oversized = format!("{{\"rule_key\":\"{padding}\"}}");
    assert!(matches!(
        TenantIsolationRule::from_json_str(&oversized),
        Err(CoreError::RuleTooLarge { .. })
    ));

    let deep = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert!(matches!(
        parse_strict_json_value(deep.as_bytes(), MAX_RULE_BYTES),
        Err(CoreError::NestingTooDeep { .. })
    ));

    let nine_markers = VALID_TI_001.replace(
        "\"synthetic-b-canary-001\"",
        "\"m1\",\"m2\",\"m3\",\"m4\",\"m5\",\"m6\",\"m7\",\"m8\",\"m9\"",
    );
    assert!(matches!(
        TenantIsolationRule::from_json_str(&nine_markers),
        Err(CoreError::InvalidProtectedMarkers(_))
    ));

    let long_marker = format!("\"{}\"", "a".repeat(129));
    let too_long_marker = VALID_TI_001.replace("\"synthetic-b-canary-001\"", &long_marker);
    assert!(TenantIsolationRule::from_json_str(&too_long_marker).is_err());

    let dup_markers = VALID_TI_001.replace("\"synthetic-b-canary-001\"", "\"m1\",\"m1\"");
    assert!(matches!(
        TenantIsolationRule::from_json_str(&dup_markers),
        Err(CoreError::InvalidProtectedMarkers(_))
    ));
}

#[test]
fn pointer_lookup_and_recursive_marker_detection_work_on_nested_payloads() {
    let payload = br#"{"id":"inv_b_001","nested":{"items":[{"note":"synthetic-b-canary-001"}]}}"#;
    let parsed = match parse_strict_json_value(payload, 4096) {
        Ok(v) => v,
        Err(err) => panic!("payload should parse: {err}"),
    };
    let pointer = match JsonPointer::parse("pointer", "/id") {
        Ok(p) => p,
        Err(err) => panic!("pointer should parse: {err}"),
    };
    assert_eq!(
        extract_json_pointer_string(&parsed, &pointer),
        Some("inv_b_001")
    );

    let marker = match SyntheticMarker::parse("synthetic-b-canary-001") {
        Ok(m) => m,
        Err(err) => panic!("marker should parse: {err}"),
    };
    assert!(contains_any_protected_marker(&parsed, &[marker]));
}

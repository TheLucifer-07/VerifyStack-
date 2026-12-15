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

#[test]
fn validates_exact_limits_boundary_values_and_pointer_edge_cases() {
    // 8 unique protected markers MUST succeed (boundary MAX_PROTECTED_MARKERS = 8).
    let eight_markers = VALID_TI_001.replace(
        "\"synthetic-b-canary-001\"",
        "\"m1\",\"m2\",\"m3\",\"m4\",\"m5\",\"m6\",\"m7\",\"m8\"",
    );
    let parsed_eight = match TenantIsolationRule::from_json_str(&eight_markers) {
        Ok(r) => r,
        Err(err) => panic!("8 markers must be accepted: {err}"),
    };
    assert_eq!(parsed_eight.protected_markers.len(), 8);

    // 0 protected markers MUST fail.
    let zero_markers = VALID_TI_001.replace("\"synthetic-b-canary-001\"", "");
    assert!(matches!(
        TenantIsolationRule::from_json_str(&zero_markers),
        Err(CoreError::InvalidProtectedMarkers(_))
    ));

    // Exact 16 KiB limit passes strict JSON validation; 16 KiB + 1 fails.
    let exact_max_rule = {
        let mut padded = VALID_TI_001.to_owned();
        let needed = MAX_RULE_BYTES - padded.len();
        padded.push_str(&" ".repeat(needed));
        padded
    };
    assert_eq!(exact_max_rule.len(), MAX_RULE_BYTES);
    assert!(TenantIsolationRule::from_json_str(&exact_max_rule).is_ok());

    let over_max_rule = format!("{exact_max_rule} ");
    assert!(matches!(
        TenantIsolationRule::from_json_str(&over_max_rule),
        Err(CoreError::RuleTooLarge { .. })
    ));

    // Exact depth 32 passes while 33 fails.
    let depth_32 = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_strict_json_value(depth_32.as_bytes(), MAX_RULE_BYTES).is_ok());

    // RFC 6901 array index strictness: "0" ok, "+0" / "01" rejected, out-of-bounds None.
    let array_payload =
        br#"{"arr":[{"name":"first"},{"name":"second"}],"slash~key":{"tilde/path":"ok"}}"#;
    let arr_val = match parse_strict_json_value(array_payload, 4096) {
        Ok(v) => v,
        Err(err) => panic!("array JSON should parse: {err}"),
    };
    let ptr_ok = match JsonPointer::parse("pointer", "/arr/0/name") {
        Ok(p) => p,
        Err(err) => panic!("pointer parse failed: {err}"),
    };
    assert_eq!(
        extract_json_pointer_string(&arr_val, &ptr_ok),
        Some("first")
    );

    let ptr_plus = match JsonPointer::parse("pointer", "/arr/+0/name") {
        Ok(p) => p,
        Err(err) => panic!("pointer parse failed: {err}"),
    };
    assert_eq!(extract_json_pointer_string(&arr_val, &ptr_plus), None);

    let ptr_leading_zero = match JsonPointer::parse("pointer", "/arr/01/name") {
        Ok(p) => p,
        Err(err) => panic!("pointer parse failed: {err}"),
    };
    assert_eq!(
        extract_json_pointer_string(&arr_val, &ptr_leading_zero),
        None
    );

    let ptr_escaped = match JsonPointer::parse("pointer", "/slash~0key/tilde~1path") {
        Ok(p) => p,
        Err(err) => panic!("escaped pointer parse failed: {err}"),
    };
    assert_eq!(
        extract_json_pointer_string(&arr_val, &ptr_escaped),
        Some("ok")
    );

    // Invalid escape in pointer (~2) and non-UTF8 bytes in rule.
    assert!(JsonPointer::parse("pointer", "/bad~2escape").is_err());
    assert!(matches!(
        TenantIsolationRule::from_json_bytes(&[0xff, 0xfe]),
        Err(CoreError::MalformedJson { .. })
    ));

    // UTF-8 multi-byte + surrogate escapes + trailing garbage + marker inside key.
    let key_leak_json = br#"{"hdr-\uD83D\uDE80":"v","synthetic-b-canary-001":1}"#;
    let key_val = match parse_strict_json_value(key_leak_json, 4096) {
        Ok(v) => v,
        Err(err) => panic!("surrogate/unicode JSON should parse: {err}"),
    };
    let marker = match SyntheticMarker::parse("synthetic-b-canary-001") {
        Ok(m) => m,
        Err(err) => panic!("marker failed: {err}"),
    };
    assert!(contains_any_protected_marker(
        &key_val,
        std::slice::from_ref(&marker)
    ));
    assert!(!contains_any_protected_marker(&key_val, &[]));
    assert!(parse_strict_json_value(br#"{"a":1} trailing"#, 4096).is_err());
    assert!(parse_strict_json_value(b"{\"a\":\"\xF0\x9F\x9A\x80\"}", 4096).is_ok());
    assert!(parse_strict_json_value(b"{\"a\":1e+5,\"b\":-0.25}", 4096).is_ok());
    assert!(parse_strict_json_value(b"{\"a\":01}", 4096).is_err());
}

#[test]
fn outcome_and_reason_codes_expose_exact_sde_strings_and_blocking() {
    use vs_core::{ReasonCode, VerificationOutcome};

    assert_eq!(VerificationOutcome::Pass.as_str(), "PASS");
    assert!(!VerificationOutcome::Pass.blocks_release());
    assert_eq!(VerificationOutcome::Fail.as_str(), "FAIL");
    assert!(VerificationOutcome::Fail.blocks_release());
    assert_eq!(VerificationOutcome::Inconclusive.as_str(), "INCONCLUSIVE");
    assert!(VerificationOutcome::Inconclusive.blocks_release());
    assert_eq!(VerificationOutcome::Error.as_str(), "ERROR");
    assert!(VerificationOutcome::Error.blocks_release());

    let reasons = [
        (
            ReasonCode::ExpectedDenialObserved,
            "EXPECTED_DENIAL_OBSERVED",
        ),
        (
            ReasonCode::ProtectedMarkerDisclosed,
            "PROTECTED_MARKER_DISCLOSED",
        ),
        (ReasonCode::DenialStatusViolation, "DENIAL_STATUS_VIOLATION"),
        (ReasonCode::InvalidContext, "INVALID_CONTEXT"),
        (ReasonCode::PostconditionFailed, "POSTCONDITION_FAILED"),
        (ReasonCode::RevisionChanged, "REVISION_CHANGED"),
        (ReasonCode::UnexpectedResponse, "UNEXPECTED_RESPONSE"),
        (ReasonCode::InspectionIncomplete, "INSPECTION_INCOMPLETE"),
        (ReasonCode::PolicyBlocked, "POLICY_BLOCKED"),
        (ReasonCode::ExecutionTimeout, "EXECUTION_TIMEOUT"),
        (ReasonCode::TransportFailed, "TRANSPORT_FAILED"),
        (ReasonCode::InvalidObservations, "INVALID_OBSERVATIONS"),
        (
            ReasonCode::UnclassifiedObservation,
            "UNCLASSIFIED_OBSERVATION",
        ),
    ];
    for (code, expected) in reasons {
        assert_eq!(code.as_str(), expected);
    }
}

#[test]
fn covers_parser_surrogates_escapes_exponents_and_domain_error_paths() {
    use vs_core::{DenialContract, DenialStatus, PositiveControl, RelativePath};

    // Object nesting exceeding MAX_JSON_DEPTH
    let deep_obj = format!(
        "{}1{}",
        "{\"a\":".repeat(MAX_JSON_DEPTH + 1),
        "}".repeat(MAX_JSON_DEPTH + 1)
    );
    assert!(matches!(
        parse_strict_json_value(deep_obj.as_bytes(), MAX_RULE_BYTES),
        Err(CoreError::NestingTooDeep { .. })
    ));

    // \b and \f escapes + non-object key/non-string pointer target + valid exponent forms
    let ctrl_escapes = br#"{"val":"\b\f","num":123,"exp":1e-2}"#;
    let parsed_ctrl = match parse_strict_json_value(ctrl_escapes, 4096) {
        Ok(v) => v,
        Err(err) => panic!("escaped JSON should parse: {err}"),
    };
    let num_ptr = match JsonPointer::parse("pointer", "/num") {
        Ok(p) => p,
        Err(err) => panic!("{err}"),
    };
    assert_eq!(extract_json_pointer_string(&parsed_ctrl, &num_ptr), None);

    let through_scalar_ptr = match JsonPointer::parse("pointer", "/num/nested") {
        Ok(p) => p,
        Err(err) => panic!("{err}"),
    };
    assert_eq!(
        extract_json_pointer_string(&parsed_ctrl, &through_scalar_ptr),
        None
    );

    // Malformed surrogates, hex escapes, and malformed numbers
    for bad_json in [
        r#"{"a":"\uD800"}"#.as_bytes(),
        r#"{"a":"\uD800xx"}"#.as_bytes(),
        r#"{"a":"\uD800\u0041"}"#.as_bytes(),
        r#"{"a":"\uDC00"}"#.as_bytes(),
        r#"{"a":"\u12"}"#.as_bytes(),
        r#"{"a":"\uZZZZ"}"#.as_bytes(),
        r#"{"a":"\x"}"#.as_bytes(),
        b"{\"a\":\"unterminated",
        b"{\"a\":\"line\nbreak\"}",
        br#"{"a":tru}"#,
        br#"{"a":1.}"#,
        br#"{"a":1e}"#,
        br#"{"a":1e+}"#,
    ] {
        assert!(
            parse_strict_json_value(bad_json, 4096).is_err(),
            "malformed payload {:?} must fail",
            String::from_utf8_lossy(bad_json)
        );
    }

    // Domain error bounds: empty/too-long identifiers, bad relative paths, positive control / denial bounds
    let empty_id_rule = VALID_TI_001.replace("\"TI-001\"", "\"\"");
    assert!(TenantIsolationRule::from_json_str(&empty_id_rule).is_err());

    let too_long_id_rule = VALID_TI_001.replace("\"TI-001\"", &format!("\"{}\"", "a".repeat(65)));
    assert!(TenantIsolationRule::from_json_str(&too_long_id_rule).is_err());

    assert!(RelativePath::parse("path", &format!("/{}", "a".repeat(512))).is_err());
    assert!(RelativePath::parse("path", "/api//x").is_err());

    let ptr = match JsonPointer::parse("pointer", "/id") {
        Ok(p) => p,
        Err(err) => panic!("{err}"),
    };
    let long_val_ctrl = PositiveControl {
        status: 200,
        pointer: ptr.clone(),
        value: "v".repeat(129),
    };
    assert!(long_val_ctrl.validate("owner_control").is_err());
    let blank_val_ctrl = PositiveControl {
        status: 200,
        pointer: ptr.clone(),
        value: "   ".to_owned(),
    };
    assert!(blank_val_ctrl.validate("owner_control").is_err());

    let long_denial = DenialContract {
        status: DenialStatus::Forbidden403,
        code_pointer: ptr,
        code_value: "c".repeat(129),
    };
    assert!(long_denial.validate().is_err());
}

#[test]
fn validate_strict_json_bytes_enforces_invariants_independently() {
    use vs_core::validate_strict_json_bytes;

    // Exact object depth 32 passes while 33 fails (distinguishes > from >=)
    let depth_32_obj = format!(
        "{}1{}",
        "{\"a\":".repeat(MAX_JSON_DEPTH),
        "}".repeat(MAX_JSON_DEPTH)
    );
    assert!(validate_strict_json_bytes(depth_32_obj.as_bytes(), 4096, MAX_JSON_DEPTH).is_ok());

    // Empty object {} at root and nested
    assert!(validate_strict_json_bytes(br#"{}"#, 4096, MAX_JSON_DEPTH).is_ok());
    assert!(validate_strict_json_bytes(br#"{"empty":{}}"#, 4096, MAX_JSON_DEPTH).is_ok());

    // Direct trailing garbage, unescaped control chars, and invalid literals must fail BEFORE serde_json runs
    assert!(matches!(
        validate_strict_json_bytes(br#"{"a":1} trailing"#, 4096, MAX_JSON_DEPTH),
        Err(CoreError::MalformedJson { .. })
    ));
    assert!(matches!(
        validate_strict_json_bytes(b"{\"a\":\"line\nbreak\"}", 4096, MAX_JSON_DEPTH),
        Err(CoreError::MalformedJson { .. })
    ));
    assert!(matches!(
        validate_strict_json_bytes(br#"{"a":tru}"#, 4096, MAX_JSON_DEPTH),
        Err(CoreError::MalformedJson { .. })
    ));
    assert!(matches!(
        validate_strict_json_bytes(br#"{"a":fals}"#, 4096, MAX_JSON_DEPTH),
        Err(CoreError::MalformedJson { .. })
    ));
    assert!(matches!(
        validate_strict_json_bytes(br#"{"a":nul}"#, 4096, MAX_JSON_DEPTH),
        Err(CoreError::MalformedJson { .. })
    ));
    assert!(
        validate_strict_json_bytes(br#"{"t":true,"f":false,"n":null}"#, 4096, MAX_JSON_DEPTH)
            .is_ok()
    );

    // Every single JSON escape arm and UTF-16 surrogate pair decoding verified via duplicate-key collision
    for dup_escaped in [
        r#"{"a\"b":1,"a\u0022b":2}"#.as_bytes(),
        r#"{"a\\b":1,"a\u005cb":2}"#.as_bytes(),
        r#"{"a\/b":1,"a/b":2}"#.as_bytes(),
        r#"{"a\nb":1,"a\u000ab":2}"#.as_bytes(),
        r#"{"a\rb":1,"a\u000db":2}"#.as_bytes(),
        r#"{"a\tb":1,"a\u0009b":2}"#.as_bytes(),
        "{\"\\uD83D\\uDE80\":1,\"\u{1F680}\":2}".as_bytes(),
    ] {
        assert!(
            matches!(
                validate_strict_json_bytes(dup_escaped, 4096, MAX_JSON_DEPTH),
                Err(CoreError::DuplicateJsonKey { .. })
            ),
            "escaped duplicate {:?} must be rejected",
            String::from_utf8_lossy(dup_escaped)
        );
    }
}

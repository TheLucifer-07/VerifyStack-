use serde_json::{json, Value};
use vs_core::{TenantIsolationRule, MAX_JSON_DEPTH};
use vs_evidence::{
    canonical_rule_and_hash, canonicalize_value, rule_sha256, sha256_hex, EvidenceError,
    MAX_SAFE_CANONICAL_INT, MIN_SAFE_CANONICAL_INT,
};

const VALID_TI_001: &str = include_str!("../../../rules/TI-001.json");

#[test]
fn rfc8785_golden_vectors_match_expected_ordering_and_escaping() {
    let input = json!({
        "b": 2,
        "a": "hello/world\n",
        "nested": {
            "z": true,
            "a": null
        }
    });
    let canonical = match canonicalize_value(&input) {
        Ok(c) => c,
        Err(err) => panic!("canonicalization failed: {err}"),
    };
    assert_eq!(
        canonical,
        r#"{"a":"hello/world\n","b":2,"nested":{"a":null,"z":true}}"#
    );

    // RFC 8785 sorts keys by UTF-16 code units: U+10000 (surrogate 0xD800) precedes U+E000.
    let unicode_keys = json!({
        "\u{E000}": "private-use",
        "\u{10000}": "supplementary"
    });
    let canonical_unicode = match canonicalize_value(&unicode_keys) {
        Ok(c) => c,
        Err(err) => panic!("unicode key canonicalization failed: {err}"),
    };
    assert_eq!(
        canonical_unicode,
        "{\"\\u{10000}\":\"supplementary\",\"\\u{E000}\":\"private-use\"}"
            .replace("\\u{10000}", "\u{10000}")
            .replace("\\u{E000}", "\u{E000}")
    );
}

#[test]
fn canonical_ti001_matches_golden_vector_and_is_order_invariant() {
    let rule = match TenantIsolationRule::from_json_str(VALID_TI_001) {
        Ok(r) => r,
        Err(err) => panic!("TI-001 parse failed: {err}"),
    };

    let (canonical, hash) = match canonical_rule_and_hash(&rule) {
        Ok(pair) => pair,
        Err(err) => panic!("TI-001 canonicalization failed: {err}"),
    };

    let expected_canonical = concat!(
        r#"{"challenger_actor":"TENANT_A","#,
        r#""challenger_control":{"pointer":"/id","status":200,"value":"inv_a_001"},"#,
        r#""challenger_path":"/api/invoices/inv_a_001","#,
        r#""context_contract":"fixture_identity_v1","#,
        r#""denial":{"code_pointer":"/code","code_value":"TENANT_ACCESS_DENIED","status":403},"#,
        r#""kind":"tenant_isolation_get","#,
        r#""owner_actor":"TENANT_B","#,
        r#""owner_control":{"pointer":"/id","status":200,"value":"inv_b_001"},"#,
        r#""owner_path":"/api/invoices/inv_b_001","#,
        r#""protected_markers":["synthetic-b-canary-001"],"#,
        r#""rule_key":"TI-001","#,
        r#""schema_version":2}"#
    );
    assert_eq!(canonical, expected_canonical);
    assert_eq!(hash.len(), 64);
    assert_eq!(hash, sha256_hex(expected_canonical.as_bytes()));

    // Reordered keys and insignificant whitespace must yield identical canonical JSON and hash.
    let reordered_json = r#"
    {
      "context_contract" : "fixture_identity_v1" ,
      "protected_markers" : [ "synthetic-b-canary-001" ] ,
      "denial" : { "code_value" : "TENANT_ACCESS_DENIED", "status" : 403, "code_pointer" : "/code" },
      "challenger_control" : { "value" : "inv_a_001", "pointer" : "/id", "status" : 200 },
      "owner_control" : { "status" : 200, "value" : "inv_b_001", "pointer" : "/id" },
      "challenger_path" : "/api/invoices/inv_a_001",
      "owner_path" : "/api/invoices/inv_b_001",
      "challenger_actor" : "TENANT_A",
      "owner_actor" : "TENANT_B",
      "rule_key" : "TI-001",
      "kind" : "tenant_isolation_get",
      "schema_version" : 2
    }
    "#;
    let reordered_rule = match TenantIsolationRule::from_json_str(reordered_json) {
        Ok(r) => r,
        Err(err) => panic!("reordered TI-001 parse failed: {err}"),
    };
    let reordered_hash = match rule_sha256(&reordered_rule) {
        Ok(h) => h,
        Err(err) => panic!("reordered hash failed: {err}"),
    };
    assert_eq!(reordered_hash, hash);

    // Semantically different rule must produce a distinct canonical string and hash.
    let modified_json = VALID_TI_001.replace("TI-001", "TI-002");
    let modified_rule = match TenantIsolationRule::from_json_str(&modified_json) {
        Ok(r) => r,
        Err(err) => panic!("modified TI-001 parse failed: {err}"),
    };
    let modified_hash = match rule_sha256(&modified_rule) {
        Ok(h) => h,
        Err(err) => panic!("modified hash failed: {err}"),
    };
    assert_ne!(modified_hash, hash);
}

#[test]
fn rejects_floats_unsafe_integers_and_excessive_nesting_and_checks_rfc_escapes() {
    // Official RFC 8785 / JCS edge vectors for supported integer & escape contracts:
    let escaped = json!({
        "ctrl": "\u{0008}\u{000C}\n\r\t\"\\",
        "unicode": "\u{000B}",
        "neg": -42,
        "zero": 0
    });
    let canon = match canonicalize_value(&escaped) {
        Ok(c) => c,
        Err(err) => panic!("supported canonical value failed: {err}"),
    };
    assert_eq!(
        canon,
        r#"{"ctrl":"\b\f\n\r\t\"\\","neg":-42,"unicode":"\u000b","zero":0}"#
    );

    // Interoperable IEEE 754 safe integer boundaries [-(2^53 - 1), 2^53 - 1]
    assert_eq!(MAX_SAFE_CANONICAL_INT, 9_007_199_254_740_991);
    assert_eq!(MIN_SAFE_CANONICAL_INT, -9_007_199_254_740_991);
    let safe_pos = json!({ "n": MAX_SAFE_CANONICAL_INT });
    let safe_neg = json!({ "n": MIN_SAFE_CANONICAL_INT });
    assert_eq!(
        canonicalize_value(&safe_pos).unwrap_or_else(|e| panic!("{e}")),
        r#"{"n":9007199254740991}"#
    );
    assert_eq!(
        canonicalize_value(&safe_neg).unwrap_or_else(|e| panic!("{e}")),
        r#"{"n":-9007199254740991}"#
    );

    // Adjacent 64-bit integers beyond 2^53 - 1 MUST fail instead of colliding to identical JCS output.
    let unsafe_pos = json!({ "n": MAX_SAFE_CANONICAL_INT + 1 });
    let unsafe_pos_next = json!({ "n": MAX_SAFE_CANONICAL_INT + 2 });
    let unsafe_neg = json!({ "n": MIN_SAFE_CANONICAL_INT - 1 });
    let unsafe_u64 = json!({ "n": (MAX_SAFE_CANONICAL_INT as u64) + 1 });
    let max_u64 = json!({ "n": u64::MAX });
    assert!(matches!(
        canonicalize_value(&unsafe_pos),
        Err(EvidenceError::IntegerOutOfInteroperableRange)
    ));
    assert!(matches!(
        canonicalize_value(&unsafe_pos_next),
        Err(EvidenceError::IntegerOutOfInteroperableRange)
    ));
    assert!(matches!(
        canonicalize_value(&unsafe_neg),
        Err(EvidenceError::IntegerOutOfInteroperableRange)
    ));
    assert!(matches!(
        canonicalize_value(&unsafe_u64),
        Err(EvidenceError::IntegerOutOfInteroperableRange)
    ));
    assert!(matches!(
        canonicalize_value(&max_u64),
        Err(EvidenceError::IntegerOutOfInteroperableRange)
    ));

    // Floating-point numbers (in arrays, objects, or root) MUST fail.
    assert!(matches!(
        canonicalize_value(&json!({ "arr": [1.5] })),
        Err(EvidenceError::FloatingPointDisallowed)
    ));
    assert!(matches!(
        canonicalize_value(&json!(2.0)),
        Err(EvidenceError::FloatingPointDisallowed)
    ));

    // Nesting exceeding MAX_JSON_DEPTH (32) MUST fail cleanly without recursion overflow.
    let mut deep_arr = json!(1);
    for _ in 0..=MAX_JSON_DEPTH {
        deep_arr = Value::Array(vec![deep_arr]);
    }
    assert!(matches!(
        canonicalize_value(&deep_arr),
        Err(EvidenceError::NestingTooDeep { .. })
    ));

    let mut deep_obj = json!(1);
    for _ in 0..=MAX_JSON_DEPTH {
        let mut map = serde_json::Map::new();
        map.insert("k".to_owned(), deep_obj);
        deep_obj = Value::Object(map);
    }
    assert!(matches!(
        canonicalize_value(&deep_obj),
        Err(EvidenceError::NestingTooDeep { .. })
    ));

    // Validated canonicalization uses validated structure rather than raw whitespace bytes.
    let unvalidated = json!({ "x": 1 });
    assert_eq!(
        canonicalize_value(&unvalidated).unwrap_or_else(|e| panic!("{e}")),
        r#"{"x":1}"#
    );

    // canonicalize_rule validates semantic invariants before serializing.
    let mut invalid_rule =
        TenantIsolationRule::from_json_str(VALID_TI_001).unwrap_or_else(|e| panic!("{e}"));
    invalid_rule.challenger_actor = invalid_rule.owner_actor.clone();
    assert!(matches!(
        vs_evidence::canonicalize_rule(&invalid_rule),
        Err(EvidenceError::InvalidRule(_))
    ));
}

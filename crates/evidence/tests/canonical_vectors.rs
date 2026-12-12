use serde_json::json;
use vs_core::TenantIsolationRule;
use vs_evidence::{canonical_rule_and_hash, canonicalize_value, rule_sha256, sha256_hex};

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

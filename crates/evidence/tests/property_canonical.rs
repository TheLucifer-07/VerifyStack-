use proptest::prelude::*;
use serde_json::{Map, Value};
use vs_core::TenantIsolationRule;
use vs_evidence::{canonical_rule_and_hash, canonicalize_value, sha256_hex};

fn ident_strategy() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_-]{2,16}"
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_canonically_equivalent_rules_produce_identical_hashes(
        rule_key in ident_strategy(),
        owner_id in ident_strategy(),
        challenger_id in ident_strategy(),
        marker in "[A-Za-z0-9_-]{4,24}",
        denial_404 in any::<bool>(),
        perm_seed in any::<u64>()
    ) {
        prop_assume!(owner_id != challenger_id);

        let denial_status = if denial_404 { 404 } else { 403 };
        let canonical_input_order = format!(
            r#"{{
              "schema_version": 2,
              "kind": "tenant_isolation_get",
              "rule_key": "{rule_key}",
              "owner_actor": "TENANT_B",
              "challenger_actor": "TENANT_A",
              "owner_path": "/api/invoices/{owner_id}",
              "challenger_path": "/api/invoices/{challenger_id}",
              "owner_control": {{"status": 200, "pointer": "/id", "value": "{owner_id}"}},
              "challenger_control": {{"status": 200, "pointer": "/id", "value": "{challenger_id}"}},
              "denial": {{"status": {denial_status}, "code_pointer": "/code", "code_value": "TENANT_ACCESS_DENIED"}},
              "protected_markers": ["{marker}"],
              "context_contract": "fixture_identity_v1"
            }}"#
        );

        let rule_a = match TenantIsolationRule::from_json_str(&canonical_input_order) {
            Ok(r) => r,
            Err(err) => panic!("generated valid rule failed: {err}"),
        };
        let (canon_a, hash_a) = match canonical_rule_and_hash(&rule_a) {
            Ok(pair) => pair,
            Err(err) => panic!("canonicalization failed: {err}"),
        };

        // Construct an equivalent JSON representation with reversed/rotated field order & extra whitespace
        let value: Value = match serde_json::from_str(&canonical_input_order) {
            Ok(v) => v,
            Err(err) => panic!("serde_json parse failed: {err}"),
        };
        let mut pairs: Vec<(String, Value)> = match value {
            Value::Object(map) => map.into_iter().collect(),
            _ => panic!("expected object"),
        };
        let rot = (perm_seed as usize) % pairs.len();
        pairs.rotate_left(rot);
        let mut rotated_map = Map::new();
        for (k, v) in pairs {
            rotated_map.insert(k, v);
        }
        let reordered_json = match serde_json::to_string_pretty(&Value::Object(rotated_map)) {
            Ok(s) => s,
            Err(err) => panic!("pretty print failed: {err}"),
        };

        let rule_b = match TenantIsolationRule::from_json_str(&reordered_json) {
            Ok(r) => r,
            Err(err) => panic!("reordered valid rule failed: {err}"),
        };
        let (canon_b, hash_b) = match canonical_rule_and_hash(&rule_b) {
            Ok(pair) => pair,
            Err(err) => panic!("canonicalization B failed: {err}"),
        };

        prop_assert_eq!(&canon_a, &canon_b);
        prop_assert_eq!(&hash_a, &hash_b);

        // Canonicalizing the parsed canonical string again must be idempotent.
        let reparsed: Value = match serde_json::from_str(&canon_a) {
            Ok(v) => v,
            Err(err) => panic!("reparse failed: {err}"),
        };
        let recanon = match canonicalize_value(&reparsed) {
            Ok(s) => s,
            Err(err) => panic!("recanon failed: {err}"),
        };
        prop_assert_eq!(&recanon, &canon_a);
        prop_assert_eq!(sha256_hex(recanon.as_bytes()), hash_a);
    }
}

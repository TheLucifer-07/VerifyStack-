use proptest::prelude::*;
use serde_json::{json, Map, Value};
use vs_core::TenantIsolationRule;
use vs_evidence::{canonical_rule_and_hash, canonicalize_value, sha256_hex};

fn ident_strategy() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_-]{2,16}"
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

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

#[test]
fn fuzz_canonical_serialization_bounded_deterministic() {
    let mut state: u64 = 0x5EED_CA11_2026_0005;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    for _ in 0..10_000 {
        let mut map = Map::new();
        let fields = 1 + (next_u64() as usize % 8);
        for idx in 0..fields {
            let key = format!("k_{}_{}", idx, next_u64() % 100);
            let val = match next_u64() % 6 {
                0 => Value::Null,
                1 => Value::Bool((next_u64() & 1) == 0),
                2 => {
                    let bound = (next_u64() % 2_000_000_000) as i64 - 1_000_000_000;
                    json!(bound)
                }
                3 => Value::String(format!("v\n\t\\{}\"", next_u64())),
                4 => json!([next_u64() % 100, "x"]),
                _ => json!(1.25),
            };
            map.insert(key, val);
        }
        let val = Value::Object(map);
        if let Ok(canon) = canonicalize_value(&val) {
            let parsed: Value = match serde_json::from_str(&canon) {
                Ok(v) => v,
                Err(err) => panic!("canonical JSON must be valid JSON: {err}"),
            };
            let recanon = match canonicalize_value(&parsed) {
                Ok(s) => s,
                Err(err) => panic!("re-canonicalization failed: {err}"),
            };
            assert_eq!(recanon, canon);
            assert_eq!(sha256_hex(recanon.as_bytes()), sha256_hex(canon.as_bytes()));
        }
    }
}

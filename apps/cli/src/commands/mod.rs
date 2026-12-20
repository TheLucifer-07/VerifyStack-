pub mod hosted;
pub mod validate;
pub mod verify;

use std::fs::File;
use std::io::Read;
use std::path::Path;

use vs_core::{ExecutionPlan, TenantIsolationRule, MAX_RULE_BYTES};
use vs_evidence::canonical_rule_and_hash;

/// Reads a rule file with a strict upper bound (`MAX_RULE_BYTES + 1`), parses it,
/// compiles the execution plan, and computes its RFC 8785 SHA-256 hash.
pub fn load_validated_rule(
    path: &Path,
) -> Result<(TenantIsolationRule, ExecutionPlan, String, String), String> {
    let file = File::open(path)
        .map_err(|err| format!("failed to open rule file `{}`: {err}", path.display()))?;
    let mut bytes = Vec::new();
    file.take((MAX_RULE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read rule file `{}`: {err}", path.display()))?;

    let rule = TenantIsolationRule::from_json_bytes(&bytes)
        .map_err(|err| format!("rule validation failed: {err}"))?;
    let (canonical_json, rule_sha256) = canonical_rule_and_hash(&rule)
        .map_err(|err| format!("rule canonicalization failed: {err}"))?;
    let plan = ExecutionPlan::from_rule(&rule)
        .and_then(|p| p.with_rule_sha256(rule_sha256.clone()))
        .map_err(|err| format!("execution plan compilation failed: {err}"))?;

    Ok((rule, plan, canonical_json, rule_sha256))
}

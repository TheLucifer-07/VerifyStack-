use sha2::{Digest, Sha256};
use vs_core::TenantIsolationRule;

use crate::canonical::{canonicalize_rule, EvidenceError};

/// Computes a lowercase 64-character hexadecimal SHA-256 digest of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Returns `(canonical_rfc8785_json, sha256_hex)` for a validated `TenantIsolationRule`.
pub fn canonical_rule_and_hash(
    rule: &TenantIsolationRule,
) -> Result<(String, String), EvidenceError> {
    let canonical = canonicalize_rule(rule)?;
    let digest = sha256_hex(canonical.as_bytes());
    Ok((canonical, digest))
}

/// Computes the lowercase 64-character SHA-256 digest of a canonicalized `TenantIsolationRule`.
pub fn rule_sha256(rule: &TenantIsolationRule) -> Result<String, EvidenceError> {
    let (_, digest) = canonical_rule_and_hash(rule)?;
    Ok(digest)
}

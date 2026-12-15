use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use vs_core::{CoreError, TenantIsolationRule, MAX_JSON_DEPTH};

/// Maximum positive integer guaranteed exact under RFC 8785 IEEE 754 number formatting (`2^53 - 1`).
pub const MAX_SAFE_CANONICAL_INT: i64 = (1_i64 << 53) - 1;

/// Minimum negative integer guaranteed exact under RFC 8785 IEEE 754 number formatting (`-(2^53 - 1)`).
pub const MIN_SAFE_CANONICAL_INT: i64 = -MAX_SAFE_CANONICAL_INT;

/// Errors produced by canonicalization and digest generation.
#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("rule validation failed before canonicalization: {0}")]
    InvalidRule(#[from] CoreError),

    #[error("JSON serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("RFC 8785 canonicalization failed: {0}")]
    Canonicalization(String),

    #[error("floating-point numbers are disallowed in canonical verification artifacts")]
    FloatingPointDisallowed,

    #[error(
        "integer outside IEEE 754 exact interoperable canonical range [-(2^53 - 1), 2^53 - 1]"
    )]
    IntegerOutOfInteroperableRange,

    #[error("JSON nesting depth exceeds maximum allowed depth {max_depth}")]
    NestingTooDeep { max_depth: usize },
}

/// Canonicalizes an arbitrary `serde_json::Value` using RFC 8785 (JCS).
pub fn canonicalize_value(value: &Value) -> Result<String, EvidenceError> {
    validate_canonical_value(value)?;
    serde_json_canonicalizer::to_string(value)
        .map_err(|err| EvidenceError::Canonicalization(err.to_string()))
}

/// Canonicalizes any serializable domain artifact using RFC 8785 (JCS).
pub fn canonicalize_serializable<T: Serialize>(item: &T) -> Result<String, EvidenceError> {
    let value = serde_json::to_value(item)?;
    canonicalize_value(&value)
}

/// Validates and canonicalizes a `TenantIsolationRule` according to RFC 8785 (JCS).
pub fn canonicalize_rule(rule: &TenantIsolationRule) -> Result<String, EvidenceError> {
    rule.validate()?;
    canonicalize_serializable(rule)
}

fn validate_canonical_value(root: &Value) -> Result<(), EvidenceError> {
    let mut stack = vec![(root, 0usize)];
    while let Some((value, depth)) = stack.pop() {
        match value {
            Value::Number(num) => {
                if let Some(i) = num.as_i64() {
                    if !(MIN_SAFE_CANONICAL_INT..=MAX_SAFE_CANONICAL_INT).contains(&i) {
                        return Err(EvidenceError::IntegerOutOfInteroperableRange);
                    }
                } else if num.as_u64().is_some() {
                    // Any u64 not representable as i64 is > i64::MAX > MAX_SAFE_CANONICAL_INT.
                    return Err(EvidenceError::IntegerOutOfInteroperableRange);
                } else {
                    return Err(EvidenceError::FloatingPointDisallowed);
                }
            }
            Value::Array(items) => {
                let next_depth = depth
                    .checked_add(1)
                    .filter(|&d| d <= MAX_JSON_DEPTH)
                    .ok_or(EvidenceError::NestingTooDeep {
                        max_depth: MAX_JSON_DEPTH,
                    })?;
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(map) => {
                let next_depth = depth
                    .checked_add(1)
                    .filter(|&d| d <= MAX_JSON_DEPTH)
                    .ok_or(EvidenceError::NestingTooDeep {
                        max_depth: MAX_JSON_DEPTH,
                    })?;
                for val in map.values() {
                    stack.push((val, next_depth));
                }
            }
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

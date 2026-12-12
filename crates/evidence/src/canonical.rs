use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use vs_core::{CoreError, TenantIsolationRule};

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
}

/// Canonicalizes an arbitrary `serde_json::Value` using RFC 8785 (JCS).
pub fn canonicalize_value(value: &Value) -> Result<String, EvidenceError> {
    reject_non_integer_numbers(value)?;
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

fn reject_non_integer_numbers(value: &Value) -> Result<(), EvidenceError> {
    match value {
        Value::Number(num) => {
            if num.is_f64() && num.as_i64().is_none() && num.as_u64().is_none() {
                return Err(EvidenceError::FloatingPointDisallowed);
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                reject_non_integer_numbers(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for val in map.values() {
                reject_non_integer_numbers(val)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
    }
}

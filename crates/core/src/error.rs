use thiserror::Error;

/// Errors returned by domain parsing, rule validation, plan compilation, and evaluator checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("rule payload exceeds maximum size of {max_bytes} bytes (got {actual_bytes})")]
    RuleTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },

    #[error("JSON nesting depth exceeds maximum of {max_depth}")]
    NestingTooDeep { max_depth: usize },

    #[error("malformed JSON syntax at byte offset {offset}: {detail}")]
    MalformedJson { offset: usize, detail: String },

    #[error("duplicate JSON object key `{key}`")]
    DuplicateJsonKey { key: String },

    #[error("rule schema deserialization failed: {0}")]
    SchemaViolation(String),

    #[error("unsupported schema_version `{0}`; only schema_version 2 is supported")]
    UnsupportedSchemaVersion(u16),

    #[error("unsupported rule kind `{0}`; only tenant_isolation_get is supported")]
    UnsupportedRuleKind(String),

    #[error("unsupported context_contract `{0}`; only fixture_identity_v1 is supported")]
    UnsupportedContextContract(String),

    #[error("invalid identifier `{field}`: {reason}")]
    InvalidIdentifier { field: &'static str, reason: String },

    #[error("owner_actor and challenger_actor must be distinct")]
    IdenticalActors,

    #[error("owner_path and challenger_path must be distinct")]
    IdenticalPaths,

    #[error("invalid relative path `{field}`: {reason}")]
    InvalidPath { field: &'static str, reason: String },

    #[error("invalid JSON pointer `{field}`: {reason}")]
    InvalidJsonPointer { field: &'static str, reason: String },

    #[error("invalid positive control `{field}`: {reason}")]
    InvalidPositiveControl { field: &'static str, reason: String },

    #[error("unsupported denial status {0}; only 403 or explicitly approved 404 are supported")]
    UnsupportedDenialStatus(u16),

    #[error("invalid denial contract `{field}`: {reason}")]
    InvalidDenialContract { field: &'static str, reason: String },

    #[error("invalid protected_markers: {0}")]
    InvalidProtectedMarkers(String),

    #[error("invalid execution plan invariant: {0}")]
    InvalidPlan(String),
}

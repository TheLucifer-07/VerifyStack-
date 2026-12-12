use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::CoreError;

/// Maximum rule JSON document size in bytes (16 KiB, SDE Section 5.1).
pub const MAX_RULE_BYTES: usize = 16 * 1024;

/// Maximum JSON nesting depth allowed in rule and response inspection (SDE Section 6.2).
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum request target path length in bytes (SDE Section 6.2).
pub const MAX_PATH_BYTES: usize = 512;

/// Maximum JSON pointer length in bytes (SDE Section 5.1).
pub const MAX_POINTER_BYTES: usize = 128;

/// Maximum number of protected canary markers per rule (SDE Section 5.1).
pub const MAX_PROTECTED_MARKERS: usize = 8;

/// Maximum protected marker length in ASCII bytes (SDE Section 5.1).
pub const MAX_MARKER_BYTES: usize = 128;

/// Maximum identifier (`rule_key`, `actor_alias`) length in ASCII bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 64;

/// Supported rule schema version (`2` only in VerifyStack v2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "u16")]
pub enum SchemaVersion {
    V2,
}

impl SchemaVersion {
    /// Numeric representation (`2`).
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::V2 => 2,
        }
    }
}

impl From<SchemaVersion> for u16 {
    fn from(value: SchemaVersion) -> Self {
        value.as_u16()
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u16::deserialize(deserializer)?;
        match raw {
            2 => Ok(Self::V2),
            other => Err(serde::de::Error::custom(
                CoreError::UnsupportedSchemaVersion(other),
            )),
        }
    }
}

/// Supported verification rule kind (`tenant_isolation_get` only in MVP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "&'static str")]
pub enum RuleKind {
    TenantIsolationGet,
}

impl RuleKind {
    /// Canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TenantIsolationGet => "tenant_isolation_get",
        }
    }
}

impl From<RuleKind> for &'static str {
    fn from(value: RuleKind) -> Self {
        value.as_str()
    }
}

impl<'de> Deserialize<'de> for RuleKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "tenant_isolation_get" => Ok(Self::TenantIsolationGet),
            _ => Err(serde::de::Error::custom(CoreError::UnsupportedRuleKind(
                raw,
            ))),
        }
    }
}

/// Supported identity context contract (`fixture_identity_v1` in MVP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "&'static str")]
pub enum ContextContract {
    FixtureIdentityV1,
}

impl ContextContract {
    /// Canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FixtureIdentityV1 => "fixture_identity_v1",
        }
    }
}

impl From<ContextContract> for &'static str {
    fn from(value: ContextContract) -> Self {
        value.as_str()
    }
}

impl<'de> Deserialize<'de> for ContextContract {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "fixture_identity_v1" => Ok(Self::FixtureIdentityV1),
            _ => Err(serde::de::Error::custom(
                CoreError::UnsupportedContextContract(raw),
            )),
        }
    }
}

/// Validated ASCII rule identifier (`[A-Za-z0-9_-]{1,64}`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct RuleKey(String);

impl RuleKey {
    /// Parses and validates a rule key.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        validate_identifier("rule_key", raw)?;
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RuleKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated synthetic actor alias (`[A-Za-z0-9_-]{1,64}`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ActorAlias(String);

impl ActorAlias {
    /// Parses and validates an actor alias.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        validate_identifier("actor_alias", raw)?;
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ActorAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ActorAlias {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical relative API path restricted to `[A-Za-z0-9_-]+` segments separated by `/`.
///
/// Rejects absolute URLs, query strings, fragments, credentials, percent encoding,
/// dot segments, trailing/double slashes, and control characters (SDE Section 5.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct RelativePath(String);

impl RelativePath {
    /// Parses and validates a canonical relative path.
    pub fn parse(field: &'static str, raw: &str) -> Result<Self, CoreError> {
        if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
            return Err(CoreError::InvalidPath {
                field,
                reason: format!("length must be 1..={MAX_PATH_BYTES} bytes"),
            });
        }
        if !raw.starts_with('/') {
            return Err(CoreError::InvalidPath {
                field,
                reason:
                    "must start with `/` (absolute URLs and scheme-relative paths are forbidden)"
                        .to_owned(),
            });
        }
        if raw == "/" {
            return Err(CoreError::InvalidPath {
                field,
                reason: "root path `/` is missing resource segments".to_owned(),
            });
        }
        if raw.ends_with('/') {
            return Err(CoreError::InvalidPath {
                field,
                reason: "noncanonical trailing `/` is forbidden".to_owned(),
            });
        }
        if raw.contains("//") {
            return Err(CoreError::InvalidPath {
                field,
                reason: "empty `//` path segments are forbidden".to_owned(),
            });
        }
        if raw.contains('?')
            || raw.contains('#')
            || raw.contains('%')
            || raw.contains('@')
            || raw.contains('\\')
            || raw.contains(':')
        {
            return Err(CoreError::InvalidPath {
                field,
                reason: "queries, fragments, percent-encoding, credentials, colons, and backslashes are forbidden".to_owned(),
            });
        }

        for segment in raw[1..].split('/') {
            if segment.is_empty() {
                return Err(CoreError::InvalidPath {
                    field,
                    reason: "empty path segment is forbidden".to_owned(),
                });
            }
            if !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(CoreError::InvalidPath {
                    field,
                    reason: format!("segment `{segment}` must match [A-Za-z0-9_-]+"),
                });
            }
        }

        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RelativePath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse("path", &raw).map_err(serde::de::Error::custom)
    }
}

/// Validated RFC 6901 JSON Pointer bounded to 128 bytes (SDE Section 5.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct JsonPointer(String);

impl JsonPointer {
    /// Parses and validates a non-empty RFC 6901 JSON Pointer.
    pub fn parse(field: &'static str, raw: &str) -> Result<Self, CoreError> {
        if raw.is_empty() || raw.len() > MAX_POINTER_BYTES {
            return Err(CoreError::InvalidJsonPointer {
                field,
                reason: format!("length must be 1..={MAX_POINTER_BYTES} bytes"),
            });
        }
        if !raw.starts_with('/') {
            return Err(CoreError::InvalidJsonPointer {
                field,
                reason: "pointer must start with `/`".to_owned(),
            });
        }
        if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(CoreError::InvalidJsonPointer {
                field,
                reason: "control characters are forbidden".to_owned(),
            });
        }

        let bytes = raw.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            if bytes[idx] == b'~' {
                match bytes.get(idx + 1).copied() {
                    Some(b'0' | b'1') => idx += 2,
                    _ => {
                        return Err(CoreError::InvalidJsonPointer {
                            field,
                            reason:
                                "invalid `~` escape (only `~0` and `~1` are valid RFC 6901 escapes)"
                                    .to_owned(),
                        });
                    }
                }
            } else {
                idx += 1;
            }
        }

        Ok(Self(raw.to_owned()))
    }

    /// Splits the pointer into unescaped RFC 6901 reference tokens.
    pub fn tokens(&self) -> Vec<String> {
        self.0[1..]
            .split('/')
            .map(|seg| seg.replace("~1", "/").replace("~0", "~"))
            .collect()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for JsonPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for JsonPointer {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse("pointer", &raw).map_err(serde::de::Error::custom)
    }
}

/// Validated synthetic protected canary marker (`1..=128` printable ASCII chars).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SyntheticMarker(String);

impl SyntheticMarker {
    /// Parses and validates a synthetic canary marker.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw.is_empty() || raw.len() > MAX_MARKER_BYTES {
            return Err(CoreError::InvalidProtectedMarkers(format!(
                "marker length must be 1..={MAX_MARKER_BYTES} ASCII bytes"
            )));
        }
        if !raw.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(CoreError::InvalidProtectedMarkers(
                "marker must contain printable ASCII characters only".to_owned(),
            ));
        }
        if raw.trim().is_empty() {
            return Err(CoreError::InvalidProtectedMarkers(
                "marker must not be blank whitespace".to_owned(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SyntheticMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SyntheticMarker {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Expected positive-control contract (`status: 200` + expected JSON pointer value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PositiveControl {
    pub status: u16,
    pub pointer: JsonPointer,
    pub value: String,
}

impl PositiveControl {
    /// Validates semantic constraints on a positive control block.
    pub fn validate(&self, field: &'static str) -> Result<(), CoreError> {
        if self.status != 200 {
            return Err(CoreError::InvalidPositiveControl {
                field,
                reason: format!("status must be 200, got {}", self.status),
            });
        }
        if self.value.is_empty() || self.value.len() > MAX_MARKER_BYTES {
            return Err(CoreError::InvalidPositiveControl {
                field,
                reason: format!("value length must be 1..={MAX_MARKER_BYTES} bytes"),
            });
        }
        if self.value.bytes().any(|b| b < 0x20 || b == 0x7F) || self.value.trim().is_empty() {
            return Err(CoreError::InvalidPositiveControl {
                field,
                reason: "value must be non-blank and free of control characters".to_owned(),
            });
        }
        Ok(())
    }
}

/// Supported expected cross-tenant denial HTTP status codes (SDE Section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "u16")]
pub enum DenialStatus {
    Forbidden403,
    NotFound404,
}

impl DenialStatus {
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Forbidden403 => 403,
            Self::NotFound404 => 404,
        }
    }
}

impl From<DenialStatus> for u16 {
    fn from(value: DenialStatus) -> Self {
        value.as_u16()
    }
}

impl<'de> Deserialize<'de> for DenialStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u16::deserialize(deserializer)?;
        match raw {
            403 => Ok(Self::Forbidden403),
            404 => Ok(Self::NotFound404),
            other => Err(serde::de::Error::custom(
                CoreError::UnsupportedDenialStatus(other),
            )),
        }
    }
}

/// Expected structured denial contract for the cross-tenant negative probe (SDE Section 5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenialContract {
    pub status: DenialStatus,
    pub code_pointer: JsonPointer,
    pub code_value: String,
}

impl DenialContract {
    /// Validates semantic constraints on the structured denial contract.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.code_value.is_empty() || self.code_value.len() > MAX_MARKER_BYTES {
            return Err(CoreError::InvalidDenialContract {
                field: "denial.code_value",
                reason: format!("length must be 1..={MAX_MARKER_BYTES} bytes"),
            });
        }
        if self.code_value.bytes().any(|b| b < 0x20 || b == 0x7F)
            || self.code_value.trim().is_empty()
        {
            return Err(CoreError::InvalidDenialContract {
                field: "denial.code_value",
                reason: "must be non-blank and free of control characters".to_owned(),
            });
        }
        Ok(())
    }
}

fn validate_identifier(field: &'static str, raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_IDENTIFIER_BYTES {
        return Err(CoreError::InvalidIdentifier {
            field,
            reason: format!("length must be 1..={MAX_IDENTIFIER_BYTES} bytes"),
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CoreError::InvalidIdentifier {
            field,
            reason: "must match [A-Za-z0-9_-]+".to_owned(),
        });
    }
    Ok(())
}

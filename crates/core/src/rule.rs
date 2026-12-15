use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::domain::{
    ActorAlias, ContextContract, DenialContract, PositiveControl, RelativePath, RuleKey, RuleKind,
    SchemaVersion, SyntheticMarker, MAX_JSON_DEPTH, MAX_PROTECTED_MARKERS, MAX_RULE_BYTES,
};
use crate::error::CoreError;
use crate::validation::validate_strict_json_bytes;

/// Authoritative `tenant_isolation_get` v2 rule contract (SDE Section 5.1).
///
/// A validated `TenantIsolationRule` guarantees structural and semantic rule integrity.
/// It does NOT imply that an external target origin or environment has been approved by an operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantIsolationRule {
    pub schema_version: SchemaVersion,
    pub kind: RuleKind,
    pub rule_key: RuleKey,
    pub owner_actor: ActorAlias,
    pub challenger_actor: ActorAlias,
    pub owner_path: RelativePath,
    pub challenger_path: RelativePath,
    pub owner_control: PositiveControl,
    pub challenger_control: PositiveControl,
    pub denial: DenialContract,
    pub protected_markers: Vec<SyntheticMarker>,
    pub context_contract: ContextContract,
}

impl TenantIsolationRule {
    /// Parses and validates a rule JSON document from raw UTF-8 bytes.
    ///
    /// Rejects oversized inputs (>16 KiB), excessive nesting (>32), duplicate JSON object
    /// members, unknown fields, unsupported versions/kinds/statuses, equal actors, equal
    /// fixture paths, invalid paths/pointers, and invalid marker bounds.
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, CoreError> {
        validate_strict_json_bytes(raw, MAX_RULE_BYTES, MAX_JSON_DEPTH)?;
        let rule: Self = serde_json::from_slice(raw)
            .map_err(|err| CoreError::SchemaViolation(err.to_string()))?;
        rule.validate()?;
        Ok(rule)
    }

    /// Parses and validates a rule JSON document from a string slice.
    pub fn from_json_str(raw: &str) -> Result<Self, CoreError> {
        Self::from_json_bytes(raw.as_bytes())
    }

    /// Validates cross-field semantic invariants after strict deserialization.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.owner_actor == self.challenger_actor {
            return Err(CoreError::IdenticalActors);
        }
        if self.owner_path == self.challenger_path {
            return Err(CoreError::IdenticalPaths);
        }

        crate::rule::validate_controls_and_markers(
            &self.owner_control,
            &self.challenger_control,
            &self.denial,
            &self.protected_markers,
        )?;

        Ok(())
    }

    /// Derives the forbidden cross-tenant target path directly from `owner_path` (SDE Section 5.1).
    ///
    /// Cross-tenant paths cannot be independently configured in the rule contract.
    pub fn cross_path(&self) -> &RelativePath {
        &self.owner_path
    }
}

/// Validates owner/challenger controls, denial contract, and protected marker invariants.
pub(crate) fn validate_controls_and_markers(
    owner_control: &PositiveControl,
    challenger_control: &PositiveControl,
    denial: &DenialContract,
    protected_markers: &[SyntheticMarker],
) -> Result<(), CoreError> {
    owner_control.validate("owner_control")?;
    challenger_control.validate("challenger_control")?;
    denial.validate()?;

    if protected_markers.is_empty() || protected_markers.len() > MAX_PROTECTED_MARKERS {
        return Err(CoreError::InvalidProtectedMarkers(format!(
            "protected_markers must contain 1..={MAX_PROTECTED_MARKERS} entries"
        )));
    }

    let mut seen = HashSet::new();
    for marker in protected_markers {
        if !seen.insert(marker.as_str()) {
            return Err(CoreError::InvalidProtectedMarkers(format!(
                "duplicate protected marker `{}`",
                marker.as_str()
            )));
        }
    }

    Ok(())
}

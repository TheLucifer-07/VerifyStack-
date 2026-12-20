use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;
use vs_core::{
    validate_strict_json_bytes, CoreError, ReasonCode, VerificationOutcome, MAX_JSON_DEPTH,
};

use crate::canonical::{canonicalize_serializable, EvidenceError, MAX_SAFE_CANONICAL_INT};
use crate::hash::sha256_hex;

/// Maximum serialized byte size of an evidence manifest or envelope (64 KiB, matching SQL `run_results`).
pub const MAX_EVIDENCE_BYTES: usize = 64 * 1024;

/// Canonicalization algorithm identifier recorded in `EvidenceEnvelope`.
pub const CANONICAL_ALGORITHM_RFC8785_JCS: &str = "RFC8785-JCS";

/// Digest algorithm identifier recorded in `EvidenceEnvelope`.
pub const DIGEST_ALGORITHM_SHA256: &str = "SHA-256";

/// Signing status value for unsigned evidence envelopes.
pub const SIGNING_STATUS_UNSIGNED: &str = "unsigned";

/// Signing status value for signed evidence envelopes.
pub const SIGNING_STATUS_SIGNED: &str = "signed";

const SECRET_OR_CANARY_PATTERNS: [&str; 5] = [
    "bearer ",
    "synthetic-local-",
    "vs_ci_",
    "vs_run_",
    "authorization:",
];

/// Errors produced when parsing, validating, sealing, or verifying evidence manifests and envelopes.
#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("strict JSON validation failed: {0}")]
    Core(#[from] CoreError),

    #[error("JSON deserialization failed: {0}")]
    Deserialization(#[from] serde_json::Error),

    #[error("canonicalization failed: {0}")]
    Canonical(#[from] EvidenceError),

    #[error("evidence payload exceeds maximum size of {max_bytes} bytes (got {actual_bytes})")]
    PayloadTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },

    #[error("unsupported manifest schema_version `{0}`; only schema_version 2 is supported")]
    UnsupportedSchemaVersion(u16),

    #[error("invalid 64-character lowercase hex SHA-256 in `{field}`")]
    InvalidSha256 { field: &'static str },

    #[error("invalid digest format in `{field}`")]
    InvalidDigest { field: &'static str },

    #[error("invalid RFC 3339 timestamp in `{field}`: {detail}")]
    InvalidTimestamp { field: &'static str, detail: String },

    #[error("completed_at timestamp precedes started_at timestamp")]
    CompletedBeforeStarted,

    #[error("disallowed secret or canary pattern detected in `{field}`")]
    SecretOrCanaryPattern { field: &'static str },

    #[error("invalid field `{field}`: {reason}")]
    InvalidField { field: &'static str, reason: String },

    #[error("evidence hash mismatch: expected `{expected}`, computed `{actual}`")]
    HashMismatch { expected: String, actual: String },

    #[error("unsupported envelope `{field}` value `{value}`")]
    UnsupportedEnvelopeAlgorithm { field: &'static str, value: String },

    #[error("invalid envelope signing_status `{0}`; expected `unsigned` or `signed`")]
    InvalidSigningStatus(String),
}

/// Provenance classification for the tested deployment artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceKind {
    Verified,
    LocalUntrusted,
    CallerDeclared,
}

impl ProvenanceKind {
    /// Returns the canonical snake_case wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::LocalUntrusted => "local_untrusted",
            Self::CallerDeclared => "caller_declared",
        }
    }

    /// Returns `true` only when provenance is backed by a trusted deployment controller.
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// Deployment artifact metadata bound into an `EvidenceManifestV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentEvidenceMeta {
    pub deployment_id: Option<Uuid>,
    pub artifact_digest: String,
    pub revision: String,
    pub provenance: ProvenanceKind,
}

/// Cedar policy evaluation binding captured alongside verification evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarEvidenceBinding {
    pub policy_id: Option<Uuid>,
    pub policy_key: String,
    pub policy_version: i32,
    pub policy_sha256: String,
    pub owner_decision: String,
    pub challenger_own_decision: String,
    pub cross_tenant_decision: String,
    pub diagnostics_clean: bool,
}

/// Boolean summary of pre/post verification context invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceContextSummary {
    pub pre_valid: bool,
    pub post_valid: bool,
    pub distinct_tenants: bool,
    pub revision_stable: bool,
}

/// Redacted, fixed-schema probe observation entry recorded in `EvidenceManifestV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceObservationEntry {
    pub ordinal: u8,
    pub status: u16,
    pub control_ok: Option<bool>,
    pub denial_match: Option<bool>,
    pub protected_marker_seen: Option<bool>,
    pub complete: bool,
    pub latency_ms: u64,
    pub failure_kind: Option<String>,
}

/// Canonical redacted evidence manifest (`schema_version = 2`, SDE Section 9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceManifestV2 {
    pub schema_version: u16,
    pub run_id: Uuid,
    pub project_id: Uuid,
    pub rule_version_id: Uuid,
    pub rule_sha256: String,
    pub plan_sha256: String,
    pub target_version_id: Uuid,
    pub actor_versions: [Uuid; 2],
    pub deployment: DeploymentEvidenceMeta,
    pub fixture_revision: String,
    pub runner_image_digest: String,
    pub cedar: Option<CedarEvidenceBinding>,
    pub context: EvidenceContextSummary,
    pub observations: Vec<EvidenceObservationEntry>,
    pub outcome: VerificationOutcome,
    pub reason: ReasonCode,
    pub observed_violation: bool,
    pub scope: String,
    pub started_at: String,
    pub completed_at: String,
}

/// Outer tamper-detection and signing metadata envelope wrapping an `EvidenceManifestV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEnvelope {
    pub manifest: EvidenceManifestV2,
    pub evidence_hash: String,
    pub canonical_algorithm: String,
    pub digest_algorithm: String,
    pub signing_status: String,
}

/// Returns `true` if `value` is a valid 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` if `value` is either a 64-character lowercase hex digest or `sha256:<64-hex>`.
pub fn is_valid_digest(value: &str) -> bool {
    if is_valid_sha256_hex(value) {
        return true;
    }
    value
        .strip_prefix("sha256:")
        .is_some_and(is_valid_sha256_hex)
}

/// Returns `true` if `raw` contains any forbidden secret or local-canary pattern (case-insensitive).
pub fn contains_secret_or_canary_pattern(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    SECRET_OR_CANARY_PATTERNS
        .iter()
        .any(|pattern| lower.contains(pattern))
}

impl EvidenceManifestV2 {
    /// Validates schema version, SHA-256 hashes, timestamps, bounds, redaction, and invariants.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != 2 {
            return Err(ManifestError::UnsupportedSchemaVersion(self.schema_version));
        }

        validate_sha256_hex("rule_sha256", &self.rule_sha256)?;
        validate_sha256_hex("plan_sha256", &self.plan_sha256)?;

        validate_digest(
            "deployment.artifact_digest",
            &self.deployment.artifact_digest,
        )?;
        validate_safe_text("deployment.revision", &self.deployment.revision, 1, 128)?;
        validate_safe_text("fixture_revision", &self.fixture_revision, 1, 128)?;
        validate_digest("runner_image_digest", &self.runner_image_digest)?;

        if let Some(cedar) = &self.cedar {
            validate_policy_key("cedar.policy_key", &cedar.policy_key)?;
            if cedar.policy_version < 1 {
                return Err(ManifestError::InvalidField {
                    field: "cedar.policy_version",
                    reason: "policy_version must be >= 1".to_owned(),
                });
            }
            validate_sha256_hex("cedar.policy_sha256", &cedar.policy_sha256)?;
            validate_safe_text("cedar.owner_decision", &cedar.owner_decision, 1, 32)?;
            validate_safe_text(
                "cedar.challenger_own_decision",
                &cedar.challenger_own_decision,
                1,
                32,
            )?;
            validate_safe_text(
                "cedar.cross_tenant_decision",
                &cedar.cross_tenant_decision,
                1,
                32,
            )?;
        }

        if self.observations.len() > 5 {
            return Err(ManifestError::InvalidField {
                field: "observations",
                reason: "observations must contain at most 5 entries".to_owned(),
            });
        }

        let mut seen_ordinals = BTreeSet::new();
        for obs in &self.observations {
            if !(1..=5).contains(&obs.ordinal) {
                return Err(ManifestError::InvalidField {
                    field: "observations.ordinal",
                    reason: "ordinal must be in 1..=5".to_owned(),
                });
            }
            if !seen_ordinals.insert(obs.ordinal) {
                return Err(ManifestError::InvalidField {
                    field: "observations.ordinal",
                    reason: "duplicate probe ordinal".to_owned(),
                });
            }
            if obs.status == 0 {
                if obs.failure_kind.is_none() {
                    return Err(ManifestError::InvalidField {
                        field: "observations.status",
                        reason: "status 0 requires failure_kind".to_owned(),
                    });
                }
            } else if !(100..=599).contains(&obs.status) {
                return Err(ManifestError::InvalidField {
                    field: "observations.status",
                    reason: "HTTP status must be in 100..=599 (or 0 with failure_kind)".to_owned(),
                });
            }
            if obs.latency_ms > MAX_SAFE_CANONICAL_INT as u64 {
                return Err(ManifestError::Canonical(
                    EvidenceError::IntegerOutOfInteroperableRange,
                ));
            }
            if let Some(fk) = &obs.failure_kind {
                validate_safe_text("observations.failure_kind", fk, 1, 64)?;
            }
        }

        if self.outcome == VerificationOutcome::Pass {
            if self.observed_violation {
                return Err(ManifestError::InvalidField {
                    field: "observed_violation",
                    reason: "PASS manifest cannot record observed_violation = true".to_owned(),
                });
            }
            if !(self.context.pre_valid
                && self.context.post_valid
                && self.context.distinct_tenants
                && self.context.revision_stable)
            {
                return Err(ManifestError::InvalidField {
                    field: "context",
                    reason: "PASS manifest requires all context invariants to be true".to_owned(),
                });
            }
            if self.actor_versions[0] == self.actor_versions[1] {
                return Err(ManifestError::InvalidField {
                    field: "actor_versions",
                    reason: "PASS manifest requires distinct owner and challenger actor_versions"
                        .to_owned(),
                });
            }
        }

        validate_safe_text("scope", &self.scope, 1, 512)?;

        let started = OffsetDateTime::parse(&self.started_at, &Rfc3339).map_err(|err| {
            ManifestError::InvalidTimestamp {
                field: "started_at",
                detail: err.to_string(),
            }
        })?;
        let completed = OffsetDateTime::parse(&self.completed_at, &Rfc3339).map_err(|err| {
            ManifestError::InvalidTimestamp {
                field: "completed_at",
                detail: err.to_string(),
            }
        })?;
        if completed < started {
            return Err(ManifestError::CompletedBeforeStarted);
        }

        // Defense-in-depth: also ensure canonical JSON fits size bounds and has zero leaked secrets.
        let canonical = canonicalize_serializable(self)?;
        if canonical.len() > MAX_EVIDENCE_BYTES {
            return Err(ManifestError::PayloadTooLarge {
                max_bytes: MAX_EVIDENCE_BYTES,
                actual_bytes: canonical.len(),
            });
        }
        if contains_secret_or_canary_pattern(&canonical) {
            return Err(ManifestError::SecretOrCanaryPattern { field: "manifest" });
        }

        Ok(())
    }

    /// Parses and validates an `EvidenceManifestV2` from strict RFC 8259 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ManifestError> {
        validate_strict_json_bytes(bytes, MAX_EVIDENCE_BYTES, MAX_JSON_DEPTH)?;
        let raw_text = std::str::from_utf8(bytes).map_err(|err| CoreError::MalformedJson {
            offset: err.valid_up_to(),
            detail: "invalid UTF-8 sequence".to_owned(),
        })?;
        if contains_secret_or_canary_pattern(raw_text) {
            return Err(ManifestError::SecretOrCanaryPattern { field: "raw_json" });
        }
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Returns `(canonical_rfc8785_json, sha256_hex)` for the validated manifest.
    pub fn canonical_json_and_hash(&self) -> Result<(String, String), ManifestError> {
        self.validate()?;
        let canonical = canonicalize_serializable(self)?;
        if canonical.len() > MAX_EVIDENCE_BYTES {
            return Err(ManifestError::PayloadTooLarge {
                max_bytes: MAX_EVIDENCE_BYTES,
                actual_bytes: canonical.len(),
            });
        }
        if contains_secret_or_canary_pattern(&canonical) {
            return Err(ManifestError::SecretOrCanaryPattern { field: "manifest" });
        }
        let digest = sha256_hex(canonical.as_bytes());
        Ok((canonical, digest))
    }
}

impl EvidenceEnvelope {
    /// Validates and seals an `EvidenceManifestV2` into an unsigned `EvidenceEnvelope`.
    pub fn seal(manifest: EvidenceManifestV2) -> Result<Self, ManifestError> {
        let (_, evidence_hash) = manifest.canonical_json_and_hash()?;
        Ok(Self {
            manifest,
            evidence_hash,
            canonical_algorithm: CANONICAL_ALGORITHM_RFC8785_JCS.to_owned(),
            digest_algorithm: DIGEST_ALGORITHM_SHA256.to_owned(),
            signing_status: SIGNING_STATUS_UNSIGNED.to_owned(),
        })
    }

    /// Verifies envelope algorithms, signing status, manifest invariants, and SHA-256 integrity.
    pub fn verify(&self) -> Result<(), ManifestError> {
        if self.canonical_algorithm != CANONICAL_ALGORITHM_RFC8785_JCS {
            return Err(ManifestError::UnsupportedEnvelopeAlgorithm {
                field: "canonical_algorithm",
                value: self.canonical_algorithm.clone(),
            });
        }
        if self.digest_algorithm != DIGEST_ALGORITHM_SHA256 {
            return Err(ManifestError::UnsupportedEnvelopeAlgorithm {
                field: "digest_algorithm",
                value: self.digest_algorithm.clone(),
            });
        }
        if self.signing_status != SIGNING_STATUS_UNSIGNED
            && self.signing_status != SIGNING_STATUS_SIGNED
        {
            return Err(ManifestError::InvalidSigningStatus(
                self.signing_status.clone(),
            ));
        }
        validate_sha256_hex("evidence_hash", &self.evidence_hash)?;

        let (_, actual_hash) = self.manifest.canonical_json_and_hash()?;
        if actual_hash != self.evidence_hash {
            return Err(ManifestError::HashMismatch {
                expected: self.evidence_hash.clone(),
                actual: actual_hash,
            });
        }
        Ok(())
    }

    /// Parses and verifies an `EvidenceEnvelope` from strict RFC 8259 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ManifestError> {
        validate_strict_json_bytes(bytes, MAX_EVIDENCE_BYTES, MAX_JSON_DEPTH)?;
        let raw_text = std::str::from_utf8(bytes).map_err(|err| CoreError::MalformedJson {
            offset: err.valid_up_to(),
            detail: "invalid UTF-8 sequence".to_owned(),
        })?;
        if contains_secret_or_canary_pattern(raw_text) {
            return Err(ManifestError::SecretOrCanaryPattern { field: "raw_json" });
        }
        let envelope: Self = serde_json::from_slice(bytes)?;
        envelope.verify()?;
        Ok(envelope)
    }
}

fn validate_sha256_hex(field: &'static str, value: &str) -> Result<(), ManifestError> {
    if contains_secret_or_canary_pattern(value) {
        return Err(ManifestError::SecretOrCanaryPattern { field });
    }
    if !is_valid_sha256_hex(value) {
        return Err(ManifestError::InvalidSha256 { field });
    }
    Ok(())
}

fn validate_digest(field: &'static str, value: &str) -> Result<(), ManifestError> {
    if contains_secret_or_canary_pattern(value) {
        return Err(ManifestError::SecretOrCanaryPattern { field });
    }
    if !is_valid_digest(value) {
        return Err(ManifestError::InvalidDigest { field });
    }
    Ok(())
}

fn validate_policy_key(field: &'static str, value: &str) -> Result<(), ManifestError> {
    if contains_secret_or_canary_pattern(value) {
        return Err(ManifestError::SecretOrCanaryPattern { field });
    }
    if value.is_empty() || value.len() > 128 {
        return Err(ManifestError::InvalidField {
            field,
            reason: "policy_key length must be 1..=128 bytes".to_owned(),
        });
    }
    if !value
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b':' | b'-'))
    {
        return Err(ManifestError::InvalidField {
            field,
            reason: "policy_key contains disallowed characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_safe_text(
    field: &'static str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), ManifestError> {
    if contains_secret_or_canary_pattern(value) {
        return Err(ManifestError::SecretOrCanaryPattern { field });
    }
    if value.len() < min_len || value.len() > max_len {
        return Err(ManifestError::InvalidField {
            field,
            reason: format!("length must be between {min_len} and {max_len} bytes"),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ManifestError::InvalidField {
            field,
            reason: "control characters are disallowed".to_owned(),
        });
    }
    Ok(())
}

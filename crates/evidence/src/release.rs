use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vs_core::VerificationOutcome;

use crate::manifest::{is_valid_digest, is_valid_sha256_hex, EvidenceEnvelope, ProvenanceKind};

/// Guarantee registry state for a mandatory rule (`docs/VerifyStack_SDE_v2.0.md` Section 9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegistryRuleState {
    NotTested,
    Queued,
    Running,
    Pass,
    Fail,
    Inconclusive,
    Error,
    Stale,
}

impl RegistryRuleState {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` registry state string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotTested => "NOT_TESTED",
            Self::Queued => "QUEUED",
            Self::Running => "RUNNING",
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Error => "ERROR",
            Self::Stale => "STALE",
        }
    }

    /// Returns `true` for every registry state other than `PASS`.
    pub const fn blocks_release(self) -> bool {
        !matches!(self, Self::Pass)
    }
}

/// Final release-gate decision for a deployment candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReleaseDecision {
    Promotable,
    Blocked,
}

impl ReleaseDecision {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` decision string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Promotable => "PROMOTABLE",
            Self::Blocked => "BLOCKED",
        }
    }

    /// Returns `true` only when release promotion is allowed.
    pub const fn is_promotable(self) -> bool {
        matches!(self, Self::Promotable)
    }
}

/// Snapshotted mandatory rule expectation required before promoting a deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandatoryRuleExpectation {
    pub rule_version_id: Uuid,
    pub rule_key: String,
    pub rule_sha256: String,
    pub rule_approved: bool,
    pub expected_cedar_policy_id: Option<Uuid>,
    pub expected_cedar_policy_sha256: Option<String>,
}

/// Persisted run and evidence record evaluated against a `MandatoryRuleExpectation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRunEvidenceRecord {
    pub run_id: Uuid,
    pub rule_version_id: Uuid,
    pub state: RegistryRuleState,
    pub is_synthetic: bool,
    pub completed_at: Option<String>,
    pub signature_present: bool,
    pub signature_verified: bool,
    pub envelope: Option<EvidenceEnvelope>,
}

/// Complete policy input evaluated deterministically by `evaluate_release_gate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePolicyInput {
    pub project_id: Uuid,
    pub deployment_id: Uuid,
    pub target_version_id: Uuid,
    pub artifact_digest: String,
    pub deployment_provenance: ProvenanceKind,
    pub deployment_is_synthetic: bool,
    pub target_approved: bool,
    pub require_signature: bool,
    pub freshness_window_secs: i64,
    pub evaluated_at: String,
    pub mandatory_rules: Vec<MandatoryRuleExpectation>,
    pub records: Vec<RuleRunEvidenceRecord>,
}

/// Per-rule coverage entry reported by `evaluate_release_gate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCoverageEntry {
    pub rule_version_id: Uuid,
    pub rule_key: String,
    pub rule_sha256: String,
    pub state: RegistryRuleState,
    pub run_id: Option<Uuid>,
    pub evidence_hash: Option<String>,
    pub age_secs: Option<i64>,
    pub blocks_release: bool,
    pub blocking_reasons: Vec<String>,
}

/// Deterministic release-gate report for a deployment candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseGateReport {
    pub project_id: Uuid,
    pub deployment_id: Uuid,
    pub target_version_id: Uuid,
    pub artifact_digest: String,
    pub decision: ReleaseDecision,
    pub mandatory_rule_count: usize,
    pub passing_rule_count: usize,
    pub blocking_reasons: Vec<String>,
    pub coverage: Vec<RuleCoverageEntry>,
}

/// Deterministically evaluates whether a deployment satisfies all release-gate invariants.
pub fn evaluate_release_gate(input: &ReleasePolicyInput) -> ReleaseGateReport {
    let mut blocking_reasons = Vec::new();

    if input.mandatory_rules.is_empty() {
        blocking_reasons.push("mandatory_rules set is empty".to_owned());
    }
    if input.deployment_is_synthetic {
        blocking_reasons.push("deployment is marked synthetic".to_owned());
    }
    if !input.deployment_provenance.is_verified() {
        blocking_reasons.push(format!(
            "deployment provenance `{}` is not verified",
            input.deployment_provenance.as_str()
        ));
    }
    if !input.target_approved {
        blocking_reasons.push("target approval is missing or revoked".to_owned());
    }
    if !is_valid_digest(&input.artifact_digest) {
        blocking_reasons.push("deployment artifact_digest is invalid".to_owned());
    }
    if input.freshness_window_secs <= 0 {
        blocking_reasons.push("freshness_window_secs must be positive".to_owned());
    }

    let evaluated_at_dt = match OffsetDateTime::parse(&input.evaluated_at, &Rfc3339) {
        Ok(dt) => Some(dt),
        Err(err) => {
            blocking_reasons.push(format!("evaluated_at is not valid RFC 3339: {err}"));
            None
        }
    };

    let mut coverage = Vec::with_capacity(input.mandatory_rules.len());
    let mut passing_rule_count = 0usize;

    for rule in &input.mandatory_rules {
        let entry = evaluate_rule_coverage(input, rule, evaluated_at_dt);
        for reason in &entry.blocking_reasons {
            blocking_reasons.push(format!("rule `{}`: {reason}", rule.rule_key));
        }
        if !entry.blocks_release && entry.state == RegistryRuleState::Pass {
            passing_rule_count += 1;
        }
        coverage.push(entry);
    }

    let decision = if blocking_reasons.is_empty()
        && !input.mandatory_rules.is_empty()
        && coverage
            .iter()
            .all(|entry| !entry.blocks_release && entry.state == RegistryRuleState::Pass)
    {
        ReleaseDecision::Promotable
    } else {
        ReleaseDecision::Blocked
    };

    ReleaseGateReport {
        project_id: input.project_id,
        deployment_id: input.deployment_id,
        target_version_id: input.target_version_id,
        artifact_digest: input.artifact_digest.clone(),
        decision,
        mandatory_rule_count: input.mandatory_rules.len(),
        passing_rule_count,
        blocking_reasons,
        coverage,
    }
}

fn evaluate_rule_coverage(
    input: &ReleasePolicyInput,
    rule: &MandatoryRuleExpectation,
    evaluated_at_dt: Option<OffsetDateTime>,
) -> RuleCoverageEntry {
    let mut rule_reasons = Vec::new();

    if !is_valid_sha256_hex(&rule.rule_sha256) {
        rule_reasons.push("mandatory rule_sha256 is invalid".to_owned());
    }
    if !rule.rule_approved {
        rule_reasons.push("rule approval is missing or revoked".to_owned());
    }
    if let Some(exp_cedar_sha) = &rule.expected_cedar_policy_sha256 {
        if !is_valid_sha256_hex(exp_cedar_sha) {
            rule_reasons.push("expected_cedar_policy_sha256 is invalid".to_owned());
        }
    }

    let Some(record) = select_record_for_rule(input, rule.rule_version_id) else {
        rule_reasons.push("missing evidence record for mandatory rule".to_owned());
        return RuleCoverageEntry {
            rule_version_id: rule.rule_version_id,
            rule_key: rule.rule_key.clone(),
            rule_sha256: rule.rule_sha256.clone(),
            state: RegistryRuleState::NotTested,
            run_id: None,
            evidence_hash: None,
            age_secs: None,
            blocks_release: true,
            blocking_reasons: rule_reasons,
        };
    };

    let mut state = record.state;
    let evidence_hash = record
        .envelope
        .as_ref()
        .map(|env| env.evidence_hash.clone());
    let mut age_secs = None;

    if record.is_synthetic {
        rule_reasons.push("synthetic evidence cannot satisfy release gate".to_owned());
    }

    match record.state {
        RegistryRuleState::NotTested => rule_reasons.push("rule is not tested".to_owned()),
        RegistryRuleState::Queued => {
            rule_reasons.push("verification run is still queued".to_owned())
        }
        RegistryRuleState::Running => {
            rule_reasons.push("verification run is still running".to_owned())
        }
        RegistryRuleState::Fail => rule_reasons.push("verification outcome is FAIL".to_owned()),
        RegistryRuleState::Inconclusive => {
            rule_reasons.push("verification outcome is INCONCLUSIVE".to_owned())
        }
        RegistryRuleState::Error => rule_reasons.push("verification outcome is ERROR".to_owned()),
        RegistryRuleState::Stale => rule_reasons.push("evidence is marked STALE".to_owned()),
        RegistryRuleState::Pass => {}
    }

    if let Some(envelope) = &record.envelope {
        if let Err(err) = envelope.verify() {
            rule_reasons.push(format!("invalid or tampered evidence envelope: {err}"));
            if state == RegistryRuleState::Pass {
                state = RegistryRuleState::Error;
            }
        } else {
            verify_envelope_bindings(input, rule, record, envelope, &mut state, &mut rule_reasons);
        }
    } else if record.state == RegistryRuleState::Pass {
        rule_reasons.push("missing evidence envelope for PASS record".to_owned());
        state = RegistryRuleState::Error;
    }

    if record.state == RegistryRuleState::Pass {
        if input.require_signature {
            let signed_status_ok = record
                .envelope
                .as_ref()
                .is_some_and(|env| env.signing_status == "signed");
            if !(record.signature_present && record.signature_verified && signed_status_ok) {
                rule_reasons.push("required evidence signature missing or unverified".to_owned());
            }
        }

        let freshness_result = evaluate_freshness(
            evaluated_at_dt,
            input.freshness_window_secs,
            record.completed_at.as_deref(),
            record
                .envelope
                .as_ref()
                .map(|env| env.manifest.completed_at.as_str()),
        );
        age_secs = freshness_result.age_secs;
        if let Some(stale_reason) = freshness_result.stale_reason {
            state = RegistryRuleState::Stale;
            rule_reasons.push(stale_reason);
        }
    }

    let blocks_release = !rule_reasons.is_empty() || state.blocks_release();

    RuleCoverageEntry {
        rule_version_id: rule.rule_version_id,
        rule_key: rule.rule_key.clone(),
        rule_sha256: rule.rule_sha256.clone(),
        state,
        run_id: Some(record.run_id),
        evidence_hash,
        age_secs,
        blocks_release,
        blocking_reasons: rule_reasons,
    }
}

fn verify_envelope_bindings(
    input: &ReleasePolicyInput,
    rule: &MandatoryRuleExpectation,
    record: &RuleRunEvidenceRecord,
    envelope: &EvidenceEnvelope,
    state: &mut RegistryRuleState,
    reasons: &mut Vec<String>,
) {
    let manifest = &envelope.manifest;

    if manifest.outcome != VerificationOutcome::Pass {
        reasons.push(format!(
            "manifest outcome `{}` is not PASS",
            manifest.outcome.as_str()
        ));
        *state = match manifest.outcome {
            VerificationOutcome::Pass => RegistryRuleState::Pass,
            VerificationOutcome::Fail => RegistryRuleState::Fail,
            VerificationOutcome::Inconclusive => RegistryRuleState::Inconclusive,
            VerificationOutcome::Error => RegistryRuleState::Error,
        };
    }

    if manifest.observed_violation {
        reasons.push("manifest records observed_violation = true".to_owned());
    }
    if manifest.run_id != record.run_id {
        reasons.push("manifest run_id does not match evidence record run_id".to_owned());
    }
    if manifest.rule_version_id != rule.rule_version_id {
        reasons.push("manifest rule_version_id does not match mandatory rule".to_owned());
    }
    if manifest.project_id != input.project_id {
        reasons.push("manifest project_id mismatch".to_owned());
    }
    if manifest.deployment.deployment_id != Some(input.deployment_id) {
        reasons.push("manifest deployment_id mismatch".to_owned());
    }
    if manifest.deployment.artifact_digest != input.artifact_digest {
        reasons.push("manifest artifact_digest mismatch".to_owned());
    }
    if !manifest.deployment.provenance.is_verified() {
        reasons.push(format!(
            "manifest deployment provenance `{}` is not verified",
            manifest.deployment.provenance.as_str()
        ));
    }
    if manifest.target_version_id != input.target_version_id {
        reasons.push("manifest target_version_id mismatch".to_owned());
    }
    if manifest.rule_sha256 != rule.rule_sha256 {
        reasons.push("manifest rule_sha256 mismatch".to_owned());
    }

    let cedar_expected =
        rule.expected_cedar_policy_id.is_some() || rule.expected_cedar_policy_sha256.is_some();
    if cedar_expected && manifest.cedar.is_none() {
        reasons.push("manifest is missing required cedar policy binding".to_owned());
    }
    if let Some(cedar) = &manifest.cedar {
        if let Some(expected_id) = rule.expected_cedar_policy_id {
            if cedar.policy_id != Some(expected_id) {
                reasons.push("cedar policy_id mismatch".to_owned());
            }
        }
        if let Some(expected_sha) = &rule.expected_cedar_policy_sha256 {
            if cedar.policy_sha256 != *expected_sha {
                reasons.push("cedar policy_sha256 mismatch".to_owned());
            }
        }
        if !cedar.diagnostics_clean {
            reasons.push("cedar diagnostics are not clean".to_owned());
        }
        if !cedar.owner_decision.eq_ignore_ascii_case("allow") {
            reasons.push("cedar owner_decision must be allow".to_owned());
        }
        if !cedar.challenger_own_decision.eq_ignore_ascii_case("allow") {
            reasons.push("cedar challenger_own_decision must be allow".to_owned());
        }
        if !cedar.cross_tenant_decision.eq_ignore_ascii_case("deny") {
            reasons.push("cedar cross_tenant_decision must be deny".to_owned());
        }
    }
}

struct FreshnessEvaluation {
    age_secs: Option<i64>,
    stale_reason: Option<String>,
}

fn evaluate_freshness(
    evaluated_at_dt: Option<OffsetDateTime>,
    freshness_window_secs: i64,
    record_completed_at: Option<&str>,
    manifest_completed_at: Option<&str>,
) -> FreshnessEvaluation {
    let Some(now_dt) = evaluated_at_dt else {
        return FreshnessEvaluation {
            age_secs: None,
            stale_reason: Some("cannot evaluate freshness without valid evaluated_at".to_owned()),
        };
    };

    let Some(primary_ts) = record_completed_at.or(manifest_completed_at) else {
        return FreshnessEvaluation {
            age_secs: None,
            stale_reason: Some("missing completed_at timestamp for freshness check".to_owned()),
        };
    };

    let primary_dt = match OffsetDateTime::parse(primary_ts, &Rfc3339) {
        Ok(dt) => dt,
        Err(err) => {
            return FreshnessEvaluation {
                age_secs: None,
                stale_reason: Some(format!("invalid completed_at timestamp: {err}")),
            };
        }
    };

    let delta = now_dt - primary_dt;
    let age_secs = Some(delta.whole_seconds());

    if delta < Duration::ZERO {
        return FreshnessEvaluation {
            age_secs,
            stale_reason: Some("evidence completed_at is in the future (negative age)".to_owned()),
        };
    }

    if freshness_window_secs <= 0 || delta > Duration::seconds(freshness_window_secs) {
        return FreshnessEvaluation {
            age_secs,
            stale_reason: Some(format!(
                "evidence age ({}s) exceeds freshness window ({}s)",
                delta.whole_seconds(),
                freshness_window_secs
            )),
        };
    }

    // If both record and manifest completed_at are present, verify manifest timestamp is also fresh.
    if let (Some(_), Some(manifest_ts)) = (record_completed_at, manifest_completed_at) {
        match OffsetDateTime::parse(manifest_ts, &Rfc3339) {
            Ok(manifest_dt) => {
                let manifest_delta = now_dt - manifest_dt;
                if manifest_delta < Duration::ZERO {
                    return FreshnessEvaluation {
                        age_secs,
                        stale_reason: Some(
                            "manifest completed_at is in the future (negative age)".to_owned(),
                        ),
                    };
                }
                if manifest_delta > Duration::seconds(freshness_window_secs) {
                    return FreshnessEvaluation {
                        age_secs,
                        stale_reason: Some(
                            "manifest completed_at exceeds freshness window".to_owned(),
                        ),
                    };
                }
            }
            Err(err) => {
                return FreshnessEvaluation {
                    age_secs,
                    stale_reason: Some(format!("invalid manifest completed_at timestamp: {err}")),
                };
            }
        }
    }

    FreshnessEvaluation {
        age_secs,
        stale_reason: None,
    }
}

fn select_record_for_rule(
    input: &ReleasePolicyInput,
    rule_version_id: Uuid,
) -> Option<&RuleRunEvidenceRecord> {
    let mut best: Option<&RuleRunEvidenceRecord> = None;

    for candidate in input
        .records
        .iter()
        .filter(|rec| rec.rule_version_id == rule_version_id)
    {
        best = match best {
            None => Some(candidate),
            Some(current) => {
                if record_sort_key(input, candidate) > record_sort_key(input, current) {
                    Some(candidate)
                } else {
                    Some(current)
                }
            }
        };
    }

    best
}

fn record_sort_key(
    input: &ReleasePolicyInput,
    record: &RuleRunEvidenceRecord,
) -> (bool, bool, i128) {
    let matches_deployment = record
        .envelope
        .as_ref()
        .is_some_and(|env| env.manifest.deployment.deployment_id == Some(input.deployment_id));
    let ts_str = record.completed_at.as_deref().or_else(|| {
        record
            .envelope
            .as_ref()
            .map(|env| env.manifest.completed_at.as_str())
    });
    let parsed_nanos = ts_str
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
        .map(|dt| dt.unix_timestamp_nanos());

    (
        matches_deployment,
        parsed_nanos.is_some(),
        parsed_nanos.unwrap_or(i128::MIN),
    )
}

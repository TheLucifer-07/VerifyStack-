use serde::{Deserialize, Serialize};

use crate::domain::{
    ActorAlias, ContextContract, DenialContract, PositiveControl, RelativePath, RuleKey, RuleKind,
    SchemaVersion, SyntheticMarker,
};
use crate::error::CoreError;
use crate::rule::TenantIsolationRule;

/// HTTP method supported by VerifyStack v2.0 probes (`GET` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
}

/// Ordered role of each of the five probes in `tenant_isolation_get` (SDE Section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProbeKind {
    PositiveOwnerControl,
    PositiveChallengerControl,
    NegativeCrossTenant,
    PostOwnerControl,
    PostChallengerControl,
}

impl ProbeKind {
    /// Returns the expected ordinal (`1..=5`) for this probe kind.
    pub const fn expected_ordinal(self) -> u8 {
        match self {
            Self::PositiveOwnerControl => 1,
            Self::PositiveChallengerControl => 2,
            Self::NegativeCrossTenant => 3,
            Self::PostOwnerControl => 4,
            Self::PostChallengerControl => 5,
        }
    }

    /// Returns `true` when this probe is a positive control (`P1`, `P2`, `P4`, `P5`).
    pub const fn is_positive_control(self) -> bool {
        !matches!(self, Self::NegativeCrossTenant)
    }
}

/// Single immutable probe step derived from a validated rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeStep {
    pub ordinal: u8,
    pub kind: ProbeKind,
    pub actor: ActorAlias,
    pub method: HttpMethod,
    pub path: RelativePath,
    pub expected_status: u16,
    pub mandatory_before_negative: bool,
    pub mandatory_for_pass: bool,
}

/// Deterministic five-probe execution plan compiled from a validated `TenantIsolationRule`.
///
/// Pre-context and post-context validations are mandatory bounded operations outside the
/// five data-probe count (SDE Section 5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPlan {
    pub schema_version: SchemaVersion,
    pub kind: RuleKind,
    pub rule_key: RuleKey,
    pub rule_sha256: Option<String>,
    pub owner_actor: ActorAlias,
    pub challenger_actor: ActorAlias,
    pub owner_path: RelativePath,
    pub challenger_path: RelativePath,
    pub cross_path: RelativePath,
    pub owner_control: PositiveControl,
    pub challenger_control: PositiveControl,
    pub denial: DenialContract,
    pub protected_markers: Vec<SyntheticMarker>,
    pub context_contract: ContextContract,
    pub pre_context_required: bool,
    pub post_context_required: bool,
    pub probes: [ProbeStep; 5],
}

impl ExecutionPlan {
    /// Compiles an immutable five-probe execution plan from a validated rule.
    pub fn from_rule(rule: &TenantIsolationRule) -> Result<Self, CoreError> {
        rule.validate()?;

        let cross_path = rule.cross_path().clone();
        let owner_status = rule.owner_control.status;
        let challenger_status = rule.challenger_control.status;
        let denial_status = rule.denial.status.as_u16();

        let probes = [
            ProbeStep {
                ordinal: 1,
                kind: ProbeKind::PositiveOwnerControl,
                actor: rule.owner_actor.clone(),
                method: HttpMethod::Get,
                path: rule.owner_path.clone(),
                expected_status: owner_status,
                mandatory_before_negative: true,
                mandatory_for_pass: true,
            },
            ProbeStep {
                ordinal: 2,
                kind: ProbeKind::PositiveChallengerControl,
                actor: rule.challenger_actor.clone(),
                method: HttpMethod::Get,
                path: rule.challenger_path.clone(),
                expected_status: challenger_status,
                mandatory_before_negative: true,
                mandatory_for_pass: true,
            },
            ProbeStep {
                ordinal: 3,
                kind: ProbeKind::NegativeCrossTenant,
                actor: rule.challenger_actor.clone(),
                method: HttpMethod::Get,
                path: cross_path.clone(),
                expected_status: denial_status,
                mandatory_before_negative: false,
                mandatory_for_pass: true,
            },
            ProbeStep {
                ordinal: 4,
                kind: ProbeKind::PostOwnerControl,
                actor: rule.owner_actor.clone(),
                method: HttpMethod::Get,
                path: rule.owner_path.clone(),
                expected_status: owner_status,
                mandatory_before_negative: false,
                mandatory_for_pass: true,
            },
            ProbeStep {
                ordinal: 5,
                kind: ProbeKind::PostChallengerControl,
                actor: rule.challenger_actor.clone(),
                method: HttpMethod::Get,
                path: rule.challenger_path.clone(),
                expected_status: challenger_status,
                mandatory_before_negative: false,
                mandatory_for_pass: true,
            },
        ];

        let plan = Self {
            schema_version: rule.schema_version,
            kind: rule.kind,
            rule_key: rule.rule_key.clone(),
            rule_sha256: None,
            owner_actor: rule.owner_actor.clone(),
            challenger_actor: rule.challenger_actor.clone(),
            owner_path: rule.owner_path.clone(),
            challenger_path: rule.challenger_path.clone(),
            cross_path,
            owner_control: rule.owner_control.clone(),
            challenger_control: rule.challenger_control.clone(),
            denial: rule.denial.clone(),
            protected_markers: rule.protected_markers.clone(),
            context_contract: rule.context_contract,
            pre_context_required: true,
            post_context_required: true,
            probes,
        };

        plan.validate()?;
        Ok(plan)
    }

    /// Attaches a lowercase 64-hex SHA-256 rule digest to the compiled plan.
    pub fn with_rule_sha256(mut self, digest: String) -> Result<Self, CoreError> {
        if !is_valid_sha256_hex(&digest) {
            return Err(CoreError::InvalidPlan(
                "rule_sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            ));
        }
        self.rule_sha256 = Some(digest);
        Ok(self)
    }

    /// Verifies structural and security invariants of this execution plan.
    pub fn validate(&self) -> Result<(), CoreError> {
        if let Some(ref digest) = self.rule_sha256 {
            if !is_valid_sha256_hex(digest) {
                return Err(CoreError::InvalidPlan(
                    "rule_sha256 must be 64 lowercase hexadecimal characters".to_owned(),
                ));
            }
        }
        if self.owner_actor == self.challenger_actor {
            return Err(CoreError::IdenticalActors);
        }
        if self.owner_path == self.challenger_path {
            return Err(CoreError::IdenticalPaths);
        }
        if self.cross_path != self.owner_path {
            return Err(CoreError::InvalidPlan(
                "cross_path must be derived identically from owner_path".to_owned(),
            ));
        }
        crate::rule::validate_controls_and_markers(
            &self.owner_control,
            &self.challenger_control,
            &self.denial,
            &self.protected_markers,
        )?;
        if !self.pre_context_required || !self.post_context_required {
            return Err(CoreError::InvalidPlan(
                "pre_context_required and post_context_required must both be true".to_owned(),
            ));
        }

        let expected_kinds = [
            ProbeKind::PositiveOwnerControl,
            ProbeKind::PositiveChallengerControl,
            ProbeKind::NegativeCrossTenant,
            ProbeKind::PostOwnerControl,
            ProbeKind::PostChallengerControl,
        ];
        for (idx, (step, expected_kind)) in self.probes.iter().zip(expected_kinds).enumerate() {
            let expected_ord = (idx as u8) + 1;
            if step.ordinal != expected_ord || step.kind != expected_kind {
                return Err(CoreError::InvalidPlan(format!(
                    "probe index {idx} must have ordinal {expected_ord} and kind {expected_kind:?}"
                )));
            }
            if step.method != HttpMethod::Get {
                return Err(CoreError::InvalidPlan(
                    "all probes must use HTTP GET".to_owned(),
                ));
            }
            if !step.mandatory_for_pass {
                return Err(CoreError::InvalidPlan(
                    "all five probes must be mandatory for PASS".to_owned(),
                ));
            }
            let (expected_actor, expected_path, expected_status, expected_pre_req) =
                match expected_kind {
                    ProbeKind::PositiveOwnerControl => (
                        &self.owner_actor,
                        &self.owner_path,
                        self.owner_control.status,
                        true,
                    ),
                    ProbeKind::PositiveChallengerControl => (
                        &self.challenger_actor,
                        &self.challenger_path,
                        self.challenger_control.status,
                        true,
                    ),
                    ProbeKind::NegativeCrossTenant => (
                        &self.challenger_actor,
                        &self.cross_path,
                        self.denial.status.as_u16(),
                        false,
                    ),
                    ProbeKind::PostOwnerControl => (
                        &self.owner_actor,
                        &self.owner_path,
                        self.owner_control.status,
                        false,
                    ),
                    ProbeKind::PostChallengerControl => (
                        &self.challenger_actor,
                        &self.challenger_path,
                        self.challenger_control.status,
                        false,
                    ),
                };
            if &step.actor != expected_actor
                || &step.path != expected_path
                || step.expected_status != expected_status
                || step.mandatory_before_negative != expected_pre_req
            {
                return Err(CoreError::InvalidPlan(format!(
                    "probe {} does not match rule actor/path/control expectations",
                    step.ordinal
                )));
            }
        }
        Ok(())
    }
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

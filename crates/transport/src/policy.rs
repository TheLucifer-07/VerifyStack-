use std::collections::BTreeMap;
use std::env::VarError;
use std::sync::{Arc, RwLock};

use crate::destination::{DestinationPolicy, PrivateFixtureCidr};
use crate::error::{PolicyViolation, TransportError};
use crate::target::{
    ApprovalState, ApprovedTarget, ExecutionProfile, TargetApproval, TargetApprovalId,
    TargetOrigin, TargetVersion,
};

/// Verified runtime deployment mode parsed from `APP_ENV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnvironment {
    /// Local developer mode (`APP_ENV=local` or unset ONLY in local fixture flows).
    Local,
    /// Hosted AWS demo environment (`APP_ENV=demo`).
    Demo,
    /// Hosted controlled pilot environment (`APP_ENV=pilot`).
    Pilot,
}

impl AppEnvironment {
    /// Parses `APP_ENV` safely, rejecting non-UTF-8 values and unknown environments fail-closed.
    pub fn from_lookup<F>(lookup: F, default_if_unset: Option<Self>) -> Result<Self, TransportError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        parse_app_env_with(lookup, default_if_unset)
    }

    /// Parses `APP_ENV` from process environment variables.
    pub fn from_env(default_if_unset: Option<Self>) -> Result<Self, TransportError> {
        Self::from_lookup(|k| std::env::var(k), default_if_unset)
    }
}

fn parse_app_env_with<F>(
    mut lookup: F,
    default_if_unset: Option<AppEnvironment>,
) -> Result<AppEnvironment, TransportError>
where
    F: FnMut(&str) -> Result<String, VarError>,
{
    match lookup("APP_ENV") {
        Ok(val) => match val.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(AppEnvironment::Local),
            "demo" => Ok(AppEnvironment::Demo),
            "pilot" => Ok(AppEnvironment::Pilot),
            _ => Err(TransportError::Policy(
                PolicyViolation::InvalidEnvironmentConfiguration("unsupported APP_ENV value"),
            )),
        },
        Err(VarError::NotPresent) => default_if_unset.ok_or(TransportError::Policy(
            PolicyViolation::InvalidEnvironmentConfiguration("APP_ENV is required"),
        )),
        Err(VarError::NotUnicode(_)) => Err(TransportError::InvalidEnvUnicode("APP_ENV")),
    }
}

/// Target approval mode parsed from `TARGET_APPROVAL_MODE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetApprovalMode {
    /// Fixed operator-configured fixture only (`fixed_fixture`).
    FixedFixture,
    /// Operator-approved external staging target (`operator_approved` — disabled in W03).
    OperatorApproved,
}

impl TargetApprovalMode {
    /// Parses `TARGET_APPROVAL_MODE` via injected env lookup, defaulting only if explicitly provided.
    pub fn from_lookup<F>(
        mut lookup: F,
        default_if_unset: Option<Self>,
    ) -> Result<Self, TransportError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        match lookup("TARGET_APPROVAL_MODE") {
            Ok(val) => match val.trim().to_ascii_lowercase().as_str() {
                "fixed_fixture" => Ok(Self::FixedFixture),
                "operator_approved" => Ok(Self::OperatorApproved),
                _ => Err(TransportError::Policy(
                    PolicyViolation::InvalidEnvironmentConfiguration(
                        "unsupported TARGET_APPROVAL_MODE value",
                    ),
                )),
            },
            Err(VarError::NotPresent) => default_if_unset.ok_or(TransportError::Policy(
                PolicyViolation::InvalidEnvironmentConfiguration(
                    "TARGET_APPROVAL_MODE is required",
                ),
            )),
            Err(VarError::NotUnicode(_)) => {
                Err(TransportError::InvalidEnvUnicode("TARGET_APPROVAL_MODE"))
            }
        }
    }
}

/// Trait abstracting future PostgreSQL/API revocation state lookups (`W05`) without SQL dependencies in W03.
pub trait RevocationChecker: Send + Sync + std::fmt::Debug {
    /// Returns `true` if `approval_id` has been revoked.
    fn is_revoked(&self, approval_id: &TargetApprovalId) -> bool;
}

/// In-memory target approval and revocation registry enforcing exact origin, expiry, version,
/// and revocation semantics before a single probe request can be built.
#[derive(Debug, Default)]
pub struct InMemoryApprovalRegistry {
    approvals: RwLock<BTreeMap<String, TargetApproval>>,
}

impl InMemoryApprovalRegistry {
    /// Creates an empty approval registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an operator-approved target contract.
    pub fn register(&self, approval: TargetApproval) -> Result<(), TransportError> {
        let id = approval.approval_id.as_str().to_owned();
        let mut guard = self
            .approvals
            .write()
            .map_err(|_| TransportError::ClientBuild)?;
        guard.insert(id, approval);
        Ok(())
    }

    /// Marks an existing approval as `Revoked` immediately (fail-closed on all future lookups).
    pub fn revoke(&self, approval_id: &TargetApprovalId) -> Result<(), PolicyViolation> {
        let mut guard = self
            .approvals
            .write()
            .map_err(|_| PolicyViolation::ApprovalRevoked)?;
        let Some(entry) = guard.get_mut(approval_id.as_str()) else {
            return Err(PolicyViolation::UnapprovedOrigin);
        };
        entry.state = ApprovalState::Revoked;
        Ok(())
    }

    /// Resolves and authorizes a target approval against profile, version, clock, and origin.
    pub fn authorize(
        &self,
        approval_id: &TargetApprovalId,
        expected_version: Option<&TargetVersion>,
        expected_profile: ExecutionProfile,
        now_epoch_secs: u64,
    ) -> Result<ApprovedTarget, PolicyViolation> {
        let guard = self
            .approvals
            .read()
            .map_err(|_| PolicyViolation::ApprovalRevoked)?;
        let approval = guard
            .get(approval_id.as_str())
            .ok_or(PolicyViolation::UnapprovedOrigin)?;
        if approval.profile != expected_profile {
            return Err(PolicyViolation::LocalExceptionInHostedProfile);
        }
        ApprovedTarget::from_validated_approval(approval, now_epoch_secs, expected_version)
    }
}

impl RevocationChecker for InMemoryApprovalRegistry {
    fn is_revoked(&self, approval_id: &TargetApprovalId) -> bool {
        let Ok(guard) = self.approvals.read() else {
            return true;
        };
        match guard.get(approval_id.as_str()) {
            Some(entry) => entry.state == ApprovalState::Revoked,
            None => true,
        }
    }
}

/// Authoritative centralized target and runtime policy boundary.
#[derive(Debug, Clone)]
pub struct TransportPolicy {
    profile: ExecutionProfile,
    approved_target: ApprovedTarget,
    destination_policy: DestinationPolicy,
    allow_pilot_execution: bool,
    revocation_checker: Option<Arc<dyn RevocationChecker>>,
}

impl TransportPolicy {
    /// Authorizes an `ApprovedTarget` and constructs its coupled `DestinationPolicy`.
    ///
    /// Note: `ControlledPilot` fails closed by default (`HostedProfileDisabled`) until W09 egress
    /// isolation and `UD-07` HTTP/1 pre-parse header limits are reviewed unless only contract-testing
    /// policy objects without live execution.
    pub fn from_approval(
        approval: &TargetApproval,
        now_epoch_secs: u64,
        expected_version: Option<&TargetVersion>,
        private_fixture_exception: Option<PrivateFixtureCidr>,
    ) -> Result<Self, PolicyViolation> {
        let approved =
            ApprovedTarget::from_validated_approval(approval, now_epoch_secs, expected_version)?;
        let mut destination = DestinationPolicy::new(
            approved.profile(),
            approved.origin().host(),
            approved.origin().port(),
        );
        if let Some(cidr) = private_fixture_exception {
            destination = destination.with_aws_demo_private_exception(cidr)?;
        }
        Ok(Self {
            profile: approved.profile(),
            approved_target: approved,
            destination_policy: destination,
            allow_pilot_execution: false,
            revocation_checker: None,
        })
    }

    /// Attaches a dynamic revocation source checked before probe execution.
    pub fn with_revocation_checker(mut self, checker: Arc<dyn RevocationChecker>) -> Self {
        self.revocation_checker = Some(checker);
        self
    }

    /// Enforces environment startup isolation (`T23`):
    /// - Hosted environments (`demo`, `pilot`) MUST reject `ExecutionProfile::Local`.
    /// - `APP_ENV=local` rejects hosted execution unless explicitly in hosted mode.
    /// - `ExecutionProfile::ControlledPilot` fails closed at runtime (`HostedProfileDisabled`)
    ///   pending W09/W11 egress controls and `UD-07`.
    pub fn validate_runtime_gate(&self, app_env: AppEnvironment) -> Result<(), PolicyViolation> {
        match (app_env, self.profile) {
            (AppEnvironment::Local, ExecutionProfile::Local) => {}
            (
                AppEnvironment::Local,
                ExecutionProfile::AwsDemo | ExecutionProfile::ControlledPilot,
            ) => {
                // Hosted profiles can still be unit/integration tested cleanly when explicitly invoked
                // against isolated local TLS listeners ONLY via AwsDemo, never ControlledPilot.
                if self.profile == ExecutionProfile::ControlledPilot && !self.allow_pilot_execution
                {
                    return Err(PolicyViolation::HostedProfileDisabled);
                }
            }
            (AppEnvironment::Demo, ExecutionProfile::Local)
            | (AppEnvironment::Pilot, ExecutionProfile::Local) => {
                return Err(PolicyViolation::LocalExceptionInHostedProfile);
            }
            (AppEnvironment::Demo, ExecutionProfile::AwsDemo) => {}
            (AppEnvironment::Demo, ExecutionProfile::ControlledPilot) => {
                return Err(PolicyViolation::HostedProfileDisabled);
            }
            (AppEnvironment::Pilot, ExecutionProfile::ControlledPilot)
            | (AppEnvironment::Pilot, ExecutionProfile::AwsDemo) => {
                if !self.allow_pilot_execution {
                    return Err(PolicyViolation::HostedProfileDisabled);
                }
            }
        }

        if let Some(checker) = &self.revocation_checker {
            if checker.is_revoked(self.approved_target.approval_id()) {
                return Err(PolicyViolation::ApprovalRevoked);
            }
        }

        Ok(())
    }

    /// Verifies that an untrusted `TargetOrigin` matches this policy and scheme contract.
    pub fn check_origin(&self, origin: &TargetOrigin) -> Result<(), PolicyViolation> {
        if origin != self.approved_target.origin() {
            return Err(PolicyViolation::UnapprovedOrigin);
        }
        Ok(())
    }

    /// Returns the execution profile.
    pub fn profile(&self) -> ExecutionProfile {
        self.profile
    }

    /// Returns the proof-carrying approved target handle.
    pub fn approved_target(&self) -> &ApprovedTarget {
        &self.approved_target
    }

    /// Returns the destination enforcement policy.
    pub fn destination_policy(&self) -> &DestinationPolicy {
        &self.destination_policy
    }
}

use std::collections::BTreeSet;
use std::env::VarError;
use std::time::Duration;

use tokio::sync::watch;
use vs_core::{ExecutionPlan, RelativePath, RunObservations, TransportFailureKind};

use crate::cancellation::CancellationToken;
use crate::client::{ActorCredentials, ProbeTransport, ProbeTransportConfig};
use crate::error::{redact_origin_for_error, LocalSecret, TransportConfigError, TransportError};
use crate::limits::{
    ExecutionLimits, DEFAULT_CONNECT_TIMEOUT, DEFAULT_PROBE_TIMEOUT, DEFAULT_RUN_DEADLINE,
};
use crate::observation::failed_run_observations;
use crate::policy::{AppEnvironment, TransportPolicy};
use crate::target::{
    ApprovalState, ExecutionProfile, TargetApproval, TargetApprovalId, TargetOrigin, TargetVersion,
};

/// Default loopback origin of the isolated local `demo-api` synthetic fixture.
pub const DEFAULT_LOCAL_FIXTURE_ORIGIN: &str = "http://127.0.0.1:8081";

const DEFAULT_LOCAL_OWNER_TOKEN: &str = "demo-tenant-b-token";
const DEFAULT_LOCAL_CHALLENGER_TOKEN: &str = "demo-tenant-a-token";

/// Restricted local fixture transport configuration (`W02.4` compatibility wrapper over W03 policy).
#[derive(Debug, Clone)]
pub struct LocalTransportConfig {
    /// Canonical validated loopback origin (`http://127.0.0.1:...`, `http://[::1]:...`, `http://localhost:...`).
    pub fixture_origin: TargetOrigin,
    /// Per-connection timeout (default: 2s).
    pub connect_timeout: Duration,
    /// Per-probe HTTP timeout (default: 5s).
    pub probe_timeout: Duration,
    /// Whole-run monotonic execution deadline (default: 45s).
    pub run_deadline: Duration,
}

impl LocalTransportConfig {
    /// Parses and validates an approved loopback synthetic fixture origin (`http://` or `https://`).
    pub fn for_local_origin(raw_origin: &str) -> Result<Self, TransportConfigError> {
        let origin = TargetOrigin::parse_for_profile(raw_origin, ExecutionProfile::Local).map_err(
            |err| match err {
                TransportError::InvalidOrigin {
                    redacted_origin,
                    reason,
                } => TransportConfigError::InvalidOrigin {
                    origin: redacted_origin,
                    reason,
                },
                other => TransportConfigError::InvalidOrigin {
                    origin: redact_origin_for_error(raw_origin),
                    reason: match other {
                        TransportError::Policy(_) => {
                            "only explicit loopback targets are permitted in local fixture mode"
                        }
                        _ => "invalid local fixture origin",
                    },
                },
            },
        )?;

        Ok(Self {
            fixture_origin: origin,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            run_deadline: DEFAULT_RUN_DEADLINE,
        })
    }
}

/// Pair of synthetic bearer credentials used strictly in isolated local fixture runs.
#[derive(Debug, Clone)]
pub struct LocalFixtureCredentials {
    /// Token authenticated as rule owner (`TENANT_B`).
    pub owner_token: LocalSecret,
    /// Token authenticated as rule challenger (`TENANT_A`).
    pub challenger_token: LocalSecret,
}

impl LocalFixtureCredentials {
    /// Loads local synthetic credentials from `VERIFYSTACK_LOCAL_OWNER_TOKEN` /
    /// `VERIFYSTACK_LOCAL_CHALLENGER_TOKEN`, defaulting only to documented W01 dummy fixture tokens.
    pub fn from_env() -> Result<Self, TransportConfigError> {
        Self::from_lookup(|k| std::env::var(k))
    }

    /// Reads credentials via an injected env lookup function (`VarError::NotUnicode` fails closed).
    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, TransportConfigError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        enforce_local_app_env_with(&mut lookup)?;
        let owner_raw = read_optional_env_pair_with(
            &mut lookup,
            "VERIFYSTACK_LOCAL_OWNER_TOKEN",
            "DEMO_API_OWNER_TOKEN",
            DEFAULT_LOCAL_OWNER_TOKEN,
        )?;
        let challenger_raw = read_optional_env_pair_with(
            &mut lookup,
            "VERIFYSTACK_LOCAL_CHALLENGER_TOKEN",
            "DEMO_API_CHALLENGER_TOKEN",
            DEFAULT_LOCAL_CHALLENGER_TOKEN,
        )?;
        Ok(Self {
            owner_token: LocalSecret::new(owner_raw)?,
            challenger_token: LocalSecret::new(challenger_raw)?,
        })
    }
}

fn read_optional_env_pair_with<F>(
    lookup: &mut F,
    primary_var: &'static str,
    fallback_var: &'static str,
    default: &str,
) -> Result<String, TransportConfigError>
where
    F: FnMut(&str) -> Result<String, VarError>,
{
    match lookup(primary_var) {
        Ok(v) => Ok(v),
        Err(VarError::NotUnicode(_)) => {
            Err(TransportConfigError::InvalidEnvironmentUnicode { var: primary_var })
        }
        Err(VarError::NotPresent) => match lookup(fallback_var) {
            Ok(v) => Ok(v),
            Err(VarError::NotUnicode(_)) => {
                Err(TransportConfigError::InvalidEnvironmentUnicode { var: fallback_var })
            }
            Err(VarError::NotPresent) => Ok(default.to_owned()),
        },
    }
}

fn enforce_local_app_env_with<F>(lookup: &mut F) -> Result<(), TransportConfigError>
where
    F: FnMut(&str) -> Result<String, VarError>,
{
    match lookup("APP_ENV") {
        Ok(val) => {
            let norm = val.trim().to_ascii_lowercase();
            if norm == "local" {
                Ok(())
            } else {
                Err(TransportConfigError::ForbiddenEnvironment { app_env: norm })
            }
        }
        Err(VarError::NotPresent) => Ok(()),
        Err(VarError::NotUnicode(_)) => {
            Err(TransportConfigError::InvalidEnvironmentUnicode { var: "APP_ENV" })
        }
    }
}

/// W02-compatible restricted local fixture runner delegating 100% of probe execution to the
/// centralized W03 `ProbeTransport`.
#[derive(Debug, Clone)]
pub struct LocalFixtureRunner {
    config: LocalTransportConfig,
}

impl LocalFixtureRunner {
    /// Validates `APP_ENV` and execution limits before enabling local fixture execution.
    pub fn new(config: LocalTransportConfig) -> Result<Self, TransportConfigError> {
        enforce_local_app_env_with(&mut |k| std::env::var(k))?;
        let limits = ExecutionLimits {
            connect_timeout: config.connect_timeout,
            probe_timeout: config.probe_timeout,
            run_deadline: config.run_deadline,
            ..ExecutionLimits::default()
        };
        if !limits.is_valid() {
            return Err(TransportConfigError::Policy(TransportError::InvalidLimits));
        }
        Ok(Self { config })
    }

    /// Executes the full five-probe verification run without an external cancellation handle.
    pub async fn execute_local_run(
        &self,
        plan: &ExecutionPlan,
        creds: &LocalFixtureCredentials,
    ) -> RunObservations {
        let (_tx, rx) = watch::channel(false);
        self.execute_local_run_with_cancel(plan, creds, rx).await
    }

    /// Executes the full five-probe verification run via the centralized W03 `ProbeTransport`
    /// with cooperative cancellation.
    pub async fn execute_local_run_with_cancel(
        &self,
        plan: &ExecutionPlan,
        creds: &LocalFixtureCredentials,
        cancel_rx: watch::Receiver<bool>,
    ) -> RunObservations {
        if let Err(_e) = enforce_local_app_env_with(&mut |k| std::env::var(k)) {
            return failed_run_observations("local-run-0001", TransportFailureKind::PolicyBlocked);
        }

        if plan.validate().is_err() {
            return failed_run_observations("local-run-0001", TransportFailureKind::PolicyBlocked);
        }

        let Ok(ident_path) = RelativePath::parse("context_identity", "/api/context/identity")
        else {
            return failed_run_observations("local-run-0001", TransportFailureKind::InternalError);
        };

        let mut allowed_paths = BTreeSet::new();
        allowed_paths.insert(ident_path.as_str().to_owned());
        allowed_paths.insert(plan.owner_path.as_str().to_owned());
        allowed_paths.insert(plan.challenger_path.as_str().to_owned());
        allowed_paths.insert(plan.cross_path.as_str().to_owned());

        let Ok(approval_id) = TargetApprovalId::parse("local-fixture-v1") else {
            return failed_run_observations("local-run-0001", TransportFailureKind::InternalError);
        };
        let Ok(version) = TargetVersion::parse("w02-local-1") else {
            return failed_run_observations("local-run-0001", TransportFailureKind::InternalError);
        };

        let approval = TargetApproval {
            approval_id,
            version: version.clone(),
            profile: ExecutionProfile::Local,
            origin: self.config.fixture_origin.clone(),
            allowed_paths,
            expires_at_epoch_secs: u64::MAX,
            state: ApprovalState::Active,
        };

        let Ok(policy) = TransportPolicy::from_approval(&approval, 1, Some(&version), None) else {
            return failed_run_observations("local-run-0001", TransportFailureKind::PolicyBlocked);
        };

        let mut transport_cfg = ProbeTransportConfig::new(policy.clone(), AppEnvironment::Local);
        transport_cfg.limits = ExecutionLimits {
            connect_timeout: self.config.connect_timeout,
            probe_timeout: self.config.probe_timeout,
            run_deadline: self.config.run_deadline,
            ..ExecutionLimits::default()
        };

        let transport = match ProbeTransport::new(transport_cfg) {
            Ok(t) => t,
            Err(err) => {
                return failed_run_observations("local-run-0001", err.to_transport_failure_kind())
            }
        };

        let actor_creds = ActorCredentials {
            owner_token: creds.owner_token.clone(),
            challenger_token: creds.challenger_token.clone(),
        };
        let cancel = CancellationToken::new(cancel_rx);
        transport
            .execute_verified_run(
                policy.approved_target(),
                plan,
                &actor_creds,
                &ident_path,
                &cancel,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn env_loader_rejects_non_local_and_non_unicode_and_honors_overrides() {
        let map_with = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };

        // Hosted env rejects local loader
        let hosted = map_with(&[("APP_ENV", "demo")]);
        assert!(matches!(
            LocalFixtureCredentials::from_lookup(|k| hosted
                .get(k)
                .cloned()
                .ok_or(VarError::NotPresent)),
            Err(TransportConfigError::ForbiddenEnvironment { .. })
        ));

        // Non-unicode APP_ENV fails closed
        assert!(matches!(
            LocalFixtureCredentials::from_lookup(|k| if k == "APP_ENV" {
                Err(VarError::NotUnicode(std::ffi::OsString::new()))
            } else {
                Err(VarError::NotPresent)
            }),
            Err(TransportConfigError::InvalidEnvironmentUnicode { var: "APP_ENV" })
        ));

        // Non-unicode token fails closed
        assert!(matches!(
            LocalFixtureCredentials::from_lookup(|k| if k == "VERIFYSTACK_LOCAL_OWNER_TOKEN" {
                Err(VarError::NotUnicode(std::ffi::OsString::new()))
            } else {
                Err(VarError::NotPresent)
            }),
            Err(TransportConfigError::InvalidEnvironmentUnicode {
                var: "VERIFYSTACK_LOCAL_OWNER_TOKEN"
            })
        ));

        // Explicit local tokens work cleanly
        let ok = map_with(&[
            ("APP_ENV", "local"),
            ("VERIFYSTACK_LOCAL_OWNER_TOKEN", "custom-b"),
            ("VERIFYSTACK_LOCAL_CHALLENGER_TOKEN", "custom-a"),
        ]);
        let creds = LocalFixtureCredentials::from_lookup(|k| {
            ok.get(k).cloned().ok_or(VarError::NotPresent)
        })
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(creds.owner_token.expose_for_origin_auth(), "custom-b");
        assert_eq!(creds.challenger_token.expose_for_origin_auth(), "custom-a");
    }
}

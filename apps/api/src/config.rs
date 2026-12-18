use std::env::VarError;
use std::net::SocketAddr;

use url::Url;

use crate::error::StartupConfigError;

/// Runtime profile mirroring `APP_ENV` (`local | demo | pilot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiAppEnv {
    Local,
    Demo,
    Pilot,
}

impl ApiAppEnv {
    pub fn parse(raw: &str) -> Result<Self, StartupConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "demo" => Ok(Self::Demo),
            "pilot" => Ok(Self::Pilot),
            other => Err(StartupConfigError::InvalidAppEnv(other.to_owned())),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Demo => "demo",
            Self::Pilot => "pilot",
        }
    }
}

/// Explicitly tracked authorization persistence backend kind.
///
/// Hosted modes (`demo`, `pilot`) MUST NOT start when only `InMemoryTestOnly` is wired (`Sec 07`, `Sec 18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPersistenceMode {
    InMemoryTestOnly,
    PersistentDatabaseBacked,
}

/// Control-plane API startup security configuration enforcing fail-closed hosted invariants (`T23`).
#[derive(Debug, Clone)]
pub struct ApiStartupConfig {
    pub app_env: ApiAppEnv,
    pub public_bind: SocketAddr,
    pub internal_bind: SocketAddr,
    pub local_auth_bypass_enabled: bool,
    pub cognito_issuer: Option<String>,
    pub cognito_client_id: Option<String>,
    pub runner_auth_secret_ref: Option<String>,
    pub persistence_mode: AuthPersistenceMode,
}

impl ApiStartupConfig {
    /// Parses configuration safely from an injected env lookup without silent hosted fallbacks.
    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, StartupConfigError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        let app_env = match lookup("APP_ENV") {
            Ok(v) => ApiAppEnv::parse(&v)?,
            Err(VarError::NotPresent) => {
                return Err(StartupConfigError::InvalidAppEnv("unset".to_owned()))
            }
            Err(VarError::NotUnicode(_)) => {
                return Err(StartupConfigError::InvalidEnvUnicode("APP_ENV"))
            }
        };

        let public_bind: SocketAddr = read_optional(&mut lookup, "API_BIND")?
            .unwrap_or_else(|| "127.0.0.1:8080".to_owned())
            .trim()
            .parse()
            .map_err(|_| StartupConfigError::ListenerCollision)?;

        let internal_bind: SocketAddr = read_optional(&mut lookup, "INTERNAL_BIND")?
            .unwrap_or_else(|| "127.0.0.1:8082".to_owned())
            .trim()
            .parse()
            .map_err(|_| StartupConfigError::ListenerCollision)?;

        let local_bypass = matches!(
            read_optional(&mut lookup, "ALLOW_LOCAL_AUTH_BYPASS")?.as_deref(),
            Some("true" | "1")
        );

        let cognito_issuer = read_optional(&mut lookup, "COGNITO_ISSUER")?;
        let cognito_client_id = read_optional(&mut lookup, "COGNITO_CLIENT_ID")?;
        let runner_auth_secret_ref = read_optional(&mut lookup, "RUNNER_AUTH_SECRET_REF")?;

        let has_database_url = read_optional(&mut lookup, "DATABASE_URL")?.is_some();
        let persistence_mode = match app_env {
            ApiAppEnv::Local => {
                if has_database_url {
                    AuthPersistenceMode::PersistentDatabaseBacked
                } else {
                    AuthPersistenceMode::InMemoryTestOnly
                }
            }
            ApiAppEnv::Demo | ApiAppEnv::Pilot => {
                if has_database_url {
                    AuthPersistenceMode::PersistentDatabaseBacked
                } else {
                    // Fail closed when hosted startup lacks persistent PostgreSQL configuration (`T23`).
                    AuthPersistenceMode::InMemoryTestOnly
                }
            }
        };

        let cfg = Self {
            app_env,
            public_bind,
            internal_bind,
            local_auth_bypass_enabled: local_bypass,
            cognito_issuer,
            cognito_client_id,
            runner_auth_secret_ref,
            persistence_mode,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates hosted vs local invariants (`T23`), listener separation, Cognito HTTPS config,
    /// runner secret reference, and persistent repository mandate.
    pub fn validate(&self) -> Result<(), StartupConfigError> {
        if self.public_bind == self.internal_bind {
            return Err(StartupConfigError::ListenerCollision);
        }

        match self.app_env {
            ApiAppEnv::Local => {
                if !self.public_bind.ip().is_loopback() || !self.internal_bind.ip().is_loopback() {
                    return Err(StartupConfigError::LocalBypassInHostedMode("non_loopback"));
                }
                Ok(())
            }
            ApiAppEnv::Demo | ApiAppEnv::Pilot => {
                if self.local_auth_bypass_enabled {
                    return Err(StartupConfigError::LocalBypassInHostedMode(
                        self.app_env.as_str(),
                    ));
                }
                let Some(ref issuer) = self.cognito_issuer else {
                    return Err(StartupConfigError::InvalidHostedCognitoConfig);
                };
                let Some(ref client_id) = self.cognito_client_id else {
                    return Err(StartupConfigError::InvalidHostedCognitoConfig);
                };
                if issuer.contains("PLACEHOLDER")
                    || client_id.contains("PLACEHOLDER")
                    || client_id.trim().is_empty()
                {
                    return Err(StartupConfigError::InvalidHostedCognitoConfig);
                }
                let Ok(parsed_iss) = Url::parse(issuer.trim()) else {
                    return Err(StartupConfigError::InvalidHostedCognitoConfig);
                };
                if parsed_iss.scheme() != "https" || parsed_iss.host_str().is_none() {
                    return Err(StartupConfigError::InvalidHostedCognitoConfig);
                }
                let Some(ref runner_ref) = self.runner_auth_secret_ref else {
                    return Err(StartupConfigError::InvalidRunnerSecretRef);
                };
                if runner_ref.starts_with("local-dummy://") || runner_ref.trim().is_empty() {
                    return Err(StartupConfigError::InvalidRunnerSecretRef);
                }
                if self.persistence_mode != AuthPersistenceMode::PersistentDatabaseBacked {
                    return Err(StartupConfigError::InMemoryAuthDisallowedInHostedMode);
                }
                Ok(())
            }
        }
    }
}

fn read_optional<F>(lookup: &mut F, key: &'static str) -> Result<Option<String>, StartupConfigError>
where
    F: FnMut(&str) -> Result<String, VarError>,
{
    match lookup(key) {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(StartupConfigError::InvalidEnvUnicode(key)),
    }
}

use std::fmt;
use std::net::SocketAddr;

use thiserror::Error;

/// Default local loopback bind address matching SDE Section 11.1.
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8081";

/// Default deterministic fixture revision matching SDE Section 9.1.
pub const DEFAULT_FIXTURE_REVISION: &str = "fixture-v2";

/// Default deterministic deployment revision matching SDE Section 9.1.
pub const DEFAULT_DEPLOYMENT_REVISION: &str = "demo-v2";

/// Synthetic local-only default owner credential placeholder (matches `.env.example`).
pub const LOCAL_OWNER_TOKEN_PLACEHOLDER: &str = "synthetic-local-owner-placeholder";

/// Synthetic local-only default challenger credential placeholder (matches `.env.example`).
pub const LOCAL_CHALLENGER_TOKEN_PLACEHOLDER: &str = "synthetic-local-challenger-placeholder";

/// Runtime application environment profile (SDE Section 11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Local,
    Demo,
    Pilot,
}

impl AppEnv {
    fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim() {
            "local" => Ok(Self::Local),
            "demo" => Ok(Self::Demo),
            "pilot" => Ok(Self::Pilot),
            other => Err(ConfigError::InvalidAppEnv(other.to_owned())),
        }
    }

    /// Returns the canonical lowercase string for this environment profile.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Demo => "demo",
            Self::Pilot => "pilot",
        }
    }
}

/// Deployment-fixed fixture mode (SDE Section 11.3).
///
/// There is intentionally no runtime HTTP endpoint to switch modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureMode {
    /// Enforces strict resource-level tenant ownership checks (`403 TENANT_ACCESS_DENIED`).
    Secure,
    /// Intentionally omits the cross-tenant ownership check for isolated BOLA validation.
    Vulnerable,
}

impl FixtureMode {
    fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim() {
            "secure" => Ok(Self::Secure),
            "vulnerable" => Ok(Self::Vulnerable),
            other => Err(ConfigError::InvalidMode(other.to_owned())),
        }
    }

    /// Returns the canonical lowercase mode label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Vulnerable => "vulnerable",
        }
    }
}

/// Opaque credential wrapper with redacted `Debug` output and no `Serialize`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretToken(String);

impl SecretToken {
    /// Creates a validated non-empty secret token wrapper.
    pub fn new(raw: String) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::EmptyToken);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the raw token bytes solely for constant-time authentication checks.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Startup-only context fault simulation for isolated local harness testing (SDE Section 11.3).
///
/// Prohibited in `demo` and `pilot` environments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextFault {
    None,
    InactiveChallenger,
    SameTenant,
}

impl ContextFault {
    fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim() {
            "none" => Ok(Self::None),
            "inactive_challenger" => Ok(Self::InactiveChallenger),
            "same_tenant" => Ok(Self::SameTenant),
            other => Err(ConfigError::InvalidContextFault(other.to_owned())),
        }
    }
}

/// Validated startup configuration for the synthetic `demo-api` service.
#[derive(Debug, Clone)]
pub struct FixtureConfig {
    pub app_env: AppEnv,
    pub mode: FixtureMode,
    pub context_fault: ContextFault,
    pub bind_addr: SocketAddr,
    pub allow_non_loopback: bool,
    pub isolated_test_network: bool,
    pub fixture_revision: String,
    pub deployment_revision: String,
    pub owner_token: SecretToken,
    pub challenger_token: SecretToken,
}

/// Startup configuration errors (fail closed on invalid or unsafe setup).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("unsupported APP_ENV `{0}`; expected local, demo, or pilot")]
    InvalidAppEnv(String),

    #[error("unsupported DEMO_API_MODE `{0}`; expected secure or vulnerable")]
    InvalidMode(String),

    #[error("unsupported DEMO_API_CONTEXT_FAULT `{0}`; expected none, inactive_challenger, or same_tenant")]
    InvalidContextFault(String),

    #[error("context fault simulation is only permitted when APP_ENV=local")]
    ContextFaultOutsideLocal,

    #[error("invalid DEMO_API_BIND socket address `{0}`")]
    InvalidBindAddr(String),

    #[error("invalid boolean value `{value}` for {key}; expected true or false")]
    InvalidBool { key: &'static str, value: String },

    #[error("non-loopback bind `{0}` rejected without DEMO_API_ALLOW_NON_LOOPBACK=true")]
    NonLoopbackDisallowed(SocketAddr),

    #[error(
        "vulnerable mode on non-loopback bind `{0}` requires DEMO_API_ISOLATED_TEST_NETWORK=true"
    )]
    VulnerableNonLoopbackUnsafe(SocketAddr),

    #[error("vulnerable mode is prohibited when APP_ENV=pilot")]
    VulnerableInPilotProhibited,

    #[error("fixture revision and deployment revision must be non-empty")]
    EmptyRevision,

    #[error("fixture actor token must not be empty")]
    EmptyToken,

    #[error("owner and challenger fixture tokens must be distinct")]
    DuplicateActorTokens,

    #[error("local placeholder tokens are prohibited when APP_ENV is {0}")]
    LocalPlaceholderInHostedMode(&'static str),
}

impl FixtureConfig {
    /// Loads and validates configuration from process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Loads and validates configuration from an injected lookup function (for testing).
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let app_env = match lookup("APP_ENV") {
            Some(val) if !val.trim().is_empty() => AppEnv::parse(&val)?,
            _ => AppEnv::Local,
        };

        let mode = match lookup("DEMO_API_MODE") {
            Some(val) if !val.trim().is_empty() => FixtureMode::parse(&val)?,
            _ => FixtureMode::Secure,
        };

        let context_fault = match lookup("DEMO_API_CONTEXT_FAULT") {
            Some(val) if !val.trim().is_empty() => ContextFault::parse(&val)?,
            _ => ContextFault::None,
        };

        if context_fault != ContextFault::None && app_env != AppEnv::Local {
            return Err(ConfigError::ContextFaultOutsideLocal);
        }

        let bind_raw = lookup("DEMO_API_BIND")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_owned());
        let bind_addr: SocketAddr = bind_raw
            .trim()
            .parse()
            .map_err(|_| ConfigError::InvalidBindAddr(bind_raw.clone()))?;

        let allow_non_loopback = parse_bool(&lookup, "DEMO_API_ALLOW_NON_LOOPBACK", false)?;
        let isolated_test_network = parse_bool(&lookup, "DEMO_API_ISOLATED_TEST_NETWORK", false)?;

        if !bind_addr.ip().is_loopback() && !allow_non_loopback {
            return Err(ConfigError::NonLoopbackDisallowed(bind_addr));
        }

        if mode == FixtureMode::Vulnerable {
            if app_env == AppEnv::Pilot {
                return Err(ConfigError::VulnerableInPilotProhibited);
            }
            if !bind_addr.ip().is_loopback() && !isolated_test_network {
                return Err(ConfigError::VulnerableNonLoopbackUnsafe(bind_addr));
            }
        }

        let fixture_revision = lookup("DEMO_FIXTURE_REVISION")
            .unwrap_or_else(|| DEFAULT_FIXTURE_REVISION.to_owned())
            .trim()
            .to_owned();
        let deployment_revision = lookup("DEMO_DEPLOYMENT_REVISION")
            .unwrap_or_else(|| DEFAULT_DEPLOYMENT_REVISION.to_owned())
            .trim()
            .to_owned();

        if fixture_revision.is_empty() || deployment_revision.is_empty() {
            return Err(ConfigError::EmptyRevision);
        }

        let owner_raw = lookup("DEMO_API_OWNER_TOKEN")
            .or_else(|| lookup("FIXTURE_OWNER_ACTOR_SECRET"))
            .unwrap_or_else(|| LOCAL_OWNER_TOKEN_PLACEHOLDER.to_owned());
        let challenger_raw = lookup("DEMO_API_CHALLENGER_TOKEN")
            .or_else(|| lookup("FIXTURE_CHALLENGER_ACTOR_SECRET"))
            .unwrap_or_else(|| LOCAL_CHALLENGER_TOKEN_PLACEHOLDER.to_owned());

        let owner_token = SecretToken::new(owner_raw)?;
        let challenger_token = SecretToken::new(challenger_raw)?;

        if owner_token == challenger_token {
            return Err(ConfigError::DuplicateActorTokens);
        }

        if app_env != AppEnv::Local
            && (owner_token.0 == LOCAL_OWNER_TOKEN_PLACEHOLDER
                || challenger_token.0 == LOCAL_CHALLENGER_TOKEN_PLACEHOLDER)
        {
            return Err(ConfigError::LocalPlaceholderInHostedMode(app_env.as_str()));
        }

        Ok(Self {
            app_env,
            mode,
            context_fault,
            bind_addr,
            allow_non_loopback,
            isolated_test_network,
            fixture_revision,
            deployment_revision,
            owner_token,
            challenger_token,
        })
    }
}

fn parse_bool<F>(lookup: &F, key: &'static str, default: bool) -> Result<bool, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(key) {
        Some(raw) if !raw.trim().is_empty() => match raw.trim() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(ConfigError::InvalidBool {
                key,
                value: other.to_owned(),
            }),
        },
        _ => Ok(default),
    }
}

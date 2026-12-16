use std::fmt;
use thiserror::Error;
use url::Url;
use vs_core::TransportFailureKind;

/// Typed policy violations raised at target-approval, destination, request, or runtime-profile boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyViolation {
    /// Destination origin is not explicitly approved by operator policy.
    #[error("origin is not approved by active target policy")]
    UnapprovedOrigin,
    /// Scheme violates the active execution profile (e.g., plaintext HTTP in hosted profile).
    #[error("URL scheme is forbidden by active execution profile")]
    UnsupportedScheme,
    /// Hostname is missing, empty, contains disallowed characters, or mismatches approved target.
    #[error("target host is invalid or rejected by active policy")]
    InvalidHost,
    /// Port is absent or disallowed by target origin policy.
    #[error("target port is invalid or unapproved")]
    UnapprovedPort,
    /// Relative path is not in the approved path allowlist or fails canonical validation.
    #[error("request path is not in the approved target path allowlist")]
    UnapprovedPath,
    /// Request target exceeds the SDE 512-byte limit.
    #[error("request target exceeds maximum permitted length")]
    RequestTargetTooLong,
    /// Target approval has expired relative to verification execution clock.
    #[error("target approval has expired")]
    ApprovalExpired,
    /// Target approval has been revoked.
    #[error("target approval has been revoked")]
    ApprovalRevoked,
    /// Approval version does not match expected target version.
    #[error("target approval version mismatch")]
    TargetVersionMismatch,
    /// Local loopback exception is forbidden under hosted demo/pilot profiles (`T23`).
    #[error("local fixture exception is forbidden in hosted execution profiles")]
    LocalExceptionInHostedProfile,
    /// Resolved or literal destination IP falls inside a forbidden special-use or private address range.
    #[error("destination IP address violates active destination policy")]
    ForbiddenDestinationIp,
    /// DNS resolver returned mixed permitted and forbidden IP addresses (fail-closed).
    #[error("DNS answer mixed permitted and forbidden destination addresses")]
    MixedDnsAnswers,
    /// DNS resolver returned inconsistent answers across probes for the pinned target.
    #[error("DNS resolution drifted across probe execution")]
    InconsistentDnsAnswers,
    /// DNS resolver returned no usable socket addresses.
    #[error("DNS resolution returned zero addresses")]
    EmptyDnsResult,
    /// Target responded with a redirect violating policy or automatic redirection attempted.
    #[error("redirect target violates active destination policy")]
    RedirectPolicyViolation,
    /// Hosted execution profile cannot be enabled until prerequisite controls are verified.
    #[error("requested hosted execution profile is disabled pending security review")]
    HostedProfileDisabled,
    /// Environment variables (`APP_ENV` / `TARGET_APPROVAL_MODE` / `LOCAL_FIXTURE_ORIGIN`) violate policy.
    #[error("invalid execution environment configuration: {0}")]
    InvalidEnvironmentConfiguration(&'static str),
}

/// Sanitized transport and configuration errors guaranteed never to expose secrets or raw target bodies.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Policy boundary rejection (`PolicyBlocked` or `RedirectBlocked`).
    #[error("policy violation: {0}")]
    Policy(#[from] PolicyViolation),

    /// Malformed or unsafe target origin string (redacted before inclusion).
    #[error("invalid target origin ({redacted_origin}): {reason}")]
    InvalidOrigin {
        /// Scheme/host/port-only origin string with any credentials/query/fragment removed.
        redacted_origin: String,
        /// Sanitized static reason description.
        reason: &'static str,
    },

    /// Empty or malformed actor credential.
    #[error("empty credential value")]
    EmptyCredential,

    /// Invalid execution limit configuration.
    #[error("invalid execution limits configuration")]
    InvalidLimits,

    /// TLS configuration or trust root construction error.
    #[error("invalid TLS configuration: {0}")]
    TlsConfiguration(&'static str),

    /// HTTP client construction failure.
    #[error("failed to initialize secure HTTP client")]
    ClientBuild,

    /// Attempted non-GET probe HTTP method.
    #[error("unsupported HTTP method for verification probe")]
    UnsupportedMethod,

    /// Environment variable non-UTF-8 error.
    #[error("non-UTF-8 transport environment variable: {0}")]
    InvalidEnvUnicode(&'static str),

    /// Response headers exceeded header count or byte budget.
    #[error("HTTP response headers exceeded permitted budget")]
    HeaderBudgetExceeded,

    /// Response body exceeded 64 KiB consumed byte cap.
    #[error("HTTP response body exceeded 65,536 byte cap")]
    BodySizeExceeded,

    /// Response declared a compressed or unsupported `Content-Encoding`.
    #[error("unsupported HTTP Content-Encoding")]
    UnsupportedContentEncoding,

    /// Response declared an unsupported `Content-Type`.
    #[error("unsupported HTTP Content-Type")]
    UnsupportedMediaType,

    /// Response body was not valid UTF-8 or strict JSON.
    #[error("malformed response body encoding or JSON")]
    MalformedJson,

    /// Response body ended prematurely or mismatched declared `Content-Length`.
    #[error("truncated or inconsistent HTTP response stream")]
    TruncatedResponse,

    /// Probe or connection attempt exceeded its deadline.
    #[error("probe execution timed out")]
    Timeout,

    /// Verification run exceeded the shared 45-second monotonic deadline.
    #[error("verification run exceeded monotonic execution deadline")]
    ExecutionDeadlineExceeded,

    /// Run was cancelled cooperatively.
    #[error("verification run was cancelled")]
    Cancelled,

    /// TLS verification, certificate, or handshake failure.
    #[error("TLS certificate or handshake validation failed")]
    TlsFailure,

    /// TCP/IO or connection failure.
    #[error("sanitized network connection or transport error")]
    NetworkError,
}

impl TransportError {
    /// Maps a sanitized `TransportError` into the deterministic `vs_core::TransportFailureKind`.
    pub fn to_transport_failure_kind(&self) -> TransportFailureKind {
        match self {
            Self::Policy(PolicyViolation::RedirectPolicyViolation) => {
                TransportFailureKind::RedirectBlocked
            }
            Self::Policy(_) | Self::UnsupportedMethod => TransportFailureKind::PolicyBlocked,
            Self::Timeout | Self::ExecutionDeadlineExceeded => TransportFailureKind::Timeout,
            Self::Cancelled => TransportFailureKind::NetworkError,
            Self::TlsFailure | Self::TlsConfiguration(_) => TransportFailureKind::TlsFailure,
            Self::NetworkError
            | Self::HeaderBudgetExceeded
            | Self::BodySizeExceeded
            | Self::UnsupportedContentEncoding
            | Self::UnsupportedMediaType
            | Self::MalformedJson
            | Self::TruncatedResponse => TransportFailureKind::NetworkError,
            Self::InvalidOrigin { .. }
            | Self::EmptyCredential
            | Self::InvalidLimits
            | Self::ClientBuild
            | Self::InvalidEnvUnicode(_) => TransportFailureKind::InternalError,
        }
    }
}

/// W02-compatible configuration error alias preserved cleanly alongside W03 errors.
#[derive(Debug, Error)]
pub enum TransportConfigError {
    /// Invalid or forbidden local origin URL.
    #[error("invalid or disallowed local origin '{origin}': {reason}")]
    InvalidOrigin {
        /// Redacted origin without userinfo, query strings, or fragments.
        origin: String,
        /// Sanitized reason description.
        reason: &'static str,
    },

    /// HTTP client builder failure.
    #[error("failed to initialize HTTP transport client")]
    ClientBuild,

    /// Empty or whitespace-only credential.
    #[error("empty credential value")]
    EmptyCredential,

    /// Non-local `APP_ENV` rejected for unrestricted local fixture mode.
    #[error("local fixture runner rejected non-local environment (`APP_ENV={app_env}`)")]
    ForbiddenEnvironment {
        /// Sanitized lowercase environment variable value.
        app_env: String,
    },

    /// Non-UTF-8 environment variable.
    #[error("environment variable '{var}' contains invalid Unicode")]
    InvalidEnvironmentUnicode {
        /// Variable name only (never value).
        var: &'static str,
    },

    /// Policy or limits rejection mapped from W03 transport policy.
    #[error("{0}")]
    Policy(#[from] TransportError),
}

/// Redacts credentials, query parameters, paths, and fragments from untrusted origin strings
/// before including them in error messages or diagnostics.
pub fn redact_origin_for_error(raw: &str) -> String {
    if let Ok(parsed) = Url::parse(raw.trim()) {
        let scheme = parsed.scheme();
        let has_creds = !parsed.username().is_empty() || parsed.password().is_some();
        let cred_prefix = if has_creds { "[REDACTED]@" } else { "" };
        if let Some(host) = parsed.host_str() {
            if let Some(port) = parsed.port() {
                return format!("{scheme}://{cred_prefix}{host}:{port}");
            }
            return format!("{scheme}://{cred_prefix}{host}");
        }
    }

    let trimmed = raw.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let (has_creds, host_port) = match authority.rsplit_once('@') {
            Some((_, hp)) => (true, hp),
            None => (false, authority),
        };
        let host_port = host_port.split(['?', '#']).next().unwrap_or("");
        let cred_prefix = if has_creds { "[REDACTED]@" } else { "" };
        let safe_scheme: String = scheme
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '-' || *c == '.')
            .take(16)
            .collect();
        let safe_host_port: String = host_port
            .chars()
            .filter(|c| {
                c.is_ascii_alphanumeric()
                    || *c == '.'
                    || *c == ':'
                    || *c == '-'
                    || *c == '['
                    || *c == ']'
            })
            .take(128)
            .collect();
        if !safe_scheme.is_empty() && !safe_host_port.is_empty() {
            return format!("{safe_scheme}://{cred_prefix}{safe_host_port}");
        }
        if !safe_scheme.is_empty() {
            return format!("{safe_scheme}://{cred_prefix}<redacted>");
        }
    }

    "<redacted-origin>".to_owned()
}

/// Wrapper for actor bearer secrets whose `Debug` output never reveals secret material.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalSecret(String);

impl LocalSecret {
    /// Validates and wraps a non-empty synthetic bearer credential without trimming internal tokens.
    pub fn new(raw: String) -> Result<Self, TransportConfigError> {
        if raw.trim().is_empty() || raw.chars().any(char::is_control) {
            return Err(TransportConfigError::EmptyCredential);
        }
        Ok(Self(raw))
    }

    /// Returns the raw credential solely at origin-validated HTTP header construction sites.
    pub(crate) fn expose_for_origin_auth(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LocalSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

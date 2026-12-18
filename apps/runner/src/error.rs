use std::fmt;

use thiserror::Error;
use vs_transport::{TransportConfigError, TransportError};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroized-on-drop opaque credential string that redacts both `Debug` and `Display`
/// and never implements `Serialize`.
///
/// Memory limitation (documented honestly per W04 Section 08): `ZeroizeOnDrop` scrubs this
/// wrapper's owned heap buffer upon drop, though allocator copies during HTTP header formatting
/// or OS/tokio buffer internals cannot be mathematically guaranteed wiped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue(String);

impl SecretValue {
    /// Wraps a non-empty secret free of ASCII control characters.
    pub fn new(raw: String) -> Result<Self, CredentialProviderError> {
        if raw.trim().is_empty() || raw.chars().any(char::is_control) {
            return Err(CredentialProviderError::EmptyOrMalformedSecret);
        }
        Ok(Self(raw))
    }

    /// Exposes the secret strictly at controlled origin-bound request boundaries.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Converts cleanly into `vs_transport::LocalSecret` at probe execution boundaries.
    pub fn to_transport_secret(
        &self,
    ) -> Result<vs_transport::LocalSecret, CredentialProviderError> {
        vs_transport::LocalSecret::new(self.0.clone())
            .map_err(|_| CredentialProviderError::EmptyOrMalformedSecret)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Sanitized errors produced during scoped credential resolution, validation, or revalidation.
///
/// Raw credentials, authorization headers, and raw AWS SDK response payloads must never appear
/// in any variant or `Display` message.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CredentialProviderError {
    #[error("local credential provider is disabled in hosted deployment profiles")]
    LocalProviderDisabledInHostedMode,

    #[error("invalid credential binding or scope configuration: {0}")]
    InvalidBinding(&'static str),

    #[error("secret reference rejected: {0}")]
    UnauthorizedSecretReference(&'static str),

    #[error("missing local credential environment variable '{0}'")]
    MissingLocalCredential(&'static str),

    #[error("local credential environment variable '{0}' contains invalid Unicode")]
    InvalidEnvUnicode(&'static str),

    #[error("empty or malformed secret credential")]
    EmptyOrMalformedSecret,

    #[error("secret payload exceeds maximum allowed byte budget")]
    OversizedSecret,

    #[error("secret payload has invalid JSON structure or missing required fields")]
    MalformedSecretPayload,

    #[error("credential expired at validation time")]
    CredentialExpired,

    #[error("credential identity metadata did not match expected actor binding")]
    IdentityMismatch,

    #[error("owner and challenger credentials resolved to non-distinct subjects or tenants")]
    NonDistinctActorIdentities,

    #[error("provider returned invalid or mismatched secret version contract")]
    VersionMismatch,

    #[error("stale or fallback secret version rejected")]
    StaleVersionFallbackDisallowed,

    #[error("credential rotation invalidated active verification snapshot")]
    RotationInvalidatedSnapshot,

    #[error("credential or assignment revoked")]
    CredentialRevoked,

    #[error("secret provider access denied")]
    ProviderAccessDenied,

    #[error("secret provider resource not found")]
    ProviderNotFound,

    #[error("secret provider unavailable")]
    ProviderUnavailable,

    #[error("secret provider request timed out")]
    ProviderTimeout,

    #[error("credential operation cancelled")]
    Cancelled,
}

impl From<TransportConfigError> for CredentialProviderError {
    fn from(value: TransportConfigError) -> Self {
        match value {
            TransportConfigError::EmptyCredential => Self::EmptyOrMalformedSecret,
            TransportConfigError::InvalidEnvironmentUnicode { var } => Self::InvalidEnvUnicode(var),
            _ => Self::InvalidBinding("invalid local transport configuration"),
        }
    }
}

/// Top-level sanitized error returned by the runner execution plane boundary.
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("runner authorization rejected: {0}")]
    AuthorizationDenied(&'static str),

    #[error("credential resolution failed: {0}")]
    Credential(#[from] CredentialProviderError),

    #[error("probe transport failed: {0}")]
    Transport(#[from] TransportError),

    #[error("invalid execution context: {0}")]
    InvalidContext(&'static str),
}

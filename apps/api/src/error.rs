use std::fmt;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroized-on-drop opaque credential wrapper with redacted `Debug` and `Display`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OpaqueApiSecret(String);

impl OpaqueApiSecret {
    pub fn new(raw: String) -> Result<Self, AuthenticationError> {
        if raw.trim().is_empty() || raw.chars().any(char::is_control) {
            return Err(AuthenticationError::MalformedCredentials);
        }
        Ok(Self(raw))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OpaqueApiSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for OpaqueApiSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Sanitized HTTP 401 authentication failures.
///
/// Must NEVER reveal cryptographic internals, expected keys, raw tokens, or digests.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthenticationError {
    #[error("missing or ambiguous authorization header")]
    MissingOrAmbiguousHeader,

    #[error("malformed bearer credentials")]
    MalformedCredentials,

    #[error("credential exceeds allowed maximum size")]
    TokenTooLarge,

    #[error("invalid or expired authentication token")]
    InvalidToken,

    #[error("wrong token purpose for endpoint")]
    WrongTokenPurpose,

    #[error("insufficient token scopes")]
    InsufficientScopes,

    #[error("principal account is inactive or revoked")]
    PrincipalRevoked,

    #[error("authentication provider unavailable")]
    AuthProviderUnavailable,

    #[error("authentication verification rate limited")]
    RateLimited,

    #[error("target actor credentials are not valid for VerifyStack API authentication")]
    TargetActorRejected,

    #[error("local development authentication bypass is disabled in hosted environments")]
    LocalBypassDisabled,
}

impl AuthenticationError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MissingOrAmbiguousHeader => "AUTH_HEADER_INVALID",
            Self::MalformedCredentials => "AUTH_MALFORMED",
            Self::TokenTooLarge => "AUTH_TOKEN_TOO_LARGE",
            Self::InvalidToken => "AUTH_INVALID_TOKEN",
            Self::WrongTokenPurpose => "AUTH_WRONG_TOKEN_USE",
            Self::InsufficientScopes => "AUTH_INSUFFICIENT_SCOPES",
            Self::PrincipalRevoked => "AUTH_PRINCIPAL_REVOKED",
            Self::AuthProviderUnavailable => "AUTH_PROVIDER_UNAVAILABLE",
            Self::RateLimited => "AUTH_RATE_LIMITED",
            Self::TargetActorRejected => "AUTH_TARGET_ACTOR_FORBIDDEN",
            Self::LocalBypassDisabled => "AUTH_LOCAL_DISABLED",
        }
    }
}

/// Sanitized HTTP 403 / 404 authorization failures.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthorizationError {
    #[error("principal lacks active organization or project membership")]
    MembershipRequired,

    #[error("operation forbidden for principal role or scope")]
    Forbidden,

    #[error("requested resource was not found or is not accessible")]
    ResourceNotFoundOrForbidden,

    #[error("authorization backend unavailable")]
    RepositoryUnavailable,
}

impl AuthorizationError {
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::MembershipRequired | Self::Forbidden => StatusCode::FORBIDDEN,
            Self::ResourceNotFoundOrForbidden => StatusCode::NOT_FOUND,
            Self::RepositoryUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub const fn code(&self) -> &'static str {
        match self {
            Self::MembershipRequired => "AUTHZ_MEMBERSHIP_REQUIRED",
            Self::Forbidden => "AUTHZ_FORBIDDEN",
            Self::ResourceNotFoundOrForbidden => "RESOURCE_NOT_FOUND",
            Self::RepositoryUnavailable => "AUTHZ_BACKEND_UNAVAILABLE",
        }
    }
}

/// Hosted startup configuration failures (`T23` & SDE Section 11.2).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StartupConfigError {
    #[error("unsupported APP_ENV '{0}'")]
    InvalidAppEnv(String),

    #[error("non-UTF-8 environment variable '{0}'")]
    InvalidEnvUnicode(&'static str),

    #[error("local authentication bypass cannot be enabled when APP_ENV is {0}")]
    LocalBypassInHostedMode(&'static str),

    #[error("hosted startup requires valid HTTPS Cognito issuer and non-placeholder client_id")]
    InvalidHostedCognitoConfig,

    #[error("hosted startup requires persistent authorization and revocation backends")]
    InMemoryAuthDisallowedInHostedMode,

    #[error("invalid runner auth secret reference for hosted mode")]
    InvalidRunnerSecretRef,

    #[error("public and internal listeners must use distinct bindings")]
    ListenerCollision,

    #[error("invalid database startup configuration: {0}")]
    InvalidDatabaseConfig(String),
}

/// Sanitized persistence layer error (never exposes SQL text, passwords, URLs, or secrets).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DatabaseError {
    #[error("database configuration invalid: {0}")]
    InvalidConfig(&'static str),

    #[error("database connection or pool unavailable")]
    Unavailable,

    #[error("database query timed out")]
    Timeout,

    #[error("cross-tenant or relational integrity constraint violation")]
    IntegrityViolation,

    #[error("resource or idempotency conflict: {0}")]
    Conflict(&'static str),

    #[error("requested persistence record was not found")]
    NotFound,

    #[error("database operation denied by role or row-level security")]
    PermissionDenied,

    #[error("queued run capacity exceeded")]
    QueueCapacityExceeded,

    #[error("persistence input rejected: {0}")]
    Validation(&'static str),

    #[error("database migration failed")]
    MigrationFailed,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: &'static str,
}

/// Unified sanitized API response error (never emits stack traces or raw tokens).
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    Unauthenticated(#[from] AuthenticationError),

    #[error("{0}")]
    Unauthorized(#[from] AuthorizationError),

    #[error("invalid request payload")]
    BadRequest(&'static str),

    #[error("conflict: {0}")]
    Conflict(&'static str),

    #[error("request payload exceeds bounded limit")]
    PayloadTooLarge(&'static str),

    #[error("validation failed: {0}")]
    Unprocessable(&'static str),

    #[error("too many requests: {0}")]
    TooManyRequests(&'static str),

    #[error("resource not found")]
    NotFound,

    #[error("{0}")]
    Database(#[from] DatabaseError),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthenticated(err) => {
                let status = match err {
                    AuthenticationError::AuthProviderUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                    AuthenticationError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                    _ => StatusCode::UNAUTHORIZED,
                };
                let body = ErrorBody {
                    code: err.code(),
                    message: "authentication required or credential rejected",
                };
                (status, Json(body)).into_response()
            }
            Self::Unauthorized(err) => {
                let status = err.status_code();
                let body = ErrorBody {
                    code: err.code(),
                    message: match status {
                        StatusCode::NOT_FOUND => "resource not found",
                        StatusCode::SERVICE_UNAVAILABLE => "authorization service unavailable",
                        _ => "operation not permitted",
                    },
                };
                (status, Json(body)).into_response()
            }
            Self::BadRequest(msg) => {
                let body = ErrorBody {
                    code: "BAD_REQUEST",
                    message: msg,
                };
                (StatusCode::BAD_REQUEST, Json(body)).into_response()
            }
            Self::Conflict(msg) => {
                let body = ErrorBody {
                    code: "CONFLICT",
                    message: msg,
                };
                (StatusCode::CONFLICT, Json(body)).into_response()
            }
            Self::PayloadTooLarge(msg) => {
                let body = ErrorBody {
                    code: "PAYLOAD_TOO_LARGE",
                    message: msg,
                };
                (StatusCode::PAYLOAD_TOO_LARGE, Json(body)).into_response()
            }
            Self::Unprocessable(msg) => {
                let body = ErrorBody {
                    code: "UNPROCESSABLE_ENTITY",
                    message: msg,
                };
                (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response()
            }
            Self::TooManyRequests(msg) => {
                let body = ErrorBody {
                    code: "RATE_OR_QUEUE_LIMIT_EXCEEDED",
                    message: msg,
                };
                (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response()
            }
            Self::NotFound => {
                let body = ErrorBody {
                    code: "RESOURCE_NOT_FOUND",
                    message: "resource not found",
                };
                (StatusCode::NOT_FOUND, Json(body)).into_response()
            }
            Self::Database(err) => {
                let (status, code, message) = match err {
                    DatabaseError::Unavailable => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "DB_UNAVAILABLE",
                        "database service unavailable",
                    ),
                    DatabaseError::Timeout => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "DB_TIMEOUT",
                        "database operation timed out",
                    ),
                    DatabaseError::Conflict(msg) => (StatusCode::CONFLICT, "DB_CONFLICT", msg),
                    DatabaseError::QueueCapacityExceeded => (
                        StatusCode::TOO_MANY_REQUESTS,
                        "QUEUE_CAPACITY_EXCEEDED",
                        "maximum queued runs exceeded",
                    ),
                    DatabaseError::NotFound => (
                        StatusCode::NOT_FOUND,
                        "RESOURCE_NOT_FOUND",
                        "resource not found",
                    ),
                    DatabaseError::PermissionDenied => (
                        StatusCode::FORBIDDEN,
                        "DB_PERMISSION_DENIED",
                        "operation not permitted",
                    ),
                    DatabaseError::IntegrityViolation | DatabaseError::Validation(_) => (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "DB_VALIDATION_OR_INTEGRITY",
                        "request violates persistence constraints",
                    ),
                    DatabaseError::InvalidConfig(_) | DatabaseError::MigrationFailed => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "DB_INTERNAL_ERROR",
                        "persistence configuration failure",
                    ),
                };
                let body = ErrorBody { code, message };
                (status, Json(body)).into_response()
            }
        }
    }
}

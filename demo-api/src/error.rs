use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use thiserror::Error;

use crate::models::ErrorEnvelope;

/// HTTP error responses for `demo-api`.
#[derive(Debug, Error)]
pub enum FixtureError {
    #[error("missing or invalid authentication credentials")]
    Unauthorized,

    #[error("access to the requested tenant invoice is denied")]
    TenantAccessDenied,

    #[error("requested invoice was not found")]
    InvoiceNotFound,
}

impl IntoResponse for FixtureError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "Missing or invalid authentication credentials.",
            ),
            Self::TenantAccessDenied => (
                StatusCode::FORBIDDEN,
                "TENANT_ACCESS_DENIED",
                "Access to the requested tenant invoice is denied.",
            ),
            Self::InvoiceNotFound => (
                StatusCode::NOT_FOUND,
                "INVOICE_NOT_FOUND",
                "Requested synthetic invoice was not found.",
            ),
        };

        (status, Json(ErrorEnvelope { code, message })).into_response()
    }
}

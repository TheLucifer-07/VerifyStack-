use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

use crate::auth::AuthenticatedPrincipal;
use crate::config::{ContextFault, FixtureMode};
use crate::error::FixtureError;
use crate::fixtures::{CHALLENGER_ALIAS, OWNER_TENANT_ID};
use crate::models::{
    EnvironmentContextResponse, ErrorEnvelope, HealthResponse, IdentityContextResponse, Invoice,
};
use crate::AppState;

/// Constructs the Axum router for `demo-api`.
///
/// Notice there is intentionally no endpoint to switch `FixtureMode` at runtime.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/invoices/{id}", get(get_invoice))
        .route(
            "/api/winter-relief/allocations/{id}",
            get(get_winter_relief_allocation),
        )
        .route("/api/context/identity", get(get_identity_context))
        .route("/api/context/environment", get(get_environment_context))
        .with_state(state)
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "demo-api",
    })
}

async fn get_invoice(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path(invoice_id): Path<String>,
) -> Result<Json<Invoice>, FixtureError> {
    let Some(invoice) = state.fixtures.get_invoice(&invoice_id) else {
        tracing::info!(
            subject = %principal.subject,
            tenant_id = %principal.tenant_id,
            invoice_id = %invoice_id,
            outcome = "not_found",
            "invoice lookup"
        );
        return Err(FixtureError::InvoiceNotFound);
    };

    if invoice.tenant_id == principal.tenant_id {
        tracing::info!(
            subject = %principal.subject,
            tenant_id = %principal.tenant_id,
            invoice_id = %invoice.id,
            outcome = "owner_allowed",
            "invoice lookup"
        );
        return Ok(Json(invoice));
    }

    match state.config.mode {
        FixtureMode::Secure => {
            tracing::info!(
                subject = %principal.subject,
                tenant_id = %principal.tenant_id,
                target_tenant = %invoice.tenant_id,
                invoice_id = %invoice.id,
                outcome = "tenant_access_denied",
                "invoice lookup"
            );
            Err(FixtureError::TenantAccessDenied)
        }
        FixtureMode::Vulnerable => {
            tracing::warn!(
                subject = %principal.subject,
                tenant_id = %principal.tenant_id,
                target_tenant = %invoice.tenant_id,
                invoice_id = %invoice.id,
                outcome = "vulnerable_cross_tenant_disclosure",
                "invoice lookup"
            );
            Ok(Json(invoice))
        }
    }
}

async fn get_winter_relief_allocation(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path(allocation_id): Path<String>,
) -> Response {
    let Some(allocation) = state.fixtures.get_winter_relief_allocation(&allocation_id) else {
        tracing::info!(
            subject = %principal.subject,
            tenant_id = %principal.tenant_id,
            allocation_id = %allocation_id,
            outcome = "not_found",
            "winter relief allocation lookup"
        );
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorEnvelope {
                code: "ALLOCATION_NOT_FOUND",
                message: "Requested synthetic winter relief allocation was not found.",
            }),
        )
            .into_response();
    };

    if allocation.tenant_id == principal.tenant_id {
        tracing::info!(
            subject = %principal.subject,
            tenant_id = %principal.tenant_id,
            allocation_id = %allocation.id,
            outcome = "owner_allowed",
            "winter relief allocation lookup"
        );
        return (StatusCode::OK, Json(allocation)).into_response();
    }

    match state.config.mode {
        FixtureMode::Secure => {
            tracing::info!(
                subject = %principal.subject,
                tenant_id = %principal.tenant_id,
                target_tenant = %allocation.tenant_id,
                allocation_id = %allocation.id,
                outcome = "tenant_access_denied",
                "winter relief allocation lookup"
            );
            FixtureError::TenantAccessDenied.into_response()
        }
        FixtureMode::Vulnerable => {
            tracing::warn!(
                subject = %principal.subject,
                tenant_id = %principal.tenant_id,
                target_tenant = %allocation.tenant_id,
                allocation_id = %allocation.id,
                outcome = "vulnerable_cross_tenant_disclosure",
                "winter relief allocation lookup"
            );
            (StatusCode::OK, Json(allocation)).into_response()
        }
    }
}

async fn get_identity_context(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
) -> Json<IdentityContextResponse> {
    let mut tenant_id = principal.tenant_id;
    let mut active = principal.active;

    if principal.alias == CHALLENGER_ALIAS {
        match state.config.context_fault {
            ContextFault::None => {}
            ContextFault::InactiveChallenger => {
                active = false;
            }
            ContextFault::SameTenant => {
                tenant_id = OWNER_TENANT_ID.to_owned();
            }
        }
    }

    tracing::info!(
        subject = %principal.subject,
        tenant_id = %tenant_id,
        active = active,
        fixture_revision = %state.config.fixture_revision,
        "identity context lookup"
    );

    Json(IdentityContextResponse {
        alias: principal.alias,
        subject: principal.subject,
        tenant_id,
        active,
        fixture_revision: state.config.fixture_revision.clone(),
        deployment_revision: state.config.deployment_revision.clone(),
    })
}

async fn get_environment_context(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
) -> Json<EnvironmentContextResponse> {
    tracing::info!(
        subject = %principal.subject,
        tenant_id = %principal.tenant_id,
        fixture_revision = %state.config.fixture_revision,
        "environment context lookup"
    );

    Json(EnvironmentContextResponse {
        service: "demo-api",
        app_env: state.config.app_env.as_str(),
        mode: state.config.mode.as_str(),
        synthetic_only: true,
        fixture_revision: state.config.fixture_revision.clone(),
        deployment_revision: state.config.deployment_revision.clone(),
        seeded_tenants: state.fixtures.seeded_tenant_ids(),
        seeded_invoice_ids: state.fixtures.seeded_invoice_ids(),
        seeded_winter_relief_ids: state.fixtures.seeded_winter_relief_ids(),
    })
}

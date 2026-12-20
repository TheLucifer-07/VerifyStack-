use serde::Serialize;

/// Authenticated synthetic principal identity resolved from a fixture credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Principal {
    pub alias: String,
    pub subject: String,
    pub tenant_id: String,
    pub active: bool,
}

/// Synthetic invoice resource stored in memory for BOLA/tenant-isolation verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Invoice {
    pub id: String,
    pub tenant_id: String,
    pub owner_subject: String,
    pub amount_cents: u64,
    pub currency: String,
    pub status: String,
    pub protected_marker: String,
}

/// Synthetic Winter Relief heating allocation stored in memory for
/// tenant-isolation verification (`GET /api/winter-relief/allocations/{id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WinterReliefAllocation {
    pub id: String,
    pub tenant_id: String,
    pub owner_subject: String,
    pub program: String,
    pub allocation_usd_cents: u64,
    pub household_ref: String,
    pub status: String,
    pub protected_marker: String,
}

/// Response payload for `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
}

/// Response payload for `GET /api/context/identity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentityContextResponse {
    pub alias: String,
    pub subject: String,
    pub tenant_id: String,
    pub active: bool,
    pub fixture_revision: String,
    pub deployment_revision: String,
}

/// Response payload for `GET /api/context/environment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvironmentContextResponse {
    pub service: &'static str,
    pub app_env: &'static str,
    pub mode: &'static str,
    pub synthetic_only: bool,
    pub fixture_revision: String,
    pub deployment_revision: String,
    pub seeded_tenants: Vec<String>,
    pub seeded_invoice_ids: Vec<String>,
    pub seeded_winter_relief_ids: Vec<String>,
}

/// Structured error envelope returned for failed requests (never includes secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorEnvelope {
    pub code: &'static str,
    pub message: &'static str,
}

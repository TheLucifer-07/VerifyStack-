//! Independent synthetic staging fixture oracle (`demo-api`).
//!
//! Built for VerifyStack W01.2 (`docs/VerifyStack_SDE_v2.0.md` Section 11.3).
//! Intentionally independent of `vs-core`, `vs-transport`, `vs-evidence`, and SQL databases.

pub mod auth;
pub mod config;
pub mod error;
pub mod fixtures;
pub mod models;
pub mod routes;

use axum::Router;

use crate::config::FixtureConfig;
use crate::fixtures::SeededFixtures;

/// Shared immutable application state for `demo-api`.
#[derive(Debug, Clone)]
pub struct AppState {
    pub config: FixtureConfig,
    pub fixtures: SeededFixtures,
}

impl AppState {
    /// Creates a new deterministic fixture state from validated startup configuration.
    pub fn new(config: FixtureConfig) -> Self {
        Self {
            config,
            fixtures: SeededFixtures::seeded(),
        }
    }
}

/// Builds the complete `demo-api` Axum router.
pub fn build_router(config: FixtureConfig) -> Router {
    routes::router(AppState::new(config))
}

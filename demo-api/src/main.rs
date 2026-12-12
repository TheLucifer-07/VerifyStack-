use std::process::ExitCode;

use demo_api::build_router;
use demo_api::config::FixtureConfig;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let config = match FixtureConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "demo-api configuration validation failed");
            return ExitCode::FAILURE;
        }
    };

    let bind_addr = config.bind_addr;
    tracing::info!(
        service = "demo-api",
        app_env = config.app_env.as_str(),
        mode = config.mode.as_str(),
        bind_addr = %bind_addr,
        fixture_revision = %config.fixture_revision,
        deployment_revision = %config.deployment_revision,
        "starting synthetic fixture API"
    );

    let listener = match TcpListener::bind(bind_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(error = %err, bind_addr = %bind_addr, "failed to bind TCP listener");
            return ExitCode::FAILURE;
        }
    };

    let app = build_router(config);

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!(error = %err, "demo-api server exited with error");
        return ExitCode::FAILURE;
    }

    tracing::info!("demo-api shutdown complete");
    ExitCode::SUCCESS
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl-C signal handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM signal handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("shutdown signal received, draining connections");
}

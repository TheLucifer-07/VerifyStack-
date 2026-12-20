//! VerifyStack control plane binary (`vs-api`).
//!
//! Validates W04/W05 hosted/local startup configuration invariants (`T23`: fails closed when
//! hosted mode lacks persistent PostgreSQL configuration, `verify-full` TLS, or HTTPS Cognito),
//! then binds the separated public (`/v1/*`) and internal (`/internal/v1/*`) Axum servers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::Parser;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::Serialize;
use tokio::net::TcpListener;

use vs_api::{
    build_pg_internal_router, build_pg_public_router, check_database_readiness, sweep_expired_runs,
    ApiAppEnv, ApiError, ApiFullStartupConfig, AuthenticationError, CognitoAuthConfig,
    CognitoJwtVerifier, HttpsJwksSource, JwksBoxFuture, JwksSource, LocalSessionIssuer, PgApiState,
    CRATE_ROLE,
};

const LOCAL_STUB_ISSUER: &str = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_LocalStub";

#[derive(Debug, Parser)]
#[command(name = "vs-api", about = "VerifyStack Control Plane API")]
struct ApiArgs {
    /// Validate startup configuration invariants and exit without binding sockets.
    #[arg(long)]
    check_config: bool,
}

#[derive(Debug)]
struct StaticJwksSource {
    jwks_bytes: Vec<u8>,
}

impl JwksSource for StaticJwksSource {
    fn fetch_jwks<'a>(
        &'a self,
        _jwks_uri: &'a str,
    ) -> JwksBoxFuture<'a, Result<Vec<u8>, AuthenticationError>> {
        let bytes = self.jwks_bytes.clone();
        Box::pin(async move { Ok(bytes) })
    }
}

#[derive(Serialize)]
struct LocalAccessClaims {
    iss: String,
    sub: String,
    exp: u64,
    nbf: u64,
    iat: u64,
    token_use: &'static str,
    client_id: String,
    scope: String,
}

struct LocalDevJwtAuthority {
    kid: String,
    issuer: String,
    client_id: String,
    encoding_key: EncodingKey,
    jwks_bytes: Vec<u8>,
}

impl LocalDevJwtAuthority {
    fn generate(client_id: &str) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| format!("failed to generate local dev P-256 key: {e:?}"))?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .map_err(|e| format!("failed to parse local dev P-256 key: {e:?}"))?;
        let pub_bytes = pair.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err("unexpected P-256 public key encoding".to_owned());
        }
        let kid = "local-dev-es256-1".to_owned();
        let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "use": "sig",
                "alg": "ES256",
                "kid": kid,
                "x": x,
                "y": y
            }]
        });
        Ok(Self {
            kid,
            issuer: LOCAL_STUB_ISSUER.to_owned(),
            client_id: client_id.to_owned(),
            encoding_key: EncodingKey::from_ec_der(pkcs8.as_ref()),
            jwks_bytes: jwks.to_string().into_bytes(),
        })
    }

    fn build_verifier(&self) -> Result<Arc<CognitoJwtVerifier>, AuthenticationError> {
        let mut cfg =
            CognitoAuthConfig::new_https(&self.issuer, &self.client_id, BTreeSet::new(), None)?;
        cfg.allowed_algs = vec![Algorithm::ES256];
        let src = Arc::new(StaticJwksSource {
            jwks_bytes: self.jwks_bytes.clone(),
        });
        Ok(Arc::new(CognitoJwtVerifier::new(cfg, src)))
    }
}

impl LocalSessionIssuer for LocalDevJwtAuthority {
    fn issue_local_access_token(
        &self,
        subject: &str,
        now_epoch_secs: u64,
    ) -> Result<String, ApiError> {
        let mut hdr = Header::new(Algorithm::ES256);
        hdr.kid = Some(self.kid.clone());
        let claims = LocalAccessClaims {
            iss: self.issuer.clone(),
            sub: subject.to_owned(),
            exp: now_epoch_secs.saturating_add(3600),
            nbf: now_epoch_secs.saturating_sub(5),
            iat: now_epoch_secs,
            token_use: "access",
            client_id: self.client_id.clone(),
            scope: "openid profile".to_owned(),
        };
        encode(&hdr, &claims, &self.encoding_key)
            .map_err(|_| ApiError::Unauthenticated(AuthenticationError::AuthProviderUnavailable))
    }
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_local_dotenv_map() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    // Never load .env automatically when process explicitly declares hosted mode.
    if let Ok(env_val) = std::env::var("APP_ENV") {
        let lower = env_val.trim().to_ascii_lowercase();
        if lower == "demo" || lower == "pilot" {
            return map;
        }
    }
    let path = Path::new(".env");
    let Ok(contents) = std::fs::read_to_string(path) else {
        return map;
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() {
                map.insert(key.to_owned(), val.to_owned());
            }
        }
    }
    map
}

fn lookup_env_with_local_dotenv(
    dotenv: &BTreeMap<String, String>,
    key: &str,
) -> Result<String, std::env::VarError> {
    match std::env::var(key) {
        Ok(v) => Ok(v),
        Err(std::env::VarError::NotPresent) => dotenv
            .get(key)
            .cloned()
            .ok_or(std::env::VarError::NotPresent),
        Err(e) => Err(e),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = ApiArgs::parse();
    let dotenv = load_local_dotenv_map();

    let cfg = match ApiFullStartupConfig::from_lookup(|k| lookup_env_with_local_dotenv(&dotenv, k))
    {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("vs-api startup failed closed: {err}");
            return ExitCode::from(13);
        }
    };

    eprintln!(
        "vs-api initialized (role={CRATE_ROLE}, env={}, core={}, evidence={}, public_bind={}, internal_bind={}, db={} ({}))",
        cfg.api.app_env.as_str(),
        vs_core::CRATE_ROLE,
        vs_evidence::CRATE_ROLE,
        cfg.api.public_bind,
        cfg.api.internal_bind,
        cfg.db.profile.as_str(),
        cfg.db.database_url.redacted(),
    );

    if args.check_config {
        return ExitCode::SUCCESS;
    }

    let pool = match cfg.db.connect_runtime_pool().await {
        Ok(p) => p,
        Err(err) => {
            tracing::error!(error = %err, "failed to connect to PostgreSQL pool");
            return ExitCode::from(13);
        }
    };

    if let Err(err) = check_database_readiness(&pool).await {
        tracing::error!(error = %err, "initial database readiness check failed");
        return ExitCode::from(13);
    }

    let (cognito, local_issuer): (Arc<CognitoJwtVerifier>, Option<Arc<dyn LocalSessionIssuer>>) =
        if cfg.api.app_env == ApiAppEnv::Local
            && cfg.api.local_auth_bypass_enabled
            && cfg.api.public_bind.ip().is_loopback()
        {
            let client_id = cfg
                .api
                .cognito_client_id
                .as_deref()
                .filter(|c| !c.contains("PLACEHOLDER"))
                .unwrap_or("local-dev-client");
            let auth = match LocalDevJwtAuthority::generate(client_id) {
                Ok(a) => Arc::new(a),
                Err(err) => {
                    tracing::error!(error = %err, "failed to initialize local dev JWT authority");
                    return ExitCode::from(13);
                }
            };
            let verifier = match auth.build_verifier() {
                Ok(v) => v,
                Err(err) => {
                    tracing::error!(error = %err, "failed to initialize local Cognito verifier");
                    return ExitCode::from(13);
                }
            };
            tracing::warn!("APP_ENV=local loopback local-session endpoint enabled");
            (verifier, Some(auth as Arc<dyn LocalSessionIssuer>))
        } else {
            let issuer_url = cfg
                .api
                .cognito_issuer
                .as_deref()
                .unwrap_or(LOCAL_STUB_ISSUER);
            let client_id = cfg
                .api
                .cognito_client_id
                .as_deref()
                .unwrap_or("local-dev-client");
            let cognito_cfg =
                match CognitoAuthConfig::new_https(issuer_url, client_id, BTreeSet::new(), None) {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::error!(error = %err, "invalid Cognito configuration");
                        return ExitCode::from(13);
                    }
                };
            let jwks_src =
                match HttpsJwksSource::new(&cognito_cfg.jwks_uri, cognito_cfg.max_jwks_bytes) {
                    Ok(s) => Arc::new(s),
                    Err(err) => {
                        tracing::error!(error = %err, "invalid JWKS URI");
                        return ExitCode::from(13);
                    }
                };
            (
                Arc::new(CognitoJwtVerifier::new(cognito_cfg, jwks_src)),
                None,
            )
        };

    let mut state = PgApiState::new(pool.clone(), cognito, Arc::new(current_epoch_secs));
    if let Some(issuer) = local_issuer {
        state = state.with_local_session_issuer(issuer);
    }

    // Optional background sweeper when SCHEDULER_DATABASE_URL is configured.
    if let Ok(sched_url) = lookup_env_with_local_dotenv(&dotenv, "SCHEDULER_DATABASE_URL") {
        if !sched_url.trim().is_empty() {
            let mut sched_cfg = cfg.db.clone();
            if let Ok(parsed) = vs_api::SecretDbUrl::parse(&sched_url) {
                sched_cfg.database_url = parsed;
                if let Ok(sched_pool) = sched_cfg.connect_runtime_pool().await {
                    tokio::spawn(async move {
                        let mut interval = tokio::time::interval(Duration::from_secs(5));
                        loop {
                            interval.tick().await;
                            let _ = sweep_expired_runs(&sched_pool, 25).await;
                        }
                    });
                }
            }
        }
    }

    let public_listener = match TcpListener::bind(cfg.api.public_bind).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(error = %err, bind = %cfg.api.public_bind, "failed to bind public API listener");
            return ExitCode::from(13);
        }
    };
    let internal_listener = match TcpListener::bind(cfg.api.internal_bind).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(error = %err, bind = %cfg.api.internal_bind, "failed to bind internal runner API listener");
            return ExitCode::from(13);
        }
    };

    tracing::info!(
        public_bind = %cfg.api.public_bind,
        internal_bind = %cfg.api.internal_bind,
        "VerifyStack control plane listening"
    );

    let public_app = build_pg_public_router(state.clone());
    let internal_app = build_pg_internal_router(state);

    let pub_srv =
        axum::serve(public_listener, public_app).with_graceful_shutdown(shutdown_signal());
    let int_srv =
        axum::serve(internal_listener, internal_app).with_graceful_shutdown(shutdown_signal());

    tokio::select! {
        res = pub_srv => {
            if let Err(err) = res {
                tracing::error!(error = %err, "public API server exited with error");
                return ExitCode::FAILURE;
            }
        }
        res = int_srv => {
            if let Err(err) = res {
                tracing::error!(error = %err, "internal API server exited with error");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("vs-api shutdown signal received");
}

use std::env::VarError;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{Executor, PgPool, Row};
use url::Url;
use vs_evidence::sha256_hex;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::{ApiAppEnv, ApiStartupConfig, AuthPersistenceMode};
use crate::error::{DatabaseError, StartupConfigError};

/// Version-controlled SQL migrations (`0001`..`0009`) embedded in `vs-api`.
pub const EMBEDDED_MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_schema_and_types",
        include_str!("../../../database/migrations/0001_schema_and_types.sql"),
    ),
    (
        "0002_identity_and_memberships",
        include_str!("../../../database/migrations/0002_identity_and_memberships.sql"),
    ),
    (
        "0003_targets_actors_rules",
        include_str!("../../../database/migrations/0003_targets_actors_rules.sql"),
    ),
    (
        "0004_deployments_runs_slots",
        include_str!("../../../database/migrations/0004_deployments_runs_slots.sql"),
    ),
    (
        "0005_observations_results_audit",
        include_str!("../../../database/migrations/0005_observations_results_audit.sql"),
    ),
    (
        "0006_immutability_and_state_triggers",
        include_str!("../../../database/migrations/0006_immutability_and_state_triggers.sql"),
    ),
    (
        "0007_rls_and_grants",
        include_str!("../../../database/migrations/0007_rls_and_grants.sql"),
    ),
    (
        "0008_indexes",
        include_str!("../../../database/migrations/0008_indexes.sql"),
    ),
    (
        "0009_global_queue_cap",
        include_str!("../../../database/migrations/0009_global_queue_cap.sql"),
    ),
    (
        "0010_w05_ext_synthetic_isolation",
        include_str!("../../../database/migrations/0010_w05_ext_synthetic_isolation.sql"),
    ),
    (
        "0011_w05_ext_scalability_indexes",
        include_str!("../../../database/migrations/0011_w05_ext_scalability_indexes.sql"),
    ),
    (
        "0012_w06_w09_cedar_and_release_gates",
        include_str!("../../../database/migrations/0012_w06_w09_cedar_and_release_gates.sql"),
    ),
    (
        "0013_w07_principal_project_discovery",
        include_str!("../../../database/migrations/0013_w07_principal_project_discovery.sql"),
    ),
    (
        "0014_w07_runner_admin_rls",
        include_str!("../../../database/migrations/0014_w07_runner_admin_rls.sql"),
    ),
    (
        "0015_w07_user_discovery_rls",
        include_str!("../../../database/migrations/0015_w07_user_discovery_rls.sql"),
    ),
];

/// Supported PostgreSQL deployment profiles (`W05` Spec Section 05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbProfile {
    Local,
    Supabase,
    Rds,
}

impl DbProfile {
    pub fn parse(raw: &str) -> Result<Self, DatabaseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "supabase" => Ok(Self::Supabase),
            "rds" => Ok(Self::Rds),
            _ => Err(DatabaseError::InvalidConfig("unsupported DB_PROFILE")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Supabase => "supabase",
            Self::Rds => "rds",
        }
    }
}

/// Explicitly validated TLS verification mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbSslMode {
    Disable,
    Require,
    VerifyCa,
    VerifyFull,
}

impl DbSslMode {
    pub fn parse(raw: &str) -> Result<Self, DatabaseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            _ => Err(DatabaseError::InvalidConfig(
                "unsupported DB_SSL_MODE (expected disable|require|verify-ca|verify-full)",
            )),
        }
    }

    pub const fn to_sqlx(self) -> PgSslMode {
        match self {
            Self::Disable => PgSslMode::Disable,
            Self::Require => PgSslMode::Require,
            Self::VerifyCa => PgSslMode::VerifyCa,
            Self::VerifyFull => PgSslMode::VerifyFull,
        }
    }
}

/// Masked database connection URL preventing password exposure in logs, Debug, or Display.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretDbUrl {
    raw: String,
    #[zeroize(skip)]
    redacted_label: String,
}

impl SecretDbUrl {
    pub fn parse(raw: &str) -> Result<Self, DatabaseError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
            return Err(DatabaseError::InvalidConfig("invalid database URL format"));
        }
        let parsed = Url::parse(trimmed)
            .map_err(|_| DatabaseError::InvalidConfig("malformed database URL"))?;
        if parsed.scheme() != "postgres" && parsed.scheme() != "postgresql" {
            return Err(DatabaseError::InvalidConfig(
                "database URL must use postgres:// or postgresql:// scheme",
            ));
        }
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or(DatabaseError::InvalidConfig("database URL missing host"))?;
        let port = parsed.port().unwrap_or(5432);
        let db = parsed.path().trim_start_matches('/');
        if db.is_empty() {
            return Err(DatabaseError::InvalidConfig(
                "database URL missing database name",
            ));
        }
        let redacted_label = format!("postgres://[REDACTED]@{host}:{port}/{db}");
        Ok(Self {
            raw: trimmed.to_owned(),
            redacted_label,
        })
    }

    pub fn host(&self) -> Option<String> {
        Url::parse(&self.raw)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
    }

    pub fn sslmode_query_param(&self) -> Option<String> {
        Url::parse(&self.raw).ok().and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k.eq_ignore_ascii_case("sslmode"))
                .map(|(_, v)| v.into_owned())
        })
    }

    pub fn redacted(&self) -> &str {
        &self.redacted_label
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.raw
    }
}

impl fmt::Debug for SecretDbUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecretDbUrl")
            .field(&self.redacted_label)
            .finish()
    }
}

impl fmt::Display for SecretDbUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_label)
    }
}

/// Reviewed PostgreSQL connection & pool configuration for Local, Supabase, and RDS profiles.
#[derive(Debug, Clone)]
pub struct DbConfig {
    pub app_env: ApiAppEnv,
    pub profile: DbProfile,
    pub database_url: SecretDbUrl,
    pub migration_database_url: Option<SecretDbUrl>,
    pub ssl_mode: DbSslMode,
    pub ssl_root_cert_path: Option<PathBuf>,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub connect_timeout: Duration,
    pub statement_timeout_ms: u32,
    pub lock_timeout_ms: u32,
    pub idle_in_transaction_timeout_ms: u32,
}

impl DbConfig {
    /// Parses & enforces fail-closed TLS/profile/pool limits from environment lookup.
    pub fn from_lookup<F>(app_env: ApiAppEnv, mut lookup: F) -> Result<Self, DatabaseError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        let profile = match lookup("DB_PROFILE") {
            Ok(v) if !v.trim().is_empty() => DbProfile::parse(&v)?,
            Ok(_) | Err(VarError::NotPresent) => match app_env {
                ApiAppEnv::Local => DbProfile::Supabase,
                ApiAppEnv::Demo | ApiAppEnv::Pilot => DbProfile::Rds,
            },
            Err(VarError::NotUnicode(_)) => {
                return Err(DatabaseError::InvalidConfig("non-UTF-8 DB_PROFILE"));
            }
        };

        if matches!(app_env, ApiAppEnv::Demo | ApiAppEnv::Pilot) && profile == DbProfile::Local {
            return Err(DatabaseError::InvalidConfig(
                "DB_PROFILE=local is forbidden when APP_ENV is hosted",
            ));
        }

        let raw_db_url = match lookup("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => {
                return Err(DatabaseError::InvalidConfig(
                    "DATABASE_URL is required for PostgreSQL persistence",
                ));
            }
        };
        let database_url = SecretDbUrl::parse(&raw_db_url)?;

        let migration_database_url = match lookup("MIGRATION_DATABASE_URL") {
            Ok(v) if !v.trim().is_empty() => Some(SecretDbUrl::parse(&v)?),
            Ok(_) | Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => {
                return Err(DatabaseError::InvalidConfig(
                    "non-UTF-8 MIGRATION_DATABASE_URL",
                ));
            }
        };

        let ssl_mode = match lookup("DB_SSL_MODE") {
            Ok(v) if !v.trim().is_empty() => DbSslMode::parse(&v)?,
            Ok(_) | Err(VarError::NotPresent) => match profile {
                DbProfile::Local => DbSslMode::Disable,
                DbProfile::Supabase | DbProfile::Rds => DbSslMode::VerifyFull,
            },
            Err(VarError::NotUnicode(_)) => {
                return Err(DatabaseError::InvalidConfig("non-UTF-8 DB_SSL_MODE"));
            }
        };

        let ssl_root_cert_path = match lookup("DB_SSL_ROOT_CERT_PATH") {
            Ok(v) if !v.trim().is_empty() => {
                let p = PathBuf::from(v.trim());
                if !p.is_file() {
                    return Err(DatabaseError::InvalidConfig(
                        "DB_SSL_ROOT_CERT_PATH does not point to a readable file",
                    ));
                }
                Some(p)
            }
            Ok(_) | Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => {
                return Err(DatabaseError::InvalidConfig(
                    "non-UTF-8 DB_SSL_ROOT_CERT_PATH",
                ));
            }
        };

        let max_connections = parse_u32_bounded(&mut lookup, "DB_MAX_CONNECTIONS", 5, 1, 64)?;
        let min_connections =
            parse_u32_bounded(&mut lookup, "DB_MIN_CONNECTIONS", 0, 0, max_connections)?;
        let acquire_timeout_secs =
            parse_u32_bounded(&mut lookup, "DB_ACQUIRE_TIMEOUT_SECONDS", 5, 1, 60)?;
        let connect_timeout_secs =
            parse_u32_bounded(&mut lookup, "DB_CONNECT_TIMEOUT_SECONDS", 5, 1, 60)?;
        let statement_timeout_ms =
            parse_u32_bounded(&mut lookup, "DB_STATEMENT_TIMEOUT_MS", 5_000, 100, 60_000)?;
        let lock_timeout_ms =
            parse_u32_bounded(&mut lookup, "DB_LOCK_TIMEOUT_MS", 2_000, 50, 30_000)?;
        let idle_in_tx_ms = parse_u32_bounded(
            &mut lookup,
            "DB_IDLE_IN_TRANSACTION_TIMEOUT_MS",
            10_000,
            100,
            60_000,
        )?;

        let cfg = Self {
            app_env,
            profile,
            database_url,
            migration_database_url,
            ssl_mode,
            ssl_root_cert_path,
            max_connections,
            min_connections,
            acquire_timeout: Duration::from_secs(u64::from(acquire_timeout_secs)),
            connect_timeout: Duration::from_secs(u64::from(connect_timeout_secs)),
            statement_timeout_ms,
            lock_timeout_ms,
            idle_in_transaction_timeout_ms: idle_in_tx_ms,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates TLS, host, and pool invariants across `local`, `supabase`, and `rds`.
    pub fn validate(&self) -> Result<(), DatabaseError> {
        if matches!(self.app_env, ApiAppEnv::Demo | ApiAppEnv::Pilot)
            && self.profile == DbProfile::Local
        {
            return Err(DatabaseError::InvalidConfig(
                "local DB profile is disallowed in hosted mode",
            ));
        }

        if self.min_connections > self.max_connections || self.max_connections == 0 {
            return Err(DatabaseError::InvalidConfig(
                "invalid DB pool connection bounds",
            ));
        }

        // Prevent query string downgrade attacks (?sslmode=disable in remote/TLS config).
        for url in [&self.database_url]
            .into_iter()
            .chain(self.migration_database_url.iter())
        {
            if let Some(q_mode) = url.sslmode_query_param() {
                let parsed_q = DbSslMode::parse(&q_mode)?;
                if matches!(self.profile, DbProfile::Supabase | DbProfile::Rds)
                    && parsed_q != DbSslMode::VerifyFull
                {
                    return Err(DatabaseError::InvalidConfig(
                        "remote profiles reject non-verify-full sslmode query parameters",
                    ));
                }
                if self.ssl_mode == DbSslMode::VerifyFull && parsed_q != DbSslMode::VerifyFull {
                    return Err(DatabaseError::InvalidConfig(
                        "URL sslmode conflicts with required verify-full TLS policy",
                    ));
                }
            }
        }

        match self.profile {
            DbProfile::Supabase | DbProfile::Rds => {
                if self.ssl_mode != DbSslMode::VerifyFull {
                    return Err(DatabaseError::InvalidConfig(
                        "supabase and rds profiles require DB_SSL_MODE=verify-full",
                    ));
                }
                if self.profile == DbProfile::Supabase {
                    if let Some(host) = self.database_url.host() {
                        if is_loopback_host(&host) {
                            return Err(DatabaseError::InvalidConfig(
                                "supabase profile cannot target loopback host without explicit local profile",
                            ));
                        }
                    }
                }
            }
            DbProfile::Local => {
                let is_loopback = self
                    .database_url
                    .host()
                    .as_deref()
                    .is_some_and(is_loopback_host);
                if !is_loopback && self.ssl_mode != DbSslMode::VerifyFull {
                    return Err(DatabaseError::InvalidConfig(
                        "non-loopback database hosts require DB_SSL_MODE=verify-full",
                    ));
                }
            }
        }

        Ok(())
    }

    pub fn runtime_connect_options(&self) -> Result<PgConnectOptions, DatabaseError> {
        self.build_connect_options(&self.database_url)
    }

    pub fn migration_connect_options(&self) -> Result<PgConnectOptions, DatabaseError> {
        let target = self
            .migration_database_url
            .as_ref()
            .unwrap_or(&self.database_url);
        self.build_connect_options(target)
    }

    fn build_connect_options(&self, url: &SecretDbUrl) -> Result<PgConnectOptions, DatabaseError> {
        let mut opts = PgConnectOptions::from_str(url.as_str())
            .map_err(|_| DatabaseError::InvalidConfig("invalid PostgreSQL connection options"))?
            .ssl_mode(self.ssl_mode.to_sqlx())
            .application_name("verifystack-api");

        if let Some(ref ca_path) = self.ssl_root_cert_path {
            opts = opts.ssl_root_cert(ca_path);
        }
        Ok(opts)
    }

    /// Creates an actively verified SQLx runtime connection pool with session safety timeouts.
    pub async fn connect_runtime_pool(&self) -> Result<PgPool, DatabaseError> {
        self.validate()?;
        let connect_opts = self.runtime_connect_options()?;
        self.build_pool(connect_opts, self.max_connections, self.min_connections)
            .await
    }

    /// Creates a narrow migration connection pool (`max = 2`) for schema migrations.
    pub async fn connect_migration_pool(&self) -> Result<PgPool, DatabaseError> {
        self.validate()?;
        let connect_opts = self.migration_connect_options()?;
        self.build_pool(connect_opts, 2, 0).await
    }

    async fn build_pool(
        &self,
        connect_opts: PgConnectOptions,
        max_conns: u32,
        min_conns: u32,
    ) -> Result<PgPool, DatabaseError> {
        let stmt_ms = self.statement_timeout_ms;
        let lock_ms = self.lock_timeout_ms;
        let idle_tx_ms = self.idle_in_transaction_timeout_ms;
        let connect_timeout = self.connect_timeout;

        let pool_fut = PgPoolOptions::new()
            .max_connections(max_conns)
            .min_connections(min_conns)
            .acquire_timeout(self.acquire_timeout)
            .idle_timeout(Some(Duration::from_secs(300)))
            .max_lifetime(Some(Duration::from_secs(1800)))
            .test_before_acquire(true)
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    let stmt_str = format!("{stmt_ms}ms");
                    let lock_str = format!("{lock_ms}ms");
                    let idle_str = format!("{idle_tx_ms}ms");
                    sqlx::query(
                        "SELECT pg_catalog.set_config('statement_timeout', $1, false), \
                                pg_catalog.set_config('lock_timeout', $2, false), \
                                pg_catalog.set_config('idle_in_transaction_session_timeout', $3, false), \
                                pg_catalog.set_config('TimeZone', 'UTC', false)",
                    )
                    .bind(stmt_str)
                    .bind(lock_str)
                    .bind(idle_str)
                    .execute(conn)
                    .await?;
                    Ok(())
                })
            })
            .connect_with(connect_opts);

        tokio::time::timeout(connect_timeout + self.acquire_timeout, pool_fut)
            .await
            .map_err(|_| DatabaseError::Timeout)?
            .map_err(|err| sanitize_sqlx_error(&err))
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_matches(|c| c == '[' || c == ']');
    trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" || trimmed == "::1"
}

fn parse_u32_bounded<F>(
    lookup: &mut F,
    key: &'static str,
    default: u32,
    min: u32,
    max: u32,
) -> Result<u32, DatabaseError>
where
    F: FnMut(&str) -> Result<String, VarError>,
{
    match lookup(key) {
        Ok(v) if !v.trim().is_empty() => {
            let parsed = v
                .trim()
                .parse::<u32>()
                .map_err(|_| DatabaseError::InvalidConfig("invalid integer DB config setting"))?;
            if parsed < min || parsed > max {
                return Err(DatabaseError::InvalidConfig(
                    "DB integer config setting outside permitted bounds",
                ));
            }
            Ok(parsed)
        }
        Ok(_) | Err(VarError::NotPresent) => Ok(default),
        Err(VarError::NotUnicode(_)) => {
            Err(DatabaseError::InvalidConfig("non-UTF-8 DB config value"))
        }
    }
}

/// Executes versioned embedded migrations (`0001`..`0009`) atomically in order,
/// verifying SHA-256 checksums for previously applied migrations.
pub async fn run_embedded_migrations(pool: &PgPool) -> Result<(), DatabaseError> {
    let mut track_tx = pool
        .begin()
        .await
        .map_err(|_| DatabaseError::MigrationFailed)?;
    sqlx::raw_sql(
        "SET LOCAL ROLE vs_schema_owner;
         CREATE TABLE IF NOT EXISTS verifystack.schema_migrations (
             version     TEXT PRIMARY KEY,
             sha256      CHAR(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
             applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
         );",
    )
    .execute(&mut *track_tx)
    .await
    .map_err(|_| DatabaseError::MigrationFailed)?;
    track_tx
        .commit()
        .await
        .map_err(|_| DatabaseError::MigrationFailed)?;

    for (version, sql) in EMBEDDED_MIGRATIONS {
        let checksum = sha256_hex(sql.as_bytes());
        let existing_opt =
            sqlx::query("SELECT sha256 FROM verifystack.schema_migrations WHERE version = $1")
                .bind(*version)
                .fetch_optional(pool)
                .await
                .map_err(|_| DatabaseError::MigrationFailed)?;

        if let Some(row) = existing_opt {
            let applied_sha: String = row
                .try_get("sha256")
                .map_err(|_| DatabaseError::MigrationFailed)?;
            if applied_sha != checksum {
                return Err(DatabaseError::MigrationFailed);
            }
            continue;
        }

        let mut tx = pool
            .begin()
            .await
            .map_err(|_| DatabaseError::MigrationFailed)?;
        let sql_static: &'static str = sql;
        tx.execute(sqlx::raw_sql(sql_static))
            .await
            .map_err(|_| DatabaseError::MigrationFailed)?;
        sqlx::query("INSERT INTO verifystack.schema_migrations (version, sha256) VALUES ($1, $2)")
            .bind(*version)
            .bind(&checksum)
            .execute(&mut *tx)
            .await
            .map_err(|_| DatabaseError::MigrationFailed)?;
        tx.commit()
            .await
            .map_err(|_| DatabaseError::MigrationFailed)?;
    }
    Ok(())
}

/// Performs a bounded readiness check (`SELECT 1`) used by `GET /readyz`.
pub async fn check_database_readiness(pool: &PgPool) -> Result<(), DatabaseError> {
    let val: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(pool)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;
    if val == 1 {
        Ok(())
    } else {
        Err(DatabaseError::Unavailable)
    }
}

/// Translates SQLx/PostgreSQL errors into sanitized application `DatabaseError` values without
/// leaking raw SQL text, connection URLs, passwords, or internal schema details.
pub fn sanitize_sqlx_error(err: &sqlx::Error) -> DatabaseError {
    match err {
        sqlx::Error::RowNotFound => DatabaseError::NotFound,
        sqlx::Error::PoolTimedOut => DatabaseError::Timeout,
        sqlx::Error::PoolClosed | sqlx::Error::Io(_) | sqlx::Error::Tls(_) => {
            DatabaseError::Unavailable
        }
        sqlx::Error::Database(db_err) => {
            let code_opt = db_err.code();
            let code = code_opt.as_deref().unwrap_or("");
            match code {
                // Insufficient privilege / RLS violation / trigger immutable violation
                "42501" => DatabaseError::PermissionDenied,
                // Integrity constraints: FK, CHECK, NOT NULL
                "23502" | "23503" | "23514" => DatabaseError::IntegrityViolation,
                // Unique constraint conflict (note idempotency vs active target slot)
                "23505" => DatabaseError::Conflict("uniqueness constraint conflict"),
                // State transition trigger violation (22023)
                "22023" => DatabaseError::Conflict("invalid state transition"),
                // Query canceled / lock timeout
                "57014" | "55P03" => DatabaseError::Timeout,
                _ => DatabaseError::Unavailable,
            }
        }
        _ => DatabaseError::Unavailable,
    }
}

/// Complete W05 startup configuration enforcing PostgreSQL persistence in all runtime profiles
/// (`Supabase` default locally, `Rds`/`Supabase` hosted, zero local-only in-memory runtime fallback).
#[derive(Debug, Clone)]
pub struct ApiFullStartupConfig {
    pub api: ApiStartupConfig,
    pub db: DbConfig,
}

impl ApiFullStartupConfig {
    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, StartupConfigError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        let api = ApiStartupConfig::from_lookup(&mut lookup)?;
        if api.app_env != ApiAppEnv::Local
            && api.persistence_mode != AuthPersistenceMode::PersistentDatabaseBacked
        {
            return Err(StartupConfigError::InMemoryAuthDisallowedInHostedMode);
        }
        let db = DbConfig::from_lookup(api.app_env, &mut lookup)
            .map_err(|e| StartupConfigError::InvalidDatabaseConfig(e.to_string()))?;

        Ok(Self { api, db })
    }
}

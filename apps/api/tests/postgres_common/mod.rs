#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;
use vs_api::{
    run_embedded_migrations, ApiAppEnv, CognitoJwtVerifier, DbConfig, DbProfile, DbSslMode,
    JwksSource, PgApiState, SecretDbUrl,
};

#[path = "../common/mod.rs"]
pub mod jwt_common;

#[allow(unused_imports)]
pub use jwt_common::{
    default_test_cognito_config, EphemeralJwtKey, MockJwksSource, TestCognitoClaims,
};

pub const TEST_SUPER_PW: &str = "boot_super_pw_1234";
pub const TEST_MIGRATOR_PW: &str = "mig_pw_local_1234";
pub const TEST_RUNTIME_PW: &str = "api_pw_local_1234";
pub const TEST_SCHEDULER_PW: &str = "sch_pw_local_1234";
pub const TEST_RETENTION_PW: &str = "ret_pw_local_1234";
pub const TEST_READONLY_PW: &str = "ro_pw_local_1234";

pub fn pg_bin_dir() -> PathBuf {
    if let Ok(p) = std::env::var("VERIFYSTACK_PG_BIN") {
        let path = PathBuf::from(p);
        if path.is_dir() {
            return path;
        }
    }
    let win_pg = Path::new(r"C:\Program Files\PostgreSQL\19\bin");
    if win_pg.is_dir() {
        return win_pg.to_path_buf();
    }
    PathBuf::new()
}

fn pg_tool(name: &str) -> PathBuf {
    let dir = pg_bin_dir();
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    if dir.as_os_str().is_empty() {
        PathBuf::from(exe)
    } else {
        dir.join(exe)
    }
}

pub fn openssl_bin() -> PathBuf {
    let win_git = Path::new(r"C:\Program Files\Git\usr\bin\openssl.exe");
    if win_git.is_file() {
        return win_git.to_path_buf();
    }
    PathBuf::from("openssl")
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("failed to bind ephemeral loopback port: {e}"));
    listener
        .local_addr()
        .unwrap_or_else(|e| panic!("failed to inspect local_addr: {e}"))
        .port()
}

#[derive(Debug, Clone)]
pub struct TlsTestMaterial {
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
}

/// Isolated local PostgreSQL 18.6 test instance running on `127.0.0.1:<ephemeral_port>`.
pub struct EphemeralPostgres {
    pub root_dir: PathBuf,
    pub data_dir: PathBuf,
    pub port: u16,
    pub db_name: String,
    pub tls: Option<TlsTestMaterial>,
}

impl EphemeralPostgres {
    pub fn start(enable_tls: bool, tls_san: &str) -> Self {
        let root_dir = std::env::temp_dir().join(format!("vs_pg_int_{}", Uuid::new_v4().simple()));
        let data_dir = root_dir.join("data");
        fs::create_dir_all(&root_dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));

        let pw_file = root_dir.join("super.pw");
        fs::write(&pw_file, TEST_SUPER_PW).unwrap_or_else(|e| panic!("write pw failed: {e}"));

        let init_log = root_dir.join("initdb.log");
        let init_stdout =
            fs::File::create(&init_log).unwrap_or_else(|e| panic!("create initdb.log failed: {e}"));
        let init_stderr = init_stdout
            .try_clone()
            .unwrap_or_else(|e| panic!("clone initdb.log failed: {e}"));
        let init_status = Command::new(pg_tool("initdb"))
            .arg("-D")
            .arg(&data_dir)
            .arg("-U")
            .arg("postgres")
            .arg("--auth=scram-sha-256")
            .arg(format!("--pwfile={}", pw_file.display()))
            .arg("-E")
            .arg("UTF8")
            .arg("--no-locale")
            .arg("--no-sync")
            .stdin(Stdio::null())
            .stdout(Stdio::from(init_stdout))
            .stderr(Stdio::from(init_stderr))
            .status()
            .unwrap_or_else(|e| panic!("initdb spawn failed: {e}"));
        assert!(
            init_status.success(),
            "initdb failed ({init_status}): {}",
            fs::read_to_string(&init_log).unwrap_or_default()
        );

        let port = pick_free_port();
        let sock_dir = root_dir.display().to_string().replace('\\', "/");
        let mut conf = format!(
            "listen_addresses = '127.0.0.1'\nport = {port}\nunix_socket_directories = '{sock_dir}'\nmax_connections = 40\nlogging_collector = off\n"
        );

        let tls = if enable_tls {
            let mat = generate_tls_certs(&root_dir, &data_dir, tls_san);
            conf.push_str(&format!(
                "ssl = on\nssl_ca_file = '{}'\nssl_cert_file = '{}'\nssl_key_file = '{}'\n",
                mat.ca_cert.display().to_string().replace('\\', "/"),
                mat.server_cert.display().to_string().replace('\\', "/"),
                mat.server_key.display().to_string().replace('\\', "/"),
            ));
            Some(mat)
        } else {
            None
        };

        fs::OpenOptions::new()
            .append(true)
            .open(data_dir.join("postgresql.conf"))
            .and_then(|mut f| std::io::Write::write_all(&mut f, conf.as_bytes()))
            .unwrap_or_else(|e| panic!("append postgresql.conf failed: {e}"));

        let mut pg = Self {
            root_dir,
            data_dir,
            port,
            db_name: "verifystack_test".to_owned(),
            tls,
        };
        pg.start_server();
        pg.bootstrap_db();
        pg
    }

    pub fn start_server(&mut self) {
        let log_file = self.root_dir.join("pg.log");
        let st = Command::new(pg_tool("pg_ctl"))
            .arg("-D")
            .arg(&self.data_dir)
            .arg("-l")
            .arg(&log_file)
            .arg("-w")
            .arg("start")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("pg_ctl start failed: {e}"));
        assert!(st.success(), "pg_ctl start exited with {st}");
    }

    pub fn stop_server(&mut self) {
        let _ = Command::new(pg_tool("pg_ctl"))
            .arg("-D")
            .arg(&self.data_dir)
            .arg("-m")
            .arg("immediate")
            .arg("stop")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn bootstrap_db(&self) {
        let createdb = Command::new(pg_tool("createdb"))
            .env("PGPASSWORD", TEST_SUPER_PW)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                "postgres",
                &self.db_name,
            ])
            .output()
            .unwrap_or_else(|e| panic!("createdb failed: {e}"));
        assert!(
            createdb.status.success(),
            "createdb failed: {}",
            String::from_utf8_lossy(&createdb.stderr)
        );

        let bootstrap_sql = repo_root().join("database/bootstrap/001_roles_and_extensions.sql");
        self.run_psql_file("postgres", TEST_SUPER_PW, &bootstrap_sql);

        let set_pw = format!(
            "ALTER ROLE vs_migrator WITH PASSWORD '{TEST_MIGRATOR_PW}'; \
             ALTER ROLE vs_api_runtime WITH PASSWORD '{TEST_RUNTIME_PW}'; \
             ALTER ROLE vs_scheduler WITH PASSWORD '{TEST_SCHEDULER_PW}'; \
             ALTER ROLE vs_retention WITH PASSWORD '{TEST_RETENTION_PW}'; \
             ALTER ROLE vs_readonly WITH PASSWORD '{TEST_READONLY_PW}';"
        );
        self.run_psql_cmd("postgres", TEST_SUPER_PW, &set_pw);
    }

    pub fn run_psql_file(&self, user: &str, pw: &str, file: &Path) {
        let out = Command::new(pg_tool("psql"))
            .env("PGPASSWORD", pw)
            .args([
                "-1",
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                user,
                "-d",
                &self.db_name,
                "-v",
                "ON_ERROR_STOP=1",
                "-f",
            ])
            .arg(file)
            .output()
            .unwrap_or_else(|e| panic!("psql failed: {e}"));
        assert!(
            out.status.success(),
            "psql file {} failed: {}",
            file.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub fn run_psql_cmd(&self, user: &str, pw: &str, sql: &str) {
        let out = Command::new(pg_tool("psql"))
            .env("PGPASSWORD", pw)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                user,
                "-d",
                &self.db_name,
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql,
            ])
            .output()
            .unwrap_or_else(|e| panic!("psql -c failed: {e}"));
        assert!(
            out.status.success(),
            "psql -c failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub fn dump_to_custom(&self, dump_path: &Path) {
        let out = Command::new(pg_tool("pg_dump"))
            .env("PGPASSWORD", TEST_SUPER_PW)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                "postgres",
                "-d",
                &self.db_name,
                "--schema=verifystack",
                "--format=custom",
                "-f",
            ])
            .arg(dump_path)
            .output()
            .unwrap_or_else(|e| panic!("pg_dump failed: {e}"));
        assert!(
            out.status.success(),
            "pg_dump failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub fn restore_into_new_db(&self, new_db: &str, dump_path: &Path) {
        let createdb = Command::new(pg_tool("createdb"))
            .env("PGPASSWORD", TEST_SUPER_PW)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                "postgres",
                new_db,
            ])
            .output()
            .unwrap_or_else(|e| panic!("createdb restore failed: {e}"));
        assert!(createdb.status.success());

        // Apply database-level CONNECT / schema public revokes on target DB without touching cluster roles.
        self.run_psql_cmd_db(
            new_db,
            "postgres",
            TEST_SUPER_PW,
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
        );
        self.run_psql_cmd_db(
            new_db,
            "postgres",
            TEST_SUPER_PW,
            &format!(
                "REVOKE ALL ON DATABASE {new_db} FROM PUBLIC; \
                 GRANT CONNECT ON DATABASE {new_db} TO vs_migrator, vs_api_runtime, vs_scheduler, vs_retention, vs_readonly;"
            ),
        );

        let restore = Command::new(pg_tool("pg_restore"))
            .env("PGPASSWORD", TEST_SUPER_PW)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                "postgres",
                "-d",
                new_db,
                "--exit-on-error",
            ])
            .arg(dump_path)
            .output()
            .unwrap_or_else(|e| panic!("pg_restore failed: {e}"));
        assert!(
            restore.status.success(),
            "pg_restore failed: {}",
            String::from_utf8_lossy(&restore.stderr)
        );
    }

    fn run_psql_cmd_db(&self, db: &str, user: &str, pw: &str, sql: &str) {
        let out = Command::new(pg_tool("psql"))
            .env("PGPASSWORD", pw)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                user,
                "-d",
                db,
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql,
            ])
            .output()
            .unwrap_or_else(|e| panic!("psql -c failed: {e}"));
        assert!(
            out.status.success(),
            "psql failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub fn url_for(&self, role: &str, password: &str, host: &str) -> String {
        format!(
            "postgres://{role}:{password}@{host}:{}/{}",
            self.port, self.db_name
        )
    }

    pub fn url_for_db(&self, role: &str, password: &str, host: &str, db: &str) -> String {
        format!("postgres://{role}:{password}@{host}:{}/{db}", self.port)
    }

    pub fn local_db_config(&self, role: &str, password: &str) -> DbConfig {
        DbConfig {
            app_env: ApiAppEnv::Local,
            profile: DbProfile::Local,
            database_url: SecretDbUrl::parse(&self.url_for(role, password, "127.0.0.1"))
                .unwrap_or_else(|e| panic!("{e}")),
            migration_database_url: None,
            ssl_mode: DbSslMode::Disable,
            ssl_root_cert_path: None,
            max_connections: 10,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            statement_timeout_ms: 5_000,
            lock_timeout_ms: 2_000,
            idle_in_transaction_timeout_ms: 10_000,
        }
    }

    pub async fn connect_and_migrate_all(&self) -> (PgPool, PgPool, PgPool) {
        let mig_cfg = self.local_db_config("vs_migrator", TEST_MIGRATOR_PW);
        let mig_pool = mig_cfg
            .connect_migration_pool()
            .await
            .unwrap_or_else(|e| panic!("connect mig_pool failed: {e}"));
        run_embedded_migrations(&mig_pool)
            .await
            .unwrap_or_else(|e| panic!("run_embedded_migrations failed: {e}"));

        let runtime_pool = self
            .local_db_config("vs_api_runtime", TEST_RUNTIME_PW)
            .connect_runtime_pool()
            .await
            .unwrap_or_else(|e| panic!("connect runtime_pool failed: {e}"));

        let admin_pool = self
            .local_db_config("postgres", TEST_SUPER_PW)
            .connect_runtime_pool()
            .await
            .unwrap_or_else(|e| panic!("connect admin_pool failed: {e}"));

        (runtime_pool, mig_pool, admin_pool)
    }

    pub fn build_pg_api_state(
        &self,
        pool: PgPool,
        jwks: Arc<dyn JwksSource>,
        now_epoch_secs: u64,
    ) -> PgApiState {
        let cognito = Arc::new(CognitoJwtVerifier::new(
            default_test_cognito_config(None),
            jwks,
        ));
        PgApiState::new(pool, cognito, Arc::new(move || now_epoch_secs))
    }
}

impl Drop for EphemeralPostgres {
    fn drop(&mut self) {
        self.stop_server();
        let _ = fs::remove_dir_all(&self.root_dir);
    }
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| panic!("invalid CARGO_MANIFEST_DIR"))
        .to_path_buf()
}

pub fn generate_tls_certs(root_dir: &Path, data_dir: &Path, san_ext: &str) -> TlsTestMaterial {
    let openssl = openssl_bin();
    let ca_key = root_dir.join("ca.key");
    let ca_cert = root_dir.join("ca.crt");
    let srv_key = data_dir.join("server.key");
    let srv_csr = root_dir.join("server.csr");
    let srv_cert = data_dir.join("server.crt");
    let ext_file = root_dir.join("ext.cnf");

    fs::write(
        &ext_file,
        format!("subjectAltName={san_ext}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"),
    )
    .unwrap_or_else(|e| panic!("write ext.cnf failed: {e}"));

    run_openssl(
        &openssl,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap_or_default(),
            "-out",
            ca_cert.to_str().unwrap_or_default(),
            "-days",
            "7",
            "-subj",
            "/CN=VerifyStack-Test-CA",
        ],
    );
    run_openssl(
        &openssl,
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap_or_default(),
            "-out",
            srv_csr.to_str().unwrap_or_default(),
            "-subj",
            "/CN=localhost",
        ],
    );
    run_openssl(
        &openssl,
        &[
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap_or_default(),
            "-CA",
            ca_cert.to_str().unwrap_or_default(),
            "-CAkey",
            ca_key.to_str().unwrap_or_default(),
            "-CAcreateserial",
            "-out",
            srv_cert.to_str().unwrap_or_default(),
            "-days",
            "7",
            "-extfile",
            ext_file.to_str().unwrap_or_default(),
        ],
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&srv_key, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 0600 server.key failed: {e}"));
    }

    TlsTestMaterial {
        ca_cert,
        server_cert: srv_cert,
        server_key: srv_key,
    }
}

fn run_openssl(bin: &Path, args: &[&str]) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("openssl spawn failed: {e}"));
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[derive(Debug, Clone)]
pub struct SeededTenantIds {
    pub org_a: Uuid,
    pub org_b: Uuid,
    pub proj_a1: Uuid,
    pub proj_a2: Uuid,
    pub proj_b1: Uuid,
    pub user_admin: Uuid,
    pub user_dev: Uuid,
    pub user_viewer: Uuid,
    pub user_b: Uuid,
    pub target_a1: Uuid,
    pub target_b1: Uuid,
    pub target_approval_a1: Uuid,
    pub actor_b_a1: Uuid,
    pub actor_a_a1: Uuid,
    pub actor_b_b1: Uuid,
    pub actor_a_b1: Uuid,
    pub rule_a1: Uuid,
    pub rule_version_a1: Uuid,
    pub rule_version_b1: Uuid,
    pub deployment_a1: Uuid,
    pub deployment_b1: Uuid,
}

pub fn valid_synthetic_rule_json() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../../rules/TI-001.json"))
        .unwrap_or_else(|e| panic!("TI-001 fixture parse failed: {e}"))
}

pub async fn seed_multi_tenant_fixture(admin_pool: &PgPool, issuer: &str) -> SeededTenantIds {
    let ids = SeededTenantIds {
        org_a: Uuid::new_v4(),
        org_b: Uuid::new_v4(),
        proj_a1: Uuid::new_v4(),
        proj_a2: Uuid::new_v4(),
        proj_b1: Uuid::new_v4(),
        user_admin: Uuid::new_v4(),
        user_dev: Uuid::new_v4(),
        user_viewer: Uuid::new_v4(),
        user_b: Uuid::new_v4(),
        target_a1: Uuid::new_v4(),
        target_b1: Uuid::new_v4(),
        target_approval_a1: Uuid::new_v4(),
        actor_b_a1: Uuid::new_v4(),
        actor_a_a1: Uuid::new_v4(),
        actor_b_b1: Uuid::new_v4(),
        actor_a_b1: Uuid::new_v4(),
        rule_a1: Uuid::new_v4(),
        rule_version_a1: Uuid::new_v4(),
        rule_version_b1: Uuid::new_v4(),
        deployment_a1: Uuid::new_v4(),
        deployment_b1: Uuid::new_v4(),
    };

    for (org_id, slug, name) in [
        (ids.org_a, "org-alpha", "Org Alpha"),
        (ids.org_b, "org-beta", "Org Beta"),
    ] {
        sqlx::query("INSERT INTO verifystack.organizations (id, slug, name) VALUES ($1, $2, $3)")
            .bind(org_id)
            .bind(slug)
            .bind(name)
            .execute(admin_pool)
            .await
            .unwrap_or_else(|e| panic!("seed org failed: {e}"));
    }

    for (uid, sub) in [
        (ids.user_admin, "u-admin"),
        (ids.user_dev, "u-dev"),
        (ids.user_viewer, "u-viewer"),
        (ids.user_b, "u-org-b"),
    ] {
        sqlx::query("INSERT INTO verifystack.users (id, issuer, subject) VALUES ($1, $2, $3)")
            .bind(uid)
            .bind(issuer)
            .bind(sub)
            .execute(admin_pool)
            .await
            .unwrap_or_else(|e| panic!("seed user failed: {e}"));
    }

    for (org_id, uid, role) in [
        (ids.org_a, ids.user_admin, "admin"),
        (ids.org_a, ids.user_dev, "developer"),
        (ids.org_a, ids.user_viewer, "viewer"),
        (ids.org_b, ids.user_b, "admin"),
    ] {
        sqlx::query(
            "INSERT INTO verifystack.memberships (org_id, user_id, role) VALUES ($1, $2, $3::verifystack.principal_role)",
        )
        .bind(org_id)
        .bind(uid)
        .bind(role)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed membership failed: {e}"));
    }

    for (pid, oid, slug, name) in [
        (ids.proj_a1, ids.org_a, "proj-a1", "Project A1"),
        (ids.proj_a2, ids.org_a, "proj-a2", "Project A2"),
        (ids.proj_b1, ids.org_b, "proj-b1", "Project B1"),
    ] {
        sqlx::query(
            "INSERT INTO verifystack.projects (id, org_id, slug, name) VALUES ($1, $2, $3, $4)",
        )
        .bind(pid)
        .bind(oid)
        .bind(slug)
        .bind(name)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed project failed: {e}"));
    }

    for (pid, oid, uid, role) in [
        (ids.proj_a1, ids.org_a, ids.user_admin, "admin"),
        (ids.proj_a1, ids.org_a, ids.user_dev, "developer"),
        (ids.proj_a1, ids.org_a, ids.user_viewer, "viewer"),
        (ids.proj_a2, ids.org_a, ids.user_admin, "admin"),
        (ids.proj_b1, ids.org_b, ids.user_b, "admin"),
    ] {
        sqlx::query(
            "INSERT INTO verifystack.project_members (project_id, org_id, user_id, role) VALUES ($1, $2, $3, $4::verifystack.principal_role)",
        )
        .bind(pid)
        .bind(oid)
        .bind(uid)
        .bind(role)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed pm failed: {e}"));
    }

    // Notice both target_a1 and target_b1 share the same `concurrency_target_key` to prove
    // MAX_ACTIVE_PER_TARGET = 1 across projects/versions!
    for (tid, pid, key, ver) in [
        (ids.target_a1, ids.proj_a1, "local-fixture", 1i32),
        (ids.target_b1, ids.proj_b1, "local-fixture", 1i32),
    ] {
        sqlx::query(
            "INSERT INTO verifystack.target_versions
                (id, project_id, target_key, concurrency_target_key, version, profile, origin, policy_json, hash)
             VALUES ($1, $2, $3, 'local:http://127.0.0.1:8081', $4, 'local', 'http://127.0.0.1:8081', '{\"allowed_paths\":[\"/api/invoices/inv_a_001\",\"/api/invoices/inv_b_001\"]}'::jsonb, $5)",
        )
        .bind(tid)
        .bind(pid)
        .bind(key)
        .bind(ver)
        .bind("a".repeat(64))
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed target failed: {e}"));
    }

    for (app_id, pid, tid, uid) in [
        (
            ids.target_approval_a1,
            ids.proj_a1,
            ids.target_a1,
            ids.user_admin,
        ),
        (Uuid::new_v4(), ids.proj_b1, ids.target_b1, ids.user_b),
    ] {
        sqlx::query(
            "INSERT INTO verifystack.target_approvals
                (id, project_id, target_version_id, approver_user_id, authorization_ref, approved_at, expires_at)
             VALUES ($1, $2, $3, $4, 'AUTH-REF-LOCAL', now(), now() + interval '30 days')",
        )
        .bind(app_id)
        .bind(pid)
        .bind(tid)
        .bind(uid)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed target_approval failed: {e}"));
    }

    for (aid, pid, alias, ref_name, sub, ten) in [
        (
            ids.actor_b_a1,
            ids.proj_a1,
            "TENANT_B",
            "local-env:DEMO_API_OWNER_TOKEN",
            "sub_b",
            "tenant_b",
        ),
        (
            ids.actor_a_a1,
            ids.proj_a1,
            "TENANT_A",
            "local-env:DEMO_API_CHALLENGER_TOKEN",
            "sub_a",
            "tenant_a",
        ),
        (
            ids.actor_b_b1,
            ids.proj_b1,
            "TENANT_B",
            "local-env:DEMO_API_OWNER_TOKEN",
            "sub_b",
            "tenant_b",
        ),
        (
            ids.actor_a_b1,
            ids.proj_b1,
            "TENANT_A",
            "local-env:DEMO_API_CHALLENGER_TOKEN",
            "sub_a",
            "tenant_a",
        ),
    ] {
        sqlx::query(
            "INSERT INTO verifystack.actor_versions
                (id, project_id, alias, version, provider, secret_ref, expected_subject, expected_tenant)
             VALUES ($1, $2, $3, 1, 'local_synthetic', $4, $5, $6)",
        )
        .bind(aid)
        .bind(pid)
        .bind(alias)
        .bind(ref_name)
        .bind(sub)
        .bind(ten)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed actor failed: {e}"));
    }

    let rule_json = valid_synthetic_rule_json();
    let rule = vs_core::TenantIsolationRule::from_json_bytes(rule_json.to_string().as_bytes())
        .unwrap_or_else(|e| panic!("rule parse failed: {e}"));
    let (canon_rule, rule_sha) =
        vs_evidence::canonical_rule_and_hash(&rule).unwrap_or_else(|e| panic!("{e}"));

    let rule_b1 = Uuid::new_v4();
    for (rid, pid) in [(ids.rule_a1, ids.proj_a1), (rule_b1, ids.proj_b1)] {
        sqlx::query(
            "INSERT INTO verifystack.rules (id, project_id, rule_key, title) VALUES ($1, $2, 'TI-001', 'Invoice Isolation')",
        )
        .bind(rid)
        .bind(pid)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed rule failed: {e}"));
    }

    for (rvid, pid, rid, uid) in [
        (
            ids.rule_version_a1,
            ids.proj_a1,
            ids.rule_a1,
            ids.user_admin,
        ),
        (ids.rule_version_b1, ids.proj_b1, rule_b1, ids.user_b),
    ] {
        sqlx::query(
            "INSERT INTO verifystack.rule_versions
                (id, project_id, rule_id, version, canonical_rule, rule_json, sha256, created_by)
             VALUES ($1, $2, $3, 1, $4, $5, $6, $7)",
        )
        .bind(rvid)
        .bind(pid)
        .bind(rid)
        .bind(canon_rule.as_bytes())
        .bind(&rule_json)
        .bind(&rule_sha)
        .bind(uid)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed rule_version failed: {e}"));

        sqlx::query(
            "INSERT INTO verifystack.rule_version_approvals
                (id, project_id, rule_version_id, approved_by, approval_ref)
             VALUES ($1, $2, $3, $4, 'RELEASE-001')",
        )
        .bind(Uuid::new_v4())
        .bind(pid)
        .bind(rvid)
        .bind(uid)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed rule_version_approval failed: {e}"));
    }

    for (did, pid, tid) in [
        (ids.deployment_a1, ids.proj_a1, ids.target_a1),
        (ids.deployment_b1, ids.proj_b1, ids.target_b1),
    ] {
        sqlx::query(
            "INSERT INTO verifystack.deployments
                (id, project_id, target_version_id, artifact_digest, revision, source, provenance_status)
             VALUES ($1, $2, $3, $4, 'rev-2026-12-18-01', 'local-fixture', 'trusted_controller')",
        )
        .bind(did)
        .bind(pid)
        .bind(tid)
        .bind("b".repeat(64))
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("seed deployment failed: {e}"));
    }

    ids
}

pub fn must_err<T, E>(res: Result<T, E>, msg: &str) -> E {
    match res {
        Err(e) => e,
        Ok(_) => panic!("{msg}"),
    }
}

pub fn lookup_from_map<'a>(
    map: &'a BTreeMap<&'a str, String>,
) -> impl FnMut(&str) -> Result<String, std::env::VarError> + 'a {
    move |k| map.get(k).cloned().ok_or(std::env::VarError::NotPresent)
}

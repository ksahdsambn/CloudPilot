use chrono::{TimeZone, Utc};
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::Clock;
use cp_db::db::{
    begin_rls_tx, connect_pool_with_hygiene, run_migrations, DbContext, DbPoolConfig, DbPools,
    DbPoolsConfig, DbRole,
};
use cp_db::repos::c01::C01Repo;
use cp_db::repos::c11::C11Repo;
use cp_domain::access::AccessService;
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32};
use cp_domain::identity::{
    BootstrapCliHelper, IdentityConfig, IdentityService, TotpSetupResponseDto,
};
use cp_http::common::axum::{body::to_bytes, middleware, Extension, Router};
use cp_http::common::http::{header::CONTENT_TYPE, HeaderMap, Method, Request, StatusCode};
use cp_http::common::{AppState, SESSION_COOKIE_NAME, X_CSRF_TOKEN_HEADER};
use cp_http::routes::build_router;
use cp_http::routes::c01::{mfa_enforcement_middleware, C01HttpState};
use cp_http::routes::c11::{C11Authenticator, C11HttpState};
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::SimClock;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_c11_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_c11_migrator_pw";
pub const TEST_APP_PW: &str = "cp_c11_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_c11_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_c11_system_pw";

pub struct EphemeralPg {
    container_name: Option<String>,
    external_base_url: Option<String>,
    external_db_name: Option<String>,
    pub admin_url: String,
    host_port: String,
    db_name: String,
}

impl EphemeralPg {
    pub async fn start() -> anyhow::Result<Self> {
        if let Ok(base_url) = std::env::var("CP_TEST_DATABASE_URL") {
            let db_name = format!("cp_c11_test_{}", Uuid::new_v4().simple());
            let admin_pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(10))
                .connect(&base_url)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE \"{db_name}\""
            )))
            .execute(&admin_pool)
            .await?;
            admin_pool.close().await;

            let (host_port, admin_url) = replace_db_in_url(&base_url, &db_name)?;
            let test_pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&admin_url)
                .await?;
            let version_num: i32 =
                sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                    .fetch_one(&test_pool)
                    .await?;
            test_pool.close().await;
            assert!(
                version_num >= 170_000,
                "expected PostgreSQL >= 17, got server_version_num={version_num}"
            );

            return Ok(Self {
                container_name: None,
                external_base_url: Some(base_url),
                external_db_name: Some(db_name.clone()),
                admin_url,
                host_port,
                db_name,
            });
        }

        let container_name = format!("cp-c11-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=C11",
                "--label",
                "com.cloudpilot.ephemeral=true",
                "-e",
                "POSTGRES_USER=postgres",
                "-e",
                &format!("POSTGRES_PASSWORD={TEST_ADMIN_PW}"),
                "-e",
                &format!("POSTGRES_DB={db_name}"),
                "-p",
                "127.0.0.1::5432",
                "postgres:17-alpine",
                "-c",
                "max_connections=120",
                "-c",
                "fsync=off",
                "-c",
                "full_page_writes=off",
            ])
            .output()?;

        if !output.status.success() {
            anyhow::bail!(
                "failed to start ephemeral postgres:17-alpine container: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let guard = Self {
            container_name: Some(container_name.clone()),
            external_base_url: None,
            external_db_name: None,
            admin_url: String::new(),
            host_port: String::new(),
            db_name: db_name.clone(),
        };

        let port_out = Command::new("docker")
            .args(["port", &container_name, "5432/tcp"])
            .output()?;
        if !port_out.status.success() {
            anyhow::bail!(
                "failed to resolve mapped port for {container_name}: {}",
                String::from_utf8_lossy(&port_out.stderr)
            );
        }
        let port_stdout = String::from_utf8_lossy(&port_out.stdout);
        let host_port = port_stdout
            .lines()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("empty docker port output"))?
            .to_string();

        let admin_url = format!("postgres://postgres:{TEST_ADMIN_PW}@{host_port}/{db_name}");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&admin_url)
                .await
            {
                Ok(pool) => {
                    let version_num: i32 =
                        sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                            .fetch_one(&pool)
                            .await?;
                    pool.close().await;
                    assert!(
                        version_num >= 170_000,
                        "expected PostgreSQL >= 17, got server_version_num={version_num}"
                    );
                    break;
                }
                Err(e) => {
                    if Instant::now() >= deadline {
                        anyhow::bail!(
                            "postgres:17-alpine container {container_name} failed readiness in 30s: {e}"
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }

        std::mem::forget(guard);
        Ok(Self {
            container_name: Some(container_name),
            external_base_url: None,
            external_db_name: None,
            admin_url,
            host_port,
            db_name,
        })
    }

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
        let admin_pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&self.admin_url)
                .with_min_connections(1)
                .with_max_connections(8),
        )
        .await?;
        run_migrations(&admin_pool).await?;
        self.provision_role_passwords(&admin_pool).await?;
        Ok(admin_pool)
    }

    pub async fn provision_role_passwords(&self, admin_pool: &PgPool) -> anyhow::Result<()> {
        for (role, pw) in [
            ("cp_migrator", TEST_MIGRATOR_PW),
            ("cp_app", TEST_APP_PW),
            ("cp_scanner", TEST_SCANNER_PW),
            ("cp_system", TEST_SYSTEM_PW),
        ] {
            let escaped = pw.replace('\'', "''");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE {role} WITH LOGIN PASSWORD '{escaped}'"
            )))
            .execute(admin_pool)
            .await?;
        }
        Ok(())
    }

    pub fn role_url(&self, role: DbRole, password: &str) -> anyhow::Result<String> {
        Ok(format!(
            "postgres://{}:{password}@{}/{}",
            role.pg_role_name(),
            self.host_port,
            self.db_name
        ))
    }

    pub fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        Ok(DbPoolsConfig::from_urls(
            self.role_url(DbRole::Migrator, TEST_MIGRATOR_PW)?,
            self.role_url(DbRole::App, TEST_APP_PW)?,
            self.role_url(DbRole::Scanner, TEST_SCANNER_PW)?,
            self.role_url(DbRole::System, TEST_SYSTEM_PW)?,
        ))
    }

    pub async fn cleanup(self) {
        if let (Some(base_url), Some(db_name)) = (&self.external_base_url, &self.external_db_name) {
            if let Ok(pool) = PgPoolOptions::new()
                .max_connections(1)
                .connect(base_url)
                .await
            {
                let _ = sqlx::query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
                )
                .bind(db_name)
                .execute(&pool)
                .await;
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{db_name}\""
                )))
                .execute(&pool)
                .await;
                pool.close().await;
            }
        }
        drop(self);
    }
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        if let Some(ref name) = self.container_name {
            let _ = Command::new("docker")
                .args(["rm", "-f", name])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

fn replace_db_in_url(base_url: &str, new_db: &str) -> anyhow::Result<(String, String)> {
    let without_scheme = base_url
        .strip_prefix("postgres://")
        .or_else(|| base_url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("expected postgres:// URL"))?;
    let (auth_and_host, rest) = without_scheme
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("URL missing /dbname"))?;
    let query = rest.split_once('?').map(|(_, q)| q);
    let host_port = auth_and_host
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(auth_and_host)
        .to_string();
    let new_url = match query {
        Some(q) => format!("postgres://{auth_and_host}/{new_db}?{q}"),
        None => format!("postgres://{auth_and_host}/{new_db}"),
    };
    Ok((host_port, new_url))
}

#[derive(Clone, Debug)]
pub struct TestSession {
    pub user_id: Uuid,
    pub cookie: String,
    pub csrf: String,
}

pub struct C11TestEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub identity_service: Arc<IdentityService>,
    pub access_service: Arc<AccessService>,
    pub authenticator: Arc<C11Authenticator>,
    pub router: Router,
}

impl C11TestEnv {
    pub async fn start() -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

        let clock = Arc::new(SimClock::new(
            Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap(),
        ));
        let master_key = MasterKey::generate()?;
        let ring = MasterKeyRing::from_keys(1, [(1, master_key)])?;
        let cipher = Arc::new(AesGcmSecretCipher::new(ring)?);

        let c01_repo = C01Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let identity_service = Arc::new(
            IdentityService::new(
                c01_repo,
                cipher,
                clock.clone() as Arc<dyn Clock>,
                IdentityConfig::default(),
            )?
            .with_hmac_key(vec![0x42u8; 32])?,
        );
        let c01_state = Arc::new(C01HttpState::new(Arc::clone(&identity_service)));

        let c11_repo = C11Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let access_service = Arc::new(AccessService::new(
            c11_repo,
            clock.clone() as Arc<dyn Clock>,
        ));
        let c11_state = Arc::new(C11HttpState::new(Arc::clone(&access_service)));

        let authenticator = Arc::new(
            C11Authenticator::new(Arc::clone(&access_service))
                .with_session_fallback(c01_state.authenticator()),
        );

        let app_state = AppState::default()
            .with_authenticator(authenticator.clone())
            .with_allowed_origins(vec!["https://localhost".to_string()]);
        let router = build_router(app_state.clone())
            .layer(middleware::from_fn_with_state(
                app_state,
                mfa_enforcement_middleware,
            ))
            .layer(Extension(Arc::clone(&c01_state)))
            .layer(Extension(Arc::clone(&c11_state)));

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            identity_service,
            access_service,
            authenticator,
            router,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        csrf: Option<&str>,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            builder = builder.header("cookie", format!("{SESSION_COOKIE_NAME}={c}"));
            builder = builder.header("origin", "https://localhost");
        }
        if let Some(t) = csrf {
            builder = builder.header(&X_CSRF_TOKEN_HEADER, t);
        }
        if let Some(b) = bearer {
            builder = builder.header("authorization", format!("Bearer {b}"));
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }

        let req = match body {
            Some(v) => {
                builder = builder.header(CONTENT_TYPE, "application/json");
                builder.body(Body::from(serde_json::to_vec(&v)?))?
            }
            None => builder.body(Body::empty())?,
        };

        let resp = self.router.clone().oneshot(req).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await?;
        let parsed = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()))
        };
        Ok((status, headers, parsed))
    }

    pub async fn bootstrap_and_login_admin(&self) -> anyhow::Result<TestSession> {
        let issued = BootstrapCliHelper::issue_bootstrap_token(
            self.identity_service.repo(),
            self.clock.as_ref(),
            None,
        )
        .await?;
        let (st, _, body) = self
            .request(
                Method::POST,
                "/api/v1/auth/bootstrap",
                None,
                None,
                None,
                &[],
                Some(json!({
                    "bootstrap_token": issued.bootstrap_token.as_str(),
                    "username": "rootadmin",
                    "email": "admin@cloudpilot.local",
                    "password": "AdminPassword123!",
                    "display_name": "Root Admin",
                    "timezone": "UTC",
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::CREATED, "bootstrap failed: {st} {body}");
        let admin_id: Uuid = body["user"]["id"].as_str().unwrap().parse()?;

        let (st, login_hdrs, login_body) = self
            .request(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                None,
                &[],
                Some(json!({
                    "identifier": "rootadmin",
                    "password": "AdminPassword123!",
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::OK,
            "admin login failed: {st} {login_body}"
        );
        let cookie = extract_session_cookie_value(&login_hdrs)
            .ok_or_else(|| anyhow::anyhow!("missing session cookie on admin login"))?;
        let csrf = login_body["csrf_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing csrf_token on admin login"))?
            .to_string();

        let (st, _, totp_setup) = self
            .request(
                Method::POST,
                "/api/v1/auth/mfa/totp/setup",
                Some(&cookie),
                Some(&csrf),
                None,
                &[],
                None,
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "totp setup failed: {st}");
        let setup: TotpSetupResponseDto = serde_json::from_value(totp_setup)?;
        let secret_bytes = decode_totp_base32(&setup.secret)?;
        let totp = build_totp_from_secret(&secret_bytes)?;
        let code = totp
            .generate(self.clock.now_utc().timestamp().max(0) as u64)
            .to_string();

        let (st, _, body) = self
            .request(
                Method::POST,
                "/api/v1/auth/mfa/totp/confirm",
                Some(&cookie),
                Some(&csrf),
                None,
                &[],
                Some(json!({
                    "setup_token": setup.setup_token,
                    "code": code,
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "totp confirm failed: {st} {body}");

        Ok(TestSession {
            user_id: admin_id,
            cookie,
            csrf,
        })
    }

    pub async fn create_and_login_user(
        &self,
        admin: &TestSession,
        username: &str,
        email: &str,
        role: &str,
        password: &str,
    ) -> anyhow::Result<TestSession> {
        let (st, _, inv_body) = self
            .request(
                Method::POST,
                "/api/v1/invitations",
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                &[],
                Some(json!({
                    "email": email,
                    "role": role,
                    "timezone": "UTC",
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::CREATED, "invite failed: {st} {inv_body}");
        let invite_token = inv_body["invite_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing invite_token"))?;

        let (st, _, acc_body) = self
            .request(
                Method::POST,
                "/api/v1/invitations/accept",
                None,
                None,
                None,
                &[],
                Some(json!({
                    "invite_token": invite_token,
                    "username": username,
                    "password": password,
                    "display_name": username,
                    "timezone": "UTC",
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED,
            "accept invite failed: {st} {acc_body}"
        );
        let user_id: Uuid = acc_body["id"]
            .as_str()
            .or_else(|| acc_body["user"]["id"].as_str())
            .ok_or_else(|| {
                anyhow::anyhow!("missing user id in accept_invite response: {acc_body}")
            })?
            .parse()?;

        let (st, login_hdrs, login_body) = self
            .request(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                None,
                &[],
                Some(json!({
                    "identifier": username,
                    "password": password,
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "user login failed: {st} {login_body}");
        let cookie = extract_session_cookie_value(&login_hdrs)
            .ok_or_else(|| anyhow::anyhow!("missing session cookie on user login"))?;
        let csrf = login_body["csrf_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing csrf_token on user login"))?
            .to_string();

        Ok(TestSession {
            user_id,
            cookie,
            csrf,
        })
    }

    pub async fn reauth_password(
        &self,
        session: &TestSession,
        password: &str,
    ) -> anyhow::Result<()> {
        let (st, _, body) = self
            .request(
                Method::POST,
                "/api/v1/auth/reauth",
                Some(&session.cookie),
                Some(&session.csrf),
                None,
                &[],
                Some(json!({
                    "method": "password",
                    "password": password,
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "reauth failed: {st} {body}");
        Ok(())
    }

    pub async fn create_account_and_grant(
        &self,
        admin_id: Uuid,
        target_user_id: Uuid,
        aws_account_id: &str,
        allowed_actions: &[&str],
    ) -> anyhow::Result<Uuid> {
        let ctx = DbContext::for_user(cp_core::UserId(admin_id), cp_core::Role::SuperAdmin);
        let mut tx = begin_rls_tx(&self.pools.app, ctx).await?;
        let account_id: Uuid = sqlx::query_scalar(
            "INSERT INTO cloud_accounts (aws_account_id, alias, created_by_user_id)
             VALUES ($1, $2, $3)
             RETURNING id",
        )
        .bind(aws_account_id)
        .bind(format!("acct-{aws_account_id}"))
        .bind(admin_id)
        .fetch_one(&mut *tx)
        .await?;

        let actions: Vec<String> = allowed_actions.iter().map(|s| (*s).to_string()).collect();
        sqlx::query(
            "INSERT INTO user_account_grants (
                tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id
             ) VALUES ($1, $2, $3, 'active', $4)",
        )
        .bind(target_user_id)
        .bind(account_id)
        .bind(&actions)
        .bind(admin_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(account_id)
    }

    pub async fn shutdown(self) {
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }
}

pub fn extract_session_cookie_value(headers: &HeaderMap) -> Option<String> {
    let mut raw_cookie_line = None;
    for val in headers.get_all("set-cookie") {
        if let Ok(s) = val.to_str() {
            if s.starts_with(&format!("{SESSION_COOKIE_NAME}=")) {
                raw_cookie_line = Some(s.to_string());
                break;
            }
        }
    }
    let line = raw_cookie_line?;
    let val = line
        .split(';')
        .next()?
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))?
        .to_string();
    Some(val)
}

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use cloudpilot::cli::{execute_migrate, execute_secrets_init};
use cloudpilot::runtime::{
    build_runtime_router, AppRuntime, Body, CancellationToken, HeaderMap, HeaderValue, Router,
    RuntimeConfig, RuntimeExtendedProviders, RuntimeProviders, RuntimeServices, StatusCode,
    TowerServiceExt,
};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, Clock, CoreError, CredentialId,
    CredentialKind, InstanceId, InstancePowerState, IpAddressType, LightsailBundleInfo,
    LightsailInstanceInfo, NotificationChannelId, RequestId, ResourceGenerationRef, Role,
    TrafficMetricBucket, TrafficRuleId, TrafficScopeType, UserId, UserStatus,
};
use cp_db::db::{
    begin_rls_tx, begin_worker_tx, connect_pool_with_hygiene, DbContext, DbPoolConfig, DbPools,
    DbPoolsConfig, DbRole,
};
use cp_db::repos::{
    c04::{C04Repo, CreateAccountWithCredentialInput, NewCredentialBindingInput},
    d03::D03Repo,
    d08::D08Repo,
    d16::build_channel_aad,
};
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32};
use cp_domain::identity::{BootstrapCliHelper, TotpSetupResponseDto};
use cp_domain::metering::ledger::PoolLedgerCompleteness;
use cp_domain::policies::traffic::{PolicyEvaluationContext, PolicyEvaluationOutcome};
use cp_http::common::{canonical_params_digest_str, SESSION_COOKIE_NAME, X_CSRF_TOKEN_HEADER};
use cp_http::routes::c04::StaticProbeClientsProvider;
use cp_http::routes::d22::StaticCostClientsResolver;
use cp_jobs::jobs::JobWorker;
use cp_providers::aws::credentials::{
    encrypt_credential_payload, CloudCredentialSecretPayload, FixedStsClientFactory,
};
use cp_providers::cost::CostClientBundle;
use cp_providers::secrets::{AesGcmSecretCipher, KeyFilePolicy, MasterKeyRing};
use cp_sim::{MockTelegramServer, SimAwsSuite, SimClock};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e03_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e03_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e03_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e03_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e03_system_pw";

pub fn dt(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss).unwrap()
}

pub fn month_date(y: i32, m: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, 1).unwrap()
}

#[derive(Clone, Debug)]
pub struct SeededInstance {
    pub id: InstanceId,
}

pub struct EphemeralPg {
    container_name: Option<String>,
    external_base_url: Option<String>,
    external_db_name: Option<String>,
    pub admin_url: String,
    pub host_port: String,
    pub db_name: String,
}

impl EphemeralPg {
    pub async fn start() -> anyhow::Result<Self> {
        if let Ok(base_url) = std::env::var("CP_TEST_DATABASE_URL") {
            let db_name = format!("cp_e03_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-e03-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E03",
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

        let mut guard = Self {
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
            .ok_or_else(|| anyhow::anyhow!("unexpected `docker port` output: {port_stdout}"))?
            .to_string();

        guard.host_port = host_port.clone();
        guard.admin_url = format!("postgres://postgres:{TEST_ADMIN_PW}@{host_port}/{db_name}");

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&guard.admin_url)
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
                Err(_) if Instant::now() < deadline => {
                    tokio::task::yield_now().await;
                }
                Err(e) => {
                    anyhow::bail!(
                        "postgres:17-alpine container {container_name} failed readiness in 30s: {e}"
                    );
                }
            }
        }

        Ok(guard)
    }

    pub async fn create_least_privilege_roles(&self) -> anyhow::Result<()> {
        let pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&self.admin_url)
                .with_min_connections(1)
                .with_max_connections(2),
        )
        .await?;
        for (role, pw) in [
            ("cp_migrator", TEST_MIGRATOR_PW),
            ("cp_app", TEST_APP_PW),
            ("cp_scanner", TEST_SCANNER_PW),
            ("cp_system", TEST_SYSTEM_PW),
        ] {
            let stmt = format!(
                "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN CREATE ROLE {role} LOGIN PASSWORD '{pw}'; ELSE ALTER ROLE {role} WITH PASSWORD '{pw}'; END IF; END $$;"
            );
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(&pool)
                .await?;
        }
        pool.close().await;
        Ok(())
    }

    pub async fn provision_role_passwords(&self, admin_pool: &PgPool) -> anyhow::Result<()> {
        for (role, pw) in [
            (DbRole::Migrator.pg_role_name(), TEST_MIGRATOR_PW),
            (DbRole::App.pg_role_name(), TEST_APP_PW),
            (DbRole::Scanner.pg_role_name(), TEST_SCANNER_PW),
            (DbRole::System.pg_role_name(), TEST_SYSTEM_PW),
        ] {
            let stmt = format!("ALTER ROLE {role} WITH PASSWORD '{pw}'");
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(admin_pool)
                .await?;
        }
        Ok(())
    }

    pub fn role_url(&self, role: DbRole, password: &str) -> anyhow::Result<String> {
        if let Some(ref base) = self.external_base_url {
            return replace_user_and_db_in_url(base, role.pg_role_name(), password, &self.db_name);
        }
        Ok(format!(
            "postgres://{}:{}@{}/{}",
            role.pg_role_name(),
            password,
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
        if let (Some(base_url), Some(db_name)) = (
            self.external_base_url.as_deref(),
            self.external_db_name.as_deref(),
        ) {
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
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker")
                .args(["rm", "-f", "-v", &name])
                .output();
        }
    }
}

fn replace_db_in_url(url: &str, new_db: &str) -> anyhow::Result<(String, String)> {
    let without_scheme = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("unsupported postgres URL scheme"))?;
    let (auth_and_host, query) = match without_scheme.split_once('?') {
        Some((left, q)) => (left, Some(q)),
        None => (without_scheme, None),
    };
    let (authority, _old_db) = auth_and_host.split_once('/').unwrap_or((auth_and_host, ""));
    let host_port = authority
        .split_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority)
        .to_string();
    let rebuilt = match query {
        Some(q) => format!("postgres://{authority}/{new_db}?{q}"),
        None => format!("postgres://{authority}/{new_db}"),
    };
    Ok((host_port, rebuilt))
}

fn replace_user_and_db_in_url(
    url: &str,
    user: &str,
    password: &str,
    db: &str,
) -> anyhow::Result<String> {
    let (host_port, _) = replace_db_in_url(url, db)?;
    let query = url.split_once('?').map(|(_, q)| q);
    Ok(match query {
        Some(q) => format!("postgres://{user}:{password}@{host_port}/{db}?{q}"),
        None => format!("postgres://{user}:{password}@{host_port}/{db}"),
    })
}

#[derive(Clone, Debug)]
pub struct TestSession {
    pub user_id: UserId,
    pub username: String,
    pub password: String,
    pub role: Role,
    pub cookie: String,
    pub csrf: String,
}

impl TestSession {
    pub fn principal(&self) -> AuthPrincipal {
        AuthPrincipal {
            user_id: self.user_id,
            external_id: Uuid::new_v4(),
            username: self.username.clone(),
            role: self.role,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::Session,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: None,
        }
    }
}

pub struct E03Env {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub sim: Arc<SimAwsSuite>,
    pub tg_mock: MockTelegramServer,
    pub runtime: Arc<AppRuntime>,
    pub router: Router,
    pub shutdown: CancellationToken,
    pub cipher: Arc<AesGcmSecretCipher>,
    _secrets_tmp: TempDir,
    _backups_tmp: TempDir,
}

impl E03Env {
    pub async fn start_at(initial_now: DateTime<Utc>) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        pg.create_least_privilege_roles().await?;

        let secrets_tmp = TempDir::new()?;
        let backups_tmp = TempDir::new()?;
        let secrets_dir = secrets_tmp.path().to_path_buf();
        let backup_dir = backups_tmp.path().to_path_buf();
        let sec_init = execute_secrets_init(&secrets_dir.to_string_lossy())?;
        anyhow::ensure!(!sec_init.created_files.is_empty());

        let key_ring =
            MasterKeyRing::from_secrets_dir(&secrets_dir, None, KeyFilePolicy::default())?;
        let cipher = Arc::new(AesGcmSecretCipher::new(key_ring)?);

        let migrate_cfg = RuntimeConfig {
            database_url: Some(pg.admin_url.clone()),
            ..RuntimeConfig::default()
        };
        execute_migrate(&migrate_cfg).await?;

        let admin_pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&pg.admin_url)
                .with_min_connections(1)
                .with_max_connections(8),
        )
        .await?;
        pg.provision_role_passwords(&admin_pool).await?;

        let pools_cfg = pg.pools_config()?;
        let pools = DbPools::connect_and_verify(&pools_cfg).await?;

        let clock = Arc::new(SimClock::new(initial_now));
        let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));

        let tg_mock = MockTelegramServer::start().await;
        tg_mock.set_expected_token(Some("123456:e03_tg_secret_token".to_string()));

        let probe_provider = Arc::new(StaticProbeClientsProvider {
            sts: Arc::clone(&sim) as _,
            lightsail: Arc::clone(&sim) as _,
            service_quotas: Arc::clone(&sim) as _,
            route53: Arc::clone(&sim) as _,
            billing: Arc::clone(&sim) as _,
            budgets: Arc::clone(&sim) as _,
            policy_inspector: None,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        });

        let ext_providers = RuntimeExtendedProviders {
            base: RuntimeProviders {
                sts_factory: Some(Arc::new(FixedStsClientFactory::new(Arc::clone(&sim) as _))),
                probe_provider: Some(probe_provider),
                lightsail_client: Some(Arc::clone(&sim) as _),
                service_quotas_client: Some(Arc::clone(&sim) as _),
                companion_source: None,
                clock: Some(Arc::clone(&clock) as Arc<dyn Clock>),
                cipher: Some(Arc::clone(&cipher) as _),
                backup_key_ring: None,
                target_restore_database_url: None,
            },
            route53_client: Some(Arc::clone(&sim) as _),
            cost_clients_resolver: Some(Arc::new(StaticCostClientsResolver::new(
                CostClientBundle::from_shared(Arc::clone(&sim)),
            ))),
            dns_registry: None,
            dns_factories: Default::default(),
            allow_test_loopback_http: true,
        };

        let cfg = RuntimeConfig {
            public_base_url: Some("http://localhost:8080".to_string()),
            cookie_secure: Some(false),
            database_url: Some(pools_cfg.app.database_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            scanner_database_url: Some(pools_cfg.scanner.database_url.clone()),
            secrets_dir,
            backup_dir,
            ..RuntimeConfig::default()
        };

        let shutdown = CancellationToken::new();
        let runtime = AppRuntime::connect_with_db_pools_extended(
            cfg,
            &pools,
            ext_providers,
            shutdown.clone(),
        )
        .await?;
        let router = build_runtime_router(Arc::clone(&runtime));

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            sim,
            tg_mock,
            runtime,
            router,
            shutdown,
            cipher,
            _secrets_tmp: secrets_tmp,
            _backups_tmp: backups_tmp,
        })
    }

    pub fn services(&self) -> &Arc<RuntimeServices> {
        self.runtime
            .services
            .as_ref()
            .expect("runtime services must be initialized")
    }

    pub fn advance_clock(&self, delta: ChronoDuration) {
        self.clock.advance(delta);
    }

    pub fn set_clock(&self, ts: DateTime<Utc>) {
        self.clock.set(ts);
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        method: cp_http::common::http::Method,
        path: &str,
        session: Option<&TestSession>,
        bearer_token: Option<&str>,
        confirm_token: Option<&str>,
        idem_key: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let (st, hdrs, bytes) = self
            .request_raw(
                method,
                path,
                session,
                bearer_token,
                confirm_token,
                idem_key,
                body,
            )
            .await?;
        let parsed = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()))
        };
        Ok((st, hdrs, parsed))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request_raw(
        &self,
        method: cp_http::common::http::Method,
        path: &str,
        session: Option<&TestSession>,
        bearer_token: Option<&str>,
        confirm_token: Option<&str>,
        idem_key: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Vec<u8>)> {
        let mut builder = cp_http::common::http::Request::builder()
            .method(method)
            .uri(path);
        if let Some(sess) = session {
            builder = builder.header(
                cp_http::common::http::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={}", sess.cookie),
            );
            builder = builder.header(X_CSRF_TOKEN_HEADER, &sess.csrf);
        }
        if let Some(tok) = bearer_token {
            builder = builder.header(
                cp_http::common::http::header::AUTHORIZATION,
                format!("Bearer {tok}"),
            );
        }
        if let Some(ct) = confirm_token {
            builder = builder.header("X-Confirmation-Token", ct);
        }
        if let Some(ik) = idem_key {
            builder = builder.header("Idempotency-Key", ik);
        }
        let req_body = match body {
            Some(v) => {
                builder = builder.header(
                    cp_http::common::http::header::CONTENT_TYPE,
                    "application/json",
                );
                Body::from(serde_json::to_vec(&v)?)
            }
            None => Body::empty(),
        };
        let req = builder.body(req_body)?;
        let resp = self.router.clone().oneshot(req).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = cp_http::common::axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
            .await?
            .to_vec();
        Ok((status, headers, bytes))
    }

    pub async fn bootstrap_admin(&self) -> anyhow::Result<TestSession> {
        let issued = BootstrapCliHelper::issue_bootstrap_token(
            self.services().c01_state.service.repo(),
            self.clock.as_ref(),
            None,
        )
        .await?;
        let password = "AdminPassword123!";
        let (st, _, body) = self
            .request(
                cp_http::common::http::Method::POST,
                "/api/v1/auth/bootstrap",
                None,
                None,
                None,
                None,
                Some(json!({
                    "bootstrap_token": issued.bootstrap_token.as_str(),
                    "username": "rootadmin",
                    "email": "admin@cloudpilot.local",
                    "password": password,
                    "display_name": "Root Admin",
                    "timezone": "UTC",
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::CREATED, "bootstrap failed: {st} {body}");
        let admin_id: Uuid = body["user"]["id"].as_str().unwrap().parse()?;

        let sess = self
            .login_user("rootadmin", password, Role::SuperAdmin, UserId(admin_id))
            .await?;
        let (st, _, totp_setup) = self
            .request(
                cp_http::common::http::Method::POST,
                "/api/v1/auth/mfa/totp/setup",
                Some(&sess),
                None,
                None,
                None,
                None,
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "totp setup failed: {st} {totp_setup}");
        let setup: TotpSetupResponseDto = serde_json::from_value(totp_setup)?;
        let secret_bytes = decode_totp_base32(&setup.secret)?;
        let totp = build_totp_from_secret(&secret_bytes)?;
        let code = totp
            .generate(self.clock.now_utc().timestamp().max(0) as u64)
            .to_string();

        let (st, _, mfa_body) = self
            .request(
                cp_http::common::http::Method::POST,
                "/api/v1/auth/mfa/totp/confirm",
                Some(&sess),
                None,
                None,
                None,
                Some(json!({
                    "setup_token": setup.setup_token,
                    "code": code,
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "totp confirm failed: {st} {mfa_body}");

        Ok(sess)
    }

    pub async fn login_user(
        &self,
        username: &str,
        password: &str,
        role: Role,
        user_id: UserId,
    ) -> anyhow::Result<TestSession> {
        let (st, hdrs, body) = self
            .request(
                cp_http::common::http::Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                None,
                None,
                Some(json!({
                    "identifier": username,
                    "password": password,
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::OK,
            "login failed for {username}: {st} {body}"
        );
        let cookie = extract_cookie(&hdrs)
            .ok_or_else(|| anyhow::anyhow!("missing session cookie for {username}"))?;
        let csrf = body["csrf_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing csrf_token for {username}: {body}"))?
            .to_string();
        Ok(TestSession {
            user_id,
            username: username.to_string(),
            password: password.to_string(),
            role,
            cookie,
            csrf,
        })
    }

    pub async fn create_and_login_user(
        &self,
        admin: &TestSession,
        username: &str,
        email: &str,
        role: Role,
        password: &str,
    ) -> anyhow::Result<TestSession> {
        let role_str = match role {
            Role::SuperAdmin => "super_admin",
            Role::Member => "member",
            Role::Readonly => "readonly",
        };
        let (st, _, inv_body) = self
            .request(
                cp_http::common::http::Method::POST,
                "/api/v1/invitations",
                Some(admin),
                None,
                None,
                None,
                Some(json!({
                    "email": email,
                    "role": role_str,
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
                cp_http::common::http::Method::POST,
                "/api/v1/invitations/accept",
                None,
                None,
                None,
                None,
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
            .ok_or_else(|| anyhow::anyhow!("missing user id: {acc_body}"))?
            .parse()?;

        if role == Role::Member {
            sqlx::query(
                "INSERT INTO user_quotas (
                    tenant_user_id, max_instances, max_daily_creates, max_daily_ip_rotations,
                    max_ddns_bindings, can_destroy, can_auto_destroy
                 ) VALUES ($1, 20, 20, 20, 20, true, true)
                 ON CONFLICT (tenant_user_id) DO UPDATE SET
                   max_instances = 20,
                   max_daily_creates = 20,
                   max_daily_ip_rotations = 20,
                   max_ddns_bindings = 20,
                   can_destroy = true,
                   can_auto_destroy = true",
            )
            .bind(user_id)
            .execute(&self.admin_pool)
            .await?;
        }

        self.login_user(username, password, role, UserId(user_id))
            .await
    }

    pub async fn reauth(&self, sess: &TestSession) -> anyhow::Result<()> {
        let (st, _, body) = self
            .request(
                cp_http::common::http::Method::POST,
                "/api/v1/auth/reauth",
                Some(sess),
                None,
                None,
                None,
                Some(json!({
                    "method": "password",
                    "password": sess.password,
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "reauth failed: {st} {body}");
        Ok(())
    }

    pub async fn issue_confirmation(
        &self,
        sess: &TestSession,
        action: &str,
        resources: &[ResourceGenerationRef],
        params: &Value,
    ) -> anyhow::Result<String> {
        let params_digest = canonical_params_digest_str(params)
            .map_err(|e| anyhow::anyhow!("params digest failed: {e}"))?;
        let (st, _, body) = self
            .request(
                cp_http::common::http::Method::POST,
                "/api/v1/auth/confirmations",
                Some(sess),
                None,
                None,
                None,
                Some(json!({
                    "action": action,
                    "resources": resources,
                    "params_digest": params_digest,
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED || st == StatusCode::OK,
            "issue_confirmation({action}) failed: {st} {body}"
        );
        Ok(body["confirmation_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing confirmation_token: {body}"))?
            .to_string())
    }

    pub async fn create_api_token(
        &self,
        sess: &TestSession,
        name: &str,
        scopes: &[&str],
    ) -> anyhow::Result<String> {
        let expires_at = self.clock.now_utc() + ChronoDuration::days(30);
        let (st, _, body) = self
            .request(
                cp_http::common::http::Method::POST,
                "/api/v1/api-tokens",
                Some(sess),
                None,
                None,
                None,
                Some(json!({
                    "name": name,
                    "scopes": scopes,
                    "expires_at": expires_at,
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED,
            "create_api_token failed: {st} {body}"
        );
        Ok(body["plaintext_secret"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing plaintext_secret: {body}"))?
            .to_string())
    }

    pub async fn seed_cloud_account(
        &self,
        admin: &TestSession,
        aws_account_id: &str,
        alias: &str,
    ) -> anyhow::Result<AccountId> {
        let role_arn = format!("arn:aws:iam::{aws_account_id}:role/CloudPilotE03");
        let ext_id = format!("e03-ext-{aws_account_id}");
        self.sim
            .configure_role(&role_arn, Some(ext_id.clone()), true);

        let account_id = AccountId::new_v4();
        let cred_id = CredentialId::new_v4();
        let c04_repo = C04Repo::new(self.pools.app.clone());
        let secret_payload = CloudCredentialSecretPayload::AssumeRole {
            role_arn: role_arn.clone(),
            source_credential_ref: None,
            external_id: Some(ext_id),
            session_name: "cloudpilot-e03".to_string(),
            duration_seconds: 3600,
            inline_session_policy: None,
        };
        let encrypted_payload =
            encrypt_credential_payload(self.cipher.as_ref(), cred_id, &secret_payload)?;
        c04_repo
            .create_account_with_credential(
                &admin.principal(),
                &CreateAccountWithCredentialInput {
                    account_id,
                    aws_account_id: AwsAccountId(aws_account_id.to_string()),
                    alias: alias.to_string(),
                    group_name: String::new(),
                    tags: BTreeMap::new(),
                    credential: NewCredentialBindingInput {
                        credential_id: cred_id,
                        auth_mode: CredentialKind::AssumeRole,
                        label: format!("role-{alias}"),
                        access_key_id_masked: None,
                        role_arn: Some(role_arn.clone()),
                        source_credential_ref: None,
                        session_name: Some("cloudpilot-e03".to_string()),
                        session_duration_seconds: Some(3600),
                        encrypted_payload,
                        verified_caller_arn: role_arn,
                    },
                    initial_checks: Vec::new(),
                    request_id: RequestId::new().0,
                    source_ip: None,
                },
            )
            .await?;
        Ok(account_id)
    }

    pub async fn grant_account(
        &self,
        admin: &TestSession,
        account_id: AccountId,
        user_id: UserId,
        allowed_regions: Option<Vec<String>>,
        allowed_actions: Vec<String>,
    ) -> anyhow::Result<()> {
        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(admin.user_id, Role::SuperAdmin),
        )
        .await?;
        sqlx::query(
            "INSERT INTO user_account_grants (
                tenant_user_id, cloud_account_id, allowed_regions, allowed_actions, status, granted_by_user_id
             ) VALUES ($1, $2, $3, $4, 'active', $5)
             ON CONFLICT (tenant_user_id, cloud_account_id) DO UPDATE SET
               allowed_regions = EXCLUDED.allowed_regions,
               allowed_actions = EXCLUDED.allowed_actions,
               status = 'active'",
        )
        .bind(user_id.0)
        .bind(account_id.0)
        .bind(allowed_regions)
        .bind(&allowed_actions)
        .bind(admin.user_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_instance_both(
        &self,
        account_id: AccountId,
        aws_account_id: &str,
        owner_user_id: Option<UserId>,
        region: &str,
        cloud_name: &str,
        bundle_id: &str,
        equivalence_group_key: &str,
        power_state: InstancePowerState,
        destroy_protected: bool,
        auto_destroy_authorized: bool,
        created_at: DateTime<Utc>,
    ) -> anyhow::Result<SeededInstance> {
        let d08_repo = D08Repo::with_pools(
            self.pools.app.clone(),
            self.pools.scanner.clone(),
            self.pools.system.clone(),
        );
        d08_repo
            .ensure_bundle_equivalence_group(
                equivalence_group_key,
                "E03 equivalence group",
                1,
                512,
                20,
                1_000_000_000_000,
            )
            .await?;

        let instance_id = InstanceId::new_v4();
        let arn = format!(
            "arn:aws:lightsail:{region}:{aws_account_id}:Instance/{}",
            instance_id.0.simple()
        );
        let mut tags = BTreeMap::new();
        tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        tags.insert(
            "CloudPilotInstanceId".to_string(),
            instance_id.0.to_string(),
        );

        let sim_inst = LightsailInstanceInfo {
            name: cloud_name.to_string(),
            arn: arn.clone(),
            created_at,
            region: region.to_string(),
            availability_zone: format!("{region}a"),
            blueprint_id: "ubuntu_22_04".to_string(),
            bundle_id: bundle_id.to_string(),
            state: power_state,
            ip_address_type: IpAddressType::Dualstack,
            public_ipv4: Some("198.51.100.10".parse()?),
            private_ipv4: Some("172.26.0.10".parse()?),
            ipv6_addresses: vec!["2001:db8::10".parse()?],
            is_static_ip: false,
            monthly_transfer_gb: None,
            tags: tags.clone(),
        };
        self.sim.seed_instance(aws_account_id, sim_inst);

        let power_str = match power_state {
            InstancePowerState::Running => "running",
            InstancePowerState::Stopped => "stopped",
            InstancePowerState::Pending => "pending",
            _ => "stopped",
        };
        let tags_val = serde_json::to_value(&tags)?;
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, cloud_created_at,
                platform, blueprint_id, bundle_id, equivalence_group_key,
                power_state, lifecycle_state, ownership_status, ip_address_type,
                destroy_protected, auto_destroy_authorized, tags, created_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $7, $8, 1, $9,
                'linux', 'ubuntu_22_04', $10, $11,
                $12, 'active', 'assigned', 'dualstack',
                $13, $14, $15, $9
             )",
        )
        .bind(instance_id.0)
        .bind(account_id.0)
        .bind(owner_user_id.map(|u| u.0))
        .bind(aws_account_id)
        .bind(region)
        .bind(format!("{region}a"))
        .bind(cloud_name)
        .bind(&arn)
        .bind(created_at)
        .bind(bundle_id)
        .bind(equivalence_group_key)
        .bind(power_str)
        .bind(destroy_protected)
        .bind(auto_destroy_authorized)
        .bind(tags_val)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(SeededInstance { id: instance_id })
    }

    pub async fn seed_bundle_catalog(
        &self,
        region: &str,
        bundle_id: &str,
        transfer_per_month_gb: i32,
    ) -> anyhow::Result<()> {
        let eq_group = cp_domain::metering::core::normalize_bundle_equivalence_group(bundle_id);
        let d08_repo = D08Repo::with_pools(
            self.pools.app.clone(),
            self.pools.scanner.clone(),
            self.pools.system.clone(),
        );
        d08_repo
            .ensure_bundle_equivalence_group(
                &eq_group,
                "E03 catalog equivalence group",
                1,
                512,
                20,
                i64::from(transfer_per_month_gb) * 1_000_000_000_i64,
            )
            .await?;

        self.sim.seed_bundle(
            region,
            LightsailBundleInfo {
                bundle_id: bundle_id.to_string(),
                name: bundle_id.to_string(),
                cpu_count: 1,
                ram_size_gb: 1.0,
                disk_size_gb: 40,
                power: 500,
                price_usd: 5.0,
                transfer_per_month_gb,
                public_ipv4_count: 1,
                supported_platforms: vec!["LINUX_UNIX".to_string()],
                is_active: true,
            },
        );
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        sqlx::query(
            "INSERT INTO lightsail_catalog_bundles (
                region, bundle_id, equivalence_group_key, name, cpu_count, ram_size_gb, disk_size_gb,
                monthly_transfer_bytes, fetched_at
             ) VALUES ($1, $2, $3, $2, 1, 1.0, 40, $4, $5)
             ON CONFLICT (region, bundle_id) DO UPDATE SET
               monthly_transfer_bytes = EXCLUDED.monthly_transfer_bytes,
               fetched_at = EXCLUDED.fetched_at",
        )
        .bind(region)
        .bind(bundle_id)
        .bind(&eq_group)
        .bind(i64::from(transfer_per_month_gb) * 1_000_000_000_i64)
        .bind(self.clock.now_utc())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn seed_telegram_critical_channel(
        &self,
        owner: Option<UserId>,
        scope: &str,
        name: &str,
    ) -> anyhow::Result<NotificationChannelId> {
        use cp_core::SecretCipher;
        let ch_id = NotificationChannelId::new_v4();
        let secrets = json!({ "bot_token": "123456:e03_tg_secret_token" });
        let aad = build_channel_aad(ch_id, 1);
        let enc = self.cipher.encrypt(&aad, &serde_json::to_vec(&secrets)?)?;

        let admin_id: Uuid =
            sqlx::query_scalar("SELECT id FROM users WHERE role = 'super_admin' LIMIT 1")
                .fetch_one(&self.admin_pool)
                .await?;
        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(UserId(admin_id), Role::SuperAdmin),
        )
        .await?;
        sqlx::query(
            "INSERT INTO notification_channels (
                id, tenant_user_id, scope, channel_type, name,
                config_json, encrypted_secrets, key_version, nonce,
                is_enabled, allow_urgent_override
             ) VALUES (
                $1, $2, $3, 'telegram', $4,
                $5, $6, $7, $8,
                true, true
             )",
        )
        .bind(ch_id.0)
        .bind(owner.map(|u| u.0))
        .bind(scope)
        .bind(name)
        .bind(json!({
            "api_base_url": self.tg_mock.base_url(),
            "chat_id": "100200300"
        }))
        .bind(&enc.ciphertext)
        .bind(enc.key_version)
        .bind(&enc.nonce)
        .execute(&mut *tx)
        .await?;

        if let Some(uid) = owner {
            sqlx::query(
                "INSERT INTO notification_subscriptions (channel_id, tenant_user_id, event_type, min_severity, is_enabled)
                 VALUES ($1, $2, 'traffic.breaker_auto_destroy', 'critical', true)",
            )
            .bind(ch_id.0)
            .bind(uid.0)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(ch_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn eval_rule(
        &self,
        principal: &AuthPrincipal,
        rule_id: TrafficRuleId,
        scope_type: TrafficScopeType,
        scope_id: &str,
        instance_id: Option<InstanceId>,
        account_id: AccountId,
        used_bytes: u64,
        quota_bytes: Option<u64>,
        latest_bucket: Option<TrafficMetricBucket>,
        prev_bucket_end: Option<DateTime<Utc>>,
        prev_confirmations: i16,
        instance_created_at: DateTime<Utc>,
    ) -> anyhow::Result<PolicyEvaluationOutcome> {
        let rule = self
            .services()
            .d28_services
            .policy
            .repo()
            .get_rule(principal, rule_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("rule {} not found", rule_id.0))?;
        let ctx = PolicyEvaluationContext {
            scope_type,
            scope_id: scope_id.to_string(),
            instance_id,
            tenant_user_id: Some(principal.user_id),
            cloud_account_id: account_id,
            resource_generation: Some(1),
            used_bytes,
            quota_bytes,
            ledger_completeness: PoolLedgerCompleteness::Complete,
            unverified_bytes: 0,
            latest_bucket,
            previous_confirmed_bucket_end: prev_bucket_end,
            previous_consecutive_confirmations: prev_confirmations,
            instance_created_at,
            has_collection_gaps: false,
            auto_destroy_authorized: true,
            pool_grant_authorized: true,
            destroy_protected: false,
            manual_lock: false,
            enable_rotate_ip_on_warn_or_stop: false,
            cooldown_seconds: 0,
            request_id: None,
        };
        Ok(self
            .services()
            .d28_services
            .policy
            .evaluate_policy(&rule, &ctx)
            .await?)
    }

    pub async fn drain_jobs(&self) -> anyhow::Result<usize> {
        let svc = self.services();
        let worker = JobWorker::new(
            "e03-worker",
            svc.job_queue.clone(),
            Arc::clone(&svc.job_executor),
        );
        let mut count = 0usize;
        let mut yields = 0usize;
        loop {
            sqlx::query(
                "UPDATE jobs SET next_run_at = LEAST(next_run_at, now()) WHERE status = 'queued'",
            )
            .execute(&self.admin_pool)
            .await?;
            if worker.run_once(&self.shutdown).await? {
                count += 1;
                if count > 200 {
                    anyhow::bail!("job drain exceeded 200 iterations");
                }
                continue;
            }
            let in_flight: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM jobs WHERE status = 'running' OR (status = 'queued' AND next_run_at <= now())",
            )
            .fetch_one(&self.admin_pool)
            .await?;
            if in_flight == 0 {
                break;
            }
            yields += 1;
            if yields > 5000 {
                anyhow::bail!("in-flight jobs did not complete within 5000 yields");
            }
            tokio::task::yield_now().await;
        }
        Ok(count)
    }

    pub async fn cleanup(self) -> anyhow::Result<()> {
        self.shutdown.cancel();
        self.admin_pool.close().await;
        self.pools.close().await;
        self.pg.cleanup().await;
        Ok(())
    }
}

fn extract_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(cp_http::common::http::header::SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                let kv = part.trim();
                if let Some(rest) = kv.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
                    return Some(rest.to_string());
                }
            }
        }
    }
    None
}

#[allow(dead_code)]
fn _unused_markers(_d: D03Repo, _e: CoreError, _h: HeaderValue) {}

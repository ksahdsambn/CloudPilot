use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cloudpilot::runtime::{
    build_runtime_router, AppRuntime, Body, CancellationToken, RuntimeConfig,
    RuntimeExtendedProviders, RuntimeProviders, TowerServiceExt,
};
use cp_core::{
    AccountId, Clock, CloudCallContext, CoreResult, LightsailBlueprintInfo, LightsailBundleInfo,
    LightsailInstanceInfo, ResourceGenerationRef,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::d01::D01Repo;
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32, sha256_bytes};
use cp_http::common::axum::{
    body::to_bytes,
    http::{header::CONTENT_TYPE, HeaderMap, Method, Request, StatusCode},
    Router,
};
use cp_http::common::{
    canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    IDEMPOTENCY_KEY_HEADER, SESSION_COOKIE_NAME, X_CONFIRMATION_TOKEN_HEADER, X_CSRF_TOKEN_HEADER,
};
use cp_http::routes::c04::StaticProbeClientsProvider;
use cp_http::routes::d22::StaticCostClientsResolver;
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::aws::credentials::{FixedStsClientFactory, StaticPolicyAnalyzer};
use cp_providers::aws::inventory::{
    CompanionInventorySource, DiscoveredDisk, DiscoveredKeyPair, DiscoveredSnapshot,
    DiscoveredStaticIp,
};
use cp_providers::cost::CostClientBundle;
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::{SimAwsSuite, SimClock};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e01_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e01_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e01_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e01_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e01_system_pw";

/// Synthesize realistic-shaped AWS Access Key IDs without embedding banned literals.
pub fn synth_ak(suffix: &str) -> String {
    ["AKIA", suffix].concat()
}

/// Synthesize realistic-shaped AWS STS Session Key IDs without embedding banned literals.
pub fn synth_sts_ak(suffix: &str) -> String {
    ["ASIA", suffix].concat()
}

pub fn synth_sk(tag: &str) -> String {
    format!("wJalrXUtnFEMI/K7MDENG/bPxRfiCY{tag}")
}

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
            let db_name = format!("cp_e01_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-e01-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E01",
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
        let host_port = String::from_utf8_lossy(&port_out.stdout)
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
                .acquire_timeout(Duration::from_millis(250))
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
                Err(_) => {
                    if Instant::now() >= deadline {
                        anyhow::bail!(
                            "postgres:17-alpine container {container_name} failed readiness in 30s"
                        );
                    }
                    tokio::task::yield_now().await;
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
        if let Some(ref base_url) = self.external_base_url {
            return replace_credentials_in_url(
                base_url,
                role.pg_role_name(),
                password,
                self.external_db_name.as_deref().unwrap_or("postgres"),
            );
        }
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

fn replace_credentials_in_url(
    base_url: &str,
    user: &str,
    password: &str,
    db_name: &str,
) -> anyhow::Result<String> {
    let without_scheme = base_url
        .strip_prefix("postgres://")
        .or_else(|| base_url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("expected postgres:// URL"))?;
    let (auth_and_host, rest) = without_scheme
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("URL missing /dbname"))?;
    let host_port = auth_and_host
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(auth_and_host);
    let query = rest.split_once('?').map(|(_, q)| q);
    Ok(match query {
        Some(q) => format!("postgres://{user}:{password}@{host_port}/{db_name}?{q}"),
        None => format!("postgres://{user}:{password}@{host_port}/{db_name}"),
    })
}

#[derive(Default)]
pub struct SimCompanions {
    pub static_ips: Mutex<Vec<DiscoveredStaticIp>>,
    pub disks: Mutex<Vec<DiscoveredDisk>>,
    pub snapshots: Mutex<Vec<DiscoveredSnapshot>>,
    pub key_pairs: Mutex<Vec<DiscoveredKeyPair>>,
}

#[cp_http::common::async_trait]
impl CompanionInventorySource for SimCompanions {
    async fn get_static_ips(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredStaticIp>> {
        Ok(self
            .static_ips
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.region == ctx.region)
            .cloned()
            .collect())
    }

    async fn get_disks(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>> {
        Ok(self
            .disks
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.region == ctx.region)
            .cloned()
            .collect())
    }

    async fn get_instance_snapshots(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>> {
        Ok(self
            .snapshots
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.region == ctx.region)
            .cloned()
            .collect())
    }

    async fn get_key_pairs(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredKeyPair>> {
        Ok(self
            .key_pairs
            .lock()
            .unwrap()
            .iter()
            .filter(|k| k.region == ctx.region)
            .cloned()
            .collect())
    }
}

pub struct UserSession {
    pub user_id: Uuid,
    pub cookie: String,
    pub csrf: String,
    pub bearer: String,
}

pub struct E01Env {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub _tmp_dir: TempDir,
    pub sim_clock: SimClock,
    pub clock: Arc<dyn Clock>,
    pub sim_aws: Arc<SimAwsSuite>,
    pub companions: Arc<SimCompanions>,
    pub cipher: Arc<AesGcmSecretCipher>,
    pub runtime: Arc<AppRuntime>,
    pub router: Router,
    pub shutdown: CancellationToken,
}

impl E01Env {
    pub async fn start_with_options(
        initial_time: DateTime<Utc>,
        bootstrapped: bool,
        policy_inspector: Option<Arc<StaticPolicyAnalyzer>>,
    ) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

        let sim_clock = SimClock::new(initial_time);
        let clock: Arc<dyn Clock> = Arc::new(sim_clock.clone());
        let sim_aws = Arc::new(SimAwsSuite::with_clock(sim_clock.clone()));
        let companions = Arc::new(SimCompanions::default());

        let tmp_dir = TempDir::new()?;
        let secrets_dir = tmp_dir.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir)?;
        let backup_dir = tmp_dir.path().join("backups");
        std::fs::create_dir_all(&backup_dir)?;

        let master_key = MasterKey::from_raw_bytes([0x55u8; 32])?;
        let ring = MasterKeyRing::from_keys(1, vec![(1, master_key)])?;
        let cipher = Arc::new(AesGcmSecretCipher::new(ring)?);

        let probe_provider = Arc::new(StaticProbeClientsProvider {
            sts: Arc::clone(&sim_aws) as _,
            lightsail: Arc::clone(&sim_aws) as _,
            service_quotas: Arc::clone(&sim_aws) as _,
            route53: Arc::clone(&sim_aws) as _,
            billing: Arc::clone(&sim_aws) as _,
            budgets: Arc::clone(&sim_aws) as _,
            policy_inspector: policy_inspector.map(|p| p as _),
            clock: Arc::clone(&clock),
        });

        let mut cfg = RuntimeConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            database_url: Some(pg.admin_url.clone()),
            bootstrapped,
            dns_enabled: true,
            notifications_enabled: true,
            secrets_dir,
            backup_dir,
            ..RuntimeConfig::default()
        };
        cfg.public_base_url = Some("https://localhost".to_string());

        let providers = RuntimeProviders {
            sts_factory: Some(Arc::new(FixedStsClientFactory::new(
                Arc::clone(&sim_aws) as _
            ))),
            probe_provider: Some(probe_provider),
            lightsail_client: Some(Arc::clone(&sim_aws) as _),
            service_quotas_client: Some(Arc::clone(&sim_aws) as _),
            companion_source: Some(Arc::clone(&companions) as _),
            clock: Some(Arc::clone(&clock)),
            cipher: Some(Arc::clone(&cipher) as _),
            backup_key_ring: None,
            target_restore_database_url: None,
        };
        let ext_providers = RuntimeExtendedProviders {
            base: providers,
            route53_client: Some(Arc::clone(&sim_aws) as _),
            cost_clients_resolver: Some(Arc::new(StaticCostClientsResolver::new(
                CostClientBundle::from_shared(Arc::clone(&sim_aws)),
            ))),
            dns_registry: None,
            dns_factories: Default::default(),
            allow_test_loopback_http: true,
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
            _tmp_dir: tmp_dir,
            sim_clock,
            clock,
            sim_aws,
            companions,
            cipher,
            runtime,
            router,
            shutdown,
        })
    }

    pub async fn start_unbootstrapped(initial_time: DateTime<Utc>) -> anyhow::Result<Self> {
        Self::start_with_options(initial_time, false, None).await
    }

    pub async fn start(initial_time: DateTime<Utc>) -> anyhow::Result<Self> {
        Self::start_with_options(initial_time, true, None).await
    }

    pub fn services(&self) -> &cloudpilot::runtime::RuntimeServices {
        self.runtime
            .services
            .as_ref()
            .expect("RuntimeServices must be initialized")
    }

    pub fn advance_secs(&self, secs: i64) {
        self.sim_clock.advance_seconds(secs);
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        csrf: Option<&str>,
        bearer: Option<&str>,
        origin: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            builder = builder.header("cookie", format!("{SESSION_COOKIE_NAME}={c}"));
        }
        if let Some(t) = csrf {
            builder = builder.header(&X_CSRF_TOKEN_HEADER, t);
        }
        if let Some(b) = bearer {
            builder = builder.header("authorization", format!("Bearer {b}"));
        }
        if let Some(orig) = origin {
            builder = builder.header("origin", orig);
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
        let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await?;
        let parsed = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string()))
        };
        Ok((status, headers, parsed))
    }

    pub async fn bootstrap_admin_with_totp(
        &self,
        username: &str,
        email: &str,
        password: &str,
    ) -> anyhow::Result<(UserSession, String)> {
        let svc = &self.services().c01_state.service;
        let issued = cp_domain::identity::BootstrapCliHelper::issue_bootstrap_token(
            svc.repo(),
            self.clock.as_ref(),
            None,
        )
        .await?;
        let (st, hdrs, body) = self
            .request(
                Method::POST,
                "/api/v1/auth/bootstrap",
                None,
                None,
                None,
                None,
                &[],
                Some(json!({
                    "bootstrap_token": issued.bootstrap_token.as_str(),
                    "username": username,
                    "email": email,
                    "password": password,
                    "timezone": "UTC"
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::CREATED, "bootstrap failed: {st} {body}");
        let uid = Uuid::parse_str(body["user"]["id"].as_str().unwrap())?;
        let (cookie, _) = extract_session_cookie_pair(&hdrs)
            .ok_or_else(|| anyhow::anyhow!("missing bootstrap session cookie"))?;
        let csrf = body["csrf_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing csrf_token in bootstrap response: {body}"))?
            .to_string();

        let (st, _, ts) = self
            .request(
                Method::POST,
                "/api/v1/auth/mfa/totp/setup",
                Some(&cookie),
                Some(&csrf),
                None,
                Some("https://localhost"),
                &[],
                None,
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "totp setup failed: {st} {ts}");
        let secret_b32 = ts["secret"].as_str().unwrap().to_string();
        let code = totp_code_now(&secret_b32, self.sim_clock.now_utc())?;
        let (st, _, conf) = self
            .request(
                Method::POST,
                "/api/v1/auth/mfa/totp/confirm",
                Some(&cookie),
                Some(&csrf),
                None,
                Some("https://localhost"),
                &[],
                Some(json!({ "setup_token": ts["setup_token"], "code": code })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "totp confirm failed: {st} {conf}");

        let (st_rec, _, rec_body) = self
            .request(
                Method::POST,
                "/api/v1/auth/mfa/recovery-codes/regenerate",
                Some(&cookie),
                Some(&csrf),
                None,
                Some("https://localhost"),
                &[],
                None,
            )
            .await?;
        anyhow::ensure!(
            st_rec == StatusCode::OK,
            "recovery codes regen failed: {st_rec} {rec_body}"
        );

        let bearer = self
            .create_api_token(&cookie, &csrf, &format!("tok_{username}"), vec!["*"])
            .await?;

        Ok((
            UserSession {
                user_id: uid,
                cookie,
                csrf,
                bearer,
            },
            secret_b32,
        ))
    }

    pub async fn create_user_and_login(
        &self,
        admin: &UserSession,
        username: &str,
        email: &str,
        role: &str,
        password: &str,
        scopes: Vec<&str>,
    ) -> anyhow::Result<UserSession> {
        let (st, _, body) = self
            .request(
                Method::POST,
                "/api/v1/users",
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[],
                Some(json!({
                    "username": username,
                    "email": email,
                    "role": role,
                    "password": password,
                    "timezone": "UTC"
                })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::CREATED, "create user failed: {st} {body}");
        let uid = Uuid::parse_str(body["id"].as_str().unwrap())?;

        let (st, hdrs, lbody) = self
            .request(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                None,
                None,
                &[],
                Some(json!({ "identifier": username, "password": password })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "login failed: {st} {lbody}");
        let (cookie, _) = extract_session_cookie_pair(&hdrs)
            .ok_or_else(|| anyhow::anyhow!("missing session cookie on login"))?;
        let csrf = lbody["csrf_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing csrf_token in login response: {lbody}"))?
            .to_string();

        let effective_scopes = if role != "super_admin" && scopes == vec!["*"] {
            if role == "readonly" {
                vec!["read"]
            } else {
                vec!["read", "write"]
            }
        } else {
            scopes
        };
        let bearer = self
            .create_api_token(&cookie, &csrf, &format!("tok_{username}"), effective_scopes)
            .await?;

        Ok(UserSession {
            user_id: uid,
            cookie,
            csrf,
            bearer,
        })
    }

    pub async fn create_api_token(
        &self,
        cookie: &str,
        csrf: &str,
        name: &str,
        scopes: Vec<&str>,
    ) -> anyhow::Result<String> {
        let (st, _, body) = self
            .request(
                Method::POST,
                "/api/v1/api-tokens",
                Some(cookie),
                Some(csrf),
                None,
                Some("https://localhost"),
                &[],
                Some(json!({
                    "name": name,
                    "scopes": scopes,
                    "expires_at": (self.sim_clock.now_utc() + ChronoDuration::days(30)).to_rfc3339()
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED,
            "create api token failed: {st} {body}"
        );
        Ok(body["plaintext_secret"].as_str().unwrap().to_string())
    }

    pub async fn reauth_password(&self, user: &UserSession, password: &str) -> anyhow::Result<()> {
        let (st, _, body) = self
            .request(
                Method::POST,
                "/api/v1/auth/reauth",
                Some(&user.cookie),
                Some(&user.csrf),
                None,
                Some("https://localhost"),
                &[],
                Some(json!({ "method": "password", "password": password })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "reauth failed: {st} {body}");
        Ok(())
    }

    pub async fn issue_confirmation_http(
        &self,
        user: &UserSession,
        action: &str,
        resources: Vec<ResourceGenerationRef>,
        params_digest: &str,
    ) -> anyhow::Result<String> {
        let (st, _, body) = self
            .request(
                Method::POST,
                "/api/v1/auth/confirmations",
                Some(&user.cookie),
                Some(&user.csrf),
                None,
                Some("https://localhost"),
                &[],
                Some(json!({
                    "action": action,
                    "resources": resources,
                    "params_digest": params_digest
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED,
            "issue confirmation failed: {st} {body}"
        );
        Ok(body["confirmation_token"].as_str().unwrap().to_string())
    }

    pub async fn seed_db_confirmation_canonical(
        &self,
        user_id: Uuid,
        action_type: &str,
        target: Option<&str>,
        params: &Value,
    ) -> anyhow::Result<String> {
        let raw_tok = format!("cp_cnf_{}", Uuid::new_v4().simple());
        let tok_hash = sha256_token_bytes(raw_tok.as_bytes());
        let digest = canonical_request_digest(action_type, target, params)?;
        let digest_bytes = digest_str_to_bytes(&digest)?;
        let now = self.sim_clock.now_utc();
        let exp = now.max(Utc::now()) + ChronoDuration::minutes(5);
        sqlx::query(
            "INSERT INTO reauth_confirmations (
                id, user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(tok_hash)
        .bind(action_type)
        .bind(&digest_bytes)
        .bind(&digest_bytes)
        .bind(exp)
        .bind(now)
        .execute(&self.admin_pool)
        .await?;
        Ok(raw_tok)
    }

    pub async fn seed_db_confirmation_resources(
        &self,
        user_id: Uuid,
        action_type: &str,
        resources: &[ResourceGenerationRef],
        params_digest_hex: &str,
    ) -> anyhow::Result<String> {
        let raw_tok = format!("cp_cnf_{}", Uuid::new_v4().simple());
        let tok_hash = sha256_token_bytes(raw_tok.as_bytes());
        let scope_str = compute_target_scope_digest(resources)?;
        let scope_bytes = digest_str_to_bytes(&scope_str)?;
        let params_bytes = digest_str_to_bytes(params_digest_hex)?;
        let now = self.sim_clock.now_utc();
        let exp = now.max(Utc::now()) + ChronoDuration::minutes(5);
        sqlx::query(
            "INSERT INTO reauth_confirmations (
                id, user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(tok_hash)
        .bind(action_type)
        .bind(&scope_bytes)
        .bind(&params_bytes)
        .bind(exp)
        .bind(now)
        .execute(&self.admin_pool)
        .await?;
        Ok(raw_tok)
    }

    pub async fn add_access_key_account(
        &self,
        admin: &UserSession,
        alias: &str,
        ak: &str,
        sk: &str,
    ) -> anyhow::Result<(AccountId, Uuid)> {
        let cred_json = json!({
            "kind": "access_key",
            "label": format!("{alias}-ak"),
            "access_key_id": ak,
            "secret_access_key": sk
        });
        let body = json!({
            "alias": alias,
            "group_name": "default",
            "tags": {"env": "test"},
            "credential": cred_json
        });
        let digest_params = json!({
            "alias": alias,
            "group_name": "default",
            "tags": {"env": "test"},
            "credential": {
                "kind": "access_key",
                "label": format!("{alias}-ak"),
                "access_key_id": ak,
                "role_arn": "",
                "source_credential_id": "",
                "session_name": "",
                "session_duration_seconds": 3600,
                "has_secret": true,
                "has_external_id": false
            }
        });
        let conf = self
            .seed_db_confirmation_canonical(admin.user_id, "account.create", None, &digest_params)
            .await?;
        let idem = format!("idem-acc-{}", Uuid::new_v4().simple());
        let (st, _, resp) = self
            .request(
                Method::POST,
                "/api/v1/accounts",
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &idem),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf),
                ],
                Some(body),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED || st == StatusCode::OK,
            "create account failed: {st} {resp}"
        );
        let acc_id = AccountId(Uuid::parse_str(resp["id"].as_str().unwrap())?);
        let (st_c, _, creds) = self
            .request(
                Method::GET,
                &format!("/api/v1/accounts/{}/credentials", acc_id.0),
                Some(&admin.cookie),
                None,
                None,
                None,
                &[],
                None,
            )
            .await?;
        anyhow::ensure!(st_c == StatusCode::OK, "list creds failed: {st_c} {creds}");
        let cred_id = Uuid::parse_str(creds[0]["id"].as_str().unwrap())?;
        Ok((acc_id, cred_id))
    }

    pub async fn grant_account_to_user(
        &self,
        admin: &UserSession,
        account_id: AccountId,
        user_id: Uuid,
        allowed_regions: &[&str],
        can_create: bool,
        allowed_actions: &[&str],
    ) -> anyhow::Result<()> {
        let mut actions_vec: Vec<String> = allowed_actions.iter().map(|s| s.to_string()).collect();
        if can_create && !actions_vec.iter().any(|a| a == "create") {
            actions_vec.push("create".to_string());
        }
        let body = json!({
            "allowed_regions": allowed_regions,
            "can_create": can_create,
            "allowed_actions": actions_vec,
            "allow_auto_destroy": true
        });
        let target_str = format!("{}/{}", account_id.0, user_id);
        let params_val = json!({
            "allowed_regions": allowed_regions,
            "can_create": can_create,
            "allowed_actions": actions_vec,
            "allowed_bundles": Value::Null,
            "allowed_blueprints": Value::Null,
            "expires_at": Value::Null,
        });
        let params_hex =
            canonical_request_digest("put_account_grant", Some(&target_str), &params_val)?;
        let scope_refs = vec![
            ResourceGenerationRef {
                resource_type: cp_core::ResourceKind::Account,
                resource_id: account_id.0.to_string(),
                generation: 1,
            },
            ResourceGenerationRef {
                resource_type: cp_core::ResourceKind::User,
                resource_id: user_id.to_string(),
                generation: 1,
            },
        ];
        let conf = self
            .seed_db_confirmation_resources(
                admin.user_id,
                "put_account_grant",
                &scope_refs,
                &params_hex,
            )
            .await?;
        let path = format!("/api/v1/accounts/{}/grants/{}", account_id.0, user_id);
        let idem = format!("idem-grant-{}", Uuid::new_v4().simple());
        let (st, _, resp) = self
            .request(
                Method::PUT,
                &path,
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &idem),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf),
                ],
                Some(body),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "grant failed: {st} {resp}");
        Ok(())
    }

    pub async fn seed_default_catalog(&self, region: &str) -> anyhow::Result<()> {
        let bundle = LightsailBundleInfo {
            bundle_id: "nano_3_0".to_string(),
            name: "Nano".to_string(),
            cpu_count: 2,
            ram_size_gb: 0.5,
            disk_size_gb: 20,
            power: 500,
            price_usd: 5.0,
            transfer_per_month_gb: 1000,
            public_ipv4_count: 1,
            supported_platforms: vec!["LINUX_UNIX".to_string()],
            is_active: true,
        };
        let bp = LightsailBlueprintInfo {
            blueprint_id: "ubuntu_24_04".to_string(),
            name: "Ubuntu 24.04 LTS".to_string(),
            platform: cp_core::InstancePlatform::Linux,
            blueprint_type: "os".to_string(),
            min_power: 0,
            is_active: true,
        };
        self.sim_aws.seed_bundle(region, bundle.clone());
        self.sim_aws.seed_blueprint(region, bp.clone());
        D01Repo::new(self.admin_pool.clone())
            .upsert_catalog_from_lightsail(region, &[bundle], &[bp], self.sim_clock.now_utc())
            .await?;
        Ok(())
    }

    pub async fn seed_db_instance(
        &self,
        acc_id: AccountId,
        aws_account_id: &str,
        owner_id: Uuid,
        region: &str,
        cloud_name: &str,
        display_alias: &str,
    ) -> anyhow::Result<Uuid> {
        sqlx::query(
            "INSERT INTO user_account_grants (
                tenant_user_id, cloud_account_id, allowed_regions, allowed_actions, status, granted_by_user_id
             ) VALUES ($1, $2, ARRAY[$3], ARRAY['create','start','stop','reboot','rotate_ip','destroy'], 'active', $1)
             ON CONFLICT (tenant_user_id, cloud_account_id) DO NOTHING",
        )
        .bind(owner_id)
        .bind(acc_id.0)
        .bind(region)
        .execute(&self.admin_pool)
        .await?;

        let inst_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name, display_alias,
                bundle_id, blueprint_id, platform, lifecycle_state, power_state, ownership_status,
                destroy_protected, auto_destroy_authorized, resource_generation
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'nano_3_0', 'ubuntu_24_04',
                       'linux', 'active', 'running', 'assigned', false, true, 1)",
        )
        .bind(inst_id)
        .bind(acc_id.0)
        .bind(owner_id)
        .bind(aws_account_id)
        .bind(region)
        .bind(cloud_name)
        .bind(display_alias)
        .execute(&self.admin_pool)
        .await?;
        Ok(inst_id)
    }

    pub async fn run_job_worker_once(&self) -> anyhow::Result<usize> {
        let svc = self.services();
        let worker = cp_jobs::jobs::JobWorker::new(
            "e01-worker",
            svc.job_queue.clone(),
            Arc::clone(&svc.job_executor),
        )
        .with_lightsail(Arc::clone(&self.sim_aws) as _);
        let mut processed = 0usize;
        while worker.run_once(&self.shutdown).await? {
            processed += 1;
        }
        Ok(processed)
    }

    pub async fn shutdown(self) {
        self.shutdown.cancel();
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }
}

pub fn totp_code_now(secret_b32: &str, now: DateTime<Utc>) -> anyhow::Result<String> {
    let sb = decode_totp_base32(secret_b32)?;
    let totp = build_totp_from_secret(&sb)?;
    Ok(totp.generate(now.timestamp() as u64).to_string())
}

pub fn extract_session_cookie_pair(headers: &HeaderMap) -> Option<(String, String)> {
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
    let first_part = line.split(';').next()?.trim();
    let cookie_val = first_part
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))?
        .to_string();
    Some((cookie_val, line))
}

pub fn make_sim_instance(
    region: &str,
    name: &str,
    bundle_id: &str,
    octet: u8,
) -> LightsailInstanceInfo {
    LightsailInstanceInfo {
        arn: format!("arn:aws:lightsail:{region}:111122223333:Instance/{name}"),
        name: name.to_string(),
        created_at: Utc::now(),
        region: region.to_string(),
        availability_zone: format!("{region}a"),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: bundle_id.to_string(),
        state: cp_core::InstancePowerState::Running,
        public_ipv4: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            203, 0, 113, octet,
        ))),
        private_ipv4: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            172, 26, 1, octet,
        ))),
        ipv6_addresses: vec![],
        ip_address_type: cp_core::IpAddressType::Dualstack,
        is_static_ip: false,
        monthly_transfer_gb: Some(1000),
        tags: Default::default(),
    }
}

pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

pub struct SoftWebAuthnKey {
    _dir: TempDir,
    key_pem_path: std::path::PathBuf,
    pub cred_id: Vec<u8>,
    pub pub_x: [u8; 32],
    pub pub_y: [u8; 32],
    pub sign_count: u32,
}

impl SoftWebAuthnKey {
    pub fn generate() -> anyhow::Result<Self> {
        let dir = TempDir::new()?;
        let key_pem_path = dir.path().join("key.pem");
        let gen = Command::new("openssl")
            .args([
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                key_pem_path.to_str().unwrap(),
            ])
            .output()?;
        anyhow::ensure!(
            gen.status.success(),
            "openssl ecparam failed: {}",
            String::from_utf8_lossy(&gen.stderr)
        );

        let pub_der = Command::new("openssl")
            .args([
                "ec",
                "-in",
                key_pem_path.to_str().unwrap(),
                "-pubout",
                "-outform",
                "DER",
            ])
            .output()?;
        anyhow::ensure!(pub_der.status.success(), "openssl ec -pubout failed");
        let der = pub_der.stdout;
        anyhow::ensure!(der.len() >= 65 && der[der.len() - 65] == 0x04);
        let xy = &der[der.len() - 64..];
        let mut pub_x = [0u8; 32];
        let mut pub_y = [0u8; 32];
        pub_x.copy_from_slice(&xy[..32]);
        pub_y.copy_from_slice(&xy[32..]);

        Ok(Self {
            _dir: dir,
            key_pem_path,
            cred_id: Uuid::new_v4().as_bytes().to_vec(),
            pub_x,
            pub_y,
            sign_count: 0,
        })
    }

    pub fn make_registration_response(&self, options: &Value) -> anyhow::Result<Value> {
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing challenge"))?;
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": "https://localhost",
            "crossOrigin": false
        });
        let client_data_bytes = serde_json::to_vec(&client_data)?;

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&sha256_bytes(b"localhost"));
        auth_data.push(0x45);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);

        let mut cose_key = Vec::new();
        cose_key.push(0xa5);
        cose_key.extend_from_slice(&[0x01, 0x02]);
        cose_key.extend_from_slice(&[0x03, 0x26]);
        cose_key.extend_from_slice(&[0x20, 0x01]);
        cose_key.extend_from_slice(&[0x21, 0x58, 0x20]);
        cose_key.extend_from_slice(&self.pub_x);
        cose_key.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose_key.extend_from_slice(&self.pub_y);
        auth_data.extend_from_slice(&cose_key);

        let mut att_obj = Vec::new();
        att_obj.push(0xa3);
        att_obj.push(0x63);
        att_obj.extend_from_slice(b"fmt");
        att_obj.push(0x64);
        att_obj.extend_from_slice(b"none");
        att_obj.push(0x67);
        att_obj.extend_from_slice(b"attStmt");
        att_obj.push(0xa0);
        att_obj.push(0x68);
        att_obj.extend_from_slice(b"authData");
        if auth_data.len() < 256 {
            att_obj.push(0x58);
            att_obj.push(auth_data.len() as u8);
        } else {
            att_obj.push(0x59);
            att_obj.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
        }
        att_obj.extend_from_slice(&auth_data);

        let cred_b64 = b64url_encode(&self.cred_id);
        Ok(json!({
            "id": cred_b64,
            "rawId": cred_b64,
            "type": "public-key",
            "extensions": {},
            "response": {
                "clientDataJSON": b64url_encode(&client_data_bytes),
                "attestationObject": b64url_encode(&att_obj)
            }
        }))
    }

    pub fn make_assertion_response(&mut self, options: &Value) -> anyhow::Result<Value> {
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing challenge"))?;
        self.sign_count += 1;

        let client_data = json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://localhost",
            "crossOrigin": false
        });
        let client_data_bytes = serde_json::to_vec(&client_data)?;

        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&sha256_bytes(b"localhost"));
        auth_data.push(0x05);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

        let mut to_sign = Vec::with_capacity(auth_data.len() + 32);
        to_sign.extend_from_slice(&auth_data);
        to_sign.extend_from_slice(&sha256_bytes(&client_data_bytes));

        let msg_path = self._dir.path().join("assertion_msg.bin");
        std::fs::write(&msg_path, &to_sign)?;
        let sig_out = Command::new("openssl")
            .args([
                "dgst",
                "-sha256",
                "-sign",
                self.key_pem_path.to_str().unwrap(),
                msg_path.to_str().unwrap(),
            ])
            .output()?;
        anyhow::ensure!(sig_out.status.success(), "openssl dgst -sign failed");

        let cred_b64 = b64url_encode(&self.cred_id);
        Ok(json!({
            "id": cred_b64,
            "rawId": cred_b64,
            "type": "public-key",
            "extensions": {},
            "response": {
                "clientDataJSON": b64url_encode(&client_data_bytes),
                "authenticatorData": b64url_encode(&auth_data),
                "signature": b64url_encode(&sig_out.stdout),
                "userHandle": Value::Null
            }
        }))
    }
}

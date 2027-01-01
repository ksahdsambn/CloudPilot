use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, ErrorCode,
    InstanceId, InstancePowerState, IpAddressType, LightsailClient, LightsailInstanceInfo,
    NotificationChannel, NotificationChannelId, NotificationChannelKind, NotificationMessage,
    NotificationReceipt, ResourceGenerationRef, Role, SecretCipher, UserId, UserStatus,
};
use cp_db::db::{
    begin_rls_tx, begin_worker_tx, connect_pool_with_hygiene, run_migrations, DbContext,
    DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::d03::D03Repo;
use cp_db::repos::d08::D08Repo;
use cp_db::repos::d16::{build_channel_aad, D16Repo};
use cp_db::repos::d28::D28Repo;
use cp_db::repos::d30::D30Repo;
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::policies::destruction::{D16PreNoticeDispatcher, DestructionCountdownService};
use cp_domain::policies::traffic::TrafficPolicyService;
use cp_http::common::async_trait;
use cp_http::common::axum::{body::to_bytes, Extension, Router};
use cp_http::common::http::{header::CONTENT_TYPE, HeaderMap, Method, Request, StatusCode};
use cp_http::common::{
    canonical_params_digest_str, compute_target_scope_digest, digest_str_to_bytes,
    with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d30::D30HttpDeps;
use cp_jobs::commands::PgCommandBus;
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::messaging::core::{ChannelFactory, ChannelRegistry};
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::messaging_mocks::MockTelegramServer;
use cp_sim::{SimAwsSuite, SimClock};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d30_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d30_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d30_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d30_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d30_system_pw";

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
            let db_name = format!("cp_d30_test_{}", Uuid::new_v4().simple());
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
                external_db_name: Some(db_name),
                admin_url,
                host_port,
                db_name: String::new(),
            });
        }

        let container_name = format!("cp-d30-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D30",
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
                Err(e) => {
                    if Instant::now() >= deadline {
                        anyhow::bail!(
                            "postgres:17-alpine container {container_name} failed readiness in 30s: {e}"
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

    pub async fn cleanup(mut self) {
        if let (Some(base_url), Some(db_name)) =
            (self.external_base_url.take(), self.external_db_name.take())
        {
            if let Ok(pool) = PgPoolOptions::new()
                .max_connections(1)
                .connect(&base_url)
                .await
            {
                let _ = sqlx::query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
                )
                .bind(&db_name)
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
        if let Some(ref name) = self.container_name.take() {
            let _ = Command::new("docker")
                .args(["rm", "-f", "-v", name])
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

#[derive(Clone)]
pub struct DynamicTokenAuthenticator {
    pub tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
}

#[async_trait]
impl AuthAuthenticator for DynamicTokenAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let token = match credential {
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { .. } => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "test authenticator expects Bearer token",
                ));
            }
        };
        let principal = self
            .tokens
            .lock()
            .expect("tokens lock")
            .get(token)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "unknown bearer token"))?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

struct SimTelegramFactory {
    client: cp_providers::egress::reqwest::Client,
    clock: Arc<dyn Clock>,
}

struct SimTelegramChannel {
    client: cp_providers::egress::reqwest::Client,
    clock: Arc<dyn Clock>,
    base_url: String,
    bot_token: String,
    chat_id: String,
}

#[async_trait]
impl ChannelFactory for SimTelegramFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Telegram
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let base_url = config_json
            .get("api_base_url")
            .and_then(Value::as_str)
            .unwrap_or("https://api.telegram.org")
            .trim_end_matches('/')
            .to_string();
        let chat_id = config_json
            .get("chat_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let bot_token = secrets_json
            .get("bot_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(Arc::new(SimTelegramChannel {
            client: self.client.clone(),
            clock: Arc::clone(&self.clock),
            base_url,
            bot_token,
            chat_id,
        }))
    }
}

#[async_trait]
impl NotificationChannel for SimTelegramChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Telegram
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let url = format!("{}/bot{}/sendMessage", self.base_url, self.bot_token);
        let body = json!({
            "chat_id": self.chat_id,
            "text": format!("[{:?}] {}\n{}", message.severity, message.title, message.summary),
        });
        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let status = resp.status();
        let json_body: Value = resp.json().await.unwrap_or_else(|_| json!({ "ok": false }));
        if !status.is_success() || json_body.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("HTTP {}: {}", status.as_u16(), json_body),
            ));
        }
        let mid = json_body["result"]["message_id"]
            .as_i64()
            .map(|i| format!("tg-{i}"))
            .unwrap_or_else(|| "tg-ok".to_string());
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: mid,
            received_at: self.clock.now_utc(),
            message: Some("accepted".to_string()),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: "tg-test-ok".to_string(),
            received_at: self.clock.now_utc(),
            message: Some("accepted".to_string()),
        })
    }
}

pub struct D30SeedUsers {
    pub admin: AuthPrincipal,
    pub alice: AuthPrincipal,
    pub bob: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

#[allow(dead_code)]
pub struct D30TestEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub sim_aws: Arc<SimAwsSuite>,
    pub tg_server: MockTelegramServer,
    pub cipher: Arc<dyn SecretCipher>,
    pub d03_repo: D03Repo,
    pub d08_repo: D08Repo,
    pub d16_repo: D16Repo,
    pub d28_repo: D28Repo,
    pub d30_repo: D30Repo,
    pub policy_service: Arc<TrafficPolicyService>,
    pub service: Arc<DestructionCountdownService>,
    pub auth_tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
    pub users: D30SeedUsers,
    pub router: Router,
}

impl D30TestEnv {
    pub async fn start_at(initial_utc: DateTime<Utc>) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools_cfg = pg.pools_config()?;
        let pools = DbPools::connect(&pools_cfg).await?;

        let clock = Arc::new(SimClock::new(initial_utc));
        let sim_aws = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
        let tg_server = MockTelegramServer::start().await;

        let mut tokens = HashMap::new();
        let admin_id = UserId::new_v4();
        let alice_id = UserId::new_v4();
        let bob_id = UserId::new_v4();
        let ro_id = UserId::new_v4();

        for (uid, uname, email, role, mfa_req) in [
            (
                admin_id,
                "admin_d30",
                "admin_d30@example.com",
                "super_admin",
                true,
            ),
            (
                alice_id,
                "alice_d30",
                "alice_d30@example.com",
                "member",
                false,
            ),
            (bob_id, "bob_d30", "bob_d30@example.com", "member", false),
            (
                ro_id,
                "readonly_d30",
                "ro_d30@example.com",
                "readonly",
                false,
            ),
        ] {
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, role, status, token_version, mfa_required, mfa_enrolled)
                 VALUES ($1, $2, $3, 'hash', $4, 'active', 1, $5, true)",
            )
            .bind(uid.0)
            .bind(uname)
            .bind(email)
            .bind(role)
            .bind(mfa_req)
            .execute(&admin_pool)
            .await?;

            sqlx::query(
                "INSERT INTO user_quotas (tenant_user_id, max_instances, can_destroy, can_auto_destroy)
                 VALUES ($1, 10, true, true)",
            )
            .bind(uid.0)
            .execute(&admin_pool)
            .await?;
        }

        let make_principal = |user_id: UserId, username: &str, role: Role| AuthPrincipal {
            user_id,
            external_id: Uuid::new_v4(),
            username: username.to_string(),
            role,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::ApiToken,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: Some(initial_utc),
        };

        let users = D30SeedUsers {
            admin: make_principal(admin_id, "admin_d30", Role::SuperAdmin),
            alice: make_principal(alice_id, "alice_d30", Role::Member),
            bob: make_principal(bob_id, "bob_d30", Role::Member),
            readonly_u: make_principal(ro_id, "readonly_d30", Role::Readonly),
        };

        tokens.insert("tok_admin".to_string(), users.admin.clone());
        tokens.insert("tok_alice".to_string(), users.alice.clone());
        tokens.insert("tok_bob".to_string(), users.bob.clone());
        tokens.insert("tok_readonly".to_string(), users.readonly_u.clone());
        let auth_tokens = Arc::new(Mutex::new(tokens));

        let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let d03_repo = D03Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let d08_repo = D08Repo::with_system_pool(pools.app.clone(), pools.system.clone());
        let d16_repo = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let d28_repo = D28Repo::with_pools(pools.app.clone(), pools.system.clone());
        let d30_repo = D30Repo::with_pools(pools.app.clone(), pools.system.clone());

        let policy_service = Arc::new(TrafficPolicyService::new(
            d28_repo.clone(),
            clock_dyn.clone(),
        ));

        let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let authz = C02AuthzService::new(c02_repo, RevocationBroadcaster::default());

        let key = MasterKey::from_raw_bytes([0x55u8; 32])?;
        let ring = MasterKeyRing::from_keys(1, [(1, key)])?;
        let cipher: Arc<dyn SecretCipher> = Arc::new(AesGcmSecretCipher::new(ring)?);

        let registry = Arc::new(ChannelRegistry::new());
        registry.register_factory(Arc::new(SimTelegramFactory {
            client: cp_providers::egress::reqwest::Client::new(),
            clock: clock_dyn.clone(),
        }));

        let pre_notice_dispatcher = Arc::new(D16PreNoticeDispatcher::new(
            d30_repo.clone(),
            d16_repo.clone(),
            registry,
            Arc::clone(&cipher),
        ));

        let service = Arc::new(
            DestructionCountdownService::new(
                d30_repo.clone(),
                d03_repo.clone(),
                authz,
                Arc::clone(&sim_aws) as Arc<dyn LightsailClient>,
                clock_dyn.clone(),
            )
            .with_pre_notice_dispatcher(pre_notice_dispatcher),
        );

        let bus = Arc::new(PgCommandBus::from_pools(&pools).with_clock(clock_dyn.clone()));
        let d30_deps = Arc::new(D30HttpDeps::new(
            Arc::clone(&service),
            Arc::clone(&bus),
            clock_dyn,
        ));

        let app_state =
            AppState::default().with_authenticator(Arc::new(DynamicTokenAuthenticator {
                tokens: Arc::clone(&auth_tokens),
            }));
        let router = with_request_id_layer(
            build_router(app_state)
                .layer(Extension(d30_deps))
                .layer(Extension(C12CommandDeps::new(bus))),
        );

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            sim_aws,
            tg_server,
            cipher,
            d03_repo,
            d08_repo,
            d16_repo,
            d28_repo,
            d30_repo,
            policy_service,
            service,
            auth_tokens,
            users,
            router,
        })
    }

    pub async fn cleanup(self) {
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }

    pub fn advance_clock(&self, delta: ChronoDuration) {
        self.clock.advance(delta);
        let now = self.clock.now_utc();
        let mut guard = self.auth_tokens.lock().expect("tokens lock");
        for p in guard.values_mut() {
            p.last_reauth_at = Some(now);
        }
    }

    pub fn set_user_reauth(&self, bearer: &str, ts: Option<DateTime<Utc>>) {
        let mut guard = self.auth_tokens.lock().expect("tokens lock");
        if let Some(p) = guard.get_mut(bearer) {
            p.last_reauth_at = ts;
        }
    }

    pub async fn request(
        &self,
        method: Method,
        uri: &str,
        bearer: &str,
        confirm_token: Option<&str>,
        idem_key: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"));
        if let Some(tok) = confirm_token {
            builder = builder.header(X_CONFIRMATION_TOKEN_HEADER.as_str(), tok);
        }
        if let Some(k) = idem_key {
            builder = builder.header(IDEMPOTENCY_KEY_HEADER.as_str(), k);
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

    pub async fn prep_confirm(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        resources: &[ResourceGenerationRef],
        params: &Value,
    ) -> anyhow::Result<String> {
        let raw_token = format!("cnf_{}", Uuid::new_v4().simple());
        let scope_str = compute_target_scope_digest(resources)?;
        let scope_bytes = digest_str_to_bytes(&scope_str)?;
        let params_str = canonical_params_digest_str(params)?;
        let params_bytes = digest_str_to_bytes(&params_str)?;
        let token_hash = sha256_token_bytes(raw_token.as_bytes());
        let expires_at = self.clock.now_utc().max(Utc::now()) + ChronoDuration::minutes(5);

        let mut tx = self.admin_pool.begin().await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', $2, true)",
        )
        .bind(principal.user_id.0.to_string())
        .bind(principal.role.as_db_str())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO reauth_confirmations (user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(principal.user_id.0)
        .bind(&token_hash)
        .bind(action_type)
        .bind(&scope_bytes)
        .bind(&params_bytes)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(raw_token)
    }

    pub async fn seed_cloud_account_with_cred(
        &self,
        aws_account_id: &str,
        alias: &str,
    ) -> anyhow::Result<AccountId> {
        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;
        let acct_id: Uuid = sqlx::query_scalar(
            "INSERT INTO cloud_accounts (aws_account_id, alias, is_enabled, created_by_user_id)
             VALUES ($1, $2, true, $3)
             RETURNING id",
        )
        .bind(aws_account_id)
        .bind(alias)
        .bind(self.users.admin.user_id.0)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO cloud_credential_bindings (
                cloud_account_id, auth_mode, label, role_arn, key_version,
                credential_version, status, created_by_user_id
             ) VALUES (
                $1, 'assume_role', 'default-role', $2, 1,
                1, 'active', $3
             )",
        )
        .bind(acct_id)
        .bind(format!("arn:aws:iam::{aws_account_id}:role/CloudPilotRole"))
        .bind(self.users.admin.user_id.0)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(AccountId(acct_id))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_instance(
        &self,
        account_id: AccountId,
        aws_account_id: &str,
        owner_id: Option<UserId>,
        region: &str,
        cloud_name: &str,
        destroy_protected: bool,
        auto_destroy_authorized: bool,
        power_state: InstancePowerState,
    ) -> anyhow::Result<InstanceId> {
        self.d08_repo
            .ensure_bundle_equivalence_group(
                "nano_3_0",
                "d30 test equivalence group",
                1,
                512,
                20,
                1_000_000_000_000,
            )
            .await?;

        if let Some(uid) = owner_id {
            let mut g_tx = begin_rls_tx(
                &self.pools.app,
                DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
            )
            .await?;
            sqlx::query(
                "INSERT INTO user_account_grants (
                    tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id
                 ) VALUES ($1, $2, ARRAY['create','start','stop','reboot','destroy'], 'active', $3)
                 ON CONFLICT (tenant_user_id, cloud_account_id) DO NOTHING",
            )
            .bind(uid.0)
            .bind(account_id.0)
            .bind(self.users.admin.user_id.0)
            .execute(&mut *g_tx)
            .await?;
            g_tx.commit().await?;
        }

        let created_at = self.clock.now_utc() - ChronoDuration::hours(2);
        let inst_uuid = Uuid::new_v4();
        let arn = format!("arn:aws:lightsail:{region}:{aws_account_id}:Instance/{inst_uuid}");
        let p_str = match power_state {
            InstancePowerState::Stopped => "stopped",
            _ => "running",
        };
        let tags = json!({
            "ManagedBy": "CloudPilot",
            "ResourceID": inst_uuid.to_string(),
            "CloudPilotInstanceId": inst_uuid.to_string(),
        });

        let mut tx = begin_worker_tx(&self.pools.system).await?;
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name,
                display_alias, arn, resource_generation, cloud_created_at,
                platform, blueprint_id, bundle_id, equivalence_group_key,
                power_state, lifecycle_state, ownership_status,
                destroy_protected, auto_destroy_authorized, tags, created_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $6, $7, 1, $8,
                'linux', 'ubuntu_24_04', 'nano_3_0', 'nano_3_0',
                $9, 'active', 'assigned',
                $10, $11, $12, $8
             )",
        )
        .bind(inst_uuid)
        .bind(account_id.0)
        .bind(owner_id.map(|u| u.0))
        .bind(aws_account_id)
        .bind(region)
        .bind(cloud_name)
        .bind(&arn)
        .bind(created_at)
        .bind(p_str)
        .bind(destroy_protected)
        .bind(auto_destroy_authorized)
        .bind(&tags)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut sim_tags = BTreeMap::new();
        sim_tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        sim_tags.insert("ResourceID".to_string(), inst_uuid.to_string());
        sim_tags.insert("CloudPilotInstanceId".to_string(), inst_uuid.to_string());
        self.sim_aws.seed_instance(
            aws_account_id,
            LightsailInstanceInfo {
                name: cloud_name.to_string(),
                arn,
                created_at,
                region: region.to_string(),
                availability_zone: format!("{region}a"),
                blueprint_id: "ubuntu_24_04".to_string(),
                bundle_id: "nano_3_0".to_string(),
                state: power_state,
                ip_address_type: IpAddressType::Dualstack,
                public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
                private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10))),
                ipv6_addresses: vec![],
                is_static_ip: false,
                monthly_transfer_gb: Some(1024),
                tags: sim_tags,
            },
        );

        Ok(InstanceId(inst_uuid))
    }

    pub async fn seed_telegram_critical_channel(&self, owner: UserId) -> anyhow::Result<Uuid> {
        let ch_id = NotificationChannelId::new_v4();
        let secrets = json!({ "bot_token": "d30_test_bot_token" });
        let aad = build_channel_aad(ch_id, 1);
        let enc = self.cipher.encrypt(&aad, &serde_json::to_vec(&secrets)?)?;

        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;
        sqlx::query(
            "INSERT INTO notification_channels (
                id, tenant_user_id, scope, channel_type, name,
                config_json, encrypted_secrets, key_version, nonce,
                is_enabled, allow_urgent_override
             ) VALUES (
                $1, $2, 'user', 'telegram', 'd30-tg-critical',
                $3, $4, $5, $6,
                true, true
             )",
        )
        .bind(ch_id.0)
        .bind(owner.0)
        .bind(json!({
            "api_base_url": self.tg_server.base_url(),
            "chat_id": "123456"
        }))
        .bind(&enc.ciphertext)
        .bind(enc.key_version)
        .bind(&enc.nonce)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO notification_subscriptions (channel_id, tenant_user_id, event_type, min_severity, is_enabled)
             VALUES ($1, $2, 'traffic.breaker_auto_destroy', 'critical', true)",
        )
        .bind(ch_id.0)
        .bind(owner.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ch_id.0)
    }

    pub async fn seed_queued_destroy_job(
        &self,
        owner: UserId,
        account_id: AccountId,
        instance_id: InstanceId,
        countdown_id: Uuid,
    ) -> anyhow::Result<Uuid> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (
                tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, policy_version, action_type, trigger_source,
                status, priority_lane, input_ref
             ) VALUES (
                $1, $1, $2, $3,
                1, 1, 'destroy_instance', 'traffic_policy',
                'queued', 1, $4
             )
             RETURNING id",
        )
        .bind(owner.0)
        .bind(account_id.0)
        .bind(instance_id.0)
        .bind(json!({ "countdown_id": countdown_id.to_string() }))
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(job_id)
    }
}

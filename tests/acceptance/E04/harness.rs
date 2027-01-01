//! Shared Stage E04 acceptance harness (PG17 EphemeralPg + SimClock + SimAwsSuite + HTTP/Messaging mocks).
//! Zero sleeps/waits in test control paths; readiness uses `tokio::task::yield_now()`.

#![allow(dead_code)]

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cloudpilot::runtime::TowerServiceExt;
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, EgressPurpose,
    EgressValidator, ErrorCode, InstanceId, InstancePowerState, IpAddressType,
    LightsailInstanceInfo, NotificationChannel, NotificationChannelId, NotificationChannelKind,
    NotificationMessage, NotificationReceipt, NotificationSeverity, ResourceGenerationRef, Role,
    SecretCipher, UserId, UserStatus, ValidatedEgressTarget,
};
use cp_db::db::{
    begin_rls_tx, connect_pool_with_hygiene, run_migrations, DbContext, DbPoolConfig, DbPools,
    DbPoolsConfig, DbRole,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c11::C11Repo;
use cp_db::repos::d03::D03Repo;
use cp_db::repos::d08::D08Repo;
use cp_db::repos::d09::D09Repo;
use cp_db::repos::d16::{
    CreateChannelDbInput, CreateOrUpdateRuleDbInput, D16Repo, NotificationScope,
};
use cp_db::repos::d28::D28Repo;
use cp_db::repos::d30::D30Repo;
use cp_domain::access::AccessService;
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::compute::destroy::ComputeDestroyService;
use cp_domain::policies::destruction::{D16PreNoticeDispatcher, DestructionCountdownService};
use cp_domain::policies::traffic::TrafficPolicyService;
use cp_http::common::axum::body::{to_bytes, Body};
use cp_http::common::axum::http::header::CONTENT_TYPE;
use cp_http::common::axum::http::{HeaderMap, Method, Request, StatusCode};
use cp_http::common::axum::{Extension, Router};
use cp_http::common::{
    async_trait, canonical_params_digest_str, compute_target_scope_digest, digest_str_to_bytes,
    with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d03::D03HttpDeps;
use cp_http::routes::d09::D09HttpDeps;
use cp_http::routes::d16::{D16HttpDeps, PgNotificationOutboxBackend};
use cp_http::routes::d28::D28HttpServices;
use cp_http::routes::d30::D30HttpDeps;
use cp_jobs::commands::PgCommandBus;
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::egress::{sign_webhook_payload, PolicyEgressValidator, WebhookDeliveryConfig};
use cp_providers::messaging::core::{ChannelFactory, ChannelRegistry, NotificationManager};
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::messaging_mocks::{MockNotificationWebhookServer, MockTelegramServer};
use cp_sim::{SimAwsSuite, SimClock};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e04_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e04_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e04_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e04_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e04_system_pw";
pub const UNSUBSCRIBE_SECRET: &[u8] = b"e04-unsubscribe-signing-secret-32b";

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
            let db_name = format!("cp_e04_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-e04-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E04",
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
                "max_connections=100",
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
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or_else(|| anyhow::anyhow!("empty docker port output"))?
            .to_string();

        let admin_url = format!("postgres://postgres:{TEST_ADMIN_PW}@{host_port}/{db_name}");

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(1))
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
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker")
                .args(["rm", "-f", "-v", &name])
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
    let query = rest.split_once('?').map(|(_, q)| q);
    let host_port = auth_and_host
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(auth_and_host);
    Ok(match query {
        Some(q) => format!("postgres://{user}:{password}@{host_port}/{db_name}?{q}"),
        None => format!("postgres://{user}:{password}@{host_port}/{db_name}"),
    })
}

struct DynamicTokenAuthenticator {
    tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl AuthAuthenticator for DynamicTokenAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let PresentedCredential::BearerToken(token) = credential else {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "test authenticator expects Bearer token",
            ));
        };
        let mut principal = self
            .tokens
            .lock()
            .expect("tokens lock")
            .get(token)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "unknown bearer token"))?;
        if principal.last_reauth_at.is_some() {
            principal.last_reauth_at = Some(self.clock.now_utc());
        }
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

#[derive(Clone, Debug)]
struct LoopbackEgressValidator {
    inner: PolicyEgressValidator,
}

impl LoopbackEgressValidator {
    fn new() -> Self {
        Self {
            inner: PolicyEgressValidator::new()
                .with_test_loopback_allowed(true)
                .with_test_http_allowed(true),
        }
    }
}

#[async_trait]
impl EgressValidator for LoopbackEgressValidator {
    async fn validate_url(
        &self,
        raw_url: &str,
        purpose: EgressPurpose,
    ) -> CoreResult<ValidatedEgressTarget> {
        self.inner.validate_url(raw_url, purpose).await
    }

    async fn resolve_and_verify_socket(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> CoreResult<Vec<SocketAddr>> {
        self.inner
            .resolve_and_verify_socket(host, port, purpose)
            .await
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

struct SimWebhookFactory {
    client: cp_providers::egress::reqwest::Client,
    clock: Arc<dyn Clock>,
}

struct SimWebhookChannel {
    client: cp_providers::egress::reqwest::Client,
    clock: Arc<dyn Clock>,
    url: String,
    signing_secret: String,
}

#[async_trait]
impl ChannelFactory for SimWebhookFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::CustomWebhook
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        _config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let url = secrets_json
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let signing_secret = secrets_json
            .get("signing_secret")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(Arc::new(SimWebhookChannel {
            client: self.client.clone(),
            clock: Arc::clone(&self.clock),
            url,
            signing_secret,
        }))
    }
}

#[async_trait]
impl NotificationChannel for SimWebhookChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::CustomWebhook
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let _ = WebhookDeliveryConfig::default();
        let payload = cp_providers::egress::NotificationWebhookPayload {
            schema_version: cp_providers::egress::WEBHOOK_SCHEMA_VERSION.to_string(),
            event_id: message.event_id.clone(),
            delivery_id: message.delivery_id.clone(),
            dedup_key: message.dedup_key.clone(),
            timestamp: message.timestamp,
            category: message.category.clone(),
            severity: message.severity,
            title: message.title.clone(),
            summary: message.summary.clone(),
            beneficiary_user_id: message.beneficiary_user_id.map(|u| u.0.to_string()),
            resource: message.resource.clone(),
            details: Some(message.details.clone()),
            action_url: message.action_url.clone(),
        };
        let body_bytes = serde_json::to_vec(&payload)
            .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
        let sig_headers = sign_webhook_payload(
            Some(&self.signing_secret),
            message.timestamp,
            &message.event_id,
            &message.dedup_key,
            &body_bytes,
        );
        let header_map = sig_headers.to_header_map()?;
        let resp = self
            .client
            .post(&self.url)
            .headers(header_map)
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let code = if status.as_u16() == 429 {
                ErrorCode::ProviderThrottled
            } else if status.is_server_error() {
                ErrorCode::ProviderTimeout
            } else {
                ErrorCode::ValidationError
            };
            return Err(CoreError::new(
                code,
                format!("webhook HTTP {}", status.as_u16()),
            ));
        }
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        let rid = body
            .get("receipt_id")
            .and_then(Value::as_str)
            .unwrap_or("wh-ok")
            .to_string();
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: rid,
            received_at: self.clock.now_utc(),
            message: Some("accepted".to_string()),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: "wh-test-ok".to_string(),
            received_at: self.clock.now_utc(),
            message: Some("accepted".to_string()),
        })
    }
}

pub struct E04SeedUsers {
    pub admin: AuthPrincipal,
    pub alice: AuthPrincipal,
    pub bob: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

pub struct E04Env {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub sim_aws: Arc<SimAwsSuite>,
    pub tg_server: MockTelegramServer,
    pub wh_server: MockNotificationWebhookServer,
    pub cipher: Arc<dyn SecretCipher>,
    pub d03_repo: D03Repo,
    pub d08_repo: D08Repo,
    pub d09_repo: D09Repo,
    pub d16_repo: D16Repo,
    pub d28_repo: D28Repo,
    pub d30_repo: D30Repo,
    pub policy_service: Arc<TrafficPolicyService>,
    pub service: Arc<DestructionCountdownService>,
    pub compute_destroy: Arc<ComputeDestroyService>,
    pub notification_manager: Arc<NotificationManager>,
    pub d16_deps: Arc<D16HttpDeps>,
    pub users: E04SeedUsers,
    pub router: Router,
}

impl E04Env {
    pub async fn start_at(initial_utc: DateTime<Utc>) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools_cfg = pg.pools_config()?;
        let pools = DbPools::connect(&pools_cfg).await?;

        let clock = Arc::new(SimClock::new(initial_utc));
        let sim_aws = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
        let tg_server = MockTelegramServer::start().await;
        let wh_server =
            MockNotificationWebhookServer::start(Some("e04-wh-secret-32b".to_string())).await;

        let mut tokens = HashMap::new();
        let admin_id = UserId::new_v4();
        let alice_id = UserId::new_v4();
        let bob_id = UserId::new_v4();
        let ro_id = UserId::new_v4();

        for (uid, uname, email, role, mfa_req) in [
            (
                admin_id,
                "admin_e04",
                "admin_e04@example.com",
                "super_admin",
                true,
            ),
            (
                alice_id,
                "alice_e04",
                "alice_e04@example.com",
                "member",
                false,
            ),
            (bob_id, "bob_e04", "bob_e04@example.com", "member", false),
            (
                ro_id,
                "readonly_e04",
                "ro_e04@example.com",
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
                "INSERT INTO user_quotas (tenant_user_id, max_instances, max_daily_creates, max_daily_ip_rotations, can_destroy, can_auto_destroy)
                 VALUES ($1, 10, 10, 10, true, true)",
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

        let users = E04SeedUsers {
            admin: make_principal(admin_id, "admin_e04", Role::SuperAdmin),
            alice: make_principal(alice_id, "alice_e04", Role::Member),
            bob: make_principal(bob_id, "bob_e04", Role::Member),
            readonly_u: make_principal(ro_id, "readonly_e04", Role::Readonly),
        };

        tokens.insert("tok_admin".to_string(), users.admin.clone());
        tokens.insert("tok_alice".to_string(), users.alice.clone());
        tokens.insert("tok_bob".to_string(), users.bob.clone());
        tokens.insert("tok_readonly".to_string(), users.readonly_u.clone());
        let auth_tokens = Arc::new(Mutex::new(tokens));

        let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let d03_repo = D03Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let d08_repo = D08Repo::with_system_pool(pools.app.clone(), pools.system.clone());
        let d09_repo = D09Repo::with_pools(pools.app.clone(), pools.system.clone());
        let d16_repo = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let d28_repo = D28Repo::with_pools(pools.app.clone(), pools.system.clone());
        let d30_repo = D30Repo::with_pools(pools.app.clone(), pools.system.clone());
        let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let c11_repo = C11Repo::new(pools.app.clone());

        let authz = C02AuthzService::new(c02_repo, RevocationBroadcaster::default());
        let access = Arc::new(AccessService::new(c11_repo, Arc::clone(&clock_dyn)));
        let policy_service = Arc::new(TrafficPolicyService::new(
            d28_repo.clone(),
            Arc::clone(&clock_dyn),
        ));

        let key = MasterKey::from_raw_bytes([0x55u8; 32])?;
        let ring = MasterKeyRing::from_keys(1, [(1, key)])?;
        let cipher: Arc<dyn SecretCipher> = Arc::new(AesGcmSecretCipher::new(ring)?);

        let registry = Arc::new(ChannelRegistry::new());
        let http_client = cp_providers::egress::reqwest::Client::new();
        registry.register_factory(Arc::new(SimTelegramFactory {
            client: http_client.clone(),
            clock: Arc::clone(&clock_dyn),
        }));
        registry.register_factory(Arc::new(SimWebhookFactory {
            client: http_client,
            clock: Arc::clone(&clock_dyn),
        }));

        let outbox_backend = Arc::new(PgNotificationOutboxBackend::new(
            d16_repo.clone(),
            Arc::clone(&cipher),
        ));
        let notification_manager = Arc::new(NotificationManager::new(
            outbox_backend,
            Arc::clone(&registry),
        ));

        let pre_notice_dispatcher = Arc::new(D16PreNoticeDispatcher::with_manager(
            d30_repo.clone(),
            Arc::clone(&notification_manager),
        ));

        let compute_destroy = Arc::new(ComputeDestroyService::new(
            d03_repo.clone(),
            authz.clone(),
            Arc::clone(&access),
            Arc::clone(&sim_aws) as Arc<dyn cp_core::LightsailClient>,
            Arc::clone(&clock_dyn),
        ));

        let service = Arc::new(
            DestructionCountdownService::new(
                d30_repo.clone(),
                d03_repo.clone(),
                authz.clone(),
                Arc::clone(&sim_aws) as Arc<dyn cp_core::LightsailClient>,
                Arc::clone(&clock_dyn),
            )
            .with_pre_notice_dispatcher(pre_notice_dispatcher)
            .with_compute_destroy(Arc::clone(&compute_destroy)),
        );

        let bus = Arc::new(PgCommandBus::from_pools(&pools).with_clock(Arc::clone(&clock_dyn)));
        let c12_deps = C12CommandDeps::new(Arc::clone(&bus));
        let d03_deps = Arc::new(D03HttpDeps::new(
            d03_repo.clone(),
            Arc::clone(&compute_destroy),
            Arc::clone(&bus),
            Arc::clone(&clock_dyn),
        ));
        let d09_deps = D09HttpDeps::new(d09_repo.clone())
            .with_clock(Arc::clone(&clock_dyn))
            .with_command_bus(Arc::clone(&bus));
        let d16_deps = Arc::new(
            D16HttpDeps::new(d16_repo.clone(), Arc::clone(&cipher), UNSUBSCRIBE_SECRET)
                .with_registry(Arc::clone(&registry))
                .with_egress_validator(Arc::new(LoopbackEgressValidator::new()))
                .with_clock(Arc::clone(&clock_dyn)),
        );
        let d28_deps = Arc::new(D28HttpServices::new(
            Arc::clone(&policy_service),
            Arc::new(authz),
            Arc::clone(&bus),
        ));
        let d30_deps = Arc::new(D30HttpDeps::new(
            Arc::clone(&service),
            Arc::clone(&bus),
            Arc::clone(&clock_dyn),
        ));

        let authenticator = Arc::new(DynamicTokenAuthenticator {
            tokens: auth_tokens,
            clock: Arc::clone(&clock_dyn),
        });
        let app_state = AppState::default().with_authenticator(authenticator);
        let router = with_request_id_layer(
            build_router(app_state)
                .layer(Extension(d03_deps))
                .layer(Extension(d09_deps))
                .layer(Extension(Arc::clone(&d16_deps)))
                .layer(Extension(d28_deps))
                .layer(Extension(d30_deps))
                .layer(Extension(c12_deps)),
        );

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            sim_aws,
            tg_server,
            wh_server,
            cipher,
            d03_repo,
            d08_repo,
            d09_repo,
            d16_repo,
            d28_repo,
            d30_repo,
            policy_service,
            service,
            compute_destroy,
            notification_manager,
            d16_deps,
            users,
            router,
        })
    }

    pub fn advance_clock(&self, delta: ChronoDuration) {
        self.clock.advance(delta);
        self.sim_aws.clock.set(self.clock.now_utc());
    }

    pub fn set_clock(&self, ts: DateTime<Utc>) {
        self.clock.set(ts);
        self.sim_aws.clock.set(ts);
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        confirm_token: Option<&str>,
        idem_key: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("Authorization", format!("Bearer {bearer}"));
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
                "e04 test equivalence group",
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
                 ) VALUES ($1, $2, ARRAY['create','start','stop','reboot','destroy','rotate_ip','snapshot'], 'active', $3)
                 ON CONFLICT (tenant_user_id, cloud_account_id) DO NOTHING",
            )
            .bind(uid.0)
            .bind(account_id.0)
            .bind(self.users.admin.user_id.0)
            .execute(&mut *g_tx)
            .await?;
            g_tx.commit().await?;
        }

        let inst_id = InstanceId::new_v4();
        let now = self.clock.now_utc();
        let created_at = now - ChronoDuration::hours(2);
        let power_str = match power_state {
            InstancePowerState::Running => "running",
            InstancePowerState::Stopped => "stopped",
            InstancePowerState::Stopping => "stopping",
            InstancePowerState::Pending => "pending",
            InstancePowerState::Rebooting => "rebooting",
            InstancePowerState::Deleting => "deleting",
            InstancePowerState::Deleted => "deleted",
            InstancePowerState::Unknown => "unknown",
            InstancePowerState::Unmonitored => "unmonitored",
        };
        let ownership_str = if owner_id.is_some() {
            "assigned"
        } else {
            "unassigned"
        };
        let arn = format!(
            "arn:aws:lightsail:{region}:{aws_account_id}:Instance/{}",
            inst_id.0
        );

        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, cloud_created_at,
                platform, blueprint_id, bundle_id, equivalence_group_key,
                ownership_status, power_state, lifecycle_state,
                destroy_protected, auto_destroy_authorized, created_at
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $6, $7, 1, $8,
                'linux', 'ubuntu_24_04', 'nano_3_0', 'nano_3_0',
                $9, $10, 'active',
                $11, $12, $8
             )",
        )
        .bind(inst_id.0)
        .bind(account_id.0)
        .bind(owner_id.map(|u| u.0))
        .bind(aws_account_id)
        .bind(region)
        .bind(cloud_name)
        .bind(&arn)
        .bind(created_at)
        .bind(ownership_str)
        .bind(power_str)
        .bind(destroy_protected)
        .bind(auto_destroy_authorized)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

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
                tags: BTreeMap::from([
                    ("ManagedBy".to_string(), "CloudPilot".to_string()),
                    ("ResourceID".to_string(), inst_id.0.to_string()),
                    ("CloudPilotInstanceId".to_string(), inst_id.0.to_string()),
                ]),
            },
        );

        Ok(inst_id)
    }

    pub async fn seed_telegram_channel(
        &self,
        owner: UserId,
        name: &str,
        categories: Vec<String>,
        min_severity: NotificationSeverity,
    ) -> anyhow::Result<NotificationChannelId> {
        let principal = AuthPrincipal {
            user_id: owner,
            external_id: Uuid::new_v4(),
            username: "e04_owner".to_string(),
            role: Role::Member,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::ApiToken,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: Some(self.clock.now_utc()),
        };

        let cfg = json!({
            "api_base_url": self.tg_server.base_url(),
            "chat_id": "10001"
        });
        let secrets_plaintext = serde_json::to_vec(&json!({ "bot_token": "123456:TESTTOKEN" }))?;

        let ch = self
            .d16_repo
            .create_channel(
                &principal,
                &CreateChannelDbInput {
                    scope: NotificationScope::User,
                    channel_type: NotificationChannelKind::Telegram,
                    name: name.to_string(),
                    safe_config_json: cfg,
                    secrets_plaintext,
                    is_enabled: true,
                    quiet_hours_start: None,
                    quiet_hours_end: None,
                    quiet_iana_timezone: "UTC".to_string(),
                    allow_urgent_override: true,
                    daily_digest_enabled: false,
                },
                self.cipher.as_ref(),
                None,
                None,
            )
            .await?;

        self.d16_repo
            .create_rule(
                &principal,
                &CreateOrUpdateRuleDbInput {
                    channel_id: ch.id,
                    categories,
                    min_severity,
                    quiet_hours_start: None,
                    quiet_hours_end: None,
                    timezone: Some("UTC".to_string()),
                    urgent_bypass_quiet_hours: true,
                    enabled: true,
                },
                None,
                None,
            )
            .await?;

        Ok(ch.id)
    }

    pub async fn seed_webhook_channel(
        &self,
        owner: UserId,
        name: &str,
        categories: Vec<String>,
        min_severity: NotificationSeverity,
    ) -> anyhow::Result<NotificationChannelId> {
        let principal = AuthPrincipal {
            user_id: owner,
            external_id: Uuid::new_v4(),
            username: "e04_owner".to_string(),
            role: Role::Member,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::ApiToken,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: Some(self.clock.now_utc()),
        };

        let wh_url = format!("{}/webhook", self.wh_server.base_url());
        let cfg = json!({ "url": wh_url });
        let secrets_plaintext = serde_json::to_vec(&json!({
            "url": wh_url,
            "signing_secret": "e04-wh-secret-32b"
        }))?;

        let ch = self
            .d16_repo
            .create_channel(
                &principal,
                &CreateChannelDbInput {
                    scope: NotificationScope::User,
                    channel_type: NotificationChannelKind::CustomWebhook,
                    name: name.to_string(),
                    safe_config_json: cfg,
                    secrets_plaintext,
                    is_enabled: true,
                    quiet_hours_start: None,
                    quiet_hours_end: None,
                    quiet_iana_timezone: "UTC".to_string(),
                    allow_urgent_override: true,
                    daily_digest_enabled: false,
                },
                self.cipher.as_ref(),
                None,
                None,
            )
            .await?;

        self.d16_repo
            .create_rule(
                &principal,
                &CreateOrUpdateRuleDbInput {
                    channel_id: ch.id,
                    categories,
                    min_severity,
                    quiet_hours_start: None,
                    quiet_hours_end: None,
                    timezone: Some("UTC".to_string()),
                    urgent_bypass_quiet_hours: true,
                    enabled: true,
                },
                None,
                None,
            )
            .await?;

        Ok(ch.id)
    }

    pub async fn audit_actions_for_instance(
        &self,
        instance_id: InstanceId,
    ) -> anyhow::Result<Vec<(String, String, String)>> {
        let rows = sqlx::query_as::<_, (String, String, String)>(
            "SELECT action, outcome, entry_point
             FROM audit_logs
             WHERE instance_id = $1
             ORDER BY occurred_at ASC, id ASC",
        )
        .bind(instance_id.0)
        .fetch_all(&self.admin_pool)
        .await?;
        Ok(rows)
    }

    pub async fn cleanup(self) {
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }
}

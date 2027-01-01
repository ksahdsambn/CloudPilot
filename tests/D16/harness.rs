use chrono::{DateTime, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, EgressPurpose, EgressValidator,
    ErrorCode, NotificationChannel, NotificationChannelId, NotificationChannelKind,
    NotificationMessage, NotificationReceipt, Role, SecretCipher, UserId, UserStatus,
    ValidatedEgressTarget,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_http::common::async_trait;
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::egress::{sign_webhook_payload, PolicyEgressValidator, WebhookDeliveryConfig};
use cp_providers::messaging::core::{ChannelFactory, ChannelRegistry};
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d16_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d16_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d16_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d16_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d16_system_pw";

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
            let db_name = format!("cp_d16_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d16-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D16",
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
        let port_str = String::from_utf8_lossy(&port_out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if port_str.is_empty() {
            anyhow::bail!("docker port returned empty output for {container_name}");
        }
        let host_port = if port_str.starts_with("127.0.0.1:") {
            port_str
        } else {
            let port = port_str.rsplit(':').next().unwrap_or("5432");
            format!("127.0.0.1:{port}")
        };
        let admin_url = format!("postgres://postgres:{TEST_ADMIN_PW}@{host_port}/{db_name}");

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut last_err: Option<String> = None;
        loop {
            if Instant::now() >= deadline {
                anyhow::bail!(
                    "timed out waiting for postgres:17-alpine ({container_name}) readiness: {:?}",
                    last_err
                );
            }
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&admin_url)
                .await
            {
                Ok(pool) => {
                    let ver_res: Result<i32, _> =
                        sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                            .fetch_one(&pool)
                            .await;
                    pool.close().await;
                    match ver_res {
                        Ok(version_num) => {
                            assert!(
                                version_num >= 170_000,
                                "expected PostgreSQL >= 17, got server_version_num={version_num}"
                            );
                            break;
                        }
                        Err(e) => last_err = Some(e.to_string()),
                    }
                }
                Err(e) => last_err = Some(e.to_string()),
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        let mut ready_guard = guard;
        ready_guard.admin_url = admin_url;
        ready_guard.host_port = host_port;
        Ok(ready_guard)
    }

    pub fn role_url(&self, role: DbRole, password: &str) -> anyhow::Result<String> {
        if self.container_name.is_some() {
            return Ok(format!(
                "postgres://{}:{password}@{}/{}",
                role.pg_role_name(),
                self.host_port,
                self.db_name
            ));
        }
        replace_user_and_db_in_url(
            &self.admin_url,
            role.pg_role_name(),
            password,
            &self.db_name,
        )
    }

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
        let admin_pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&self.admin_url)
                .with_min_connections(1)
                .with_max_connections(4),
        )
        .await?;
        run_migrations(&admin_pool).await?;
        self.provision_role_passwords(&admin_pool).await?;
        Ok(admin_pool)
    }

    pub async fn provision_role_passwords(&self, admin_pool: &PgPool) -> anyhow::Result<()> {
        for stmt in [
            format!("ALTER ROLE cp_migrator WITH PASSWORD '{TEST_MIGRATOR_PW}'"),
            format!("ALTER ROLE cp_app WITH PASSWORD '{TEST_APP_PW}'"),
            format!("ALTER ROLE cp_scanner WITH PASSWORD '{TEST_SCANNER_PW}'"),
            format!("ALTER ROLE cp_system WITH PASSWORD '{TEST_SYSTEM_PW}'"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(admin_pool)
                .await?;
        }
        Ok(())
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

pub fn make_test_cipher() -> Arc<dyn SecretCipher> {
    let key = MasterKey::from_raw_bytes([0x42u8; 32]).expect("raw key");
    let ring = MasterKeyRing::from_keys(1, [(1, key)]).expect("insert key v1");
    Arc::new(AesGcmSecretCipher::new(ring).expect("cipher"))
}

#[derive(Clone, Debug)]
pub struct TestClock {
    now: Arc<Mutex<DateTime<Utc>>>,
}

impl TestClock {
    pub fn new(initial: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(Mutex::new(initial)),
        }
    }

    pub fn set(&self, dt: DateTime<Utc>) {
        *self.now.lock().expect("clock lock") = dt;
    }
}

impl Clock for TestClock {
    fn now_utc(&self) -> DateTime<Utc> {
        *self.now.lock().expect("clock lock")
    }
}

pub fn make_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    reauth_at: Option<DateTime<Utc>>,
) -> AuthPrincipal {
    AuthPrincipal {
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
        last_reauth_at: reauth_at,
    }
}

pub struct D16SeedUsers {
    pub admin: AuthPrincipal,
    pub user_a: AuthPrincipal,
    pub user_b: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

pub async fn seed_d16_users(
    admin_pool: &PgPool,
    now: DateTime<Utc>,
) -> anyhow::Result<D16SeedUsers> {
    let admin = make_principal(UserId::new_v4(), "d16_admin", Role::SuperAdmin, Some(now));
    let user_a = make_principal(UserId::new_v4(), "d16_alice", Role::Member, Some(now));
    let user_b = make_principal(UserId::new_v4(), "d16_bob", Role::Member, Some(now));
    let readonly_u = make_principal(UserId::new_v4(), "d16_ro", Role::Readonly, Some(now));

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;
    for p in [&admin, &user_a, &user_b, &readonly_u] {
        sqlx::query(
            "INSERT INTO users (id, external_id, username, email, role, status, password_hash, iana_timezone, mfa_required, mfa_enrolled)
             VALUES ($1, $2, $3, $4, $5, 'active', 'argon2id$stub', 'UTC', $6, true)",
        )
        .bind(p.user_id.0)
        .bind(p.external_id)
        .bind(&p.username)
        .bind(format!("{}@example.com", p.username))
        .bind(p.role.as_db_str())
        .bind(p.role.is_super_admin())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    Ok(D16SeedUsers {
        admin,
        user_a,
        user_b,
        readonly_u,
    })
}

pub async fn insert_confirmation_token_in_db(
    admin_pool: &PgPool,
    principal: &AuthPrincipal,
    raw_token: &str,
    action_type: &str,
    scope_digest_bytes: &[u8],
    params_digest_bytes: &[u8],
    expires_at: DateTime<Utc>,
) -> anyhow::Result<()> {
    let token_hash = sha256_token_bytes(raw_token.as_bytes());
    let mut tx = admin_pool.begin().await?;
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
    .bind(scope_digest_bytes)
    .bind(params_digest_bytes)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Test-only loopback-aware egress validator wrapping `PolicyEgressValidator` so mock HTTP/SMTP
/// servers on `127.0.0.1` can be configured when desired, while still exercising real SSRF rules
/// when `StandardEgressValidator` / `PolicyEgressValidator` is used.
#[derive(Clone, Debug)]
pub struct LoopbackTestEgressValidator {
    inner: PolicyEgressValidator,
}

impl LoopbackTestEgressValidator {
    pub fn new() -> Self {
        Self {
            inner: PolicyEgressValidator::new()
                .with_test_loopback_allowed(true)
                .with_test_http_allowed(true),
        }
    }
}

#[async_trait]
impl EgressValidator for LoopbackTestEgressValidator {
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

// ============================================================================
// Mock-Server Channel Factories for Full End-to-End 5-Channel Delivery Tests
// ============================================================================

pub struct SimTelegramFactory {
    pub client: cp_providers::egress::reqwest::Client,
}

struct SimTelegramChannel {
    client: cp_providers::egress::reqwest::Client,
    base_url: String,
    bot_token: String,
    chat_id: String,
    thread_id: Option<i64>,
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
        let thread_id = config_json.get("message_thread_id").and_then(Value::as_i64);
        let bot_token = secrets_json
            .get("bot_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(Arc::new(SimTelegramChannel {
            client: self.client.clone(),
            base_url,
            bot_token,
            chat_id,
            thread_id,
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
        let mut body = json!({
            "chat_id": self.chat_id,
            "text": format!("[{:?}] {}\n{}", message.severity, message.title, message.summary),
        });
        if let Some(tid) = self.thread_id {
            body["message_thread_id"] = json!(tid);
        }
        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let status = resp.status();
        let json_body: Value = resp
            .json()
            .await
            .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
        if !status.is_success() || json_body.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(map_http_status_err(status.as_u16(), &json_body.to_string()));
        }
        let mid = json_body["result"]["message_id"]
            .as_i64()
            .map(|i| format!("tg-{i}"))
            .unwrap_or_else(|| "tg-ok".to_string());
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: mid,
            received_at: Utc::now(),
            message: Some("accepted".to_string()),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let url = format!("{}/bot{}/getMe", self.base_url, self.bot_token);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let status = resp.status();
        let json_body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            return Err(map_http_status_err(status.as_u16(), &json_body.to_string()));
        }
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: "tg-getme-ok".to_string(),
            received_at: Utc::now(),
            message: Some("accepted".to_string()),
        })
    }
}

pub struct SimBarkFactory {
    pub client: cp_providers::egress::reqwest::Client,
}

struct SimBarkChannel {
    client: cp_providers::egress::reqwest::Client,
    server_url: String,
    device_key: String,
    group: Option<String>,
}

#[async_trait]
impl ChannelFactory for SimBarkFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Bark
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let server_url = secrets_json
            .get("server_url")
            .and_then(Value::as_str)
            .unwrap_or("https://api.day.app")
            .trim_end_matches('/')
            .to_string();
        let device_key = secrets_json
            .get("device_key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let group = config_json
            .get("group")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        Ok(Arc::new(SimBarkChannel {
            client: self.client.clone(),
            server_url,
            device_key,
            group,
        }))
    }
}

#[async_trait]
impl NotificationChannel for SimBarkChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Bark
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let url = format!("{}/push", self.server_url);
        let mut body = json!({
            "device_key": self.device_key,
            "title": message.title,
            "body": message.summary,
        });
        if let Some(ref g) = self.group {
            body["group"] = json!(g);
        }
        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_http_status_err(status.as_u16(), "bark failed"));
        }
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: format!("bark-{}", message.delivery_id),
            received_at: Utc::now(),
            message: Some("accepted".to_string()),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let url = format!("{}/ping", self.server_url);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        if !resp.status().is_success() {
            return Err(map_http_status_err(
                resp.status().as_u16(),
                "bark ping failed",
            ));
        }
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: "bark-ping-ok".to_string(),
            received_at: Utc::now(),
            message: Some("accepted".to_string()),
        })
    }
}

pub struct SimDiscordFactory {
    pub client: cp_providers::egress::reqwest::Client,
}

struct SimDiscordChannel {
    client: cp_providers::egress::reqwest::Client,
    webhook_url: String,
}

#[async_trait]
impl ChannelFactory for SimDiscordFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Discord
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        _config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let webhook_url = secrets_json
            .get("webhook_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(Arc::new(SimDiscordChannel {
            client: self.client.clone(),
            webhook_url,
        }))
    }
}

#[async_trait]
impl NotificationChannel for SimDiscordChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Discord
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let mut content = format!("**{}**\n{}", message.title, message.summary);
        if content.chars().count() > 2000 {
            content = content.chars().take(1997).collect::<String>() + "...";
        }
        let sep = if self.webhook_url.contains('?') {
            '&'
        } else {
            '?'
        };
        let url = format!("{}{}wait=true", self.webhook_url, sep);
        let resp = self
            .client
            .post(&url)
            .json(&json!({ "content": content }))
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_http_status_err(status.as_u16(), "discord failed"));
        }
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        let rid = body
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("discord-ok")
            .to_string();
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: rid,
            received_at: Utc::now(),
            message: Some("accepted".to_string()),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let resp = self
            .client
            .get(&self.webhook_url)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        if !resp.status().is_success() {
            return Err(map_http_status_err(
                resp.status().as_u16(),
                "discord get failed",
            ));
        }
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: "discord-get-ok".to_string(),
            received_at: Utc::now(),
            message: Some("accepted".to_string()),
        })
    }
}

pub struct SimWebhookFactory {
    pub client: cp_providers::egress::reqwest::Client,
}

struct SimWebhookChannel {
    client: cp_providers::egress::reqwest::Client,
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
            return Err(map_http_status_err(status.as_u16(), "webhook failed"));
        }
        let ack: cp_providers::egress::NotificationWebhookAckResponse = resp
            .json()
            .await
            .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
        Ok(NotificationReceipt {
            accepted: ack.accepted,
            receipt_id: ack.receipt_id,
            received_at: ack.received_at.unwrap_or_else(Utc::now),
            message: ack.message.or_else(|| Some("accepted".to_string())),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let now = Utc::now();
        let dummy = NotificationMessage {
            event_id: Uuid::new_v4().to_string(),
            delivery_id: Uuid::new_v4().to_string(),
            dedup_key: format!("test-{}", Uuid::new_v4()),
            timestamp: now,
            category: "notification.test".to_string(),
            severity: cp_core::NotificationSeverity::Info,
            title: "Test".to_string(),
            summary: "Test".to_string(),
            beneficiary_user_id: None,
            resource: None,
            details: json!({}),
            action_url: None,
        };
        self.send(&dummy).await
    }
}

pub struct SimEmailFactory;

struct SimEmailChannel {
    host: String,
    port: u16,
    from: String,
    to: Vec<String>,
    username: Option<String>,
    password: Option<String>,
}

#[async_trait]
impl ChannelFactory for SimEmailFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Email
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let host = config_json
            .get("smtp_host")
            .and_then(Value::as_str)
            .unwrap_or("127.0.0.1")
            .to_string();
        let port = config_json
            .get("smtp_port")
            .and_then(Value::as_u64)
            .unwrap_or(587) as u16;
        let from = config_json
            .get("from")
            .and_then(Value::as_str)
            .unwrap_or("noreply@cloudpilot.local")
            .to_string();
        let to: Vec<String> = secrets_json
            .get("to")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let username = secrets_json
            .get("username")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let password = secrets_json
            .get("password")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        Ok(Arc::new(SimEmailChannel {
            host,
            port,
            from,
            to,
            username,
            password,
        }))
    }
}

#[async_trait]
impl NotificationChannel for SimEmailChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Email
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let addr = SocketAddr::new(
            self.host
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            self.port,
        );
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();

        async fn read_reply(
            reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
            buf: &mut String,
        ) -> CoreResult<(u16, String)> {
            let mut full = String::new();
            loop {
                buf.clear();
                let n = reader
                    .read_line(buf)
                    .await
                    .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
                if n == 0 {
                    return Err(CoreError::new(ErrorCode::ProviderTimeout, "SMTP EOF"));
                }
                full.push_str(buf);
                if buf.len() >= 4 && buf.as_bytes()[3] == b' ' {
                    let code: u16 = buf[..3].parse().unwrap_or(500);
                    return Ok((code, full));
                }
            }
        }

        let (code, _) = read_reply(&mut reader, &mut line).await?;
        if code != 220 {
            return Err(CoreError::new(
                ErrorCode::InternalError,
                "SMTP greeting failed",
            ));
        }
        w.write_all(b"EHLO cloudpilot.local\r\n").await.ok();
        let (ehlo_code, _) = read_reply(&mut reader, &mut line).await?;
        if ehlo_code >= 400 {
            return Err(CoreError::new(ErrorCode::InternalError, "SMTP EHLO failed"));
        }
        if let (Some(ref u), Some(ref p)) = (&self.username, &self.password) {
            w.write_all(b"AUTH LOGIN\r\n").await.ok();
            let (c, _) = read_reply(&mut reader, &mut line).await?;
            if c == 334 {
                let u_b64 = encode_b64(u.as_bytes());
                w.write_all(format!("{u_b64}\r\n").as_bytes()).await.ok();
                let _ = read_reply(&mut reader, &mut line).await?;
                let p_b64 = encode_b64(p.as_bytes());
                w.write_all(format!("{p_b64}\r\n").as_bytes()).await.ok();
                let (ac, msg) = read_reply(&mut reader, &mut line).await?;
                if ac >= 400 {
                    return Err(CoreError::new(ErrorCode::ProviderAccessDenied, msg));
                }
            }
        }
        w.write_all(format!("MAIL FROM:<{}>\r\n", self.from).as_bytes())
            .await
            .ok();
        let (mc, msg) = read_reply(&mut reader, &mut line).await?;
        if mc >= 400 {
            return Err(CoreError::new(
                if mc >= 500 {
                    ErrorCode::ValidationError
                } else {
                    ErrorCode::ProviderTimeout
                },
                msg,
            ));
        }
        for rcpt in &self.to {
            w.write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
                .await
                .ok();
            let (rc, rmsg) = read_reply(&mut reader, &mut line).await?;
            if rc >= 400 {
                return Err(CoreError::new(ErrorCode::ValidationError, rmsg));
            }
        }
        w.write_all(b"DATA\r\n").await.ok();
        let (dc, _) = read_reply(&mut reader, &mut line).await?;
        if dc != 354 {
            return Err(CoreError::new(
                ErrorCode::InternalError,
                "SMTP DATA rejected",
            ));
        }
        let body_payload = format!(
            "From: {}\r\nTo: {}\r\nSubject: {}\r\n\r\n{}\r\n.\r\n",
            self.from,
            self.to.join(", "),
            message.title,
            message.summary
        );
        w.write_all(body_payload.as_bytes()).await.ok();
        let (okc, okmsg) = read_reply(&mut reader, &mut line).await?;
        w.write_all(b"QUIT\r\n").await.ok();
        if okc >= 400 {
            return Err(CoreError::new(ErrorCode::InternalError, okmsg));
        }
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: format!("smtp-{}", message.delivery_id),
            received_at: Utc::now(),
            message: Some("accepted".to_string()),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let now = Utc::now();
        let dummy = NotificationMessage {
            event_id: Uuid::new_v4().to_string(),
            delivery_id: Uuid::new_v4().to_string(),
            dedup_key: format!("test-{}", Uuid::new_v4()),
            timestamp: now,
            category: "notification.test".to_string(),
            severity: cp_core::NotificationSeverity::Info,
            title: "CloudPilot SMTP Test".to_string(),
            summary: "SMTP connection test".to_string(),
            beneficiary_user_id: None,
            resource: None,
            details: json!({}),
            action_url: None,
        };
        self.send(&dummy).await
    }
}

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn map_http_status_err(status: u16, msg: &str) -> CoreError {
    if status == 429 {
        CoreError::new(ErrorCode::RateLimited, format!("HTTP 429: {msg}"))
    } else if status >= 500 {
        CoreError::new(ErrorCode::ProviderTimeout, format!("HTTP {status}: {msg}"))
    } else if status == 401 || status == 403 {
        CoreError::new(
            ErrorCode::ProviderAccessDenied,
            format!("HTTP {status}: {msg}"),
        )
    } else {
        CoreError::new(ErrorCode::ValidationError, format!("HTTP {status}: {msg}"))
    }
}

pub fn register_sim_factories(registry: &ChannelRegistry) {
    let client = cp_providers::egress::reqwest::Client::new();
    registry.register_factory(Arc::new(SimTelegramFactory {
        client: client.clone(),
    }));
    registry.register_factory(Arc::new(SimBarkFactory {
        client: client.clone(),
    }));
    registry.register_factory(Arc::new(SimDiscordFactory {
        client: client.clone(),
    }));
    registry.register_factory(Arc::new(SimWebhookFactory { client }));
    registry.register_factory(Arc::new(SimEmailFactory));
}

#[derive(Clone)]
pub struct TokenMapAuthenticator {
    pub tokens: HashMap<String, AuthPrincipal>,
}

#[async_trait]
impl cp_http::common::AuthAuthenticator for TokenMapAuthenticator {
    async fn authenticate(
        &self,
        credential: &cp_http::common::PresentedCredential,
        _meta: &cp_http::common::AuthRequestMetadata,
    ) -> CoreResult<cp_http::common::AuthenticatedSession> {
        let token = match credential {
            cp_http::common::PresentedCredential::BearerToken(t) => t,
            cp_http::common::PresentedCredential::SessionCookie { .. } => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "test authenticator expects Bearer token",
                ));
            }
        };
        let principal = self
            .tokens
            .get(token)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "unknown bearer token"))?;
        Ok(cp_http::common::AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

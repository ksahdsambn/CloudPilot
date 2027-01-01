use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cloudpilot::runtime::{
    build_runtime_router, AppRuntime, Body, CancellationToken, RuntimeConfig, RuntimeProviders,
    TowerServiceExt,
};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, CredentialId,
    DnsProvider, DnsProviderKind, DnsRemoteRecord, DnsSyncResult, DnsUpsertRequest,
    DnsWithdrawRequest, DnsZoneInfo, ErrorCode, InstanceId, IpAddressType, LightsailBlueprintInfo,
    LightsailBundleInfo, LightsailClient, LightsailInstanceInfo, NotificationChannel,
    NotificationChannelId, NotificationChannelKind, NotificationMessage, NotificationReceipt, Role,
    SecretCipher, UserStatus,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::d16::build_channel_aad;
use cp_http::common::axum::{
    body::to_bytes,
    http::{header::CONTENT_TYPE, Method, Request, StatusCode},
    Router,
};
use cp_http::common::{
    canonical_params_digest_str, compute_target_scope_digest, digest_str_to_bytes,
    IDEMPOTENCY_KEY_HEADER, SESSION_COOKIE_NAME, X_CONFIRMATION_TOKEN_HEADER, X_CSRF_TOKEN_HEADER,
};
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::aws::credentials::{
    encrypt_credential_payload, CloudCredentialSecretPayload, FixedStsClientFactory,
};
use cp_providers::messaging::core::ChannelFactory;
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::messaging_mocks::MockTelegramServer;
use cp_sim::{SimAwsSuite, SimClock, SimHarness};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d32_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d32_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d32_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d32_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d32_system_pw";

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
            let db_name = format!("cp_d32_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d32-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D32",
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

#[cp_http::common::async_trait]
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
            .ok_or_else(|| {
                CoreError::new(ErrorCode::ValidationError, "missing telegram api_base_url")
            })?
            .to_string();
        let chat_id = config_json
            .get("chat_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "missing telegram chat_id"))?
            .to_string();
        let bot_token = secrets_json
            .get("bot_token")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CoreError::new(ErrorCode::ValidationError, "missing telegram bot_token")
            })?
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

#[cp_http::common::async_trait]
impl NotificationChannel for SimTelegramChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Telegram
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let url = format!("{}/bot{}/sendMessage", self.base_url, self.bot_token);
        let resp = self
            .client
            .post(&url)
            .json(&json!({
                "chat_id": self.chat_id,
                "text": format!("[{}] {}\n{}", message.category, message.title, message.summary),
            }))
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, format!("tg send: {e}")))?;
        let val: Value = resp
            .json()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, format!("tg parse: {e}")))?;
        let msg_id = val
            .pointer("/result/message_id")
            .and_then(Value::as_i64)
            .map(|n| format!("tg-{n}"))
            .unwrap_or_else(|| format!("tg-{}", message.event_id));
        Ok(NotificationReceipt {
            accepted: val.get("ok").and_then(Value::as_bool).unwrap_or(false),
            receipt_id: msg_id,
            received_at: self.clock.now_utc(),
            message: Some("telegram delivered".to_string()),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: "tg-test-ok".to_string(),
            received_at: self.clock.now_utc(),
            message: None,
        })
    }
}

struct SimDnsAdapter(Arc<SimHarness>);

#[cp_http::common::async_trait]
impl DnsProvider for SimDnsAdapter {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::CustomWebhook
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        self.0.list_zones().await
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[cp_core::DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        self.0.query_records(zone, fqdn, record_types).await
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        self.0.upsert_record_members(req).await
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        self.0.withdraw_record_members(req).await
    }

    async fn health_check(&self) -> CoreResult<()> {
        self.0.health_check().await
    }
}

pub struct D32Env {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub _tmp_dir: TempDir,
    pub sim_clock: SimClock,
    pub sim_aws: Arc<SimAwsSuite>,
    pub sim_dns: Arc<SimHarness>,
    pub tg_server: MockTelegramServer,
    pub runtime: Arc<AppRuntime>,
    pub router: Router,
    pub shutdown: CancellationToken,
    pub admin_id: Uuid,
    pub admin_token: String,
    pub admin_session_cookie: String,
    pub admin_csrf: String,
    pub member_a_id: Uuid,
    pub member_a_token: String,
    pub member_a_session_cookie: String,
    pub member_a_csrf: String,
    #[allow(dead_code)]
    pub readonly_id: Uuid,
    #[allow(dead_code)]
    pub readonly_token: String,
    pub account_id: AccountId,
    #[allow(dead_code)]
    pub credential_id: Uuid,
    pub aws_account_id: String,
    pub tg_channel_id: Uuid,
    #[allow(dead_code)]
    pub dns_provider_id: Uuid,
    pub dns_zone_id: Uuid,
}

impl D32Env {
    pub async fn setup(initial_time: DateTime<Utc>) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools = DbPools::connect(&pg.pools_config()?).await?;

        let sim_clock = SimClock::new(initial_time);
        let clock: Arc<dyn Clock> = Arc::new(sim_clock.clone());
        let sim_aws = Arc::new(SimAwsSuite::with_clock(sim_clock.clone()));
        let sim_dns = Arc::new(SimHarness::new(initial_time));
        let tg_server = MockTelegramServer::start().await;

        let tmp_dir = TempDir::new()?;
        let secrets_dir = tmp_dir.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir)?;
        let backup_dir = tmp_dir.path().join("backups");
        std::fs::create_dir_all(&backup_dir)?;

        let master_key = MasterKey::from_raw_bytes([0x44u8; 32])?;
        let ring = MasterKeyRing::from_keys(1, vec![(1, master_key)])?;
        let cipher: Arc<dyn SecretCipher> = Arc::new(AesGcmSecretCipher::new(ring)?);

        let mut cfg = RuntimeConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            database_url: Some(pg.admin_url.clone()),
            bootstrapped: true,
            dns_enabled: true,
            notifications_enabled: true,
            secrets_dir,
            backup_dir,
            ..RuntimeConfig::default()
        };
        cfg.public_base_url = Some("http://127.0.0.1".to_string());

        let providers = RuntimeProviders {
            sts_factory: Some(Arc::new(FixedStsClientFactory::new(
                Arc::clone(&sim_aws) as _
            ))),
            probe_provider: None,
            lightsail_client: Some(Arc::clone(&sim_aws) as _),
            service_quotas_client: Some(Arc::clone(&sim_aws) as _),
            companion_source: None,
            clock: Some(Arc::clone(&clock)),
            cipher: Some(Arc::clone(&cipher)),
            backup_key_ring: None,
            target_restore_database_url: None,
        };

        let shutdown = CancellationToken::new();
        let runtime =
            AppRuntime::connect_with_db_pools(cfg, &pools, providers, shutdown.clone()).await?;

        let svc = runtime
            .services
            .as_ref()
            .expect("RuntimeServices must be initialized");

        // Register SimTelegramFactory on D16 ChannelRegistry
        svc.d16_deps
            .registry
            .register_factory(Arc::new(SimTelegramFactory {
                client: cp_providers::egress::reqwest::Client::new(),
                clock: Arc::clone(&clock),
            }));

        // Seed users, API tokens, and session (with recent reauth)
        let admin_id = Uuid::new_v4();
        let member_a_id = Uuid::new_v4();
        let readonly_id = Uuid::new_v4();

        for (uid, uname, role) in [
            (admin_id, "admin_d32", "super_admin"),
            (member_a_id, "member_a_d32", "member"),
            (readonly_id, "readonly_d32", "readonly"),
        ] {
            let mfa_req = role == "super_admin";
            sqlx::query(
                "INSERT INTO users (id, username, email, role, status, password_hash, token_version, iana_timezone, mfa_required, mfa_enrolled)
                 VALUES ($1, $2, $3, $4, 'active', '$argon2id$v=19$m=19456,t=2,p=1$dummy$hash', 1, 'UTC', $5, $5)",
            )
            .bind(uid)
            .bind(uname)
            .bind(format!("{uname}@d32.test"))
            .bind(role)
            .bind(mfa_req)
            .execute(&admin_pool)
            .await?;

            sqlx::query(
                "INSERT INTO user_quotas (
                    tenant_user_id, max_instances, max_daily_creates, max_daily_ip_rotations,
                    max_ddns_bindings, monthly_cost_limit, max_bundle_price, can_destroy, can_auto_destroy
                 ) VALUES ($1, 10, 20, 10, 10, 1000.0, 100.0, true, true)",
            )
            .bind(uid)
            .execute(&admin_pool)
            .await?;

            sqlx::query(
                "INSERT INTO user_quota_counters (tenant_user_id, active_instances_count, daily_create_utc_date, daily_creates_used)
                 VALUES ($1, 0, $2, 0)",
            )
            .bind(uid)
            .bind(initial_time.date_naive())
            .execute(&admin_pool)
            .await?;
        }

        let admin_token = format!("cp_pat_admin_{}", Uuid::new_v4().simple());
        let member_a_token = format!("cp_pat_member_a_{}", Uuid::new_v4().simple());
        let readonly_token = format!("cp_pat_ro_{}", Uuid::new_v4().simple());

        for (uid, raw_tok, name, scopes) in [
            (admin_id, &admin_token, "admin-pat", vec!["*"]),
            (
                member_a_id,
                &member_a_token,
                "member-pat",
                vec![
                    "instances:read",
                    "instances:write",
                    "instances:destroy",
                    "templates:read",
                    "templates:write",
                    "ssh_keys:read",
                    "ssh_keys:write",
                    "network:read",
                    "network:write",
                    "snapshots:read",
                    "snapshots:write",
                    "schedules:read",
                    "schedules:write",
                    "dns:read",
                    "dns:write",
                    "notifications:read",
                    "notifications:write",
                    "traffic:read",
                    "traffic:write",
                    "ip_rotation:read",
                    "ip_rotation:write",
                    "cost:read",
                ],
            ),
            (
                readonly_id,
                &readonly_token,
                "ro-pat",
                vec!["instances:read", "read"],
            ),
        ] {
            let hash = sha256_token_bytes(raw_tok.as_bytes());
            let prefix = raw_tok.chars().take(12).collect::<String>();
            sqlx::query(
                "INSERT INTO api_tokens (user_id, name, token_prefix, token_hash, scopes, user_token_version, expires_at)
                 VALUES ($1, $2, $3, $4, $5, 1, $6)",
            )
            .bind(uid)
            .bind(name)
            .bind(prefix)
            .bind(&hash)
            .bind(&scopes)
            .bind(Utc::now() + ChronoDuration::days(30))
            .execute(&admin_pool)
            .await?;
        }

        // Seed authenticated sessions with recent reauth for member_a and admin (aligned to SimClock)
        let hmac_key = sha256_token_bytes(b"cloudpilot-injected-csrf-hmac-v1");
        let sess_now = sim_clock.now_utc();

        let member_a_session_raw = format!("sess_d32_m_{}", Uuid::new_v4().simple());
        let sess_hash = sha256_token_bytes(member_a_session_raw.as_bytes());
        let session_id = Uuid::new_v4();
        let derived_csrf = cp_domain::identity::crypto::derive_csrf_token(
            &hmac_key,
            cp_core::SessionId(session_id),
            &sess_hash,
        )?;
        let csrf_hash = sha256_token_bytes(derived_csrf.as_bytes());
        sqlx::query(
            "INSERT INTO user_sessions (
                id, user_id, session_token_hash, csrf_secret_hash, token_version,
                device_label, user_agent, last_reauth_at, last_seen_at, expires_at
             ) VALUES ($1, $2, $3, $4, 1, 'd32-test', 'd32-agent', $5, $5, $6)",
        )
        .bind(session_id)
        .bind(member_a_id)
        .bind(&sess_hash)
        .bind(&csrf_hash)
        .bind(sess_now)
        .bind(sess_now + ChronoDuration::hours(24))
        .execute(&admin_pool)
        .await?;
        let (_, member_a_csrf) = svc
            .c01_state
            .service
            .authenticate_session_token(
                &member_a_session_raw,
                &cp_domain::identity::RequestMeta {
                    request_id: Some("d32-init".to_string()),
                    source_ip: None,
                    user_agent: "d32-agent".to_string(),
                },
            )
            .await?;

        let admin_session_raw = format!("sess_d32_a_{}", Uuid::new_v4().simple());
        let admin_sess_hash = sha256_token_bytes(admin_session_raw.as_bytes());
        let admin_session_id = Uuid::new_v4();
        let admin_derived_csrf = cp_domain::identity::crypto::derive_csrf_token(
            &hmac_key,
            cp_core::SessionId(admin_session_id),
            &admin_sess_hash,
        )?;
        let admin_csrf_hash = sha256_token_bytes(admin_derived_csrf.as_bytes());
        sqlx::query(
            "INSERT INTO user_sessions (
                id, user_id, session_token_hash, csrf_secret_hash, token_version,
                device_label, user_agent, last_reauth_at, last_seen_at, expires_at
             ) VALUES ($1, $2, $3, $4, 1, 'd32-admin-test', 'd32-agent', $5, $5, $6)",
        )
        .bind(admin_session_id)
        .bind(admin_id)
        .bind(&admin_sess_hash)
        .bind(&admin_csrf_hash)
        .bind(sess_now)
        .bind(sess_now + ChronoDuration::hours(24))
        .execute(&admin_pool)
        .await?;
        let (_, admin_csrf) = svc
            .c01_state
            .service
            .authenticate_session_token(
                &admin_session_raw,
                &cp_domain::identity::RequestMeta {
                    request_id: Some("d32-init-admin".to_string()),
                    source_ip: None,
                    user_agent: "d32-agent".to_string(),
                },
            )
            .await?;

        // Seed cloud account, credential, grant, catalog
        let account_id = AccountId::new_v4();
        let aws_account_id = "123456789012".to_string();
        sqlx::query(
            "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, sync_interval_seconds, created_by_user_id)
             VALUES ($1, $2, 'd32-aws', true, 1800, $3)",
        )
        .bind(account_id.0)
        .bind(&aws_account_id)
        .bind(admin_id)
        .execute(&admin_pool)
        .await?;

        let credential_id = Uuid::new_v4();
        let cred_payload = CloudCredentialSecretPayload::AccessKey {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
        };
        let enc = encrypt_credential_payload(&*cipher, CredentialId(credential_id), &cred_payload)?;
        sqlx::query(
            "INSERT INTO cloud_credential_bindings (
                id, cloud_account_id, auth_mode, label,
                access_key_id_masked, encrypted_secret_payload, key_version, nonce, status,
                credential_version, created_by_user_id
             ) VALUES ($1, $2, 'access_key', 'd32-key', 'AKIA...MPLE', $3, $4, $5, 'active', 1, $6)",
        )
        .bind(credential_id)
        .bind(account_id.0)
        .bind(&enc.ciphertext)
        .bind(enc.key_version)
        .bind(&enc.nonce)
        .bind(admin_id)
        .execute(&admin_pool)
        .await?;

        sqlx::query(
            "INSERT INTO user_account_grants (
                tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id
             ) VALUES (
                $1, $2,
                ARRAY['create','start','stop','reboot','destroy','rotate_ip','snapshot','firewall','static_ip','dns'],
                'active', $3
             )",
        )
        .bind(member_a_id)
        .bind(account_id.0)
        .bind(admin_id)
        .execute(&admin_pool)
        .await?;

        // Seed equivalence group & catalog bundles/blueprints in DB and SimAwsSuite
        sqlx::query(
            "INSERT INTO bundle_equivalence_groups (group_key, description, vcpu_count, ram_mb, disk_gb, base_transfer_bytes)
             VALUES ('nano_3_0', 'Nano 3.0', 2, 512, 20, 1000000000000)
             ON CONFLICT (group_key) DO NOTHING",
        )
        .execute(&admin_pool)
        .await?;

        sqlx::query(
            "INSERT INTO lightsail_catalog_bundles (
                region, bundle_id, equivalence_group_key, name, cpu_count, ram_size_gb,
                disk_size_gb, monthly_transfer_bytes, price_amount, currency, supported_platforms, is_active
             ) VALUES ('us-east-1', 'nano_3_0', 'nano_3_0', 'Nano', 2, 0.5, 20, 1000000000000, 5.00, 'USD', ARRAY['linux'], true)
             ON CONFLICT (region, bundle_id) DO NOTHING",
        )
        .execute(&admin_pool)
        .await?;

        sqlx::query(
            "INSERT INTO lightsail_catalog_blueprints (region, blueprint_id, name, platform, blueprint_type, min_power, is_active)
             VALUES ('us-east-1', 'ubuntu_24_04', 'Ubuntu 24.04 LTS', 'linux', 'os', 0, true)
             ON CONFLICT (region, blueprint_id) DO NOTHING",
        )
        .execute(&admin_pool)
        .await?;

        sim_aws.seed_bundle(
            "us-east-1",
            LightsailBundleInfo {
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
            },
        );
        sim_aws.seed_blueprint(
            "us-east-1",
            LightsailBlueprintInfo {
                blueprint_id: "ubuntu_24_04".to_string(),
                name: "Ubuntu 24.04 LTS".to_string(),
                platform: cp_core::InstancePlatform::Linux,
                blueprint_type: "os".to_string(),
                min_power: 0,
                is_active: true,
            },
        );

        // Seed Telegram critical notification channel for member_a
        let tg_channel_id = Uuid::new_v4();
        let tg_cfg = json!({
            "api_base_url": tg_server.base_url(),
            "chat_id": "-100123456789"
        });
        let tg_sec = json!({ "bot_token": "123456:SIM_BOT_TOKEN" });
        let tg_aad = build_channel_aad(NotificationChannelId(tg_channel_id), 1);
        let tg_enc = cipher.encrypt(&tg_aad, tg_sec.to_string().as_bytes())?;
        sqlx::query(
            "INSERT INTO notification_channels (
                id, tenant_user_id, scope, channel_type, name, config_json,
                encrypted_secrets, key_version, nonce, is_enabled, allow_urgent_override
             ) VALUES ($1, $2, 'user', 'telegram', 'emergency-tg', $3, $4, $5, $6, true, true)",
        )
        .bind(tg_channel_id)
        .bind(member_a_id)
        .bind(&tg_cfg)
        .bind(&tg_enc.ciphertext)
        .bind(tg_enc.key_version)
        .bind(&tg_enc.nonce)
        .execute(&admin_pool)
        .await?;

        sqlx::query(
            "INSERT INTO notification_subscriptions (channel_id, tenant_user_id, event_type, min_severity, is_enabled)
             VALUES ($1, $2, 'traffic.breaker_auto_destroy', 'critical', true)",
        )
        .bind(tg_channel_id)
        .bind(member_a_id)
        .execute(&admin_pool)
        .await?;

        // Seed D10 DNS provider + zone + grant and register SimDnsAdapter
        let dns_provider_id = Uuid::new_v4();
        let dns_sec = cipher.encrypt(b"dns_provider:credentials:v1", b"{}")?;
        sqlx::query(
            "INSERT INTO dns_providers (
                id, is_admin_managed, provider_type, name, config_json, encrypted_secrets, key_version, nonce, status
             ) VALUES ($1, true, 'custom_webhook', 'sim-dns', '{}'::jsonb, $2, $3, $4, 'active')",
        )
        .bind(dns_provider_id)
        .bind(&dns_sec.ciphertext)
        .bind(dns_sec.key_version)
        .bind(&dns_sec.nonce)
        .execute(&admin_pool)
        .await?;

        svc.d10_deps.registry.register(
            cp_core::DnsProviderId(dns_provider_id),
            Arc::new(SimDnsAdapter(Arc::clone(&sim_dns))),
        );

        let dns_zone_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO dns_zone_grants (
                id, dns_provider_id, tenant_user_id, zone_name, allowed_subdomain_suffixes, allowed_operations, status, granted_by_user_id
             ) VALUES ($1, $2, $3, 'example.test', ARRAY[]::text[], ARRAY['create','update','delete'], 'active', $4)",
        )
        .bind(dns_zone_id)
        .bind(dns_provider_id)
        .bind(member_a_id)
        .bind(admin_id)
        .execute(&admin_pool)
        .await?;

        let router = build_runtime_router(Arc::clone(&runtime));

        Ok(Self {
            pg,
            admin_pool,
            pools,
            _tmp_dir: tmp_dir,
            sim_clock,
            sim_aws,
            sim_dns,
            tg_server,
            runtime,
            router,
            shutdown,
            admin_id,
            admin_token,
            admin_session_cookie: admin_session_raw,
            admin_csrf,
            member_a_id,
            member_a_token,
            member_a_session_cookie: member_a_session_raw,
            member_a_csrf,
            readonly_id,
            readonly_token,
            account_id,
            credential_id,
            aws_account_id,
            tg_channel_id,
            dns_provider_id,
            dns_zone_id,
        })
    }

    pub async fn insert_confirmation_token(
        &self,
        user_id: Uuid,
        action_type: &str,
        resources: &[cp_core::ResourceGenerationRef],
        params: &Value,
    ) -> anyhow::Result<String> {
        let raw_tok = format!("conf_d32_{}", Uuid::new_v4().simple());
        let tok_hash = sha256_token_bytes(raw_tok.as_bytes());
        let scope_str = compute_target_scope_digest(resources)?;
        let scope_bytes = digest_str_to_bytes(&scope_str)?;
        let params_str = canonical_params_digest_str(params)?;
        let params_bytes = digest_str_to_bytes(&params_str)?;
        let expires_at = Utc::now() + ChronoDuration::hours(24);
        sqlx::query(
            "INSERT INTO reauth_confirmations (
                user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at
             ) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(user_id)
        .bind(&tok_hash)
        .bind(action_type)
        .bind(&scope_bytes)
        .bind(&params_bytes)
        .bind(expires_at)
        .execute(&self.admin_pool)
        .await?;
        Ok(raw_tok)
    }

    pub async fn seed_direct_instance(
        &self,
        owner_user_id: Uuid,
        cloud_name: &str,
        ip_v4: &str,
        destroy_protected: bool,
        auto_destroy_authorized: bool,
    ) -> anyhow::Result<InstanceId> {
        let id = InstanceId::new_v4();
        let now = self.sim_clock.now_utc();
        let arn = format!(
            "arn:aws:lightsail:us-east-1:{}:Instance/{}",
            self.aws_account_id, cloud_name
        );
        self.sim_aws.seed_instance(
            &self.aws_account_id,
            LightsailInstanceInfo {
                name: cloud_name.to_string(),
                arn: arn.clone(),
                created_at: now,
                region: "us-east-1".to_string(),
                availability_zone: "us-east-1a".to_string(),
                blueprint_id: "ubuntu_24_04".to_string(),
                bundle_id: "nano_3_0".to_string(),
                state: cp_core::InstancePowerState::Running,
                ip_address_type: IpAddressType::Dualstack,
                public_ipv4: Some(ip_v4.parse()?),
                private_ipv4: Some("172.26.0.10".parse()?),
                ipv6_addresses: vec!["2001:db8::10".parse()?],
                is_static_ip: false,
                monthly_transfer_gb: Some(1000),
                tags: BTreeMap::from([
                    ("ManagedBy".to_string(), "CloudPilot".to_string()),
                    ("ResourceID".to_string(), id.0.to_string()),
                    ("OwnerID".to_string(), owner_user_id.to_string()),
                ]),
            },
        );

        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, cloud_created_at,
                platform, blueprint_id, bundle_id, equivalence_group_key,
                power_state, lifecycle_state, ownership_status, ip_address_type,
                public_ipv4, private_ipv4, ipv6_addresses,
                destroy_protected, auto_destroy_authorized, tags
             ) VALUES (
                $1, $2, $3, $4, 'us-east-1', 'us-east-1a',
                $5, $5, $6, 1, $7,
                'linux', 'ubuntu_24_04', 'nano_3_0', 'nano_3_0',
                'running', 'active', 'assigned', 'dualstack',
                $8::inet, '172.26.0.10'::inet, ARRAY['2001:db8::10'::inet],
                $9, $10, $11
             )",
        )
        .bind(id.0)
        .bind(self.account_id.0)
        .bind(owner_user_id)
        .bind(&self.aws_account_id)
        .bind(cloud_name)
        .bind(&arn)
        .bind(now)
        .bind(ip_v4)
        .bind(destroy_protected)
        .bind(auto_destroy_authorized)
        .bind(json!({
            "ManagedBy": "CloudPilot",
            "ResourceID": id.0.to_string(),
            "OwnerID": owner_user_id.to_string(),
        }))
        .execute(&self.admin_pool)
        .await?;

        Ok(id)
    }

    pub async fn send_bearer(
        &self,
        method: Method,
        path: &str,
        token: &str,
        idem_key: Option<&str>,
        confirm_token: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("Authorization", format!("Bearer {token}"));
        if let Some(k) = idem_key {
            builder = builder.header(IDEMPOTENCY_KEY_HEADER.as_str(), k);
        }
        if let Some(ct) = confirm_token {
            builder = builder.header(X_CONFIRMATION_TOKEN_HEADER.as_str(), ct);
        }
        let req = if let Some(b) = body {
            builder
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&b)?))?
        } else {
            builder.body(Body::empty())?
        };

        let resp = self.router.clone().oneshot(req).await?;
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await?;
        let val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }))
        };
        Ok((status, val))
    }

    pub async fn send_session(
        &self,
        method: Method,
        path: &str,
        idem_key: Option<&str>,
        confirm_token: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        self.send_session_with(
            &self.member_a_session_cookie,
            &self.member_a_csrf,
            method,
            path,
            idem_key,
            confirm_token,
            body,
        )
        .await
    }

    pub async fn send_admin_session(
        &self,
        method: Method,
        path: &str,
        idem_key: Option<&str>,
        confirm_token: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        self.send_session_with(
            &self.admin_session_cookie,
            &self.admin_csrf,
            method,
            path,
            idem_key,
            confirm_token,
            body,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_session_with(
        &self,
        session_cookie: &str,
        csrf: &str,
        method: Method,
        path: &str,
        idem_key: Option<&str>,
        confirm_token: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("Cookie", format!("{SESSION_COOKIE_NAME}={session_cookie}"))
            .header("Origin", "http://127.0.0.1")
            .header(X_CSRF_TOKEN_HEADER.as_str(), csrf);
        if let Some(k) = idem_key {
            builder = builder.header(IDEMPOTENCY_KEY_HEADER.as_str(), k);
        }
        if let Some(ct) = confirm_token {
            builder = builder.header(X_CONFIRMATION_TOKEN_HEADER.as_str(), ct);
        }
        let req = if let Some(b) = body {
            builder
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&b)?))?
        } else {
            builder.body(Body::empty())?
        };

        let resp = self.router.clone().oneshot(req).await?;
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await?;
        let val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }))
        };
        Ok((status, val))
    }

    pub async fn cleanup(self) {
        self.shutdown.cancel();
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }
}

pub fn _keep_imports(
    _p: AuthPrincipal,
    _i: AuthIdentityType,
    _r: Role,
    _u: UserStatus,
    _s: Option<&str>,
    _l: &dyn LightsailClient,
) {
    let _ = SESSION_COOKIE_NAME;
    let _ = X_CSRF_TOKEN_HEADER.as_str();
}

//! Black-box acceptance test harness for Stage E02 (`AppRuntime` + `cp-http` + PG17 + `SimAwsSuite` + `SimClock`).

#![allow(dead_code)]

use chrono::{DateTime, Utc};
use cloudpilot::runtime::{
    build_runtime_router, AppRuntime, CancellationToken, RuntimeConfig, RuntimeExtendedProviders,
    RuntimeProviders, RuntimeServices,
};
use cp_core::{
    AccountId, AuthPrincipal, AwsAccountId, Clock, CloudCallContext, CoreResult, CredentialId,
    DnsProviderKind, InstanceId, InstancePlatform, InstancePowerState, IpAddressType,
    LightsailBlueprintInfo, LightsailBundleInfo, LightsailInstanceInfo, LightsailOperationInfo,
    RequestId, ResourceGenerationRef, ResourceKind, Role, SecretCipher, UserId,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::c01::C01Repo;
use cp_db::repos::c02::C02Repo;
use cp_db::repos::d05::D05Repo;
use cp_domain::access::{AccessRequestMeta, CreateApiTokenInput};
use cp_domain::compute::network::{ComputeNetworkService, DiskMutationClient};
use cp_domain::identity::service::BootstrapCliHelper;
use cp_domain::identity::types::{BootstrapRequestDto, CreateUserRequestDto, RequestMeta};
use cp_http::common::async_trait;
use cp_http::common::serve_listener;
use cp_jobs::jobs::JobWorker;
use cp_providers::dns::core::DnsProviderFactory;
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::dns_mocks::{CloudflareZone, MockCloudflareServer};
use cp_sim::reqwest::{Client, Method, Response};
use cp_sim::{SimAwsSuite, SimClock};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e02_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e02_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e02_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e02_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e02_system_pw";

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
            let db_name = format!("cp_e02_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-e02-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E02",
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
        let port_stdout = String::from_utf8_lossy(&port_out.stdout);
        let host_port = port_stdout
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or_else(|| anyhow::anyhow!("empty docker port output"))?
            .to_string();

        let admin_url = format!("postgres://postgres:{TEST_ADMIN_PW}@{host_port}/{db_name}");

        let start = Instant::now();
        loop {
            if let Ok(pool) = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&admin_url)
                .await
            {
                let version_res: Result<i32, _> =
                    sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                        .fetch_one(&pool)
                        .await;
                pool.close().await;
                if let Ok(version_num) = version_res {
                    assert!(
                        version_num >= 170_000,
                        "expected PostgreSQL >= 17, got server_version_num={version_num}"
                    );
                    break;
                }
            }
            if start.elapsed() > Duration::from_secs(30) {
                anyhow::bail!("timed out waiting for postgres:17-alpine ({host_port})");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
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

struct SimDiskClient {
    clock: SimClock,
}

#[async_trait]
impl DiskMutationClient for SimDiskClient {
    async fn create_disk(
        &self,
        _ctx: &CloudCallContext,
        disk_name: &str,
        _availability_zone: &str,
        _size_gb: i32,
        _tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        Ok(vec![LightsailOperationInfo {
            id: format!("op-disk-create-{}", Uuid::new_v4().simple()),
            operation_type: "CreateDisk".to_string(),
            status: "Succeeded".to_string(),
            resource_name: disk_name.to_string(),
            created_at: self.clock.now_utc(),
            error_code: None,
            error_details: None,
        }])
    }

    async fn attach_disk(
        &self,
        _ctx: &CloudCallContext,
        disk_name: &str,
        _instance_name: &str,
        _disk_path: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        Ok(vec![LightsailOperationInfo {
            id: format!("op-disk-attach-{}", Uuid::new_v4().simple()),
            operation_type: "AttachDisk".to_string(),
            status: "Succeeded".to_string(),
            resource_name: disk_name.to_string(),
            created_at: self.clock.now_utc(),
            error_code: None,
            error_details: None,
        }])
    }

    async fn detach_disk(
        &self,
        _ctx: &CloudCallContext,
        disk_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        Ok(vec![LightsailOperationInfo {
            id: format!("op-disk-detach-{}", Uuid::new_v4().simple()),
            operation_type: "DetachDisk".to_string(),
            status: "Succeeded".to_string(),
            resource_name: disk_name.to_string(),
            created_at: self.clock.now_utc(),
            error_code: None,
            error_details: None,
        }])
    }

    async fn delete_disk(
        &self,
        _ctx: &CloudCallContext,
        disk_name: &str,
        _force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        Ok(vec![LightsailOperationInfo {
            id: format!("op-disk-delete-{}", Uuid::new_v4().simple()),
            operation_type: "DeleteDisk".to_string(),
            status: "Succeeded".to_string(),
            resource_name: disk_name.to_string(),
            created_at: self.clock.now_utc(),
            error_code: None,
            error_details: None,
        }])
    }
}

pub fn make_test_cipher() -> CoreResult<Arc<dyn SecretCipher>> {
    let key = MasterKey::from_raw_bytes([0x42; 32])?;
    let ring = MasterKeyRing::from_keys(1, [(1, key)])?;
    Ok(Arc::new(AesGcmSecretCipher::new(ring)?))
}

pub struct HttpReply {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl HttpReply {
    pub fn json(&self) -> anyhow::Result<Value> {
        Ok(serde_json::from_str(&self.body)?)
    }
}

pub struct E02Env {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: SimClock,
    pub aws: Arc<SimAwsSuite>,
    pub runtime: Arc<AppRuntime>,
    pub addr: SocketAddr,
    pub base_url: String,
    pub http: Client,
    pub shutdown: CancellationToken,
    pub server_handle: tokio::task::JoinHandle<()>,
    pub _temp_dir: TempDir,

    pub admin_id: UserId,
    pub admin_token: String,
    pub admin_cookie: String,
    pub user_a_id: UserId,
    pub user_a_token: String,
    pub user_a_cookie: String,
    pub user_a_password: String,
    pub user_b_id: UserId,
    pub user_b_token: String,
    pub user_b_cookie: String,
    pub user_b_password: String,
    pub readonly_id: UserId,
    pub readonly_token: String,
    pub csrf_tokens: Mutex<HashMap<String, String>>,

    pub account_id: AccountId,
    pub ungranted_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub credential_id: Uuid,
    pub ssh_key_a_id: Uuid,
    pub ssh_key_b_id: Uuid,
    pub firewall_tpl_id: Uuid,
}

impl E02Env {
    pub async fn start() -> anyhow::Result<Self> {
        Self::start_with_clock(Utc::now()).await
    }

    pub async fn start_with_clock(initial_time: DateTime<Utc>) -> anyhow::Result<Self> {
        Self::start_custom(initial_time, HashMap::new()).await
    }

    pub async fn start_custom(
        initial_time: DateTime<Utc>,
        dns_factories: HashMap<DnsProviderKind, Arc<dyn DnsProviderFactory>>,
    ) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools_cfg = pg.pools_config()?;
        let pools = DbPools::connect_and_verify(&pools_cfg).await?;

        let clock = SimClock::new(initial_time);
        let aws = Arc::new(SimAwsSuite::with_clock(clock.clone()));
        let aws_acc = "123456789012";
        seed_sim_aws_catalog(&aws);

        let temp_dir = tempfile::tempdir()?;
        let secrets_dir = temp_dir.path().join("secrets");
        let backup_dir = temp_dir.path().join("backups");
        std::fs::create_dir_all(&secrets_dir)?;
        std::fs::create_dir_all(&backup_dir)?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");

        let cfg = RuntimeConfig {
            listen_addr: addr,
            database_url: Some(pools_cfg.app.database_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            scanner_database_url: Some(pools_cfg.scanner.database_url.clone()),
            secrets_dir,
            backup_dir,
            bootstrapped: false,
            dns_enabled: true,
            notifications_enabled: true,
            cookie_secure: Some(false),
            public_base_url: Some(base_url.clone()),
            ..RuntimeConfig::default()
        };

        let cipher = make_test_cipher()?;
        let shutdown = CancellationToken::new();
        let ext_providers = RuntimeExtendedProviders {
            base: RuntimeProviders {
                lightsail_client: Some(aws.clone()),
                clock: Some(Arc::new(clock.clone())),
                cipher: Some(cipher),
                ..RuntimeProviders::default()
            },
            route53_client: Some(aws.clone()),
            dns_factories,
            allow_test_loopback_http: true,
            ..RuntimeExtendedProviders::default()
        };

        let runtime = AppRuntime::connect_with_db_pools_extended(
            cfg,
            &pools,
            ext_providers,
            shutdown.clone(),
        )
        .await?;

        let router = build_runtime_router(Arc::clone(&runtime));
        let server_handle = tokio::spawn(async move {
            let _ = serve_listener(listener, router).await;
        });
        tokio::task::yield_now().await;

        let http = Client::builder().no_proxy().build()?;

        // Bootstrap super_admin via real C01 bootstrap flow.
        let c01_repo = C01Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let boot = BootstrapCliHelper::issue_bootstrap_token(&c01_repo, &clock, Some(600)).await?;
        let admin_pw = "AdminPass!123456";
        let services = runtime.services.as_ref().expect("runtime services").clone();
        let boot_outcome = services
            .c01_state
            .service
            .bootstrap_first_admin_with_session(
                &BootstrapRequestDto {
                    bootstrap_token: boot.bootstrap_token.to_string(),
                    username: "admin_e02".to_string(),
                    email: "admin_e02@example.test".to_string(),
                    password: admin_pw.to_string(),
                    display_name: Some("Admin E02".to_string()),
                    timezone: Some("UTC".to_string()),
                },
                &RequestMeta::default(),
            )
            .await?;
        let admin_id = UserId(Uuid::parse_str(&boot_outcome.response.user.id)?);
        let admin_session = boot_outcome
            .issued_session
            .as_ref()
            .expect("bootstrap issued session");
        let admin_cookie = format!("cp_session={}", admin_session.session_token.as_str());
        let admin_csrf = admin_session.csrf_token.to_string();
        runtime.set_bootstrapped(true);

        // Satisfy admin MFA enrollment in DB so admin API token passes mfa_enforcement_middleware.
        {
            let mut tx = admin_pool.begin().await?;
            sqlx::query("SET LOCAL ROLE cp_migrator")
                .execute(&mut *tx)
                .await?;
            sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE users SET mfa_enrolled = true WHERE id = $1")
                .bind(admin_id.0)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }

        let admin_principal = AuthPrincipal {
            user_id: admin_id,
            external_id: Uuid::new_v4(),
            username: "admin_e02".to_string(),
            role: Role::SuperAdmin,
            status: cp_core::UserStatus::Active,
            token_version: 1,
            identity_type: cp_core::AuthIdentityType::Session,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: Some(clock.now_utc()),
        };

        let admin_tok = services
            .c11_state
            .service
            .create_api_token(
                &admin_principal,
                CreateApiTokenInput {
                    name: "e02-admin-token".to_string(),
                    scopes: vec!["*".to_string()],
                    expires_at: clock.now_utc() + chrono::Duration::days(1),
                    rate_limit_per_min: Some(6000),
                },
                &AccessRequestMeta::default(),
            )
            .await?;
        let admin_token = admin_tok.plaintext_secret.to_string();

        // Create user_a, user_b, readonly via real IdentityService & AccessService.
        let user_a_password = "UserAPass!123456".to_string();
        let user_b_password = "UserBPass!123456".to_string();
        let ro_password = "ReadOnlyPass!1234".to_string();

        let user_a = services
            .c01_state
            .service
            .create_user(
                &admin_principal,
                &CreateUserRequestDto {
                    username: "user_a_e02".to_string(),
                    email: "user_a_e02@example.test".to_string(),
                    password: user_a_password.clone(),
                    display_name: Some("User A".to_string()),
                    role: Role::Member,
                    expires_at: None,
                    timezone: Some("UTC".to_string()),
                },
                &RequestMeta::default(),
            )
            .await?;
        let user_b = services
            .c01_state
            .service
            .create_user(
                &admin_principal,
                &CreateUserRequestDto {
                    username: "user_b_e02".to_string(),
                    email: "user_b_e02@example.test".to_string(),
                    password: user_b_password.clone(),
                    display_name: Some("User B".to_string()),
                    role: Role::Member,
                    expires_at: None,
                    timezone: Some("UTC".to_string()),
                },
                &RequestMeta::default(),
            )
            .await?;
        let readonly = services
            .c01_state
            .service
            .create_user(
                &admin_principal,
                &CreateUserRequestDto {
                    username: "user_ro_e02".to_string(),
                    email: "user_ro_e02@example.test".to_string(),
                    password: ro_password.clone(),
                    display_name: Some("Readonly".to_string()),
                    role: Role::Readonly,
                    expires_at: None,
                    timezone: Some("UTC".to_string()),
                },
                &RequestMeta::default(),
            )
            .await?;

        let user_a_id = UserId(Uuid::parse_str(&user_a.id)?);
        let user_b_id = UserId(Uuid::parse_str(&user_b.id)?);
        let readonly_id = UserId(Uuid::parse_str(&readonly.id)?);

        // Seed shared AWS account, ungranted account, grants, quotas, SSH keys, firewall template, catalog.
        let account_id = AccountId::new_v4();
        let ungranted_account_id = AccountId::new_v4();
        let credential_id = Uuid::new_v4();
        let credential_u_id = Uuid::new_v4();
        let ssh_key_a_id = Uuid::new_v4();
        let ssh_key_b_id = Uuid::new_v4();
        let firewall_tpl_id = Uuid::new_v4();

        {
            let mut tx = admin_pool.begin().await?;
            sqlx::query("SET LOCAL ROLE cp_migrator")
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "SELECT set_config('app.current_user_id', $1, true),
                        set_config('app.current_role', 'super_admin', true)",
            )
            .bind(admin_id.0.to_string())
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, created_by_user_id)
                 VALUES ($1, $2, 'e02-primary-aws', true, $3),
                        ($4, '210987654321', 'e02-ungranted-aws', true, $3)",
            )
            .bind(account_id.0)
            .bind(aws_acc)
            .bind(admin_id.0)
            .bind(ungranted_account_id.0)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO cloud_credential_bindings (
                    id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
                 ) VALUES ($1, $2, 'access_key', 'e02-cred-1', 'TEST****1234', 1, 1, 'active', $3),
                          ($4, $5, 'access_key', 'e02-cred-2', 'TEST****5678', 1, 1, 'active', $3)",
            )
            .bind(credential_id)
            .bind(account_id.0)
            .bind(admin_id.0)
            .bind(credential_u_id)
            .bind(ungranted_account_id.0)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO cloud_region_sync_states (cloud_account_id, region, availability_zones, sync_status)
                 VALUES ($1, 'us-east-1', ARRAY['us-east-1a', 'us-east-1b'], 'succeeded'),
                        ($1, 'us-west-2', ARRAY['us-west-2a'], 'succeeded')",
            )
            .bind(account_id.0)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO cloud_service_quotas (cloud_account_id, region, quota_code, quota_name, limit_value, used_value, is_unknown)
                 VALUES ($1, 'us-east-1', 'L-D8F9C32A', 'Running Instances', 50, 0, false),
                        ($1, 'us-east-1', 'L-4259AF9B', 'Running vCPUs', 100, 0, false),
                        ($1, 'us-west-2', 'L-D8F9C32A', 'Running Instances', 50, 0, false)",
            )
            .bind(account_id.0)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO user_account_grants (
                    tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, allowed_bundles, allowed_blueprints, status, granted_by_user_id
                 ) VALUES
                    ($1, $2, ARRAY['create','start','stop','reboot','rotate_ip','firewall','static_ip','snapshot','dns','destroy','delete'],
                     ARRAY['us-east-1','us-west-2'], ARRAY['nano_3_0','micro_3_0','small_3_0'], ARRAY['ubuntu_24_04','windows_server_2022'], 'active', $5),
                    ($3, $2, ARRAY['create','start','stop','reboot','rotate_ip','firewall','static_ip','snapshot','dns','destroy','delete'],
                     ARRAY['us-east-1','us-west-2'], ARRAY['nano_3_0','micro_3_0','small_3_0'], ARRAY['ubuntu_24_04','windows_server_2022'], 'active', $5),
                    ($4, $2, ARRAY['start','stop'], NULL, NULL, NULL, 'active', $5),
                    ($5, $2, ARRAY['create','start','stop','reboot','rotate_ip','firewall','static_ip','snapshot','dns','destroy','delete'], NULL, NULL, NULL, 'active', $5)",
            )
            .bind(user_a_id.0)
            .bind(account_id.0)
            .bind(user_b_id.0)
            .bind(readonly_id.0)
            .bind(admin_id.0)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO user_quotas (
                    tenant_user_id, max_instances, max_daily_creates, monthly_cost_limit,
                    cost_currency, max_bundle_price, max_daily_ip_rotations, max_ddns_bindings,
                    can_destroy, can_auto_destroy, updated_by_user_id
                 ) VALUES
                    ($1, 10, 20, 200.000000, 'USD', 20.000000, 10, 10, true, true, $4),
                    ($2, 10, 20, 200.000000, 'USD', 20.000000, 10, 10, true, true, $4),
                    ($3, 10, 20, 200.000000, 'USD', 20.000000, 10, 10, true, true, $4)",
            )
            .bind(user_a_id.0)
            .bind(user_b_id.0)
            .bind(admin_id.0)
            .bind(admin_id.0)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO ssh_keys (id, tenant_user_id, cloud_account_id, region, key_name, cloud_key_name, fingerprint, public_key)
                 VALUES
                    ($1, $2, $3, 'us-east-1', 'user-a-key', 'cp-key-a-1', 'fp:aa:bb:cc', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA user_a'),
                    ($4, $5, $3, 'us-east-1', 'user-b-key', 'cp-key-b-1', 'fp:dd:ee:ff', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB user_b')",
            )
            .bind(ssh_key_a_id)
            .bind(user_a_id.0)
            .bind(account_id.0)
            .bind(ssh_key_b_id)
            .bind(user_b_id.0)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO firewall_templates (id, tenant_user_id, name, is_system_preset, rules_json, description)
                 VALUES ($1, $2, 'web-ssh', false, '[{\"protocol\":\"tcp\",\"from_port\":22,\"to_port\":22,\"cidrs\":[\"0.0.0.0/0\"],\"cidr_list_aliases\":[]},{\"protocol\":\"tcp\",\"from_port\":443,\"to_port\":443,\"cidrs\":[\"0.0.0.0/0\",\"::/0\"],\"cidr_list_aliases\":[]}]'::jsonb, 'SSH + HTTPS')",
            )
            .bind(firewall_tpl_id)
            .bind(user_a_id.0)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO lightsail_catalog_bundles (
                    region, bundle_id, name, cpu_count, ram_size_gb, disk_size_gb,
                    monthly_transfer_bytes, price_amount, currency, price_source, supported_platforms, is_active
                 ) VALUES
                    ('us-east-1', 'nano_3_0', 'Nano 3.0', 2, 0.500, 20, 1099511627776, 5.000000, 'USD', 'aws_catalog', ARRAY['linux'], true),
                    ('us-east-1', 'micro_3_0', 'Micro 3.0', 2, 1.000, 40, 2199023255552, 7.000000, 'USD', 'aws_catalog', ARRAY['linux','windows'], true),
                    ('us-east-1', 'small_3_0', 'Small 3.0', 2, 2.000, 60, 3298534883328, 12.000000, 'USD', 'aws_catalog', ARRAY['linux','windows'], true),
                    ('us-west-2', 'nano_3_0', 'Nano 3.0', 2, 0.500, 20, 1099511627776, 5.000000, 'USD', 'aws_catalog', ARRAY['linux'], true)",
            )
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO lightsail_catalog_blueprints (
                    region, blueprint_id, name, platform, blueprint_type, min_power, is_active
                 ) VALUES
                    ('us-east-1', 'ubuntu_24_04', 'Ubuntu 24.04 LTS', 'linux', 'os', 500, true),
                    ('us-east-1', 'windows_server_2022', 'Windows Server 2022', 'windows', 'os', 1000, true),
                    ('us-west-2', 'ubuntu_24_04', 'Ubuntu 24.04 LTS', 'linux', 'os', 500, true)",
            )
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;
        }

        let member_scopes: Vec<String> = vec![
            "read",
            "write",
            "instances:read",
            "instances:write",
            "instances:destroy",
            "snapshots:read",
            "snapshots:write",
            "network:write",
            "dns:read",
            "dns:write",
            "notifications:read",
            "notifications:write",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();
        let ro_scopes = vec!["read".to_string(), "instances:read".to_string()];

        let mut tokens = Vec::new();
        for (uid, uname, role, scopes) in [
            (user_a_id, "user_a_e02", Role::Member, member_scopes.clone()),
            (user_b_id, "user_b_e02", Role::Member, member_scopes),
            (readonly_id, "user_ro_e02", Role::Readonly, ro_scopes),
        ] {
            let p = AuthPrincipal {
                user_id: uid,
                external_id: Uuid::new_v4(),
                username: uname.to_string(),
                role,
                status: cp_core::UserStatus::Active,
                token_version: 1,
                identity_type: cp_core::AuthIdentityType::Session,
                session_id: None,
                api_token_id: None,
                scopes: scopes.clone(),
                iana_timezone: "UTC".to_string(),
                mfa_verified: true,
                last_reauth_at: Some(clock.now_utc()),
            };
            let t = services
                .c11_state
                .service
                .create_api_token(
                    &p,
                    CreateApiTokenInput {
                        name: format!("{uname}-tok"),
                        scopes,
                        expires_at: clock.now_utc() + chrono::Duration::days(1),
                        rate_limit_per_min: Some(6000),
                    },
                    &AccessRequestMeta::default(),
                )
                .await?;
            tokens.push(t.plaintext_secret.to_string());
        }
        let user_a_token = tokens.remove(0);
        let user_b_token = tokens.remove(0);
        let readonly_token = tokens.remove(0);

        let mut csrf_map = HashMap::new();
        csrf_map.insert(admin_cookie.clone(), admin_csrf);
        let mut env = Self {
            pg,
            admin_pool,
            pools,
            clock,
            aws,
            runtime,
            addr,
            base_url,
            http,
            shutdown,
            server_handle,
            _temp_dir: temp_dir,
            admin_id,
            admin_token,
            admin_cookie: admin_cookie.clone(),
            user_a_id,
            user_a_token,
            user_a_cookie: String::new(),
            user_a_password: user_a_password.clone(),
            user_b_id,
            user_b_token,
            user_b_cookie: String::new(),
            user_b_password: user_b_password.clone(),
            readonly_id,
            readonly_token,
            csrf_tokens: Mutex::new(csrf_map),
            account_id,
            ungranted_account_id,
            aws_account_id: AwsAccountId::parse(aws_acc).map_err(|e| anyhow::anyhow!("{e}"))?,
            credential_id,
            ssh_key_a_id,
            ssh_key_b_id,
            firewall_tpl_id,
        };
        env.reauth_session(&admin_cookie, admin_pw).await?;
        let (user_a_cookie, _) = env.login_session("user_a_e02", &user_a_password).await?;
        env.reauth_session(&user_a_cookie, &user_a_password).await?;
        let (user_b_cookie, _) = env.login_session("user_b_e02", &user_b_password).await?;
        env.reauth_session(&user_b_cookie, &user_b_password).await?;
        env.user_a_cookie = user_a_cookie;
        env.user_b_cookie = user_b_cookie;
        Ok(env)
    }

    pub async fn set_rls_super_admin_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> anyhow::Result<()> {
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(self.admin_id.0.to_string())
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    pub fn services(&self) -> Arc<RuntimeServices> {
        Arc::clone(
            self.runtime
                .services
                .as_ref()
                .expect("runtime services configured"),
        )
    }

    pub fn d05_with_disk(&self) -> ComputeNetworkService {
        let d05_repo = D05Repo::new(self.pools.app.clone());
        let c02_repo =
            C02Repo::new(self.pools.app.clone()).with_system_pool(self.pools.system.clone());
        ComputeNetworkService::new(
            d05_repo,
            c02_repo,
            self.aws.clone(),
            Arc::new(self.clock.clone()),
        )
        .with_disk_client(Arc::new(SimDiskClient {
            clock: self.clock.clone(),
        }))
    }

    pub fn principal_for(&self, user_id: UserId, username: &str, role: Role) -> AuthPrincipal {
        AuthPrincipal {
            user_id,
            external_id: Uuid::new_v4(),
            username: username.to_string(),
            role,
            status: cp_core::UserStatus::Active,
            token_version: 1,
            identity_type: cp_core::AuthIdentityType::ApiToken,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: Some(self.clock.now_utc()),
        }
    }

    pub fn user_a_principal(&self) -> AuthPrincipal {
        self.principal_for(self.user_a_id, "user_a_e02", Role::Member)
    }

    pub fn user_b_principal(&self) -> AuthPrincipal {
        self.principal_for(self.user_b_id, "user_b_e02", Role::Member)
    }

    pub fn admin_principal(&self) -> AuthPrincipal {
        self.principal_for(self.admin_id, "admin_e02", Role::SuperAdmin)
    }

    pub fn cloud_ctx(&self, region: &str) -> CloudCallContext {
        CloudCallContext {
            account_id: self.account_id,
            aws_account_id: self.aws_account_id.clone(),
            region: region.to_string(),
            credential_id: CredentialId(self.credential_id),
            credential_version: 1,
            request_id: RequestId::new(),
        }
    }

    pub async fn send_bearer(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> anyhow::Result<HttpReply> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .http
            .request(method, url)
            .header("Authorization", format!("Bearer {bearer}"));
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await?;
        read_reply(resp).await
    }

    pub async fn send_cookie(
        &self,
        method: Method,
        path: &str,
        cookie: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> anyhow::Result<HttpReply> {
        let url = format!("{}{}", self.base_url, path);
        let is_mut = !matches!(method, Method::GET | Method::HEAD);
        let mut req = self.http.request(method, url).header("Cookie", cookie);
        if is_mut {
            req = req.header("Origin", &self.base_url);
            if let Some(csrf) = self
                .csrf_tokens
                .lock()
                .expect("csrf mutex")
                .get(cookie)
                .cloned()
            {
                req = req.header("X-CSRF-Token", csrf);
            }
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await?;
        read_reply(resp).await
    }

    pub async fn login_session(
        &self,
        username: &str,
        password: &str,
    ) -> anyhow::Result<(String, Option<String>)> {
        let url = format!("{}/api/v1/auth/login", self.base_url);
        let resp = self
            .http
            .post(url)
            .json(&json!({
                "identifier": username,
                "password": password,
            }))
            .send()
            .await?;
        let status = resp.status().as_u16();
        let mut session_cookie = None;
        for v in resp.headers().get_all("set-cookie") {
            let s = v.to_str().unwrap_or_default();
            if let Some(kv) = s.split(';').next() {
                if kv.starts_with("cp_session=") {
                    session_cookie = Some(kv.to_string());
                }
            }
        }
        let text = resp.text().await?;
        anyhow::ensure!(status == 200, "login failed ({status}): {text}");
        let val: Value = serde_json::from_str(&text)?;
        let csrf = val
            .get("csrf_token")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let cookie = session_cookie.ok_or_else(|| anyhow::anyhow!("missing cp_session cookie"))?;
        if let Some(ref token) = csrf {
            self.csrf_tokens
                .lock()
                .expect("csrf mutex")
                .insert(cookie.clone(), token.clone());
        }
        Ok((cookie, csrf))
    }

    pub async fn reauth_session(&self, cookie: &str, password: &str) -> anyhow::Result<()> {
        let reply = self
            .send_cookie(
                Method::POST,
                "/api/v1/auth/reauth",
                cookie,
                &[],
                Some(&json!({ "method": "password", "password": password })),
            )
            .await?;
        anyhow::ensure!(
            reply.status == 200,
            "reauth failed ({}): {}",
            reply.status,
            reply.body
        );
        Ok(())
    }

    pub async fn issue_confirm(
        &self,
        cred: &str,
        action: &str,
        resources: Vec<ResourceGenerationRef>,
        params_digest: &str,
    ) -> anyhow::Result<String> {
        let body = json!({
            "action": action,
            "resources": resources,
            "params_digest": params_digest,
        });
        let cookie = if cred.starts_with("cp_session=") {
            Some(cred)
        } else if cred == self.admin_token {
            Some(self.admin_cookie.as_str())
        } else if cred == self.user_a_token {
            Some(self.user_a_cookie.as_str())
        } else if cred == self.user_b_token {
            Some(self.user_b_cookie.as_str())
        } else {
            None
        };
        let reply = match cookie {
            Some(c) => {
                self.send_cookie(
                    Method::POST,
                    "/api/v1/auth/confirmations",
                    c,
                    &[],
                    Some(&body),
                )
                .await?
            }
            None => {
                self.send_bearer(
                    Method::POST,
                    "/api/v1/auth/confirmations",
                    cred,
                    &[],
                    Some(&body),
                )
                .await?
            }
        };
        anyhow::ensure!(
            reply.status == 201,
            "issue_confirm failed ({}): {}",
            reply.status,
            reply.body
        );
        let v = reply.json()?;
        Ok(v["confirmation_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing confirmation_token"))?
            .to_string())
    }

    pub async fn drain_jobs(&self) -> anyhow::Result<usize> {
        {
            let mut tx = self.admin_pool.begin().await?;
            self.set_rls_super_admin_tx(&mut tx).await?;
            sqlx::query(
                "UPDATE jobs
                 SET next_run_at = LEAST(next_run_at, now())
                 WHERE status IN ('queued', 'retrying')
                   AND next_run_at <= $1",
            )
            .bind(self.clock.now_utc())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        let services = self.services();
        let worker = JobWorker::new(
            "e02-acceptance-worker",
            services.job_queue.clone(),
            Arc::clone(&services.job_executor),
        )
        .with_lightsail(self.aws.clone());
        let mut count = 0usize;
        while worker.run_once(&self.shutdown).await? {
            count += 1;
            tokio::task::yield_now().await;
        }
        Ok(count)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_instance(
        &self,
        owner: UserId,
        region: &str,
        cloud_name: &str,
        alias: &str,
        platform: InstancePlatform,
        power_state: InstancePowerState,
        ip_type: IpAddressType,
        public_ipv4: Option<&str>,
        ipv6_addrs: Vec<&str>,
        is_static_ip: bool,
        static_ip_name: Option<&str>,
    ) -> anyhow::Result<InstanceId> {
        let inst_id = InstanceId::new_v4();
        let pub_v4: Option<IpAddr> = public_ipv4.map(|s| s.parse()).transpose()?;
        let v6_list: Vec<IpAddr> = ipv6_addrs
            .iter()
            .map(|s| s.parse::<IpAddr>())
            .collect::<Result<Vec<_>, _>>()?;
        let blueprint = match platform {
            InstancePlatform::Linux => "ubuntu_24_04",
            InstancePlatform::Windows => "windows_server_2022",
        };
        let bundle = match platform {
            InstancePlatform::Linux => "nano_3_0",
            InstancePlatform::Windows => "micro_3_0",
        };

        let mut tags = std::collections::BTreeMap::new();
        tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        tags.insert("OwnerID".to_string(), owner.0.to_string());
        tags.insert("ResourceID".to_string(), inst_id.0.to_string());

        self.aws.seed_instance(
            &self.aws_account_id.0,
            LightsailInstanceInfo {
                name: cloud_name.to_string(),
                arn: format!(
                    "arn:aws:lightsail:{region}:{}:Instance/{cloud_name}",
                    self.aws_account_id.0
                ),
                region: region.to_string(),
                availability_zone: format!("{region}a"),
                bundle_id: bundle.to_string(),
                blueprint_id: blueprint.to_string(),
                state: power_state,
                ip_address_type: ip_type,
                public_ipv4: pub_v4,
                private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(172, 26, 1, 10))),
                ipv6_addresses: v6_list.clone(),
                is_static_ip,
                monthly_transfer_gb: Some(1024),
                created_at: self.clock.now_utc(),
                tags: tags.clone(),
            },
        );

        let pub_v4_str = pub_v4.map(|ip| ip.to_string());
        let v6_strs: Vec<String> = v6_list.iter().map(|ip| ip.to_string()).collect();
        let platform_str = enum_str(&platform);
        let power_str = enum_str(&power_state);
        let ip_type_str = enum_str(&ip_type);

        let mut tx = self.admin_pool.begin().await?;
        self.set_rls_super_admin_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, platform, blueprint_id, bundle_id,
                power_state, lifecycle_state, ip_address_type, public_ipv4, private_ipv4, ipv6_addresses,
                is_static_ip, static_ip_name, monitoring_excluded, destroy_protected, tags,
                resource_generation, last_synced_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11,
                $12, 'active', $13, $14::inet, '172.26.1.10'::inet, $15::inet[],
                $16, $17, false, false, $18,
                1, $19
             )",
        )
        .bind(inst_id.0)
        .bind(self.account_id.0)
        .bind(owner.0)
        .bind(&self.aws_account_id.0)
        .bind(region)
        .bind(format!("{region}a"))
        .bind(cloud_name)
        .bind(alias)
        .bind(&platform_str)
        .bind(blueprint)
        .bind(bundle)
        .bind(&power_str)
        .bind(&ip_type_str)
        .bind(pub_v4_str)
        .bind(&v6_strs)
        .bind(is_static_ip)
        .bind(static_ip_name)
        .bind(serde_json::to_value(&tags)?)
        .bind(self.clock.now_utc())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(inst_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn setup_cf_dns_zone(
        &self,
        cf: &MockCloudflareServer,
        zone_name: &str,
        cf_zone_id: &str,
        cf_token: &str,
        a_suffixes: &[&str],
        a_max_records: i32,
        a_ops: &[&str],
    ) -> anyhow::Result<(String, String)> {
        cf.set_expected_token(Some(cf_token.to_string()));
        cf.seed_zone(CloudflareZone {
            id: cf_zone_id.to_string(),
            name: zone_name.to_string(),
            status: "active".to_string(),
        });

        let prov = self
            .send_cookie(
                Method::POST,
                "/api/v1/dns/providers",
                &self.admin_cookie,
                &[("Idempotency-Key", &format!("e02-prov-{cf_zone_id}"))],
                Some(&json!({
                    "name": format!("cf-{cf_zone_id}"),
                    "kind": "cloudflare",
                    "endpoint_url": cf.base_url(),
                    "credentials": { "api_token": cf_token, "zone_id": cf_zone_id },
                    "enabled": true
                })),
            )
            .await?;
        anyhow::ensure!(
            prov.status == 201,
            "create dns provider failed: {}",
            prov.body
        );
        let prov_id = prov.json()?["id"].as_str().unwrap().to_string();

        let zone = self
            .send_cookie(
                Method::POST,
                "/api/v1/dns/zones",
                &self.admin_cookie,
                &[("Idempotency-Key", &format!("e02-zone-{cf_zone_id}"))],
                Some(&json!({
                    "provider_id": prov_id,
                    "zone_name": zone_name,
                    "allowed_suffixes": [],
                    "max_records": 50,
                    "enabled": true
                })),
            )
            .await?;
        anyhow::ensure!(zone.status == 201, "create dns zone failed: {}", zone.body);
        let zone_id = zone.json()?["id"].as_str().unwrap().to_string();

        let grant_body = json!({
            "allowed_suffixes": a_suffixes,
            "max_records": a_max_records,
            "allowed_operations": a_ops,
            "status": "active"
        });
        let grant_params = cp_core::vectors::canonical_params_digest(&grant_body)?;
        let grant_conf = self
            .issue_confirm(
                &self.admin_token,
                "put_dns_zone_grant",
                vec![ResourceGenerationRef {
                    resource_type: ResourceKind::User,
                    resource_id: self.user_a_id.0.to_string(),
                    generation: 1,
                }],
                &grant_params,
            )
            .await?;

        let grant = self
            .send_cookie(
                Method::PUT,
                &format!("/api/v1/dns/zones/{zone_id}/grants/{}", self.user_a_id.0),
                &self.admin_cookie,
                &[
                    ("Idempotency-Key", &format!("e02-grant-a-{cf_zone_id}")),
                    ("X-Confirmation-Token", &grant_conf),
                ],
                Some(&grant_body),
            )
            .await?;
        anyhow::ensure!(
            grant.status == 200,
            "put dns zone grant failed: {}",
            grant.body
        );

        Ok((prov_id, zone_id))
    }

    pub async fn cleanup(self) {
        self.shutdown.cancel();
        self.server_handle.abort();
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }
}

async fn read_reply(resp: Response) -> anyhow::Result<HttpReply> {
    let status = resp.status().as_u16();
    let mut headers = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(val) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
        }
    }
    let body = resp.text().await?;
    Ok(HttpReply {
        status,
        headers,
        body,
    })
}

fn seed_sim_aws_catalog(aws: &SimAwsSuite) {
    for region in ["us-east-1", "us-west-2"] {
        aws.seed_bundle(
            region,
            LightsailBundleInfo {
                bundle_id: "nano_3_0".to_string(),
                name: "Nano 3.0".to_string(),
                cpu_count: 2,
                ram_size_gb: 0.5,
                disk_size_gb: 20,
                power: 500,
                price_usd: 5.0,
                transfer_per_month_gb: 1024,
                public_ipv4_count: 1,
                supported_platforms: vec!["LINUX_UNIX".to_string()],
                is_active: true,
            },
        );
        aws.seed_bundle(
            region,
            LightsailBundleInfo {
                bundle_id: "micro_3_0".to_string(),
                name: "Micro 3.0".to_string(),
                cpu_count: 2,
                ram_size_gb: 1.0,
                disk_size_gb: 40,
                power: 1000,
                price_usd: 7.0,
                transfer_per_month_gb: 2048,
                public_ipv4_count: 1,
                supported_platforms: vec!["LINUX_UNIX".to_string(), "WINDOWS".to_string()],
                is_active: true,
            },
        );
        aws.seed_bundle(
            region,
            LightsailBundleInfo {
                bundle_id: "small_3_0".to_string(),
                name: "Small 3.0".to_string(),
                cpu_count: 2,
                ram_size_gb: 2.0,
                disk_size_gb: 60,
                power: 1500,
                price_usd: 12.0,
                transfer_per_month_gb: 3072,
                public_ipv4_count: 1,
                supported_platforms: vec!["LINUX_UNIX".to_string(), "WINDOWS".to_string()],
                is_active: true,
            },
        );
        aws.seed_blueprint(
            region,
            LightsailBlueprintInfo {
                blueprint_id: "ubuntu_24_04".to_string(),
                name: "Ubuntu 24.04 LTS".to_string(),
                platform: InstancePlatform::Linux,
                blueprint_type: "os".to_string(),
                min_power: 500,
                is_active: true,
            },
        );
        aws.seed_blueprint(
            region,
            LightsailBlueprintInfo {
                blueprint_id: "windows_server_2022".to_string(),
                name: "Windows Server 2022".to_string(),
                platform: InstancePlatform::Windows,
                blueprint_type: "os".to_string(),
                min_power: 1000,
                is_active: true,
            },
        );
    }
}

pub fn enum_str<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|val| val.as_str().map(ToString::to_string))
        .unwrap_or_default()
}

pub fn serialize_to_value<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

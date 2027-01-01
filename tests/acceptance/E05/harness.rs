#![allow(dead_code)]

use chrono::{DateTime, Datelike, Duration as ChronoDuration, TimeZone, Utc};
use cloudpilot::cli::{execute_admin_bootstrap, execute_migrate, execute_secrets_init};
use cloudpilot::runtime::{
    serve_on_listener, AppRuntime, CancellationToken, RuntimeConfig, RuntimeExtendedProviders,
    RuntimeProviders,
};
use cp_core::{
    AuthIdentityType, AuthPrincipal, AwsAccountId, Clock, CloudCallContext, CoreResult,
    CreateLightsailInstanceSpec, InstancePowerState, IpAddressType, LightsailAccessDetails,
    LightsailBlueprintInfo, LightsailBundleInfo, LightsailClient, LightsailInstanceInfo,
    LightsailMetricDatapoint, LightsailOperationInfo, LightsailPortInfo, LightsailRegionInfo, Role,
    UserId, UserStatus,
};
use cp_db::db::{DbPools, DbPoolsConfig};
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32};
use cp_domain::identity::Zeroizing;
use cp_http::common::async_trait;
use cp_http::common::{SESSION_COOKIE_NAME, X_CSRF_TOKEN_HEADER};
use cp_http::routes::c04::StaticProbeClientsProvider;
use cp_http::routes::d22::StaticCostClientsResolver;
use cp_providers::aws::credentials::FixedStsClientFactory;
use cp_providers::cost::CostClientBundle;
use cp_sim::reqwest::{header, Client as HttpClient, Method, Response, StatusCode};
use cp_sim::{SimAwsSuite, SimClock};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch, Notify};
use tokio::task::JoinHandle;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e05_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e05_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e05_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e05_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e05_system_pw";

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
            let db_name = format!("cp_e05_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-e05-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E05",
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
            .and_then(|line| line.trim().rsplit(':').next())
            .ok_or_else(|| anyhow::anyhow!("unexpected `docker port` output: {port_stdout}"))?
            .to_string();

        guard.host_port = host_port.clone();
        guard.admin_url =
            format!("postgres://postgres:{TEST_ADMIN_PW}@127.0.0.1:{host_port}/{db_name}");

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&guard.admin_url)
                .await
            {
                Ok(pool) => {
                    let ok = sqlx::query_scalar::<_, i32>("SELECT 1")
                        .fetch_one(&pool)
                        .await;
                    pool.close().await;
                    if ok.is_ok() {
                        break;
                    }
                }
                Err(_) if Instant::now() < deadline => {
                    tokio::task::yield_now().await;
                }
                Err(e) => return Err(e.into()),
            }
        }

        Ok(guard)
    }

    pub async fn create_least_privilege_roles(&self) -> anyhow::Result<()> {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&self.admin_url)
            .await?;

        for (role, pw) in [
            ("cp_migrator", TEST_MIGRATOR_PW),
            ("cp_app", TEST_APP_PW),
            ("cp_scanner", TEST_SCANNER_PW),
            ("cp_system", TEST_SYSTEM_PW),
        ] {
            let escaped = pw.replace('\'', "''");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DO $$
                 BEGIN
                   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
                     EXECUTE 'CREATE ROLE {role} LOGIN PASSWORD ''{escaped}'' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
                   ELSE
                     EXECUTE 'ALTER ROLE {role} WITH LOGIN PASSWORD ''{escaped}'' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
                   END IF;
                 END $$;"
            )))
            .execute(&pool)
            .await?;
        }
        pool.close().await;
        Ok(())
    }

    fn role_url(&self, role: &str, pw: &str) -> String {
        if let Some(ref base) = self.external_base_url {
            if let Ok(u) = replace_user_and_db_in_url(base, role, pw, &self.db_name) {
                return u;
            }
        }
        format!(
            "postgres://{role}:{pw}@127.0.0.1:{}/{}",
            self.host_port, self.db_name
        )
    }

    pub fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        Ok(DbPoolsConfig::from_urls(
            self.role_url("cp_migrator", TEST_MIGRATOR_PW),
            self.role_url("cp_app", TEST_APP_PW),
            self.role_url("cp_scanner", TEST_SCANNER_PW),
            self.role_url("cp_system", TEST_SYSTEM_PW),
        ))
    }

    pub async fn connect_admin(&self) -> anyhow::Result<PgPool> {
        Ok(PgPoolOptions::new()
            .max_connections(6)
            .connect(&self.admin_url)
            .await?)
    }

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
        self.create_least_privilege_roles().await?;
        let migrate_cfg = RuntimeConfig {
            database_url: Some(self.admin_url.clone()),
            ..RuntimeConfig::default()
        };
        execute_migrate(&migrate_cfg).await?;
        self.connect_admin().await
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

pub fn make_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    recent_reauth: bool,
) -> AuthPrincipal {
    AuthPrincipal {
        user_id,
        external_id: Uuid::new_v4(),
        username: username.to_string(),
        role,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: if recent_reauth {
            Some(Utc::now())
        } else {
            None
        },
    }
}

pub fn make_sim_instance(
    cloud_name: &str,
    inst_id: Uuid,
    aws_account_id: &str,
    state: InstancePowerState,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
    tags.insert("ResourceID".to_string(), inst_id.to_string());
    LightsailInstanceInfo {
        name: cloud_name.to_string(),
        arn: format!("arn:aws:lightsail:us-east-1:{aws_account_id}:Instance/{inst_id}"),
        created_at: Utc::now() - ChronoDuration::hours(1),
        region: "us-east-1".to_string(),
        availability_zone: "us-east-1a".to_string(),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state,
        ip_address_type: IpAddressType::Dualstack,
        public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 12))),
        ipv6_addresses: vec![],
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags,
    }
}

/// Deterministic slow-cloud gate around [`SimAwsSuite`] with zero sleeps.
pub struct SlowGateLightsail {
    inner: Arc<SimAwsSuite>,
    gates: Mutex<HashMap<String, GateState>>,
}

#[derive(Clone)]
struct GateState {
    rx: watch::Receiver<bool>,
    entered: Arc<Notify>,
    in_flight: Arc<AtomicUsize>,
}

pub struct ArmedGate {
    tx: watch::Sender<bool>,
    entered: Arc<Notify>,
    in_flight: Arc<AtomicUsize>,
}

impl ArmedGate {
    pub async fn wait_until_entered(&self) {
        while self.in_flight.load(Ordering::SeqCst) == 0 {
            self.entered.notified().await;
        }
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    pub fn release(&self) {
        let _ = self.tx.send(true);
    }
}

impl SlowGateLightsail {
    pub fn new(inner: Arc<SimAwsSuite>) -> Self {
        Self {
            inner,
            gates: Mutex::new(HashMap::new()),
        }
    }

    pub fn arm_operation(&self, operation: &str) -> ArmedGate {
        let (tx, rx) = watch::channel(false);
        let entered = Arc::new(Notify::new());
        let in_flight = Arc::new(AtomicUsize::new(0));
        self.gates.lock().expect("gate lock").insert(
            operation.to_string(),
            GateState {
                rx,
                entered: Arc::clone(&entered),
                in_flight: Arc::clone(&in_flight),
            },
        );
        ArmedGate {
            tx,
            entered,
            in_flight,
        }
    }

    async fn maybe_wait(&self, operation: &str) {
        let maybe = self
            .gates
            .lock()
            .expect("gate lock")
            .get(operation)
            .cloned();
        if let Some(mut st) = maybe {
            st.in_flight.fetch_add(1, Ordering::SeqCst);
            st.entered.notify_waiters();
            let _ = st.rx.wait_for(|&open| open).await;
            st.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[async_trait]
impl LightsailClient for SlowGateLightsail {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>> {
        self.maybe_wait("GetRegions").await;
        self.inner.get_regions(ctx).await
    }

    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>> {
        self.maybe_wait("GetBundles").await;
        self.inner.get_bundles(ctx).await
    }

    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        self.maybe_wait("GetBlueprints").await;
        self.inner.get_blueprints(ctx).await
    }

    async fn get_instances(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        self.maybe_wait("GetInstances").await;
        self.inner.get_instances(ctx).await
    }

    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        self.maybe_wait("GetInstance").await;
        self.inner.get_instance(ctx, name).await
    }

    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<InstancePowerState> {
        self.maybe_wait("GetInstanceState").await;
        self.inner.get_instance_state(ctx, name).await
    }

    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>> {
        self.maybe_wait("GetInstancePortStates").await;
        self.inner.get_instance_port_states(ctx, name).await
    }

    async fn get_instance_metric_data(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        metric_name: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        period_seconds: i32,
    ) -> CoreResult<Vec<LightsailMetricDatapoint>> {
        self.maybe_wait("GetInstanceMetricData").await;
        self.inner
            .get_instance_metric_data(
                ctx,
                instance_name,
                metric_name,
                start_time,
                end_time,
                period_seconds,
            )
            .await
    }

    async fn get_operations_for_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("GetOperationsForResource").await;
        self.inner
            .get_operations_for_resource(ctx, resource_name)
            .await
    }

    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo> {
        self.maybe_wait("GetOperation").await;
        self.inner.get_operation(ctx, operation_id).await
    }

    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails> {
        self.maybe_wait("GetInstanceAccessDetails").await;
        self.inner
            .get_instance_access_details(ctx, instance_name, protocol)
            .await
    }

    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("CreateInstances").await;
        self.inner.create_instances(ctx, spec).await
    }

    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("DeleteInstance").await;
        self.inner
            .delete_instance(ctx, instance_name, force_delete_add_ons)
            .await
    }

    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("StartInstance").await;
        self.inner.start_instance(ctx, instance_name).await
    }

    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("StopInstance").await;
        self.inner.stop_instance(ctx, instance_name).await
    }

    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("RebootInstance").await;
        self.inner.reboot_instance(ctx, instance_name).await
    }

    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("SetIpAddressType").await;
        self.inner
            .set_ip_address_type(ctx, resource_name, ip_address_type)
            .await
    }

    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("PutInstancePublicPorts").await;
        self.inner
            .put_instance_public_ports(ctx, instance_name, ports)
            .await
    }

    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("AllocateStaticIp").await;
        self.inner.allocate_static_ip(ctx, static_ip_name).await
    }

    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("AttachStaticIp").await;
        self.inner
            .attach_static_ip(ctx, static_ip_name, instance_name)
            .await
    }

    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("DetachStaticIp").await;
        self.inner.detach_static_ip(ctx, static_ip_name).await
    }

    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("ReleaseStaticIp").await;
        self.inner.release_static_ip(ctx, static_ip_name).await
    }

    async fn create_key_pair(
        &self,
        ctx: &CloudCallContext,
        key_pair_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<(String, Option<Zeroizing<String>>)> {
        self.maybe_wait("CreateKeyPair").await;
        self.inner.create_key_pair(ctx, key_pair_name, tags).await
    }

    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()> {
        self.maybe_wait("DeleteKeyPair").await;
        self.inner.delete_key_pair(ctx, key_pair_name).await
    }

    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("CreateInstanceSnapshot").await;
        self.inner
            .create_instance_snapshot(ctx, instance_name, snapshot_name, tags)
            .await
    }

    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("DeleteInstanceSnapshot").await;
        self.inner
            .delete_instance_snapshot(ctx, snapshot_name)
            .await
    }

    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.maybe_wait("TagResource").await;
        self.inner.tag_resource(ctx, resource_name, tags).await
    }
}

pub struct E05DbFixture {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub account_id: Uuid,
    pub credential_id: Uuid,
    pub aws_account_id: AwsAccountId,
    pub instance_ids: Vec<Uuid>,
}

pub async fn seed_e05_db_fixture(
    admin_pool: &PgPool,
    instance_count: usize,
) -> anyhow::Result<E05DbFixture> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_id = Uuid::new_v4();
    let credential_id = Uuid::new_v4();
    let aws_acc = "123456789012";

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'admin_e05', 'admin_e05@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
    )
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true),
                set_config('app.system_scope', '', true)",
    )
    .bind(admin_id.0.to_string())
    .execute(&mut *tx)
    .await?;

    for (uid, uname, role) in [
        (user_a_id, "user_a_e05", "member"),
        (user_b_id, "user_b_e05", "member"),
        (readonly_id, "user_r_e05", "readonly"),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
             VALUES ($1, $2, $3, $4, 'active', 'argon2id_placeholder', false)",
        )
        .bind(uid.0)
        .bind(uname)
        .bind(format!("{uname}@example.test"))
        .bind(role)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, created_by_user_id)
         VALUES ($1, $2, 'e05-aws-account', true, $3)",
    )
    .bind(account_id)
    .bind(aws_acc)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_credential_bindings (
            id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
         ) VALUES ($1, $2, 'access_key', 'e05-primary', 'AKIA****E05', 1, 1, 'active', $3)",
    )
    .bind(credential_id)
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    for uid in [user_a_id, user_b_id, readonly_id] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot', 'destroy', 'rotate_ip', 'snapshot', 'firewall', 'static_ip', 'dns'], 'active', $3)",
        )
        .bind(uid.0)
        .bind(account_id)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    for uid in [user_a_id, user_b_id] {
        sqlx::query(
            "INSERT INTO user_quotas (
                tenant_user_id, max_instances, max_daily_creates, monthly_cost_limit,
                cost_currency, max_bundle_price, max_daily_ip_rotations, max_ddns_bindings,
                can_destroy, can_auto_destroy, updated_by_user_id
             ) VALUES ($1, 10, 10, 100.000000, 'USD', 20.000000, 10, 5, true, true, $2)",
        )
        .bind(uid.0)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO lightsail_catalog_bundles (
            region, bundle_id, name, cpu_count, ram_size_gb, disk_size_gb,
            monthly_transfer_bytes, price_amount, currency, supported_platforms
         ) VALUES ('us-east-1', 'nano_3_0', 'Nano 3.0', 2, 0.500, 20, 1099511627776, 5.000000, 'USD', ARRAY['linux'])
         ON CONFLICT (region, bundle_id) DO NOTHING",
    )
    .execute(&mut *tx)
    .await?;

    let mut instance_ids = Vec::with_capacity(instance_count);
    for idx in 0..instance_count {
        let inst_id = Uuid::new_v4();
        let owner_id = if idx % 2 == 0 { user_a_id } else { user_b_id };
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state,
                destroy_protected
             ) VALUES (
                $1, $2, $3, $4, 'us-east-1',
                $5, $6, $7, 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active',
                false
             )",
        )
        .bind(inst_id)
        .bind(account_id)
        .bind(owner_id.0)
        .bind(aws_acc)
        .bind(format!("cp-e05-{idx:03}"))
        .bind(format!("e05-alias-{idx:03}"))
        .bind(format!(
            "arn:aws:lightsail:us-east-1:{aws_acc}:Instance/{inst_id}"
        ))
        .execute(&mut *tx)
        .await?;
        instance_ids.push(inst_id);
    }

    tx.commit().await?;

    Ok(E05DbFixture {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        account_id,
        credential_id,
        aws_account_id: AwsAccountId(aws_acc.to_string()),
        instance_ids,
    })
}

pub async fn seed_traffic_aggregate_for_instance(
    admin_pool: &PgPool,
    account_id: Uuid,
    owner_id: UserId,
    instance_id: Uuid,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let month_start = Utc
        .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .expect("month start")
        .date_naive();
    let bucket_start = Utc
        .with_ymd_and_hms(now.year(), now.month(), now.day(), 0, 0, 0)
        .single()
        .expect("bucket start");
    let bucket_end = bucket_start + ChronoDuration::minutes(5);

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true)",
    )
    .bind(owner_id.0.to_string())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO traffic_metric_buckets_300s (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            billing_period_month, bucket_start, bucket_end,
            bytes_in, bytes_out, data_quality, source, collected_at
         ) VALUES ($1, $2, $3, 1, $4, $5, $6, 104857600, 209715200, 'valid', 'lightsail_5m', $7)
         ON CONFLICT DO NOTHING",
    )
    .bind(instance_id)
    .bind(owner_id.0)
    .bind(account_id)
    .bind(month_start)
    .bind(bucket_start)
    .bind(bucket_end)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO traffic_rollups_monthly (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            billing_period_month, bytes_in, bytes_out, control_quota_bytes,
            completeness_pct_bps, has_gaps, last_bucket_end, updated_at
         ) VALUES ($1, $2, $3, 1, $4, 104857600, 209715200, 1099511627776, 10000, false, $5, $6)
         ON CONFLICT DO NOTHING",
    )
    .bind(instance_id)
    .bind(owner_id.0)
    .bind(account_id)
    .bind(month_start)
    .bind(bucket_end)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub struct ApiSession {
    pub client: HttpClient,
    pub base_url: String,
    pub cookie: Option<String>,
    pub csrf_token: Option<String>,
    pub bearer: Option<String>,
}

impl ApiSession {
    pub fn new(base_url: String) -> anyhow::Result<Self> {
        Ok(Self {
            client: HttpClient::builder()
                .timeout(Duration::from_secs(30))
                .build()?,
            base_url,
            cookie: None,
            csrf_token: None,
            bearer: None,
        })
    }

    pub async fn req_raw(
        &mut self,
        method: Method,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, header::HeaderMap, Value)> {
        let url = format!("{}{}", self.base_url, path);
        let mut builder = self.client.request(method.clone(), &url);
        if let Some(ref c) = self.cookie {
            builder = builder.header(header::COOKIE, c.as_str());
        }
        if let Some(ref b) = self.bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {b}"));
        }
        if matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) {
            if let Some(ref csrf) = self.csrf_token {
                builder = builder.header(X_CSRF_TOKEN_HEADER.as_str(), csrf.as_str());
            }
            builder = builder.header(header::ORIGIN, self.base_url.as_str());
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        if let Some(json_body) = body {
            builder = builder.json(&json_body);
        }

        let resp = builder.send().await?;
        let status = resp.status();
        let headers = resp.headers().clone();

        for set_cookie in headers.get_all(header::SET_COOKIE) {
            if let Ok(s) = set_cookie.to_str() {
                if let Some(pair) = s.split(';').next() {
                    if pair.starts_with(&format!("{SESSION_COOKIE_NAME}=")) {
                        if pair.ends_with('=') {
                            self.cookie = None;
                        } else {
                            self.cookie = Some(pair.to_string());
                        }
                    }
                }
            }
        }

        let text = resp.text().await?;
        let parsed = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }))
        };

        if let Some(csrf) = parsed.get("csrf_token").and_then(Value::as_str) {
            if !csrf.is_empty() {
                self.csrf_token = Some(csrf.to_string());
            }
        }

        Ok((status, headers, parsed))
    }

    pub async fn req(
        &mut self,
        method: Method,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let (st, _hdrs, val) = self.req_raw(method, path, extra_headers, body).await?;
        Ok((st, val))
    }

    pub async fn login_password_and_optional_totp(
        &mut self,
        username: &str,
        password: &str,
        totp_b32: Option<&str>,
        clock_now: DateTime<Utc>,
    ) -> anyhow::Result<Value> {
        let (st, body) = self
            .req(
                Method::POST,
                "/api/v1/auth/login",
                &[],
                Some(json!({ "identifier": username, "password": password })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "login failed {st}: {body}");
        if body["status"] == "authenticated" {
            return Ok(body);
        }
        let secret = totp_b32.ok_or_else(|| anyhow::anyhow!("TOTP required for {username}"))?;
        let code = totp_code_at(secret, clock_now)?;
        let (st2, body2) = self
            .req(
                Method::POST,
                "/api/v1/auth/mfa/verify",
                &[],
                Some(json!({
                    "mfa_challenge_token": body["mfa_challenge_token"],
                    "method": "totp",
                    "code": code,
                })),
            )
            .await?;
        anyhow::ensure!(st2 == StatusCode::OK, "MFA login failed {st2}: {body2}");
        Ok(body2)
    }

    pub async fn reauth_password(&mut self, password: &str) -> anyhow::Result<()> {
        let (st, body) = self
            .req(
                Method::POST,
                "/api/v1/auth/reauth",
                &[],
                Some(json!({ "method": "password", "password": password })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "reauth failed {st}: {body}");
        Ok(())
    }

    pub async fn issue_confirmation(
        &mut self,
        action: &str,
        resources: Vec<Value>,
        params_digest: String,
    ) -> anyhow::Result<String> {
        let (st, body) = self
            .req(
                Method::POST,
                "/api/v1/auth/confirmations",
                &[],
                Some(json!({
                    "action": action,
                    "resources": resources,
                    "params_digest": params_digest,
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED || st == StatusCode::OK,
            "issue_confirmation({action}) failed {st}: {body}"
        );
        body["confirmation_token"]
            .as_str()
            .map(ToString::to_string)
            .ok_or_else(|| anyhow::anyhow!("missing confirmation_token in {body}"))
    }

    pub async fn open_sse(
        &self,
        path: &str,
        last_event_id: Option<&str>,
    ) -> anyhow::Result<Response> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.client.get(&url);
        if let Some(ref c) = self.cookie {
            req = req.header(header::COOKIE, c.as_str());
        }
        if let Some(ref b) = self.bearer {
            req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
        }
        if let Some(id) = last_event_id {
            req = req.header("Last-Event-ID", id);
        }
        Ok(req.send().await?)
    }
}

pub fn totp_code_at(base32_secret: &str, at: DateTime<Utc>) -> anyhow::Result<String> {
    let secret_bytes = decode_totp_base32(base32_secret)?;
    let totp = build_totp_from_secret(&secret_bytes)?;
    let secs = at.timestamp().max(0) as u64;
    Ok(totp.generate(secs).to_string())
}

#[derive(Clone, Debug)]
pub struct ParsedSseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: Value,
}

pub struct SseReader {
    resp: Response,
    buf: String,
}

impl SseReader {
    pub fn new(resp: Response) -> Self {
        Self {
            resp,
            buf: String::new(),
        }
    }

    pub async fn next_frame(
        &mut self,
        timeout_dur: Duration,
    ) -> anyhow::Result<Option<ParsedSseFrame>> {
        let deadline = tokio::time::Instant::now() + timeout_dur;
        loop {
            if let Some(pos) = self.buf.find("\n\n") {
                let raw = self.buf[..pos].to_string();
                self.buf.drain(..pos + 2);
                if let Some(frame) = parse_sse_block(&raw) {
                    return Ok(Some(frame));
                }
                continue;
            }
            if let Some(pos) = self.buf.find("\r\n\r\n") {
                let raw = self.buf[..pos].to_string();
                self.buf.drain(..pos + 4);
                if let Some(frame) = parse_sse_block(&raw) {
                    return Ok(Some(frame));
                }
                continue;
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                anyhow::bail!("timed out waiting for SSE frame; buffered={:?}", self.buf);
            }
            let chunk_opt = tokio::time::timeout(deadline - now, self.resp.chunk()).await??;
            match chunk_opt {
                Some(bytes) => {
                    self.buf.push_str(&String::from_utf8_lossy(&bytes));
                }
                None => {
                    if !self.buf.trim().is_empty() {
                        let raw = std::mem::take(&mut self.buf);
                        if let Some(frame) = parse_sse_block(&raw) {
                            return Ok(Some(frame));
                        }
                    }
                    return Ok(None);
                }
            }
        }
    }
}

fn parse_sse_block(raw: &str) -> Option<ParsedSseFrame> {
    let mut id = None;
    let mut event = None;
    let mut data_lines = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(v) = line.strip_prefix("id:") {
            id = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("event:") {
            event = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("data:") {
            data_lines.push(v.trim_start());
        }
    }
    if data_lines.is_empty() && event.is_none() {
        return None;
    }
    let joined = data_lines.join("\n");
    let data = if joined.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&joined).unwrap_or_else(|_| json!({ "raw": joined }))
    };
    Some(ParsedSseFrame { id, event, data })
}

pub struct E05LiveEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub sim_clock: Arc<SimClock>,
    pub sim_aws: Arc<SimAwsSuite>,
    pub slow_lightsail: Arc<SlowGateLightsail>,
    pub runtime: Arc<AppRuntime>,
    pub shutdown: CancellationToken,
    pub base_url: String,
    pub bootstrap_token: String,
    pub server_handle: JoinHandle<anyhow::Result<cloudpilot::runtime::ShutdownReport>>,
    _secrets_tmp: TempDir,
    _backups_tmp: TempDir,
}

impl E05LiveEnv {
    pub async fn start(initial_time: DateTime<Utc>) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools_cfg = pg.pools_config()?;
        let pools = DbPools::connect_and_verify(&pools_cfg).await?;

        let secrets_tmp = TempDir::new()?;
        let backups_tmp = TempDir::new()?;
        let secrets_dir = secrets_tmp.path().to_path_buf();
        let backup_dir = backups_tmp.path().to_path_buf();
        execute_secrets_init(&secrets_dir.to_string_lossy())?;

        let cli_bootstrap_cfg = RuntimeConfig {
            database_url: Some(pools_cfg.app.database_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            secrets_dir: secrets_dir.clone(),
            ..RuntimeConfig::default()
        };
        let bootstrap_issued = execute_admin_bootstrap(&cli_bootstrap_cfg).await?;

        let sim_clock = Arc::new(SimClock::new(initial_time));
        let sim_aws = Arc::new(SimAwsSuite::with_clock((*sim_clock).clone()));
        let slow_lightsail = Arc::new(SlowGateLightsail::new(Arc::clone(&sim_aws)));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let base_url = format!("http://localhost:{}", addr.port());

        let cfg = RuntimeConfig {
            listen_addr: addr,
            public_base_url: Some(base_url.clone()),
            cookie_secure: Some(false),
            database_url: Some(pg.admin_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            scanner_database_url: Some(pools_cfg.scanner.database_url.clone()),
            secrets_dir,
            backup_dir,
            ..RuntimeConfig::default()
        };

        let probe_provider = Arc::new(StaticProbeClientsProvider {
            sts: Arc::clone(&sim_aws) as _,
            lightsail: Arc::clone(&slow_lightsail) as _,
            service_quotas: Arc::clone(&sim_aws) as _,
            route53: Arc::clone(&sim_aws) as _,
            billing: Arc::clone(&sim_aws) as _,
            budgets: Arc::clone(&sim_aws) as _,
            policy_inspector: None,
            clock: Arc::clone(&sim_clock) as Arc<dyn Clock>,
        });

        let ext_providers = RuntimeExtendedProviders {
            base: RuntimeProviders {
                sts_factory: Some(Arc::new(FixedStsClientFactory::new(
                    Arc::clone(&sim_aws) as _
                ))),
                probe_provider: Some(probe_provider),
                lightsail_client: Some(Arc::clone(&slow_lightsail) as _),
                service_quotas_client: Some(Arc::clone(&sim_aws) as _),
                companion_source: None,
                clock: Some(Arc::clone(&sim_clock) as Arc<dyn Clock>),
                cipher: None,
                backup_key_ring: None,
                target_restore_database_url: None,
            },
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
        let rt_for_server = Arc::clone(&runtime);
        let (bound_tx, bound_rx) = oneshot::channel();
        let server_handle = tokio::spawn(async move {
            serve_on_listener(listener, rt_for_server, Some(bound_tx)).await
        });
        let _bound_addr = bound_rx.await?;

        Ok(Self {
            pg,
            admin_pool,
            pools,
            sim_clock,
            sim_aws,
            slow_lightsail,
            runtime,
            shutdown,
            base_url,
            bootstrap_token: bootstrap_issued.bootstrap_token,
            server_handle,
            _secrets_tmp: secrets_tmp,
            _backups_tmp: backups_tmp,
        })
    }

    pub async fn bootstrap_admin_session(&self) -> anyhow::Result<(ApiSession, String)> {
        let mut api = ApiSession::new(self.base_url.clone())?;
        let admin_username = "e05_admin";
        let admin_pw = "E05Admin!StrongPass#2026";

        let (st_boot, boot_body) = api
            .req(
                Method::POST,
                "/api/v1/auth/bootstrap",
                &[],
                Some(json!({
                    "bootstrap_token": self.bootstrap_token,
                    "username": admin_username,
                    "password": admin_pw,
                    "email": "e05_admin@example.test",
                })),
            )
            .await?;
        anyhow::ensure!(
            st_boot == StatusCode::CREATED || st_boot == StatusCode::OK,
            "bootstrap failed {st_boot}: {boot_body}"
        );

        let (st_totp, totp_body) = api
            .req(
                Method::POST,
                "/api/v1/auth/mfa/totp/setup",
                &[],
                Some(json!({})),
            )
            .await?;
        anyhow::ensure!(
            st_totp == StatusCode::OK,
            "totp setup failed {st_totp}: {totp_body}"
        );
        let totp_secret = totp_body["secret_base32"]
            .as_str()
            .or_else(|| totp_body["secret"].as_str())
            .ok_or_else(|| anyhow::anyhow!("missing totp secret: {totp_body}"))?
            .to_string();
        let setup_token = totp_body["setup_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing setup_token: {totp_body}"))?
            .to_string();
        let code = totp_code_at(&totp_secret, self.sim_clock.now_utc())?;

        let (st_confirm, confirm_body) = api
            .req(
                Method::POST,
                "/api/v1/auth/mfa/totp/confirm",
                &[],
                Some(json!({
                    "setup_token": setup_token,
                    "code": code,
                })),
            )
            .await?;
        anyhow::ensure!(
            st_confirm == StatusCode::OK,
            "totp confirm failed {st_confirm}: {confirm_body}"
        );

        self.sim_clock.advance_seconds(35);
        let mut logged_in = ApiSession::new(self.base_url.clone())?;
        logged_in
            .login_password_and_optional_totp(
                admin_username,
                admin_pw,
                Some(&totp_secret),
                self.sim_clock.now_utc(),
            )
            .await?;
        logged_in.reauth_password(admin_pw).await?;
        Ok((logged_in, totp_secret))
    }

    pub async fn shutdown(self) -> anyhow::Result<()> {
        self.runtime.begin_shutdown();
        self.shutdown.cancel();
        let _ = self.server_handle.await;
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
        Ok(())
    }
}

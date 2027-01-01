use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, Clock, CloudCallContext, CoreError, CoreResult,
    ErrorCode, InstanceId, InstancePowerState, IpAddressType, LightsailAccessDetails,
    LightsailBlueprintInfo, LightsailBundleInfo, LightsailClient, LightsailInstanceInfo,
    LightsailMetricDatapoint, LightsailOperationInfo, LightsailPortInfo, LightsailRegionInfo, Role,
    UserId, UserStatus,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::{c02::C02Repo, d05::D05Repo};
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::compute::network::{ComputeNetworkService, DiskMutationClient};
use cp_http::common::{
    async_trait, axum, serve_listener, with_request_id_layer, AppState, AuthAuthenticator,
    AuthRequestMetadata, AuthenticatedSession, PresentedCredential,
};
use cp_http::routes::{build_router, c12::C12CommandDeps, d05::D05RouteState};
use cp_jobs::commands::PgCommandBus;
use cp_providers::aws::inventory::{
    CompanionInventorySource, DiscoveredDisk, DiscoveredKeyPair, DiscoveredSnapshot,
    DiscoveredStaticIp,
};
use cp_sim::{SimAwsSuite, SimClock, SimFault};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d05_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d05_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d05_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d05_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d05_system_pw";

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
            let db_name = format!("cp_d05_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d05-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D05",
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

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut last_err: Option<String>;
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_millis(500))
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

            if Instant::now() >= deadline {
                anyhow::bail!(
                    "timed out waiting for postgres:17-alpine ({container_name}) readiness: {:?}",
                    last_err
                );
            }
            tokio::task::yield_now().await;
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

    pub async fn connect_pools(&self) -> anyhow::Result<(PgPool, DbPools)> {
        let admin_pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&self.admin_url)
                .with_min_connections(1)
                .with_max_connections(4),
        )
        .await?;
        run_migrations(&admin_pool).await?;
        for stmt in [
            format!("ALTER ROLE cp_migrator WITH PASSWORD '{TEST_MIGRATOR_PW}'"),
            format!("ALTER ROLE cp_app WITH PASSWORD '{TEST_APP_PW}'"),
            format!("ALTER ROLE cp_scanner WITH PASSWORD '{TEST_SCANNER_PW}'"),
            format!("ALTER ROLE cp_system WITH PASSWORD '{TEST_SYSTEM_PW}'"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(stmt))
                .execute(&admin_pool)
                .await?;
        }
        let cfg = DbPoolsConfig::from_urls(
            self.role_url(DbRole::Migrator, TEST_MIGRATOR_PW)?,
            self.role_url(DbRole::App, TEST_APP_PW)?,
            self.role_url(DbRole::Scanner, TEST_SCANNER_PW)?,
            self.role_url(DbRole::System, TEST_SYSTEM_PW)?,
        );
        let pools = DbPools::connect_and_verify(&cfg).await?;
        Ok((admin_pool, pools))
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
        if let Some(ref name) = self.container_name {
            let _ = Command::new("docker").args(["rm", "-f", name]).output();
        }
    }
}

fn replace_db_in_url(url: &str, db_name: &str) -> anyhow::Result<(String, String)> {
    let without_scheme = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("invalid postgres URL"))?;
    let (auth_and_host, _) = without_scheme
        .split_once('/')
        .unwrap_or((without_scheme, ""));
    let host_port = auth_and_host
        .split_once('@')
        .map(|(_, h)| h)
        .unwrap_or(auth_and_host)
        .to_string();
    Ok((host_port, format!("postgres://{auth_and_host}/{db_name}")))
}

fn replace_user_and_db_in_url(
    url: &str,
    user: &str,
    password: &str,
    db_name: &str,
) -> anyhow::Result<String> {
    let without_scheme = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("invalid postgres URL"))?;
    let (auth_and_host, _) = without_scheme
        .split_once('/')
        .unwrap_or((without_scheme, ""));
    let host_port = auth_and_host
        .split_once('@')
        .map(|(_, h)| h)
        .unwrap_or(auth_and_host);
    Ok(format!(
        "postgres://{user}:{password}@{host_port}/{db_name}"
    ))
}

#[derive(Clone, Debug)]
pub struct SimDiskRecord {
    pub name: String,
    pub arn: String,
    pub region: String,
    #[allow(dead_code)]
    pub availability_zone: String,
    pub size_gb: i32,
    pub state: String,
    pub attached_to: Option<String>,
    pub tags: BTreeMap<String, String>,
}

pub type SimDiskMap = Arc<Mutex<BTreeMap<(String, String, String), SimDiskRecord>>>;

/// Bridges `SimAwsSuite` with `CompanionInventorySource`, `DiskMutationClient`, and `LightsailClient`
/// (including deterministic disk operation logs and single-attempt timeout fault injection).
#[derive(Clone)]
pub struct SimNetworkProvider {
    pub sim_aws: Arc<SimAwsSuite>,
    pub clock: SimClock,
    disks: SimDiskMap,
    disk_ops: Arc<Mutex<Vec<LightsailOperationInfo>>>,
    disk_faults: Arc<Mutex<VecDeque<(String, SimFault)>>>,
    disk_calls: Arc<Mutex<Vec<(String, String)>>>,
    next_op_seq: Arc<Mutex<u64>>,
}

impl SimNetworkProvider {
    pub fn new(sim_aws: Arc<SimAwsSuite>, clock: SimClock) -> Self {
        Self {
            sim_aws,
            clock,
            disks: Arc::new(Mutex::new(BTreeMap::new())),
            disk_ops: Arc::new(Mutex::new(Vec::new())),
            disk_faults: Arc::new(Mutex::new(VecDeque::new())),
            disk_calls: Arc::new(Mutex::new(Vec::new())),
            next_op_seq: Arc::new(Mutex::new(1)),
        }
    }

    pub fn inject_disk_fault(&self, op: &str, fault: SimFault) {
        self.disk_faults
            .lock()
            .unwrap()
            .push_back((op.to_string(), fault));
    }

    pub fn disk_calls(&self) -> Vec<(String, String)> {
        self.disk_calls.lock().unwrap().clone()
    }

    pub fn inspect_disks_direct(&self, aws_account_id: &str, region: &str) -> Vec<SimDiskRecord> {
        self.disks
            .lock()
            .unwrap()
            .iter()
            .filter(|((acc, reg, _), _)| acc == aws_account_id && reg == region)
            .map(|(_, d)| d.clone())
            .collect()
    }

    fn next_op(
        &self,
        op_type: &str,
        resource_name: &str,
        now: DateTime<Utc>,
    ) -> LightsailOperationInfo {
        let mut seq = self.next_op_seq.lock().unwrap();
        let id = format!("op_disk_{}", *seq);
        *seq += 1;
        let info = LightsailOperationInfo {
            id,
            operation_type: op_type.to_string(),
            status: "Succeeded".to_string(),
            resource_name: resource_name.to_string(),
            created_at: now,
            error_code: None,
            error_details: None,
        };
        self.disk_ops.lock().unwrap().push(info.clone());
        info
    }

    fn pop_disk_fault(&self, op: &str) -> Option<SimFault> {
        let mut q = self.disk_faults.lock().unwrap();
        q.iter()
            .position(|(f_op, _)| f_op == op)
            .map(|pos| q.remove(pos).unwrap().1)
    }
}

#[async_trait]
impl CompanionInventorySource for SimNetworkProvider {
    async fn get_static_ips(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredStaticIp>> {
        let sips = self
            .sim_aws
            .inspect_static_ips_direct(&ctx.aws_account_id.0, &ctx.region);
        Ok(sips
            .into_iter()
            .map(|s| DiscoveredStaticIp {
                name: s.name,
                arn: s.arn,
                region: s.region,
                ip_address: s.ip_address,
                is_attached: s.attached_to.is_some(),
                attached_to: s.attached_to,
                tags: s.tags,
            })
            .collect())
    }

    async fn get_disks(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>> {
        let disks = self.inspect_disks_direct(&ctx.aws_account_id.0, &ctx.region);
        Ok(disks
            .into_iter()
            .map(|d| DiscoveredDisk {
                name: d.name,
                arn: d.arn,
                region: d.region,
                size_gb: d.size_gb,
                iops: Some(3000),
                state: d.state,
                is_attached: d.attached_to.is_some(),
                attached_to: d.attached_to,
                is_system_disk: false,
                is_auto_snapshot: false,
                tags: d.tags,
            })
            .collect())
    }

    async fn get_instance_snapshots(
        &self,
        _ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>> {
        Ok(Vec::new())
    }

    async fn get_key_pairs(&self, _ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredKeyPair>> {
        Ok(Vec::new())
    }
}

#[async_trait]
impl DiskMutationClient for SimNetworkProvider {
    async fn create_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        availability_zone: &str,
        size_gb: i32,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        self.disk_calls
            .lock()
            .unwrap()
            .push(("CreateDisk".to_string(), disk_name.to_string()));
        let fault = self.pop_disk_fault("CreateDisk");
        if let Some(ref f) = fault {
            if !f.is_post_commit() {
                return Err(f.to_core_error("CreateDisk"));
            }
        }
        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            disk_name.to_string(),
        );
        {
            let mut disks = self.disks.lock().unwrap();
            if disks.contains_key(&key) {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!("disk {disk_name} already exists"),
                ));
            }
            disks.insert(
                key,
                SimDiskRecord {
                    name: disk_name.to_string(),
                    arn: format!(
                        "arn:aws:lightsail:{}:{}:Disk/{disk_name}",
                        ctx.region, ctx.aws_account_id
                    ),
                    region: ctx.region.clone(),
                    availability_zone: availability_zone.to_string(),
                    size_gb,
                    state: "available".to_string(),
                    attached_to: None,
                    tags: tags.clone(),
                },
            );
        }
        let op = self.next_op("CreateDisk", disk_name, now);
        if let Some(f) = fault {
            return Err(f.to_core_error("CreateDisk"));
        }
        Ok(vec![op])
    }

    async fn attach_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        instance_name: &str,
        _disk_path: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        self.disk_calls
            .lock()
            .unwrap()
            .push(("AttachDisk".to_string(), disk_name.to_string()));
        let fault = self.pop_disk_fault("AttachDisk");
        if let Some(ref f) = fault {
            if !f.is_post_commit() {
                return Err(f.to_core_error("AttachDisk"));
            }
        }
        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            disk_name.to_string(),
        );
        {
            let mut disks = self.disks.lock().unwrap();
            let Some(disk) = disks.get_mut(&key) else {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    format!("disk {disk_name} not found"),
                ));
            };
            disk.attached_to = Some(instance_name.to_string());
            disk.state = "in_use".to_string();
        }
        let op = self.next_op("AttachDisk", disk_name, now);
        if let Some(f) = fault {
            return Err(f.to_core_error("AttachDisk"));
        }
        Ok(vec![op])
    }

    async fn detach_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        self.disk_calls
            .lock()
            .unwrap()
            .push(("DetachDisk".to_string(), disk_name.to_string()));
        let fault = self.pop_disk_fault("DetachDisk");
        if let Some(ref f) = fault {
            if !f.is_post_commit() {
                return Err(f.to_core_error("DetachDisk"));
            }
        }
        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            disk_name.to_string(),
        );
        {
            let mut disks = self.disks.lock().unwrap();
            let Some(disk) = disks.get_mut(&key) else {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    format!("disk {disk_name} not found"),
                ));
            };
            disk.attached_to = None;
            disk.state = "available".to_string();
        }
        let op = self.next_op("DetachDisk", disk_name, now);
        if let Some(f) = fault {
            return Err(f.to_core_error("DetachDisk"));
        }
        Ok(vec![op])
    }

    async fn delete_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        _force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        self.disk_calls
            .lock()
            .unwrap()
            .push(("DeleteDisk".to_string(), disk_name.to_string()));
        let fault = self.pop_disk_fault("DeleteDisk");
        if let Some(ref f) = fault {
            if !f.is_post_commit() {
                return Err(f.to_core_error("DeleteDisk"));
            }
        }
        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            disk_name.to_string(),
        );
        {
            let mut disks = self.disks.lock().unwrap();
            if disks.remove(&key).is_none() {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    format!("disk {disk_name} not found"),
                ));
            }
        }
        let op = self.next_op("DeleteDisk", disk_name, now);
        if let Some(f) = fault {
            return Err(f.to_core_error("DeleteDisk"));
        }
        Ok(vec![op])
    }
}

#[async_trait]
impl LightsailClient for SimNetworkProvider {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>> {
        self.sim_aws.get_regions(ctx).await
    }
    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>> {
        self.sim_aws.get_bundles(ctx).await
    }
    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        self.sim_aws.get_blueprints(ctx).await
    }
    async fn get_instances(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        self.sim_aws.get_instances(ctx).await
    }
    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        self.sim_aws.get_instance(ctx, name).await
    }
    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<InstancePowerState> {
        self.sim_aws.get_instance_state(ctx, name).await
    }
    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>> {
        self.sim_aws.get_instance_port_states(ctx, name).await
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
        self.sim_aws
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
        let mut ops = self
            .sim_aws
            .get_operations_for_resource(ctx, resource_name)
            .await
            .unwrap_or_default();
        let disk_ops: Vec<_> = self
            .disk_ops
            .lock()
            .unwrap()
            .iter()
            .filter(|o| o.resource_name == resource_name)
            .cloned()
            .collect();
        ops.extend(disk_ops);
        Ok(ops)
    }
    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo> {
        if let Some(op) = self
            .disk_ops
            .lock()
            .unwrap()
            .iter()
            .find(|o| o.id == operation_id)
            .cloned()
        {
            return Ok(op);
        }
        self.sim_aws.get_operation(ctx, operation_id).await
    }
    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails> {
        self.sim_aws
            .get_instance_access_details(ctx, instance_name, protocol)
            .await
    }
    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &cp_core::CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws.create_instances(ctx, spec).await
    }
    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws
            .delete_instance(ctx, instance_name, force_delete_add_ons)
            .await
    }
    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws.start_instance(ctx, instance_name).await
    }
    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws.stop_instance(ctx, instance_name).await
    }
    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws.reboot_instance(ctx, instance_name).await
    }
    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws
            .set_ip_address_type(ctx, resource_name, ip_address_type)
            .await
    }
    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws
            .put_instance_public_ports(ctx, instance_name, ports)
            .await
    }
    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws.allocate_static_ip(ctx, static_ip_name).await
    }
    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws
            .attach_static_ip(ctx, static_ip_name, instance_name)
            .await
    }
    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws.detach_static_ip(ctx, static_ip_name).await
    }
    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws.release_static_ip(ctx, static_ip_name).await
    }
    async fn create_key_pair(
        &self,
        ctx: &CloudCallContext,
        key_pair_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<(
        String,
        Option<cp_providers::aws::credentials::Zeroizing<String>>,
    )> {
        self.sim_aws.create_key_pair(ctx, key_pair_name, tags).await
    }
    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()> {
        self.sim_aws.delete_key_pair(ctx, key_pair_name).await
    }
    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws
            .create_instance_snapshot(ctx, instance_name, snapshot_name, tags)
            .await
    }
    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws
            .delete_instance_snapshot(ctx, snapshot_name)
            .await
    }
    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim_aws.tag_resource(ctx, resource_name, tags).await
    }
}

pub struct TokenMapAuthenticator {
    pub tokens: Mutex<BTreeMap<String, AuthPrincipal>>,
}

impl TokenMapAuthenticator {
    pub fn new() -> Self {
        Self {
            tokens: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn insert(&self, token: &str, principal: AuthPrincipal) {
        self.tokens
            .lock()
            .unwrap()
            .insert(token.to_string(), principal);
    }
}

#[async_trait]
impl AuthAuthenticator for TokenMapAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let PresentedCredential::BearerToken(tok) = credential else {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "Bearer token required in test harness",
            ));
        };
        let guard = self.tokens.lock().unwrap();
        let principal = guard
            .get(tok)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "invalid bearer token"))?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

pub fn make_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    last_reauth_at: Option<DateTime<Utc>>,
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
        last_reauth_at,
    }
}

pub fn make_api_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    scopes: Vec<String>,
    last_reauth_at: Option<DateTime<Utc>>,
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
        scopes,
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at,
    }
}

pub struct HttpReply {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

pub async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer_token: &str,
    extra_headers: &[(&str, &str)],
    json_body: Option<&Value>,
) -> HttpReply {
    let mut stream = TcpStream::connect(addr).await.expect("connect test server");
    let body_bytes = json_body
        .map(|v| serde_json::to_vec(v).expect("serialize body"))
        .unwrap_or_default();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer {bearer_token}\r\n"
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if json_body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));

    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await.expect("write body");
    }
    stream.flush().await.expect("flush");

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .expect("read status");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .expect("parse status");

    let mut headers = BTreeMap::new();
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read header");
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "content-length" {
                content_len = val.parse::<usize>().ok();
            }
            headers.insert(kl, val);
        }
    }

    let raw_body = if let Some(len) = content_len {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await.expect("read exact body");
        String::from_utf8_lossy(&buf).to_string()
    } else {
        let mut buf = String::new();
        reader.read_to_string(&mut buf).await.expect("read body");
        buf
    };

    let body = if raw_body.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&raw_body).unwrap_or(Value::String(raw_body))
    };

    HttpReply {
        status,
        headers,
        body,
    }
}

pub struct D05Seed {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub user_no_sip_id: UserId,
    pub account_id: AccountId,
    pub ungranted_account_id: AccountId,
    pub inst_a1_id: InstanceId,
    pub inst_a2_id: InstanceId,
    pub inst_a_west_id: InstanceId,
    pub inst_a_ipv6_id: InstanceId,
    pub inst_b1_id: InstanceId,
}

pub async fn seed_d05_fixture(
    admin_pool: &PgPool,
    sim_aws: &SimAwsSuite,
    now: DateTime<Utc>,
) -> anyhow::Result<D05Seed> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let user_no_sip_id = UserId::new_v4();
    let account_id = AccountId(Uuid::new_v4());
    let ungranted_account_id = AccountId(Uuid::new_v4());

    let inst_a1_id = InstanceId(Uuid::new_v4());
    let inst_a2_id = InstanceId(Uuid::new_v4());
    let inst_a_west_id = InstanceId(Uuid::new_v4());
    let inst_a_ipv6_id = InstanceId(Uuid::new_v4());
    let inst_b1_id = InstanceId(Uuid::new_v4());

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'admin_d05', 'admin_d05@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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
        (user_a_id, "user_a_d05", "member"),
        (user_b_id, "user_b_d05", "member"),
        (readonly_id, "readonly_d05", "readonly"),
        (user_no_sip_id, "user_nosip_d05", "member"),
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
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, account_group, created_by_user_id)
         VALUES ($1, '111122223333', 'shared-d05-prod', 'prod', $2),
                ($3, '444455556666', 'private-d05-ops', 'ops', $2)",
    )
    .bind(account_id.0)
    .bind(admin_id.0)
    .bind(ungranted_account_id.0)
    .execute(&mut *tx)
    .await?;

    for (uid, actions, regions) in [
        (
            user_a_id,
            vec![
                "create",
                "start",
                "stop",
                "reboot",
                "static_ip",
                "firewall",
                "dns",
                "destroy",
            ],
            vec!["us-east-1".to_string(), "us-west-2".to_string()],
        ),
        (
            user_b_id,
            vec!["create", "start", "stop", "reboot", "static_ip", "destroy"],
            vec!["us-east-1".to_string()],
        ),
        (
            readonly_id,
            vec!["static_ip"],
            vec!["us-east-1".to_string()],
        ),
        (
            user_no_sip_id,
            vec!["create", "start", "stop"],
            vec!["us-east-1".to_string()],
        ),
    ] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, status, granted_by_user_id)
             VALUES ($1, $2, $3, $4, 'active', $5)",
        )
        .bind(uid.0)
        .bind(account_id.0)
        .bind(actions)
        .bind(regions)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    let inst_specs = [
        (
            inst_a1_id,
            user_a_id,
            "us-east-1",
            "us-east-1a",
            "cp-a1-east1a",
            "dualstack",
            "nano_3_0",
            Some("198.51.100.11"),
            vec![],
        ),
        (
            inst_a2_id,
            user_a_id,
            "us-east-1",
            "us-east-1b",
            "cp-a2-east1b",
            "dualstack",
            "nano_3_0",
            Some("198.51.100.12"),
            vec![],
        ),
        (
            inst_a_west_id,
            user_a_id,
            "us-west-2",
            "us-west-2a",
            "cp-a-west2a",
            "dualstack",
            "nano_3_0",
            Some("198.51.100.13"),
            vec![],
        ),
        (
            inst_a_ipv6_id,
            user_a_id,
            "us-east-1",
            "us-east-1a",
            "cp-a-ipv6",
            "ipv6",
            "nano_ipv6_3_0",
            None,
            vec!["2001:db8::14"],
        ),
        (
            inst_b1_id,
            user_b_id,
            "us-east-1",
            "us-east-1a",
            "cp-b1-east1a",
            "dualstack",
            "nano_3_0",
            Some("198.51.100.21"),
            vec![],
        ),
    ];

    for (iid, owner, reg, az, cname, ip_type, bundle, pub_v4, ipv6s) in inst_specs {
        let arn = format!("arn:aws:lightsail:{reg}:111122223333:Instance/{cname}");
        let v6_strs: Vec<String> = ipv6s.iter().map(|s| (*s).to_string()).collect();
        sqlx::query(
            r#"
            INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, platform, blueprint_id,
                bundle_id, power_state, lifecycle_state, ownership_status, ip_address_type,
                public_ipv4, ipv6_addresses
            )
            VALUES ($1, $2, $3, '111122223333', $4, $5, $6, $6, $7, 1, 'linux', 'ubuntu_24_04',
                    $8, 'running', 'active', 'assigned', $9, $10::inet, $11::text[]::inet[])
            "#,
        )
        .bind(iid.0)
        .bind(account_id.0)
        .bind(owner.0)
        .bind(reg)
        .bind(az)
        .bind(cname)
        .bind(&arn)
        .bind(bundle)
        .bind(ip_type)
        .bind(pub_v4)
        .bind(&v6_strs)
        .execute(&mut *tx)
        .await?;

        let sim_ip_type = match ip_type {
            "ipv6" => IpAddressType::Ipv6,
            "ipv4" => IpAddressType::Ipv4,
            _ => IpAddressType::Dualstack,
        };
        sim_aws.seed_instance(
            "111122223333",
            LightsailInstanceInfo {
                name: cname.to_string(),
                arn,
                created_at: now - ChronoDuration::hours(1),
                region: reg.to_string(),
                availability_zone: az.to_string(),
                blueprint_id: "ubuntu_24_04".to_string(),
                bundle_id: bundle.to_string(),
                state: InstancePowerState::Running,
                ip_address_type: sim_ip_type,
                public_ipv4: pub_v4.map(|s| s.parse().unwrap()),
                private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(172, 26, 0, 10))),
                ipv6_addresses: ipv6s.iter().map(|s| s.parse().unwrap()).collect(),
                is_static_ip: false,
                monthly_transfer_gb: Some(1024),
                tags: BTreeMap::new(),
            },
        );
    }

    // Seed an active DNS binding on inst_a1 so DNS binding dependency hints are verified.
    let dns_prov_id = Uuid::new_v4();
    let dns_grant_id = Uuid::new_v4();
    let dns_binding_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO dns_providers (id, owner_user_id, is_admin_managed, provider_type, name, encrypted_secrets, key_version, nonce)
        VALUES ($1, $2, true, 'cloudflare', 'cf-test', '\x01'::bytea, 1, '\x02'::bytea)
        "#,
    )
    .bind(dns_prov_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO dns_zone_grants (id, dns_provider_id, tenant_user_id, zone_name, granted_by_user_id)
        VALUES ($1, $2, $3, 'example.test', $4)
        "#,
    )
    .bind(dns_grant_id)
    .bind(dns_prov_id)
    .bind(user_a_id.0)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO dns_bindings (
            id, tenant_user_id, cloud_account_id, instance_id, resource_generation,
            dns_provider_id, dns_zone_grant_id, fqdn, record_mode, status
        )
        VALUES ($1, $2, $3, $4, 1, $5, $6, 'app.example.test', 'dualstack', 'synced')
        "#,
    )
    .bind(dns_binding_id)
    .bind(user_a_id.0)
    .bind(account_id.0)
    .bind(inst_a1_id.0)
    .bind(dns_prov_id)
    .bind(dns_grant_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(D05Seed {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        user_no_sip_id,
        account_id,
        ungranted_account_id,
        inst_a1_id,
        inst_a2_id,
        inst_a_west_id,
        inst_a_ipv6_id,
        inst_b1_id,
    })
}

pub async fn spawn_d05_server(
    pools: &DbPools,
    provider: Arc<SimNetworkProvider>,
    auth: Arc<TokenMapAuthenticator>,
    clock: Arc<dyn Clock>,
) -> anyhow::Result<(
    SocketAddr,
    Arc<ComputeNetworkService>,
    tokio::task::JoinHandle<()>,
)> {
    let d05_repo = D05Repo::new(pools.app.clone());
    let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let c02_authz = C02AuthzService::new(c02_repo.clone(), RevocationBroadcaster::default());

    let svc = Arc::new(
        ComputeNetworkService::new(d05_repo, c02_repo, provider.clone(), clock.clone())
            .with_companions(provider.clone())
            .with_disk_client(provider)
            .with_mutation_timeout(Duration::from_millis(200)),
    );

    let d05_state = Arc::new(D05RouteState::new(Arc::clone(&svc), c02_authz));
    let bus = Arc::new(PgCommandBus::from_pools(pools).with_clock(clock));
    let c12_deps = C12CommandDeps::new(bus);

    let app_state = AppState::default().with_authenticator(auth);
    let router = with_request_id_layer(
        build_router(app_state)
            .layer(axum::Extension(d05_state))
            .layer(axum::Extension(c12_deps)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, router).await;
    });
    Ok((addr, svc, handle))
}

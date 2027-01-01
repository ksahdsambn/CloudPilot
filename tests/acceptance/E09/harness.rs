use crate::bench_core::{SeedPlan, BENCH_BUNDLES, BENCH_REGIONS};
use anyhow::Context as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cloudpilot::runtime::{
    serve_on_listener, AppRuntime, CancellationToken, RuntimeConfig, RuntimeExtendedProviders,
    RuntimeProviders,
};
use cp_core::{
    CloudCallContext, CoreError, CoreResult, CreateLightsailInstanceSpec, ErrorCode,
    InstancePowerState, IpAddressType, LightsailAccessDetails, LightsailBlueprintInfo,
    LightsailBundleInfo, LightsailClient, LightsailInstanceInfo, LightsailMetricDatapoint,
    LightsailOperationInfo, LightsailPortInfo, LightsailRegionInfo,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_http::common::async_trait;
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::{MetricSeriesMode, SimAwsSuite, SimClock, SimFault};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgConnection, PgPool};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

static E09_ISOLATION_SEM: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub async fn acquire_e09_slot() -> tokio::sync::SemaphorePermit<'static> {
    E09_ISOLATION_SEM
        .acquire()
        .await
        .expect("E09 isolation semaphore")
}

pub const TEST_ADMIN_PW: &str = "cp_e09_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e09_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e09_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e09_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e09_system_pw";

const BENCH_PASSWORD_ARGON2ID: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$Y2xvdWRwaWxvdGJlbmNo$8w4tY2xvdWRwaWxvdGJlbmNoaGFzaHZhbHVlMDAx";

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests dir has repo root parent")
        .to_path_buf()
}

pub fn sha256_bytes(input: &str) -> Vec<u8> {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let msg = input.as_bytes();
    let bit_len = (msg.len() as u64) * 8;
    let mut padded = Vec::with_capacity(msg.len() + 72);
    padded.extend_from_slice(msg);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = Vec::with_capacity(32);
    for word in h {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

pub struct EphemeralPg {
    container_name: Option<String>,
    pub admin_url: String,
    host_port: String,
    db_name: String,
}

impl EphemeralPg {
    pub async fn start() -> anyhow::Result<Self> {
        let container_name = format!("cp-e09-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E09",
                "--label",
                "com.cloudpilot.ephemeral=true",
                "--shm-size=512m",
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
                "max_connections=150",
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
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }

        std::mem::forget(guard);
        Ok(Self {
            container_name: Some(container_name),
            admin_url,
            host_port,
            db_name,
        })
    }

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
        let mut last_err = None;
        for attempt in 0..5 {
            match connect_pool_with_hygiene(
                &DbPoolConfig::new(&self.admin_url)
                    .with_min_connections(1)
                    .with_max_connections(8),
            )
            .await
            {
                Ok(admin_pool) => match run_migrations(&admin_pool).await {
                    Ok(()) => {
                        self.provision_role_passwords(&admin_pool).await?;
                        return Ok(admin_pool);
                    }
                    Err(err) => {
                        admin_pool.close().await;
                        last_err = Some(anyhow::anyhow!("{err}"));
                    }
                },
                Err(err) => {
                    last_err = Some(anyhow::anyhow!("{err}"));
                }
            }
            if attempt < 4 {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("connect_admin_and_migrate failed")))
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

    pub fn role_url(&self, role: DbRole, password: &str) -> String {
        format!(
            "postgres://{}:{password}@{}/{}",
            role.pg_role_name(),
            self.host_port,
            self.db_name
        )
    }

    pub fn pools_config(&self, app_max_connections: u32) -> DbPoolsConfig {
        let mut cfg = DbPoolsConfig::from_urls(
            self.role_url(DbRole::Migrator, TEST_MIGRATOR_PW),
            self.role_url(DbRole::App, TEST_APP_PW),
            self.role_url(DbRole::Scanner, TEST_SCANNER_PW),
            self.role_url(DbRole::System, TEST_SYSTEM_PW),
        );
        cfg.app.max_connections = app_max_connections;
        cfg
    }

    pub async fn cleanup(self) {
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

pub struct SimLightsailBenchClient {
    pub sim: Arc<SimAwsSuite>,
    pub simulated_delay: Duration,
    pace_gate: Option<Arc<Mutex<tokio::time::Instant>>>,
    pace_interval: Duration,
    pub outage: AtomicBool,
    pub throttle_every_n: AtomicU64,
    pub metric_calls: AtomicU64,
    pub sync_calls: AtomicU64,
    pub power_calls: AtomicU64,
    pub throttled_calls: AtomicU64,
    pub outage_calls: AtomicU64,
}

impl SimLightsailBenchClient {
    pub fn new(sim: Arc<SimAwsSuite>, simulated_delay: Duration, max_rps: Option<f64>) -> Self {
        let (pace_gate, pace_interval) = match max_rps {
            Some(rps) if rps > 0.0 => (
                Some(Arc::new(Mutex::new(tokio::time::Instant::now()))),
                Duration::from_secs_f64(1.0 / rps),
            ),
            _ => (None, Duration::ZERO),
        };
        Self {
            sim,
            simulated_delay,
            pace_gate,
            pace_interval,
            outage: AtomicBool::new(false),
            throttle_every_n: AtomicU64::new(0),
            metric_calls: AtomicU64::new(0),
            sync_calls: AtomicU64::new(0),
            power_calls: AtomicU64::new(0),
            throttled_calls: AtomicU64::new(0),
            outage_calls: AtomicU64::new(0),
        }
    }

    async fn pace_and_check_fault(&self, op: &str) -> CoreResult<()> {
        if let Some(ref gate) = self.pace_gate {
            let mut next_slot = gate.lock().await;
            let now = tokio::time::Instant::now();
            let scheduled = if *next_slot > now { *next_slot } else { now };
            *next_slot = scheduled + self.pace_interval;
            drop(next_slot);
            if scheduled > now {
                tokio::time::sleep_until(scheduled).await;
            }
        }
        if !self.simulated_delay.is_zero() {
            tokio::time::sleep(self.simulated_delay).await;
        }
        if self.outage.load(Ordering::Relaxed) {
            self.outage_calls.fetch_add(1, Ordering::Relaxed);
            return Err(CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("simulated outage on {op}"),
            ));
        }
        let n = self.throttle_every_n.load(Ordering::Relaxed);
        let seq = self.metric_calls.load(Ordering::Relaxed)
            + self.sync_calls.load(Ordering::Relaxed)
            + self.power_calls.load(Ordering::Relaxed);
        if n > 0 && seq.is_multiple_of(n) {
            self.throttled_calls.fetch_add(1, Ordering::Relaxed);
            return Err(SimFault::Throttle.to_core_error(op));
        }
        Ok(())
    }
}

#[async_trait]
impl LightsailClient for SimLightsailBenchClient {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>> {
        self.sim.get_regions(ctx).await
    }

    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>> {
        self.sim.get_bundles(ctx).await
    }

    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        self.sim.get_blueprints(ctx).await
    }

    async fn get_instances(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        self.sim.get_instances(ctx).await
    }

    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        self.sync_calls.fetch_add(1, Ordering::Relaxed);
        self.pace_and_check_fault("get_instance").await?;
        self.sim.get_instance(ctx, name).await
    }

    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<InstancePowerState> {
        self.sim.get_instance_state(ctx, name).await
    }

    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>> {
        self.sim.get_instance_port_states(ctx, name).await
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
        self.metric_calls.fetch_add(1, Ordering::Relaxed);
        self.pace_and_check_fault("get_instance_metric_data")
            .await?;
        self.sim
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
        self.sim
            .get_operations_for_resource(ctx, resource_name)
            .await
    }

    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo> {
        self.sim.get_operation(ctx, operation_id).await
    }

    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails> {
        self.sim
            .get_instance_access_details(ctx, instance_name, protocol)
            .await
    }

    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim.create_instances(ctx, spec).await
    }

    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim
            .delete_instance(ctx, instance_name, force_delete_add_ons)
            .await
    }

    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.power_calls.fetch_add(1, Ordering::Relaxed);
        self.pace_and_check_fault("start_instance").await?;
        self.sim.start_instance(ctx, instance_name).await
    }

    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.power_calls.fetch_add(1, Ordering::Relaxed);
        self.pace_and_check_fault("stop_instance").await?;
        self.sim.stop_instance(ctx, instance_name).await
    }

    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.power_calls.fetch_add(1, Ordering::Relaxed);
        self.pace_and_check_fault("reboot_instance").await?;
        self.sim.reboot_instance(ctx, instance_name).await
    }

    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim
            .set_ip_address_type(ctx, resource_name, ip_address_type)
            .await
    }

    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim
            .put_instance_public_ports(ctx, instance_name, ports)
            .await
    }

    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim.allocate_static_ip(ctx, static_ip_name).await
    }

    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim
            .attach_static_ip(ctx, static_ip_name, instance_name)
            .await
    }

    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim.detach_static_ip(ctx, static_ip_name).await
    }

    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim.release_static_ip(ctx, static_ip_name).await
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
        self.sim.create_key_pair(ctx, key_pair_name, tags).await
    }

    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()> {
        self.sim.delete_key_pair(ctx, key_pair_name).await
    }

    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim
            .create_instance_snapshot(ctx, instance_name, snapshot_name, tags)
            .await
    }

    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim.delete_instance_snapshot(ctx, snapshot_name).await
    }

    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.sim.tag_resource(ctx, resource_name, tags).await
    }
}

pub fn seed_sim_instances(sim: &SimAwsSuite, plan: &SeedPlan) {
    let created = plan.manifest.fixed_clock_utc - ChronoDuration::days(35);
    for inst in &plan.manifest.instances {
        let info = LightsailInstanceInfo {
            name: inst.cloud_name.clone(),
            arn: inst.arn.clone(),
            created_at: created,
            region: inst.region.clone(),
            availability_zone: inst.availability_zone.clone(),
            blueprint_id: inst.blueprint_id.clone(),
            bundle_id: inst.bundle_id.clone(),
            state: InstancePowerState::Running,
            ip_address_type: IpAddressType::Dualstack,
            public_ipv4: inst
                .public_ipv4
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok()),
            private_ipv4: Some(
                inst.private_ipv4
                    .parse::<IpAddr>()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            ),
            ipv6_addresses: Vec::new(),
            is_static_ip: false,
            monthly_transfer_gb: Some(1000),
            tags: BTreeMap::new(),
        };
        sim.seed_instance(&inst.aws_account_id, info);
        sim.set_metric_mode(
            &inst.aws_account_id,
            &inst.region,
            &inst.cloud_name,
            "NetworkIn",
            MetricSeriesMode::Normal {
                bytes_per_bucket: (inst.base_hourly_bytes_in / 12) as f64,
            },
        );
        sim.set_metric_mode(
            &inst.aws_account_id,
            &inst.region,
            &inst.cloud_name,
            "NetworkOut",
            MetricSeriesMode::Normal {
                bytes_per_bucket: (inst.base_hourly_bytes_out / 12) as f64,
            },
        );
    }
}

pub async fn seed_bench_plan(
    admin_pool: &PgPool,
    plan: &SeedPlan,
    seed_hourly_and_buckets: bool,
    seed_daily_rollups: bool,
) -> anyhow::Result<()> {
    let mut tx = admin_pool.begin().await.context("begin seed tx")?;
    let admin_id = plan.manifest.users[0].id;
    let clock = plan.manifest.fixed_clock_utc;
    let billing_month = plan.manifest.billing_period_month;

    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true),
                set_config('app.system_scope', '', true)",
    )
    .bind(admin_id.to_string())
    .execute(&mut *tx)
    .await?;

    // 1. Catalog
    let eq_groups = [
        (
            "nano_3_0",
            "Lightsail Nano 512MB",
            2i32,
            512i32,
            20i32,
            1_000_000_000_000i64,
        ),
        (
            "micro_3_0",
            "Lightsail Micro 1GB",
            2,
            1024,
            40,
            2_000_000_000_000,
        ),
        (
            "small_3_0",
            "Lightsail Small 2GB",
            2,
            2048,
            60,
            3_000_000_000_000,
        ),
        (
            "medium_3_0",
            "Lightsail Medium 4GB",
            2,
            4096,
            80,
            4_000_000_000_000,
        ),
    ];
    for (key, desc, vcpu, ram, disk, transfer) in eq_groups {
        sqlx::query(
            "INSERT INTO bundle_equivalence_groups
             (group_key, description, vcpu_count, ram_mb, disk_gb, base_transfer_bytes)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (group_key) DO NOTHING",
        )
        .bind(key)
        .bind(desc)
        .bind(vcpu)
        .bind(ram)
        .bind(disk)
        .bind(transfer)
        .execute(&mut *tx)
        .await?;
    }

    for &region in BENCH_REGIONS {
        let half = matches!(region, "ap-southeast-2" | "ap-east-1");
        let mult_bps = if half { 5000i32 } else { 10000i32 };
        for &(bundle_id, eq_key, cpu, price, base_xfer) in BENCH_BUNDLES {
            let regional_xfer = if half { base_xfer / 2 } else { base_xfer };
            sqlx::query(
                "INSERT INTO lightsail_catalog_bundles
                 (region, bundle_id, equivalence_group_key, name, cpu_count, ram_size_gb, disk_size_gb,
                  monthly_transfer_bytes, regional_multiplier_bps, price_amount, currency, price_source,
                  supported_platforms, is_active)
                 VALUES ($1, $2, $3, $4, $5, 1.000, 40, $6, $7, $8::numeric, 'USD', 'aws_catalog',
                         ARRAY['linux'], true)
                 ON CONFLICT (region, bundle_id) DO NOTHING",
            )
            .bind(region)
            .bind(bundle_id)
            .bind(eq_key)
            .bind(bundle_id)
            .bind(cpu)
            .bind(regional_xfer)
            .bind(mult_bps)
            .bind(price)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "INSERT INTO lightsail_catalog_blueprints
             (region, blueprint_id, name, platform, blueprint_type, min_power, is_active)
             VALUES ($1, 'ubuntu_24_04', 'Ubuntu 24.04 LTS', 'linux', 'os', 0, true)
             ON CONFLICT (region, blueprint_id) DO NOTHING",
        )
        .bind(region)
        .execute(&mut *tx)
        .await?;
    }

    // 2. Users + sessions + API tokens (with mfa_enrolled matching mfa_required so super_admin works)
    let mut ids = Vec::with_capacity(plan.manifest.users.len());
    let mut ext_ids = Vec::with_capacity(plan.manifest.users.len());
    let mut usernames = Vec::with_capacity(plan.manifest.users.len());
    let mut emails = Vec::with_capacity(plan.manifest.users.len());
    let mut roles = Vec::with_capacity(plan.manifest.users.len());
    let mut pw_hashes = Vec::with_capacity(plan.manifest.users.len());
    let mut mfa_reqs = Vec::with_capacity(plan.manifest.users.len());
    for u in &plan.manifest.users {
        ids.push(u.id);
        ext_ids.push(u.external_id);
        usernames.push(u.username.as_str());
        emails.push(u.email.as_str());
        roles.push(u.role.as_str());
        pw_hashes.push(BENCH_PASSWORD_ARGON2ID);
        mfa_reqs.push(u.role == "super_admin");
    }

    sqlx::query(
        "INSERT INTO users
         (id, external_id, username, email, display_name, role, status, password_hash,
          mfa_required, mfa_enrolled, token_version, iana_timezone, created_at, updated_at)
         SELECT u_id, ext_id, uname, email, uname, r, 'active', pw, mfa, mfa, 1, 'UTC', $9, $9
         FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::boolean[])
         AS t(u_id, ext_id, uname, email, uname2, r, pw, mfa)",
    )
    .bind(&ids)
    .bind(&ext_ids)
    .bind(&usernames)
    .bind(&emails)
    .bind(&usernames)
    .bind(&roles)
    .bind(&pw_hashes)
    .bind(&mfa_reqs)
    .bind(clock)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO system_bootstrap_state
         (singleton_id, is_initialized, initialized_at, initialized_user_id, updated_at)
         VALUES (1, true, $1, $2, $1)
         ON CONFLICT (singleton_id) DO UPDATE SET
             is_initialized = true,
             initialized_at = EXCLUDED.initialized_at,
             initialized_user_id = EXCLUDED.initialized_user_id,
             updated_at = EXCLUDED.updated_at",
    )
    .bind(clock)
    .bind(admin_id)
    .execute(&mut *tx)
    .await?;

    let expires_at = clock + ChronoDuration::days(365);
    let n_users = plan.manifest.users.len();
    let mut sess_ids = Vec::with_capacity(n_users);
    let mut sess_uids = Vec::with_capacity(n_users);
    let mut sess_hashes = Vec::with_capacity(n_users);
    let mut csrf_hashes = Vec::with_capacity(n_users);
    let mut tok_ids = Vec::with_capacity(n_users);
    let mut tok_ext_ids = Vec::with_capacity(n_users);
    let mut tok_prefixes = Vec::with_capacity(n_users);
    let mut tok_hashes = Vec::with_capacity(n_users);
    let mut tok_names = Vec::with_capacity(n_users);

    let mut tok_scopes: Vec<Vec<&str>> = Vec::with_capacity(n_users);

    for u in &plan.manifest.users {
        sess_ids.push(Uuid::new_v4());
        sess_uids.push(u.id);
        sess_hashes.push(sha256_bytes(&u.session_token));
        csrf_hashes.push(sha256_bytes(&u.csrf_token));

        tok_ids.push(Uuid::new_v4());
        tok_ext_ids.push(Uuid::new_v4());
        tok_prefixes.push(u.api_token_prefix.as_str());
        tok_hashes.push(sha256_bytes(&u.api_token));
        tok_names.push(format!("bench-token-{}", u.index));
        let scopes = match u.role.as_str() {
            "super_admin" => vec!["*"],
            "member" => vec![
                "read",
                "instances:read",
                "instances:write",
                "traffic:read",
                "jobs:read",
            ],
            _ => vec!["read", "instances:read", "traffic:read"],
        };
        tok_scopes.push(scopes);
    }

    sqlx::query(
        "INSERT INTO user_sessions
         (id, user_id, session_token_hash, csrf_secret_hash, token_version, device_label,
          user_agent, last_reauth_at, last_seen_at, expires_at, created_at)
         SELECT sid, uid, shash, chash, 1, 'cp-bench', 'cp-bench/1.0', $5, $5, $6, $5
         FROM UNNEST($1::uuid[], $2::uuid[], $3::bytea[], $4::bytea[]) AS t(sid, uid, shash, chash)",
    )
    .bind(&sess_ids)
    .bind(&sess_uids)
    .bind(&sess_hashes)
    .bind(&csrf_hashes)
    .bind(clock)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    let tok_name_refs: Vec<&str> = tok_names.iter().map(String::as_str).collect();
    let tok_scope_strs: Vec<String> = tok_scopes.iter().map(|s| s.join(",")).collect();
    let tok_scope_refs: Vec<&str> = tok_scope_strs.iter().map(String::as_str).collect();
    sqlx::query(
        "INSERT INTO api_tokens
         (id, external_id, user_id, name, token_prefix, token_hash, scopes, rate_limit_rpm,
          user_token_version, expires_at, created_at)
         SELECT tid, ext, uid, nm, pfx, thash, string_to_array(scp, ','), 60000, 1, $8, $7
         FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::text[], $5::text[], $6::bytea[], $9::text[])
         AS t(tid, ext, uid, nm, pfx, thash, scp)",
    )
    .bind(&tok_ids)
    .bind(&tok_ext_ids)
    .bind(&sess_uids)
    .bind(&tok_name_refs)
    .bind(&tok_prefixes)
    .bind(&tok_hashes)
    .bind(clock)
    .bind(expires_at)
    .bind(&tok_scope_refs)
    .execute(&mut *tx)
    .await?;

    // 3. Cloud accounts + active credential bindings + grants + quotas
    let n_acc = plan.manifest.accounts.len();
    let mut acc_ids = Vec::with_capacity(n_acc);
    let mut acc_ext = Vec::with_capacity(n_acc);
    let mut aws_ids = Vec::with_capacity(n_acc);
    let mut aliases = Vec::with_capacity(n_acc);
    let mut cred_ids = Vec::with_capacity(n_acc);
    for a in &plan.manifest.accounts {
        acc_ids.push(a.id);
        acc_ext.push(a.external_id);
        aws_ids.push(a.aws_account_id.as_str());
        aliases.push(a.alias.as_str());
        cred_ids.push(Uuid::new_v4());
    }

    sqlx::query(
        "INSERT INTO cloud_accounts
         (id, external_id, aws_account_id, alias, account_group, is_enabled, sync_interval_seconds,
          last_sync_succeeded_at, created_by_user_id, created_at, updated_at)
         SELECT aid, ext, aws, al, 'bench', true, 1800, $5, $6, $5, $5
         FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[]) AS t(aid, ext, aws, al)",
    )
    .bind(&acc_ids)
    .bind(&acc_ext)
    .bind(&aws_ids)
    .bind(&aliases)
    .bind(clock)
    .bind(admin_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_credential_bindings
         (id, cloud_account_id, auth_mode, label, access_key_id_masked, encrypted_secret_payload,
          key_version, nonce, credential_version, status, created_by_user_id, created_at, updated_at)
         SELECT cid, aid, 'access_key', 'bench-cred', 'AKIA****BENCH', E'\\x01020304'::bytea,
                1, E'\\x0102030405060708090a0b0c'::bytea, 1, 'active', $3, $4, $4
         FROM UNNEST($1::uuid[], $2::uuid[]) AS t(cid, aid)",
    )
    .bind(&cred_ids)
    .bind(&acc_ids)
    .bind(admin_id)
    .bind(clock)
    .execute(&mut *tx)
    .await?;

    let user_roles: std::collections::HashMap<Uuid, &str> = plan
        .manifest
        .users
        .iter()
        .map(|u| (u.id, u.role.as_str()))
        .collect();
    let mut g_ids = Vec::with_capacity(plan.grants.len());
    let mut g_users = Vec::with_capacity(plan.grants.len());
    let mut g_accts = Vec::with_capacity(plan.grants.len());
    let mut g_is_ro = Vec::with_capacity(plan.grants.len());
    for g in &plan.grants {
        g_ids.push(g.id);
        g_users.push(g.tenant_user_id);
        g_accts.push(g.cloud_account_id);
        g_is_ro.push(user_roles.get(&g.tenant_user_id).copied() == Some("readonly"));
    }

    sqlx::query(
        "INSERT INTO user_account_grants
         (id, tenant_user_id, cloud_account_id, allowed_actions, status, grant_version, granted_by_user_id, created_at, updated_at)
         SELECT gid, uid, aid,
                CASE WHEN is_ro THEN '{}'::text[] ELSE ARRAY['start','stop','reboot','refresh'] END,
                'active', 1, $5, $6, $6
         FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::boolean[]) AS t(gid, uid, aid, is_ro)",
    )
    .bind(&g_ids)
    .bind(&g_users)
    .bind(&g_accts)
    .bind(&g_is_ro)
    .bind(admin_id)
    .bind(clock)
    .execute(&mut *tx)
    .await?;

    let user_ids_vec: Vec<Uuid> = plan.manifest.users.iter().map(|u| u.id).collect();
    sqlx::query(
        "INSERT INTO user_quotas
         (tenant_user_id, max_instances, max_daily_creates, monthly_traffic_bytes, monthly_cost_limit,
          cost_currency, max_daily_ip_rotations, max_ddns_bindings, can_destroy, can_auto_destroy,
          updated_by_user_id, updated_at)
         SELECT uid, 500, 100, 100000000000000, 5000.000000, 'USD', 100, 100, true, false, $2, $3
         FROM UNNEST($1::uuid[]) AS t(uid)",
    )
    .bind(&user_ids_vec)
    .bind(admin_id)
    .bind(clock)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO user_quota_counters
         (tenant_user_id, active_instances_count, daily_create_utc_date, daily_ip_rot_utc_date,
          budget_month, budget_currency, updated_at)
         SELECT uid, 10, $2, $2, $3, 'USD', $4
         FROM UNNEST($1::uuid[]) AS t(uid)",
    )
    .bind(&user_ids_vec)
    .bind(clock.date_naive())
    .bind(billing_month)
    .bind(clock)
    .execute(&mut *tx)
    .await?;

    // 4. Instances
    let cloud_created = clock - ChronoDuration::days(35);
    let n_inst = plan.manifest.instances.len();
    let mut i_ids = Vec::with_capacity(n_inst);
    let mut i_ext = Vec::with_capacity(n_inst);
    let mut i_acc = Vec::with_capacity(n_inst);
    let mut i_uid = Vec::with_capacity(n_inst);
    let mut i_aws = Vec::with_capacity(n_inst);
    let mut i_reg = Vec::with_capacity(n_inst);
    let mut i_az = Vec::with_capacity(n_inst);
    let mut i_cn = Vec::with_capacity(n_inst);
    let mut i_da = Vec::with_capacity(n_inst);
    let mut i_arn = Vec::with_capacity(n_inst);
    let mut i_bnd = Vec::with_capacity(n_inst);
    let mut i_eq = Vec::with_capacity(n_inst);
    let mut i_ipt = Vec::with_capacity(n_inst);
    let mut i_pub4: Vec<Option<String>> = Vec::with_capacity(n_inst);
    let mut i_priv4 = Vec::with_capacity(n_inst);
    for inst in &plan.manifest.instances {
        i_ids.push(inst.id);
        i_ext.push(inst.external_id);
        i_acc.push(inst.cloud_account_id);
        i_uid.push(inst.tenant_user_id);
        i_aws.push(inst.aws_account_id.as_str());
        i_reg.push(inst.region.as_str());
        i_az.push(inst.availability_zone.as_str());
        i_cn.push(inst.cloud_name.as_str());
        i_da.push(inst.display_alias.as_str());
        i_arn.push(inst.arn.as_str());
        i_bnd.push(inst.bundle_id.as_str());
        i_eq.push(inst.equivalence_group_key.as_str());
        i_ipt.push(inst.ip_address_type.as_str());
        i_pub4.push(inst.public_ipv4.clone());
        i_priv4.push(inst.private_ipv4.as_str());
    }

    sqlx::query(
        "INSERT INTO instances
         (id, external_id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
          cloud_name, display_alias, arn, resource_generation, cloud_created_at, platform, blueprint_id,
          bundle_id, equivalence_group_key, power_state, lifecycle_state, ownership_status, ip_address_type,
          public_ipv4, private_ipv4, ipv6_addresses, is_static_ip, destroy_protected, monitoring_excluded,
          auto_destroy_authorized, last_synced_at, created_at, updated_at)
         SELECT iid, ext, aid, uid, aws, reg, az, cname, dname, arn, 1, $16, 'linux', 'ubuntu_24_04',
                bnd, eqk, 'running', 'active', 'assigned', ipt, pub4::inet, priv4::inet, '{}'::inet[],
                false, true, false, false, $17, $16, $17
         FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[], $5::text[], $6::text[], $7::text[],
                     $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[],
                     $14::text[], $15::text[])
         AS t(iid, ext, aid, uid, aws, reg, az, cname, dname, arn, bnd, eqk, ipt, pub4, priv4)",
    )
    .bind(&i_ids)
    .bind(&i_ext)
    .bind(&i_acc)
    .bind(&i_uid)
    .bind(&i_aws)
    .bind(&i_reg)
    .bind(&i_az)
    .bind(&i_cn)
    .bind(&i_da)
    .bind(&i_arn)
    .bind(&i_bnd)
    .bind(&i_eq)
    .bind(&i_ipt)
    .bind(&i_pub4)
    .bind(&i_priv4)
    .bind(cloud_created)
    .bind(clock)
    .execute(&mut *tx)
    .await?;

    if seed_hourly_and_buckets {
        let total_hours = plan.manifest.scale.hourly_days * 24;
        let start_hr = clock - ChronoDuration::hours(total_hours as i64);
        let clock_str = clock.to_rfc3339();
        {
            let conn: &mut PgConnection = &mut tx;
            let mut copy = conn
                .copy_in_raw(
                    "COPY traffic_rollups_hourly
                     (instance_id, tenant_user_id, cloud_account_id, resource_generation,
                      billing_period_month, bucket_start, bytes_in, bytes_out, expected_buckets,
                      valid_buckets, missing_buckets, coverage_source, revision, updated_at)
                     FROM STDIN (FORMAT csv)",
                )
                .await?;
            let mut buf = String::with_capacity(2 * 1024 * 1024);
            for inst in &plan.manifest.instances {
                for h in 0..total_hours {
                    let b_start = start_hr + ChronoDuration::hours(h as i64);
                    let factor = 85 + ((inst.index as u64 * 17 + h as u64 * 31) % 31);
                    let bi = (inst.base_hourly_bytes_in * factor) / 100;
                    let bo = (inst.base_hourly_bytes_out * factor) / 100;
                    let _ = writeln!(
                        buf,
                        "{},{},{},1,{},{},{},{},12,12,0,300s_agg,1,{}",
                        inst.id,
                        inst.tenant_user_id,
                        inst.cloud_account_id,
                        billing_month,
                        b_start.to_rfc3339(),
                        bi,
                        bo,
                        clock_str
                    );
                    if buf.len() >= 1024 * 1024 {
                        copy.send(buf.as_bytes()).await?;
                        buf.clear();
                    }
                }
            }
            if !buf.is_empty() {
                copy.send(buf.as_bytes()).await?;
            }
            copy.finish().await?;
        }

        let total_buckets = plan.manifest.scale.buckets_300s_days * 288;
        let start_b = clock - ChronoDuration::minutes((total_buckets * 5) as i64);
        {
            let conn: &mut PgConnection = &mut tx;
            let mut copy = conn
                .copy_in_raw(
                    "COPY traffic_metric_buckets_300s
                     (instance_id, tenant_user_id, cloud_account_id, resource_generation,
                      billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out,
                      data_quality, source, revision, collected_at)
                     FROM STDIN (FORMAT csv)",
                )
                .await?;
            let mut buf = String::with_capacity(2 * 1024 * 1024);
            for inst in &plan.manifest.instances {
                let base_in = inst.base_hourly_bytes_in / 12;
                let base_out = inst.base_hourly_bytes_out / 12;
                for b in 0..total_buckets {
                    let bs = start_b + ChronoDuration::minutes((b * 5) as i64);
                    let be = bs + ChronoDuration::minutes(5);
                    let factor = 80 + ((inst.index as u64 * 13 + b as u64 * 29) % 41);
                    let bi = (base_in * factor) / 100;
                    let bo = (base_out * factor) / 100;
                    let _ = writeln!(
                        buf,
                        "{},{},{},1,{},{},{},{},{},valid,lightsail_5m,1,{}",
                        inst.id,
                        inst.tenant_user_id,
                        inst.cloud_account_id,
                        billing_month,
                        bs.to_rfc3339(),
                        be.to_rfc3339(),
                        bi,
                        bo,
                        clock_str
                    );
                    if buf.len() >= 1024 * 1024 {
                        copy.send(buf.as_bytes()).await?;
                        buf.clear();
                    }
                }
            }
            if !buf.is_empty() {
                copy.send(buf.as_bytes()).await?;
            }
            copy.finish().await?;
        }

        if seed_daily_rollups {
            sqlx::query(
                "INSERT INTO traffic_rollups_daily
                 (instance_id, tenant_user_id, cloud_account_id, resource_generation,
                  billing_period_month, bucket_date, bytes_in, bytes_out,
                  valid_hours, missing_hours, coverage_source, revision, updated_at)
                 SELECT instance_id, tenant_user_id, cloud_account_id, resource_generation,
                        billing_period_month, (bucket_start AT TIME ZONE 'UTC')::date,
                        SUM(bytes_in)::bigint, SUM(bytes_out)::bigint,
                        COUNT(*)::smallint, 0, 'hourly_agg', 1, $2
                 FROM traffic_rollups_hourly
                 WHERE billing_period_month = $1
                 GROUP BY instance_id, tenant_user_id, cloud_account_id, resource_generation,
                          billing_period_month, (bucket_start AT TIME ZONE 'UTC')::date",
            )
            .bind(billing_month)
            .bind(clock)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "INSERT INTO overview_user_aggregates
             (tenant_user_id, total_instances, running_instances, stopped_instances, protected_instances,
              breaker_locked_instances, pending_destructions, active_alerts, active_jobs, failed_jobs_24h,
              billing_period_month, month_bytes_in, month_bytes_out, month_estimated_cost, cost_currency, updated_at)
             SELECT u.id, COALESCE(ic.cnt, 0), COALESCE(ic.cnt, 0), 0, COALESCE(ic.cnt, 0),
                    0, 0, 0, 0, 0, $1, COALESCE(tr.bin, 0), COALESCE(tr.bout, 0),
                    (COALESCE(ic.cnt, 0) * 5.000000)::numeric(20,6), 'USD', $2
             FROM users u
             LEFT JOIN (
                 SELECT tenant_user_id, count(*)::int AS cnt
                 FROM instances WHERE deleted_at IS NULL GROUP BY tenant_user_id
             ) ic ON ic.tenant_user_id = u.id
             LEFT JOIN (
                 SELECT tenant_user_id, SUM(bytes_in)::bigint AS bin, SUM(bytes_out)::bigint AS bout
                 FROM traffic_rollups_hourly WHERE billing_period_month = $1 GROUP BY tenant_user_id
             ) tr ON tr.tenant_user_id = u.id",
        )
        .bind(billing_month)
        .bind(clock)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await.context("commit seed tx")?;
    let _ = sqlx::query("ANALYZE").execute(admin_pool).await;
    Ok(())
}

pub struct BenchRuntimeEnv {
    pub pg: Option<EphemeralPg>,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    #[allow(dead_code)]
    pub sim: Arc<SimAwsSuite>,
    pub lightsail: Arc<SimLightsailBenchClient>,
    pub runtime: Arc<AppRuntime>,
    pub base_url: String,
    server_task: Option<JoinHandle<()>>,
}

impl BenchRuntimeEnv {
    pub async fn start(
        plan: &SeedPlan,
        seed_hourly_and_buckets: bool,
        seed_daily_rollups: bool,
        lightsail_delay: Duration,
        static_web_dir: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        seed_bench_plan(
            &admin_pool,
            plan,
            seed_hourly_and_buckets,
            seed_daily_rollups,
        )
        .await?;

        let pools_cfg = pg.pools_config(64);
        let pools = DbPools::connect_and_verify(&pools_cfg).await?;

        let clock = Arc::new(SimClock::new(plan.manifest.fixed_clock_utc));
        let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
        seed_sim_instances(&sim, plan);
        let lightsail = Arc::new(SimLightsailBenchClient::new(
            Arc::clone(&sim),
            lightsail_delay,
            None,
        ));

        let key = MasterKey::from_raw_bytes([0x42; 32])?;
        let ring = MasterKeyRing::from_keys(1, [(1, key)])?;
        let cipher = Arc::new(AesGcmSecretCipher::new(ring)?);

        let runtime_cfg = RuntimeConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            database_url: Some(pg.role_url(DbRole::App, TEST_APP_PW)),
            system_database_url: Some(pg.role_url(DbRole::System, TEST_SYSTEM_PW)),
            scanner_database_url: Some(pg.role_url(DbRole::Scanner, TEST_SCANNER_PW)),
            db_max_connections: 64,
            db_min_connections: 4,
            bootstrapped: true,
            cookie_secure: Some(false),
            static_web_dir,
            ..RuntimeConfig::default()
        };

        let shutdown = CancellationToken::new();
        let providers = RuntimeExtendedProviders::from(RuntimeProviders {
            lightsail_client: Some(Arc::clone(&lightsail) as _),
            clock: Some(Arc::clone(&clock) as _),
            cipher: Some(cipher),
            ..RuntimeProviders::default()
        });

        let runtime =
            AppRuntime::connect_with_db_pools_extended(runtime_cfg, &pools, providers, shutdown)
                .await?;
        runtime.set_bootstrapped(true);

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let (tx_addr, rx_addr) = oneshot::channel();
        let rt_clone = Arc::clone(&runtime);
        let server_task = tokio::spawn(async move {
            let _ = serve_on_listener(listener, rt_clone, Some(tx_addr)).await;
        });
        let bound_addr = rx_addr.await?;
        let base_url = format!("http://{bound_addr}");

        Ok(Self {
            pg: Some(pg),
            admin_pool,
            pools,
            clock,
            sim,
            lightsail,
            runtime,
            base_url,
            server_task: Some(server_task),
        })
    }

    pub async fn shutdown(mut self) {
        self.runtime.begin_shutdown();
        if let Some(handle) = self.server_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
        }
        self.pools.close().await;
        self.admin_pool.close().await;
        if let Some(pg) = self.pg.take() {
            pg.cleanup().await;
        }
    }
}

impl Drop for BenchRuntimeEnv {
    fn drop(&mut self) {
        self.runtime.begin_shutdown();
        if let Some(handle) = self.server_task.take() {
            handle.abort();
        }
    }
}

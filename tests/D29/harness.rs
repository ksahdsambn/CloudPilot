use chrono::{DateTime, Utc};
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, DnsBindingId,
    DnsProvider, DnsProviderId, DnsProviderKind, DnsRecordMode, DnsRecordType, DnsRemoteRecord,
    DnsSyncResult, DnsSyncState, DnsUpsertRequest, DnsWithdrawRequest, DnsZoneGrantId, DnsZoneInfo,
    ErrorCode, InstanceId, InstancePowerState, IpAddressType, LightsailClient,
    LightsailInstanceInfo, Role, UserId, UserStatus,
};
use cp_db::db::{
    begin_rls_tx, begin_worker_tx, connect_pool_with_hygiene, run_migrations, DbContext,
    DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c06::C06Repo;
use cp_db::repos::d10::D10Repo;
use cp_db::repos::d28::D28Repo;
use cp_db::repos::d29::D29Repo;
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::compute::rotate::{IpRotationConfig, IpRotationService};
use cp_http::common::async_trait;
use cp_http::common::axum::{body::to_bytes, Extension, Router};
use cp_http::common::http::{header::CONTENT_TYPE, HeaderMap, Method, Request, StatusCode};
use cp_http::common::{
    with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential, IDEMPOTENCY_KEY_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d29::D29HttpServices;
use cp_jobs::commands::PgCommandBus;
use cp_providers::dns::core::{DnsOrchestrator, DnsProviderRegistry, InMemoryDnsProviderRegistry};
use cp_sim::{SimAwsSuite, SimClock};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d29_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d29_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d29_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d29_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d29_system_pw";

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
            let db_name = format!("cp_d29_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d29-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D29",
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

#[derive(Debug, Default)]
pub struct SimDnsState {
    pub records: Vec<DnsRemoteRecord>,
    pub fail_upsert_for_type: Option<DnsRecordType>,
    pub fail_all_upserts: bool,
    pub query_calls: usize,
    pub upsert_calls: usize,
    pub next_seq: u64,
}

#[derive(Clone, Debug)]
pub struct SimDnsProvider {
    pub zone_name: String,
    pub state: Arc<Mutex<SimDnsState>>,
}

impl SimDnsProvider {
    #[must_use]
    pub fn new(zone_name: impl Into<String>) -> Self {
        Self {
            zone_name: zone_name.into(),
            state: Arc::new(Mutex::new(SimDnsState::default())),
        }
    }

    pub fn set_fail_all_upserts(&self, fail: bool) {
        self.state.lock().expect("dns lock").fail_all_upserts = fail;
    }

    #[allow(dead_code)]
    pub fn set_fail_upsert_for_type(&self, rt: Option<DnsRecordType>) {
        self.state.lock().expect("dns lock").fail_upsert_for_type = rt;
    }

    #[must_use]
    pub fn records_for(&self, fqdn: &str, rt: DnsRecordType) -> Vec<String> {
        let norm = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        self.state
            .lock()
            .expect("dns lock")
            .records
            .iter()
            .filter(|r| {
                r.record_type == rt
                    && r.fqdn.trim().trim_end_matches('.').to_ascii_lowercase() == norm
            })
            .map(|r| r.value.clone())
            .collect()
    }
}

#[async_trait]
impl DnsProvider for SimDnsProvider {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Cloudflare
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        Ok(vec![DnsZoneInfo {
            zone_id: "sim-zone-1".to_string(),
            zone_name: self.zone_name.clone(),
        }])
    }

    async fn query_records(
        &self,
        _zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        let mut st = self.state.lock().expect("dns lock");
        st.query_calls += 1;
        let norm = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        Ok(st
            .records
            .iter()
            .filter(|r| {
                record_types.contains(&r.record_type)
                    && r.fqdn.trim().trim_end_matches('.').to_ascii_lowercase() == norm
            })
            .cloned()
            .collect())
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        let mut st = self.state.lock().expect("dns lock");
        st.upsert_calls += 1;
        if st.fail_all_upserts || st.fail_upsert_for_type == Some(req.record_type) {
            return Err(CoreError::new(
                ErrorCode::ProviderTimeout,
                "simulated DNS provider outage during upsert",
            ));
        }

        let norm = req.fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        st.records.retain(|r| {
            !(r.record_type == req.record_type
                && r.fqdn.trim().trim_end_matches('.').to_ascii_lowercase() == norm)
        });

        let mut last_id = None;
        for val in &req.desired_values {
            st.next_seq += 1;
            let seq = st.next_seq;
            let pid = format!("rec-{seq}");
            let ver = format!("v{seq}");
            last_id = Some(pid.clone());
            st.records.push(DnsRemoteRecord {
                provider_record_id: Some(pid),
                fqdn: norm.clone(),
                record_type: req.record_type,
                value: val.clone(),
                ttl: req.ttl,
                proxied: Some(req.proxied),
                version: Some(ver),
            });
        }

        let ver = format!("v{}", st.next_seq);
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Synced,
            provider_record_id: last_id,
            new_version: Some(ver),
            message: None,
        })
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        let mut st = self.state.lock().expect("dns lock");
        let norm = req.fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        st.records.retain(|r| {
            !(r.record_type == req.record_type
                && r.fqdn.trim().trim_end_matches('.').to_ascii_lowercase() == norm)
        });
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Withdrawn,
            provider_record_id: None,
            new_version: None,
            message: None,
        })
    }

    async fn health_check(&self) -> CoreResult<()> {
        Ok(())
    }
}

pub struct D29SeedUsers {
    pub admin: AuthPrincipal,
    pub alice: AuthPrincipal,
    pub bob: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

#[allow(dead_code)]
pub struct D29TestEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub aws: Arc<SimAwsSuite>,
    pub dns_registry: Arc<InMemoryDnsProviderRegistry>,
    pub dns_orchestrator: Arc<DnsOrchestrator>,
    pub d29_repo: D29Repo,
    pub d10_repo: D10Repo,
    pub d28_repo: D28Repo,
    pub c02_repo: C02Repo,
    pub c06_repo: C06Repo,
    pub rotation: Arc<IpRotationService>,
    pub auth_tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
    pub users: D29SeedUsers,
    pub router: Router,
}

impl D29TestEnv {
    pub async fn start_at(initial_utc: DateTime<Utc>) -> anyhow::Result<Self> {
        Self::start_with_config(initial_utc, IpRotationConfig::default()).await
    }

    pub async fn start_with_config(
        initial_utc: DateTime<Utc>,
        config: IpRotationConfig,
    ) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
        let clock = Arc::new(SimClock::new(initial_utc));

        let users = seed_users(&admin_pool, initial_utc).await?;
        let mut map = HashMap::new();
        map.insert("tok_admin".to_string(), users.admin.clone());
        map.insert("tok_alice".to_string(), users.alice.clone());
        map.insert("tok_bob".to_string(), users.bob.clone());
        map.insert("tok_ro".to_string(), users.readonly_u.clone());
        let auth_tokens = Arc::new(Mutex::new(map));

        let aws = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
        let dns_registry = Arc::new(InMemoryDnsProviderRegistry::new());
        let dns_orchestrator = Arc::new(DnsOrchestrator::with_registry(
            Arc::clone(&dns_registry) as Arc<dyn DnsProviderRegistry>
        ));

        let d29_repo = D29Repo::from_pools(&pools);
        let d10_repo = D10Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let d28_repo = D28Repo::with_pools(pools.app.clone(), pools.system.clone());
        let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let c06_repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());

        let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let lightsail_dyn: Arc<dyn LightsailClient> = Arc::clone(&aws) as Arc<dyn LightsailClient>;

        let rotation = Arc::new(
            IpRotationService::new(
                d29_repo.clone(),
                c02_repo.clone(),
                lightsail_dyn,
                Arc::clone(&dns_orchestrator),
                clock_dyn.clone(),
            )
            .with_d10_repo(d10_repo.clone())
            .with_config(config),
        );

        let authz = Arc::new(C02AuthzService::new(
            c02_repo.clone(),
            RevocationBroadcaster::default(),
        ));
        let bus = Arc::new(PgCommandBus::from_pools(&pools).with_clock(clock_dyn));

        let d29_services = Arc::new(D29HttpServices::new(
            d29_repo.clone(),
            c06_repo.clone(),
            Arc::clone(&rotation),
            authz,
            Arc::clone(&bus),
        ));

        let app_state =
            AppState::default().with_authenticator(Arc::new(DynamicTokenAuthenticator {
                tokens: Arc::clone(&auth_tokens),
            }));
        let router = with_request_id_layer(
            build_router(app_state)
                .layer(Extension(d29_services))
                .layer(Extension(C12CommandDeps::new(bus))),
        );

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            aws,
            dns_registry,
            dns_orchestrator,
            d29_repo,
            d10_repo,
            d28_repo,
            c02_repo,
            c06_repo,
            rotation,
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

    pub async fn request(
        &self,
        method: Method,
        uri: &str,
        bearer: &str,
        idem_key: Option<&str>,
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"));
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

    pub async fn seed_cloud_account(
        &self,
        aws_account_id: &str,
        alias: &str,
    ) -> anyhow::Result<AccountId> {
        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;
        let id: Uuid = sqlx::query_scalar(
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
                cloud_account_id, auth_mode, label, encrypted_secret_payload, key_version, nonce, credential_version, status, created_by_user_id
             ) VALUES ($1, 'access_key', 'test-key', $2, 1, $3, 1, 'active', $4)",
        )
        .bind(id)
        .bind(b"enc_stub".to_vec())
        .bind(b"nonce_stub_1".to_vec())
        .bind(self.users.admin.user_id.0)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(AccountId(id))
    }

    pub async fn seed_user_grant_and_quota(
        &self,
        user_id: UserId,
        account_id: AccountId,
        allowed_actions: &[&str],
        max_daily_ip_rotations: i32,
    ) -> anyhow::Result<()> {
        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;
        let actions: Vec<String> = allowed_actions.iter().map(|s| (*s).to_string()).collect();
        sqlx::query(
            "INSERT INTO user_account_grants (
                tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id
             ) VALUES ($1, $2, $3, 'active', $4)
             ON CONFLICT (tenant_user_id, cloud_account_id)
             DO UPDATE SET allowed_actions = EXCLUDED.allowed_actions, status = 'active'",
        )
        .bind(user_id.0)
        .bind(account_id.0)
        .bind(&actions)
        .bind(self.users.admin.user_id.0)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO user_quotas (
                tenant_user_id, max_instances, max_daily_creates,
                max_daily_ip_rotations, max_ddns_bindings, updated_by_user_id
             ) VALUES ($1, 20, 20, $2, 20, $3)
             ON CONFLICT (tenant_user_id)
             DO UPDATE SET max_daily_ip_rotations = EXCLUDED.max_daily_ip_rotations",
        )
        .bind(user_id.0)
        .bind(max_daily_ip_rotations)
        .bind(self.users.admin.user_id.0)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_instance(
        &self,
        account_id: AccountId,
        aws_account_id: &str,
        owner_id: Option<UserId>,
        region: &str,
        cloud_name: &str,
        power_state: InstancePowerState,
        ip_type: IpAddressType,
        public_ipv4: Option<IpAddr>,
        ipv6_addresses: Vec<IpAddr>,
        is_static_ip: bool,
    ) -> anyhow::Result<InstanceId> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO instances (
                cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, platform, blueprint_id,
                bundle_id, power_state, lifecycle_state, ownership_status, ip_address_type,
                public_ipv4, ipv6_addresses, is_static_ip, static_ip_name, destroy_protected
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $6, $7, 1, 'linux', 'ubuntu_24_04',
                $8, $9, 'active', $10, $11,
                $12::inet, $13::inet[], $14, $15, true
             )
             RETURNING id",
        )
        .bind(account_id.0)
        .bind(owner_id.map(|u| u.0))
        .bind(aws_account_id)
        .bind(region)
        .bind(format!("{region}a"))
        .bind(cloud_name)
        .bind(format!(
            "arn:aws:lightsail:{region}:{aws_account_id}:Instance/{cloud_name}"
        ))
        .bind(if ip_type == IpAddressType::Ipv6 {
            "nano_ipv6_3_0"
        } else {
            "nano_3_0"
        })
        .bind(match power_state {
            InstancePowerState::Running => "running",
            InstancePowerState::Stopped => "stopped",
            _ => "pending",
        })
        .bind(if owner_id.is_some() {
            "assigned"
        } else {
            "unassigned"
        })
        .bind(match ip_type {
            IpAddressType::Dualstack => "dualstack",
            IpAddressType::Ipv4 => "ipv4",
            IpAddressType::Ipv6 => "ipv6",
        })
        .bind(public_ipv4.map(|ip| ip.to_string()))
        .bind(
            ipv6_addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        )
        .bind(is_static_ip)
        .bind(if is_static_ip {
            Some(format!("sip-{cloud_name}"))
        } else {
            None::<String>
        })
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;

        self.aws.seed_instance(
            aws_account_id,
            LightsailInstanceInfo {
                name: cloud_name.to_string(),
                arn: format!("arn:aws:lightsail:{region}:{aws_account_id}:Instance/{cloud_name}"),
                created_at: self.clock.now_utc(),
                region: region.to_string(),
                availability_zone: format!("{region}a"),
                blueprint_id: "ubuntu_24_04".to_string(),
                bundle_id: if ip_type == IpAddressType::Ipv6 {
                    "nano_ipv6_3_0".to_string()
                } else {
                    "nano_3_0".to_string()
                },
                state: power_state,
                ip_address_type: ip_type,
                public_ipv4,
                private_ipv4: Some("10.0.0.10".parse()?),
                ipv6_addresses,
                is_static_ip,
                monthly_transfer_gb: Some(1024),
                tags: BTreeMap::new(),
            },
        );

        Ok(InstanceId(id))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_dns_binding(
        &self,
        owner_id: UserId,
        account_id: AccountId,
        instance_id: InstanceId,
        zone_name: &str,
        fqdn: &str,
        record_mode: DnsRecordMode,
        sim_provider: Arc<SimDnsProvider>,
    ) -> anyhow::Result<(DnsProviderId, DnsBindingId)> {
        let provider_id = DnsProviderId::new_v4();
        let zone_id = Uuid::new_v4();
        let grant_id = DnsZoneGrantId::new_v4();
        let binding_id = DnsBindingId::new_v4();

        self.dns_registry.register(provider_id, sim_provider);

        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;

        sqlx::query(
            "INSERT INTO dns_providers (
                id, owner_user_id, is_admin_managed, provider_type, name,
                config_json, encrypted_secrets, key_version, nonce, status
             ) VALUES (
                $1, $2, true, 'cloudflare', 'sim-cf',
                $3, $4, 1, $5, 'active'
             )",
        )
        .bind(provider_id.0)
        .bind(self.users.admin.user_id.0)
        .bind(serde_json::json!({
            "zones": [{
                "id": zone_id.to_string(),
                "zone_name": zone_name,
                "allowed_suffixes": [],
                "enabled": true,
                "created_at": self.clock.now_utc(),
                "updated_at": self.clock.now_utc()
            }]
        }))
        .bind(b"enc".to_vec())
        .bind(b"nonce1234567".to_vec())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO dns_zone_grants (
                id, dns_provider_id, tenant_user_id, zone_name,
                allowed_subdomain_suffixes, max_records, allowed_operations,
                status, granted_by_user_id
             ) VALUES (
                $1, $2, $3, $4, '{}', 10, '{create,update,delete}', 'active', $5
             )",
        )
        .bind(grant_id.0)
        .bind(provider_id.0)
        .bind(owner_id.0)
        .bind(zone_name)
        .bind(self.users.admin.user_id.0)
        .execute(&mut *tx)
        .await?;

        let mode_str = match record_mode {
            DnsRecordMode::AOnly => "a_only",
            DnsRecordMode::AaaaOnly => "aaaa_only",
            DnsRecordMode::Dualstack => "dualstack",
        };
        sqlx::query(
            "INSERT INTO dns_bindings (
                id, tenant_user_id, cloud_account_id, instance_id, resource_generation,
                dns_provider_id, dns_zone_grant_id, fqdn, record_mode, ttl,
                sync_on_events, withdraw_on_stop_or_delete, status
             ) VALUES (
                $1, $2, $3, $4, 1,
                $5, $6, $7, $8, 120,
                true, true, 'active'
             )",
        )
        .bind(binding_id.0)
        .bind(owner_id.0)
        .bind(account_id.0)
        .bind(instance_id.0)
        .bind(provider_id.0)
        .bind(grant_id.0)
        .bind(fqdn)
        .bind(mode_str)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((provider_id, binding_id))
    }

    pub async fn seed_maintenance_lock(
        &self,
        owner_id: UserId,
        account_id: AccountId,
        instance_id: InstanceId,
        lock_type: &str,
        reason: &str,
    ) -> anyhow::Result<Uuid> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO maintenance_locks (
                tenant_user_id, cloud_account_id, instance_id, lock_type, reason, created_by
             ) VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id",
        )
        .bind(owner_id.0)
        .bind(account_id.0)
        .bind(instance_id.0)
        .bind(lock_type)
        .bind(reason)
        .bind(self.users.admin.user_id.0)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn seed_breaker_lock(
        &self,
        owner_id: UserId,
        account_id: AccountId,
        instance_id: InstanceId,
    ) -> anyhow::Result<Uuid> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO circuit_breaker_locks (
                scope_type, instance_id, tenant_user_id, cloud_account_id, resource_generation,
                billing_period_month, lock_status, tripped_at
             ) VALUES (
                'instance', $1, $2, $3, 1,
                date_trunc('month', $4::timestamptz)::date, 'active', $4
             )
             RETURNING id",
        )
        .bind(instance_id.0)
        .bind(owner_id.0)
        .bind(account_id.0)
        .bind(self.clock.now_utc())
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("UPDATE instances SET circuit_breaker_locked = true WHERE id = $1")
            .bind(instance_id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(id)
    }
}

async fn seed_users(admin_pool: &PgPool, now: DateTime<Utc>) -> anyhow::Result<D29SeedUsers> {
    let make = |name: &str, role: Role| AuthPrincipal {
        user_id: UserId::new_v4(),
        external_id: Uuid::new_v4(),
        username: name.to_string(),
        role,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::ApiToken,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(now),
    };
    let admin = make("d29_admin", Role::SuperAdmin);
    let alice = make("d29_alice", Role::Member);
    let bob = make("d29_bob", Role::Member);
    let readonly_u = make("d29_ro", Role::Readonly);

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;
    for p in [&admin, &alice, &bob, &readonly_u] {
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
    Ok(D29SeedUsers {
        admin,
        alice,
        bob,
        readonly_u,
    })
}

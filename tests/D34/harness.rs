use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, BreakerLockStatus, BucketStatus, Clock, CoreError,
    CoreResult, DestructionState, DestructionTriggerPath, ErrorCode, InstanceId, JobState, Role,
    TrafficMetricBucket, UserId, UserStatus,
};
use cp_db::db::{
    begin_rls_tx, begin_worker_tx, connect_pool_with_hygiene, run_migrations, DbContext,
    DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::d07::D07Repo;
use cp_db::repos::d08::{D08Repo, SharedPoolEventType, UpsertSharedPoolInput};
use cp_db::repos::d22::D22Repo;
use cp_db::repos::d34::D34Repo;
use cp_domain::overview::OverviewService;
use cp_http::common::axum::{body::to_bytes, Extension, Router};
use cp_http::common::http::{HeaderMap, Method, Request, StatusCode};
use cp_http::common::{
    async_trait, with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata,
    AuthenticatedSession, PresentedCredential,
};
use cp_http::routes::build_router;
use cp_http::routes::d34::D34HttpServices;
use cp_sim::SimClock;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d34_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d34_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d34_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d34_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d34_system_pw";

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
            let db_name = format!("cp_d34_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d34-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D34",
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

pub struct D34SeedUsers {
    pub admin: AuthPrincipal,
    pub alice: AuthPrincipal,
    pub bob: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

#[allow(dead_code)]
pub struct D34TestEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub d07_repo: D07Repo,
    pub d08_repo: D08Repo,
    pub d22_repo: D22Repo,
    pub d34_repo: D34Repo,
    pub overview_service: Arc<OverviewService>,
    pub auth_tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
    pub users: D34SeedUsers,
    pub router: Router,
}

impl D34TestEnv {
    pub async fn start_at(initial_utc: DateTime<Utc>) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
        let clock = Arc::new(SimClock::new(initial_utc));

        let users = seed_users(&admin_pool, initial_utc).await?;
        let mut alice_dns_only = users.alice.clone();
        alice_dns_only.scopes = vec!["dns:read".to_string()];
        let mut alice_read = users.alice.clone();
        alice_read.scopes = vec!["read".to_string()];

        let mut map = HashMap::new();
        map.insert("tok_admin".to_string(), users.admin.clone());
        map.insert("tok_alice".to_string(), users.alice.clone());
        map.insert("tok_alice_dns_only".to_string(), alice_dns_only);
        map.insert("tok_alice_read".to_string(), alice_read);
        map.insert("tok_bob".to_string(), users.bob.clone());
        map.insert("tok_ro".to_string(), users.readonly_u.clone());
        let auth_tokens = Arc::new(Mutex::new(map));

        let d07_repo = D07Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone());
        let d08_repo = D08Repo::with_pools(
            pools.app.clone(),
            pools.scanner.clone(),
            pools.system.clone(),
        );
        let d22_repo = D22Repo::with_pools(
            pools.app.clone(),
            pools.scanner.clone(),
            pools.system.clone(),
        );
        let d34_repo = D34Repo::new(pools.app.clone());

        let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let overview_service = Arc::new(OverviewService::new(d34_repo.clone(), clock_dyn));
        let d34_services = Arc::new(D34HttpServices::new(Arc::clone(&overview_service)));

        let app_state =
            AppState::default().with_authenticator(Arc::new(DynamicTokenAuthenticator {
                tokens: Arc::clone(&auth_tokens),
            }));
        let router = with_request_id_layer(build_router(app_state).layer(Extension(d34_services)));

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            d07_repo,
            d08_repo,
            d22_repo,
            d34_repo,
            overview_service,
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

    pub async fn get_overview_http(
        &self,
        bearer: Option<&str>,
        scope_query: Option<&str>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let uri = match scope_query {
            Some(s) => format!("/api/v1/overview?scope={s}"),
            None => "/api/v1/overview".to_string(),
        };
        let mut builder = Request::builder().method(Method::GET).uri(uri);
        if let Some(tok) = bearer {
            builder = builder.header("authorization", format!("Bearer {tok}"));
        }
        let req = builder.body(Body::empty())?;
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
        tx.commit().await?;
        Ok(AccountId(id))
    }

    pub async fn seed_grant(&self, user_id: UserId, account_id: AccountId) -> anyhow::Result<()> {
        let mut tx = begin_rls_tx(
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
        .bind(user_id.0)
        .bind(account_id.0)
        .bind(self.users.admin.user_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn seed_catalog_bundle(
        &self,
        region: &str,
        bundle_id: &str,
        eq_group: &str,
        price_usd: Option<&str>,
    ) -> anyhow::Result<()> {
        self.d08_repo
            .ensure_bundle_equivalence_group(
                eq_group,
                "d34 test equivalence group",
                1,
                512,
                20,
                1_000_000_000_000,
            )
            .await?;
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        sqlx::query(
            "INSERT INTO lightsail_catalog_bundles (
                region, bundle_id, equivalence_group_key, name, cpu_count, ram_size_gb,
                disk_size_gb, monthly_transfer_bytes, price_amount, currency, is_active
             ) VALUES ($1, $2, $3, $2, 1, 0.5, 20, 1000000000000, $4::numeric(20,6), 'USD', true)
             ON CONFLICT (region, bundle_id)
             DO UPDATE SET price_amount = EXCLUDED.price_amount",
        )
        .bind(region)
        .bind(bundle_id)
        .bind(eq_group)
        .bind(price_usd)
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
        bundle_id: &str,
        eq_group: &str,
        power_state: &str,
        lifecycle_state: &str,
        monitoring_excluded: bool,
        circuit_breaker_locked: bool,
    ) -> anyhow::Result<InstanceId> {
        self.d08_repo
            .ensure_bundle_equivalence_group(
                eq_group,
                "d34 test equivalence group",
                1,
                512,
                20,
                1_000_000_000_000,
            )
            .await?;
        if let Some(uid) = owner_id {
            self.seed_grant(uid, account_id).await?;
        }
        let ownership_status = if owner_id.is_some() {
            "assigned"
        } else {
            "unassigned"
        };
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO instances (
                cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name,
                display_alias, resource_generation, platform, blueprint_id, bundle_id,
                equivalence_group_key, power_state, lifecycle_state, ownership_status,
                monitoring_excluded, circuit_breaker_locked, created_at
             ) VALUES (
                $1, $2, $3, $4, $5,
                $5, 1, 'linux', 'ubuntu_24_04', $6,
                $7, $8, $9, $10,
                $11, $12, $13
             )
             RETURNING id",
        )
        .bind(account_id.0)
        .bind(owner_id.map(|u| u.0))
        .bind(aws_account_id)
        .bind(region)
        .bind(cloud_name)
        .bind(bundle_id)
        .bind(eq_group)
        .bind(power_state)
        .bind(lifecycle_state)
        .bind(ownership_status)
        .bind(monitoring_excluded)
        .bind(circuit_breaker_locked)
        .bind(self.clock.now_utc() - ChronoDuration::hours(2))
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(InstanceId(id))
    }

    pub async fn seed_user_quota(
        &self,
        user_id: UserId,
        monthly_traffic_bytes: Option<i64>,
    ) -> anyhow::Result<()> {
        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;
        sqlx::query(
            "INSERT INTO user_quotas (tenant_user_id, monthly_traffic_bytes, can_destroy, can_auto_destroy)
             VALUES ($1, $2, true, true)
             ON CONFLICT (tenant_user_id)
             DO UPDATE SET monthly_traffic_bytes = EXCLUDED.monthly_traffic_bytes",
        )
        .bind(user_id.0)
        .bind(monthly_traffic_bytes)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_bucket_300s(
        &self,
        instance_id: InstanceId,
        owner: Option<UserId>,
        account_id: AccountId,
        billing_month: NaiveDate,
        bucket_start: DateTime<Utc>,
        bytes_in: Option<i64>,
        bytes_out: Option<i64>,
        quality: BucketStatus,
    ) -> anyhow::Result<()> {
        let bucket = TrafficMetricBucket {
            instance_id,
            tenant_user_id: owner,
            cloud_account_id: account_id,
            resource_generation: 1,
            billing_period_month: billing_month,
            bucket_start,
            bucket_end: bucket_start + ChronoDuration::minutes(5),
            bytes_in,
            bytes_out,
            data_quality: quality,
            source: "lightsail_5m".to_string(),
            revision: 1,
        };
        self.d07_repo
            .upsert_buckets_300s_at(&[bucket], self.clock.now_utc())
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_shared_pool_ledger(
        &self,
        account_id: AccountId,
        region: &str,
        equiv_group: &str,
        billing_month: NaiveDate,
        pool_limit_bytes: Option<i64>,
        consumed_in: i64,
        consumed_out: i64,
    ) -> anyhow::Result<Uuid> {
        self.d08_repo
            .ensure_bundle_equivalence_group(
                equiv_group,
                "d34 test equivalence group",
                1,
                512,
                20,
                1_000_000_000_000,
            )
            .await?;
        let now = self.clock.now_utc();
        let row = self
            .d08_repo
            .upsert_shared_pool_and_event(
                None,
                &UpsertSharedPoolInput {
                    cloud_account_id: account_id,
                    region: region.to_string(),
                    equivalence_group_key: equiv_group.to_string(),
                    billing_period_month: billing_month,
                    pool_limit_bytes,
                    is_quota_known: pool_limit_bytes.is_some(),
                    active_instance_count: 1,
                    deleted_instance_count: 0,
                    peak_concurrent_instances: 1,
                    consumed_in_bytes: consumed_in,
                    consumed_out_bytes: consumed_out,
                    billable_overage_out_bytes: 0,
                    unverified_bytes: 0,
                    event_type: SharedPoolEventType::BucketReconcile,
                    instance_id: None,
                    resource_generation: None,
                    delta_allowance_bytes: pool_limit_bytes.unwrap_or(0),
                    delta_used_bytes: consumed_in + consumed_out,
                    note: Some("d34 test seed".to_string()),
                    calculation_basis: "test_seed".to_string(),
                    completeness: "complete".to_string(),
                    actor_user_id: None,
                    occurred_at: now,
                },
            )
            .await?;
        Ok(row.ledger.id)
    }

    pub async fn seed_pending_verification(
        &self,
        account_id: AccountId,
        instance_id: InstanceId,
        billing_month: NaiveDate,
        bucket_start: DateTime<Utc>,
        candidate_users: &[UserId],
    ) -> anyhow::Result<()> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let uids: Vec<Uuid> = candidate_users.iter().map(|u| u.0).collect();
        sqlx::query(
            "INSERT INTO traffic_pending_verification_ledger (
                cloud_account_id, instance_id, resource_generation, billing_period_month,
                bucket_start, bucket_end, bytes_in, bytes_out, candidate_user_ids, reason
             ) VALUES ($1, $2, 1, $3, $4, $5, 1000, 2000, $6, 'cross_ownership_span')",
        )
        .bind(account_id.0)
        .bind(instance_id.0)
        .bind(billing_month)
        .bind(bucket_start)
        .bind(bucket_start + ChronoDuration::minutes(5))
        .bind(&uids)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_cost_snapshot(
        &self,
        account_id: AccountId,
        service_name: &str,
        period_start: NaiveDate,
        period_end: NaiveDate,
        granularity: &str,
        amount_str: Option<&str>,
        data_status: &str,
        cost_source: &str,
    ) -> anyhow::Result<()> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        sqlx::query(
            "INSERT INTO cost_snapshots (
                cloud_account_id, region, service_name, period_start, period_end,
                granularity, amount, currency, data_status, cost_source, fetched_at
             ) VALUES ($1, 'global', $2, $3, $4, $5, $6::numeric(20,6), 'USD', $7, $8, $9)
             ON CONFLICT (cloud_account_id, region, service_name, period_start, period_end, granularity, currency, cost_source)
             DO UPDATE SET amount = EXCLUDED.amount, data_status = EXCLUDED.data_status, fetched_at = EXCLUDED.fetched_at",
        )
        .bind(account_id.0)
        .bind(service_name)
        .bind(period_start)
        .bind(period_end)
        .bind(granularity)
        .bind(amount_str)
        .bind(data_status)
        .bind(cost_source)
        .bind(self.clock.now_utc())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_credit_balance(
        &self,
        account_id: AccountId,
        payer_account_id: &str,
        credit_source_id: &str,
        credit_name: &str,
        remaining_str: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        data_status: &str,
    ) -> anyhow::Result<()> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        sqlx::query(
            "INSERT INTO credit_balances (
                cloud_account_id, payer_account_id, credit_source_id, credit_name,
                balance_type, remaining_amount, currency, applicable_products, is_shared,
                expires_at, data_status, fetched_at
             ) VALUES ($1, $2, $3, $4, 'credit', $5::numeric(20,6), 'USD', ARRAY['AmazonLightsail'], true, $6, $7, $8)
             ON CONFLICT (payer_account_id, credit_source_id, currency)
             DO UPDATE SET remaining_amount = EXCLUDED.remaining_amount, expires_at = EXCLUDED.expires_at, data_status = EXCLUDED.data_status, fetched_at = EXCLUDED.fetched_at",
        )
        .bind(account_id.0)
        .bind(payer_account_id)
        .bind(credit_source_id)
        .bind(credit_name)
        .bind(remaining_str)
        .bind(expires_at)
        .bind(data_status)
        .bind(self.clock.now_utc())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn seed_user_cost_allocation(
        &self,
        user_id: UserId,
        account_id: AccountId,
        instance_id: Option<InstanceId>,
        billing_month: NaiveDate,
        allocated_str: Option<&str>,
        basis: &str,
    ) -> anyhow::Result<()> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        sqlx::query(
            "INSERT INTO user_cost_allocations (
                tenant_user_id, cloud_account_id, instance_id, resource_generation,
                billing_period_month, currency, allocated_amount, is_estimated, estimation_basis, updated_at
             ) VALUES ($1, $2, $3, $4, $5, 'USD', $6::numeric(20,6), true, $7, $8)",
        )
        .bind(user_id.0)
        .bind(account_id.0)
        .bind(instance_id.map(|i| i.0))
        .bind(instance_id.map(|_| 1_i64))
        .bind(billing_month)
        .bind(allocated_str)
        .bind(basis)
        .bind(self.clock.now_utc())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn seed_cost_budget(
        &self,
        scope_type: &str,
        user_id: Option<UserId>,
        account_id: Option<AccountId>,
        billing_month: NaiveDate,
        limit_str: &str,
        incurred_str: Option<&str>,
        committed_str: &str,
        pause_create_on_exceed: bool,
    ) -> anyhow::Result<Uuid> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO cost_budgets (
                scope_type, tenant_user_id, cloud_account_id, billing_period_month,
                currency, monthly_limit, incurred_amount, committed_estimate_amount,
                warn_threshold_bps, pause_create_on_exceed, updated_at
             ) VALUES ($1, $2, $3, $4, 'USD', $5::numeric(20,6), $6::numeric(20,6), $7::numeric(20,6), 8000, $8, $9)
             RETURNING id",
        )
        .bind(scope_type)
        .bind(user_id.map(|u| u.0))
        .bind(account_id.map(|a| a.0))
        .bind(billing_month)
        .bind(limit_str)
        .bind(incurred_str)
        .bind(committed_str)
        .bind(pause_create_on_exceed)
        .bind(self.clock.now_utc())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn seed_breaker_lock(
        &self,
        instance_id: InstanceId,
        owner_id: UserId,
        account_id: AccountId,
        billing_month: NaiveDate,
        status: BreakerLockStatus,
    ) -> anyhow::Result<Uuid> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let status_str = match status {
            BreakerLockStatus::Clear => "clear",
            BreakerLockStatus::Active => "active",
            BreakerLockStatus::ReStopping => "re_stopping",
            BreakerLockStatus::ControlledStartPending => "controlled_start_pending",
            BreakerLockStatus::ControlledStartMonitoring => "controlled_start_monitoring",
            BreakerLockStatus::Released => "released",
        };
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO circuit_breaker_locks (
                scope_type, instance_id, tenant_user_id, cloud_account_id,
                resource_generation, billing_period_month, lock_status,
                consecutive_confirmations, evidence_sealed, tripped_at
             ) VALUES ('instance', $1, $2, $3, 1, $4, $5, 3, $6, $7)
             RETURNING id",
        )
        .bind(instance_id.0)
        .bind(owner_id.0)
        .bind(account_id.0)
        .bind(billing_month)
        .bind(status_str)
        .bind(json!({ "reason": "monthly_traffic_exceeded", "used_bytes": 500_000_000_000_i64 }))
        .bind(self.clock.now_utc())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn seed_destruction_countdown(
        &self,
        instance_id: InstanceId,
        owner_id: UserId,
        account_id: AccountId,
        status: DestructionState,
        scheduled_destroy_at: Option<DateTime<Utc>>,
    ) -> anyhow::Result<Uuid> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let status_str = match status {
            DestructionState::PendingPreNotice => "pending_pre_notice",
            DestructionState::CountdownWaiting => "countdown_waiting",
            _ => "countdown_waiting",
        };
        let trigger_str = match DestructionTriggerPath::TrafficThreshold {
            DestructionTriggerPath::TrafficThreshold => "traffic_threshold",
            DestructionTriggerPath::PostStopDelay => "post_stop_delay",
            DestructionTriggerPath::PureExpiry => "pure_expiry",
        };
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO destruction_countdowns (
                instance_id, tenant_user_id, cloud_account_id, resource_generation,
                trigger_path, status, notice_accepted, scheduled_destroy_at, created_at, updated_at
             ) VALUES ($1, $2, $3, 1, $4, $5, true, $6, $7, $7)
             RETURNING id",
        )
        .bind(instance_id.0)
        .bind(owner_id.0)
        .bind(account_id.0)
        .bind(trigger_str)
        .bind(status_str)
        .bind(scheduled_destroy_at)
        .bind(self.clock.now_utc())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn seed_job(
        &self,
        owner_id: Option<UserId>,
        account_id: Option<AccountId>,
        instance_id: Option<InstanceId>,
        action_type: &str,
        status: JobState,
    ) -> anyhow::Result<Uuid> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let status_str = match status {
            JobState::Queued => "queued",
            JobState::Running => "running",
            JobState::WaitingCloud => "waiting_cloud",
            JobState::WaitingVerification => "waiting_verification",
            JobState::Retrying => "retrying",
            JobState::Succeeded => "succeeded",
            JobState::Failed => "failed",
            JobState::Cancelled => "cancelled",
            JobState::UnknownOutcome => "unknown_outcome",
        };
        let finished_at = if matches!(
            status,
            JobState::Succeeded | JobState::Failed | JobState::Cancelled
        ) {
            Some(self.clock.now_utc())
        } else {
            None
        };
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (
                tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                target_resource_generation, action_type, trigger_source, status,
                attempt_count, max_attempts, next_run_at, created_at, updated_at, finished_at
             ) VALUES ($1, $1, $2, $3, $4, $5, 'ui', $6, 1, 3, $7, $7, $7, $8)
             RETURNING id",
        )
        .bind(owner_id.map(|u| u.0))
        .bind(account_id.map(|a| a.0))
        .bind(instance_id.map(|i| i.0))
        .bind(instance_id.map(|_| 1_i64))
        .bind(action_type)
        .bind(status_str)
        .bind(self.clock.now_utc())
        .bind(finished_at)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn seed_failed_notification(
        &self,
        owner_id: UserId,
        title: &str,
        summary: &str,
    ) -> anyhow::Result<()> {
        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;
        let chan_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO notification_channels (
                id, tenant_user_id, scope, channel_type, name,
                config_json, encrypted_secrets, key_version, nonce, is_enabled
             ) VALUES ($1, $2, 'user', 'telegram', 'test-chan', '{}'::jsonb, $3, 1, $4, true)",
        )
        .bind(chan_id)
        .bind(owner_id.0)
        .bind(&b"enc"[..])
        .bind(&b"nonce1234567"[..])
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO notification_outbox (
                tenant_user_id, channel_id, event_type, severity, dedupe_key,
                payload_redacted, status, attempt_count, max_attempts, created_at
             ) VALUES ($1, $2, 'traffic.threshold', 'high', $3, $4, 'failed', 5, 5, $5)",
        )
        .bind(owner_id.0)
        .bind(chan_id)
        .bind(format!("dedup_{}", Uuid::new_v4()))
        .bind(json!({ "title": title, "summary": summary }))
        .bind(self.clock.now_utc())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

async fn seed_users(admin_pool: &PgPool, now: DateTime<Utc>) -> anyhow::Result<D34SeedUsers> {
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
    let admin = make("d34_admin", Role::SuperAdmin);
    let alice = make("d34_alice", Role::Member);
    let bob = make("d34_bob", Role::Member);
    let readonly_u = make("d34_ro", Role::Readonly);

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
    Ok(D34SeedUsers {
        admin,
        alice,
        bob,
        readonly_u,
    })
}

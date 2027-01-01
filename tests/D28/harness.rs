use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, BucketStatus, Clock, CoreError, CoreResult,
    ErrorCode, InstanceId, ResourceGenerationRef, Role, TrafficMetricBucket, UserId, UserStatus,
};
use cp_db::db::{
    begin_rls_tx, begin_worker_tx, connect_pool_with_hygiene, run_migrations, DbContext,
    DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::d07::D07Repo;
use cp_db::repos::d08::{D08Repo, SharedPoolEventType, UpsertSharedPoolInput};
use cp_db::repos::d16::D16Repo;
use cp_db::repos::d28::D28Repo;
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::metering::ledger::TrafficLedgerService;
use cp_domain::policies::traffic::TrafficPolicyService;
use cp_http::common::axum::{body::to_bytes, Extension, Router};
use cp_http::common::http::{header::CONTENT_TYPE, HeaderMap, Method, Request, StatusCode};
use cp_http::common::{
    async_trait, canonical_params_digest_str, compute_target_scope_digest, digest_str_to_bytes,
    with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d16::D16HttpDeps;
use cp_http::routes::d28::D28HttpServices;
use cp_jobs::commands::PgCommandBus;
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::messaging::core::ChannelRegistry;
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::SimClock;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d28_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d28_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d28_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d28_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d28_system_pw";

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
            let db_name = format!("cp_d28_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d28-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D28",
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
                    tokio::time::sleep(Duration::from_millis(100)).await;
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

pub struct D28SeedUsers {
    pub admin: AuthPrincipal,
    pub alice: AuthPrincipal,
    pub bob: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

#[allow(dead_code)]
pub struct D28TestEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub d07_repo: D07Repo,
    pub d08_repo: D08Repo,
    pub d16_repo: D16Repo,
    pub d28_repo: D28Repo,
    pub policy_service: Arc<TrafficPolicyService>,
    pub ledger_service: Arc<TrafficLedgerService>,
    pub auth_tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
    pub users: D28SeedUsers,
    pub router: Router,
}

impl D28TestEnv {
    pub async fn start_at(initial_utc: DateTime<Utc>) -> anyhow::Result<Self> {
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

        let d07_repo = D07Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone());
        let d08_repo = D08Repo::with_pools(
            pools.app.clone(),
            pools.scanner.clone(),
            pools.system.clone(),
        );
        let d16_repo = D16Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let d28_repo = D28Repo::with_pools(pools.app.clone(), pools.system.clone());

        let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let policy_service = Arc::new(TrafficPolicyService::new(
            d28_repo.clone(),
            clock_dyn.clone(),
        ));
        let ledger_service = Arc::new(TrafficLedgerService::new(
            d08_repo.clone(),
            clock_dyn.clone(),
        ));

        let c02_repo = cp_db::repos::c02::C02Repo::new(pools.app.clone())
            .with_system_pool(pools.system.clone());
        let authz = Arc::new(C02AuthzService::new(
            c02_repo,
            RevocationBroadcaster::default(),
        ));
        let bus = Arc::new(PgCommandBus::from_pools(&pools).with_clock(clock_dyn.clone()));

        let d28_services = Arc::new(D28HttpServices::new(
            Arc::clone(&policy_service),
            authz,
            Arc::clone(&bus),
        ));

        let key = MasterKey::from_raw_bytes([0x42u8; 32])?;
        let ring = MasterKeyRing::from_keys(1, [(1, key)])?;
        let cipher = Arc::new(AesGcmSecretCipher::new(ring)?);
        let d16_deps = Arc::new(
            D16HttpDeps::new(
                d16_repo.clone(),
                cipher,
                b"d28-test-unsub-secret-32-bytes!!",
            )
            .with_registry(Arc::new(ChannelRegistry::new()))
            .with_clock(clock_dyn),
        );

        let app_state =
            AppState::default().with_authenticator(Arc::new(DynamicTokenAuthenticator {
                tokens: Arc::clone(&auth_tokens),
            }));
        let router = with_request_id_layer(
            build_router(app_state)
                .layer(Extension(d28_services))
                .layer(Extension(d16_deps))
                .layer(Extension(C12CommandDeps::new(bus))),
        );

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            d07_repo,
            d08_repo,
            d16_repo,
            d28_repo,
            policy_service,
            ledger_service,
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

    pub fn refresh_all_reauth(&self) {
        let now = self.clock.now_utc();
        let mut guard = self.auth_tokens.lock().expect("tokens lock");
        for p in guard.values_mut() {
            p.last_reauth_at = Some(now);
        }
    }

    #[allow(dead_code)]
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
    ) -> anyhow::Result<InstanceId> {
        self.d08_repo
            .ensure_bundle_equivalence_group(
                eq_group,
                "d28 test equivalence group",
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
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO instances (
                cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name,
                display_alias, resource_generation, platform, blueprint_id, bundle_id,
                equivalence_group_key, power_state, lifecycle_state, ownership_status,
                created_at
             ) VALUES (
                $1, $2, $3, $4, $5,
                $5, 1, 'linux', 'ubuntu_24_04', $6,
                $7, 'running', 'active', 'assigned',
                $8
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
        .bind(self.clock.now_utc() - ChronoDuration::hours(2))
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(InstanceId(id))
    }

    #[allow(dead_code)]
    pub async fn set_user_auto_destroy_quota(
        &self,
        user_id: UserId,
        can_auto_destroy: bool,
    ) -> anyhow::Result<()> {
        let mut tx = begin_worker_tx(&self.pools.system).await?;
        sqlx::query(
            "INSERT INTO user_quotas (tenant_user_id, can_destroy, can_auto_destroy)
             VALUES ($1, true, $2)
             ON CONFLICT (tenant_user_id)
             DO UPDATE SET can_auto_destroy = EXCLUDED.can_auto_destroy",
        )
        .bind(user_id.0)
        .bind(can_auto_destroy)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn seed_critical_channel(
        &self,
        owner: Option<UserId>,
        scope: &str,
        name: &str,
        is_enabled: bool,
        allow_urgent_override: bool,
    ) -> anyhow::Result<Uuid> {
        let mut tx = begin_rls_tx(
            &self.pools.app,
            DbContext::for_user(self.users.admin.user_id, Role::SuperAdmin),
        )
        .await?;
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO notification_channels (
                id, tenant_user_id, scope, channel_type, name,
                config_json, encrypted_secrets, key_version, nonce,
                is_enabled, allow_urgent_override
             ) VALUES (
                $1, $2, $3, 'telegram', $4,
                '{}'::jsonb, $5, 1, $6,
                $7, $8
             )",
        )
        .bind(id)
        .bind(owner.map(|u| u.0))
        .bind(scope)
        .bind(name)
        .bind(&b"enc"[..])
        .bind(&b"nonce1234567"[..])
        .bind(is_enabled)
        .bind(allow_urgent_override)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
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
                "d28 test equivalence group",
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
                    note: Some("d28 test seed".to_string()),
                    calculation_basis: "test_seed".to_string(),
                    completeness: "complete".to_string(),
                    actor_user_id: None,
                    occurred_at: now,
                },
            )
            .await?;
        Ok(row.ledger.id)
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
}

async fn seed_users(admin_pool: &PgPool, now: DateTime<Utc>) -> anyhow::Result<D28SeedUsers> {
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
    let admin = make("d28_admin", Role::SuperAdmin);
    let alice = make("d28_alice", Role::Member);
    let bob = make("d28_bob", Role::Member);
    let readonly_u = make("d28_ro", Role::Readonly);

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
    Ok(D28SeedUsers {
        admin,
        alice,
        bob,
        readonly_u,
    })
}

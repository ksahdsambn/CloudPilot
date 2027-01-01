use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, InstanceId, InstancePowerState, IpAddressType,
    LightsailInstanceInfo, RequestId, Role, SessionId, UserId, UserStatus,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_http::common::axum::body::Body;
use cp_http::common::axum::Extension;
use cp_http::common::axum::Router;
use cp_http::common::http::{Request, Response};
use cp_http::common::{
    async_trait, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential,
};
use cp_http::routes::build_router;
use cp_http::routes::c06::C06HttpService;
use cp_http::routes::d02::D02HttpService;
use cp_providers::aws::credentials::SystemClock;
use cp_sim::aws::SimAwsSuite;
use cp_sim::clock::SimClock;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d02_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d02_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d02_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d02_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d02_system_pw";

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
            let db_name = format!("cp_d02_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d02-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D02",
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
            std::thread::sleep(Duration::from_millis(100));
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
                .with_max_connections(4),
        )
        .await?;
        run_migrations(&admin_pool).await?;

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
            .execute(&admin_pool)
            .await?;
        }

        Ok(admin_pool)
    }

    pub fn role_url(&self, role: DbRole) -> String {
        let (user, pw) = match role {
            DbRole::Migrator => ("cp_migrator", TEST_MIGRATOR_PW),
            DbRole::App => ("cp_app", TEST_APP_PW),
            DbRole::Scanner => ("cp_scanner", TEST_SCANNER_PW),
            DbRole::System => ("cp_system", TEST_SYSTEM_PW),
        };
        format!("postgres://{user}:{pw}@{}/{}", self.host_port, self.db_name)
    }

    pub fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        Ok(DbPoolsConfig::from_urls(
            self.role_url(DbRole::Migrator),
            self.role_url(DbRole::App),
            self.role_url(DbRole::Scanner),
            self.role_url(DbRole::System),
        ))
    }
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker")
                .args(["rm", "-f", "-v", &name])
                .output();
        } else if let (Some(ref base), Some(ref db)) =
            (&self.external_base_url, &self.external_db_name)
        {
            if let Ok(rt) = tokio::runtime::Runtime::new() {
                rt.block_on(async {
                    if let Ok(pool) = PgPoolOptions::new().max_connections(1).connect(base).await {
                        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                            "DROP DATABASE IF EXISTS \"{db}\" WITH (FORCE)"
                        )))
                        .execute(&pool)
                        .await;
                        pool.close().await;
                    }
                });
            }
        }
    }
}

fn replace_db_in_url(base_url: &str, new_db: &str) -> anyhow::Result<(String, String)> {
    let without_scheme = base_url
        .strip_prefix("postgres://")
        .or_else(|| base_url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("invalid postgres URL"))?;
    let at_pos = without_scheme
        .rfind('@')
        .ok_or_else(|| anyhow::anyhow!("missing @ in postgres URL"))?;
    let host_and_db = &without_scheme[at_pos + 1..];
    let slash_pos = host_and_db.find('/').unwrap_or(host_and_db.len());
    let host_port = host_and_db[..slash_pos].to_string();
    let prefix = &base_url[..base_url.len() - (host_and_db.len() - slash_pos)];
    let new_url = format!("{prefix}/{new_db}");
    Ok((host_port, new_url))
}

#[derive(Clone, Default)]
pub struct TestAuthenticator {
    tokens: Arc<RwLock<HashMap<String, AuthPrincipal>>>,
}

impl TestAuthenticator {
    pub fn register(&self, token: impl Into<String>, principal: AuthPrincipal) {
        self.tokens
            .write()
            .expect("auth lock")
            .insert(token.into(), principal);
    }
}

#[async_trait]
impl AuthAuthenticator for TestAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> cp_core::CoreResult<AuthenticatedSession> {
        let raw = match credential {
            PresentedCredential::BearerToken(t) => t.as_str(),
            PresentedCredential::SessionCookie { session_token, .. } => session_token.as_str(),
        };
        let guard = self.tokens.read().expect("auth lock");
        let Some(p) = guard.get(raw) else {
            return Err(cp_core::CoreError::new(
                cp_core::ErrorCode::Unauthorized,
                "invalid test token",
            ));
        };
        Ok(AuthenticatedSession {
            principal: p.clone(),
            csrf_token: Some("test-csrf".to_string()),
        })
    }
}

pub fn make_session_principal(
    user_id: Uuid,
    username: &str,
    role: Role,
    recent_reauth: bool,
) -> AuthPrincipal {
    AuthPrincipal {
        user_id: UserId(user_id),
        external_id: user_id,
        username: username.to_string(),
        role,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: Some(SessionId(user_id)),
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
    name: &str,
    region: &str,
    aws_account_id: &str,
    state: InstancePowerState,
    public_ip: Ipv4Addr,
) -> LightsailInstanceInfo {
    LightsailInstanceInfo {
        name: name.to_string(),
        arn: format!("arn:aws:lightsail:{region}:{aws_account_id}:Instance/{name}"),
        created_at: Utc::now() - ChronoDuration::hours(2),
        region: region.to_string(),
        availability_zone: format!("{region}a"),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state,
        ip_address_type: IpAddressType::Dualstack,
        public_ipv4: Some(IpAddr::V4(public_ip)),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))),
        ipv6_addresses: vec![],
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags: BTreeMap::from([("ManagedBy".to_string(), "CloudPilot".to_string())]),
    }
}

#[derive(Clone, Debug)]
pub struct D02Fixture {
    pub admin_id: Uuid,
    pub member_a_id: Uuid,
    pub member_b_id: Uuid,
    pub readonly_id: Uuid,
    pub account_id: Uuid,
    pub aws_account_id: String,
    pub cred_id: Uuid,
    pub inst_a1_id: Uuid,
    pub inst_a2_id: Uuid,
    pub inst_b1_id: Uuid,
    pub inst_ro_id: Uuid,
}

pub async fn seed_d02_fixture(admin_pool: &PgPool) -> anyhow::Result<D02Fixture> {
    let admin_id = Uuid::new_v4();
    let member_a_id = Uuid::new_v4();
    let member_b_id = Uuid::new_v4();
    let readonly_id = Uuid::new_v4();
    let account_id = Uuid::new_v4();
    let cred_id = Uuid::new_v4();
    let inst_a1_id = Uuid::new_v4();
    let inst_a2_id = Uuid::new_v4();
    let inst_b1_id = Uuid::new_v4();
    let inst_ro_id = Uuid::new_v4();
    let aws_account_id = "111122223333".to_string();

    let mut tx = admin_pool.begin().await?;

    for (uid, uname, role) in [
        (admin_id, "admin_d02", "super_admin"),
        (member_a_id, "member_a_d02", "member"),
        (member_b_id, "member_b_d02", "member"),
        (readonly_id, "readonly_d02", "readonly"),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, display_name, password_hash, role, status, mfa_required, mfa_enrolled)
             VALUES ($1, $2, $3, $2, 'hash', $4, 'active', ($4 = 'super_admin'), ($4 = 'super_admin'))",
        )
        .bind(uid)
        .bind(uname)
        .bind(format!("{uname}@example.test"))
        .bind(role)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO user_sessions (id, user_id, session_token_hash, csrf_secret_hash, token_version, last_reauth_at, expires_at)
             VALUES ($1, $1, decode(md5($1::text), 'hex'), decode(md5('csrf'), 'hex'), 1, now(), now() + interval '1 day')",
        )
        .bind(uid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO user_quotas (tenant_user_id, max_instances, max_daily_creates, can_destroy, can_auto_destroy)
             VALUES ($1, 20, 20, true, true)",
        )
        .bind(uid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO user_quota_counters (tenant_user_id, active_instances_count, daily_creates_used)
             VALUES ($1, 2, 0)",
        )
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, account_group, is_enabled)
         VALUES ($1, $2, 'D02 Test AWS', 'prod', true)",
    )
    .bind(account_id)
    .bind(&aws_account_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_credential_bindings (id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status)
         VALUES ($1, $2, 'access_key', 'primary', 'AKIA****D02', 1, 1, 'active')",
    )
    .bind(cred_id)
    .bind(account_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO lightsail_catalog_bundles (region, bundle_id, name, cpu_count, ram_size_gb, disk_size_gb, monthly_transfer_bytes)
         VALUES ('us-east-1', 'nano_3_0', 'Nano', 2, 0.5, 20, 1099511627776)
         ON CONFLICT (region, bundle_id) DO NOTHING",
    )
    .execute(&mut *tx)
    .await?;

    for uid in [member_a_id, member_b_id, readonly_id] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create','start','stop','reboot','rotate_ip','snapshot','destroy'], 'active', $3)",
        )
        .bind(uid)
        .bind(account_id)
        .bind(admin_id)
        .execute(&mut *tx)
        .await?;
    }

    let now = Utc::now();
    for (iid, owner, cname, alias, power, pub_ip, tags_json, created_offset_mins) in [
        (
            inst_a1_id,
            member_a_id,
            "d02-a1",
            "alpha-one",
            "running",
            "203.0.113.11",
            serde_json::json!({"env": "prod"}),
            30i64,
        ),
        (
            inst_a2_id,
            member_a_id,
            "d02-a2",
            "beta-two",
            "running",
            "203.0.113.12",
            serde_json::json!({"env": "staging"}),
            20i64,
        ),
        (
            inst_b1_id,
            member_b_id,
            "d02-b1",
            "gamma-b",
            "running",
            "203.0.113.21",
            serde_json::json!({"env": "prod"}),
            10i64,
        ),
        (
            inst_ro_id,
            readonly_id,
            "d02-ro1",
            "ro-one",
            "stopped",
            "203.0.113.31",
            serde_json::json!({"env": "ro"}),
            5i64,
        ),
    ] {
        let arn = format!("arn:aws:lightsail:us-east-1:{aws_account_id}:Instance/{cname}");
        let created = now - ChronoDuration::minutes(created_offset_mins);
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, platform, blueprint_id, bundle_id,
                power_state, lifecycle_state, ownership_status, ip_address_type,
                public_ipv4, private_ipv4, destroy_protected, tags, created_at
             ) VALUES (
                $1, $2, $3, $4, 'us-east-1', 'us-east-1a',
                $5, $6, $7, 1, 'linux', 'ubuntu_24_04', 'nano_3_0',
                $8, 'active', 'assigned', 'dualstack',
                $9::inet, '10.0.0.10'::inet, true, $10, $11
             )",
        )
        .bind(iid)
        .bind(account_id)
        .bind(owner)
        .bind(&aws_account_id)
        .bind(cname)
        .bind(alias)
        .bind(arn)
        .bind(power)
        .bind(pub_ip)
        .bind(tags_json)
        .bind(created)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(D02Fixture {
        admin_id,
        member_a_id,
        member_b_id,
        readonly_id,
        account_id,
        aws_account_id,
        cred_id,
        inst_a1_id,
        inst_a2_id,
        inst_b1_id,
        inst_ro_id,
    })
}

pub fn seed_sim_instances(sim: &SimAwsSuite, fix: &D02Fixture) {
    sim.seed_instance(
        &fix.aws_account_id,
        make_sim_instance(
            "d02-a1",
            "us-east-1",
            &fix.aws_account_id,
            InstancePowerState::Running,
            Ipv4Addr::new(203, 0, 113, 11),
        ),
    );
    sim.seed_instance(
        &fix.aws_account_id,
        make_sim_instance(
            "d02-a2",
            "us-east-1",
            &fix.aws_account_id,
            InstancePowerState::Running,
            Ipv4Addr::new(203, 0, 113, 12),
        ),
    );
    sim.seed_instance(
        &fix.aws_account_id,
        make_sim_instance(
            "d02-b1",
            "us-east-1",
            &fix.aws_account_id,
            InstancePowerState::Running,
            Ipv4Addr::new(203, 0, 113, 21),
        ),
    );
    sim.seed_instance(
        &fix.aws_account_id,
        make_sim_instance(
            "d02-ro1",
            "us-east-1",
            &fix.aws_account_id,
            InstancePowerState::Stopped,
            Ipv4Addr::new(203, 0, 113, 31),
        ),
    );
}

pub fn build_d02_app(
    pools: &DbPools,
    sim: Arc<SimAwsSuite>,
    auth: Arc<TestAuthenticator>,
) -> Router {
    let clock: Arc<dyn cp_core::Clock> = Arc::new(SystemClock);
    let d02_svc = Arc::new(D02HttpService::from_pools(pools, sim.clone(), clock));
    let c06_repo = cp_db::repos::c06::C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let c06_svc = Arc::new(C06HttpService::new(c06_repo).with_lightsail(sim));
    let state = AppState::default().with_authenticator(auth);
    build_router(state)
        .layer(Extension(d02_svc))
        .layer(Extension(c06_svc))
}

pub async fn send_json_req(
    router: &Router,
    method: &str,
    uri: &str,
    bearer_token: &str,
    idempotency_key: Option<&str>,
    confirmation_token: Option<&str>,
    body: Option<serde_json::Value>,
) -> anyhow::Result<(u16, Response<Body>, serde_json::Value)> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("cp_session={bearer_token}"))
        .header("x-csrf-token", "test-csrf")
        .header("origin", "http://localhost")
        .header("host", "localhost")
        .header("x-request-id", RequestId::new().0);
    if let Some(k) = idempotency_key {
        builder = builder.header("idempotency-key", k);
    }
    if let Some(c) = confirmation_token {
        builder = builder.header("x-confirmation-token", c);
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&b)?))?
    } else {
        builder.body(Body::empty())?
    };

    let resp = cp_http::routes::c06::send_oneshot(router.clone(), req).await?;
    let status = resp.status().as_u16();
    let (parts, resp_body) = resp.into_parts();
    let bytes = cp_http::common::axum::body::to_bytes(resp_body, 1024 * 1024).await?;
    let json_val: serde_json::Value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&bytes).to_string())
        })
    };
    let reconstructed = Response::from_parts(parts, Body::empty());
    Ok((status, reconstructed, json_val))
}

#[allow(dead_code)]
pub fn _sim_clock_unused(_c: &SimClock, _dt: DateTime<Utc>, _id: InstanceId) {}

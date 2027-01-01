use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, CoreError, CoreResult, ErrorCode,
    InstanceId, InstancePowerState, IpAddressType, LightsailInstanceInfo, Role, UserId, UserStatus,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::d07::D07Repo;
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_http::common::{
    async_trait, serve_listener, with_request_id_layer, AppState, AuthAuthenticator,
    AuthRequestMetadata, AuthenticatedSession, PresentedCredential,
};
use cp_http::routes::build_router;
use cp_http::routes::d07::D07HttpState;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d07_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d07_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d07_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d07_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d07_system_pw";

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
            let db_name = format!("cp_d07_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d07-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D07",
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
            let ready_check = Command::new("docker")
                .args([
                    "exec",
                    &container_name,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-p",
                    "5432",
                    "-U",
                    "postgres",
                    "-d",
                    &db_name,
                ])
                .output();

            if ready_check.as_ref().is_ok_and(|o| o.status.success()) {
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
            } else {
                last_err = Some("pg_isready not yet ready".to_string());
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

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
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
        Ok(admin_pool)
    }

    pub fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        Ok(DbPoolsConfig::from_urls(
            self.role_url(DbRole::Migrator, TEST_MIGRATOR_PW)?,
            self.role_url(DbRole::App, TEST_APP_PW)?,
            self.role_url(DbRole::Scanner, TEST_SCANNER_PW)?,
            self.role_url(DbRole::System, TEST_SYSTEM_PW)?,
        ))
    }

    pub async fn connect_pools(&self) -> anyhow::Result<(PgPool, DbPools)> {
        let admin = self.connect_admin_and_migrate().await?;
        let pools = DbPools::connect_and_verify(&self.pools_config()?).await?;
        Ok((admin, pools))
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
    scopes: Vec<&str>,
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
        api_token_id: Some(cp_core::ApiTokenId::new_v4()),
        scopes: scopes.into_iter().map(str::to_string).collect(),
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now() - ChronoDuration::seconds(10)),
    }
}

#[derive(Clone, Default)]
pub struct TokenMapAuthenticator {
    pub tokens: BTreeMap<String, AuthPrincipal>,
}

#[async_trait]
impl AuthAuthenticator for TokenMapAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let token = match credential {
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { session_token, .. } => session_token,
        };
        let principal = self
            .tokens
            .get(token)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "invalid test token"))?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

pub struct TestHttpClient {
    pub addr: SocketAddr,
}

pub struct HttpReply {
    pub status: u16,
    pub content_type: Option<String>,
    pub raw_body: String,
    pub body: Value,
}

pub async fn spawn_d07_server(
    auth: TokenMapAuthenticator,
    d07_state: Arc<D07HttpState>,
) -> TestHttpClient {
    let app_state = AppState::default().with_authenticator(Arc::new(auth));
    let router = with_request_id_layer(
        build_router(app_state).layer(cp_http::common::axum::Extension(d07_state)),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback port");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = serve_listener(listener, router).await;
    });
    TestHttpClient { addr }
}

impl TestHttpClient {
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        idempotency_key: Option<&str>,
        body_json: Option<Value>,
    ) -> HttpReply {
        let mut stream = TcpStream::connect(self.addr)
            .await
            .expect("connect to test server");
        let body_str = body_json
            .as_ref()
            .map(|v| serde_json::to_string(v).expect("serialize body"))
            .unwrap_or_default();

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nX-Request-Id: req_d07_test\r\n"
        );
        if let Some(tok) = bearer_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(idem) = idempotency_key {
            req.push_str(&format!("Idempotency-Key: {idem}\r\n"));
        }
        if !body_str.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body_str.len()));
        } else if method == "POST" {
            req.push_str("Content-Length: 0\r\n");
        }
        req.push_str("\r\n");
        req.push_str(&body_str);

        stream.write_all(req.as_bytes()).await.expect("write req");
        stream.flush().await.expect("flush req");

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .expect("read status");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("parse status");

        let mut content_length: Option<usize> = None;
        let mut content_type: Option<String> = None;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("read header");
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().ok();
                } else if k.trim().eq_ignore_ascii_case("content-type") {
                    content_type = Some(v.trim().to_string());
                }
            }
        }

        let raw_body = if let Some(len) = content_length {
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await.expect("read body");
            String::from_utf8_lossy(&buf).to_string()
        } else {
            let mut buf = String::new();
            reader.read_to_string(&mut buf).await.expect("read body");
            buf
        };

        let body = if raw_body.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&raw_body).unwrap_or_else(|_| Value::String(raw_body.clone()))
        };

        HttpReply {
            status,
            content_type,
            raw_body,
            body,
        }
    }
}

pub struct D07Seed {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub inst_a_id: InstanceId,
    pub inst_b_id: InstanceId,
    pub inst_r_id: InstanceId,
}

pub async fn seed_d07_fixture(
    pools: &DbPools,
    cloud_created_at: DateTime<Utc>,
) -> anyhow::Result<D07Seed> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_id = AccountId::new_v4();
    let aws_account_id = AwsAccountId("111122223333".to_string());
    let inst_a_id = InstanceId::new_v4();
    let inst_b_id = InstanceId::new_v4();
    let inst_r_id = InstanceId::new_v4();

    let mut tx = pools.app.begin().await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'admin_d07', 'admin_d07@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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
        (user_a_id, "user_a_d07", "member"),
        (user_b_id, "user_b_d07", "member"),
        (readonly_id, "readonly_d07", "readonly"),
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
         VALUES ($1, $2, 'd07-shared-prod', 'prod', $3)",
    )
    .bind(account_id.0)
    .bind(&aws_account_id.0)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    for uid in [user_a_id, user_b_id, readonly_id] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot'], ARRAY['us-east-1', 'us-west-2'], 'active', $3)",
        )
        .bind(uid.0)
        .bind(account_id.0)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    let mut sys_tx = pools.system.begin().await?;
    sqlx::query("SELECT set_config('app.system_scope', 'worker', true)")
        .execute(&mut *sys_tx)
        .await?;
    sqlx::query(
        "INSERT INTO bundle_equivalence_groups (group_key, description, vcpu_count, ram_mb, disk_gb, base_transfer_bytes)
         VALUES ('nano_3_0', 'Nano 3.0', 2, 512, 20, 1000000000000)
         ON CONFLICT (group_key) DO NOTHING",
    )
    .execute(&mut *sys_tx)
    .await?;

    for (region, monthly_bytes) in [
        ("us-east-1", 1_000_000_000_000i64),
        ("us-west-2", 1_000_000_000_000i64),
    ] {
        sqlx::query(
            "INSERT INTO lightsail_catalog_bundles (region, bundle_id, equivalence_group_key, name, cpu_count, ram_size_gb, disk_size_gb, monthly_transfer_bytes, regional_multiplier_bps, price_amount, currency, fetched_at)
             VALUES ($1, 'nano_3_0', 'nano_3_0', 'Nano', 2, 0.5, 20, $2, 10000, 5.0, 'USD', $3)
             ON CONFLICT (region, bundle_id) DO NOTHING",
        )
        .bind(region)
        .bind(monthly_bytes)
        .bind(cloud_created_at)
        .execute(&mut *sys_tx)
        .await?;
    }
    sys_tx.commit().await?;

    for (iid, owner_id, region, name) in [
        (inst_a_id, user_a_id, "us-east-1", "d07-inst-a"),
        (inst_b_id, user_b_id, "us-west-2", "d07-inst-b"),
        (inst_r_id, readonly_id, "us-east-1", "d07-inst-r"),
    ] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, cloud_created_at,
                platform, blueprint_id, bundle_id, equivalence_group_key, power_state,
                lifecycle_state, ownership_status, ip_address_type, public_ipv4
             )
             VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $7, $8, 1, $9,
                'linux', 'ubuntu_24_04', 'nano_3_0', 'nano_3_0', 'running',
                'active', 'assigned', 'dualstack', '203.0.113.10'::inet
             )",
        )
        .bind(iid.0)
        .bind(account_id.0)
        .bind(owner_id.0)
        .bind(&aws_account_id.0)
        .bind(region)
        .bind(format!("{region}a"))
        .bind(name)
        .bind(format!(
            "arn:aws:lightsail:{region}:{}:Instance/{name}",
            aws_account_id.0
        ))
        .bind(cloud_created_at)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(D07Seed {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        account_id,
        aws_account_id,
        inst_a_id,
        inst_b_id,
        inst_r_id,
    })
}

pub fn make_sim_instance(
    name: &str,
    region: &str,
    aws_account_id: &str,
    created_at: DateTime<Utc>,
) -> LightsailInstanceInfo {
    LightsailInstanceInfo {
        name: name.to_string(),
        arn: format!("arn:aws:lightsail:{region}:{aws_account_id}:Instance/{name}"),
        created_at,
        region: region.to_string(),
        availability_zone: format!("{region}a"),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state: InstancePowerState::Running,
        ip_address_type: IpAddressType::Dualstack,
        public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))),
        ipv6_addresses: Vec::new(),
        is_static_ip: false,
        monthly_transfer_gb: Some(1000),
        tags: BTreeMap::new(),
    }
}

pub fn build_c02_authz(pools: &DbPools) -> C02AuthzService {
    C02AuthzService::new(
        C02Repo::new(pools.app.clone()),
        RevocationBroadcaster::new(64),
    )
}

pub fn make_d07_repo(pools: &DbPools) -> D07Repo {
    D07Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone())
}

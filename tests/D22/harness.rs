use chrono::Utc;
use cp_core::{
    AccountId, ApiTokenId, AuthIdentityType, AuthPrincipal, AwsAccountId, InstanceId, Role, UserId,
    UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_http::common::async_trait;
use cp_http::common::axum::Router;
use cp_http::common::{
    serve_listener, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential,
};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d22_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d22_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d22_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d22_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d22_system_pw";

pub struct EphemeralPg {
    container_name: Option<String>,
    external_base_url: Option<String>,
    external_db_name: Option<String>,
    pub admin_url: String,
    host_port: String,
    db_name: String,
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        if let Some(ref name) = self.container_name {
            let _ = Command::new("docker").args(["rm", "-f", name]).output();
        }
    }
}

impl EphemeralPg {
    pub async fn start() -> anyhow::Result<Self> {
        if let Ok(base_url) = std::env::var("CP_TEST_DATABASE_URL") {
            let db_name = format!("cp_d22_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d22-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D22",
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

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&admin_url)
                .await
            {
                Ok(pool) => {
                    let v: i32 =
                        sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                            .fetch_one(&pool)
                            .await?;
                    pool.close().await;
                    assert!(v >= 170_000, "expected PostgreSQL >= 17, got {v}");
                    break;
                }
                Err(e) => {
                    if Instant::now() >= deadline {
                        anyhow::bail!("postgres:17-alpine did not become ready in time: {e}");
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }

        let mut ready = guard;
        ready.admin_url = admin_url;
        ready.host_port = host_port;
        Ok(ready)
    }

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
        let pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&self.admin_url)
                .with_min_connections(1)
                .with_max_connections(8),
        )
        .await?;
        run_migrations(&pool).await?;
        self.provision_role_passwords(&pool).await?;
        Ok(pool)
    }

    pub async fn provision_role_passwords(&self, admin_pool: &PgPool) -> anyhow::Result<()> {
        for (role, pw) in [
            ("cp_migrator", TEST_MIGRATOR_PW),
            ("cp_app", TEST_APP_PW),
            ("cp_scanner", TEST_SCANNER_PW),
            ("cp_system", TEST_SYSTEM_PW),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE {role} WITH LOGIN PASSWORD '{pw}'"
            )))
            .execute(admin_pool)
            .await?;
        }
        Ok(())
    }

    pub fn role_url(&self, role: DbRole, pw: &str) -> anyhow::Result<String> {
        if let Some(ref base_url) = self.external_base_url {
            return replace_credentials_in_url(base_url, role.pg_role_name(), pw, &self.db_name);
        }
        Ok(format!(
            "postgres://{}:{pw}@{}/{}",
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
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db_name}' AND pid <> pg_backend_pid()"
                )))
                .execute(&pool)
                .await;
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{db_name}\""
                )))
                .execute(&pool)
                .await;
                pool.close().await;
            }
        } else if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker").args(["rm", "-f", &name]).output();
        }
    }
}

fn replace_db_in_url(base_url: &str, db_name: &str) -> anyhow::Result<(String, String)> {
    let without_scheme = base_url
        .strip_prefix("postgres://")
        .or_else(|| base_url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("unsupported postgres URL scheme"))?;
    let (auth_host, _) = without_scheme
        .split_once('/')
        .unwrap_or((without_scheme, ""));
    let (_, host_port) = auth_host
        .rsplit_once('@')
        .ok_or_else(|| anyhow::anyhow!("postgres URL missing @"))?;
    Ok((
        host_port.to_string(),
        format!("postgres://{auth_host}/{db_name}"),
    ))
}

fn replace_credentials_in_url(
    base_url: &str,
    user: &str,
    pw: &str,
    db_name: &str,
) -> anyhow::Result<String> {
    let (host_port, _) = replace_db_in_url(base_url, db_name)?;
    Ok(format!("postgres://{user}:{pw}@{host_port}/{db_name}"))
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct TestSeed {
    pub admin_id: UserId,
    pub alice_id: UserId,
    pub bob_id: UserId,
    pub viewer_id: UserId,
    pub acc_1_id: AccountId,
    pub acc_2_id: AccountId,
    pub aws_acc_1: AwsAccountId,
    pub aws_acc_2: AwsAccountId,
    pub payer_aws_id: AwsAccountId,
    pub alice_instance_id: InstanceId,
    pub bob_instance_id: InstanceId,
    pub alice_channel_id: Uuid,
    pub admin_channel_id: Uuid,
    pub admin_tok_id: ApiTokenId,
    pub alice_tok_id: ApiTokenId,
    pub bob_tok_id: ApiTokenId,
    pub viewer_tok_id: ApiTokenId,
    pub alice_ro_tok_id: ApiTokenId,
}

pub fn make_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    identity_type: AuthIdentityType,
    scopes: Vec<String>,
    api_token_id: Option<ApiTokenId>,
) -> AuthPrincipal {
    AuthPrincipal {
        user_id,
        external_id: user_id.0,
        username: username.to_string(),
        role,
        status: UserStatus::Active,
        token_version: 1,
        identity_type,
        session_id: None,
        api_token_id,
        scopes,
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    }
}

pub async fn seed_cost_fixture(admin_pool: &PgPool) -> anyhow::Result<TestSeed> {
    let admin_id = UserId(Uuid::new_v4());
    let alice_id = UserId(Uuid::new_v4());
    let bob_id = UserId(Uuid::new_v4());
    let viewer_id = UserId(Uuid::new_v4());

    for (uid, uname, email, role) in [
        (
            admin_id,
            "admin_d22",
            "admin_d22@example.com",
            "super_admin",
        ),
        (alice_id, "alice_d22", "alice_d22@example.com", "member"),
        (bob_id, "bob_d22", "bob_d22@example.com", "member"),
        (
            viewer_id,
            "viewer_d22",
            "viewer_d22@example.com",
            "readonly",
        ),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, role, status, token_version, mfa_required)
             VALUES ($1, $2, $3, 'hash_d22', $4, 'active', 1, ($4 = 'super_admin'))",
        )
        .bind(uid.0)
        .bind(uname)
        .bind(email)
        .bind(role)
        .execute(admin_pool)
        .await?;

        sqlx::query(
            "INSERT INTO user_quotas (tenant_user_id, max_instances, max_daily_creates)
             VALUES ($1, 10, 10)",
        )
        .bind(uid.0)
        .execute(admin_pool)
        .await?;
    }

    let acc_1_id = AccountId(Uuid::new_v4());
    let acc_2_id = AccountId(Uuid::new_v4());
    let aws_acc_1 = AwsAccountId("111122223333".to_string());
    let aws_acc_2 = AwsAccountId("444455556666".to_string());
    let payer_aws_id = AwsAccountId("999988887777".to_string());

    for (aid, aws_id, alias) in [
        (acc_1_id, &aws_acc_1, "Primary Consolidated Member 1"),
        (acc_2_id, &aws_acc_2, "Secondary Consolidated Member 2"),
    ] {
        sqlx::query(
            "INSERT INTO cloud_accounts (id, aws_account_id, payer_account_id, alias, is_enabled, created_by_user_id)
             VALUES ($1, $2, $3, $4, true, $5)",
        )
        .bind(aid.0)
        .bind(&aws_id.0)
        .bind(&payer_aws_id.0)
        .bind(alias)
        .bind(admin_id.0)
        .execute(admin_pool)
        .await?;
    }

    // Grants: alice -> acc_1 only; bob -> acc_2 only
    for (uid, aid) in [(alice_id, acc_1_id), (bob_id, acc_2_id)] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create','start','stop','reboot'], 'active', $3)",
        )
        .bind(uid.0)
        .bind(aid.0)
        .bind(admin_id.0)
        .execute(admin_pool)
        .await?;
    }

    // Catalog bundles
    sqlx::query(
        "INSERT INTO lightsail_catalog_bundles (
            region, bundle_id, name, cpu_count, ram_size_gb, disk_size_gb,
            monthly_transfer_bytes, price_amount, currency, is_active
         ) VALUES
            ('us-east-1', 'nano_3_0', 'Nano 512MB', 2, 0.500, 20, 1099511627776, 5.000000, 'USD', true),
            ('us-east-1', 'micro_3_0', 'Micro 1GB', 2, 1.000, 40, 2199023255552, 7.000000, 'USD', true)
         ON CONFLICT (region, bundle_id) DO UPDATE SET price_amount = EXCLUDED.price_amount",
    )
    .execute(admin_pool)
    .await?;

    let alice_instance_id = InstanceId(Uuid::new_v4());
    let bob_instance_id = InstanceId(Uuid::new_v4());

    for (iid, aid, uid, aws_id, name, bundle) in [
        (
            alice_instance_id,
            acc_1_id,
            alice_id,
            &aws_acc_1,
            "cp-alice-1",
            "nano_3_0",
        ),
        (
            bob_instance_id,
            acc_2_id,
            bob_id,
            &aws_acc_2,
            "cp-bob-1",
            "micro_3_0",
        ),
    ] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, platform, blueprint_id, bundle_id,
                power_state, lifecycle_state, ownership_status
             ) VALUES ($1, $2, $3, $4, 'us-east-1', $5, $5, 'linux', 'ubuntu_24_04', $6, 'running', 'active', 'assigned')",
        )
        .bind(iid.0)
        .bind(aid.0)
        .bind(uid.0)
        .bind(&aws_id.0)
        .bind(name)
        .bind(bundle)
        .execute(admin_pool)
        .await?;
    }

    let alice_channel_id = Uuid::new_v4();
    let admin_channel_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO notification_channels (
            id, tenant_user_id, scope, channel_type, name,
            encrypted_secrets, key_version, nonce, is_enabled
         ) VALUES
            ($1, $2, 'user', 'telegram', 'Alice Telegram', E'\\\\x01', 1, E'\\\\x01', true),
            ($3, NULL, 'system_fault', 'telegram', 'Admin Faults', E'\\\\x01', 1, E'\\\\x01', true)",
    )
    .bind(alice_channel_id)
    .bind(alice_id.0)
    .bind(admin_channel_id)
    .execute(admin_pool)
    .await?;

    let admin_tok_id = ApiTokenId(Uuid::new_v4());
    let alice_tok_id = ApiTokenId(Uuid::new_v4());
    let bob_tok_id = ApiTokenId(Uuid::new_v4());
    let viewer_tok_id = ApiTokenId(Uuid::new_v4());
    let alice_ro_tok_id = ApiTokenId(Uuid::new_v4());

    for (tid, uid, tname, scopes) in [
        (admin_tok_id, admin_id, "admin-tok", vec!["*"]),
        (alice_tok_id, alice_id, "alice-tok", vec!["*"]),
        (bob_tok_id, bob_id, "bob-tok", vec!["*"]),
        (viewer_tok_id, viewer_id, "viewer-tok", vec!["*"]),
        (alice_ro_tok_id, alice_id, "alice-ro-tok", vec!["cost:read"]),
    ] {
        sqlx::query(
            "INSERT INTO api_tokens (
                id, user_id, name, token_prefix, token_hash, scopes, user_token_version, expires_at
             ) VALUES ($1, $2, $3, 'cp_tok_test', $4, $5, 1, now() + interval '7 days')",
        )
        .bind(tid.0)
        .bind(uid.0)
        .bind(tname)
        .bind(tid.0.as_bytes().as_slice())
        .bind(&scopes)
        .execute(admin_pool)
        .await?;
    }

    Ok(TestSeed {
        admin_id,
        alice_id,
        bob_id,
        viewer_id,
        acc_1_id,
        acc_2_id,
        aws_acc_1,
        aws_acc_2,
        payer_aws_id,
        alice_instance_id,
        bob_instance_id,
        alice_channel_id,
        admin_channel_id,
        admin_tok_id,
        alice_tok_id,
        bob_tok_id,
        viewer_tok_id,
        alice_ro_tok_id,
    })
}

#[derive(Clone, Default)]
pub struct TestAuthenticator {
    pub tokens: BTreeMap<String, AuthPrincipal>,
}

impl TestAuthenticator {
    pub fn with_token(mut self, token: &str, principal: AuthPrincipal) -> Self {
        self.tokens.insert(token.to_string(), principal);
        self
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
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { session_token, .. } => session_token,
        };
        let principal = self.tokens.get(raw).cloned().ok_or_else(|| {
            cp_core::CoreError::new(cp_core::ErrorCode::Unauthorized, "invalid test token")
        })?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

pub async fn spawn_router(router: Router) -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_listener(listener, router).await;
    });
    tokio::task::yield_now().await;
    Ok(addr)
}

pub async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> anyhow::Result<(u16, BTreeMap<String, String>, Value)> {
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(req.as_bytes()).await?;
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;

    let text = String::from_utf8_lossy(&raw);
    let (head, body_part) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response: {text}"))?;

    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid HTTP status line: {status_line}"))?;

    let mut resp_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let parsed_body = if body_part.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body_part).unwrap_or_else(|_| Value::String(body_part.to_string()))
    };

    Ok((status, resp_headers, parsed_body))
}

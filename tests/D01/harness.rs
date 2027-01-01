use chrono::Utc;
use cp_core::{
    ApiTokenId, AuthIdentityType, AuthPrincipal, AwsAccountId, CoreResult, Role, UserId, UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d01_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d01_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d01_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d01_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d01_system_pw";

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
            let db_name = format!("cp_d01_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d01-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D01",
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
            tokio::time::sleep(Duration::from_millis(200)).await;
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

pub fn make_session_principal(user_id: UserId, username: &str, role: Role) -> AuthPrincipal {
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
        last_reauth_at: Some(Utc::now()),
    }
}

pub fn make_api_token_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    api_token_id: ApiTokenId,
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
        api_token_id: Some(api_token_id),
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    }
}

pub fn make_test_cipher() -> CoreResult<Arc<dyn cp_core::SecretCipher>> {
    let key = MasterKey::from_raw_bytes([0x42; 32])?;
    let ring = MasterKeyRing::from_keys(1, [(1, key)])?;
    Ok(Arc::new(AesGcmSecretCipher::new(ring)?))
}

pub struct D01SeedFixture {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub tok_admin_id: ApiTokenId,
    pub tok_a_id: ApiTokenId,
    pub tok_b_id: ApiTokenId,
    pub tok_ro_id: ApiTokenId,
    pub account_a_id: Uuid,
    pub account_ungranted_id: Uuid,
    pub aws_account_id: AwsAccountId,
    pub ssh_key_a_id: Uuid,
    pub ssh_key_b_id: Uuid,
    pub firewall_tpl_id: Uuid,
}

pub async fn seed_d01_fixture(admin_pool: &PgPool) -> anyhow::Result<D01SeedFixture> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let tok_admin_id = ApiTokenId::new_v4();
    let tok_a_id = ApiTokenId::new_v4();
    let tok_b_id = ApiTokenId::new_v4();
    let tok_ro_id = ApiTokenId::new_v4();
    let account_a_id = Uuid::new_v4();
    let account_ungranted_id = Uuid::new_v4();
    let credential_a_id = Uuid::new_v4();
    let credential_u_id = Uuid::new_v4();
    let ssh_key_a_id = Uuid::new_v4();
    let ssh_key_b_id = Uuid::new_v4();
    let firewall_tpl_id = Uuid::new_v4();
    let aws_acc = "123456789012";
    let aws_acc_2 = "210987654321";

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'admin_d01', 'admin_d01@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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
        (user_a_id, "user_a_d01", "member"),
        (user_b_id, "user_b_d01", "member"),
        (readonly_id, "user_r_d01", "readonly"),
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

    for (tid, uid, tname) in [
        (tok_admin_id, admin_id, "tok_admin"),
        (tok_a_id, user_a_id, "tok_a"),
        (tok_b_id, user_b_id, "tok_b"),
        (tok_ro_id, readonly_id, "tok_ro"),
    ] {
        sqlx::query(
            "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, scopes, rate_limit_rpm, user_token_version, expires_at)
             VALUES ($1, $2, $3, 'cp_t', $4, ARRAY['*'], 600, 1, now() + interval '1 day')",
        )
        .bind(tid.0)
        .bind(uid.0)
        .bind(tname)
        .bind(tid.0.as_bytes().to_vec())
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, created_by_user_id)
         VALUES ($1, $2, 'd01-primary-aws', true, $3),
                ($4, $5, 'd01-ungranted-aws', true, $3)",
    )
    .bind(account_a_id)
    .bind(aws_acc)
    .bind(admin_id.0)
    .bind(account_ungranted_id)
    .bind(aws_acc_2)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_credential_bindings (
            id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
         ) VALUES ($1, $2, 'access_key', 'd01-cred-1', 'AKIA****1234', 1, 1, 'active', $3),
                  ($4, $5, 'access_key', 'd01-cred-2', 'AKIA****5678', 1, 1, 'active', $3)",
    )
    .bind(credential_a_id)
    .bind(account_a_id)
    .bind(admin_id.0)
    .bind(credential_u_id)
    .bind(account_ungranted_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_region_sync_states (cloud_account_id, region, availability_zones, sync_status)
         VALUES ($1, 'us-east-1', ARRAY['us-east-1a', 'us-east-1b'], 'succeeded')",
    )
    .bind(account_a_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_service_quotas (cloud_account_id, region, quota_code, quota_name, limit_value, used_value, is_unknown)
         VALUES ($1, 'us-east-1', 'L-D8F9C32A', 'Running Instances', 20, 0, false),
                ($1, 'us-east-1', 'L-4259AF9B', 'Running vCPUs', 20, 0, false)",
    )
    .bind(account_a_id)
    .execute(&mut *tx)
    .await?;

    // Grant admin and user_a/user_b/readonly access to account_a_id; user_a restricted to us-east-1 + nano_3_0/micro_3_0.
    sqlx::query(
        "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
         VALUES ($1, $2, ARRAY['create','start','stop','reboot','destroy'], 'active', $1),
                ($3, $2, ARRAY['create','start','stop','reboot','destroy'], 'active', $1),
                ($4, $2, ARRAY['start','stop'], 'active', $1)",
    )
    .bind(admin_id.0)
    .bind(account_a_id)
    .bind(user_b_id.0)
    .bind(readonly_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO user_account_grants (
            tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, allowed_bundles, allowed_blueprints, status, granted_by_user_id
         ) VALUES (
            $1, $2, ARRAY['create','start','stop','reboot','firewall','destroy'],
            ARRAY['us-east-1'], ARRAY['nano_3_0', 'micro_3_0'], ARRAY['ubuntu_24_04', 'windows_server_2022'],
            'active', $3
         )",
    )
    .bind(user_a_id.0)
    .bind(account_a_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    // Seed quotas: user_a max_instances=5, user_b max_instances=2.
    sqlx::query(
        "INSERT INTO user_quotas (
            tenant_user_id, max_instances, max_daily_creates, monthly_cost_limit,
            cost_currency, max_bundle_price, max_daily_ip_rotations, max_ddns_bindings,
            can_destroy, can_auto_destroy, updated_by_user_id
         ) VALUES
            ($1, 5, 10, 100.000000, 'USD', 20.000000, 5, 5, true, true, $4),
            ($2, 2, 10, 100.000000, 'USD', 20.000000, 5, 5, true, true, $4),
            ($3, 5, 10, 100.000000, 'USD', 20.000000, 5, 5, true, true, $4)",
    )
    .bind(user_a_id.0)
    .bind(user_b_id.0)
    .bind(admin_id.0)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    // Seed SSH keys for user_a and user_b.
    sqlx::query(
        "INSERT INTO ssh_keys (id, tenant_user_id, cloud_account_id, region, key_name, cloud_key_name, fingerprint, public_key)
         VALUES
            ($1, $2, $3, 'us-east-1', 'user-a-key', 'cp-key-a-1', 'fp:aa:bb:cc', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA user_a'),
            ($4, $5, $3, 'us-east-1', 'user-b-key', 'cp-key-b-1', 'fp:dd:ee:ff', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB user_b')",
    )
    .bind(ssh_key_a_id)
    .bind(user_a_id.0)
    .bind(account_a_id)
    .bind(ssh_key_b_id)
    .bind(user_b_id.0)
    .execute(&mut *tx)
    .await?;

    // Seed firewall template for user_a.
    sqlx::query(
        "INSERT INTO firewall_templates (id, tenant_user_id, name, is_system_preset, rules_json, description)
         VALUES ($1, $2, 'web-ssh', false, '[{\"protocol\":\"tcp\",\"from_port\":22,\"to_port\":22,\"cidrs\":[\"0.0.0.0/0\"],\"cidr_list_aliases\":[]},{\"protocol\":\"tcp\",\"from_port\":443,\"to_port\":443,\"cidrs\":[\"0.0.0.0/0\",\"::/0\"],\"cidr_list_aliases\":[]}]'::jsonb, 'SSH + HTTPS')",
    )
    .bind(firewall_tpl_id)
    .bind(user_a_id.0)
    .execute(&mut *tx)
    .await?;

    // Seed catalog bundles & blueprints in us-east-1.
    sqlx::query(
        "INSERT INTO lightsail_catalog_bundles (
            region, bundle_id, name, cpu_count, ram_size_gb, disk_size_gb,
            monthly_transfer_bytes, price_amount, currency, price_source, supported_platforms, is_active
         ) VALUES
            ('us-east-1', 'nano_3_0', 'Nano 3.0', 2, 0.500, 20, 1099511627776, 5.000000, 'USD', 'aws_catalog', ARRAY['linux'], true),
            ('us-east-1', 'micro_3_0', 'Micro 3.0', 2, 1.000, 40, 2199023255552, 7.000000, 'USD', 'aws_catalog', ARRAY['linux','windows'], true),
            ('us-east-1', 'small_3_0', 'Small 3.0', 2, 2.000, 60, 3298534883328, 12.000000, 'USD', 'aws_catalog', ARRAY['linux','windows'], true)",
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO lightsail_catalog_blueprints (
            region, blueprint_id, name, platform, blueprint_type, min_power, is_active
         ) VALUES
            ('us-east-1', 'ubuntu_24_04', 'Ubuntu 24.04 LTS', 'linux', 'os', 500, true),
            ('us-east-1', 'windows_server_2022', 'Windows Server 2022', 'windows', 'os', 1000, true)",
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(D01SeedFixture {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        tok_admin_id,
        tok_a_id,
        tok_b_id,
        tok_ro_id,
        account_a_id,
        account_ungranted_id,
        aws_account_id: AwsAccountId::parse(aws_acc).map_err(|e| anyhow::anyhow!("{e}"))?,
        ssh_key_a_id,
        ssh_key_b_id,
        firewall_tpl_id,
    })
}

use cp_core::{CoreError, ErrorCode};
use cp_http::common::{
    async_trait, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession, PresentedCredential,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub struct TokenMapAuthenticator {
    pub tokens: Arc<HashMap<String, AuthPrincipal>>,
}

#[async_trait]
impl AuthAuthenticator for TokenMapAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let raw = match credential {
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { .. } => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "Only bearer token auth is wired in this test double",
                ));
            }
        };
        let principal =
            self.tokens.get(raw).cloned().ok_or_else(|| {
                CoreError::new(ErrorCode::Unauthorized, "Invalid test bearer token")
            })?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

pub struct HttpTestResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

pub async fn send_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> anyhow::Result<HttpTestResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP status line: {status_line}"))?
        .parse()?;

    let mut resp_headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body_bytes = Vec::new();
    reader.read_to_end(&mut body_bytes).await?;
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();

    Ok(HttpTestResponse {
        status,
        headers: resp_headers,
        body: body_str,
    })
}

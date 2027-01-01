use chrono::{DateTime, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, AwsAccountId, CoreResult, InstancePowerState, IpAddressType,
    LightsailInstanceInfo, Role, SshKeyId, UserId, UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_http::common::async_trait;
use cp_http::common::{
    AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession, PresentedCredential,
};
use cp_jobs::jobs::hash_confirmation_token;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d06_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d06_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d06_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d06_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d06_system_pw";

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
            let db_name = format!("cp_d06_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d06-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D06",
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
            tokio::time::sleep(Duration::from_millis(150)).await;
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

#[derive(Clone, Default)]
pub struct TestTokenAuthenticator {
    tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
}

impl TestTokenAuthenticator {
    pub fn insert(&self, token: impl Into<String>, principal: AuthPrincipal) {
        self.tokens
            .lock()
            .expect("auth lock")
            .insert(token.into(), principal);
    }
}

#[async_trait]
impl AuthAuthenticator for TestTokenAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let token = match credential {
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { .. } => {
                return Err(cp_core::CoreError::new(
                    cp_core::ErrorCode::Unauthorized,
                    "session cookie not configured in test authenticator",
                ));
            }
        };
        let guard = self.tokens.lock().expect("auth lock");
        let principal = guard.get(token).cloned().ok_or_else(|| {
            cp_core::CoreError::new(cp_core::ErrorCode::Unauthorized, "invalid bearer token")
        })?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

pub fn make_session_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    recent_reauth_at: Option<DateTime<Utc>>,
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
        last_reauth_at: recent_reauth_at,
    }
}

pub struct D06SeedFixture {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub account_id: Uuid,
    pub credential_id: Uuid,
    pub aws_account_id: AwsAccountId,
    pub instance_a1_id: Uuid,
    pub instance_b1_id: Uuid,
    pub instance_ro1_id: Uuid,
    pub instance_a_tombstoned_id: Uuid,
    pub ssh_key_a_id: SshKeyId,
}

pub async fn seed_d06_fixture(admin_pool: &PgPool) -> anyhow::Result<D06SeedFixture> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_id = Uuid::new_v4();
    let credential_id = Uuid::new_v4();
    let instance_a1_id = Uuid::new_v4();
    let instance_b1_id = Uuid::new_v4();
    let instance_ro1_id = Uuid::new_v4();
    let instance_a_tombstoned_id = Uuid::new_v4();
    let ssh_key_a_id = SshKeyId(Uuid::new_v4());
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
         VALUES ($1, 'admin_d06', 'admin_d06@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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
        (user_a_id, "user_a_d06", "member"),
        (user_b_id, "user_b_d06", "member"),
        (readonly_id, "user_ro_d06", "readonly"),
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
         VALUES ($1, $2, 'shared-d06-aws', true, $3)",
    )
    .bind(account_id)
    .bind(aws_acc)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_credential_bindings (
            id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
         ) VALUES ($1, $2, 'access_key', 'd06-primary', 'AKIA****1234', 1, 1, 'active', $3)",
    )
    .bind(credential_id)
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    for uid in [admin_id, user_a_id, user_b_id, readonly_id] {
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

    for uid in [admin_id, user_a_id, user_b_id] {
        sqlx::query(
            "INSERT INTO user_quotas (
                tenant_user_id, max_instances, max_daily_creates, monthly_cost_limit,
                cost_currency, max_bundle_price, max_daily_ip_rotations, max_ddns_bindings,
                can_destroy, can_auto_destroy, updated_by_user_id
             ) VALUES ($1, 3, 5, 50.000000, 'USD', 20.000000, 5, 5, true, true, $2)",
        )
        .bind(uid.0)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    for (inst_id, owner_id, cname, alias, lc_state, deleted_at) in [
        (
            instance_a1_id,
            user_a_id,
            "cp-d06-a1",
            "alpha-1",
            "active",
            None,
        ),
        (
            instance_b1_id,
            user_b_id,
            "cp-d06-b1",
            "beta-1",
            "active",
            None,
        ),
        (
            instance_ro1_id,
            readonly_id,
            "cp-d06-ro1",
            "ro-1",
            "active",
            None,
        ),
        (
            instance_a_tombstoned_id,
            user_a_id,
            "cp-d06-a-dead",
            "alpha-dead",
            "deleted",
            Some(Utc::now()),
        ),
    ] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                availability_zone, cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state,
                destroy_protected, deleted_at
             ) VALUES (
                $1, $2, $3, $4, 'us-east-1',
                'us-east-1a', $5, $6, $7, 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', $8,
                false, $9
             )",
        )
        .bind(inst_id)
        .bind(account_id)
        .bind(owner_id.0)
        .bind(aws_acc)
        .bind(cname)
        .bind(alias)
        .bind(format!(
            "arn:aws:lightsail:us-east-1:{aws_acc}:Instance/{inst_id}"
        ))
        .bind(lc_state)
        .bind(deleted_at)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO ssh_keys (
            id, tenant_user_id, cloud_account_id, region, key_name, cloud_key_name, fingerprint, public_key
         ) VALUES ($1, $2, $3, 'us-east-1', 'd06-key-a', 'd06-key-a', 'SHA256:d06testkey', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID06test')",
    )
    .bind(ssh_key_a_id.0)
    .bind(user_a_id.0)
    .bind(account_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(D06SeedFixture {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        account_id,
        credential_id,
        aws_account_id: AwsAccountId(aws_acc.to_string()),
        instance_a1_id,
        instance_b1_id,
        instance_ro1_id,
        instance_a_tombstoned_id,
        ssh_key_a_id,
    })
}

pub async fn insert_confirmation_token(
    admin_pool: &PgPool,
    user_id: UserId,
    raw_token: &str,
    action_type: &str,
    target_scope_digest: &[u8],
    params_digest: &[u8],
    expires_at: DateTime<Utc>,
) -> anyhow::Result<()> {
    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'member', true),
                set_config('app.system_scope', '', true)",
    )
    .bind(user_id.0.to_string())
    .execute(&mut *tx)
    .await?;
    let hash = hash_confirmation_token(raw_token);
    sqlx::query(
        "INSERT INTO reauth_confirmations (
            user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at
         ) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(user_id.0)
    .bind(hash)
    .bind(action_type)
    .bind(target_scope_digest)
    .bind(params_digest)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub fn make_sim_instance(
    cloud_name: &str,
    inst_id: Uuid,
    aws_account_id: &str,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
    tags.insert("ResourceID".to_string(), inst_id.to_string());

    LightsailInstanceInfo {
        name: cloud_name.to_string(),
        arn: format!("arn:aws:lightsail:us-east-1:{aws_account_id}:Instance/{inst_id}"),
        created_at: Utc::now(),
        region: "us-east-1".to_string(),
        availability_zone: "us-east-1a".to_string(),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state: InstancePowerState::Running,
        ip_address_type: IpAddressType::Dualstack,
        public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 42))),
        ipv6_addresses: Vec::new(),
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags,
    }
}

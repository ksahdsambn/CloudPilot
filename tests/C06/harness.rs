use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, AwsAccountId, InstancePowerState, IpAddressType,
    LightsailInstanceInfo, Role, UserId, UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_http::common::{
    async_trait, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession, PresentedCredential,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_c06_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_c06_migrator_pw";
pub const TEST_APP_PW: &str = "cp_c06_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_c06_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_c06_system_pw";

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
            let db_name = format!("cp_c06_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-c06-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=C06",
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

            if Instant::now() >= deadline {
                anyhow::bail!(
                    "timed out waiting for postgres:17-alpine ({container_name}) readiness: {:?}",
                    last_err
                );
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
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

pub fn make_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    recent_reauth: bool,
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
        last_reauth_at: if recent_reauth {
            Some(Utc::now())
        } else {
            None
        },
    }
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
    ) -> cp_core::CoreResult<AuthenticatedSession> {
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

pub struct C06SeedFixture {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub account_id: Uuid,
    pub aws_account_id: AwsAccountId,
    pub instance_a1_id: Uuid,
    pub instance_a2_id: Uuid,
    pub instance_a3_id: Uuid,
    pub instance_b1_id: Uuid,
}

pub async fn seed_c06_fixture(admin_pool: &PgPool) -> anyhow::Result<C06SeedFixture> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_id = Uuid::new_v4();
    let instance_a1_id = Uuid::new_v4();
    let instance_a2_id = Uuid::new_v4();
    let instance_a3_id = Uuid::new_v4();
    let instance_b1_id = Uuid::new_v4();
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
         VALUES ($1, 'admin_c06', 'admin_c06@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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
        (user_a_id, "user_a_c06", "member"),
        (user_b_id, "user_b_c06", "member"),
        (readonly_id, "user_r_c06", "readonly"),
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
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, $2, 'shared-c06-aws', $3)",
    )
    .bind(account_id)
    .bind(aws_acc)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    for uid in [user_a_id, user_b_id, readonly_id] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot', 'delete', 'rotate_ip'], 'active', $3)",
        )
        .bind(uid.0)
        .bind(account_id)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    for (inst_id, owner_id, cname, alias) in [
        (instance_a1_id, user_a_id, "cp-c06-a1", "alpha-1"),
        (instance_a2_id, user_a_id, "cp-c06-a2", "alpha-2"),
        (instance_a3_id, user_a_id, "cp-c06-a3", "alpha-3"),
        (instance_b1_id, user_b_id, "cp-c06-b1", "beta-1"),
    ] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state,
                destroy_protected
             ) VALUES (
                $1, $2, $3, $4, 'us-east-1',
                $5, $6, $7, 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active',
                false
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
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(C06SeedFixture {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        account_id,
        aws_account_id: AwsAccountId(aws_acc.to_string()),
        instance_a1_id,
        instance_a2_id,
        instance_a3_id,
        instance_b1_id,
    })
}

pub fn make_sim_instance(
    cloud_name: &str,
    inst_id: Uuid,
    aws_account_id: &str,
    state: InstancePowerState,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
    tags.insert("ResourceID".to_string(), inst_id.to_string());

    LightsailInstanceInfo {
        name: cloud_name.to_string(),
        arn: format!("arn:aws:lightsail:us-east-1:{aws_account_id}:Instance/{inst_id}"),
        created_at: Utc::now() - ChronoDuration::hours(1),
        region: "us-east-1".to_string(),
        availability_zone: "us-east-1a".to_string(),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state,
        ip_address_type: IpAddressType::Dualstack,
        public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 12))),
        ipv6_addresses: vec![],
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags,
    }
}

use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, CoreError, CoreResult, ErrorCode, InstanceId,
    NotificationChannelKind, NotificationSeverity, Role, SecretCipher, UserId, UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_db::repos::d16::{
    CreateChannelDbInput, CreateOrUpdateRuleDbInput, D16Repo, NotificationChannelRecord,
    NotificationScope,
};
use cp_http::common::async_trait;
use cp_providers::messaging::core::validate_and_split_channel_config;
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d33_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d33_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d33_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d33_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d33_system_pw";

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
            let db_name = format!("cp_d33_test_{}", Uuid::new_v4().simple());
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

            let db_name_copy = db_name_owned(&admin_url);
            return Ok(Self {
                container_name: None,
                external_base_url: Some(base_url),
                external_db_name: Some(db_name),
                admin_url,
                host_port,
                db_name: db_name_copy,
            });
        }

        let container_name = format!("cp-d33-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D33",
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
        let port_str = String::from_utf8_lossy(&port_out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if port_str.is_empty() {
            anyhow::bail!("docker port returned empty output for {container_name}");
        }
        let host_port = if port_str.starts_with("127.0.0.1:") {
            port_str
        } else {
            let port = port_str.rsplit(':').next().unwrap_or("5432");
            format!("127.0.0.1:{port}")
        };
        let admin_url = format!("postgres://postgres:{TEST_ADMIN_PW}@{host_port}/{db_name}");

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut last_err: Option<String> = None;
        loop {
            if Instant::now() >= deadline {
                anyhow::bail!(
                    "timed out waiting for postgres:17-alpine ({container_name}) readiness: {:?}",
                    last_err
                );
            }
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
            tokio::time::sleep(Duration::from_millis(100)).await;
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

fn db_name_owned(url: &str) -> String {
    url.rsplit('/')
        .next()
        .unwrap_or("cloudpilot_test")
        .split('?')
        .next()
        .unwrap_or("cloudpilot_test")
        .to_string()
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

pub fn make_test_cipher() -> Arc<dyn SecretCipher> {
    let key = MasterKey::from_raw_bytes([0x33u8; 32]).expect("raw key");
    let ring = MasterKeyRing::from_keys(1, [(1, key)]).expect("insert key v1");
    Arc::new(AesGcmSecretCipher::new(ring).expect("cipher"))
}

pub fn make_principal(
    user_id: UserId,
    username: &str,
    role: Role,
    reauth_at: Option<DateTime<Utc>>,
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
        last_reauth_at: reauth_at,
    }
}

pub struct D33SeedUsers {
    pub admin: AuthPrincipal,
    pub user_a: AuthPrincipal,
    pub user_b: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

pub async fn seed_d33_users(
    admin_pool: &PgPool,
    now: DateTime<Utc>,
) -> anyhow::Result<D33SeedUsers> {
    let admin = make_principal(UserId::new_v4(), "d33_admin", Role::SuperAdmin, Some(now));
    let user_a = make_principal(UserId::new_v4(), "d33_alice", Role::Member, Some(now));
    let user_b = make_principal(UserId::new_v4(), "d33_bob", Role::Member, Some(now));
    let readonly_u = make_principal(UserId::new_v4(), "d33_ro", Role::Readonly, Some(now));

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true)",
    )
    .bind(admin.user_id.0.to_string())
    .execute(&mut *tx)
    .await?;
    for p in [&admin, &user_a, &user_b, &readonly_u] {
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

    Ok(D33SeedUsers {
        admin,
        user_a,
        user_b,
        readonly_u,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn create_channel_with_sub(
    d16: &D16Repo,
    cipher: &dyn SecretCipher,
    principal: &AuthPrincipal,
    kind: NotificationChannelKind,
    name: &str,
    raw_config: &Value,
    event_types: &[&str],
    min_severity: NotificationSeverity,
    quiet_hours: Option<(chrono::NaiveTime, chrono::NaiveTime, &str, bool)>,
    daily_digest_enabled: bool,
) -> CoreResult<NotificationChannelRecord> {
    let (safe_config_json, secrets_val) = validate_and_split_channel_config(kind, raw_config)?;
    let secrets_plaintext = serde_json::to_vec(&secrets_val)
        .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;

    let (qh_start, qh_end, qh_tz, urgent_override) = match quiet_hours {
        Some((s, e, tz, u)) => (Some(s), Some(e), tz.to_string(), u),
        None => (None, None, "UTC".to_string(), true),
    };

    let ch = d16
        .create_channel(
            principal,
            &CreateChannelDbInput {
                scope: NotificationScope::User,
                channel_type: kind,
                name: name.to_string(),
                safe_config_json,
                secrets_plaintext,
                is_enabled: true,
                quiet_hours_start: qh_start,
                quiet_hours_end: qh_end,
                quiet_iana_timezone: qh_tz,
                allow_urgent_override: urgent_override,
                daily_digest_enabled,
            },
            cipher,
            None,
            None,
        )
        .await?;

    if !event_types.is_empty() {
        let categories: Vec<String> = event_types.iter().map(|s| (*s).to_string()).collect();
        let _ = d16
            .create_rule(
                principal,
                &CreateOrUpdateRuleDbInput {
                    channel_id: ch.id,
                    categories,
                    min_severity,
                    quiet_hours_start: qh_start,
                    quiet_hours_end: qh_end,
                    timezone: Some(ch.quiet_iana_timezone.clone()),
                    urgent_bypass_quiet_hours: urgent_override,
                    enabled: true,
                },
                None,
                None,
            )
            .await?;
    }

    Ok(ch)
}

pub async fn seed_shared_account_and_instances(
    admin_pool: &PgPool,
    admin_id: UserId,
    user_a_id: UserId,
    user_b_id: UserId,
    now: DateTime<Utc>,
) -> anyhow::Result<(AccountId, InstanceId, InstanceId)> {
    let account_id = AccountId::new_v4();
    let inst_a = InstanceId::new_v4();
    let inst_b = InstanceId::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true)",
    )
    .bind(admin_id.0.to_string())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, created_by_user_id)
         VALUES ($1, '123456789012', 'shared-d33-acct', true, $2)",
    )
    .bind(account_id.0)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    for uid in [user_a_id, user_b_id] {
        sqlx::query(
            "INSERT INTO user_account_grants (cloud_account_id, tenant_user_id, allowed_regions, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['us-east-1'], ARRAY['create','start','stop','reboot','delete'], 'active', $3)",
        )
        .bind(account_id.0)
        .bind(uid.0)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    for (inst_id, owner_id, cname) in [
        (inst_a, user_a_id, "d33-alice-vm"),
        (inst_b, user_b_id, "d33-bob-vm"),
    ] {
        sqlx::query(
            "INSERT INTO instances (id, cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name, display_alias, platform, blueprint_id, bundle_id, power_state, lifecycle_state, created_at, updated_at)
             VALUES ($1, $2, $3, '123456789012', 'us-east-1', $4, $4, 'linux', 'ubuntu_24_04', 'nano_3_0', 'running', 'active', $5, $5)",
        )
        .bind(inst_id.0)
        .bind(account_id.0)
        .bind(owner_id.0)
        .bind(cname)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok((account_id, inst_a, inst_b))
}

#[derive(Clone)]
pub struct TokenMapAuthenticator {
    pub tokens: HashMap<String, AuthPrincipal>,
}

#[async_trait]
impl cp_http::common::AuthAuthenticator for TokenMapAuthenticator {
    async fn authenticate(
        &self,
        credential: &cp_http::common::PresentedCredential,
        _meta: &cp_http::common::AuthRequestMetadata,
    ) -> CoreResult<cp_http::common::AuthenticatedSession> {
        let token = match credential {
            cp_http::common::PresentedCredential::BearerToken(t) => t,
            cp_http::common::PresentedCredential::SessionCookie { .. } => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "test authenticator expects Bearer token",
                ));
            }
        };
        let principal = self
            .tokens
            .get(token)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "unknown bearer token"))?;
        Ok(cp_http::common::AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

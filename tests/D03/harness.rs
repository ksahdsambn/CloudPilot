use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, Clock, CoreError, CoreResult, DiskId,
    DnsBindingId, DnsProviderId, DnsZoneGrantId, ErrorCode, InstanceId, InstancePowerState,
    IpAddressType, LightsailInstanceInfo, Role, StaticIpId, UserId, UserStatus,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c11::C11Repo;
use cp_db::repos::d03::D03Repo;
use cp_domain::access::{AccessRequestMeta, AccessService, IssueConfirmationInput};
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::compute::destroy::ComputeDestroyService;
use cp_http::common::async_trait;
use cp_http::common::axum;
use cp_http::common::axum::body::Body;
use cp_http::common::axum::http::{HeaderMap, Request};
use cp_http::common::axum::Router;
use cp_http::common::{
    AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession, PresentedCredential,
};
use cp_http::routes::c06::{axum_nest_api_v1, read_response_bytes, send_oneshot};
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d03::{standalone_openapi_router_with_deps, D03HttpDeps};
use cp_jobs::commands::PgCommandBus;
use cp_sim::{SimAwsSuite, SimClock};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d03_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d03_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d03_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d03_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d03_system_pw";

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
            let db_name = format!("cp_d03_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d03-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D03",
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

        let mut ready = false;
        for _ in 0..30 {
            let check = Command::new("docker")
                .args([
                    "exec",
                    &container_name,
                    "pg_isready",
                    "-U",
                    "postgres",
                    "-d",
                    &db_name,
                    "-t",
                    "1",
                ])
                .output();
            if let Ok(out) = check {
                if out.status.success() {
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
                            ready = true;
                            break;
                        }
                    }
                }
            }
            tokio::task::yield_now().await;
        }
        if !ready {
            anyhow::bail!("postgres:17-alpine container ({host_port}) did not become ready");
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
pub struct TokenMapAuthenticator {
    tokens: Arc<RwLock<HashMap<String, AuthPrincipal>>>,
}

impl TokenMapAuthenticator {
    pub fn insert(&self, token: impl Into<String>, principal: AuthPrincipal) {
        self.tokens
            .write()
            .expect("auth lock")
            .insert(token.into(), principal);
    }

    pub fn update_reauth(&self, token: &str, ts: Option<DateTime<Utc>>) {
        if let Some(p) = self.tokens.write().expect("auth lock").get_mut(token) {
            p.last_reauth_at = ts;
        }
    }
}

#[async_trait]
impl AuthAuthenticator for TokenMapAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let tok = match credential {
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { session_token, .. } => session_token,
        };
        let principal = self
            .tokens
            .read()
            .expect("auth lock")
            .get(tok)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "invalid test token"))?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: Some("test-csrf-token".to_string()),
        })
    }
}

pub fn make_session_principal(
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
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: reauth_at,
    }
}

#[allow(dead_code)]
pub struct D03SeedFixture {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub account_id: AccountId,
    pub credential_id: Uuid,
    pub aws_account_id: AwsAccountId,
    pub inst_a1_id: InstanceId,
    pub inst_a2_prot_id: InstanceId,
    pub inst_a3_unmon_id: InstanceId,
    pub inst_b1_id: InstanceId,
    pub static_ip_a1_id: StaticIpId,
    pub disk_a1_id: DiskId,
    pub dns_binding_a1_id: DnsBindingId,
    pub dns_provider_id: DnsProviderId,
    pub dns_grant_a_id: DnsZoneGrantId,
}

pub async fn seed_d03_fixture(
    admin_pool: &PgPool,
    now: DateTime<Utc>,
) -> anyhow::Result<D03SeedFixture> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_id = AccountId(Uuid::new_v4());
    let credential_id = Uuid::new_v4();
    let inst_a1_id = InstanceId::new_v4();
    let inst_a2_prot_id = InstanceId::new_v4();
    let inst_a3_unmon_id = InstanceId::new_v4();
    let inst_b1_id = InstanceId::new_v4();
    let static_ip_a1_id = StaticIpId(Uuid::new_v4());
    let disk_a1_id = DiskId(Uuid::new_v4());
    let dns_binding_a1_id = DnsBindingId(Uuid::new_v4());
    let dns_provider_id = DnsProviderId(Uuid::new_v4());
    let dns_grant_a_id = DnsZoneGrantId(Uuid::new_v4());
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
         VALUES ($1, 'admin_d03', 'admin_d03@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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
        (user_a_id, "user_a_d03", "member"),
        (user_b_id, "user_b_d03", "member"),
        (readonly_id, "user_r_d03", "readonly"),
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
         VALUES ($1, $2, 'shared-d03-aws', true, $3)",
    )
    .bind(account_id.0)
    .bind(aws_acc)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_credential_bindings (
            id, cloud_account_id, auth_mode, label, access_key_id_masked, key_version, credential_version, status, created_by_user_id
         ) VALUES ($1, $2, 'access_key', 'd03-primary', 'AKIA****1234', 1, 1, 'active', $3)",
    )
    .bind(credential_id)
    .bind(account_id.0)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    for uid in [user_a_id, user_b_id, readonly_id] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot', 'destroy', 'rotate_ip', 'snapshot', 'firewall', 'static_ip', 'dns'], 'active', $3)",
        )
        .bind(uid.0)
        .bind(account_id.0)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    for uid in [user_a_id, user_b_id] {
        sqlx::query(
            "INSERT INTO user_quotas (
                tenant_user_id, max_instances, max_daily_creates, monthly_cost_limit,
                cost_currency, max_bundle_price, max_daily_ip_rotations, max_ddns_bindings,
                can_destroy, can_auto_destroy, updated_by_user_id
             ) VALUES ($1, 5, 10, 100.000000, 'USD', 50.000000, 5, 5, true, true, $2)",
        )
        .bind(uid.0)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO user_quota_counters (
            tenant_user_id, active_instances_count, daily_create_utc_date, daily_creates_used,
            daily_ip_rot_utc_date, budget_month, budget_currency
         ) VALUES ($1, 3, $2::date, 2, $2::date, date_trunc('month', $2::timestamptz)::date, 'USD')",
    )
    .bind(user_a_id.0)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    for (inst_id, owner_id, cname, alias, protected, is_sip, sip_name) in [
        (
            inst_a1_id,
            user_a_id,
            "cp-d03-a1",
            "alpha-1",
            false,
            true,
            Some("sip-d03-a1"),
        ),
        (
            inst_a2_prot_id,
            user_a_id,
            "cp-d03-a2",
            "alpha-2-prot",
            true,
            false,
            None,
        ),
        (
            inst_a3_unmon_id,
            user_a_id,
            "cp-d03-a3",
            "alpha-3-unmon",
            false,
            false,
            None,
        ),
        (
            inst_b1_id,
            user_b_id,
            "cp-d03-b1",
            "beta-1",
            false,
            false,
            None,
        ),
    ] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, cloud_created_at, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state,
                is_static_ip, static_ip_name, destroy_protected
             ) VALUES (
                $1, $2, $3, $4, 'us-east-1', 'us-east-1a',
                $5, $6, $7, 1, $8, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active',
                $9, $10, $11
             )",
        )
        .bind(inst_id.0)
        .bind(account_id.0)
        .bind(owner_id.0)
        .bind(aws_acc)
        .bind(cname)
        .bind(alias)
        .bind(format!(
            "arn:aws:lightsail:us-east-1:{aws_acc}:Instance/{}",
            inst_id.0
        ))
        .bind(now)
        .bind(is_sip)
        .bind(sip_name)
        .bind(protected)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO static_ips (
            id, tenant_user_id, cloud_account_id, region, cloud_name, arn,
            ip_address, attached_instance_id, is_idle, lifecycle_state
         ) VALUES (
            $1, $2, $3, 'us-east-1', 'sip-d03-a1', $4,
            '203.0.113.42'::inet, $5, false, 'active'
         )",
    )
    .bind(static_ip_a1_id.0)
    .bind(user_a_id.0)
    .bind(account_id.0)
    .bind(format!(
        "arn:aws:lightsail:us-east-1:{aws_acc}:StaticIp/{}",
        static_ip_a1_id.0
    ))
    .bind(inst_a1_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO attached_disks (
            id, tenant_user_id, cloud_account_id, region, attached_instance_id,
            cloud_name, arn, size_gb, state
         ) VALUES (
            $1, $2, $3, 'us-east-1', $4,
            'disk-d03-a1', $5, 32, 'in_use'
         )",
    )
    .bind(disk_a1_id.0)
    .bind(user_a_id.0)
    .bind(account_id.0)
    .bind(inst_a1_id.0)
    .bind(format!(
        "arn:aws:lightsail:us-east-1:{aws_acc}:Disk/{}",
        disk_a1_id.0
    ))
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO dns_providers (
            id, owner_user_id, provider_type, name, config_json, encrypted_secrets, key_version, nonce
         ) VALUES ($1, $4, 'cloudflare', 'cf-d03', '{}'::jsonb, $2, 1, $3)",
    )
    .bind(dns_provider_id.0)
    .bind(vec![1u8, 2, 3, 4])
    .bind(vec![0u8; 12])
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO dns_zone_grants (
            id, dns_provider_id, tenant_user_id, zone_name, granted_by_user_id
         ) VALUES ($1, $2, $3, 'example.test', $4)",
    )
    .bind(dns_grant_a_id.0)
    .bind(dns_provider_id.0)
    .bind(user_a_id.0)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO dns_bindings (
            id, tenant_user_id, cloud_account_id, instance_id, resource_generation,
            dns_provider_id, dns_zone_grant_id, fqdn, record_mode, status, withdraw_on_stop_or_delete
         ) VALUES (
            $1, $2, $3, $4, 1,
            $5, $6, 'a1.example.test', 'dualstack', 'synced', true
         )",
    )
    .bind(dns_binding_a1_id.0)
    .bind(user_a_id.0)
    .bind(account_id.0)
    .bind(inst_a1_id.0)
    .bind(dns_provider_id.0)
    .bind(dns_grant_a_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO automation_schedules (
            tenant_user_id, cloud_account_id, instance_id, resource_generation,
            name, schedule_type, action_type, next_run_at, is_paused
         ) VALUES ($1, $2, $3, 1, 'sched-a3', 'daily', 'stop', $4, false)",
    )
    .bind(user_a_id.0)
    .bind(account_id.0)
    .bind(inst_a3_unmon_id.0)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO snapshot_policies (
            tenant_user_id, cloud_account_id, instance_id, cron_expr, retain_count, retain_days, enabled
         ) VALUES ($1, $2, $3, '0 3 * * *', 3, 7, true)",
    )
    .bind(user_a_id.0)
    .bind(account_id.0)
    .bind(inst_a3_unmon_id.0)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(D03SeedFixture {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        account_id,
        credential_id,
        aws_account_id: AwsAccountId(aws_acc.to_string()),
        inst_a1_id,
        inst_a2_prot_id,
        inst_a3_unmon_id,
        inst_b1_id,
        static_ip_a1_id,
        disk_a1_id,
        dns_binding_a1_id,
        dns_provider_id,
        dns_grant_a_id,
    })
}

pub fn make_sim_instance(
    cloud_name: &str,
    inst_id: InstanceId,
    aws_account_id: &str,
    created_at: DateTime<Utc>,
    state: InstancePowerState,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
    tags.insert("ResourceID".to_string(), inst_id.0.to_string());
    tags.insert("CloudPilotInstanceId".to_string(), inst_id.0.to_string());

    LightsailInstanceInfo {
        name: cloud_name.to_string(),
        arn: format!(
            "arn:aws:lightsail:us-east-1:{aws_account_id}:Instance/{}",
            inst_id.0
        ),
        created_at,
        region: "us-east-1".to_string(),
        availability_zone: "us-east-1a".to_string(),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state,
        ip_address_type: IpAddressType::Dualstack,
        public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10))),
        ipv6_addresses: vec![],
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags,
    }
}

pub async fn seed_sim_aws_for_fixture(
    sim: &SimAwsSuite,
    fix: &D03SeedFixture,
    created_at: DateTime<Utc>,
) -> anyhow::Result<()> {
    use cp_core::{CloudCallContext, CredentialId, LightsailClient, RequestId};
    let acc = &fix.aws_account_id.0;
    for (cname, id) in [
        ("cp-d03-a1", fix.inst_a1_id),
        ("cp-d03-a2", fix.inst_a2_prot_id),
        ("cp-d03-a3", fix.inst_a3_unmon_id),
        ("cp-d03-b1", fix.inst_b1_id),
    ] {
        let info = make_sim_instance(cname, id, acc, created_at, InstancePowerState::Running);
        sim.seed_instance(acc, info);
    }
    let ctx = CloudCallContext {
        account_id: fix.account_id,
        aws_account_id: fix.aws_account_id.clone(),
        region: "us-east-1".to_string(),
        credential_id: CredentialId(fix.credential_id),
        credential_version: 1,
        request_id: RequestId::new(),
    };
    sim.allocate_static_ip(&ctx, "sip-d03-a1").await?;
    sim.attach_static_ip(&ctx, "sip-d03-a1", "cp-d03-a1")
        .await?;
    sim.clear_recorded_calls();
    Ok(())
}

#[allow(dead_code)]
pub struct D03TestStack {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub fix: D03SeedFixture,
    pub clock: SimClock,
    pub sim: Arc<SimAwsSuite>,
    pub auth: TokenMapAuthenticator,
    pub repo: D03Repo,
    pub access: Arc<AccessService>,
    pub service: Arc<ComputeDestroyService>,
    pub bus: Arc<PgCommandBus>,
    pub router: Router,
}

impl D03TestStack {
    pub async fn boot() -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
        let initial_now = DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let clock = SimClock::new(initial_now);
        let fix = seed_d03_fixture(&admin_pool, initial_now).await?;
        let sim = Arc::new(SimAwsSuite::with_clock(clock.clone()));
        seed_sim_aws_for_fixture(&sim, &fix, initial_now).await?;

        let clock_arc: Arc<dyn Clock> = Arc::new(clock.clone());
        let repo = D03Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let c02_repo = C02Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let c02_authz = C02AuthzService::new(c02_repo, RevocationBroadcaster::new(64));
        let c11_repo = C11Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
        let access = Arc::new(AccessService::new(c11_repo, Arc::clone(&clock_arc)));
        let lightsail: Arc<dyn cp_core::LightsailClient> = sim.clone();
        let service = Arc::new(ComputeDestroyService::new(
            repo.clone(),
            c02_authz,
            Arc::clone(&access),
            lightsail,
            Arc::clone(&clock_arc),
        ));
        let bus = Arc::new(PgCommandBus::from_pools(&pools).with_clock(Arc::clone(&clock_arc)));

        let auth = TokenMapAuthenticator::default();
        auth.insert(
            "tok_admin",
            make_session_principal(
                fix.admin_id,
                "admin_d03",
                Role::SuperAdmin,
                Some(initial_now),
            ),
        );
        auth.insert(
            "tok_user_a",
            make_session_principal(fix.user_a_id, "user_a_d03", Role::Member, Some(initial_now)),
        );
        auth.insert(
            "tok_user_b",
            make_session_principal(fix.user_b_id, "user_b_d03", Role::Member, Some(initial_now)),
        );
        auth.insert(
            "tok_readonly",
            make_session_principal(
                fix.readonly_id,
                "user_r_d03",
                Role::Readonly,
                Some(initial_now),
            ),
        );

        let app_state = AppState::default().with_authenticator(Arc::new(auth.clone()));
        let deps = Arc::new(D03HttpDeps::new(
            repo.clone(),
            Arc::clone(&service),
            Arc::clone(&bus),
            Arc::clone(&clock_arc),
        ));
        let sub = standalone_openapi_router_with_deps(deps)
            .layer(axum::Extension(C12CommandDeps::new(Arc::clone(&bus))));
        let router = axum_nest_api_v1(sub, app_state);

        Ok(Self {
            pg,
            admin_pool,
            pools,
            fix,
            clock,
            sim,
            auth,
            repo,
            access,
            service,
            bus,
            router,
        })
    }

    pub async fn issue_confirmation(
        &self,
        principal: &AuthPrincipal,
        action: &str,
        resources: Vec<cp_core::ResourceGenerationRef>,
        params_digest: String,
    ) -> anyhow::Result<String> {
        let issued = self
            .access
            .issue_confirmation(
                principal,
                IssueConfirmationInput {
                    action: action.to_string(),
                    resources,
                    params_digest,
                },
                &AccessRequestMeta::default(),
            )
            .await?;
        Ok(issued.confirmation_token.to_string())
    }

    pub async fn send_req(&self, req: Request<Body>) -> anyhow::Result<(u16, HeaderMap, Value)> {
        let resp = send_oneshot(self.router.clone(), req).await?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let bytes = read_response_bytes(resp).await?;
        let val: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).to_string()))
        };
        Ok((status, headers, val))
    }

    pub async fn shutdown(self) {
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }
}

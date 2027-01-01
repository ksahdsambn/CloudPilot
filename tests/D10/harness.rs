use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, CoreError, CoreResult, DnsProvider,
    DnsProviderKind, DnsRecordType, DnsRemoteRecord, DnsSyncResult, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, DnsZoneInfo, ErrorCode, ErrorDetail, InstanceId, ResourceGenerationRef,
    ResourceKind, Role, UserId, UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_domain::authz::sha256_bytes;
use cp_http::common::async_trait;
use cp_http::common::auth::{
    compute_target_scope_digest, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential,
};
use cp_http::common::{canonical_params_digest_str, digest_str_to_bytes};
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::reqwest::Client;
use cp_sim::sign_hmac_sha256;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{HashMap, VecDeque};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d10_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d10_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d10_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d10_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d10_system_pw";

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
            let db_name = format!("cp_d10_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-d10-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D10",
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
                "max_connections=150",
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
                Err(err) => {
                    if Instant::now() >= deadline {
                        anyhow::bail!("postgres container failed readiness check: {err}");
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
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
                .with_max_connections(4),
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
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE {role} WITH LOGIN PASSWORD '{pw}'"
            )))
            .execute(admin_pool)
            .await?;
        }
        Ok(())
    }

    pub fn role_url(&self, role: DbRole, password: &str) -> anyhow::Result<String> {
        if let Some(ref base) = self.external_base_url {
            let mut u = base.clone();
            if let Some(idx) = u.find("://") {
                let prefix = &u[..idx + 3];
                let rest = &u[idx + 3..];
                if let Some(at_idx) = rest.find('@') {
                    let after_at = &rest[at_idx + 1..];
                    u = format!("{prefix}{}:{}@{after_at}", role.pg_role_name(), password);
                }
            }
            let (_, url) = replace_db_in_url(&u, &self.db_name)?;
            return Ok(url);
        }
        Ok(format!(
            "postgres://{}:{password}@{}/{}",
            role.pg_role_name(),
            self.host_port,
            self.db_name
        ))
    }

    pub fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        let mut cfg = DbPoolsConfig::from_urls(
            self.role_url(DbRole::Migrator, TEST_MIGRATOR_PW)?,
            self.role_url(DbRole::App, TEST_APP_PW)?,
            self.role_url(DbRole::Scanner, TEST_SCANNER_PW)?,
            self.role_url(DbRole::System, TEST_SYSTEM_PW)?,
        );
        cfg.app = cfg.app.with_min_connections(2).with_max_connections(32);
        cfg.system = cfg.system.with_min_connections(2).with_max_connections(32);
        Ok(cfg)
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
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker").args(["rm", "-f", &name]).output();
        }
    }
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker").args(["rm", "-f", &name]).output();
        }
    }
}

fn replace_db_in_url(base_url: &str, db_name: &str) -> anyhow::Result<(String, String)> {
    let scheme_idx = base_url
        .find("://")
        .ok_or_else(|| anyhow::anyhow!("invalid database URL"))?;
    let after_scheme = &base_url[scheme_idx + 3..];
    let (auth_part, rest) = after_scheme
        .split_once('@')
        .ok_or_else(|| anyhow::anyhow!("database URL missing '@'"))?;
    let (user, password) = auth_part
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("database URL missing password"))?;
    let (host_port, query) = match rest.split_once('/') {
        Some((hp, tail)) => match tail.split_once('?') {
            Some((_, q)) => (hp, Some(q)),
            None => (hp, None),
        },
        None => (rest, None),
    };
    let url = match query {
        Some(q) => format!("postgres://{user}:{password}@{host_port}/{db_name}?{q}"),
        None => format!("postgres://{user}:{password}@{host_port}/{db_name}"),
    };
    Ok((host_port.to_string(), url))
}

pub fn make_test_cipher() -> Arc<AesGcmSecretCipher> {
    let key = MasterKey::generate().expect("generate master key");
    let ring = MasterKeyRing::from_keys(1, [(1, key)]).expect("ring");
    Arc::new(AesGcmSecretCipher::new(ring).expect("cipher"))
}

pub fn make_principal(user_id: UserId, username: &str, role: Role) -> AuthPrincipal {
    AuthPrincipal {
        user_id,
        external_id: user_id.0,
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

pub fn expired_reauth_principal(user_id: UserId, username: &str, role: Role) -> AuthPrincipal {
    let mut p = make_principal(user_id, username, role);
    p.last_reauth_at = Some(Utc::now() - ChronoDuration::minutes(10));
    p
}

#[allow(dead_code)]
pub struct DnsSeedFixture {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub account_1_id: AccountId,
    pub inst_a_dual_id: InstanceId,
    pub inst_a_v4only_id: InstanceId,
    pub inst_b_dual_id: InstanceId,
}

pub async fn seed_dns_fixture(admin_pool: &PgPool) -> anyhow::Result<DnsSeedFixture> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_1_id = AccountId::new_v4();
    let inst_a_dual_id = InstanceId::new_v4();
    let inst_a_v4only_id = InstanceId::new_v4();
    let inst_b_dual_id = InstanceId::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'admin_d10', 'admin_d10@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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

    for (uid, uname, role, mfa) in [
        (user_a_id, "user_a_d10", "member", false),
        (user_b_id, "user_b_d10", "member", false),
        (readonly_id, "user_ro_d10", "readonly", false),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
             VALUES ($1, $2, $3, $4, 'active', 'argon2id_placeholder', $5)",
        )
        .bind(uid.0)
        .bind(uname)
        .bind(format!("{uname}@example.test"))
        .bind(role)
        .bind(mfa)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, '111122223333', 'd10-shared-aws', $2)",
    )
    .bind(account_1_id.0)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    for uid in [user_a_id, user_b_id] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_regions, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, '{us-east-1}', '{create,start,stop,reboot,rotate_ip,delete}', 'active', $3)",
        )
        .bind(uid.0)
        .bind(account_1_id.0)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    // Dual-stack instance for User A
    sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
            cloud_name, display_alias, resource_generation, platform, blueprint_id, bundle_id,
            power_state, lifecycle_state, ownership_status, ip_address_type,
            public_ipv4, ipv6_addresses
         ) VALUES (
            $1, $2, $3, '111122223333', 'us-east-1', 'us-east-1a',
            'vm-a-dual', 'vm-a-dual', 1, 'linux', 'ubuntu_24_04', 'nano_3_0',
            'running', 'active', 'assigned', 'dualstack',
            '203.0.113.10'::inet, ARRAY['2001:db8::10'::inet]
         )",
    )
    .bind(inst_a_dual_id.0)
    .bind(account_1_id.0)
    .bind(user_a_id.0)
    .execute(&mut *tx)
    .await?;

    // IPv4-only instance for User A (no IPv6)
    sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
            cloud_name, display_alias, resource_generation, platform, blueprint_id, bundle_id,
            power_state, lifecycle_state, ownership_status, ip_address_type,
            public_ipv4, ipv6_addresses
         ) VALUES (
            $1, $2, $3, '111122223333', 'us-east-1', 'us-east-1a',
            'vm-a-v4only', 'vm-a-v4only', 1, 'linux', 'ubuntu_24_04', 'nano_3_0',
            'running', 'active', 'assigned', 'ipv4',
            '203.0.113.11'::inet, ARRAY[]::inet[]
         )",
    )
    .bind(inst_a_v4only_id.0)
    .bind(account_1_id.0)
    .bind(user_a_id.0)
    .execute(&mut *tx)
    .await?;

    // Dual-stack instance for User B
    sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
            cloud_name, display_alias, resource_generation, platform, blueprint_id, bundle_id,
            power_state, lifecycle_state, ownership_status, ip_address_type,
            public_ipv4, ipv6_addresses
         ) VALUES (
            $1, $2, $3, '111122223333', 'us-east-1', 'us-east-1a',
            'vm-b-dual', 'vm-b-dual', 1, 'linux', 'ubuntu_24_04', 'nano_3_0',
            'running', 'active', 'assigned', 'dualstack',
            '203.0.113.20'::inet, ARRAY['2001:db8::20'::inet]
         )",
    )
    .bind(inst_b_dual_id.0)
    .bind(account_1_id.0)
    .bind(user_b_id.0)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(DnsSeedFixture {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        account_1_id,
        inst_a_dual_id,
        inst_a_v4only_id,
        inst_b_dual_id,
    })
}

pub async fn insert_dns_confirmation_token(
    admin_pool: &PgPool,
    actor_user_id: UserId,
    target_user_id: UserId,
    action_type: &str,
    raw_token: &str,
    params_body: &Value,
    expires_at: DateTime<Utc>,
) -> anyhow::Result<()> {
    let token_hash = sha256_bytes(raw_token.as_bytes());
    let params_digest_str = canonical_params_digest_str(params_body)?;
    let params_digest_bytes = digest_str_to_bytes(&params_digest_str)?;
    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: target_user_id.0.to_string(),
        generation: 1,
    }])?;
    let scope_digest_bytes = digest_str_to_bytes(&scope_digest_str)?;

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true)",
    )
    .bind(actor_user_id.0.to_string())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO reauth_confirmations (
            user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at
         ) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(actor_user_id.0)
    .bind(token_hash)
    .bind(action_type)
    .bind(scope_digest_bytes)
    .bind(params_digest_bytes)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

#[derive(Clone, Default)]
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
        let mut principal =
            self.tokens.get(raw).cloned().ok_or_else(|| {
                CoreError::new(ErrorCode::Unauthorized, "Invalid test bearer token")
            })?;
        principal.identity_type = AuthIdentityType::ApiToken;
        principal.session_id = None;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

/// Real HTTP `DnsProvider` adapter backed by `cp_sim::MockCloudflareServer`.
pub struct MockCloudflareHttpAdapter {
    base_url: String,
    token: String,
    client: Client,
}

impl MockCloudflareHttpAdapter {
    #[must_use]
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
            client: Client::new(),
        }
    }

    async fn resolve_zone_id(&self, zone: &str) -> CoreResult<String> {
        let zones = self.list_zones().await?;
        zones
            .into_iter()
            .find(|z| z.zone_name.eq_ignore_ascii_case(zone))
            .map(|z| z.zone_id)
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, format!("zone '{zone}' not found")))
    }
}

#[async_trait]
impl DnsProvider for MockCloudflareHttpAdapter {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Cloudflare
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        let resp = self
            .client
            .get(format!("{}/client/v4/zones", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
        if status.as_u16() == 401 || status.as_u16() == 403 {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "Cloudflare auth failed",
            ));
        }
        if status.as_u16() == 429 {
            return Err(CoreError::new(
                ErrorCode::ProviderThrottled,
                "Cloudflare rate limited",
            ));
        }
        let arr = body["result"].as_array().cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|v| {
                Some(DnsZoneInfo {
                    zone_id: v["id"].as_str()?.to_string(),
                    zone_name: v["name"].as_str()?.to_string(),
                })
            })
            .collect())
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        let zone_id = self.resolve_zone_id(zone).await?;
        let resp = self
            .client
            .get(format!(
                "{}/client/v4/zones/{}/dns_records?name={}",
                self.base_url, zone_id, fqdn
            ))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        if resp.status().as_u16() == 429 {
            return Err(CoreError::new(
                ErrorCode::ProviderThrottled,
                "Cloudflare rate limited",
            ));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
        let arr = body["result"].as_array().cloned().unwrap_or_default();
        let mut out = Vec::new();
        for r in arr {
            let rt = match r["type"].as_str().unwrap_or("") {
                "A" => DnsRecordType::A,
                "AAAA" => DnsRecordType::AAAA,
                _ => continue,
            };
            if !record_types.contains(&rt) {
                continue;
            }
            out.push(DnsRemoteRecord {
                provider_record_id: r["id"].as_str().map(ToString::to_string),
                fqdn: r["name"].as_str().unwrap_or(fqdn).to_string(),
                record_type: rt,
                value: r["content"].as_str().unwrap_or("").to_string(),
                ttl: i32::try_from(r["ttl"].as_i64().unwrap_or(120)).unwrap_or(120),
                proxied: r["proxied"].as_bool(),
                version: None,
            });
        }
        Ok(out)
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        let zone_id = self.resolve_zone_id(&req.zone).await?;
        let existing = self
            .query_records(&req.zone, &req.fqdn, &[req.record_type])
            .await?;
        let rt_str = match req.record_type {
            DnsRecordType::A => "A",
            DnsRecordType::AAAA => "AAAA",
        };
        for rec in &existing {
            if !req.desired_values.contains(&rec.value) {
                if let Some(ref rid) = rec.provider_record_id {
                    let _ = self
                        .client
                        .delete(format!(
                            "{}/client/v4/zones/{}/dns_records/{}",
                            self.base_url, zone_id, rid
                        ))
                        .bearer_auth(&self.token)
                        .send()
                        .await;
                }
            }
        }
        let mut last_id = None;
        for val in &req.desired_values {
            if let Some(found) = existing.iter().find(|e| e.value == *val) {
                last_id = found.provider_record_id.clone();
                continue;
            }
            let resp = self
                .client
                .post(format!(
                    "{}/client/v4/zones/{}/dns_records",
                    self.base_url, zone_id
                ))
                .bearer_auth(&self.token)
                .json(&json!({
                    "type": rt_str,
                    "name": req.fqdn,
                    "content": val,
                    "ttl": req.ttl,
                    "proxied": req.proxied,
                }))
                .send()
                .await
                .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
            if resp.status().as_u16() == 429 {
                return Err(CoreError::new(
                    ErrorCode::ProviderThrottled,
                    "Cloudflare rate limited",
                ));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
            if let Some(id) = body["result"]["id"].as_str() {
                last_id = Some(id.to_string());
            }
        }
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Synced,
            provider_record_id: last_id,
            new_version: None,
            message: None,
        })
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        let zone_id = self.resolve_zone_id(&req.zone).await?;
        let existing = self
            .query_records(&req.zone, &req.fqdn, &[req.record_type])
            .await?;
        for rec in existing {
            if req.remove_values.contains(&rec.value) {
                if let Some(rid) = rec.provider_record_id {
                    let _ = self
                        .client
                        .delete(format!(
                            "{}/client/v4/zones/{}/dns_records/{}",
                            self.base_url, zone_id, rid
                        ))
                        .bearer_auth(&self.token)
                        .send()
                        .await;
                }
            }
        }
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Withdrawn,
            provider_record_id: None,
            new_version: None,
            message: None,
        })
    }

    async fn health_check(&self) -> CoreResult<()> {
        let _ = self.list_zones().await?;
        Ok(())
    }
}

/// Real HTTP `DnsProvider` adapter backed by `cp_sim::MockDnsWebhookServer`.
pub struct MockWebhookHttpAdapter {
    base_url: String,
    hmac_secret: Option<String>,
    client: Client,
}

impl MockWebhookHttpAdapter {
    #[must_use]
    pub fn new(base_url: impl Into<String>, hmac_secret: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            hmac_secret,
            client: Client::new(),
        }
    }

    async fn signed_post(
        &self,
        path: &str,
        payload: &Value,
        idem_key: Option<&str>,
    ) -> CoreResult<(u16, Value)> {
        let body = serde_json::to_vec(payload)
            .map_err(|e| CoreError::new(ErrorCode::InternalError, e.to_string()))?;
        let mut builder = self
            .client
            .post(format!("{}{}", self.base_url, path))
            .header("content-type", "application/json");
        if let Some(k) = idem_key {
            builder = builder.header("idempotency-key", k);
        }
        if let Some(ref sec) = self.hmac_secret {
            let sig = sign_hmac_sha256(sec, &body);
            builder = builder.header("x-cloudpilot-signature", sig);
        }
        let resp = builder
            .body(body)
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        Ok((status, val))
    }
}

#[async_trait]
impl DnsProvider for MockWebhookHttpAdapter {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::CustomWebhook
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        Ok(vec![DnsZoneInfo {
            zone_id: "webhook-zone-1".to_string(),
            zone_name: "example.test".to_string(),
        }])
    }

    async fn query_records(
        &self,
        zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        let rt_strs: Vec<&str> = record_types
            .iter()
            .map(|rt| match rt {
                DnsRecordType::A => "A",
                DnsRecordType::AAAA => "AAAA",
            })
            .collect();
        let (status, val) = self
            .signed_post(
                "/dns/query",
                &json!({
                    "schema_version": "1.0",
                    "request_id": format!("req_{}", Uuid::new_v4().simple()),
                    "timestamp": Utc::now().to_rfc3339(),
                    "zone": zone,
                    "fqdn": fqdn,
                    "record_types": rt_strs,
                }),
                None,
            )
            .await?;
        if status == 401 || status == 403 {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "webhook signature rejected",
            ));
        }
        if status == 429 {
            return Err(CoreError::new(
                ErrorCode::ProviderThrottled,
                "webhook rate limited",
            ));
        }
        if status >= 500 {
            return Err(CoreError::new(
                ErrorCode::ProviderTimeout,
                "webhook server error",
            ));
        }
        let recs = val["records"].as_array().cloned().unwrap_or_default();
        Ok(recs
            .into_iter()
            .filter_map(|r| {
                let rt = match r["record_type"].as_str()? {
                    "A" => DnsRecordType::A,
                    "AAAA" => DnsRecordType::AAAA,
                    _ => return None,
                };
                Some(DnsRemoteRecord {
                    provider_record_id: r["record_id"].as_str().map(ToString::to_string),
                    fqdn: r["fqdn"].as_str()?.to_string(),
                    record_type: rt,
                    value: r["value"].as_str()?.to_string(),
                    ttl: i32::try_from(r["ttl"].as_i64().unwrap_or(60)).unwrap_or(60),
                    proxied: None,
                    version: r["version"].as_str().map(ToString::to_string),
                })
            })
            .collect())
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        let rt_str = match req.record_type {
            DnsRecordType::A => "A",
            DnsRecordType::AAAA => "AAAA",
        };
        let idem = format!("wh-upsert-{}", Uuid::new_v4().simple());
        let (status, val) = self
            .signed_post(
                "/dns/mutate",
                &json!({
                    "schema_version": "1.0",
                    "request_id": format!("req_{}", Uuid::new_v4().simple()),
                    "idempotency_key": idem,
                    "timestamp": Utc::now().to_rfc3339(),
                    "action": "upsert",
                    "zone": req.zone,
                    "fqdn": req.fqdn,
                    "record_type": rt_str,
                    "ttl": req.ttl,
                    "desired_values": req.desired_values,
                    "expected_version": req.expected_version,
                }),
                Some(&idem),
            )
            .await?;
        if status == 409 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                val["conflict_reason"]
                    .as_str()
                    .unwrap_or("webhook conflict")
                    .to_string(),
            ));
        }
        if status == 429 {
            return Err(CoreError::new(
                ErrorCode::ProviderThrottled,
                "webhook rate limited",
            ));
        }
        let rec_id = val["records"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|r| r["record_id"].as_str())
            .map(ToString::to_string);
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Synced,
            provider_record_id: rec_id,
            new_version: val["new_version"].as_str().map(ToString::to_string),
            message: None,
        })
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        let rt_str = match req.record_type {
            DnsRecordType::A => "A",
            DnsRecordType::AAAA => "AAAA",
        };
        let idem = format!("wh-del-{}", Uuid::new_v4().simple());
        let (status, val) = self
            .signed_post(
                "/dns/mutate",
                &json!({
                    "schema_version": "1.0",
                    "request_id": format!("req_{}", Uuid::new_v4().simple()),
                    "idempotency_key": idem,
                    "timestamp": Utc::now().to_rfc3339(),
                    "action": "delete",
                    "zone": req.zone,
                    "fqdn": req.fqdn,
                    "record_type": rt_str,
                    "desired_values": req.remove_values,
                    "expected_version": req.expected_version,
                }),
                Some(&idem),
            )
            .await?;
        if status == 409 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                val["conflict_reason"]
                    .as_str()
                    .unwrap_or("webhook conflict")
                    .to_string(),
            ));
        }
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Withdrawn,
            provider_record_id: None,
            new_version: val["new_version"].as_str().map(ToString::to_string),
            message: None,
        })
    }

    async fn health_check(&self) -> CoreResult<()> {
        let resp = self
            .client
            .get(format!("{}/health", self.base_url))
            .send()
            .await
            .map_err(|e| CoreError::new(ErrorCode::ProviderTimeout, e.to_string()))?;
        if !resp.status().is_success() {
            return Err(CoreError::new(
                ErrorCode::ProviderTimeout,
                "webhook health check failed",
            ));
        }
        Ok(())
    }
}

/// Scripted in-memory `DnsProvider` for deterministic partial-failure, retry, and shared-recordset tests.
#[derive(Default)]
pub struct ScriptedDnsProvider {
    pub records: Mutex<Vec<DnsRemoteRecord>>,
    pub upsert_faults: Mutex<HashMap<DnsRecordType, VecDeque<CoreError>>>,
    pub calls: Mutex<Vec<String>>,
    pub next_id: Mutex<u64>,
}

impl ScriptedDnsProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed_record(&self, rec: DnsRemoteRecord) {
        self.records.lock().expect("records").push(rec);
    }

    pub fn inject_upsert_fault(&self, rt: DnsRecordType, err: CoreError) {
        self.upsert_faults
            .lock()
            .expect("faults")
            .entry(rt)
            .or_default()
            .push_back(err);
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<DnsRemoteRecord> {
        self.records.lock().expect("records").clone()
    }
}

#[async_trait]
impl DnsProvider for ScriptedDnsProvider {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::CustomWebhook
    }

    async fn list_zones(&self) -> CoreResult<Vec<DnsZoneInfo>> {
        Ok(vec![DnsZoneInfo {
            zone_id: "scripted-z1".to_string(),
            zone_name: "example.test".to_string(),
        }])
    }

    async fn query_records(
        &self,
        _zone: &str,
        fqdn: &str,
        record_types: &[DnsRecordType],
    ) -> CoreResult<Vec<DnsRemoteRecord>> {
        self.calls
            .lock()
            .expect("calls")
            .push(format!("query:{fqdn}"));
        let recs = self.records.lock().expect("records");
        Ok(recs
            .iter()
            .filter(|r| r.fqdn.eq_ignore_ascii_case(fqdn) && record_types.contains(&r.record_type))
            .cloned()
            .collect())
    }

    async fn upsert_record_members(&self, req: &DnsUpsertRequest) -> CoreResult<DnsSyncResult> {
        self.calls
            .lock()
            .expect("calls")
            .push(format!("upsert:{:?}:{}", req.record_type, req.fqdn));
        if let Some(err) = self
            .upsert_faults
            .lock()
            .expect("faults")
            .get_mut(&req.record_type)
            .and_then(VecDeque::pop_front)
        {
            return Err(err);
        }
        let mut recs = self.records.lock().expect("records");
        recs.retain(|r| {
            !(r.fqdn.eq_ignore_ascii_case(&req.fqdn) && r.record_type == req.record_type)
        });
        let mut last_id = None;
        for val in &req.desired_values {
            let mut n = self.next_id.lock().expect("next_id");
            *n += 1;
            let rid = format!("scr-{}", *n);
            last_id = Some(rid.clone());
            recs.push(DnsRemoteRecord {
                provider_record_id: Some(rid),
                fqdn: req.fqdn.clone(),
                record_type: req.record_type,
                value: val.clone(),
                ttl: req.ttl,
                proxied: Some(req.proxied),
                version: Some("v1".to_string()),
            });
        }
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Synced,
            provider_record_id: last_id,
            new_version: Some("v1".to_string()),
            message: None,
        })
    }

    async fn withdraw_record_members(&self, req: &DnsWithdrawRequest) -> CoreResult<DnsSyncResult> {
        self.calls
            .lock()
            .expect("calls")
            .push(format!("withdraw:{:?}:{}", req.record_type, req.fqdn));
        let mut recs = self.records.lock().expect("records");
        recs.retain(|r| {
            !(r.fqdn.eq_ignore_ascii_case(&req.fqdn)
                && r.record_type == req.record_type
                && req.remove_values.contains(&r.value))
        });
        Ok(DnsSyncResult {
            record_type: req.record_type,
            status: DnsSyncState::Withdrawn,
            provider_record_id: None,
            new_version: Some("v2".to_string()),
            message: None,
        })
    }

    async fn health_check(&self) -> CoreResult<()> {
        Ok(())
    }
}

pub fn make_retryable_throttle_error(retry_after_secs: u64) -> CoreError {
    let mut err = CoreError::new(ErrorCode::ProviderThrottled, "upstream rate limit");
    err.retryable = true;
    err.details.push(ErrorDetail {
        field: "retry_after_secs".to_string(),
        reason: retry_after_secs.to_string(),
        code: Some("RETRY_AFTER".to_string()),
    });
    err
}

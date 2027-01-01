#![allow(dead_code)]

use chrono::Utc;
use cp_core::{
    AccountId, ApiTokenId, AuthIdentityType, AuthPrincipal, AwsAccountId, CoreError, CoreResult,
    ErrorCode, InstanceId, Role, SecretCipher, UserId, UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_domain::authz::sha256_bytes;
use cp_http::common::async_trait;
use cp_http::common::axum::Router;
use cp_http::common::{
    canonical_params_digest_str, compute_target_scope_digest, digest_str_to_bytes, serve_listener,
    AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession, PresentedCredential,
};
use cp_providers::egress::PolicyEgressValidator;
use cp_providers::secrets::{AesGcmSecretCipher, MasterKey, MasterKeyRing};
use cp_sim::reqwest;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e06_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e06_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e06_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e06_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e06_system_pw";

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
            let db_name = format!("cp_e06_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-e06-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E06",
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

        let mut guard = Self {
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
        let mut last_err = None;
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
                    let ver: Result<i32, _> =
                        sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                            .fetch_one(&pool)
                            .await;
                    pool.close().await;
                    if let Ok(version_num) = ver {
                        assert!(
                            version_num >= 170_000,
                            "expected PostgreSQL >= 17, got server_version_num={version_num}"
                        );
                        break;
                    }
                }
                Err(e) => {
                    last_err = Some(e.to_string());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        guard.admin_url = admin_url;
        guard.host_port = host_port;
        Ok(guard)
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

    pub fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        Ok(DbPoolsConfig::from_urls(
            self.role_url(DbRole::Migrator, TEST_MIGRATOR_PW)?,
            self.role_url(DbRole::App, TEST_APP_PW)?,
            self.role_url(DbRole::Scanner, TEST_SCANNER_PW)?,
            self.role_url(DbRole::System, TEST_SYSTEM_PW)?,
        ))
    }

    pub async fn cleanup(mut self) {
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
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker").args(["rm", "-f", &name]).output();
        }
    }
}

fn replace_db_in_url(base_url: &str, new_db: &str) -> anyhow::Result<(String, String)> {
    let scheme_idx = base_url
        .find("://")
        .ok_or_else(|| anyhow::anyhow!("invalid database URL"))?;
    let rest = &base_url[scheme_idx + 3..];
    let at_idx = rest.find('@').map(|i| scheme_idx + 3 + i);
    let host_start = at_idx.map_or(scheme_idx + 3, |i| i + 1);
    let path_rel = base_url[host_start..]
        .find('/')
        .ok_or_else(|| anyhow::anyhow!("invalid database URL path"))?;
    let path_idx = host_start + path_rel;
    let host_port = base_url[host_start..path_idx].to_string();
    let suffix = base_url[path_idx..]
        .find('?')
        .map_or("", |q| &base_url[path_idx + q..]);
    Ok((
        host_port,
        format!("{}/{}{}", &base_url[..path_idx], new_db, suffix),
    ))
}

fn replace_user_and_db_in_url(
    url: &str,
    user: &str,
    pass: &str,
    db: &str,
) -> anyhow::Result<String> {
    let scheme_idx = url
        .find("://")
        .ok_or_else(|| anyhow::anyhow!("invalid database URL"))?;
    let rest = &url[scheme_idx + 3..];
    let at_idx = rest
        .find('@')
        .ok_or_else(|| anyhow::anyhow!("database URL missing @"))?;
    let after_at = &rest[at_idx + 1..];
    let path_idx = after_at
        .find('/')
        .ok_or_else(|| anyhow::anyhow!("database URL missing /"))?;
    let host_port = &after_at[..path_idx];
    let suffix = after_at[path_idx..]
        .find('?')
        .map_or("", |q| &after_at[path_idx + q..]);
    Ok(format!(
        "{}{}:{}@{}/{}{}",
        &url[..scheme_idx + 3],
        user,
        pass,
        host_port,
        db,
        suffix
    ))
}

pub fn make_test_cipher() -> Arc<dyn SecretCipher> {
    let key = MasterKey::from_raw_bytes([0x5A; 32]).expect("valid test key");
    let ring = MasterKeyRing::from_keys(1, [(1, key)]).expect("valid keyring");
    Arc::new(AesGcmSecretCipher::new(ring).expect("valid cipher"))
}

pub fn loopback_validator() -> PolicyEgressValidator {
    PolicyEgressValidator::new()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true)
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

#[derive(Clone, Default)]
pub struct TestAuthenticator {
    pub tokens: BTreeMap<String, AuthPrincipal>,
}

impl TestAuthenticator {
    pub fn with_token(mut self, tok: impl Into<String>, principal: AuthPrincipal) -> Self {
        self.tokens.insert(tok.into(), principal);
        self
    }
}

#[async_trait]
impl AuthAuthenticator for TestAuthenticator {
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
                    "session cookie not supported in test authenticator",
                ));
            }
        };
        let principal = self
            .tokens
            .get(raw)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "invalid bearer token"))?;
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
    Ok(addr)
}

pub async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> anyhow::Result<(u16, BTreeMap<String, String>, Value)> {
    let client = reqwest::Client::new();
    let url = format!("http://{addr}{path}");
    let req_method: reqwest::Method = method.parse()?;
    let mut builder = client.request(req_method, &url);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    if let Some(b) = body {
        builder = builder.json(b);
    }
    let resp = builder.send().await?;
    let status = resp.status().as_u16();
    let mut resp_headers = BTreeMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            resp_headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let text = resp.text().await?;
    let json_val = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    Ok((status, resp_headers, json_val))
}

pub struct E06Seed {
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
    pub admin_tok_id: ApiTokenId,
    pub alice_tok_id: ApiTokenId,
    pub bob_tok_id: ApiTokenId,
    pub viewer_tok_id: ApiTokenId,
}

pub async fn seed_e06_fixture(admin_pool: &PgPool) -> anyhow::Result<E06Seed> {
    let admin_id = UserId(Uuid::new_v4());
    let alice_id = UserId(Uuid::new_v4());
    let bob_id = UserId(Uuid::new_v4());
    let viewer_id = UserId(Uuid::new_v4());

    for (uid, uname, email, role) in [
        (
            admin_id,
            "admin_e06",
            "admin_e06@example.test",
            "super_admin",
        ),
        (alice_id, "alice_e06", "alice_e06@example.test", "member"),
        (bob_id, "bob_e06", "bob_e06@example.test", "member"),
        (
            viewer_id,
            "viewer_e06",
            "viewer_e06@example.test",
            "readonly",
        ),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, role, status, token_version, mfa_required)
             VALUES ($1, $2, $3, 'hash_e06', $4, 'active', 1, ($4 = 'super_admin'))",
        )
        .bind(uid.0)
        .bind(uname)
        .bind(email)
        .bind(role)
        .execute(admin_pool)
        .await?;

        sqlx::query(
            "INSERT INTO user_quotas (tenant_user_id, max_instances, max_daily_creates, max_ddns_bindings)
             VALUES ($1, 10, 10, 10)",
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
        (acc_1_id, &aws_acc_1, "E06 Consolidated Member 1"),
        (acc_2_id, &aws_acc_2, "E06 Consolidated Member 2"),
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

    for (uid, aid) in [(alice_id, acc_1_id), (bob_id, acc_2_id)] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create','start','stop','reboot','delete'], 'active', $3)",
        )
        .bind(uid.0)
        .bind(aid.0)
        .bind(admin_id.0)
        .execute(admin_pool)
        .await?;
    }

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

    for (iid, aid, uid, aws_id, name, bundle, ipv4) in [
        (
            alice_instance_id,
            acc_1_id,
            alice_id,
            &aws_acc_1,
            "cp-e06-alice",
            "nano_3_0",
            "203.0.113.10",
        ),
        (
            bob_instance_id,
            acc_2_id,
            bob_id,
            &aws_acc_2,
            "cp-e06-bob",
            "micro_3_0",
            "203.0.113.20",
        ),
    ] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, resource_generation, platform, blueprint_id, bundle_id,
                power_state, lifecycle_state, ownership_status, ip_address_type, public_ipv4, ipv6_addresses
             ) VALUES (
                $1, $2, $3, $4, 'us-east-1', 'us-east-1a',
                $5, $5, 1, 'linux', 'ubuntu_24_04', $6,
                'running', 'active', 'assigned', 'dualstack', $7::inet, ARRAY['2001:db8::10'::inet]
             )",
        )
        .bind(iid.0)
        .bind(aid.0)
        .bind(uid.0)
        .bind(&aws_id.0)
        .bind(name)
        .bind(bundle)
        .bind(ipv4)
        .execute(admin_pool)
        .await?;
    }

    let admin_tok_id = ApiTokenId(Uuid::new_v4());
    let alice_tok_id = ApiTokenId(Uuid::new_v4());
    let bob_tok_id = ApiTokenId(Uuid::new_v4());
    let viewer_tok_id = ApiTokenId(Uuid::new_v4());

    for (tid, uid, tname) in [
        (admin_tok_id, admin_id, "admin-e06-tok"),
        (alice_tok_id, alice_id, "alice-e06-tok"),
        (bob_tok_id, bob_id, "bob-e06-tok"),
        (viewer_tok_id, viewer_id, "viewer-e06-tok"),
    ] {
        sqlx::query(
            "INSERT INTO api_tokens (
                id, user_id, name, token_prefix, token_hash, scopes, user_token_version, expires_at
             ) VALUES ($1, $2, $3, 'cp_tok_e06', $4, ARRAY['*'], 1, now() + interval '7 days')",
        )
        .bind(tid.0)
        .bind(uid.0)
        .bind(tname)
        .bind(tid.0.as_bytes().as_slice())
        .execute(admin_pool)
        .await?;
    }

    Ok(E06Seed {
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
        admin_tok_id,
        alice_tok_id,
        bob_tok_id,
        viewer_tok_id,
    })
}

pub async fn insert_confirmation_token(
    admin_pool: &PgPool,
    principal: &AuthPrincipal,
    action_type: &str,
    params_body: &Value,
) -> anyhow::Result<String> {
    let raw_token = format!("cnf_{}", Uuid::new_v4().simple());
    let token_hash = sha256_bytes(raw_token.as_bytes());
    let scope_str = compute_target_scope_digest(&[])?;
    let scope_bytes = digest_str_to_bytes(&scope_str)?;
    let params_str = canonical_params_digest_str(params_body)?;
    let params_bytes = digest_str_to_bytes(&params_str)?;
    let expires_at = Utc::now() + chrono::Duration::minutes(5);

    let mut tx = admin_pool.begin().await?;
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

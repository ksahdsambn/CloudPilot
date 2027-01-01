use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{ApiTokenId, AuthIdentityType, AuthPrincipal, Role, UserId, UserStatus};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_http::common::axum::Router;
use cp_http::common::serve_listener;
use cp_jobs::operations::sha256_bytes;
use cp_providers::secrets::{init_secrets_dir_idempotent, KeyFilePolicy, MasterKeyRing};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_c09_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_c09_migrator_pw";
pub const TEST_APP_PW: &str = "cp_c09_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_c09_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_c09_system_pw";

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
            let db_name = format!("cp_c09_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-c09-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=C09",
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

    pub async fn connect_admin_raw(&self) -> anyhow::Result<PgPool> {
        let pool = connect_pool_with_hygiene(
            &DbPoolConfig::new(&self.admin_url)
                .with_min_connections(1)
                .with_max_connections(8),
        )
        .await?;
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
        if let Some(container_name) = self.container_name.take() {
            let _ = Command::new("docker")
                .args(["rm", "-f", &container_name])
                .output();
        }
    }
}

fn replace_db_in_url(url: &str, new_db: &str) -> anyhow::Result<(String, String)> {
    let (without_query, query) = url
        .split_once('?')
        .map_or((url, None), |(a, b)| (a, Some(b)));
    let (prefix, _) = without_query
        .rsplit_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid postgres URL"))?;
    let host_port = prefix
        .rsplit_once('@')
        .map_or(prefix, |(_, hp)| hp)
        .to_string();
    let rebuilt = match query {
        Some(q) => format!("{prefix}/{new_db}?{q}"),
        None => format!("{prefix}/{new_db}"),
    };
    Ok((host_port, rebuilt))
}

fn replace_credentials_in_url(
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

pub fn make_principal(user_id: UserId, username: &str, role: Role, reauth: bool) -> AuthPrincipal {
    AuthPrincipal {
        user_id,
        external_id: Uuid::new_v4(),
        username: username.to_string(),
        role,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::ApiToken,
        session_id: None,
        api_token_id: Some(ApiTokenId::new_v4()),
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: if reauth { Some(Utc::now()) } else { None },
    }
}

pub struct RichBackupFixture {
    pub admin_id: UserId,
    pub member_id: UserId,
    pub readonly_id: UserId,
    pub account_id: Uuid,
    pub grant_member_id: Uuid,
    pub grant_readonly_id: Uuid,
    pub instance_id: Uuid,
    pub queued_job_id: Uuid,
    pub running_job_id: Uuid,
    pub session_admin_id: Uuid,
    pub session_member_id: Uuid,
    pub api_token_id: Uuid,
    pub confirmation_id: Uuid,
    pub countdown_id: Uuid,
}

pub async fn seed_rich_backup_fixture(admin_pool: &PgPool) -> anyhow::Result<RichBackupFixture> {
    let admin_id = UserId::new_v4();
    let member_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_id = Uuid::new_v4();
    let grant_member_id = Uuid::new_v4();
    let grant_readonly_id = Uuid::new_v4();
    let instance_id = Uuid::new_v4();
    let queued_job_id = Uuid::new_v4();
    let running_job_id = Uuid::new_v4();
    let session_admin_id = Uuid::new_v4();
    let session_member_id = Uuid::new_v4();
    let api_token_id = Uuid::new_v4();
    let confirmation_id = Uuid::new_v4();
    let countdown_id = Uuid::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required, mfa_enrolled)
         VALUES ($1, 'admin_c09', 'admin_c09@example.test', 'super_admin', 'active', 'argon2id_placeholder', true, true)",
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

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'member_c09', 'member_c09@example.test', 'member', 'active', 'argon2id_placeholder', false)",
    )
    .bind(member_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'ro_c09', 'ro_c09@example.test', 'readonly', 'active', 'argon2id_placeholder', false)",
    )
    .bind(readonly_id.0)
    .execute(&mut *tx)
    .await?;

    // Active sessions for admin and member
    sqlx::query(
        "INSERT INTO user_sessions (id, user_id, session_token_hash, csrf_secret_hash, token_version, expires_at)
         VALUES ($1, $2, $3, $4, 1, now() + interval '1 day'),
                ($5, $6, $7, $8, 1, now() + interval '1 day')",
    )
    .bind(session_admin_id)
    .bind(admin_id.0)
    .bind(sha256_bytes(b"sess_admin_c09"))
    .bind(sha256_bytes(b"csrf_admin_c09"))
    .bind(session_member_id)
    .bind(member_id.0)
    .bind(sha256_bytes(b"sess_member_c09"))
    .bind(sha256_bytes(b"csrf_member_c09"))
    .execute(&mut *tx)
    .await?;

    // Active API token
    sqlx::query(
        "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, scopes, user_token_version, expires_at)
         VALUES ($1, $2, 'ci-token', 'cp_live_', $3, ARRAY['*'], 1, now() + interval '7 days')",
    )
    .bind(api_token_id)
    .bind(member_id.0)
    .bind(sha256_bytes(b"tok_member_c09"))
    .execute(&mut *tx)
    .await?;

    // Unconsumed high-risk confirmation
    sqlx::query(
        "INSERT INTO reauth_confirmations (id, user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at)
         VALUES ($1, $2, $3, 'instance.destroy', $4, $5, now() + interval '5 minutes')",
    )
    .bind(confirmation_id)
    .bind(admin_id.0)
    .bind(sha256_bytes(b"unconsumed_confirm_c09_secret_token"))
    .bind(sha256_bytes(b"scope"))
    .bind(sha256_bytes(b"params"))
    .execute(&mut *tx)
    .await?;

    // Cloud account & grants
    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, '123456789012', 'c09-prod-aws', $2)",
    )
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO user_account_grants (id, tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
         VALUES ($1, $2, $3, ARRAY['create', 'start', 'stop', 'reboot'], 'active', $4),
                ($5, $6, $3, ARRAY['list'], 'active', $4)",
    )
    .bind(grant_member_id)
    .bind(member_id.0)
    .bind(account_id)
    .bind(admin_id.0)
    .bind(grant_readonly_id)
    .bind(readonly_id.0)
    .execute(&mut *tx)
    .await?;

    // Instance
    sqlx::query(
        "INSERT INTO instances (
            id, cloud_account_id, tenant_user_id, aws_account_id, region,
            cloud_name, display_alias, arn, resource_generation, platform,
            blueprint_id, bundle_id, ownership_status, lifecycle_state
         ) VALUES (
            $1, $2, $3, '123456789012', 'us-east-1',
            'cp-c09-box', 'c09-primary', $4, 3, 'linux',
            'ubuntu_24_04', 'nano_3_0', 'assigned', 'active'
         )",
    )
    .bind(instance_id)
    .bind(account_id)
    .bind(member_id.0)
    .bind(format!(
        "arn:aws:lightsail:us-east-1:123456789012:Instance/{instance_id}"
    ))
    .execute(&mut *tx)
    .await?;

    // Historical ledger: 300s traffic bucket + shared pool ledger
    sqlx::query(
        "INSERT INTO bundle_equivalence_groups (group_key, description, vcpu_count, ram_mb, disk_gb, base_transfer_bytes)
         VALUES ('nano_3_0', 'Nano 3.0', 2, 512, 20, 1099511627776)
         ON CONFLICT DO NOTHING",
    )
    .execute(&mut *tx)
    .await?;

    let now = Utc::now();
    sqlx::query(
        "INSERT INTO traffic_metric_buckets_300s (
            instance_id, tenant_user_id, cloud_account_id, resource_generation,
            billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out, data_quality
         ) VALUES (
            $1, $2, $3, 3,
            date_trunc('month', $4 AT TIME ZONE 'UTC')::date,
            date_trunc('hour', $4),
            date_trunc('hour', $4) + interval '5 minutes',
            1000, 2500, 'valid'
         )",
    )
    .bind(instance_id)
    .bind(member_id.0)
    .bind(account_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO traffic_shared_pool_ledger (
            cloud_account_id, region, equivalence_group_key, billing_period_month,
            pool_limit_bytes, consumed_in_bytes, consumed_out_bytes
         ) VALUES ($1, 'us-east-1', 'nano_3_0', date_trunc('month', now() AT TIME ZONE 'UTC')::date, 1099511627776, 1000, 2500)",
    )
    .bind(account_id)
    .execute(&mut *tx)
    .await?;

    // Jobs: one queued (stale pending) and one running (with resource_mutex_lock)
    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, cloud_account_id, instance_id, target_resource_generation,
            action_type, trigger_source, status, priority_lane, priority,
            input_ref, created_at
         ) VALUES (
            $1, $2, $3, $4, 3,
            'instance.reboot', 'api', 'queued', 1, 100,
            $5, now() - interval '2 minutes'
         )",
    )
    .bind(queued_job_id)
    .bind(member_id.0)
    .bind(account_id)
    .bind(instance_id)
    .bind(json!({"instance_id": instance_id.to_string()}))
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, cloud_account_id, instance_id, target_resource_generation,
            action_type, trigger_source, status, priority_lane, priority,
            execution_version, lease_owner, lease_expires_at, step_name, action_intent_written,
            input_ref
         ) VALUES (
            $1, $2, $3, $4, 3,
            'instance.stop', 'api', 'running', 1, 100,
            1, 'worker-pre-restore', now() + interval '5 minutes', 'aws_submit', true,
            $5
         )",
    )
    .bind(running_job_id)
    .bind(member_id.0)
    .bind(account_id)
    .bind(instance_id)
    .bind(json!({"instance_id": instance_id.to_string()}))
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO resource_mutex_locks (resource_type, resource_id, job_id, execution_version, lease_expires_at)
         VALUES ('instance', $1, $2, 1, now() + interval '5 minutes')",
    )
    .bind(instance_id)
    .bind(running_job_id)
    .execute(&mut *tx)
    .await?;

    // Operational telemetry rows for metrics sampling
    sqlx::query(
        "INSERT INTO cloud_api_logs (cloud_account_id, region, service_name, operation, duration_ms, throttled, outcome)
         VALUES ($1, 'us-east-1', 'lightsail', 'GetInstances', 120, true, 'throttled')",
    )
    .bind(account_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO circuit_breaker_locks (
            scope_type, instance_id, tenant_user_id, cloud_account_id,
            resource_generation, billing_period_month, lock_status, tripped_at
         ) VALUES (
            'instance', $1, $2, $3,
            3, date_trunc('month', now() AT TIME ZONE 'UTC')::date, 'active', now()
         )",
    )
    .bind(instance_id)
    .bind(member_id.0)
    .bind(account_id)
    .execute(&mut *tx)
    .await?;

    // Destruction countdown in reconciling state
    sqlx::query(
        "INSERT INTO destruction_countdowns (
            id, instance_id, resource_generation, tenant_user_id, cloud_account_id,
            trigger_path, status, scheduled_destroy_at
         ) VALUES (
            $1, $2, 3, $3, $4,
            'traffic_threshold', 'waiting_manual_verification', now() + interval '10 minutes'
         )",
    )
    .bind(countdown_id)
    .bind(instance_id)
    .bind(member_id.0)
    .bind(account_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(RichBackupFixture {
        admin_id,
        member_id,
        readonly_id,
        account_id,
        grant_member_id,
        grant_readonly_id,
        instance_id,
        queued_job_id,
        running_job_id,
        session_admin_id,
        session_member_id,
        api_token_id,
        confirmation_id,
        countdown_id,
    })
}

pub fn init_test_key_rings(dir: &Path) -> anyhow::Result<(MasterKeyRing, MasterKeyRing)> {
    init_secrets_dir_idempotent(dir)?;
    let master_ring = MasterKeyRing::from_file(1, dir.join("master_key"), KeyFilePolicy::strict())?;
    let backup_ring = MasterKeyRing::from_file(1, dir.join("backup_key"), KeyFilePolicy::strict())?;
    Ok((master_ring, backup_ring))
}

pub async fn insert_confirmation_token(
    pool: &PgPool,
    user_id: UserId,
    raw_token: &str,
    action_type: &str,
    target_digest: &[u8],
    params_digest: &[u8],
) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true)",
    )
    .bind(user_id.0.to_string())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO reauth_confirmations (
            user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at
         ) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(user_id.0)
    .bind(sha256_bytes(raw_token.as_bytes()))
    .bind(action_type)
    .bind(target_digest)
    .bind(params_digest)
    .bind(Utc::now() + ChronoDuration::minutes(5))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub struct RawHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

pub async fn spawn_router(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_listener(listener, router).await;
    });
    addr
}

pub async fn send_raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut resp_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    RawHttpResponse {
        status,
        headers: resp_headers,
        body: resp_body.to_string(),
    }
}

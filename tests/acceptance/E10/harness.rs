use chrono::Utc;
use cloudpilot::runtime::{serve_on_listener, AppRuntime, ShutdownReport};
use cp_core::{
    AccountId, ApiTokenId, AuthIdentityType, AuthPrincipal, AwsAccountId, CredentialId, InstanceId,
    Role, UserId, UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_jobs::operations::sha256_bytes;
use cp_providers::secrets::{init_secrets_dir_idempotent, KeyFilePolicy, MasterKeyRing};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e10_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e10_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e10_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e10_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e10_system_pw";

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/ must have repo root parent")
        .to_path_buf()
}

pub fn read_repo_utf8(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

pub struct EphemeralPg {
    container_name: Option<String>,
    external_base_url: Option<String>,
    external_db_name: Option<String>,
    pub admin_url: String,
    pub host_port: String,
    pub db_name: String,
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
            let db_name = format!("cp_e10_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-e10-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E10",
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
        wait_pg_ready(&admin_url).await?;

        let mut ready = guard;
        ready.admin_url = admin_url;
        ready.host_port = host_port;
        Ok(ready)
    }

    pub async fn connect_admin_and_migrate(&self) -> anyhow::Result<PgPool> {
        let pool = self.connect_admin_raw().await?;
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
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker").args(["rm", "-f", &name]).output();
        }
    }
}

pub async fn wait_pg_ready(admin_url: &str) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .connect(admin_url)
            .await
        {
            Ok(pool) => {
                let v: i32 =
                    sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                        .fetch_one(&pool)
                        .await?;
                pool.close().await;
                assert!(v >= 170_000, "expected PostgreSQL >= 17, got {v}");
                return Ok(());
            }
            Err(e) => {
                if Instant::now() >= deadline {
                    anyhow::bail!("postgres:17-alpine did not become ready in time: {e}");
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

fn replace_db_in_url(base_url: &str, db_name: &str) -> anyhow::Result<(String, String)> {
    let mut parsed = cp_sim::reqwest::Url::parse(base_url)?;
    let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
    let port = parsed.port().unwrap_or(5432);
    parsed.set_path(&format!("/{db_name}"));
    Ok((format!("{host}:{port}"), parsed.to_string()))
}

fn replace_credentials_in_url(
    base_url: &str,
    user: &str,
    password: &str,
    db_name: &str,
) -> anyhow::Result<String> {
    let mut parsed = cp_sim::reqwest::Url::parse(base_url)?;
    parsed
        .set_username(user)
        .map_err(|()| anyhow::anyhow!("invalid username"))?;
    parsed
        .set_password(Some(password))
        .map_err(|()| anyhow::anyhow!("invalid password"))?;
    parsed.set_path(&format!("/{db_name}"));
    Ok(parsed.to_string())
}

pub fn init_test_key_rings(dir: &Path) -> anyhow::Result<(MasterKeyRing, MasterKeyRing)> {
    let _outcome = init_secrets_dir_idempotent(dir)?;
    let master = MasterKeyRing::from_file(1, dir.join("master_key"), KeyFilePolicy::strict())?;
    let backup = MasterKeyRing::from_file(1, dir.join("backup_key"), KeyFilePolicy::strict())?;
    Ok((master, backup))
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
        api_token_id: Some(ApiTokenId::new_v4()),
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

pub struct OpsSeed {
    pub admin_id: UserId,
    pub member_a_id: UserId,
    pub member_b_id: UserId,
    pub readonly_id: UserId,
    pub account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub credential_id: CredentialId,
    pub instance_a1_id: InstanceId,
    pub instance_a2_id: InstanceId,
    pub instance_b1_id: InstanceId,
    pub grant_a_id: Uuid,
    pub grant_b_id: Uuid,
}

pub async fn seed_ops_fixture(admin_pool: &PgPool) -> anyhow::Result<OpsSeed> {
    let admin_id = UserId(Uuid::new_v4());
    let member_a_id = UserId(Uuid::new_v4());
    let member_b_id = UserId(Uuid::new_v4());
    let readonly_id = UserId(Uuid::new_v4());
    let account_id = AccountId(Uuid::new_v4());
    let aws_account_id = AwsAccountId("112233445566".to_string());
    let credential_id = CredentialId(Uuid::new_v4());
    let instance_a1_id = InstanceId(Uuid::new_v4());
    let instance_a2_id = InstanceId(Uuid::new_v4());
    let instance_b1_id = InstanceId(Uuid::new_v4());
    let grant_a_id = Uuid::new_v4();
    let grant_b_id = Uuid::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required, mfa_enrolled)
         VALUES ($1, 'e10_admin', 'e10_admin@example.test', 'super_admin', 'active', 'argon2id-test-hash', true, true)",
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
        (member_a_id.0, "e10_member_a", "member"),
        (member_b_id.0, "e10_member_b", "member"),
        (readonly_id.0, "e10_readonly", "readonly"),
    ] {
        sqlx::query(
            "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
             VALUES ($1, $2, $3, $4, 'active', 'argon2id-test-hash', false)",
        )
        .bind(uid)
        .bind(uname)
        .bind(format!("{uname}@example.test"))
        .bind(role)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, $2, 'e10-prod-aws', $3)",
    )
    .bind(account_id.0)
    .bind(&aws_account_id.0)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO cloud_credential_bindings (
            id, cloud_account_id, auth_mode, label, access_key_id_masked,
            encrypted_secret_payload, key_version, nonce, credential_version, status, created_by_user_id
        ) VALUES ($1, $2, 'access_key', 'default', 'AKIA****5566', $3, 1, $4, 1, 'active', $5)",
    )
    .bind(credential_id.0)
    .bind(account_id.0)
    .bind(vec![1u8, 2, 3, 4])
    .bind(vec![9u8; 12])
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO user_account_grants (
            id, tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, status, granted_by_user_id
        ) VALUES
            ($1, $2, $3, ARRAY['create', 'start', 'stop', 'reboot', 'traffic'], ARRAY['us-east-1'], 'active', $4),
            ($5, $6, $3, ARRAY['create', 'start', 'stop', 'traffic'], ARRAY['us-east-1'], 'active', $4)",
    )
    .bind(grant_a_id)
    .bind(member_a_id.0)
    .bind(account_id.0)
    .bind(admin_id.0)
    .bind(grant_b_id)
    .bind(member_b_id.0)
    .execute(&mut *tx)
    .await?;

    for (iid, owner_id, cname, alias) in [
        (instance_a1_id.0, member_a_id.0, "ls-e10-a1", "node-a1"),
        (instance_a2_id.0, member_a_id.0, "ls-e10-a2", "node-a2"),
        (instance_b1_id.0, member_b_id.0, "ls-e10-b1", "node-b1"),
    ] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state
            ) VALUES (
                $1, $2, $3, $4, 'us-east-1',
                $5, $6, $7, 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active'
            )",
        )
        .bind(iid)
        .bind(account_id.0)
        .bind(owner_id)
        .bind(&aws_account_id.0)
        .bind(cname)
        .bind(alias)
        .bind(format!(
            "arn:aws:lightsail:us-east-1:{}:Instance/{cname}",
            aws_account_id.0
        ))
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(OpsSeed {
        admin_id,
        member_a_id,
        member_b_id,
        readonly_id,
        account_id,
        aws_account_id,
        credential_id,
        instance_a1_id,
        instance_a2_id,
        instance_b1_id,
        grant_a_id,
        grant_b_id,
    })
}

pub async fn insert_confirmation_token(
    admin_pool: &PgPool,
    user_id: UserId,
    raw_token: &str,
    action_type: &str,
    target_scope_digest: &[u8],
    params_digest: &[u8],
) -> anyhow::Result<()> {
    let mut tx = admin_pool.begin().await?;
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
            id, user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at
        ) VALUES ($1, $2, $3, $4, $5, $6, now() + interval '10 minutes')",
    )
    .bind(Uuid::new_v4())
    .bind(user_id.0)
    .bind(sha256_bytes(raw_token.as_bytes()))
    .bind(action_type)
    .bind(target_scope_digest)
    .bind(params_digest)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub async fn spawn_runtime_server(
    runtime: Arc<AppRuntime>,
) -> anyhow::Result<(SocketAddr, JoinHandle<anyhow::Result<ShutdownReport>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move { serve_on_listener(listener, runtime, Some(tx)).await });
    let addr = rx.await?;
    Ok((addr, handle))
}

#[derive(Debug)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: String,
}

impl RawHttpResponse {
    pub fn set_cookies(&self) -> &[String] {
        self.headers
            .get("set-cookie")
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

pub async fn send_raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> anyhow::Result<RawHttpResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    if !has_host {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    req.push_str("Connection: close\r\n");
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);

    stream.write_all(req.as_bytes()).await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let raw_str = String::from_utf8_lossy(&raw).to_string();
    let (head, resp_body) = raw_str
        .split_once("\r\n\r\n")
        .unwrap_or((raw_str.as_str(), ""));
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut hdr_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdr_map
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_string());
        }
    }

    Ok(RawHttpResponse {
        status,
        headers: hdr_map,
        body: resp_body.to_string(),
    })
}

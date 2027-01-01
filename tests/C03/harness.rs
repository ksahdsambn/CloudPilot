use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, ApiTokenId, AuthIdentityType, AuthPrincipal, CoreError, CoreResult, ErrorCode,
    ResourceGenerationRef, ResourceKind, Role, SessionId, UserId, UserStatus,
};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPoolsConfig, DbRole};
use cp_domain::quotas::sha256_bytes;
use cp_http::common::async_trait;
use cp_http::common::auth::{
    compute_target_scope_digest, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential,
};
use cp_http::common::{canonical_params_digest_str, digest_str_to_bytes};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_c03_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_c03_migrator_pw";
pub const TEST_APP_PW: &str = "cp_c03_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_c03_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_c03_system_pw";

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
            let db_name = format!("cp_c03_test_{}", Uuid::new_v4().simple());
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

        let container_name = format!("cp-c03-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=C03",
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
                    last_err = Some(err.to_string());
                    if Instant::now() >= deadline {
                        anyhow::bail!(
                            "postgres:17-alpine container failed readiness check: {}",
                            last_err.unwrap_or_default()
                        );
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

pub fn make_principal(user_id: UserId, username: &str, role: Role) -> AuthPrincipal {
    AuthPrincipal {
        user_id,
        external_id: Uuid::new_v4(),
        username: username.to_string(),
        role,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: Some(SessionId::new_v4()),
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    }
}

pub struct QuotaSeedFixture {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub account_1_id: AccountId,
    pub account_2_id: AccountId,
}

pub async fn seed_quota_fixture(admin_pool: &PgPool) -> anyhow::Result<QuotaSeedFixture> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_1_id = AccountId::new_v4();
    let account_2_id = AccountId::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'admin_c03', 'admin_c03@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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
        (user_a_id, "user_a_c03", "member", false),
        (user_b_id, "user_b_c03", "member", false),
        (readonly_id, "user_ro_c03", "readonly", false),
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

    for (acc_id, aws_id, alias) in [
        (account_1_id, "111122223333", "shared-aws-1"),
        (account_2_id, "444455556666", "shared-aws-2"),
    ] {
        sqlx::query(
            "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(acc_id.0)
        .bind(aws_id)
        .bind(alias)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(QuotaSeedFixture {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        account_1_id,
        account_2_id,
    })
}

pub async fn insert_confirmation_token_row(
    admin_pool: &PgPool,
    actor_user_id: UserId,
    target_user_id: UserId,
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
         ) VALUES ($1, $2, 'update_user_quotas', $3, $4, $5)",
    )
    .bind(actor_user_id.0)
    .bind(token_hash)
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
        if principal.api_token_id.is_none() {
            principal.api_token_id = Some(ApiTokenId::new_v4());
        }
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

pub fn expired_reauth_principal(mut principal: AuthPrincipal) -> AuthPrincipal {
    principal.last_reauth_at = Some(Utc::now() - ChronoDuration::seconds(360));
    principal
}

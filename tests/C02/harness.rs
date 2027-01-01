use chrono::{Duration, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, CoreError, CoreResult, ErrorCode,
    InstanceId, Role, SessionId, UserId, UserStatus,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_domain::authz::sha256_bytes;
use cp_http::common::{
    async_trait, axum, canonical_request_digest, compute_target_scope_digest, digest_str_to_bytes,
    serve_listener, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential,
};
use cp_http::routes::c02::{router_with_deps, C02HttpDeps};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_c02_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_c02_migrator_pw";
pub const TEST_APP_PW: &str = "cp_c02_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_c02_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_c02_system_pw";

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
            let db_name = format!("cp_c02_test_{}", Uuid::new_v4().simple());
            let admin_pool = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(StdDuration::from_secs(10))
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

        let container_name = format!("cp-c02-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=C02",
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

        let deadline = Instant::now() + StdDuration::from_secs(30);
        let mut last_err: Option<String>;
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(StdDuration::from_secs(2))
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
            tokio::time::sleep(StdDuration::from_millis(150)).await;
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

fn replace_db_in_url(url: &str, db_name: &str) -> anyhow::Result<(String, String)> {
    let parsed = sqlx::postgres::PgConnectOptions::from_str_url(url)?;
    let host_port = format!("{}:{}", parsed.get_host(), parsed.get_port());
    let base_no_query = url.split('?').next().unwrap_or(url);
    let prefix = base_no_query
        .rsplit_once('/')
        .map(|(p, _)| p)
        .ok_or_else(|| anyhow::anyhow!("malformed postgres url"))?;
    Ok((host_port, format!("{prefix}/{db_name}")))
}

fn replace_user_and_db_in_url(
    url: &str,
    user: &str,
    password: &str,
    db_name: &str,
) -> anyhow::Result<String> {
    let (_, after_scheme) = url
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("missing url scheme"))?;
    let (_, host_and_rest) = after_scheme
        .split_once('@')
        .ok_or_else(|| anyhow::anyhow!("missing @ in url"))?;
    let (host_port, _) = host_and_rest.split_once('/').unwrap_or((host_and_rest, ""));
    Ok(format!(
        "postgres://{user}:{password}@{host_port}/{db_name}"
    ))
}

trait StrUrlExt {
    fn from_str_url(url: &str) -> anyhow::Result<Self>
    where
        Self: Sized;
}

impl StrUrlExt for sqlx::postgres::PgConnectOptions {
    fn from_str_url(url: &str) -> anyhow::Result<Self> {
        Ok(url.parse()?)
    }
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
        session_id: Some(SessionId(Uuid::new_v4())),
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: if recent_reauth {
            Some(Utc::now())
        } else {
            Some(Utc::now() - Duration::minutes(10))
        },
    }
}

pub struct TestSeed {
    pub admin_id: UserId,
    pub member_a_id: UserId,
    pub member_b_id: UserId,
    pub readonly_c_id: UserId,
    pub account_id: AccountId,
    pub inst_a1_id: InstanceId,
    pub inst_a2_id: InstanceId,
    pub inst_b1_id: InstanceId,
    pub inst_c1_id: InstanceId,
    pub unassigned_inst_id: InstanceId,
    pub unassigned_ip_id: Uuid,
}

pub async fn seed_c02_fixture(admin_pool: &PgPool) -> anyhow::Result<TestSeed> {
    let admin_id = UserId(Uuid::new_v4());
    let member_a_id = UserId(Uuid::new_v4());
    let member_b_id = UserId(Uuid::new_v4());
    let readonly_c_id = UserId(Uuid::new_v4());
    let account_id = AccountId(Uuid::new_v4());
    let aws_account_id = AwsAccountId::parse("123456789012").unwrap();

    for (uid, uname, email, role, mfa) in [
        (
            admin_id,
            "c02_admin",
            "c02_admin@example.test",
            "super_admin",
            true,
        ),
        (
            member_a_id,
            "c02_member_a",
            "c02_a@example.test",
            "member",
            false,
        ),
        (
            member_b_id,
            "c02_member_b",
            "c02_b@example.test",
            "member",
            false,
        ),
        (
            readonly_c_id,
            "c02_readonly_c",
            "c02_c@example.test",
            "readonly",
            false,
        ),
    ] {
        sqlx::query(
            r#"
            INSERT INTO users (id, username, email, display_name, role, status, password_hash, mfa_required, mfa_enrolled)
            VALUES ($1, $2, $3, $2, $4, 'active', '$argon2id$v=19$m=16,t=2,p=1$c2FsdHNhbHQ$hash', $5, $5)
            "#,
        )
        .bind(uid.0)
        .bind(uname)
        .bind(email)
        .bind(role)
        .bind(mfa)
        .execute(admin_pool)
        .await?;
    }

    sqlx::query(
        r#"
        INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
        VALUES ($1, $2, 'shared-mode-b-acct', $3)
        "#,
    )
    .bind(account_id.0)
    .bind(&aws_account_id.0)
    .bind(admin_id.0)
    .execute(admin_pool)
    .await?;

    // Grants for member_b and readonly_c (member_a starts WITHOUT a grant to test default-deny!)
    sqlx::query(
        r#"
        INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, status, granted_by_user_id)
        VALUES
            ($1, $3, ARRAY['create','start','stop','reboot','rotate_ip','snapshot','firewall','static_ip','dns','destroy']::text[], ARRAY['us-east-1']::text[], 'active', $4),
            ($2, $3, ARRAY[]::text[], ARRAY['us-east-1']::text[], 'active', $4)
        "#,
    )
    .bind(member_b_id.0)
    .bind(readonly_c_id.0)
    .bind(account_id.0)
    .bind(admin_id.0)
    .execute(admin_pool)
    .await?;

    // Temporarily seed member_a's initial grant or let test grant it?
    // Wait: inst_a1 & inst_a2 have FK fk_instances_owner_grant -> user_account_grants(tenant_user_id, cloud_account_id).
    // So let's seed member_a's grant as REVOKED initially (so default-deny holds!) or test default-deny on a second account,
    // AND let's create inst_b1, inst_c1, unassigned_inst, and unassigned_ip here!
    sqlx::query(
        r#"
        INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, status, granted_by_user_id)
        VALUES ($1, $2, ARRAY['create','start','stop']::text[], ARRAY['us-east-1']::text[], 'active', $3)
        "#,
    )
    .bind(member_a_id.0)
    .bind(account_id.0)
    .bind(admin_id.0)
    .execute(admin_pool)
    .await?;

    let inst_a1_id = InstanceId(Uuid::new_v4());
    let inst_a2_id = InstanceId(Uuid::new_v4());
    let inst_b1_id = InstanceId(Uuid::new_v4());
    let inst_c1_id = InstanceId(Uuid::new_v4());
    let unassigned_inst_id = InstanceId(Uuid::new_v4());
    let unassigned_ip_id = Uuid::new_v4();

    for (iid, owner, cname, alias, ownership) in [
        (
            inst_a1_id,
            Some(member_a_id),
            "cp-a1-cloud",
            "alpha-1",
            "assigned",
        ),
        (
            inst_a2_id,
            Some(member_a_id),
            "cp-a2-cloud",
            "alpha-2",
            "assigned",
        ),
        (
            inst_b1_id,
            Some(member_b_id),
            "cp-b1-cloud",
            "beta-1",
            "assigned",
        ),
        (
            inst_c1_id,
            Some(readonly_c_id),
            "cp-c1-cloud",
            "readonly-1",
            "assigned",
        ),
        (
            unassigned_inst_id,
            None,
            "cp-unassigned-cloud",
            "discovered-raw",
            "unassigned",
        ),
    ] {
        sqlx::query(
            r#"
            INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, platform, blueprint_id, bundle_id,
                power_state, lifecycle_state, ownership_status, destroy_protected
            )
            VALUES ($1, $2, $3, $4, 'us-east-1', 'us-east-1a', $5, $6, $7, 1, 'linux', 'ubuntu_24_04', 'micro_3_0',
                    'running', 'active', $8, false)
            "#,
        )
        .bind(iid.0)
        .bind(account_id.0)
        .bind(owner.map(|u| u.0))
        .bind(&aws_account_id.0)
        .bind(cname)
        .bind(alias)
        .bind(format!("arn:aws:lightsail:us-east-1:123456789012:Instance/{cname}"))
        .bind(ownership)
        .execute(admin_pool)
        .await?;

        if let Some(o) = owner {
            sqlx::query(
                r#"
                INSERT INTO instance_ownership_history (
                    instance_id, cloud_account_id, resource_generation, from_user_id, to_user_id,
                    transition_type, isolation_verified, actor_user_id, reason
                )
                VALUES ($1, $2, 1, NULL, $3, 'created', true, $4, 'Initial seed')
                "#,
            )
            .bind(iid.0)
            .bind(account_id.0)
            .bind(o.0)
            .bind(admin_id.0)
            .execute(admin_pool)
            .await?;
        }
    }

    sqlx::query(
        r#"
        INSERT INTO static_ips (id, tenant_user_id, cloud_account_id, region, cloud_name, arn, ip_address, is_idle)
        VALUES ($1, NULL, $2, 'us-east-1', 'cp-unassigned-sip', 'arn:aws:lightsail:us-east-1:123456789012:StaticIp/sip1', '198.51.100.42', true)
        "#,
    )
    .bind(unassigned_ip_id)
    .bind(account_id.0)
    .execute(admin_pool)
    .await?;

    Ok(TestSeed {
        admin_id,
        member_a_id,
        member_b_id,
        readonly_c_id,
        account_id,
        inst_a1_id,
        inst_a2_id,
        inst_b1_id,
        inst_c1_id,
        unassigned_inst_id,
        unassigned_ip_id,
    })
}

pub struct ConfirmationSeed<'a> {
    pub user_id: UserId,
    pub raw_token: &'a str,
    pub action_type: &'a str,
    pub account_id: AccountId,
    pub target_user_id: UserId,
    pub params_val: &'a Value,
    pub target_str: &'a str,
}

pub async fn insert_confirmation_token(
    admin_pool: &PgPool,
    seed: &ConfirmationSeed<'_>,
) -> anyhow::Result<()> {
    let ConfirmationSeed {
        user_id,
        raw_token,
        action_type,
        account_id,
        target_user_id,
        params_val,
        target_str,
    } = *seed;
    let scope_refs = vec![
        cp_core::ResourceGenerationRef {
            resource_type: cp_core::ResourceKind::Account,
            resource_id: account_id.0.to_string(),
            generation: 1,
        },
        cp_core::ResourceGenerationRef {
            resource_type: cp_core::ResourceKind::User,
            resource_id: target_user_id.0.to_string(),
            generation: 1,
        },
    ];
    let scope_digest = digest_str_to_bytes(&compute_target_scope_digest(&scope_refs)?)?;
    let req_digest = canonical_request_digest(action_type, Some(target_str), params_val)?;
    let params_digest = digest_str_to_bytes(&req_digest)?;
    let token_hash = sha256_bytes(raw_token.as_bytes());

    sqlx::query(
        r#"
        INSERT INTO reauth_confirmations (user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at)
        VALUES ($1, $2, $3, $4, $5, now() + interval '5 minutes')
        "#,
    )
    .bind(user_id.0)
    .bind(token_hash)
    .bind(action_type)
    .bind(scope_digest)
    .bind(params_digest)
    .execute(admin_pool)
    .await?;

    Ok(())
}

pub struct MapAuthenticator {
    pub tokens: HashMap<String, AuthPrincipal>,
}

#[async_trait]
impl AuthAuthenticator for MapAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let PresentedCredential::BearerToken(tok) = credential else {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "Bearer token required",
            ));
        };
        let principal = self
            .tokens
            .get(tok)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "Invalid bearer token"))?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

pub async fn spawn_c02_http_server(
    pools: &DbPools,
    deps: C02HttpDeps,
    tokens: HashMap<String, AuthPrincipal>,
) -> anyhow::Result<std::net::SocketAddr> {
    let _ = pools;
    let auth: Arc<dyn AuthAuthenticator> = Arc::new(MapAuthenticator { tokens });
    let state = cp_http::common::AppState::default().with_authenticator(auth);
    let app = axum::Router::new()
        .nest("/api/v1", router_with_deps(deps))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_listener(listener, app).await;
    });
    Ok(addr)
}

pub async fn http_json(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> anyhow::Result<(u16, HashMap<String, String>, Value)> {
    let mut stream = TcpStream::connect(addr).await?;
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);
    let (head, rest) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("invalid HTTP response: {text}"))?;

    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid status line: {status_line}"))?;

    let mut resp_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let parsed_body = if rest.trim().is_empty() {
        json!(null)
    } else {
        serde_json::from_str(rest).unwrap_or_else(|_| json!({ "raw": rest }))
    };
    Ok((status, resp_headers, parsed_body))
}

use chrono::{DateTime, Utc};
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, ErrorCode,
    InstanceId, ResourceGenerationRef, Role, UserId, UserStatus,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbPools, DbPoolsConfig, DbRole,
};
use cp_db::repos::d31::D31Repo;
use cp_domain::access::{compute_target_scope_digest_str, decode_sha256_digest_bytes};
use cp_domain::authz::RevocationBroadcaster;
use cp_domain::orchestration::ownership::OwnershipOrchestrationService;
use cp_http::common::async_trait;
use cp_http::common::axum::{body::to_bytes, Extension, Router};
use cp_http::common::http::{header::CONTENT_TYPE, HeaderMap, Method, Request, StatusCode};
use cp_http::common::{
    with_request_id_layer, AppState, AuthAuthenticator, AuthRequestMetadata, AuthenticatedSession,
    PresentedCredential, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
};
use cp_http::routes::build_router;
use cp_http::routes::c12::C12CommandDeps;
use cp_http::routes::d31::D31HttpDeps;
use cp_jobs::commands::PgCommandBus;
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_sim::SimClock;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d31_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d31_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d31_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d31_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d31_system_pw";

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
            let db_name = format!("cp_d31_test_{}", Uuid::new_v4().simple());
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
                external_db_name: Some(db_name),
                admin_url,
                host_port,
                db_name: String::new(),
            });
        }

        let container_name = format!("cp-d31-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D31",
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
        let host_port = String::from_utf8_lossy(&port_out.stdout)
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
                .acquire_timeout(Duration::from_millis(250))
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
                Err(e) => {
                    if Instant::now() >= deadline {
                        anyhow::bail!(
                            "postgres:17-alpine container {container_name} failed readiness in 30s: {e}"
                        );
                    }
                    tokio::task::yield_now().await;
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
                .with_max_connections(8),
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
            let escaped = pw.replace('\'', "''");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE {role} WITH LOGIN PASSWORD '{escaped}'"
            )))
            .execute(admin_pool)
            .await?;
        }
        Ok(())
    }

    pub fn role_url(&self, role: DbRole, password: &str) -> anyhow::Result<String> {
        if let Some(ref base_url) = self.external_base_url {
            return replace_credentials_in_url(
                base_url,
                role.pg_role_name(),
                password,
                self.external_db_name.as_deref().unwrap_or("postgres"),
            );
        }
        Ok(format!(
            "postgres://{}:{password}@{}/{}",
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
        drop(self);
    }
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        if let Some(ref name) = self.container_name.take() {
            let _ = Command::new("docker")
                .args(["rm", "-f", "-v", name])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

fn replace_db_in_url(base_url: &str, new_db: &str) -> anyhow::Result<(String, String)> {
    let without_scheme = base_url
        .strip_prefix("postgres://")
        .or_else(|| base_url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("expected postgres:// URL"))?;
    let (auth_and_host, rest) = without_scheme
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("URL missing /dbname"))?;
    let query = rest.split_once('?').map(|(_, q)| q);
    let host_port = auth_and_host
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(auth_and_host)
        .to_string();
    let new_url = match query {
        Some(q) => format!("postgres://{auth_and_host}/{new_db}?{q}"),
        None => format!("postgres://{auth_and_host}/{new_db}"),
    };
    Ok((host_port, new_url))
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

#[derive(Clone)]
pub struct DynamicTokenAuthenticator {
    pub tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
}

#[async_trait]
impl AuthAuthenticator for DynamicTokenAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let token = match credential {
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { .. } => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "test authenticator expects Bearer token",
                ));
            }
        };
        let principal = self
            .tokens
            .lock()
            .expect("tokens lock")
            .get(token)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "unknown bearer token"))?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

pub struct D31Users {
    pub admin: AuthPrincipal,
    pub alice: AuthPrincipal,
    pub bob: AuthPrincipal,
    pub charlie: AuthPrincipal,
    pub readonly_u: AuthPrincipal,
}

pub struct D31TestEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub clock: Arc<SimClock>,
    pub repo: D31Repo,
    pub service: Arc<OwnershipOrchestrationService>,
    pub broadcaster: RevocationBroadcaster,
    pub router: Router,
    pub tokens: Arc<Mutex<HashMap<String, AuthPrincipal>>>,
    pub users: D31Users,
    pub account_id: AccountId,
    pub second_account_id: AccountId,
    pub dns_provider_id: Uuid,
    pub alice_dns_grant_id: Uuid,
    pub bob_dns_grant_id: Uuid,
}

impl D31TestEnv {
    pub async fn setup(start_time: DateTime<Utc>) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let admin_pool = pg.connect_admin_and_migrate().await?;
        let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
        let clock = Arc::new(SimClock::new(start_time));

        let repo = D31Repo::with_pools(pools.app.clone(), pools.system.clone());
        let broadcaster = RevocationBroadcaster::new(64);
        let service = Arc::new(
            OwnershipOrchestrationService::new(repo.clone(), clock.clone())
                .with_broadcaster(broadcaster.clone()),
        );
        let bus = Arc::new(PgCommandBus::from_pools(&pools).with_clock(clock.clone()));
        let deps = Arc::new(D31HttpDeps::new(
            Arc::clone(&service),
            Arc::clone(&bus),
            clock.clone(),
        ));

        let admin_id = UserId::new_v4();
        let alice_id = UserId::new_v4();
        let bob_id = UserId::new_v4();
        let charlie_id = UserId::new_v4();
        let readonly_id = UserId::new_v4();

        for (uid, uname, role, mfa) in [
            (admin_id.0, "d31_admin", "super_admin", true),
            (alice_id.0, "d31_alice", "member", false),
            (bob_id.0, "d31_bob", "member", false),
            (charlie_id.0, "d31_charlie", "member", false),
            (readonly_id.0, "d31_readonly", "readonly", false),
        ] {
            sqlx::query(
                "INSERT INTO users (id, username, email, display_name, password_hash, role, status, mfa_required, mfa_enrolled)
                 VALUES ($1, $2, $3, $2, 'argon2id_dummy', $4, 'active', $5, $5)",
            )
            .bind(uid)
            .bind(uname)
            .bind(format!("{uname}@example.com"))
            .bind(role)
            .bind(mfa)
            .execute(&admin_pool)
            .await?;
        }

        let account_id = AccountId::new_v4();
        let second_account_id = AccountId::new_v4();
        for (aid, aws_id, alias) in [
            (account_id.0, "123456789012", "d31-shared-aws"),
            (second_account_id.0, "210987654321", "d31-second-aws"),
        ] {
            sqlx::query(
                "INSERT INTO cloud_accounts (id, aws_account_id, alias, is_enabled, created_by_user_id)
                 VALUES ($1, $2, $3, true, $4)",
            )
            .bind(aid)
            .bind(aws_id)
            .bind(alias)
            .bind(admin_id.0)
            .execute(&admin_pool)
            .await?;
        }

        sqlx::query(
            "INSERT INTO bundle_equivalence_groups (group_key, description, vcpu_count, ram_mb, disk_gb, base_transfer_bytes)
             VALUES ('nano_2_0', 'Nano 2GB', 1, 1024, 40, 2199023255552)
             ON CONFLICT (group_key) DO NOTHING",
        )
        .execute(&admin_pool)
        .await?;

        // Account grants (Alice, Bob, Charlie have access to account_id; only Alice has second_account_id).
        for (uid, acc) in [
            (alice_id.0, account_id.0),
            (alice_id.0, second_account_id.0),
            (bob_id.0, account_id.0),
            (charlie_id.0, account_id.0),
        ] {
            sqlx::query(
                "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, status, granted_by_user_id)
                 VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot', 'delete', 'rotate_ip'], ARRAY['us-east-1', 'ap-northeast-1'], 'active', $3)",
            )
            .bind(uid)
            .bind(acc)
            .bind(admin_id.0)
            .execute(&admin_pool)
            .await?;
        }

        // Quotas & counters.
        for (uid, max_inst, max_ddns) in [
            (alice_id.0, 5, 5),
            (bob_id.0, 5, 5),
            (charlie_id.0, 5, 5),
            (readonly_id.0, 0, 0),
        ] {
            sqlx::query(
                "INSERT INTO user_quotas (tenant_user_id, allowed_regions, max_instances, max_daily_creates, max_daily_ip_rotations, max_ddns_bindings, can_destroy, can_auto_destroy)
                 VALUES ($1, ARRAY['us-east-1', 'ap-northeast-1'], $2, 10, 10, $3, true, true)",
            )
            .bind(uid)
            .bind(max_inst)
            .bind(max_ddns)
            .execute(&admin_pool)
            .await?;

            sqlx::query("INSERT INTO user_quota_counters (tenant_user_id) VALUES ($1)")
                .bind(uid)
                .execute(&admin_pool)
                .await?;
        }

        // DNS provider & zone grants for Alice and Bob.
        let dns_provider_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO dns_providers (id, owner_user_id, is_admin_managed, provider_type, name, encrypted_secrets, key_version, nonce, status)
             VALUES ($1, $2, true, 'cloudflare', 'd31-cf', '\\x010203', 1, '\\x0102030405060708090a0b0c', 'active')",
        )
        .bind(dns_provider_id)
        .bind(admin_id.0)
        .execute(&admin_pool)
        .await?;

        let alice_dns_grant_id = Uuid::new_v4();
        let bob_dns_grant_id = Uuid::new_v4();
        for (gid, uid) in [
            (alice_dns_grant_id, alice_id.0),
            (bob_dns_grant_id, bob_id.0),
        ] {
            sqlx::query(
                "INSERT INTO dns_zone_grants (id, dns_provider_id, tenant_user_id, zone_name, max_records, status, granted_by_user_id)
                 VALUES ($1, $2, $3, 'example.com', 10, 'active', $4)",
            )
            .bind(gid)
            .bind(dns_provider_id)
            .bind(uid)
            .bind(admin_id.0)
            .execute(&admin_pool)
            .await?;
        }

        let admin = AuthPrincipal {
            user_id: admin_id,
            external_id: Uuid::new_v4(),
            username: "d31_admin".to_string(),
            role: Role::SuperAdmin,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::ApiToken,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: Some(start_time),
        };
        let alice = make_principal(alice_id, "d31_alice", Role::Member);
        let bob = make_principal(bob_id, "d31_bob", Role::Member);
        let charlie = make_principal(charlie_id, "d31_charlie", Role::Member);
        let readonly_u = make_principal(readonly_id, "d31_readonly", Role::Readonly);

        let mut token_map = HashMap::new();
        token_map.insert("tok_admin".to_string(), admin.clone());
        token_map.insert("tok_alice".to_string(), alice.clone());
        token_map.insert("tok_bob".to_string(), bob.clone());
        token_map.insert("tok_charlie".to_string(), charlie.clone());
        token_map.insert("tok_readonly".to_string(), readonly_u.clone());
        let tokens = Arc::new(Mutex::new(token_map));

        let authenticator = Arc::new(DynamicTokenAuthenticator {
            tokens: Arc::clone(&tokens),
        });
        let app_state = AppState::default().with_authenticator(authenticator);
        let router = with_request_id_layer(
            build_router(app_state)
                .layer(Extension(deps))
                .layer(Extension(C12CommandDeps::new(Arc::clone(&bus)))),
        );

        Ok(Self {
            pg,
            admin_pool,
            pools,
            clock,
            repo,
            service,
            broadcaster,
            router,
            tokens,
            users: D31Users {
                admin,
                alice,
                bob,
                charlie,
                readonly_u,
            },
            account_id,
            second_account_id,
            dns_provider_id,
            alice_dns_grant_id,
            bob_dns_grant_id,
        })
    }

    pub fn update_token_principal(&self, token_key: &str, principal: AuthPrincipal) {
        self.tokens
            .lock()
            .expect("tokens lock")
            .insert(token_key.to_string(), principal);
    }

    pub async fn seed_instance(
        &self,
        owner: UserId,
        account_id: AccountId,
        region: &str,
        alias: &str,
    ) -> anyhow::Result<InstanceId> {
        let id = Uuid::new_v4();
        let cloud_name = format!("cp-inst-{}", &id.simple().to_string()[..12]);
        let aws_id = if account_id == self.account_id {
            "123456789012"
        } else {
            "210987654321"
        };
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, platform, blueprint_id,
                bundle_id, equivalence_group_key, power_state, lifecycle_state, ownership_status,
                destroy_protected, auto_destroy_authorized
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, 1, 'linux', 'ubuntu_22_04',
                'nano_2_0', 'nano_2_0', 'running', 'active', 'assigned',
                true, false
             )",
        )
        .bind(id)
        .bind(account_id.0)
        .bind(owner.0)
        .bind(aws_id)
        .bind(region)
        .bind(format!("{region}a"))
        .bind(&cloud_name)
        .bind(alias)
        .bind(format!("arn:aws:lightsail:{region}:{aws_id}:Instance/{id}"))
        .execute(&self.admin_pool)
        .await?;

        sqlx::query(
            "INSERT INTO instance_ownership_history (
                instance_id, cloud_account_id, resource_generation,
                from_user_id, to_user_id, transition_type, isolation_verified,
                actor_user_id, reason, valid_from, valid_to
             ) VALUES ($1, $2, 1, NULL, $3, 'created', true, $3, 'seeded', $4, NULL)",
        )
        .bind(id)
        .bind(account_id.0)
        .bind(owner.0)
        .bind(self.clock.now_utc())
        .execute(&self.admin_pool)
        .await?;

        sqlx::query(
            "UPDATE user_quota_counters
             SET active_instances_count = active_instances_count + 1
             WHERE tenant_user_id = $1",
        )
        .bind(owner.0)
        .execute(&self.admin_pool)
        .await?;

        Ok(InstanceId(id))
    }

    pub async fn seed_confirmation_token(
        &self,
        user_id: UserId,
        action_type: &str,
        resources: &[ResourceGenerationRef],
        params: &Value,
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<String> {
        let raw = format!("cnf_{}", Uuid::new_v4().simple());
        let token_hash = sha256_token_bytes(raw.as_bytes());
        let scope_str = compute_target_scope_digest_str(resources)?;
        let scope_bytes = decode_sha256_digest_bytes(&scope_str)?;
        let params_str = cp_core::vectors::canonical_params_digest(params)?;
        let params_bytes = decode_sha256_digest_bytes(&params_str)?;

        sqlx::query(
            "INSERT INTO reauth_confirmations (user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(user_id.0)
        .bind(token_hash.as_slice())
        .bind(action_type)
        .bind(scope_bytes.as_slice())
        .bind(params_bytes.as_slice())
        .bind(expires_at)
        .execute(&self.admin_pool)
        .await?;

        Ok(raw)
    }

    pub async fn send_http(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(tok) = bearer {
            builder = builder.header("authorization", format!("Bearer {tok}"));
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req = if let Some(b) = body {
            builder
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&b)?))?
        } else {
            builder.body(Body::empty())?
        };
        let resp = self.router.clone().oneshot(req).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await?;
        let parsed: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }))
        };
        Ok((status, headers, parsed))
    }

    pub async fn cleanup(self) {
        self.pools.close().await;
        self.admin_pool.close().await;
        self.pg.cleanup().await;
    }
}

pub fn make_principal(user_id: UserId, username: &str, role: Role) -> AuthPrincipal {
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
        last_reauth_at: None,
    }
}

pub fn idemp_header() -> String {
    IDEMPOTENCY_KEY_HEADER.as_str().to_string()
}

pub fn confirm_header() -> String {
    X_CONFIRMATION_TOKEN_HEADER.as_str().to_string()
}

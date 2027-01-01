use chrono::{DateTime, Utc};
use cloudpilot::cli::{execute_admin_bootstrap, execute_migrate, execute_secrets_init};
use cloudpilot::runtime::{
    serve_on_listener, AppRuntime, CancellationToken, RuntimeConfig, RuntimeExtendedProviders,
    RuntimeProviders,
};
use cp_core::{
    AuthIdentityType, AuthPrincipal, Clock, InstancePowerState, IpAddressType,
    LightsailInstanceInfo, Role, UserId, UserStatus,
};
use cp_db::db::{DbPools, DbPoolsConfig};
use cp_domain::authz::default_actions_for_can_create;
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32};
use cp_http::common::{
    canonical_params_digest_str, canonical_request_digest, SESSION_COOKIE_NAME, X_CSRF_TOKEN_HEADER,
};
use cp_http::routes::c04::StaticProbeClientsProvider;
use cp_http::routes::d22::StaticCostClientsResolver;
use cp_jobs::jobs::JobWorker;
use cp_providers::aws::credentials::FixedStsClientFactory;
use cp_providers::cost::CostClientBundle;
use cp_sim::reqwest::{header, Client as HttpClient, Method, StatusCode};
use cp_sim::{MockCloudflareServer, SimAwsSuite, SimClock};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e08_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e08_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e08_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e08_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e08_system_pw";

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests crate must live under repository root")
        .to_path_buf()
}

pub fn read_utf8(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

pub struct EphemeralPg {
    pub container_name: Option<String>,
    pub admin_url: String,
    pub host_port: String,
    pub db_name: String,
}

impl EphemeralPg {
    pub async fn start() -> anyhow::Result<Self> {
        let container_name = format!("cp-e08-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E08",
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
            .and_then(|line| line.trim().rsplit(':').next())
            .ok_or_else(|| anyhow::anyhow!("unexpected `docker port` output: {port_stdout}"))?
            .to_string();

        guard.host_port = host_port.clone();
        guard.admin_url =
            format!("postgres://postgres:{TEST_ADMIN_PW}@127.0.0.1:{host_port}/{db_name}");

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&guard.admin_url)
                .await
            {
                Ok(pool) => {
                    let ok = sqlx::query_scalar::<_, i32>("SELECT 1")
                        .fetch_one(&pool)
                        .await;
                    pool.close().await;
                    if ok.is_ok() {
                        break;
                    }
                }
                Err(_) if Instant::now() < deadline => {
                    tokio::task::yield_now().await;
                }
                Err(e) => return Err(e.into()),
            }
        }

        Ok(guard)
    }

    pub async fn create_least_privilege_roles(&self) -> anyhow::Result<()> {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&self.admin_url)
            .await?;

        for (role, pw) in [
            ("cp_migrator", TEST_MIGRATOR_PW),
            ("cp_app", TEST_APP_PW),
            ("cp_scanner", TEST_SCANNER_PW),
            ("cp_system", TEST_SYSTEM_PW),
        ] {
            let escaped = pw.replace('\'', "''");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DO $$
                 BEGIN
                   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
                     EXECUTE 'CREATE ROLE {role} LOGIN PASSWORD ''{escaped}'' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
                   ELSE
                     EXECUTE 'ALTER ROLE {role} WITH LOGIN PASSWORD ''{escaped}'' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS';
                   END IF;
                 END $$;"
            )))
            .execute(&pool)
            .await?;
        }
        pool.close().await;
        Ok(())
    }

    pub fn role_url(&self, role: &str, pw: &str) -> String {
        format!(
            "postgres://{role}:{pw}@127.0.0.1:{}/{}",
            self.host_port, self.db_name
        )
    }

    pub fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        Ok(DbPoolsConfig::from_urls(
            self.role_url("cp_migrator", TEST_MIGRATOR_PW),
            self.role_url("cp_app", TEST_APP_PW),
            self.role_url("cp_scanner", TEST_SCANNER_PW),
            self.role_url("cp_system", TEST_SYSTEM_PW),
        ))
    }

    pub async fn connect_admin(&self) -> anyhow::Result<PgPool> {
        Ok(PgPoolOptions::new()
            .max_connections(4)
            .connect(&self.admin_url)
            .await?)
    }

    pub async fn connect_pools_and_migrate(&self) -> anyhow::Result<(PgPool, DbPools)> {
        self.create_least_privilege_roles().await?;
        let migrate_cfg = RuntimeConfig {
            database_url: Some(self.admin_url.clone()),
            ..RuntimeConfig::default()
        };
        execute_migrate(&migrate_cfg).await?;
        let pools = DbPools::connect_and_verify(&self.pools_config()?).await?;
        let admin_pool = self.connect_admin().await?;
        Ok((admin_pool, pools))
    }

    pub async fn cleanup(mut self) {
        self.cleanup_sync();
    }

    pub fn cleanup_sync(&mut self) {
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker")
                .args(["rm", "-f", "-v", &name])
                .output();
        }
    }
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        self.cleanup_sync();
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
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    }
}

pub fn make_sim_instance(
    aws_account_id: &str,
    region: &str,
    name: &str,
    octet: u8,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("env".to_string(), "e08".to_string());
    LightsailInstanceInfo {
        name: name.to_string(),
        arn: format!("arn:aws:lightsail:{region}:{aws_account_id}:Instance/{name}"),
        region: region.to_string(),
        availability_zone: format!("{region}a"),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state: InstancePowerState::Running,
        created_at: Utc::now(),
        public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet))),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(172, 26, 0, octet))),
        ipv6_addresses: vec![format!("2001:db8::{octet}").parse::<IpAddr>().unwrap()],
        ip_address_type: IpAddressType::Dualstack,
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags,
    }
}

pub fn totp_code_at(base32_secret: &str, at: DateTime<Utc>) -> anyhow::Result<String> {
    let secret_bytes = decode_totp_base32(base32_secret)?;
    let totp = build_totp_from_secret(&secret_bytes)?;
    let secs = at.timestamp().max(0) as u64;
    Ok(totp.generate(secs).to_string())
}

pub struct ApiSession {
    pub client: HttpClient,
    pub base_url: String,
    pub cookie: Option<String>,
    pub csrf_token: Option<String>,
    pub bearer: Option<String>,
}

impl ApiSession {
    pub fn new(base_url: String) -> anyhow::Result<Self> {
        Ok(Self {
            client: HttpClient::builder()
                .timeout(Duration::from_secs(30))
                .build()?,
            base_url,
            cookie: None,
            csrf_token: None,
            bearer: None,
        })
    }

    pub async fn req_raw(
        &mut self,
        method: Method,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, header::HeaderMap, Value)> {
        let url = format!("{}{}", self.base_url, path);
        let mut builder = self.client.request(method.clone(), &url);
        if let Some(ref c) = self.cookie {
            builder = builder.header(header::COOKIE, c.as_str());
        }
        if let Some(ref b) = self.bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {b}"));
        }
        if matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) {
            if let Some(ref csrf) = self.csrf_token {
                builder = builder.header(X_CSRF_TOKEN_HEADER.as_str(), csrf.as_str());
            }
            builder = builder.header(header::ORIGIN, self.base_url.as_str());
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        if let Some(json_body) = body {
            builder = builder.json(&json_body);
        }

        let resp = builder.send().await?;
        let status = resp.status();
        let headers = resp.headers().clone();

        for set_cookie in headers.get_all(header::SET_COOKIE) {
            if let Ok(s) = set_cookie.to_str() {
                if let Some(pair) = s.split(';').next() {
                    if pair.starts_with(&format!("{SESSION_COOKIE_NAME}=")) {
                        if pair.ends_with('=') {
                            self.cookie = None;
                        } else {
                            self.cookie = Some(pair.to_string());
                        }
                    }
                }
            }
        }

        let text = resp.text().await?;
        let parsed = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }))
        };

        if let Some(csrf) = parsed.get("csrf_token").and_then(Value::as_str) {
            if !csrf.is_empty() {
                self.csrf_token = Some(csrf.to_string());
            }
        }

        Ok((status, headers, parsed))
    }

    pub async fn req(
        &mut self,
        method: Method,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let (st, _hdrs, val) = self.req_raw(method, path, extra_headers, body).await?;
        Ok((st, val))
    }

    pub async fn login_password_and_optional_totp(
        &mut self,
        username: &str,
        password: &str,
        totp_b32: Option<&str>,
        clock_now: DateTime<Utc>,
    ) -> anyhow::Result<Value> {
        let (st, body) = self
            .req(
                Method::POST,
                "/api/v1/auth/login",
                &[],
                Some(json!({ "identifier": username, "password": password })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "login failed {st}: {body}");
        if body["status"] == "authenticated" {
            return Ok(body);
        }
        anyhow::ensure!(
            body["status"] == "mfa_required",
            "unexpected login status: {body}"
        );
        let secret = totp_b32.ok_or_else(|| anyhow::anyhow!("TOTP required for {username}"))?;
        let code = totp_code_at(secret, clock_now)?;
        let (st2, body2) = self
            .req(
                Method::POST,
                "/api/v1/auth/mfa/verify",
                &[],
                Some(json!({
                    "mfa_challenge_token": body["mfa_challenge_token"],
                    "method": "totp",
                    "code": code,
                })),
            )
            .await?;
        anyhow::ensure!(st2 == StatusCode::OK, "MFA login failed {st2}: {body2}");
        Ok(body2)
    }

    pub async fn bootstrap_and_login_super_admin(
        &mut self,
        env: &E08AppEnv,
        username: &str,
        email: &str,
        password: &str,
    ) -> anyhow::Result<()> {
        let (st_bs, bs_body) = self
            .req(
                Method::POST,
                "/api/v1/auth/bootstrap",
                &[],
                Some(json!({
                    "bootstrap_token": env.bootstrap_token,
                    "username": username,
                    "email": email,
                    "password": password,
                    "display_name": "E08 Super Admin",
                    "timezone": "UTC"
                })),
            )
            .await?;
        anyhow::ensure!(
            st_bs == StatusCode::CREATED,
            "bootstrap failed {st_bs}: {bs_body}"
        );

        let (st_totp, totp_setup) = self
            .req(
                Method::POST,
                "/api/v1/auth/mfa/totp/setup",
                &[],
                Some(json!({})),
            )
            .await?;
        anyhow::ensure!(
            st_totp == StatusCode::OK,
            "totp setup failed {st_totp}: {totp_setup}"
        );
        let totp_secret = totp_setup["secret_base32"]
            .as_str()
            .or_else(|| totp_setup["secret"].as_str())
            .ok_or_else(|| anyhow::anyhow!("missing secret in {totp_setup}"))?
            .to_string();
        let setup_token = totp_setup["setup_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing setup_token in {totp_setup}"))?
            .to_string();
        let code = totp_code_at(&totp_secret, env.sim_clock.now_utc())?;
        let (st_conf, conf_body) = self
            .req(
                Method::POST,
                "/api/v1/auth/mfa/totp/confirm",
                &[],
                Some(json!({ "setup_token": setup_token, "code": code })),
            )
            .await?;
        anyhow::ensure!(
            st_conf == StatusCode::OK,
            "totp confirm failed {st_conf}: {conf_body}"
        );

        env.sim_clock.advance_seconds(35);
        *self = ApiSession::new(env.base_url.clone())?;
        self.login_password_and_optional_totp(
            username,
            password,
            Some(&totp_secret),
            env.sim_clock.now_utc(),
        )
        .await?;
        self.reauth_password(password).await?;
        Ok(())
    }

    pub async fn create_member_with_grant(
        &mut self,
        env: &E08AppEnv,
        account_id: &str,
        username: &str,
        password: &str,
    ) -> anyhow::Result<ApiSession> {
        let (st_u, u_body) = self
            .req(
                Method::POST,
                "/api/v1/users",
                &[],
                Some(json!({
                    "username": username,
                    "email": format!("{username}@cloudpilot.test"),
                    "password": password,
                    "display_name": username,
                    "role": "member",
                    "timezone": "UTC",
                })),
            )
            .await?;
        anyhow::ensure!(
            st_u == StatusCode::CREATED,
            "create user failed {st_u}: {u_body}"
        );
        let uid = u_body["id"].as_str().unwrap().to_string();

        let q_body = json!({
            "allowed_account_ids": [account_id],
            "allowed_regions": ["us-east-1", "us-west-2"],
            "max_instances": 5,
            "daily_create_limit": 10,
            "daily_ip_rotation_limit": 20,
            "max_ddns_records": 20,
            "allow_destroy": true,
            "allow_auto_destroy": true,
        });
        let q_conf = self
            .issue_confirmation(
                "update_user_quotas",
                vec![json!({ "resource_type": "user", "resource_id": uid, "generation": 1 })],
                canonical_params_digest_str(&q_body)?,
            )
            .await?;
        let (st_q, q_res) = self
            .req(
                Method::PUT,
                &format!("/api/v1/users/{uid}/quotas"),
                &[(
                    cp_http::common::X_CONFIRMATION_TOKEN_HEADER.as_str(),
                    q_conf.as_str(),
                )],
                Some(q_body),
            )
            .await?;
        anyhow::ensure!(st_q == StatusCode::OK, "put quota failed {st_q}: {q_res}");

        let target = format!("{account_id}/{uid}");
        let digest_params = json!({
            "allowed_regions": ["us-east-1"],
            "can_create": true,
            "allowed_actions": default_actions_for_can_create(true),
            "allowed_bundles": Value::Null,
            "allowed_blueprints": Value::Null,
            "expires_at": Value::Null,
        });
        let g_dig = canonical_request_digest("put_account_grant", Some(&target), &digest_params)?;
        let g_conf = self
            .issue_confirmation(
                "put_account_grant",
                vec![
                    json!({ "resource_type": "account", "resource_id": account_id, "generation": 1 }),
                    json!({ "resource_type": "user", "resource_id": uid, "generation": 1 }),
                ],
                g_dig,
            )
            .await?;
        let (st_g, g_res) = self
            .req(
                Method::PUT,
                &format!("/api/v1/accounts/{account_id}/grants/{uid}"),
                &[(
                    cp_http::common::X_CONFIRMATION_TOKEN_HEADER.as_str(),
                    g_conf.as_str(),
                )],
                Some(json!({ "allowed_regions": ["us-east-1"], "can_create": true })),
            )
            .await?;
        anyhow::ensure!(st_g == StatusCode::OK, "put grant failed {st_g}: {g_res}");

        let mut user_sess = ApiSession::new(env.base_url.clone())?;
        user_sess
            .login_password_and_optional_totp(username, password, None, env.sim_clock.now_utc())
            .await?;
        Ok(user_sess)
    }

    pub async fn reauth_password(&mut self, password: &str) -> anyhow::Result<()> {
        let (st, body) = self
            .req(
                Method::POST,
                "/api/v1/auth/reauth",
                &[],
                Some(json!({ "method": "password", "password": password })),
            )
            .await?;
        anyhow::ensure!(st == StatusCode::OK, "reauth failed {st}: {body}");
        Ok(())
    }

    pub async fn issue_confirmation(
        &mut self,
        action: &str,
        resources: Vec<Value>,
        params_digest: String,
    ) -> anyhow::Result<String> {
        let (st, body) = self
            .req(
                Method::POST,
                "/api/v1/auth/confirmations",
                &[],
                Some(json!({
                    "action": action,
                    "resources": resources,
                    "params_digest": params_digest,
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED || st == StatusCode::OK,
            "issue_confirmation({action}) failed {st}: {body}"
        );
        body["confirmation_token"]
            .as_str()
            .map(ToString::to_string)
            .ok_or_else(|| anyhow::anyhow!("missing confirmation_token in {body}"))
    }
}

pub struct E08AppEnv {
    pub pg: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub sim_clock: Arc<SimClock>,
    pub sim_aws: Arc<SimAwsSuite>,
    pub cf_mock: MockCloudflareServer,
    pub runtime: Arc<AppRuntime>,
    pub shutdown: CancellationToken,
    pub base_url: String,
    pub bootstrap_token: String,
    pub server_handle: JoinHandle<anyhow::Result<cloudpilot::runtime::ShutdownReport>>,
    pub _secrets_tmp: TempDir,
    pub _backups_tmp: TempDir,
}

impl E08AppEnv {
    pub async fn start_with_dns(
        initial_time: DateTime<Utc>,
        dns_enabled: bool,
    ) -> anyhow::Result<Self> {
        let pg = EphemeralPg::start().await?;
        let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;

        let secrets_tmp = TempDir::new()?;
        let backups_tmp = TempDir::new()?;
        let secrets_dir = secrets_tmp.path().to_path_buf();
        let backup_dir = backups_tmp.path().to_path_buf();
        let sec_init = execute_secrets_init(&secrets_dir.to_string_lossy())?;
        anyhow::ensure!(!sec_init.created_files.is_empty());

        let pools_cfg = pg.pools_config()?;
        let cli_bootstrap_cfg = RuntimeConfig {
            database_url: Some(pools_cfg.app.database_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            secrets_dir: secrets_dir.clone(),
            ..RuntimeConfig::default()
        };
        let bootstrap_issued = execute_admin_bootstrap(&cli_bootstrap_cfg).await?;

        let sim_clock = Arc::new(SimClock::new(initial_time));
        let sim_aws = Arc::new(SimAwsSuite::with_clock((*sim_clock).clone()));
        sim_aws.seed_instance(
            "123456789012",
            make_sim_instance("123456789012", "us-east-1", "e08-unassigned-m1", 11),
        );

        let cf_mock = MockCloudflareServer::start().await;
        cf_mock.set_expected_token(Some("cf-e08-secret-token-123456".to_string()));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let base_url = format!("http://localhost:{}", addr.port());

        let cfg = RuntimeConfig {
            listen_addr: addr,
            public_base_url: Some(base_url.clone()),
            cookie_secure: Some(false),
            database_url: Some(pg.admin_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            scanner_database_url: Some(pools_cfg.scanner.database_url.clone()),
            secrets_dir: secrets_dir.clone(),
            backup_dir: backup_dir.clone(),
            dns_enabled,
            ..RuntimeConfig::default()
        };

        let probe_provider = Arc::new(StaticProbeClientsProvider {
            sts: Arc::clone(&sim_aws) as _,
            lightsail: Arc::clone(&sim_aws) as _,
            service_quotas: Arc::clone(&sim_aws) as _,
            route53: Arc::clone(&sim_aws) as _,
            billing: Arc::clone(&sim_aws) as _,
            budgets: Arc::clone(&sim_aws) as _,
            policy_inspector: None,
            clock: Arc::clone(&sim_clock) as Arc<dyn Clock>,
        });

        let ext_providers = RuntimeExtendedProviders {
            base: RuntimeProviders {
                sts_factory: Some(Arc::new(FixedStsClientFactory::new(
                    Arc::clone(&sim_aws) as _
                ))),
                probe_provider: Some(probe_provider),
                lightsail_client: Some(Arc::clone(&sim_aws) as _),
                service_quotas_client: Some(Arc::clone(&sim_aws) as _),
                companion_source: None,
                clock: Some(Arc::clone(&sim_clock) as Arc<dyn Clock>),
                cipher: None,
                backup_key_ring: None,
                target_restore_database_url: None,
            },
            route53_client: Some(Arc::clone(&sim_aws) as _),
            cost_clients_resolver: Some(Arc::new(StaticCostClientsResolver::new(
                CostClientBundle::from_shared(Arc::clone(&sim_aws)),
            ))),
            dns_registry: None,
            dns_factories: Default::default(),
            allow_test_loopback_http: true,
        };

        let shutdown = CancellationToken::new();
        let runtime = AppRuntime::connect_with_db_pools_extended(
            cfg,
            &pools,
            ext_providers,
            shutdown.clone(),
        )
        .await?;
        let rt_for_server = Arc::clone(&runtime);
        let (bound_tx, bound_rx) = oneshot::channel();
        let server_handle = tokio::spawn(async move {
            serve_on_listener(listener, rt_for_server, Some(bound_tx)).await
        });
        let _bound_addr = bound_rx.await?;

        Ok(Self {
            pg,
            admin_pool,
            pools,
            sim_clock,
            sim_aws,
            cf_mock,
            runtime,
            shutdown,
            base_url,
            bootstrap_token: bootstrap_issued.bootstrap_token,
            server_handle,
            _secrets_tmp: secrets_tmp,
            _backups_tmp: backups_tmp,
        })
    }

    pub async fn drain_jobs(&self) -> anyhow::Result<usize> {
        let svc = self
            .runtime
            .services
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("RuntimeServices missing"))?;
        let worker = JobWorker::new(
            "e08-deterministic-worker",
            svc.job_queue.clone(),
            Arc::clone(&svc.job_executor),
        );
        let mut count = 0usize;
        let mut yields = 0usize;
        loop {
            let sim_now = self.sim_clock.now_utc();
            sqlx::query(
                "UPDATE jobs
                 SET next_run_at = LEAST(next_run_at, now())
                 WHERE status IN ('queued', 'retrying')
                   AND next_run_at > now()
                   AND next_run_at <= $1",
            )
            .bind(sim_now)
            .execute(&self.admin_pool)
            .await?;

            if worker.run_once(&self.shutdown).await? {
                count += 1;
                if count > 200 {
                    anyhow::bail!("job drain exceeded 200 iterations");
                }
                continue;
            }
            let in_flight: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM jobs WHERE status = 'running' OR (status = 'queued' AND next_run_at <= now())",
            )
            .fetch_one(&self.admin_pool)
            .await?;
            if in_flight == 0 {
                break;
            }
            yields += 1;
            if yields > 5000 {
                anyhow::bail!("in-flight background jobs did not complete within 5000 yields");
            }
            tokio::task::yield_now().await;
        }
        Ok(count)
    }

    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        self.shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(10), self.server_handle).await;
        self.admin_pool.close().await;
        self.pools.close().await;
        self.pg.cleanup_sync();
        Ok(())
    }
}

pub struct LogSeedFixture {
    pub admin_id: UserId,
    pub user_a_id: UserId,
    pub user_b_id: UserId,
    pub readonly_id: UserId,
    pub account_id: Uuid,
    pub instance_a_id: Uuid,
    pub instance_b_id: Uuid,
}

pub async fn seed_log_fixture(admin_pool: &PgPool) -> anyhow::Result<LogSeedFixture> {
    let admin_id = UserId::new_v4();
    let user_a_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let readonly_id = UserId::new_v4();
    let account_id = Uuid::new_v4();
    let instance_a_id = Uuid::new_v4();
    let instance_b_id = Uuid::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'e08_log_admin', 'e08_la@example.test', 'super_admin', 'active', 'argon2id_placeholder', true)",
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
        (user_a_id, "e08_log_a", "member"),
        (user_b_id, "e08_log_b", "member"),
        (readonly_id, "e08_log_r", "readonly"),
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
         VALUES ($1, '123456789012', 'e08-log-aws', $2)",
    )
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;

    for uid in [user_a_id, user_b_id, readonly_id] {
        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot'], 'active', $3)",
        )
        .bind(uid.0)
        .bind(account_id)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;
    }

    for (inst_id, owner_id, cname, alias) in [
        (instance_a_id, user_a_id, "e08-log-inst-a", "log-alpha"),
        (instance_b_id, user_b_id, "e08-log-inst-b", "log-beta"),
    ] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status
             ) VALUES (
                $1, $2, $3, '123456789012', 'us-east-1',
                $4, $5, $6, 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned'
             )",
        )
        .bind(inst_id)
        .bind(account_id)
        .bind(owner_id.0)
        .bind(cname)
        .bind(alias)
        .bind(format!(
            "arn:aws:lightsail:us-east-1:123456789012:Instance/{inst_id}"
        ))
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(LogSeedFixture {
        admin_id,
        user_a_id,
        user_b_id,
        readonly_id,
        account_id,
        instance_a_id,
        instance_b_id,
    })
}

#[derive(Clone)]
pub struct LogTokenAuth {
    tokens: std::collections::HashMap<String, AuthPrincipal>,
}

impl LogTokenAuth {
    pub fn from_fixture(fx: &LogSeedFixture) -> Self {
        let mut tokens = std::collections::HashMap::new();
        tokens.insert(
            "tok_admin".to_string(),
            make_principal(fx.admin_id, "e08_log_admin", Role::SuperAdmin),
        );
        tokens.insert(
            "tok_user_a".to_string(),
            make_principal(fx.user_a_id, "e08_log_a", Role::Member),
        );
        tokens.insert(
            "tok_user_b".to_string(),
            make_principal(fx.user_b_id, "e08_log_b", Role::Member),
        );
        tokens.insert(
            "tok_readonly".to_string(),
            make_principal(fx.readonly_id, "e08_log_r", Role::Readonly),
        );
        Self { tokens }
    }
}

#[cp_http::common::async_trait]
impl cp_http::common::AuthAuthenticator for LogTokenAuth {
    async fn authenticate(
        &self,
        credential: &cp_http::common::PresentedCredential,
        _meta: &cp_http::common::AuthRequestMetadata,
    ) -> cp_core::CoreResult<cp_http::common::AuthenticatedSession> {
        match credential {
            cp_http::common::PresentedCredential::BearerToken(tok) => {
                let mut principal = self.tokens.get(tok).cloned().ok_or_else(|| {
                    cp_core::CoreError::new(
                        cp_core::ErrorCode::Unauthorized,
                        "invalid bearer token",
                    )
                })?;
                principal.identity_type = AuthIdentityType::ApiToken;
                Ok(cp_http::common::AuthenticatedSession {
                    principal,
                    csrf_token: None,
                })
            }
            cp_http::common::PresentedCredential::SessionCookie { .. } => {
                Err(cp_core::CoreError::new(
                    cp_core::ErrorCode::Unauthorized,
                    "cookie not used in log test harness",
                ))
            }
        }
    }
}

pub fn build_log_test_app(
    ctx: Arc<cp_http::routes::c07::C07HttpContext>,
    fx: &LogSeedFixture,
) -> cp_http::common::axum::Router {
    let auth = Arc::new(LogTokenAuth::from_fixture(fx));
    let state = cp_http::common::AppState::default().with_authenticator(auth);
    cp_http::common::with_request_id_layer(
        cp_http::routes::build_router(state).layer(cp_http::common::axum::Extension(ctx)),
    )
}

//! Stage C task C13 full-stack integration & browser E2E test suite (`RT-01`, `ID-02`, `UI-01`, `API-01`):
//! - Real `postgres:17-alpine` with 4 least-privilege roles (`migrator`, `app`, `scanner`, `system`) & Forced RLS
//! - Real `cloudpilot` HTTP runtime serving `web/dist` + `C01`–`C12` routes unified via `PgCommandBus` + `/api/v1/events/stream` SSE
//! - Real `SimAwsSuite` provider wiring + headless `/usr/bin/chromium` browser E2E + CLI (`migrate`, `admin bootstrap`, `backup`, `restore`)

use chrono::{Duration as ChronoDuration, Utc};
use cloudpilot::cli::{
    execute_admin_bootstrap, execute_backup, execute_migrate, execute_restore, execute_secrets_init,
};
use cloudpilot::runtime::{
    serve_on_listener, AppRuntime, CancellationToken, RuntimeConfig, RuntimeProviders,
};
use cp_core::{Clock, InstancePowerState, IpAddressType, LightsailInstanceInfo, RequestId};
use cp_db::db::{DbPools, DbPoolsConfig};
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32};
use cp_http::common::{
    canonical_params_digest_str, canonical_request_digest, IDEMPOTENCY_KEY_HEADER,
    SESSION_COOKIE_NAME, X_CONFIRMATION_TOKEN_HEADER, X_CSRF_TOKEN_HEADER,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_http::routes::c04::StaticProbeClientsProvider;
use cp_providers::aws::credentials::FixedStsClientFactory;
use cp_sim::reqwest::{header, Client as HttpClient, Method, StatusCode};
use cp_sim::{SimAwsSuite, SimClock};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command as TokioCommand};
use uuid::Uuid;

const TEST_ADMIN_PW: &str = "cp_c13_admin_pw";
const TEST_MIGRATOR_PW: &str = "cp_c13_migrator_pw";
const TEST_APP_PW: &str = "cp_c13_app_pw";
const TEST_SCANNER_PW: &str = "cp_c13_scanner_pw";
const TEST_SYSTEM_PW: &str = "cp_c13_system_pw";

struct EphemeralPg {
    container_name: Option<String>,
    admin_url: String,
    host_port: String,
    db_name: String,
}

impl EphemeralPg {
    async fn start() -> anyhow::Result<Self> {
        let container_name = format!("cp-c13-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=C13",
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
            if let Ok(pool) = PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(2))
                .connect(&guard.admin_url)
                .await
            {
                let ver: i32 =
                    sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
                        .fetch_one(&pool)
                        .await?;
                pool.close().await;
                assert!(ver >= 170_000, "expected PostgreSQL >= 17, got {ver}");
                break;
            }
            if Instant::now() >= deadline {
                anyhow::bail!("timed out waiting for PG17 container {container_name}");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        Ok(guard)
    }

    async fn create_least_privilege_roles(&self) -> anyhow::Result<()> {
        let admin_pool = PgPoolOptions::new()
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
            .execute(&admin_pool)
            .await?;
        }
        admin_pool.close().await;
        Ok(())
    }

    fn role_url(&self, role: &str, pw: &str) -> String {
        format!(
            "postgres://{role}:{pw}@127.0.0.1:{}/{}",
            self.host_port, self.db_name
        )
    }

    fn pools_config(&self) -> anyhow::Result<DbPoolsConfig> {
        Ok(DbPoolsConfig::from_urls(
            self.role_url("cp_migrator", TEST_MIGRATOR_PW),
            self.role_url("cp_app", TEST_APP_PW),
            self.role_url("cp_scanner", TEST_SCANNER_PW),
            self.role_url("cp_system", TEST_SYSTEM_PW),
        ))
    }

    fn cleanup(&mut self) {
        if let Some(name) = self.container_name.take() {
            let _ = Command::new("docker").args(["rm", "-f", &name]).output();
        }
    }
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct BrowserRpc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for BrowserRpc {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl BrowserRpc {
    fn spawn() -> anyhow::Result<Self> {
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("C13/e2e_browser.mjs");
        let mut child = TokioCommand::new("node")
            .arg(&script)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("missing child stdin"))?;
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| anyhow::anyhow!("missing child stdout"))?,
        );
        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    async fn call(&mut self, req: Value) -> anyhow::Result<Value> {
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.flush().await?;

        let mut resp_line = String::new();
        let read_fut = self.stdout.read_line(&mut resp_line);
        let bytes = tokio::time::timeout(Duration::from_secs(90), read_fut)
            .await
            .map_err(|_| anyhow::anyhow!("browser RPC timed out for {}", req["cmd"]))??;
        if bytes == 0 {
            anyhow::bail!("browser RPC exited unexpectedly for {}", req["cmd"]);
        }
        let val: Value = serde_json::from_str(resp_line.trim())?;
        if val["ok"].as_bool() != Some(true) {
            anyhow::bail!("browser RPC failed for {}: {}", req["cmd"], val);
        }
        Ok(val)
    }

    async fn quit(mut self) {
        let _ = self.call(json!({ "cmd": "quit" })).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
        let _ = self.child.kill().await;
    }
}

struct ApiSession {
    client: HttpClient,
    base_url: String,
    cookie: Option<String>,
    csrf_token: Option<String>,
    bearer: Option<String>,
}

impl ApiSession {
    fn new(base_url: String) -> anyhow::Result<Self> {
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

    fn with_bearer(base_url: String, token: String) -> anyhow::Result<Self> {
        let mut s = Self::new(base_url)?;
        s.bearer = Some(token);
        Ok(s)
    }

    async fn req_raw(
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

    async fn req(
        &mut self,
        method: Method,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> anyhow::Result<(StatusCode, Value)> {
        let (st, _hdrs, val) = self.req_raw(method, path, extra_headers, body).await?;
        Ok((st, val))
    }

    async fn login_password_and_optional_totp(
        &mut self,
        username: &str,
        password: &str,
        totp_b32: Option<&str>,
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
        let code = current_totp_code(secret)?;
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

    async fn reauth_password(&mut self, password: &str) -> anyhow::Result<()> {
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

    async fn issue_confirmation(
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

fn current_totp_code(base32_secret: &str) -> anyhow::Result<String> {
    let secret_bytes = decode_totp_base32(base32_secret)?;
    let totp = build_totp_from_secret(&secret_bytes)?;
    let now_secs = (Utc::now().timestamp().max(0) as u64).saturating_add(30);
    Ok(totp.generate(now_secs).to_string())
}

fn make_sim_instance(
    aws_account_id: &str,
    region: &str,
    name: &str,
    octet: u8,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("env".to_string(), "c13".to_string());
    LightsailInstanceInfo {
        name: name.to_string(),
        arn: format!("arn:aws:lightsail:{region}:{aws_account_id}:Instance/{name}"),
        created_at: Utc::now() - ChronoDuration::hours(1),
        region: region.to_string(),
        availability_zone: format!("{region}a"),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        state: InstancePowerState::Running,
        ip_address_type: IpAddressType::Dualstack,
        public_ipv4: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet))),
        private_ipv4: Some(IpAddr::V4(Ipv4Addr::new(172, 26, 0, octet))),
        ipv6_addresses: vec![],
        is_static_ip: false,
        monthly_transfer_gb: Some(1024),
        tags,
    }
}

#[test]
fn c13_contract_stub_compiles() {
    let req_id = RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn c13_full_stack_pg17_simaws_and_chromium_e2e() -> anyhow::Result<()> {
    let web_dist = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../web/dist");
    anyhow::ensure!(
        web_dist.join("index.html").is_file(),
        "web/dist/index.html must exist before running C13 E2E (found: {})",
        web_dist.display()
    );

    // 1. Start ephemeral PG17 + create least-privilege roles + run CLI secrets init & migrate
    let mut pg_src = EphemeralPg::start().await?;
    pg_src.create_least_privilege_roles().await?;

    let secrets_tmp = TempDir::new()?;
    let backups_tmp = TempDir::new()?;
    let secrets_dir = secrets_tmp.path().to_path_buf();
    let backup_dir = backups_tmp.path().to_path_buf();
    let sec_init = execute_secrets_init(&secrets_dir.to_string_lossy())?;
    assert!(!sec_init.created_files.is_empty());

    let migrate_cfg = RuntimeConfig {
        database_url: Some(pg_src.admin_url.clone()),
        ..RuntimeConfig::default()
    };
    execute_migrate(&migrate_cfg).await?;

    let pools_cfg = pg_src.pools_config()?;
    let pools = DbPools::connect_and_verify(&pools_cfg).await?;

    // Also run CLI admin bootstrap against cp_app + cp_system
    let cli_bootstrap_cfg = RuntimeConfig {
        database_url: Some(pools_cfg.app.database_url.clone()),
        system_database_url: Some(pools_cfg.system.database_url.clone()),
        secrets_dir: secrets_dir.clone(),
        ..RuntimeConfig::default()
    };
    let bootstrap_issued = execute_admin_bootstrap(&cli_bootstrap_cfg).await?;
    assert!(!bootstrap_issued.bootstrap_token.is_empty());

    // 2. Configure SimAwsSuite with Mode 1 (123456789012) & Mode 2 (222233334444) instances
    let clock = Arc::new(SimClock::new(Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let mode2_role_arn = "arn:aws:iam::222233334444:role/CloudPilotE2E";
    let mode2_ext_id = "c13-ext-id-001";
    sim.configure_role(mode2_role_arn, Some(mode2_ext_id.to_string()), true);

    sim.seed_instance(
        "123456789012",
        make_sim_instance("123456789012", "us-east-1", "alpha-box", 11),
    );
    sim.seed_instance(
        "123456789012",
        make_sim_instance("123456789012", "us-east-1", "shared-web-box", 12),
    );
    sim.seed_instance(
        "123456789012",
        make_sim_instance("123456789012", "us-west-2", "zeta-box", 13),
    );
    sim.seed_instance(
        "222233334444",
        make_sim_instance("222233334444", "us-west-2", "shared-web-box", 21),
    );
    sim.seed_instance(
        "222233334444",
        make_sim_instance("222233334444", "eu-west-1", "beta-box", 22),
    );

    // 3. Boot real live AppRuntime HTTP server serving web/dist
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://localhost:{}", addr.port());

    let cfg = RuntimeConfig {
        listen_addr: addr,
        public_base_url: Some(base_url.clone()),
        cookie_secure: Some(false),
        database_url: Some(pg_src.admin_url.clone()),
        secrets_dir: secrets_dir.clone(),
        backup_dir: backup_dir.clone(),
        static_web_dir: Some(web_dist),
        ..RuntimeConfig::default()
    };

    let probe_provider = Arc::new(StaticProbeClientsProvider {
        sts: Arc::clone(&sim) as _,
        lightsail: Arc::clone(&sim) as _,
        service_quotas: Arc::clone(&sim) as _,
        route53: Arc::clone(&sim) as _,
        billing: Arc::clone(&sim) as _,
        budgets: Arc::clone(&sim) as _,
        policy_inspector: None,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
    });

    let providers = RuntimeProviders {
        sts_factory: Some(Arc::new(FixedStsClientFactory::new(Arc::clone(&sim) as _))),
        probe_provider: Some(probe_provider),
        lightsail_client: Some(Arc::clone(&sim) as _),
        service_quotas_client: Some(Arc::clone(&sim) as _),
        companion_source: None,
        clock: None,
        cipher: None,
        backup_key_ring: None,
        target_restore_database_url: None,
    };

    let shutdown = CancellationToken::new();
    let runtime =
        AppRuntime::connect_with_db_pools(cfg.clone(), &pools, providers, shutdown.clone()).await?;
    let rt_for_server = Arc::clone(&runtime);
    let server_handle =
        tokio::spawn(async move { serve_on_listener(listener, rt_for_server, None).await });

    // Wait for /api/v1/system/health/live
    let probe_http = HttpClient::new();
    for _ in 0..40 {
        if let Ok(r) = probe_http
            .get(format!("{base_url}/api/v1/system/health/live"))
            .send()
            .await
        {
            if r.status() == StatusCode::OK {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 4. Browser Phase 1: Real Chromium -> Bootstrap + Mandatory TOTP + Login + Mode 1 & Mode 2 Accounts + 9-cat perms + Sync
    let mut browser = BrowserRpc::spawn()?;
    let admin_username = "e2eadmin";
    let admin_password = "AdminPass!2026#Secure";
    let phase1 = browser
        .call(json!({
            "cmd": "phase1_bootstrap_and_accounts",
            "baseUrl": base_url,
            "bootstrapToken": bootstrap_issued.bootstrap_token,
            "adminUsername": admin_username,
            "adminEmail": "e2eadmin@cloudpilot.test",
            "adminPassword": admin_password,
            "mode1Alias": "sim-mode1-ak",
            "mode1Ak": "AKIAEXAMPLE00000001",
            "mode1Sk": "SimSecretKey!2026",
            "mode2Alias": "sim-mode2-role",
            "mode2RoleArn": mode2_role_arn,
            "mode2ExternalId": mode2_ext_id,
        }))
        .await?;

    let totp_secret = phase1["totpSecret"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing totpSecret from phase1"))?
        .to_string();
    let mode1_account_id = phase1["mode1AccountId"].as_str().unwrap().to_string();
    let mode2_account_id = phase1["mode2AccountId"].as_str().unwrap().to_string();
    assert!(phase1["permCategoryCount"].as_u64().unwrap_or(0) >= 9);

    // 5. Admin API session -> create User A & invite/accept User B -> Quotas -> Grants -> Mode 2 Sync -> Unassigned sort & claim
    let mut admin_api = ApiSession::new(base_url.clone())?;
    admin_api
        .login_password_and_optional_totp(admin_username, admin_password, Some(&totp_secret))
        .await?;
    admin_api.reauth_password(admin_password).await?;

    let user_a_pw = "UserAPass!2026#Secure";
    let user_b_pw = "UserBPass!2026#Secure";

    // Create User A via POST /api/v1/users
    let (st, user_a_json) = admin_api
        .req(
            Method::POST,
            "/api/v1/users",
            &[],
            Some(json!({
                "username": "user_a",
                "email": "user_a@cloudpilot.test",
                "password": user_a_pw,
                "display_name": "Tenant User A",
                "role": "member",
                "timezone": "UTC",
            })),
        )
        .await?;
    anyhow::ensure!(
        st == StatusCode::CREATED,
        "create user_a failed {st}: {user_a_json}"
    );
    let user_a_id = user_a_json["id"].as_str().unwrap().to_string();

    // Create User B via invitation + accept_invitation
    let (st, inv_json) = admin_api
        .req(
            Method::POST,
            "/api/v1/invitations",
            &[],
            Some(json!({
                "email": "user_b@cloudpilot.test",
                "role": "member",
            })),
        )
        .await?;
    anyhow::ensure!(
        st == StatusCode::CREATED,
        "create invitation failed {st}: {inv_json}"
    );
    let invite_token = inv_json["invite_token"].as_str().unwrap().to_string();

    let mut anon_api = ApiSession::new(base_url.clone())?;
    let (st, user_b_json) = anon_api
        .req(
            Method::POST,
            "/api/v1/invitations/accept",
            &[],
            Some(json!({
                "invite_token": invite_token,
                "username": "user_b",
                "password": user_b_pw,
                "display_name": "Tenant User B",
                "timezone": "UTC",
            })),
        )
        .await?;
    anyhow::ensure!(
        st == StatusCode::CREATED,
        "accept invitation failed {st}: {user_b_json}"
    );
    let user_b_id = user_b_json["id"].as_str().unwrap().to_string();

    // Set quotas with X-Confirmation-Token + verify Idempotency-Key replay & 409 mismatch
    let quota_body = json!({
        "allowed_account_ids": [mode1_account_id],
        "allowed_regions": ["us-east-1", "us-west-2"],
        "max_instances": 5,
        "daily_create_limit": 5,
    });
    let quota_params_digest = canonical_params_digest_str(&quota_body)?;
    let quota_conf = admin_api
        .issue_confirmation(
            "update_user_quotas",
            vec![json!({
                "resource_type": "user",
                "resource_id": user_a_id,
                "generation": 1,
            })],
            quota_params_digest,
        )
        .await?;
    let quota_path_a = format!("/api/v1/users/{user_a_id}/quotas");
    let (st_q1, _hdrs_q1, q1_body) = admin_api
        .req_raw(
            Method::PUT,
            &quota_path_a,
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), quota_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "c13-quota-idem-a"),
            ],
            Some(quota_body.clone()),
        )
        .await?;
    anyhow::ensure!(
        st_q1 == StatusCode::OK,
        "put quota A failed {st_q1}: {q1_body}"
    );

    // Idempotency replay with exact same body
    let (st_q_rep, hdrs_q_rep, _q_rep_body) = admin_api
        .req_raw(
            Method::PUT,
            &quota_path_a,
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), "unused_on_replay"),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "c13-quota-idem-a"),
            ],
            Some(quota_body.clone()),
        )
        .await?;
    anyhow::ensure!(st_q_rep == StatusCode::OK, "quota replay status {st_q_rep}");
    assert_eq!(
        hdrs_q_rep
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // Idempotency 409 Conflict with different payload under same key
    let (st_q_conf, _) = admin_api
        .req(
            Method::PUT,
            &quota_path_a,
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), "unused_on_conflict"),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "c13-quota-idem-a"),
            ],
            Some(json!({
                "allowed_account_ids": [mode1_account_id],
                "allowed_regions": ["us-east-1"],
                "max_instances": 99,
            })),
        )
        .await?;
    assert_eq!(st_q_conf, StatusCode::CONFLICT);

    // Set quota for User B
    let quota_body_b = json!({
        "allowed_account_ids": [mode2_account_id],
        "allowed_regions": ["us-west-2", "eu-west-1"],
        "max_instances": 5,
    });
    let quota_conf_b = admin_api
        .issue_confirmation(
            "update_user_quotas",
            vec![json!({
                "resource_type": "user",
                "resource_id": user_b_id,
                "generation": 1,
            })],
            canonical_params_digest_str(&quota_body_b)?,
        )
        .await?;
    let (st_qb, qb_body) = admin_api
        .req(
            Method::PUT,
            &format!("/api/v1/users/{user_b_id}/quotas"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), quota_conf_b.as_str())],
            Some(quota_body_b),
        )
        .await?;
    anyhow::ensure!(
        st_qb == StatusCode::OK,
        "put quota B failed {st_qb}: {qb_body}"
    );

    // Grant Mode 1 -> User A and Mode 2 -> User B
    for (acc_id, uid, reg) in [
        (&mode1_account_id, &user_a_id, "us-east-1"),
        (&mode2_account_id, &user_b_id, "us-west-2"),
    ] {
        let grant_target = format!("{acc_id}/{uid}");
        let grant_digest_params = json!({
            "allowed_regions": [reg],
            "can_create": true,
            "allowed_actions": cp_domain::authz::default_actions_for_can_create(true),
            "allowed_bundles": Value::Null,
            "allowed_blueprints": Value::Null,
            "expires_at": Value::Null,
        });
        let grant_params_dig = canonical_request_digest(
            "put_account_grant",
            Some(&grant_target),
            &grant_digest_params,
        )?;
        let grant_conf = admin_api
            .issue_confirmation(
                "put_account_grant",
                vec![
                    json!({ "resource_type": "account", "resource_id": acc_id, "generation": 1 }),
                    json!({ "resource_type": "user", "resource_id": uid, "generation": 1 }),
                ],
                grant_params_dig,
            )
            .await?;
        let (st_g, g_body) = admin_api
            .req(
                Method::PUT,
                &format!("/api/v1/accounts/{acc_id}/grants/{uid}"),
                &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), grant_conf.as_str())],
                Some(json!({
                    "allowed_regions": [reg],
                    "can_create": true,
                })),
            )
            .await?;
        anyhow::ensure!(st_g == StatusCode::OK, "put grant failed {st_g}: {g_body}");
    }

    // Trigger sync on Mode 2 account so its multi-region unassigned resources are discovered
    let (st_s2, s2_body) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/accounts/{mode2_account_id}/sync"),
            &[],
            Some(json!({ "full_reconcile": true })),
        )
        .await?;
    anyhow::ensure!(
        st_s2 == StatusCode::ACCEPTED || st_s2 == StatusCode::OK,
        "mode2 sync failed {st_s2}: {s2_body}"
    );

    // Poll until unassigned-resources contains both Mode 1 and Mode 2 shared-web-box
    let mut unassigned_items: Vec<Value> = Vec::new();
    for _ in 0..40 {
        let (st_u, u_body) = admin_api
            .req(
                Method::GET,
                "/api/v1/unassigned-resources?sort_by=cloud_name&sort_dir=asc&limit=50",
                &[],
                None,
            )
            .await?;
        anyhow::ensure!(
            st_u == StatusCode::OK,
            "list unassigned failed {st_u}: {u_body}"
        );
        let items = u_body["items"].as_array().cloned().unwrap_or_default();
        let has_m1 = items
            .iter()
            .any(|it| it["account_id"] == mode1_account_id && it["cloud_name"] == "shared-web-box");
        let has_m2 = items
            .iter()
            .any(|it| it["account_id"] == mode2_account_id && it["cloud_name"] == "shared-web-box");
        if has_m1 && has_m2 {
            unassigned_items = items;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    anyhow::ensure!(
        !unassigned_items.is_empty(),
        "unassigned resources never populated for both accounts"
    );

    // Verify C05 sort_by=region&sort_dir=asc and sort_by=cloud_name&sort_dir=desc
    let (st_r, r_asc) = admin_api
        .req(
            Method::GET,
            "/api/v1/unassigned-resources?sort_by=region&sort_dir=asc&limit=50",
            &[],
            None,
        )
        .await?;
    assert_eq!(st_r, StatusCode::OK);
    let regions_asc: Vec<String> = r_asc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["region"].as_str().unwrap().to_string())
        .collect();
    let mut regions_sorted = regions_asc.clone();
    regions_sorted.sort();
    assert_eq!(regions_asc, regions_sorted);

    let (st_cn, cn_desc) = admin_api
        .req(
            Method::GET,
            "/api/v1/unassigned-resources?sort_by=cloud_name&sort_dir=desc&limit=50",
            &[],
            None,
        )
        .await?;
    assert_eq!(st_cn, StatusCode::OK);
    let names_desc: Vec<String> = cn_desc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["cloud_name"].as_str().unwrap().to_string())
        .collect();
    let mut names_sorted = names_desc.clone();
    names_sorted.sort();
    names_sorted.reverse();
    assert_eq!(names_desc, names_sorted);

    // Claim Mode 1 "shared-web-box" to User A, and Mode 2 "shared-web-box" to User B
    let u_a_res_id = unassigned_items
        .iter()
        .find(|it| it["account_id"] == mode1_account_id && it["cloud_name"] == "shared-web-box")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let u_b_res_id = unassigned_items
        .iter()
        .find(|it| it["account_id"] == mode2_account_id && it["cloud_name"] == "shared-web-box")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_ca, ca_body) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/unassigned-resources/{u_a_res_id}/claim"),
            &[],
            Some(json!({
                "owner_user_id": user_a_id,
                "alias": "shared-web-box",
                "protection_locked": false,
            })),
        )
        .await?;
    anyhow::ensure!(st_ca == StatusCode::OK, "claim A failed {st_ca}: {ca_body}");
    let inst_a_id = ca_body["id"].as_str().unwrap().to_string();

    let (st_cb, cb_body) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/unassigned-resources/{u_b_res_id}/claim"),
            &[],
            Some(json!({
                "owner_user_id": user_b_id,
                "alias": "shared-web-box",
                "protection_locked": false,
            })),
        )
        .await?;
    anyhow::ensure!(st_cb == StatusCode::OK, "claim B failed {st_cb}: {cb_body}");
    let inst_b_id = cb_body["id"].as_str().unwrap().to_string();

    // 6. Verify User A & User B same-name global search & strict tenant isolation
    let mut user_a_api = ApiSession::new(base_url.clone())?;
    user_a_api
        .login_password_and_optional_totp("user_a", user_a_pw, None)
        .await?;
    let mut user_b_api = ApiSession::new(base_url.clone())?;
    user_b_api
        .login_password_and_optional_totp("user_b", user_b_pw, None)
        .await?;

    let (st_sa, sa_body) = user_a_api
        .req(Method::GET, "/api/v1/search?q=shared-web-box", &[], None)
        .await?;
    assert_eq!(st_sa, StatusCode::OK);
    let sa_ids: Vec<String> = sa_body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        sa_ids.contains(&inst_a_id),
        "User A missing own instance in {sa_body}"
    );
    assert!(
        !sa_ids.contains(&inst_b_id),
        "User A leaked User B instance in {sa_body}"
    );

    let (st_sb, sb_body) = user_b_api
        .req(Method::GET, "/api/v1/search?q=shared-web-box", &[], None)
        .await?;
    assert_eq!(st_sb, StatusCode::OK);
    let sb_ids: Vec<String> = sb_body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        sb_ids.contains(&inst_b_id),
        "User B missing own instance in {sb_body}"
    );
    assert!(
        !sb_ids.contains(&inst_a_id),
        "User B leaked User A instance in {sb_body}"
    );

    let (st_un_a, _) = user_a_api
        .req(Method::GET, "/api/v1/unassigned-resources", &[], None)
        .await?;
    assert_eq!(st_un_a, StatusCode::FORBIDDEN);

    let (st_logs_a, logs_a_body) = user_a_api
        .req(Method::GET, "/api/v1/logs/audit?limit=50", &[], None)
        .await?;
    assert_eq!(st_logs_a, StatusCode::OK);
    let logs_a_str = logs_a_body.to_string();
    assert!(
        !logs_a_str.contains(&user_b_id),
        "User A audit logs leaked User B: {logs_a_str}"
    );

    // Create API token for User A + insert a queued job for User A
    let (st_tok, tok_body) = user_a_api
        .req(
            Method::POST,
            "/api/v1/api-tokens",
            &[],
            Some(json!({
                "name": "c13-user-a-tok",
                "scopes": ["instances:read", "search:read"],
                "expires_at": (Utc::now() + ChronoDuration::days(7)).to_rfc3339(),
            })),
        )
        .await?;
    anyhow::ensure!(
        st_tok == StatusCode::CREATED,
        "create api token failed {st_tok}: {tok_body}"
    );
    let user_a_bearer = tok_body["plaintext_secret"].as_str().unwrap().to_string();
    let mut user_a_tok_api = ApiSession::with_bearer(base_url.clone(), user_a_bearer)?;
    let (st_me_tok, _) = user_a_tok_api
        .req(Method::GET, "/api/v1/auth/me", &[], None)
        .await?;
    assert_eq!(st_me_tok, StatusCode::OK);

    let pending_job_id = Uuid::new_v4();
    let user_a_uuid = Uuid::parse_str(&user_a_id)?;
    let mode1_uuid = Uuid::parse_str(&mode1_account_id)?;
    let inst_a_uuid = Uuid::parse_str(&inst_a_id)?;
    let admin_db_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&pg_src.admin_url)
        .await?;
    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, actor_user_id, cloud_account_id, instance_id,
            action_type, trigger_source, dedupe_key, status, priority_lane, priority,
            next_run_at, max_attempts, input_ref, request_id
         ) VALUES (
            $1, $2, $2, $3, $4,
            'stop', 'schedule', $5, 'queued', 2, 100,
            now() + interval '1 hour', 3, '{}'::jsonb, $6
         )",
    )
    .bind(pending_job_id)
    .bind(user_a_uuid)
    .bind(mode1_uuid)
    .bind(inst_a_uuid)
    .bind(format!("c13-pending-job-{pending_job_id}"))
    .bind(format!("req_{pending_job_id}"))
    .execute(&admin_db_pool)
    .await?;

    // 7. Browser Phase 2: Chromium logs in as User A, tests UI global search isolation, holds live SSE /api/v1/events/stream
    browser
        .call(json!({
            "cmd": "phase2_user_a_login_and_watch_sse",
            "baseUrl": base_url,
            "username": "user_a",
            "password": user_a_pw,
            "searchQuery": "shared-web-box",
            "expectedInstanceId": inst_a_id,
            "forbiddenInstanceId": inst_b_id,
        }))
        .await?;

    // Admin disables User A -> revokes sessions + API tokens + cancels pending jobs + emits SSE session.revoked
    admin_api.reauth_password(admin_password).await?;
    let disable_conf = admin_api
        .issue_confirmation(
            "user.disable",
            vec![json!({
                "resource_type": "user",
                "resource_id": user_a_id,
                "generation": 1,
            })],
            canonical_params_digest_str(&json!({}))?,
        )
        .await?;
    let (st_dis, dis_body) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/users/{user_a_id}/disable"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), disable_conf.as_str())],
            None,
        )
        .await?;
    anyhow::ensure!(
        st_dis == StatusCode::OK,
        "disable user A failed {st_dis}: {dis_body}"
    );

    // Browser Phase 3: Verify Chromium immediately receives SSE `session.revoked` and redirects to `/login?reason=revoked`
    let phase3 = browser
        .call(json!({ "cmd": "phase3_assert_revoked_redirect" }))
        .await?;
    assert!(phase3["url"]
        .as_str()
        .unwrap()
        .contains("/login?reason=revoked"));
    browser.quit().await;

    // Verify User A's session & API token are immediately blocked (401) and pending job is cancelled
    let (st_after_sess, _) = user_a_api
        .req(Method::GET, "/api/v1/auth/me", &[], None)
        .await?;
    assert_eq!(st_after_sess, StatusCode::UNAUTHORIZED);

    let (st_after_tok, _) = user_a_tok_api
        .req(Method::GET, "/api/v1/auth/me", &[], None)
        .await?;
    assert_eq!(st_after_tok, StatusCode::UNAUTHORIZED);

    let job_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(pending_job_id)
        .fetch_one(&admin_db_pool)
        .await?;
    admin_db_pool.close().await;
    assert_eq!(job_status, "cancelled");

    // 8. CLI Backup & Isolated Restore onto fresh PG17 target
    let mut pg_dst = EphemeralPg::start().await?;
    let backup_cfg = RuntimeConfig {
        database_url: Some(pg_src.admin_url.clone()),
        system_database_url: Some(pools_cfg.system.database_url.clone()),
        secrets_dir: secrets_dir.clone(),
        backup_dir: backup_dir.clone(),
        ..RuntimeConfig::default()
    };
    let backup_summary = execute_backup(&backup_cfg, None).await?;
    assert!(backup_summary.archive_path.is_file());

    let restore_cfg = RuntimeConfig {
        database_url: Some(pg_dst.admin_url.clone()),
        system_database_url: None,
        secrets_dir: secrets_dir.clone(),
        backup_dir: backup_dir.clone(),
        ..RuntimeConfig::default()
    };
    let restore_outcome = execute_restore(
        &restore_cfg,
        &backup_summary.archive_path.to_string_lossy(),
        false,
    )
    .await?;
    assert!(restore_outcome.lockdown.mutations_paused);

    // 9. Graceful shutdown + cleanup
    runtime.begin_shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), server_handle).await;
    pools.app.close().await;
    pools.scanner.close().await;
    pools.system.close().await;
    pools.migrator.close().await;
    pg_dst.cleanup();
    pg_src.cleanup();
    Ok(())
}

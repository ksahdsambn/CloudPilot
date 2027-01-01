use chrono::{DateTime, Utc};
use cloudpilot::cli::{execute_admin_bootstrap, execute_migrate, execute_secrets_init};
use cloudpilot::runtime::{
    serve_on_listener, AppRuntime, CancellationToken, RuntimeConfig, RuntimeExtendedProviders,
    RuntimeProviders,
};
use cp_core::{Clock, InstancePowerState, IpAddressType, LightsailInstanceInfo};
use cp_db::db::{DbPools, DbPoolsConfig};
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32};
use cp_http::common::{SESSION_COOKIE_NAME, X_CSRF_TOKEN_HEADER};
use cp_http::routes::c04::StaticProbeClientsProvider;
use cp_http::routes::d22::StaticCostClientsResolver;
use cp_jobs::jobs::JobWorker;
use cp_providers::aws::credentials::FixedStsClientFactory;
use cp_providers::cost::CostClientBundle;
use cp_sim::reqwest::{header, Client as HttpClient, Method, Response, StatusCode};
use cp_sim::{
    MockAlidnsServer, MockBarkServer, MockCloudflareServer, MockDiscordServer,
    MockDnsWebhookServer, MockDnspodServer, MockNotificationWebhookServer, MockSmtpServer,
    MockTelegramServer, SimAwsSuite, SimClock,
};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_d36_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_d36_migrator_pw";
pub const TEST_APP_PW: &str = "cp_d36_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_d36_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_d36_system_pw";

pub struct EphemeralPg {
    pub container_name: Option<String>,
    pub admin_url: String,
    pub host_port: String,
    pub db_name: String,
}

impl EphemeralPg {
    pub async fn start() -> anyhow::Result<Self> {
        let container_name = format!("cp-d36-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=D36",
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

    fn role_url(&self, role: &str, pw: &str) -> String {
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

    pub fn with_bearer(base_url: String, token: String) -> anyhow::Result<Self> {
        let mut s = Self::new(base_url)?;
        s.bearer = Some(token);
        Ok(s)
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

    pub async fn open_sse(
        &self,
        path: &str,
        last_event_id: Option<&str>,
    ) -> anyhow::Result<Response> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.client.get(&url);
        if let Some(ref c) = self.cookie {
            req = req.header(header::COOKIE, c.as_str());
        }
        if let Some(ref b) = self.bearer {
            req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
        }
        if let Some(id) = last_event_id {
            req = req.header("Last-Event-ID", id);
        }
        Ok(req.send().await?)
    }
}

pub fn totp_code_at(base32_secret: &str, at: DateTime<Utc>) -> anyhow::Result<String> {
    let secret_bytes = decode_totp_base32(base32_secret)?;
    let totp = build_totp_from_secret(&secret_bytes)?;
    let secs = at.timestamp().max(0) as u64;
    Ok(totp.generate(secs).to_string())
}

#[derive(Clone, Debug)]
pub struct ParsedSseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: Value,
}

pub struct SseReader {
    resp: Response,
    buf: String,
}

impl SseReader {
    pub fn new(resp: Response) -> Self {
        Self {
            resp,
            buf: String::new(),
        }
    }

    pub async fn next_frame(
        &mut self,
        timeout_dur: Duration,
    ) -> anyhow::Result<Option<ParsedSseFrame>> {
        let deadline = tokio::time::Instant::now() + timeout_dur;
        loop {
            if let Some(pos) = self.buf.find("\n\n") {
                let raw = self.buf[..pos].to_string();
                self.buf.drain(..pos + 2);
                if let Some(frame) = parse_sse_block(&raw) {
                    return Ok(Some(frame));
                }
                continue;
            }
            if let Some(pos) = self.buf.find("\r\n\r\n") {
                let raw = self.buf[..pos].to_string();
                self.buf.drain(..pos + 4);
                if let Some(frame) = parse_sse_block(&raw) {
                    return Ok(Some(frame));
                }
                continue;
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                anyhow::bail!("timed out waiting for SSE frame; buffered={:?}", self.buf);
            }
            let chunk_opt = tokio::time::timeout(deadline - now, self.resp.chunk()).await??;
            match chunk_opt {
                Some(bytes) => {
                    self.buf.push_str(&String::from_utf8_lossy(&bytes));
                }
                None => {
                    if !self.buf.trim().is_empty() {
                        let raw = std::mem::take(&mut self.buf);
                        if let Some(frame) = parse_sse_block(&raw) {
                            return Ok(Some(frame));
                        }
                    }
                    return Ok(None);
                }
            }
        }
    }
}

fn parse_sse_block(raw: &str) -> Option<ParsedSseFrame> {
    let mut id = None;
    let mut event = None;
    let mut data_lines = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(v) = line.strip_prefix("id:") {
            id = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("event:") {
            event = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("data:") {
            data_lines.push(v.trim_start());
        }
    }
    if data_lines.is_empty() && event.is_none() {
        return None;
    }
    let joined = data_lines.join("\n");
    let data = if joined.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&joined).unwrap_or_else(|_| json!({ "raw": joined }))
    };
    Some(ParsedSseFrame { id, event, data })
}

pub fn make_sim_instance(
    _aws_account_id: &str,
    region: &str,
    name: &str,
    octet: u8,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("env".to_string(), "d36".to_string());
    LightsailInstanceInfo {
        name: name.to_string(),
        arn: format!("arn:aws:lightsail:{region}:123456789012:Instance/{name}"),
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

pub struct D36Env {
    pub pg_src: EphemeralPg,
    pub pg_restore_dst: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub sim_clock: Arc<SimClock>,
    pub sim_aws: Arc<SimAwsSuite>,
    pub cf_mock: MockCloudflareServer,
    pub alidns_mock: MockAlidnsServer,
    pub dnspod_mock: MockDnspodServer,
    pub dns_webhook_mock: MockDnsWebhookServer,
    pub tg_mock: MockTelegramServer,
    pub bark_mock: MockBarkServer,
    pub smtp_mock: MockSmtpServer,
    pub discord_mock: MockDiscordServer,
    pub notif_webhook_mock: MockNotificationWebhookServer,
    pub runtime: Arc<AppRuntime>,
    pub shutdown: CancellationToken,
    pub base_url: String,
    pub bootstrap_token: String,
    pub mode2_role_arn: String,
    pub mode2_ext_id: String,
    pub server_handle: JoinHandle<anyhow::Result<cloudpilot::runtime::ShutdownReport>>,
    pub _secrets_tmp: TempDir,
    pub _backups_tmp: TempDir,
}

impl D36Env {
    pub async fn start(initial_time: DateTime<Utc>) -> anyhow::Result<Self> {
        let pg_src = EphemeralPg::start().await?;
        pg_src.create_least_privilege_roles().await?;
        let pg_restore_dst = EphemeralPg::start().await?;

        let secrets_tmp = TempDir::new()?;
        let backups_tmp = TempDir::new()?;
        let secrets_dir = secrets_tmp.path().to_path_buf();
        let backup_dir = backups_tmp.path().to_path_buf();
        let sec_init = execute_secrets_init(&secrets_dir.to_string_lossy())?;
        anyhow::ensure!(!sec_init.created_files.is_empty());

        let migrate_cfg = RuntimeConfig {
            database_url: Some(pg_src.admin_url.clone()),
            ..RuntimeConfig::default()
        };
        execute_migrate(&migrate_cfg).await?;

        let pools_cfg = pg_src.pools_config()?;
        let pools = DbPools::connect_and_verify(&pools_cfg).await?;
        let admin_pool = pg_src.connect_admin().await?;

        let cli_bootstrap_cfg = RuntimeConfig {
            database_url: Some(pools_cfg.app.database_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            secrets_dir: secrets_dir.clone(),
            ..RuntimeConfig::default()
        };
        let bootstrap_issued = execute_admin_bootstrap(&cli_bootstrap_cfg).await?;

        let sim_clock = Arc::new(SimClock::new(initial_time));
        let sim_aws = Arc::new(SimAwsSuite::with_clock((*sim_clock).clone()));
        let mode2_role_arn = "arn:aws:iam::222233334444:role/CloudPilotD36".to_string();
        let mode2_ext_id = "d36-ext-id-001".to_string();
        sim_aws.configure_role(&mode2_role_arn, Some(mode2_ext_id.clone()), true);
        sim_aws.configure_role(
            "arn:aws:iam::333344445555:role/CloudPilotD36Tmp",
            Some("d36-tmp-ext".to_string()),
            true,
        );

        sim_aws.seed_instance(
            "123456789012",
            make_sim_instance("123456789012", "us-east-1", "d36-unassigned-m1", 11),
        );
        sim_aws.seed_instance(
            "222233334444",
            make_sim_instance("222233334444", "us-west-2", "d36-unassigned-m2", 21),
        );

        let cf_mock = MockCloudflareServer::start().await;
        cf_mock.set_expected_token(Some("cf-d36-secret-token-123456".to_string()));
        let alidns_mock = MockAlidnsServer::start().await;
        let dnspod_mock = MockDnspodServer::start().await;
        let dns_webhook_mock =
            MockDnsWebhookServer::start(Some("d36-dns-wh-hmac-secret-999".to_string())).await;

        let tg_mock = MockTelegramServer::start().await;
        tg_mock.set_expected_token(Some("123456:d36_tg_secret_token_abc".to_string()));
        let bark_mock = MockBarkServer::start().await;
        let smtp_mock = MockSmtpServer::start().await;
        let discord_mock = MockDiscordServer::start().await;
        let notif_webhook_mock =
            MockNotificationWebhookServer::start(Some("whsec_d36_notif_secret_123".to_string()))
                .await;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let base_url = format!("http://localhost:{}", addr.port());

        let cfg = RuntimeConfig {
            listen_addr: addr,
            public_base_url: Some(base_url.clone()),
            cookie_secure: Some(false),
            database_url: Some(pg_src.admin_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            scanner_database_url: Some(pools_cfg.scanner.database_url.clone()),
            secrets_dir: secrets_dir.clone(),
            backup_dir: backup_dir.clone(),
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
                target_restore_database_url: Some(pg_restore_dst.admin_url.clone()),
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
            pg_src,
            pg_restore_dst,
            admin_pool,
            pools,
            sim_clock,
            sim_aws,
            cf_mock,
            alidns_mock,
            dnspod_mock,
            dns_webhook_mock,
            tg_mock,
            bark_mock,
            smtp_mock,
            discord_mock,
            notif_webhook_mock,
            runtime,
            shutdown,
            base_url,
            bootstrap_token: bootstrap_issued.bootstrap_token,
            mode2_role_arn,
            mode2_ext_id,
            server_handle,
            _secrets_tmp: secrets_tmp,
            _backups_tmp: backups_tmp,
        })
    }

    /// Deterministically drain queued and in-flight background jobs with zero sleep loops.
    pub async fn drain_jobs(&self) -> anyhow::Result<usize> {
        let svc = self
            .runtime
            .services
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("RuntimeServices missing"))?;
        let worker = JobWorker::new(
            "d36-deterministic-worker",
            svc.job_queue.clone(),
            Arc::clone(&svc.job_executor),
        );
        let mut count = 0usize;
        let mut yields = 0usize;
        loop {
            // PgJobQueue::claim_next compares `next_run_at <= now()` (PG wall clock), whereas
            // PgCommandBus schedules immediate jobs at `SimClock::now_utc()`. Normalize jobs due
            // under SimClock so fast-forwarded tests drain immediately without sleeping.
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
        self.pg_src.cleanup_sync();
        self.pg_restore_dst.cleanup_sync();
        Ok(())
    }
}

use chrono::{DateTime, Utc};
use cloudpilot::cli::{execute_admin_bootstrap, execute_migrate, execute_secrets_init};
use cloudpilot::runtime::{
    serve_on_listener, AppRuntime, CancellationToken, RuntimeConfig, RuntimeExtendedProviders,
    RuntimeProviders,
};
use cp_core::{
    Clock, CloudCallContext, CoreResult, CreateLightsailInstanceSpec, InstancePowerState,
    IpAddressType, LightsailAccessDetails, LightsailBlueprintInfo, LightsailBundleInfo,
    LightsailClient, LightsailInstanceInfo, LightsailMetricDatapoint, LightsailOperationInfo,
    LightsailPortInfo, LightsailRegionInfo,
};
use cp_db::db::{DbPools, DbPoolsConfig};
use cp_domain::authz::default_actions_for_can_create;
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32};
use cp_http::common::{
    async_trait, canonical_params_digest_str, canonical_request_digest, IDEMPOTENCY_KEY_HEADER,
    SESSION_COOKIE_NAME, X_CONFIRMATION_TOKEN_HEADER, X_CSRF_TOKEN_HEADER,
};
use cp_http::routes::c04::StaticProbeClientsProvider;
use cp_http::routes::d22::StaticCostClientsResolver;
use cp_jobs::jobs::JobWorker;
use cp_providers::aws::credentials::{FixedStsClientFactory, Zeroizing};
use cp_providers::cost::CostClientBundle;
use cp_sim::reqwest::{header, Client as HttpClient, Method, Response, StatusCode};
use cp_sim::{MockCloudflareServer, MockTelegramServer, SimAwsSuite, SimClock};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command as TokioCommand};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use uuid::Uuid;

pub const TEST_ADMIN_PW: &str = "cp_e07_admin_pw";
pub const TEST_MIGRATOR_PW: &str = "cp_e07_migrator_pw";
pub const TEST_APP_PW: &str = "cp_e07_app_pw";
pub const TEST_SCANNER_PW: &str = "cp_e07_scanner_pw";
pub const TEST_SYSTEM_PW: &str = "cp_e07_system_pw";

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests dir has repo root parent")
        .to_path_buf()
}

pub fn web_dist_dir() -> anyhow::Result<PathBuf> {
    let dist = repo_root().join("web/dist");
    anyhow::ensure!(
        dist.join("index.html").is_file(),
        "web/dist/index.html missing at {} (run `pnpm --dir web run build`)",
        dist.display()
    );
    Ok(dist)
}

pub struct EphemeralPg {
    pub container_name: Option<String>,
    pub admin_url: String,
    pub host_port: String,
    pub db_name: String,
}

impl EphemeralPg {
    pub async fn start() -> anyhow::Result<Self> {
        let container_name = format!("cp-e07-pg17-{}", Uuid::new_v4().simple());
        let db_name = "cloudpilot_test".to_string();

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--label",
                "com.cloudpilot.test=E07",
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

    #[allow(dead_code)]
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

pub struct BrowserRpc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    user_data_dir: Option<String>,
    chromium_pid: Option<u64>,
}

impl Drop for BrowserRpc {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        if let Some(pid) = self.chromium_pid {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .output();
        }
        if let Some(ref dir) = self.user_data_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl BrowserRpc {
    pub async fn spawn_desktop() -> anyhow::Result<Self> {
        Self::spawn_with_viewport(1440, 900, false).await
    }

    pub async fn spawn_with_viewport(
        width: u32,
        height: u32,
        mobile: bool,
    ) -> anyhow::Result<Self> {
        let script =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("acceptance/E07/e07_browser.mjs");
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
        let mut rpc = Self {
            child,
            stdin,
            stdout,
            user_data_dir: None,
            chromium_pid: None,
        };
        let launched = rpc
            .call(json!({
                "cmd": "launch",
                "width": width,
                "height": height,
                "mobile": mobile,
            }))
            .await?;
        rpc.user_data_dir = launched["userDataDir"].as_str().map(ToString::to_string);
        rpc.chromium_pid = launched["chromiumPid"].as_u64();
        Ok(rpc)
    }

    pub async fn call(&mut self, req: Value) -> anyhow::Result<Value> {
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.flush().await?;

        let mut resp_line = String::new();
        let read_fut = self.stdout.read_line(&mut resp_line);
        let bytes = tokio::time::timeout(Duration::from_secs(60), read_fut)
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

    pub async fn set_viewport(
        &mut self,
        width: u32,
        height: u32,
        mobile: bool,
    ) -> anyhow::Result<()> {
        self.call(json!({
            "cmd": "set_viewport",
            "width": width,
            "height": height,
            "mobile": mobile,
        }))
        .await?;
        Ok(())
    }

    pub async fn navigate(&mut self, url: &str) -> anyhow::Result<()> {
        self.call(json!({ "cmd": "navigate", "url": url })).await?;
        Ok(())
    }

    pub async fn reload(&mut self) -> anyhow::Result<()> {
        self.call(json!({ "cmd": "reload" })).await?;
        Ok(())
    }

    pub async fn login(
        &mut self,
        base_url: &str,
        username: &str,
        password: &str,
        totp_secret: Option<&str>,
    ) -> anyhow::Result<()> {
        self.call(json!({
            "cmd": "login",
            "baseUrl": base_url,
            "username": username,
            "password": password,
            "totpSecret": totp_secret,
        }))
        .await?;
        Ok(())
    }

    pub async fn wait_for(
        &mut self,
        expr: &str,
        timeout_ms: u64,
        label: &str,
    ) -> anyhow::Result<()> {
        self.call(json!({
            "cmd": "wait_for",
            "expr": expr,
            "timeoutMs": timeout_ms,
            "label": label,
        }))
        .await?;
        Ok(())
    }

    pub async fn wait_for_selector(&mut self, selector: &str) -> anyhow::Result<()> {
        self.call(json!({
            "cmd": "wait_for_selector",
            "selector": selector,
            "timeoutMs": 30000,
        }))
        .await?;
        Ok(())
    }

    pub async fn fill(&mut self, selector: &str, value: &str) -> anyhow::Result<()> {
        self.call(json!({
            "cmd": "fill",
            "selector": selector,
            "value": value,
        }))
        .await?;
        Ok(())
    }

    pub async fn click(&mut self, selector: &str) -> anyhow::Result<()> {
        self.call(json!({
            "cmd": "click",
            "selector": selector,
        }))
        .await?;
        Ok(())
    }

    pub async fn eval(&mut self, expr: &str) -> anyhow::Result<Value> {
        let res = self.call(json!({ "cmd": "eval", "expr": expr })).await?;
        Ok(res["value"].clone())
    }

    pub async fn dispatch_key(&mut self, key: &str, shift: bool) -> anyhow::Result<()> {
        self.call(json!({
            "cmd": "dispatch_key",
            "key": key,
            "opts": { "shiftKey": shift },
        }))
        .await?;
        Ok(())
    }

    pub async fn set_fault(
        &mut self,
        url_includes: &str,
        method: Option<&str>,
        status: u16,
        body: Value,
        remaining: i64,
    ) -> anyhow::Result<()> {
        self.call(json!({
            "cmd": "set_fault",
            "fault": {
                "urlIncludes": url_includes,
                "method": method,
                "status": status,
                "body": body,
                "remaining": remaining,
            }
        }))
        .await?;
        Ok(())
    }

    pub async fn clear_fault(&mut self) -> anyhow::Result<()> {
        self.call(json!({ "cmd": "set_fault", "fault": Value::Null }))
            .await?;
        Ok(())
    }

    pub async fn assert_clean_diagnostics(&mut self, allow_5xx: bool) -> anyhow::Result<()> {
        let diag = self.call(json!({ "cmd": "drain_diagnostics" })).await?;
        let page_errs = diag["pageErrors"].as_array().cloned().unwrap_or_default();
        anyhow::ensure!(page_errs.is_empty(), "uncaught page errors: {page_errs:?}");
        if !allow_5xx {
            let http5xx = diag["http5xx"].as_array().cloned().unwrap_or_default();
            anyhow::ensure!(
                http5xx.is_empty(),
                "unexpected HTTP 5xx in browser: {http5xx:?}"
            );
        }
        Ok(())
    }

    pub async fn quit(mut self) {
        let _ = self.call(json!({ "cmd": "quit" })).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
        let _ = self.child.kill().await;
        self.chromium_pid = None;
        self.user_data_dir = None;
    }
}

pub fn make_sim_instance(
    aws_account_id: &str,
    region: &str,
    name: &str,
    octet: u8,
) -> LightsailInstanceInfo {
    let mut tags = BTreeMap::new();
    tags.insert("env".to_string(), "e07".to_string());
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

#[derive(Default)]
pub struct SimLightsailGate {
    next_stop: std::sync::Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
}

impl SimLightsailGate {
    pub fn pause_next_stop(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *self.next_stop.lock().unwrap() = Some((entered_tx, release_rx));
        (entered_rx, release_tx)
    }
}

struct GatedLightsailClient {
    inner: Arc<SimAwsSuite>,
    gate: Arc<SimLightsailGate>,
}

#[async_trait]
impl LightsailClient for GatedLightsailClient {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>> {
        self.inner.get_regions(ctx).await
    }

    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>> {
        self.inner.get_bundles(ctx).await
    }

    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        self.inner.get_blueprints(ctx).await
    }

    async fn get_instances(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        self.inner.get_instances(ctx).await
    }

    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        self.inner.get_instance(ctx, name).await
    }

    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<InstancePowerState> {
        self.inner.get_instance_state(ctx, name).await
    }

    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>> {
        self.inner.get_instance_port_states(ctx, name).await
    }

    async fn get_instance_metric_data(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        metric_name: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        period_seconds: i32,
    ) -> CoreResult<Vec<LightsailMetricDatapoint>> {
        self.inner
            .get_instance_metric_data(
                ctx,
                instance_name,
                metric_name,
                start_time,
                end_time,
                period_seconds,
            )
            .await
    }

    async fn get_operations_for_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .get_operations_for_resource(ctx, resource_name)
            .await
    }

    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo> {
        self.inner.get_operation(ctx, operation_id).await
    }

    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails> {
        self.inner
            .get_instance_access_details(ctx, instance_name, protocol)
            .await
    }

    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.create_instances(ctx, spec).await
    }

    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .delete_instance(ctx, instance_name, force_delete_add_ons)
            .await
    }

    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.start_instance(ctx, instance_name).await
    }

    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let next = { self.gate.next_stop.lock().unwrap().take() };
        if let Some((entered_tx, release_rx)) = next {
            let _ = entered_tx.send(());
            let _ = release_rx.await;
        }
        self.inner.stop_instance(ctx, instance_name).await
    }

    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.reboot_instance(ctx, instance_name).await
    }

    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .set_ip_address_type(ctx, resource_name, ip_address_type)
            .await
    }

    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .put_instance_public_ports(ctx, instance_name, ports)
            .await
    }

    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.allocate_static_ip(ctx, static_ip_name).await
    }

    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .attach_static_ip(ctx, static_ip_name, instance_name)
            .await
    }

    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.detach_static_ip(ctx, static_ip_name).await
    }

    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.release_static_ip(ctx, static_ip_name).await
    }

    async fn create_key_pair(
        &self,
        ctx: &CloudCallContext,
        key_pair_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<(String, Option<Zeroizing<String>>)> {
        self.inner.create_key_pair(ctx, key_pair_name, tags).await
    }

    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()> {
        self.inner.delete_key_pair(ctx, key_pair_name).await
    }

    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .create_instance_snapshot(ctx, instance_name, snapshot_name, tags)
            .await
    }

    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner
            .delete_instance_snapshot(ctx, snapshot_name)
            .await
    }

    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.inner.tag_resource(ctx, resource_name, tags).await
    }
}

pub struct E07Env {
    pub pg_src: EphemeralPg,
    pub admin_pool: PgPool,
    pub pools: DbPools,
    pub sim_clock: Arc<SimClock>,
    pub sim_aws: Arc<SimAwsSuite>,
    pub lightsail_gate: Arc<SimLightsailGate>,
    pub cf_mock: MockCloudflareServer,
    pub tg_mock: MockTelegramServer,
    pub runtime: Arc<AppRuntime>,
    pub shutdown: CancellationToken,
    pub base_url: String,
    pub bootstrap_token: String,
    pub server_handle: JoinHandle<anyhow::Result<cloudpilot::runtime::ShutdownReport>>,
    _secrets_tmp: TempDir,
    _backups_tmp: TempDir,
}

impl Drop for E07Env {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.server_handle.abort();
    }
}

impl E07Env {
    pub async fn start(initial_time: DateTime<Utc>, with_web_dist: bool) -> anyhow::Result<Self> {
        let pg_src = EphemeralPg::start().await?;
        pg_src.create_least_privilege_roles().await?;

        let secrets_tmp = TempDir::new()?;
        let backups_tmp = TempDir::new()?;
        let secrets_dir = secrets_tmp.path().to_path_buf();
        let backup_dir = backups_tmp.path().to_path_buf();
        let _ = execute_secrets_init(&secrets_dir.to_string_lossy())?;

        let migrate_cfg = RuntimeConfig {
            database_url: Some(pg_src.admin_url.clone()),
            ..RuntimeConfig::default()
        };
        execute_migrate(&migrate_cfg).await?;

        let pools_cfg = pg_src.pools_config()?;
        let pools = DbPools::connect_and_verify(&pools_cfg).await?;
        let admin_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&pg_src.admin_url)
            .await?;

        let cli_bootstrap_cfg = RuntimeConfig {
            database_url: Some(pools_cfg.app.database_url.clone()),
            system_database_url: Some(pools_cfg.system.database_url.clone()),
            secrets_dir: secrets_dir.clone(),
            ..RuntimeConfig::default()
        };
        let bootstrap_issued = execute_admin_bootstrap(&cli_bootstrap_cfg).await?;

        let sim_clock = Arc::new(SimClock::new(initial_time));
        let sim_aws = Arc::new(SimAwsSuite::with_clock((*sim_clock).clone()));
        let lightsail_gate = Arc::new(SimLightsailGate::default());
        let gated_lightsail: Arc<dyn LightsailClient> = Arc::new(GatedLightsailClient {
            inner: Arc::clone(&sim_aws),
            gate: Arc::clone(&lightsail_gate),
        });

        let cf_mock = MockCloudflareServer::start().await;
        let tg_mock = MockTelegramServer::start().await;
        tg_mock.set_expected_token(Some("123456:e07_tg_secret_token".to_string()));

        let static_web_dir = if with_web_dist {
            Some(web_dist_dir()?)
        } else {
            None
        };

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
            secrets_dir,
            backup_dir,
            static_web_dir,
            ..RuntimeConfig::default()
        };

        let probe_provider = Arc::new(StaticProbeClientsProvider {
            sts: Arc::clone(&sim_aws) as _,
            lightsail: Arc::clone(&gated_lightsail),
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
                lightsail_client: Some(Arc::clone(&gated_lightsail)),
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
            pg_src,
            admin_pool,
            pools,
            sim_clock,
            sim_aws,
            lightsail_gate,
            cf_mock,
            tg_mock,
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
            "e07-deterministic-worker",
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

    pub async fn bootstrap_admin(
        &self,
        username: &str,
        password: &str,
        advance_clock_for_totp: bool,
    ) -> anyhow::Result<(ApiSession, String)> {
        let mut session = ApiSession::new(self.base_url.clone())?;
        let (st_bs, bs_body) = session
            .req(
                Method::POST,
                "/api/v1/auth/bootstrap",
                &[],
                Some(json!({
                    "bootstrap_token": self.bootstrap_token,
                    "username": username,
                    "email": format!("{username}@cloudpilot.test"),
                    "password": password,
                    "display_name": "E07 Super Admin",
                    "timezone": "UTC",
                })),
            )
            .await?;
        anyhow::ensure!(
            st_bs == StatusCode::CREATED,
            "bootstrap failed {st_bs}: {bs_body}"
        );

        let (st_setup, totp_setup) = session
            .req(
                Method::POST,
                "/api/v1/auth/mfa/totp/setup",
                &[],
                Some(json!({})),
            )
            .await?;
        anyhow::ensure!(
            st_setup == StatusCode::OK,
            "totp setup failed {st_setup}: {totp_setup}"
        );
        let secret = totp_setup["secret_base32"]
            .as_str()
            .or_else(|| totp_setup["secret"].as_str())
            .ok_or_else(|| anyhow::anyhow!("missing secret in {totp_setup}"))?
            .to_string();
        let setup_token = totp_setup["setup_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing setup_token in {totp_setup}"))?;

        let code = totp_code_at(&secret, self.sim_clock.now_utc())?;
        let (st_conf, conf_body) = session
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

        if advance_clock_for_totp {
            self.sim_clock.advance_seconds(35);
            let mut relogin = ApiSession::new(self.base_url.clone())?;
            relogin
                .login_password_and_optional_totp(
                    username,
                    password,
                    Some(&secret),
                    self.sim_clock.now_utc(),
                )
                .await?;
            relogin.reauth_password(password).await?;
            return Ok((relogin, secret));
        }

        // For browser tests where SimClock stays synced with wall clock, keep current
        // authenticated bootstrap session and just reauth.
        session.reauth_password(password).await?;
        Ok((session, secret))
    }

    pub async fn create_user(
        &self,
        admin: &mut ApiSession,
        username: &str,
        role: &str,
        password: &str,
    ) -> anyhow::Result<(String, ApiSession)> {
        let (st, body) = admin
            .req(
                Method::POST,
                "/api/v1/users",
                &[],
                Some(json!({
                    "username": username,
                    "email": format!("{username}@cloudpilot.test"),
                    "password": password,
                    "display_name": format!("User {username}"),
                    "role": role,
                    "timezone": "UTC",
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED,
            "create_user({username}) failed {st}: {body}"
        );
        let user_id = body["id"].as_str().unwrap().to_string();
        let mut sess = ApiSession::new(self.base_url.clone())?;
        sess.login_password_and_optional_totp(username, password, None, self.sim_clock.now_utc())
            .await?;
        Ok((user_id, sess))
    }

    pub async fn create_mode1_account(
        &self,
        admin: &mut ApiSession,
        alias: &str,
    ) -> anyhow::Result<String> {
        let cred = json!({
            "kind": "access_key",
            "label": "e07-ak",
            "access_key_id": "AKIAEXAMPLE00000001",
            "secret_access_key": "SimSecretKey!2026E07",
        });
        let digest = canonical_request_digest(
            "account.create",
            None,
            &json!({
                "alias": alias,
                "group_name": "e07",
                "tags": { "env": "e07" },
                "credential": {
                    "kind": "access_key",
                    "label": "e07-ak",
                    "access_key_id": "AKIAEXAMPLE00000001",
                    "role_arn": "",
                    "source_credential_id": "",
                    "session_name": "",
                    "session_duration_seconds": 3600,
                    "has_secret": true,
                    "has_external_id": false,
                }
            }),
        )?;
        let conf = admin
            .issue_confirmation("account.create", vec![], digest)
            .await?;
        let (st, body) = admin
            .req(
                Method::POST,
                "/api/v1/accounts",
                &[
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), conf.as_str()),
                    (
                        IDEMPOTENCY_KEY_HEADER.as_str(),
                        &format!("e07-acc-{}", Uuid::new_v4().simple()),
                    ),
                ],
                Some(json!({
                    "alias": alias,
                    "group_name": "e07",
                    "tags": { "env": "e07" },
                    "credential": cred,
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::CREATED,
            "create_mode1_account failed {st}: {body}"
        );
        Ok(body["id"].as_str().unwrap().to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn set_user_quota_and_grant(
        &self,
        admin: &mut ApiSession,
        user_id: &str,
        account_id: &str,
        regions: &[&str],
        max_instances: i32,
        can_create: bool,
        allow_destroy: bool,
    ) -> anyhow::Result<()> {
        let q_body = json!({
            "allowed_account_ids": [account_id],
            "allowed_regions": regions,
            "max_instances": max_instances,
            "daily_create_limit": 20,
            "daily_ip_rotation_limit": 20,
            "max_ddns_records": 20,
            "allow_destroy": allow_destroy,
            "allow_auto_destroy": allow_destroy,
        });
        let q_conf = admin
            .issue_confirmation(
                "update_user_quotas",
                vec![json!({ "resource_type": "user", "resource_id": user_id, "generation": 1 })],
                canonical_params_digest_str(&q_body)?,
            )
            .await?;
        let (st_q, q_res) = admin
            .req(
                Method::PUT,
                &format!("/api/v1/users/{user_id}/quotas"),
                &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), q_conf.as_str())],
                Some(q_body),
            )
            .await?;
        anyhow::ensure!(st_q == StatusCode::OK, "put quota failed {st_q}: {q_res}");

        let target = format!("{account_id}/{user_id}");
        let mut actions = default_actions_for_can_create(can_create);
        if allow_destroy && can_create {
            if !actions.iter().any(|a| a == "destroy") {
                actions.push("destroy".to_string());
            }
        } else {
            actions.retain(|a| a != "destroy");
        }
        let digest_params = json!({
            "allowed_regions": regions,
            "can_create": can_create,
            "allowed_actions": actions,
            "allowed_bundles": Value::Null,
            "allowed_blueprints": Value::Null,
            "expires_at": Value::Null,
        });
        let g_dig = canonical_request_digest("put_account_grant", Some(&target), &digest_params)?;
        let g_conf = admin
            .issue_confirmation(
                "put_account_grant",
                vec![
                    json!({ "resource_type": "account", "resource_id": account_id, "generation": 1 }),
                    json!({ "resource_type": "user", "resource_id": user_id, "generation": 1 }),
                ],
                g_dig,
            )
            .await?;
        let (st_g, g_res) = admin
            .req(
                Method::PUT,
                &format!("/api/v1/accounts/{account_id}/grants/{user_id}"),
                &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), g_conf.as_str())],
                Some(json!({
                    "allowed_regions": regions,
                    "can_create": can_create,
                    "allowed_actions": actions,
                })),
            )
            .await?;
        anyhow::ensure!(st_g == StatusCode::OK, "put grant failed {st_g}: {g_res}");
        Ok(())
    }

    pub async fn create_instance_api(
        &self,
        session: &mut ApiSession,
        account_id: &str,
        region: &str,
        name_prefix: &str,
        protection_locked: bool,
    ) -> anyhow::Result<Value> {
        let (st, body) = session
            .req(
                Method::POST,
                "/api/v1/instances",
                &[(
                    IDEMPOTENCY_KEY_HEADER.as_str(),
                    &format!("e07-create-{}", Uuid::new_v4().simple()),
                )],
                Some(json!({
                    "account_id": account_id,
                    "region": region,
                    "availability_zone": format!("{region}a"),
                    "bundle_id": "nano_3_0",
                    "blueprint_id": "ubuntu_24_04",
                    "name_prefix": name_prefix,
                    "alias_prefix": name_prefix,
                    "count": 1,
                    "generate_new_key": true,
                    "ip_address_type": "dualstack",
                    "protection_locked": protection_locked,
                })),
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::ACCEPTED,
            "create_instance_api failed {st}: {body}"
        );
        for _ in 0..50 {
            self.drain_jobs().await?;
            let (_, list_body) = session
                .req(Method::GET, "/api/v1/instances?limit=50", &[], None)
                .await?;
            if let Some(item) = list_body["items"].as_array().and_then(|arr| {
                arr.iter().find(|it| {
                    it["cloud_name"]
                        .as_str()
                        .map(|n| n.starts_with(name_prefix))
                        .unwrap_or(false)
                })
            }) {
                return Ok(item.clone());
            }
            tokio::task::yield_now().await;
        }
        let (_, list_body) = session
            .req(Method::GET, "/api/v1/instances?limit=50", &[], None)
            .await?;
        anyhow::bail!("created instance {name_prefix} not found in {list_body}")
    }

    pub async fn teardown(mut self) {
        self.shutdown.cancel();
        self.server_handle.abort();
        self.admin_pool.close().await;
        self.pools.close().await;
        self.pg_src.cleanup_sync();
    }
}

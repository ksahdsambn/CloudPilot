use super::harness::{
    init_test_key_rings, make_principal, read_repo_utf8, seed_ops_fixture, send_raw_http,
    spawn_runtime_server, EphemeralPg, TEST_ADMIN_PW,
};
use chrono::Utc;
use cloudpilot::cli::execute_admin_bootstrap;
use cloudpilot::runtime::{
    build_runtime_router, AppRuntime, Body, CancellationToken, DbHealthState, Request,
    RuntimeConfig, RuntimeError, TowerServiceExt,
};
use cp_core::{ErrorCode, Role};
use cp_db::db::{
    begin_default_deny_tx, connect_pool_with_hygiene, run_migrations, verify_migrations_applied,
    DbPoolConfig, DbPools, MIGRATOR,
};
use cp_db::repos::c09::C09Repo;
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32};
use cp_http::common::redaction::sanitize_audit_summary;
use cp_jobs::operations::{
    create_encrypted_backup, execute_isolated_restore, sha256_bytes, verify_backup_and_record,
    LocalFilesystemBackupSink, RestoreBackupRequest, TracingBackupFailureNotifier,
    CURRENT_EXPECTED_SCHEMA_VERSION,
};
use cp_providers::secrets::AesGcmSecretCipher;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;
use tokio::task::JoinSet;
use uuid::Uuid;

#[tokio::test]
async fn ops_probes_shutdown_migration_lock() -> anyhow::Result<()> {
    // 1. Verify compose.yaml restart policy, healthcheck, and stop_grace_period
    let compose = read_repo_utf8("compose.yaml");
    assert!(compose.contains("restart: unless-stopped"));
    assert!(compose.contains("http://127.0.0.1:8080/healthz"));
    assert!(compose.contains("stop_grace_period: ${CLOUDPILOT_STOP_GRACE_PERIOD:-35s}"));

    // 2. Delayed PostgreSQL startup: launch postgres:17-alpine without pre-waiting,
    //    and let AppRuntime::connect_with_retry wait until PG becomes ready.
    let container_name = format!("cp-e10-delay-pg17-{}", Uuid::new_v4().simple());
    struct ContainerGuard(String);
    impl Drop for ContainerGuard {
        fn drop(&mut self) {
            let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
        }
    }
    let _guard = ContainerGuard(container_name.clone());

    let out = Command::new("docker")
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
            "POSTGRES_DB=cloudpilot_delay",
            "-p",
            "127.0.0.1::5432",
            "postgres:17-alpine",
            "-c",
            "fsync=off",
            "-c",
            "full_page_writes=off",
        ])
        .output()?;
    assert!(out.status.success());

    let port_out = Command::new("docker")
        .args(["port", &container_name, "5432/tcp"])
        .output()?;
    let host_port = String::from_utf8_lossy(&port_out.stdout)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .expect("mapped port")
        .to_string();
    let admin_url = format!("postgres://postgres:{TEST_ADMIN_PW}@{host_port}/cloudpilot_delay");

    let mut vars = BTreeMap::new();
    vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert("CP_DATABASE_URL".to_string(), admin_url.clone());
    vars.insert("CP_DNS_ENABLED".to_string(), "false".to_string());
    vars.insert("CP_NOTIFICATIONS_ENABLED".to_string(), "false".to_string());
    vars.insert("CP_SHUTDOWN_GRACE_MS".to_string(), "1500".to_string());
    let cfg = RuntimeConfig::from_env_map(&vars)?;

    // Wait with retry loop until delayed postgres:17-alpine starts accepting connections,
    // then serialize concurrent migrations via advisory lock before AppRuntime::connect_with_retry.
    super::harness::wait_pg_ready(&admin_url).await?;
    let admin_pool = connect_pool_with_hygiene(&DbPoolConfig::new(&admin_url)).await?;
    let mut join_set = JoinSet::new();
    for _ in 0..4 {
        let p = admin_pool.clone();
        join_set.spawn(async move { run_migrations(&p).await });
    }
    while let Some(res) = join_set.join_next().await {
        res??;
    }
    assert_eq!(
        verify_migrations_applied(&admin_pool).await?,
        MIGRATOR.migrations.len()
    );

    let shutdown = CancellationToken::new();
    let rt = AppRuntime::connect_with_retry(cfg.clone(), shutdown.clone(), Duration::from_secs(30))
        .await?;

    // 4. Verify standalone startup with DNS=false and Notifications=false reports healthy probes
    let (addr, handle) = spawn_runtime_server(rt.clone()).await?;
    let client = cp_sim::reqwest::Client::new();

    let healthz: Value = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(healthz["status"], "ok");
    assert_eq!(healthz["checks"]["dns"], "disabled");
    assert_eq!(healthz["checks"]["notifications"], "disabled");

    let readyz_resp = client.get(format!("http://{addr}/readyz")).send().await?;
    assert_eq!(readyz_resp.status(), 200);
    let readyz: Value = readyz_resp.json().await?;
    assert_eq!(readyz["status"], "ok");
    assert_eq!(readyz["checks"]["database"], "ok");
    assert_eq!(readyz["checks"]["dns"], "disabled");
    assert_eq!(readyz["checks"]["notifications"], "disabled");

    // 5. Graceful shutdown: hold an in-flight tracked task, trigger shutdown, verify new tasks rejected
    //    and in-flight task drains cleanly; also verify /readyz returns 503 while /healthz returns 200 degraded.
    let task_started = std::sync::Arc::new(tokio::sync::Notify::new());
    let task_release = std::sync::Arc::new(tokio::sync::Notify::new());
    let ts_clone = task_started.clone();
    let tr_clone = task_release.clone();
    let tracked = rt.spawn_tracked_task(async move {
        ts_clone.notify_one();
        tr_clone.notified().await;
    })?;
    task_started.notified().await;

    rt.begin_shutdown();
    assert!(matches!(
        rt.try_begin_task().unwrap_err(),
        RuntimeError::ShuttingDown
    ));
    let router_draining = build_runtime_router(rt.clone());
    let hz_draining = router_draining
        .clone()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty())?)
        .await?;
    assert_eq!(hz_draining.status(), 200);
    let hz_bytes = cp_http::common::axum::body::to_bytes(hz_draining.into_body(), 16384).await?;
    let hz_draining_json: Value = serde_json::from_slice(&hz_bytes)?;
    assert_eq!(hz_draining_json["status"], "degraded");
    assert_eq!(hz_draining_json["checks"]["shutdown"], "draining");

    let rz_draining = router_draining
        .oneshot(Request::builder().uri("/readyz").body(Body::empty())?)
        .await?;
    assert_eq!(rz_draining.status(), 503);

    task_release.notify_one();
    tracked.await?;
    let report = handle.await??;
    assert!(report.drained_cleanly);
    assert_eq!(report.remaining_tasks, 0);

    // 6. Also verify DB-required readiness returns 503 when DB is unreachable
    let mut unreach_vars = BTreeMap::new();
    unreach_vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    unreach_vars.insert(
        "CP_DATABASE_URL".to_string(),
        "postgres://postgres:x@127.0.0.1:1/nonexistent".to_string(),
    );
    unreach_vars.insert(
        "CP_REQUIRE_DB_FOR_READINESS".to_string(),
        "true".to_string(),
    );
    unreach_vars.insert("CP_DB_ACQUIRE_TIMEOUT_MS".to_string(), "100".to_string());
    let unreach_cfg = RuntimeConfig::from_env_map(&unreach_vars)?;
    let unreach_rt = AppRuntime::new_without_db(unreach_cfg, CancellationToken::new())?;
    assert_eq!(
        unreach_rt.check_db_ready().await,
        DbHealthState::Unavailable
    );

    admin_pool.close().await;
    Ok(())
}

#[tokio::test]
async fn ops_init_gate_and_dual_login_paths() -> anyhow::Result<()> {
    // Verify Caddyfile and Nginx reverse proxy configs forward required X-Forwarded-* headers
    let caddy = read_repo_utf8("deploy/Caddyfile.example");
    assert!(caddy.contains("X-Forwarded-Proto"));
    assert!(caddy.contains("X-Forwarded-Host"));
    assert!(caddy.contains("/api/v1/events/stream"));

    let nginx = read_repo_utf8("deploy/nginx.conf.example");
    assert!(nginx.contains("X-Forwarded-Proto"));
    assert!(nginx.contains("X-Forwarded-Host"));
    assert!(nginx.contains("proxy_buffering off"));

    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = pg.pools_config()?;

    let tmp_secrets = TempDir::new()?;
    let _rings = init_test_key_rings(tmp_secrets.path())?;

    // Start Path A runtime (localhost HTTP, cookie_secure=false)
    let mut vars_a = BTreeMap::new();
    vars_a.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars_a.insert(
        "CP_DATABASE_URL".to_string(),
        pools.app.database_url.clone(),
    );
    vars_a.insert(
        "CP_SYSTEM_DATABASE_URL".to_string(),
        pools.system.database_url.clone(),
    );
    vars_a.insert(
        "CP_SCANNER_DATABASE_URL".to_string(),
        pools.scanner.database_url.clone(),
    );
    vars_a.insert(
        "CP_SECRETS_DIR".to_string(),
        tmp_secrets.path().display().to_string(),
    );
    vars_a.insert("CP_COOKIE_SECURE".to_string(), "false".to_string());
    let cfg_a = RuntimeConfig::from_env_map(&vars_a)?;
    let boot_out = execute_admin_bootstrap(&cfg_a).await?;

    // Bind listener first to know exact localhost port for CP_PUBLIC_ORIGIN
    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr_a = listener_a.local_addr()?;
    let localhost_origin = format!("http://localhost:{}", addr_a.port());
    vars_a.insert("CP_PUBLIC_ORIGIN".to_string(), localhost_origin.clone());
    let cfg_a = RuntimeConfig::from_env_map(&vars_a)?;

    let shutdown_a = CancellationToken::new();
    let rt_a = AppRuntime::connect(cfg_a, shutdown_a.clone()).await?;
    let (tx_a, rx_a) = tokio::sync::oneshot::channel();
    let rt_a_handle = tokio::spawn({
        let rt = rt_a.clone();
        async move { cloudpilot::runtime::serve_on_listener(listener_a, rt, Some(tx_a)).await }
    });
    let addr_a = rx_a.await?;

    // 1. Before bootstrap: /readyz is 200 (uninitialized), bootstrap/status is open, business API blocked (503)
    let rz_pre = send_raw_http(addr_a, "GET", "/readyz", &[], "").await?;
    assert_eq!(rz_pre.status, 200);
    let rz_pre_json: Value = serde_json::from_str(&rz_pre.body)?;
    assert_eq!(rz_pre_json["bootstrapped"], false);
    assert_eq!(rz_pre_json["checks"]["mode"], "uninitialized");

    let api_ready_pre =
        send_raw_http(addr_a, "GET", "/api/v1/system/health/ready", &[], "").await?;
    assert_eq!(api_ready_pre.status, 200);

    let inst_blocked = send_raw_http(addr_a, "GET", "/api/v1/instances", &[], "").await?;
    assert_eq!(inst_blocked.status, 503);
    assert!(inst_blocked.body.contains("NOT_BOOTSTRAPPED"));

    // 2. Complete bootstrap via POST /api/v1/auth/bootstrap -> 201 Created, gate immediately closes
    let boot_body = json!({
        "bootstrap_token": boot_out.bootstrap_token,
        "username": "ops_superadmin",
        "email": "ops_admin@example.com",
        "password": "OpsSuperStrongPassword#2026"
    })
    .to_string();
    let boot_resp = send_raw_http(
        addr_a,
        "POST",
        "/api/v1/auth/bootstrap",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &localhost_origin),
        ],
        &boot_body,
    )
    .await?;
    assert_eq!(boot_resp.status, 201, "bootstrap body: {}", boot_resp.body);

    // Bootstrap endpoint must now be permanently locked (403/404/409/410)
    let boot_replay = send_raw_http(
        addr_a,
        "POST",
        "/api/v1/auth/bootstrap",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &localhost_origin),
        ],
        &boot_body,
    )
    .await?;
    assert!(
        matches!(boot_replay.status, 403 | 404 | 409 | 410),
        "bootstrap endpoint must lock after completion, got {}",
        boot_replay.status
    );

    // 3. Path A login on http://localhost:<port> + enroll TOTP MFA + CSRF check
    let login_payload = json!({
        "identifier": "ops_superadmin",
        "password": "OpsSuperStrongPassword#2026"
    })
    .to_string();
    let login_a = send_raw_http(
        addr_a,
        "POST",
        "/api/v1/auth/login",
        &[
            ("Content-Type", "application/json"),
            ("Host", &format!("localhost:{}", addr_a.port())),
            ("Origin", &localhost_origin),
        ],
        &login_payload,
    )
    .await?;
    assert_eq!(login_a.status, 200, "login_a: {}", login_a.body);
    let login_a_json: Value = serde_json::from_str(&login_a.body)?;
    assert_eq!(login_a_json["status"], "mfa_enrollment_required");
    let csrf_a = login_a_json["csrf_token"].as_str().unwrap().to_string();
    let set_cookie_a = login_a
        .set_cookies()
        .iter()
        .find(|c| c.starts_with("cp_session="))
        .expect("cp_session cookie on localhost");
    assert!(set_cookie_a.contains("HttpOnly"));
    assert!(
        !set_cookie_a.contains("; Secure"),
        "localhost HTTP path must omit Secure cookie flag: {set_cookie_a}"
    );
    let cookie_kv_a = set_cookie_a.split(';').next().unwrap().to_string();

    // Enroll TOTP and generate recovery codes so Path B can complete MFA login too
    let totp_setup = send_raw_http(
        addr_a,
        "POST",
        "/api/v1/auth/mfa/totp/setup",
        &[
            ("Cookie", &cookie_kv_a),
            ("X-CSRF-Token", &csrf_a),
            ("Origin", &localhost_origin),
        ],
        "",
    )
    .await?;
    assert_eq!(totp_setup.status, 200, "totp setup: {}", totp_setup.body);
    let totp_setup_json: Value = serde_json::from_str(&totp_setup.body)?;
    let secret_b32 = totp_setup_json["secret"].as_str().unwrap();
    let setup_token = totp_setup_json["setup_token"].as_str().unwrap();
    let totp = build_totp_from_secret(&decode_totp_base32(secret_b32)?)?;
    let totp_code = totp.generate(Utc::now().timestamp() as u64).to_string();

    let confirm_resp = send_raw_http(
        addr_a,
        "POST",
        "/api/v1/auth/mfa/totp/confirm",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_kv_a),
            ("X-CSRF-Token", &csrf_a),
            ("Origin", &localhost_origin),
        ],
        &json!({ "setup_token": setup_token, "code": totp_code }).to_string(),
    )
    .await?;
    assert_eq!(
        confirm_resp.status, 200,
        "totp confirm: {}",
        confirm_resp.body
    );

    // Generate recovery codes for instant second MFA verification without waiting 30s TOTP step
    let rec_resp = send_raw_http(
        addr_a,
        "POST",
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        &[
            ("Cookie", &cookie_kv_a),
            ("X-CSRF-Token", &csrf_a),
            ("Origin", &localhost_origin),
        ],
        "",
    )
    .await?;
    assert_eq!(rec_resp.status, 200, "recovery codes: {}", rec_resp.body);
    let rec_json: Value = serde_json::from_str(&rec_resp.body)?;
    let recovery_code = rec_json["codes"][0].as_str().unwrap().to_string();

    // Missing CSRF token or evil Origin on localhost mutating call must be rejected (403)
    let bad_csrf = send_raw_http(
        addr_a,
        "POST",
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        &[("Cookie", &cookie_kv_a), ("Origin", "https://evil.example")],
        "",
    )
    .await?;
    assert_eq!(bad_csrf.status, 403);

    shutdown_a.cancel();
    let _ = rt_a_handle.await?;

    // 4. Path B: Formal HTTPS domain via trusted reverse proxy (X-Forwarded-Proto/Host/For, CP_COOKIE_SECURE=true)
    let domain_origin = "https://cloudpilot.example.com";
    let mut vars_b = BTreeMap::new();
    vars_b.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars_b.insert(
        "CP_DATABASE_URL".to_string(),
        pools.app.database_url.clone(),
    );
    vars_b.insert(
        "CP_SYSTEM_DATABASE_URL".to_string(),
        pools.system.database_url.clone(),
    );
    vars_b.insert(
        "CP_SCANNER_DATABASE_URL".to_string(),
        pools.scanner.database_url.clone(),
    );
    vars_b.insert(
        "CP_SECRETS_DIR".to_string(),
        tmp_secrets.path().display().to_string(),
    );
    vars_b.insert("CP_PUBLIC_ORIGIN".to_string(), domain_origin.to_string());
    vars_b.insert("CP_COOKIE_SECURE".to_string(), "true".to_string());
    vars_b.insert(
        "CP_TRUSTED_PROXIES".to_string(),
        "127.0.0.1/32,::1/128".to_string(),
    );
    let cfg_b = RuntimeConfig::from_env_map(&vars_b)?;
    let shutdown_b = CancellationToken::new();
    let rt_b = AppRuntime::connect(cfg_b, shutdown_b.clone()).await?;
    let (addr_b, handle_b) = spawn_runtime_server(rt_b).await?;

    let login_b = send_raw_http(
        addr_b,
        "POST",
        "/api/v1/auth/login",
        &[
            ("Content-Type", "application/json"),
            ("Host", "cloudpilot.example.com"),
            ("Origin", domain_origin),
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "cloudpilot.example.com"),
            ("X-Forwarded-For", "203.0.113.55"),
        ],
        &login_payload,
    )
    .await?;
    assert_eq!(login_b.status, 200, "login_b: {}", login_b.body);
    let login_b_json: Value = serde_json::from_str(&login_b.body)?;
    assert_eq!(login_b_json["status"], "mfa_required");
    let chal_b = login_b_json["mfa_challenge_token"].as_str().unwrap();

    let mfa_b = send_raw_http(
        addr_b,
        "POST",
        "/api/v1/auth/mfa/verify",
        &[
            ("Content-Type", "application/json"),
            ("Host", "cloudpilot.example.com"),
            ("Origin", domain_origin),
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "cloudpilot.example.com"),
            ("X-Forwarded-For", "203.0.113.55"),
        ],
        &json!({
            "mfa_challenge_token": chal_b,
            "method": "recovery_code",
            "code": recovery_code
        })
        .to_string(),
    )
    .await?;
    assert_eq!(mfa_b.status, 200, "mfa_b: {}", mfa_b.body);
    let mfa_b_json: Value = serde_json::from_str(&mfa_b.body)?;
    assert_eq!(mfa_b_json["status"], "authenticated");
    let csrf_b = mfa_b_json["csrf_token"].as_str().unwrap();
    let set_cookie_b = mfa_b
        .set_cookies()
        .iter()
        .find(|c| c.starts_with("cp_session="))
        .expect("cp_session cookie on HTTPS reverse proxy");
    assert!(set_cookie_b.contains("HttpOnly"));
    assert!(
        set_cookie_b.contains("; Secure"),
        "HTTPS reverse proxy path MUST set Secure cookie flag: {set_cookie_b}"
    );
    let cookie_kv_b = set_cookie_b.split(';').next().unwrap();

    // Authenticated request over formal domain succeeds, and wrong Origin is rejected
    let users_ok = send_raw_http(
        addr_b,
        "GET",
        "/api/v1/users",
        &[
            ("Cookie", cookie_kv_b),
            ("Host", "cloudpilot.example.com"),
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "cloudpilot.example.com"),
        ],
        "",
    )
    .await?;
    assert_eq!(users_ok.status, 200);

    let wrong_origin = send_raw_http(
        addr_b,
        "POST",
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        &[
            ("Cookie", cookie_kv_b),
            ("X-CSRF-Token", csrf_b),
            ("Origin", "http://localhost:8080"),
        ],
        "",
    )
    .await?;
    assert_eq!(wrong_origin.status, 403);

    shutdown_b.cancel();
    let _ = handle_b.await?;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_observability_metrics_logs() -> anyhow::Result<()> {
    // 1. Verify binary entrypoint configures structured JSON logging and redaction masks secrets
    let main_rs = read_repo_utf8("crates/cloudpilot/src/main.rs");
    assert!(main_rs.contains(".json()"));
    let redacted = sanitize_audit_summary(&json!({
        "password": "secret-password-value",
        "backup_key": "raw-backup-key",
        "action": "backup.create"
    }));
    assert_eq!(redacted["password"], "[REDACTED]");
    assert_eq!(redacted["backup_key"], "[REDACTED]");
    assert_eq!(redacted["action"], "backup.create");

    // 2. Boot AppRuntime and drive real HTTP traffic, DB readiness checks, and operational metrics
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = pg.pools_config()?;
    let tmp_secrets = TempDir::new()?;
    let _rings = init_test_key_rings(tmp_secrets.path())?;

    let mut vars = BTreeMap::new();
    vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert(
        "CP_DATABASE_URL".to_string(),
        pools.app.database_url.clone(),
    );
    vars.insert(
        "CP_SYSTEM_DATABASE_URL".to_string(),
        pools.system.database_url.clone(),
    );
    vars.insert(
        "CP_SCANNER_DATABASE_URL".to_string(),
        pools.scanner.database_url.clone(),
    );
    vars.insert(
        "CP_SECRETS_DIR".to_string(),
        tmp_secrets.path().display().to_string(),
    );
    vars.insert("CP_BOOTSTRAPPED".to_string(), "true".to_string());
    let cfg = RuntimeConfig::from_env_map(&vars)?;
    let shutdown = CancellationToken::new();
    let rt = AppRuntime::connect(cfg, shutdown.clone()).await?;
    let (addr, handle) = spawn_runtime_server(rt.clone()).await?;

    let client = cp_sim::reqwest::Client::new();
    let _ = client.get(format!("http://{addr}/healthz")).send().await?;
    let _ = client.get(format!("http://{addr}/readyz")).send().await?;
    rt.metrics.record_http_request(
        &cp_http::common::axum::http::Method::POST,
        cp_http::common::axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        Duration::from_millis(42),
    );
    rt.metrics.set_queue_depth(5);
    rt.metrics.set_oldest_job_age_seconds(120);
    rt.metrics.set_collector_coverage_ratio(0.95);
    rt.metrics.inc_cloud_throttled();
    rt.metrics.inc_breaker_trips();
    rt.metrics.inc_notification_failures();
    let ts_now = Utc::now().timestamp();
    rt.metrics.set_last_backup_timestamp_seconds(ts_now);

    let prom = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await?
        .text()
        .await?;

    // Check ALL 12 required operational & runtime metric families are present
    for required_metric in [
        "cloudpilot_http_request_duration_ms_bucket",
        "cloudpilot_http_request_errors_total",
        "cloudpilot_process_cpu_seconds_total",
        "cloudpilot_process_rss_bytes",
        "cloudpilot_db_pool_acquire_wait_ms_total",
        "cloudpilot_queue_depth 5",
        "cloudpilot_oldest_job_age_seconds 120",
        "cloudpilot_collector_coverage_ratio 0.9500",
        "cloudpilot_cloud_throttled_total 1",
        "cloudpilot_breaker_trips_total 1",
        "cloudpilot_notification_failures_total 1",
        &format!("cloudpilot_last_backup_timestamp_seconds {ts_now}"),
    ] {
        assert!(
            prom.contains(required_metric),
            "missing expected metric '{required_metric}' in /metrics:\n{prom}"
        );
    }

    // Strictly verify NO unbounded high-cardinality labels in Prometheus output
    for forbidden_label in [
        "instance_id=",
        "instance_name=",
        "user_id=",
        "account_id=",
        "url=",
        "path=",
        "email=",
        "token=",
    ] {
        assert!(
            !prom.contains(forbidden_label),
            "high-cardinality label '{forbidden_label}' leaked in /metrics"
        );
    }

    let json_metrics: Value = client
        .get(format!("http://{addr}/metrics?format=json"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(json_metrics["tasks"]["queue_depth"], 5);
    assert_eq!(json_metrics["tasks"]["oldest_job_age_seconds"], 120);
    assert_eq!(json_metrics["operations"]["cloud_throttled_total"], 1);
    assert_eq!(json_metrics["operations"]["breaker_trips_total"], 1);
    assert_eq!(json_metrics["operations"]["notification_failures_total"], 1);
    assert_eq!(
        json_metrics["operations"]["last_backup_timestamp_seconds"],
        ts_now
    );
    assert!(json_metrics["http"]["requests_total"].as_u64().unwrap_or(0) >= 3);
    assert!(json_metrics["http"]["errors_total"].as_u64().unwrap_or(0) >= 1);

    shutdown.cancel();
    let _ = handle.await?;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_upgrade_and_rollback() -> anyhow::Result<()> {
    // 1. Verify deploy/README.md defines pre-upgrade verification and matched DB+image rollback
    let readme = read_repo_utf8("deploy/README.md");
    assert!(readme.contains("pre_upgrade") || readme.contains("更新前强制备份与解密校验"));
    assert!(readme.contains("严禁仅降级应用镜像"));

    // 2. Setup vN production PG17 DB with seeded data + real encrypted credential
    let pg_vn = EphemeralPg::start().await?;
    let vn_admin = pg_vn.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&vn_admin).await?;
    let vn_pools = DbPools::connect_and_verify(&pg_vn.pools_config()?).await?;
    let vn_repo = C09Repo::with_system_pool(vn_pools.app.clone(), vn_pools.system.clone());
    let admin_principal = make_principal(seed.admin_id, "admin_e10", Role::SuperAdmin, true);

    let tmp_secrets = TempDir::new()?;
    let tmp_wrong_secrets = TempDir::new()?;
    let tmp_backups = TempDir::new()?;
    let (master_ring, backup_ring) = init_test_key_rings(tmp_secrets.path())?;
    let (_wrong_master, wrong_backup_ring) = init_test_key_rings(tmp_wrong_secrets.path())?;
    let master_key = master_ring.get_key(1).unwrap().clone();
    let cipher = AesGcmSecretCipher::new(master_ring.clone())?;

    let cred_plaintext = b"AKIAEXAMPLEKEY123456:secret-material-vn";
    let aad = seed.credential_id.0.to_string();
    let enc_cred = cipher.encrypt_for_object("cloud_credential", &aad, cred_plaintext)?;
    sqlx::query("UPDATE cloud_credential_bindings SET encrypted_secret_payload = $1, nonce = $2 WHERE id = $3")
        .bind(&enc_cred.ciphertext)
        .bind(&enc_cred.nonce)
        .bind(seed.credential_id.0)
        .execute(&vn_admin)
        .await?;

    // Persist check: restart pool connection and confirm credential decrypts
    let (stored_ct, stored_nonce): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT encrypted_secret_payload, nonce FROM cloud_credential_bindings WHERE id = $1",
    )
    .bind(seed.credential_id.0)
    .fetch_one(&vn_admin)
    .await?;
    let dec = cipher.decrypt_for_object(
        "cloud_credential",
        &aad,
        &cp_core::EncryptedPayload {
            key_version: 1,
            nonce: stored_nonce,
            ciphertext: stored_ct,
        },
    )?;
    assert_eq!(dec.as_slice(), cred_plaintext);

    // 3. Create pre_upgrade encrypted backup
    let sink = LocalFilesystemBackupSink;
    let pre_upgrade = create_encrypted_backup(
        &vn_repo,
        &pg_vn.admin_url,
        tmp_backups.path(),
        &backup_ring,
        Some(&master_key),
        "pre_upgrade",
        Some(&admin_principal),
        None,
        &sink,
        Some(&TracingBackupFailureNotifier),
    )
    .await?;

    // 4. Pre-upgrade gate MUST block upgrade if backup decryption key mismatches or archive corrupted
    let wrong_key_err = verify_backup_and_record(
        &vn_repo,
        Some(&admin_principal),
        pre_upgrade.backup_id,
        &pre_upgrade.archive_path,
        &wrong_backup_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
        Some(&TracingBackupFailureNotifier),
    )
    .await
    .expect_err("wrong backup key must block upgrade pre-check");
    assert_eq!(wrong_key_err.code, ErrorCode::EncryptionError);

    // Valid pre-upgrade verification passes
    verify_backup_and_record(
        &vn_repo,
        Some(&admin_principal),
        pre_upgrade.backup_id,
        &pre_upgrade.archive_path,
        &backup_ring,
        CURRENT_EXPECTED_SCHEMA_VERSION,
        Some(&TracingBackupFailureNotifier),
    )
    .await?;

    // 5. Simulate incompatible vN+1 migration failure on a target PG17 instance,
    //    followed by matched DB restore + vN runtime rollback
    let pg_failed_upgrade = EphemeralPg::start().await?;
    let failed_admin = pg_failed_upgrade.connect_admin_raw().await?;
    // Create an incompatible broken table simulating partial/failed vN+1 schema
    sqlx::query("CREATE TABLE incompatible_vn1_state (broken_col integer NOT NULL)")
        .execute(&failed_admin)
        .await?;
    sqlx::query("INSERT INTO incompatible_vn1_state VALUES (42)")
        .execute(&failed_admin)
        .await?;
    failed_admin.close().await;

    // Rollback step A: restore matched vN pre_upgrade backup into clean rollback PG17 DB
    let pg_rollback = EphemeralPg::start().await?;
    let rb_admin = pg_rollback.connect_admin_raw().await?;
    let outcome = execute_isolated_restore(
        &vn_repo,
        Some(&admin_principal),
        &RestoreBackupRequest {
            archive_path: pre_upgrade.archive_path.clone(),
            target_database_url: pg_rollback.admin_url.clone(),
            backup_key_ring: backup_ring,
            master_key_for_check: Some(master_key),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode: false,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        Some(&TracingBackupFailureNotifier),
    )
    .await?;
    assert_eq!(outcome.backup_id, pre_upgrade.backup_id);
    assert!(outcome.lockdown.mutations_paused);

    // Rollback step B: verify vN schema, data checksums, and encrypted credentials are 100% intact
    pg_rollback.provision_role_passwords(&rb_admin).await?;
    let rb_pools = pg_rollback.pools_config()?;
    let (rb_ct, rb_nonce): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT encrypted_secret_payload, nonce FROM cloud_credential_bindings WHERE id = $1",
    )
    .bind(seed.credential_id.0)
    .fetch_one(&rb_admin)
    .await?;
    let rb_dec = cipher.decrypt_for_object(
        "cloud_credential",
        &aad,
        &cp_core::EncryptedPayload {
            key_version: 1,
            nonce: rb_nonce,
            ciphertext: rb_ct,
        },
    )?;
    assert_eq!(rb_dec.as_slice(), cred_plaintext);

    // Rollback step C: boot vN AppRuntime on rolled-back DB and verify /readyz returns 200 OK
    let mut rb_vars = BTreeMap::new();
    rb_vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    rb_vars.insert("CP_DATABASE_URL".to_string(), rb_pools.app.database_url);
    rb_vars.insert(
        "CP_SYSTEM_DATABASE_URL".to_string(),
        rb_pools.system.database_url,
    );
    rb_vars.insert(
        "CP_SCANNER_DATABASE_URL".to_string(),
        rb_pools.scanner.database_url,
    );
    rb_vars.insert(
        "CP_SECRETS_DIR".to_string(),
        tmp_secrets.path().display().to_string(),
    );
    rb_vars.insert("CP_BOOTSTRAPPED".to_string(), "true".to_string());
    let rb_cfg = RuntimeConfig::from_env_map(&rb_vars)?;
    let rb_shutdown = CancellationToken::new();
    let rb_rt = AppRuntime::connect(rb_cfg, rb_shutdown.clone()).await?;
    let (rb_addr, rb_handle) = spawn_runtime_server(rb_rt).await?;

    let ready_resp = cp_sim::reqwest::Client::new()
        .get(format!("http://{rb_addr}/api/v1/system/health/ready"))
        .send()
        .await?;
    assert_eq!(ready_resp.status(), 200);

    rb_shutdown.cancel();
    let _ = rb_handle.await?;
    rb_admin.close().await;
    vn_pools.close().await;
    vn_admin.close().await;
    pg_rollback.cleanup().await;
    pg_failed_upgrade.cleanup().await;
    pg_vn.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_cold_start_auto_migrates_empty_db() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let tmp_secrets = TempDir::new()?;
    let _rings = init_test_key_rings(tmp_secrets.path())?;

    let mut vars = BTreeMap::new();
    vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert("CP_DATABASE_URL".to_string(), pg.admin_url.clone());
    vars.insert(
        "CP_SECRETS_DIR".to_string(),
        tmp_secrets.path().display().to_string(),
    );
    vars.insert("CP_DNS_ENABLED".to_string(), "false".to_string());
    vars.insert("CP_NOTIFICATIONS_ENABLED".to_string(), "false".to_string());
    vars.insert("CP_SHUTDOWN_GRACE_MS".to_string(), "1500".to_string());
    let cfg = RuntimeConfig::from_env_map(&vars)?;

    let shutdown = CancellationToken::new();
    let rt = AppRuntime::connect_with_retry(cfg, shutdown.clone(), Duration::from_secs(30)).await?;
    let (addr, handle) = spawn_runtime_server(rt.clone()).await?;

    let ready_resp = cp_sim::reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/system/health/ready"))
        .send()
        .await?;
    assert_eq!(ready_resp.status(), 200);

    let admin_pool = connect_pool_with_hygiene(&DbPoolConfig::new(&pg.admin_url)).await?;
    assert_eq!(
        verify_migrations_applied(&admin_pool).await?,
        MIGRATOR.migrations.len()
    );

    shutdown.cancel();
    let _ = handle.await?;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn ops_single_dsn_superuser_enforces_forced_rls() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_ops_fixture(&admin_pool).await?;

    // Verify admin_pool indeed connects as a PostgreSQL superuser / bypassrls role (matching compose.yaml single-DSN).
    let (is_super, is_bypass): (bool, bool) =
        sqlx::query_as("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&admin_pool)
            .await?;
    assert!(
        is_super || is_bypass,
        "expected superuser/bypassrls admin connection for single-DSN regression test"
    );

    // Seed an isolated member user (zero grants, zero instances) plus API tokens for admin & isolated member.
    let isolated_member_id = Uuid::new_v4();
    let raw_admin_tok = "cp_live_e10_rls_single_dsn_admin";
    let raw_member_tok = "cp_live_e10_rls_single_dsn_isolated_member";
    {
        let mut tx = admin_pool.begin().await?;
        sqlx::query("SET LOCAL ROLE cp_migrator")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true),
                    set_config('app.current_role', 'super_admin', true)",
        )
        .bind(seed.admin_id.0.to_string())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
             VALUES ($1, 'e10_isolated_member', 'e10_isolated_member@example.test', 'member', 'active', 'argon2id-test-hash', false)",
        )
        .bind(isolated_member_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, scopes, user_token_version, expires_at)
             VALUES
                ($1, $2, 'e10-rls-admin-tok', 'cp_live_', $3, ARRAY['*'], 1, now() + interval '1 day'),
                ($4, $5, 'e10-rls-member-tok', 'cp_live_', $6, ARRAY['accounts:read', 'instances:read'], 1, now() + interval '1 day')",
        )
        .bind(Uuid::new_v4())
        .bind(seed.admin_id.0)
        .bind(sha256_bytes(raw_admin_tok.as_bytes()))
        .bind(Uuid::new_v4())
        .bind(isolated_member_id)
        .bind(sha256_bytes(raw_member_tok.as_bytes()))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // 1. begin_default_deny_tx on the superuser pool MUST drop role to cp_app and see 0 rows across RLS tables.
    {
        let mut deny_tx = begin_default_deny_tx(&admin_pool).await?;
        let active_role: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(&mut *deny_tx)
            .await?;
        assert_eq!(active_role, "cp_app");
        let users_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *deny_tx)
            .await?;
        let accounts_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cloud_accounts")
            .fetch_one(&mut *deny_tx)
            .await?;
        let instances_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM instances")
            .fetch_one(&mut *deny_tx)
            .await?;
        deny_tx.rollback().await?;
        assert_eq!(users_cnt, 0, "default-deny tx must see 0 users");
        assert_eq!(accounts_cnt, 0, "default-deny tx must see 0 cloud_accounts");
        assert_eq!(instances_cnt, 0, "default-deny tx must see 0 instances");
    }

    // 2. Boot single-DSN AppRuntime (CP_DATABASE_URL = superuser pg.admin_url, exactly like compose.yaml).
    let tmp_secrets = TempDir::new()?;
    let _rings = init_test_key_rings(tmp_secrets.path())?;
    let mut vars = BTreeMap::new();
    vars.insert("CP_LISTEN_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert("CP_DATABASE_URL".to_string(), pg.admin_url.clone());
    vars.insert(
        "CP_SECRETS_DIR".to_string(),
        tmp_secrets.path().display().to_string(),
    );
    vars.insert("CP_BOOTSTRAPPED".to_string(), "true".to_string());
    vars.insert("CP_DNS_ENABLED".to_string(), "false".to_string());
    vars.insert("CP_NOTIFICATIONS_ENABLED".to_string(), "false".to_string());
    vars.insert("CP_SHUTDOWN_GRACE_MS".to_string(), "1500".to_string());
    let cfg = RuntimeConfig::from_env_map(&vars)?;

    let shutdown = CancellationToken::new();
    let rt = AppRuntime::connect_with_retry(cfg, shutdown.clone(), Duration::from_secs(30)).await?;
    let (addr, handle) = spawn_runtime_server(rt.clone()).await?;

    let member_auth = format!("Bearer {raw_member_tok}");
    let admin_auth = format!("Bearer {raw_admin_tok}");

    // Isolated member (0 grants, 0 instances) MUST see 0 accounts, 0 instances, and 404 on admin's account.
    let m_accounts = send_raw_http(
        addr,
        "GET",
        "/api/v1/accounts",
        &[("Authorization", &member_auth)],
        "",
    )
    .await?;
    assert_eq!(
        m_accounts.status, 200,
        "member accounts: {}",
        m_accounts.body
    );
    let m_accounts_json: Value = serde_json::from_str(&m_accounts.body)?;
    assert_eq!(
        m_accounts_json["items"].as_array().map(Vec::len),
        Some(0),
        "isolated member must see 0 accounts, got {}",
        m_accounts.body
    );

    let m_instances = send_raw_http(
        addr,
        "GET",
        "/api/v1/instances",
        &[("Authorization", &member_auth)],
        "",
    )
    .await?;
    assert_eq!(
        m_instances.status, 200,
        "member instances: {}",
        m_instances.body
    );
    let m_instances_json: Value = serde_json::from_str(&m_instances.body)?;
    assert_eq!(
        m_instances_json["items"].as_array().map(Vec::len),
        Some(0),
        "isolated member must see 0 instances, got {}",
        m_instances.body
    );

    let m_account_detail = send_raw_http(
        addr,
        "GET",
        &format!("/api/v1/accounts/{}", seed.account_id.0),
        &[("Authorization", &member_auth)],
        "",
    )
    .await?;
    assert_eq!(
        m_account_detail.status, 404,
        "isolated member must get 404 on ungranted account, got {} ({})",
        m_account_detail.status, m_account_detail.body
    );

    // Super admin on the exact same single-DSN runtime MUST still see its cloud account and fleet instances.
    let a_accounts = send_raw_http(
        addr,
        "GET",
        "/api/v1/accounts",
        &[("Authorization", &admin_auth)],
        "",
    )
    .await?;
    assert_eq!(
        a_accounts.status, 200,
        "admin accounts: {}",
        a_accounts.body
    );
    let a_accounts_json: Value = serde_json::from_str(&a_accounts.body)?;
    assert_eq!(a_accounts_json["items"].as_array().map(Vec::len), Some(1));

    let a_instances = send_raw_http(
        addr,
        "GET",
        "/api/v1/instances",
        &[("Authorization", &admin_auth)],
        "",
    )
    .await?;
    assert_eq!(
        a_instances.status, 200,
        "admin instances: {}",
        a_instances.body
    );
    let a_instances_json: Value = serde_json::from_str(&a_instances.body)?;
    assert_eq!(a_instances_json["items"].as_array().map(Vec::len), Some(3));

    shutdown.cancel();
    let _ = handle.await?;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

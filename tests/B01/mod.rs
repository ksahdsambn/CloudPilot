//! Stage B task B01 integration & unit test suite (`RT-01`, `OPS-01`).

use cloudpilot::runtime::{
    axum_get, build_runtime_router_with, build_shared_http_client, serve_on_listener, AppRuntime,
    Body, BudgetError, BudgetScope, CancellationToken, ConcurrencyBudgetConfig, ConcurrencyBudgets,
    HeaderMap, HeaderValue, HealthStatus, HttpClientConfig, InFlightTracker, Request, Router,
    RuntimeConfig, RuntimeError, StatusCode, TowerServiceExt, WorkLane,
};
use cp_core::{CoreError, ErrorCode, ErrorResponse, JobPriorityLane};
use sqlx::postgres::PgPoolOptions;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};

async fn spawn_test_server(
    runtime: Arc<AppRuntime>,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<anyhow::Result<cloudpilot::runtime::ShutdownReport>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move { serve_on_listener(listener, runtime, Some(tx)).await });
    let addr = rx.await.expect("receive bound address");
    (addr, handle)
}

#[test]
fn b01_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn runtime_config_loads_env_and_redacts_secrets() {
    let static_dir = tempfile::tempdir().expect("tempdir");
    let db_secret_dir = tempfile::tempdir().expect("tempdir");
    let db_url_file = db_secret_dir.path().join("db_url");
    std::fs::write(
        &db_url_file,
        "postgres://cp_app:super_secret_pw@postgres.internal:5432/cloudpilot\n",
    )
    .expect("write db url file");

    let mut env = BTreeMap::new();
    env.insert("CP_BIND_ADDR".into(), "127.0.0.1".into());
    env.insert("CP_PORT".into(), "18080".into());
    env.insert(
        "CP_TRUSTED_PROXIES".into(),
        "127.0.0.1,10.0.0.0/8,172.16.0.0/12".into(),
    );
    env.insert(
        "CP_DATABASE_URL_FILE".into(),
        db_url_file.to_string_lossy().to_string(),
    );
    env.insert("CP_DB_MAX_CONNECTIONS".into(), "48".into());
    env.insert("CP_DB_MIN_CONNECTIONS".into(), "4".into());
    env.insert("CP_DB_ACQUIRE_TIMEOUT_MS".into(), "2500".into());
    env.insert(
        "CP_STATIC_WEB_DIR".into(),
        static_dir.path().to_string_lossy().to_string(),
    );
    env.insert("CP_REQUEST_TIMEOUT_MS".into(), "12000".into());
    env.insert("CP_HTTP_CONNECT_TIMEOUT_MS".into(), "3000".into());
    env.insert("CP_HTTP_REQUEST_TIMEOUT_MS".into(), "9000".into());
    env.insert("CP_MAX_CONCURRENT_REQUESTS".into(), "256".into());
    env.insert("CP_BUDGET_INTERACTIVE".into(), "32".into());
    env.insert("CP_BUDGET_BACKGROUND".into(), "12".into());
    env.insert("CP_BUDGET_PROTECTION_RESERVE".into(), "6".into());
    env.insert("CP_BUDGET_PER_ACCOUNT".into(), "6".into());
    env.insert("CP_BUDGET_PER_ACCOUNT_REGION".into(), "3".into());
    env.insert("CP_SHUTDOWN_GRACE_MS".into(), "4500".into());
    env.insert("CP_BOOTSTRAPPED".into(), "true".into());
    env.insert("CP_DNS_ENABLED".into(), "false".into());
    env.insert("CP_NOTIFICATIONS_ENABLED".into(), "false".into());
    env.insert("CP_PUBLIC_BASE_URL".into(), "https://cp.example.com".into());

    let cfg = RuntimeConfig::from_env_map(&env).expect("valid config");
    assert_eq!(
        cfg.listen_addr,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 18080))
    );
    assert_eq!(cfg.trusted_proxies.len(), 3);
    assert!(cfg.require_db_for_readiness);
    assert_eq!(cfg.db_max_connections, 48);
    assert_eq!(cfg.db_min_connections, 4);
    assert_eq!(cfg.db_acquire_timeout, Duration::from_millis(2500));
    assert_eq!(cfg.request_timeout, Duration::from_millis(12000));
    assert_eq!(cfg.http_client_connect_timeout, Duration::from_millis(3000));
    assert_eq!(cfg.http_client_request_timeout, Duration::from_millis(9000));
    assert_eq!(cfg.max_concurrent_requests, 256);
    assert_eq!(cfg.budgets.interactive_limit, 32);
    assert_eq!(cfg.budgets.background_collection_limit, 12);
    assert_eq!(cfg.budgets.protection_priority_limit, 6);
    assert_eq!(cfg.budgets.per_account_limit, 6);
    assert_eq!(cfg.budgets.per_account_region_limit, 3);
    assert_eq!(cfg.shutdown_grace, Duration::from_millis(4500));
    assert!(cfg.bootstrapped);
    assert!(!cfg.dns_enabled);
    assert!(!cfg.notifications_enabled);

    let debug_str = format!("{cfg:?}");
    assert!(!debug_str.contains("super_secret_pw"));
    assert!(debug_str.contains("***"));
}

#[test]
fn runtime_config_trusted_proxy_ip_resolution() {
    let mut env = BTreeMap::new();
    env.insert("CP_TRUSTED_PROXIES".into(), "10.0.0.0/8,127.0.0.1".into());
    let cfg = RuntimeConfig::from_env_map(&env).expect("valid config");

    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.42, 10.2.3.4"),
    );

    let from_trusted = cfg.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), &headers);
    assert_eq!(from_trusted, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)));

    let from_untrusted = cfg.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), &headers);
    assert_eq!(from_untrusted, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
}

#[test]
fn runtime_config_rejects_invalid_inputs() {
    let bad_cases: Vec<(&str, &str)> = vec![
        ("CP_LISTEN_ADDR", "not-an-addr"),
        ("CP_TRUSTED_PROXIES", "999.999.999.999/24"),
        ("CP_DATABASE_URL", "mysql://user:pw@localhost:3306/db"),
        ("CP_PUBLIC_BASE_URL", "ftp://cp.example.com"),
        ("CP_MAX_CONCURRENT_REQUESTS", "0"),
        ("CP_BUDGET_INTERACTIVE", "0"),
        ("CP_BUDGET_BACKGROUND", "0"),
        ("CP_BUDGET_PROTECTION_RESERVE", "0"),
        ("CP_SHUTDOWN_GRACE_MS", "0"),
        ("CP_REQUEST_TIMEOUT_MS", "0"),
        ("CP_REQUIRE_DB_FOR_READINESS", "true"),
        (
            "CP_STATIC_WEB_DIR",
            "/definitely/missing/cloudpilot_static_dir_xyz",
        ),
    ];

    for (k, v) in bad_cases {
        let mut env = BTreeMap::new();
        env.insert(k.to_string(), v.to_string());
        let err =
            RuntimeConfig::from_env_map(&env).expect_err(&format!("expected error for {k}={v}"));
        let core_err: CoreError = err.into();
        assert_eq!(core_err.code, ErrorCode::ValidationError);
    }

    let mut conflict = BTreeMap::new();
    conflict.insert("CP_LISTEN_ADDR".into(), "127.0.0.1:8080".into());
    conflict.insert("CP_PORT".into(), "9090".into());
    assert!(RuntimeConfig::from_env_map(&conflict).is_err());

    let mut region_gt_acct = BTreeMap::new();
    region_gt_acct.insert("CP_BUDGET_PER_ACCOUNT".into(), "2".into());
    region_gt_acct.insert("CP_BUDGET_PER_ACCOUNT_REGION".into(), "5".into());
    assert!(RuntimeConfig::from_env_map(&region_gt_acct).is_err());

    let mut min_gt_max = BTreeMap::new();
    min_gt_max.insert("CP_DB_MIN_CONNECTIONS".into(), "20".into());
    min_gt_max.insert("CP_DB_MAX_CONNECTIONS".into(), "10".into());
    assert!(RuntimeConfig::from_env_map(&min_gt_max).is_err());
}

#[tokio::test]
async fn concurrency_budgets_isolate_interactive_from_background_and_bound_account_region() {
    let budgets = ConcurrencyBudgets::new(ConcurrencyBudgetConfig {
        interactive_limit: 4,
        background_collection_limit: 2,
        protection_priority_limit: 2,
        per_account_limit: 2,
        per_account_region_limit: 1,
        max_waiters_per_lane: 8,
        acquire_timeout: Duration::from_millis(50),
    });

    let bg1 = budgets
        .try_acquire(
            WorkLane::BackgroundCollection,
            BudgetScope::account_region("111111111111", "us-east-1"),
        )
        .expect("bg1");
    let bg2 = budgets
        .try_acquire(
            WorkLane::BackgroundCollection,
            BudgetScope::account_region("222222222222", "us-east-1"),
        )
        .expect("bg2");

    let bg3_err = budgets
        .try_acquire(
            WorkLane::BackgroundCollection,
            BudgetScope::account_region("333333333333", "us-east-1"),
        )
        .expect_err("background global budget saturated");
    assert!(matches!(bg3_err, BudgetError::Overloaded { .. }));

    let int1 = budgets
        .try_acquire(
            WorkLane::Interactive,
            BudgetScope::account_region("333333333333", "us-east-1"),
        )
        .expect("interactive isolated from background");
    let prot1 = budgets
        .try_acquire(
            WorkLane::ProtectionPriority,
            BudgetScope::account_region("444444444444", "us-east-1"),
        )
        .expect("protection isolated from background");

    let region_err = budgets
        .try_acquire(
            WorkLane::Interactive,
            BudgetScope::account_region("333333333333", "us-east-1"),
        )
        .expect_err("per-(account, region) limit 1");
    assert!(matches!(
        region_err,
        BudgetError::Overloaded {
            scope: "per_account_region",
            ..
        }
    ));

    let int2 = budgets
        .try_acquire(
            WorkLane::Interactive,
            BudgetScope::account_region("333333333333", "eu-west-1"),
        )
        .expect("different region on same account");

    let acct_err = budgets
        .try_acquire(
            WorkLane::Interactive,
            BudgetScope::account_region("333333333333", "ap-northeast-1"),
        )
        .expect_err("per_account limit 2");
    assert!(matches!(
        acct_err,
        BudgetError::Overloaded {
            scope: "per_account",
            ..
        }
    ));

    let invalid_scope = budgets
        .try_acquire(
            WorkLane::Interactive,
            BudgetScope {
                account_id: None,
                region: Some("us-east-1"),
            },
        )
        .expect_err("region requires account_id");
    assert!(matches!(invalid_scope, BudgetError::InvalidScope(_)));

    drop((bg1, bg2, int1, int2, prot1));
    let snap = budgets.snapshot();
    assert_eq!(snap.background_collection.active, 0);
    assert_eq!(snap.interactive.active, 0);
    assert_eq!(snap.protection_priority.active, 0);
    assert!(snap.background_collection.rejected_total >= 1);
    assert!(snap.interactive.rejected_total >= 3);
}

#[tokio::test]
async fn concurrency_budgets_protection_priority_preempts_queued_background_waiters() {
    let budgets = ConcurrencyBudgets::new(ConcurrencyBudgetConfig {
        interactive_limit: 8,
        background_collection_limit: 8,
        protection_priority_limit: 4,
        per_account_limit: 1,
        per_account_region_limit: 1,
        max_waiters_per_lane: 16,
        acquire_timeout: Duration::from_secs(2),
    });

    let holder = budgets
        .try_acquire(
            WorkLane::BackgroundCollection,
            BudgetScope::account("999988887777"),
        )
        .expect("initial holder");

    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let mut bg_handles = Vec::new();
    for _ in 0..3 {
        let b = Arc::clone(&budgets);
        let ord = Arc::clone(&order);
        bg_handles.push(tokio::spawn(async move {
            let _permit = b
                .acquire(
                    WorkLane::BackgroundCollection,
                    BudgetScope::account("999988887777"),
                )
                .await
                .expect("bg acquire");
            ord.lock().await.push("background");
        }));
    }

    tokio::time::sleep(Duration::from_millis(30)).await;

    let prot_handle = {
        let b = Arc::clone(&budgets);
        let ord = Arc::clone(&order);
        tokio::spawn(async move {
            let _permit = b
                .acquire(
                    WorkLane::from(JobPriorityLane::ProtectionCritical),
                    BudgetScope::account("999988887777"),
                )
                .await
                .expect("protection acquire");
            ord.lock().await.push("protection");
        })
    };

    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(holder);

    prot_handle.await.expect("prot task join");
    for h in bg_handles {
        h.await.expect("bg task join");
    }

    let recorded = order.lock().await.clone();
    assert_eq!(
        recorded,
        vec!["protection", "background", "background", "background"]
    );
    let snap = budgets.snapshot();
    assert!(snap.protection_preemptions_total >= 1);
}

#[tokio::test]
async fn concurrency_budgets_reject_queue_overload_and_timeout_without_permit_leak() {
    let budgets = ConcurrencyBudgets::new(ConcurrencyBudgetConfig {
        interactive_limit: 1,
        background_collection_limit: 1,
        protection_priority_limit: 1,
        per_account_limit: 1,
        per_account_region_limit: 1,
        max_waiters_per_lane: 1,
        acquire_timeout: Duration::from_millis(60),
    });

    let held = budgets
        .try_acquire(WorkLane::Interactive, BudgetScope::global())
        .expect("held");

    let b1 = Arc::clone(&budgets);
    let waiter = tokio::spawn(async move {
        b1.acquire(WorkLane::Interactive, BudgetScope::global())
            .await
    });
    tokio::time::sleep(Duration::from_millis(15)).await;

    let err2 = budgets
        .acquire(WorkLane::Interactive, BudgetScope::global())
        .await
        .expect_err("queue overloaded");
    assert!(matches!(err2, BudgetError::Overloaded { .. }));
    let core_err: CoreError = err2.into();
    assert_eq!(core_err.code, ErrorCode::RateLimited);

    let err1 = waiter.await.expect("join").expect_err("timed out");
    assert!(matches!(err1, BudgetError::Timeout { .. }));

    drop(held);

    let reacquired = budgets
        .try_acquire(WorkLane::Interactive, BudgetScope::global())
        .expect("permit must not leak after timeout");
    drop(reacquired);
}

#[tokio::test]
async fn shared_http_client_disables_redirects_and_enforces_timeouts() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("addr");

    let server_task = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /redirect ") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/ssrf\r\nContent-Length: 0\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if req.starts_with("GET /slow ") {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let client = build_shared_http_client(&HttpClientConfig {
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_millis(120),
        ..HttpClientConfig::default()
    })
    .expect("build shared reqwest client");

    let ok_resp = client
        .get(format!("http://{addr}/ok"))
        .send()
        .await
        .expect("ok request");
    assert_eq!(ok_resp.status(), StatusCode::OK);

    let redir_resp = client
        .get(format!("http://{addr}/redirect"))
        .send()
        .await
        .expect("redirect response returned directly");
    assert_eq!(redir_resp.status(), StatusCode::FOUND);

    let slow_err = client
        .get(format!("http://{addr}/slow"))
        .send()
        .await
        .expect_err("slow request should timeout");
    assert!(slow_err.is_timeout());

    server_task.abort();
}

#[tokio::test]
async fn http_health_ready_metrics_and_uninitialized_gate() {
    let static_dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        static_dir.path().join("index.html"),
        "<!doctype html><html><body>CloudPilot</body></html>",
    )
    .expect("write index.html");

    let cfg = RuntimeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        static_web_dir: Some(static_dir.path().to_path_buf()),
        bootstrapped: false,
        dns_enabled: false,
        notifications_enabled: false,
        shutdown_grace: Duration::from_secs(2),
        ..RuntimeConfig::default()
    };
    let shutdown = CancellationToken::new();
    let runtime = AppRuntime::new_without_db(cfg, shutdown.clone()).expect("runtime");
    let (addr, server_handle) = spawn_test_server(Arc::clone(&runtime)).await;
    let client = build_shared_http_client(&HttpClientConfig::default()).expect("client");

    // 1. /healthz returns 200 OK with X-Request-Id and disabled optional modules reported
    let health = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("healthz");
    assert_eq!(health.status(), StatusCode::OK);
    assert!(health
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("req_")));
    let health_body: HealthStatus = health.json().await.expect("health json");
    assert_eq!(health_body.status, "ok");
    assert!(!health_body.bootstrapped);
    assert_eq!(
        health_body.checks.get("dns").map(String::as_str),
        Some("disabled")
    );
    assert_eq!(
        health_body.checks.get("notifications").map(String::as_str),
        Some("disabled")
    );

    // 2. /readyz allows ready when uninitialized per OPS-01 and marks mode=uninitialized
    let ready = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz");
    assert_eq!(ready.status(), StatusCode::OK);
    let ready_body: HealthStatus = ready.json().await.expect("ready json");
    assert_eq!(ready_body.status, "ok");
    assert!(!ready_body.bootstrapped);
    assert_eq!(
        ready_body.checks.get("bootstrap").map(String::as_str),
        Some("uninitialized")
    );
    assert_eq!(
        ready_body.checks.get("mode").map(String::as_str),
        Some("uninitialized")
    );

    // 3. Uninitialized gate blocks general /api/v1/* endpoints with 503 NOT_BOOTSTRAPPED
    let gated = client
        .get(format!("http://{addr}/api/v1/instances"))
        .header("x-request-id", "req_test_custom_123")
        .send()
        .await
        .expect("gated endpoint");
    assert_eq!(gated.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        gated
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some("req_test_custom_123")
    );
    let err_body: ErrorResponse = gated.json().await.expect("error json");
    assert_eq!(err_body.code, "NOT_BOOTSTRAPPED");
    assert_eq!(err_body.request_id, "req_test_custom_123");

    let api_ready = client
        .get(format!("http://{addr}/api/v1/system/health/ready"))
        .send()
        .await
        .expect("api ready");
    assert_eq!(api_ready.status(), StatusCode::OK);

    // 4. Static web dir + path traversal rejection (both raw .. and encoded %2e%2e)
    let index = client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .expect("static index");
    assert_eq!(index.status(), StatusCode::OK);
    assert!(index.text().await.unwrap().contains("CloudPilot"));

    let mut raw_stream = TcpStream::connect(addr).await.expect("connect raw tcp");
    raw_stream
        .write_all(b"GET /../Cargo.toml HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write raw traversal");
    let mut raw_resp = String::new();
    raw_stream
        .read_to_string(&mut raw_resp)
        .await
        .expect("read raw traversal");
    assert!(
        raw_resp.starts_with("HTTP/1.1 403 "),
        "expected 403 for raw path traversal, got:\n{raw_resp}"
    );

    let mut encoded_stream = TcpStream::connect(addr).await.expect("connect encoded tcp");
    encoded_stream
        .write_all(
            b"GET /%2e%2e/Cargo.toml HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write encoded traversal");
    let mut encoded_resp = String::new();
    encoded_stream
        .read_to_string(&mut encoded_resp)
        .await
        .expect("read encoded traversal");
    assert!(
        encoded_resp.starts_with("HTTP/1.1 403 "),
        "expected 403 for encoded path traversal, got:\n{encoded_resp}"
    );

    // 5. Transition to bootstrapped=true opens normal mode
    runtime.set_bootstrapped(true);
    let ready_after = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz after bootstrap");
    assert_eq!(ready_after.status(), StatusCode::OK);
    let ready_after_body: HealthStatus = ready_after.json().await.expect("json");
    assert!(ready_after_body.bootstrapped);
    assert_eq!(
        ready_after_body.checks.get("mode").map(String::as_str),
        Some("normal")
    );

    // 6. /metrics returns Prometheus text and JSON formats with runtime & operational metrics
    runtime.metrics.set_queue_depth(7);
    runtime.metrics.inc_cloud_throttled();
    runtime.metrics.inc_breaker_trips();
    runtime.metrics.inc_notification_failures();
    runtime
        .metrics
        .set_last_backup_timestamp_seconds(1_767_177_600);

    let prom_resp = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .expect("prom metrics");
    assert_eq!(prom_resp.status(), StatusCode::OK);
    let prom_text = prom_resp.text().await.expect("prom text");
    for expected_metric in [
        "cloudpilot_up 1",
        "cloudpilot_bootstrapped 1",
        "cloudpilot_http_requests_total",
        "cloudpilot_http_request_duration_ms_bucket",
        "cloudpilot_db_pool_connections_size",
        "cloudpilot_budget_active",
        "cloudpilot_queue_depth 7",
        "cloudpilot_cloud_throttled_total 1",
        "cloudpilot_breaker_trips_total 1",
        "cloudpilot_notification_failures_total 1",
        "cloudpilot_last_backup_timestamp_seconds 1767177600",
    ] {
        assert!(
            prom_text.contains(expected_metric),
            "missing metric '{expected_metric}' in:\n{prom_text}"
        );
    }

    let json_metrics: serde_json::Value = client
        .get(format!("http://{addr}/metrics?format=json"))
        .send()
        .await
        .expect("json metrics")
        .json()
        .await
        .expect("metrics json");
    assert_eq!(json_metrics["bootstrapped"], true);
    assert_eq!(json_metrics["tasks"]["queue_depth"], 7);

    shutdown.cancel();
    let report = server_handle
        .await
        .expect("join server")
        .expect("clean shutdown");
    assert!(report.drained_cleanly);
}

#[tokio::test]
async fn readyz_returns_503_when_db_required_or_unreachable() {
    // Case A: database_url configured & require_db_for_readiness = true, but no pool connected
    let cfg = RuntimeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        database_url: Some("postgres://postgres:pw@127.0.0.1:1/cloudpilot".into()),
        require_db_for_readiness: true,
        ..RuntimeConfig::default()
    };
    let shutdown = CancellationToken::new();
    let rt = AppRuntime::new_without_db(cfg, shutdown.clone()).expect("runtime");
    let (addr, handle) = spawn_test_server(Arc::clone(&rt)).await;
    let client = build_shared_http_client(&HttpClientConfig::default()).expect("client");

    let live = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("healthz");
    assert_eq!(live.status(), StatusCode::OK);

    let ready = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz");
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: HealthStatus = ready.json().await.expect("json");
    assert_eq!(body.status, "unhealthy");
    assert_eq!(
        body.checks.get("database").map(String::as_str),
        Some("unavailable")
    );

    shutdown.cancel();
    let _ = handle.await;

    // Case B: lazy PgPool pointing to closed port 127.0.0.1:1 fails SELECT 1
    let unreachable_pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(100))
        .connect_lazy("postgres://postgres:pw@127.0.0.1:1/cloudpilot")
        .expect("lazy pool");

    let cfg2 = RuntimeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        database_url: Some("postgres://postgres:pw@127.0.0.1:1/cloudpilot".into()),
        db_acquire_timeout: Duration::from_millis(150),
        require_db_for_readiness: true,
        bootstrapped: true,
        ..RuntimeConfig::default()
    };
    let shutdown2 = CancellationToken::new();
    let rt2 = AppRuntime::with_db_pool(cfg2, Some(unreachable_pool), shutdown2.clone())
        .expect("runtime with lazy pool");
    let (addr2, handle2) = spawn_test_server(Arc::clone(&rt2)).await;

    let ready2 = client
        .get(format!("http://{addr2}/readyz"))
        .send()
        .await
        .expect("readyz2");
    assert_eq!(ready2.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body2: HealthStatus = ready2.json().await.expect("json2");
    assert_eq!(
        body2.checks.get("database").map(String::as_str),
        Some("unavailable")
    );

    shutdown2.cancel();
    let _ = handle2.await;
}

#[tokio::test]
async fn graceful_shutdown_drains_in_flight_tasks_and_rejects_new_tasks() {
    let cfg = RuntimeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace: Duration::from_millis(600),
        ..RuntimeConfig::default()
    };
    let shutdown = CancellationToken::new();
    let runtime = AppRuntime::new_without_db(cfg, shutdown.clone()).expect("runtime");
    let (addr, server_handle) = spawn_test_server(Arc::clone(&runtime)).await;

    let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let completed_clone = Arc::clone(&completed);
    let task_handle = runtime
        .spawn_tracked_task(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            completed_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        })
        .expect("spawn tracked task");

    runtime.begin_shutdown();
    let rejected = runtime.try_begin_task();
    assert_eq!(rejected.unwrap_err(), RuntimeError::ShuttingDown);

    let client = build_shared_http_client(&HttpClientConfig::default()).expect("client");
    if let Ok(resp) = client.get(format!("http://{addr}/readyz")).send().await {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    let report = server_handle
        .await
        .expect("join server")
        .expect("shutdown report");
    task_handle.await.expect("task join");
    assert!(completed.load(std::sync::atomic::Ordering::SeqCst));
    assert!(report.drained_cleanly);
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test]
async fn graceful_shutdown_enforces_bounded_grace_timeout() {
    let cfg = RuntimeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace: Duration::from_millis(90),
        ..RuntimeConfig::default()
    };
    let shutdown = CancellationToken::new();
    let runtime = AppRuntime::new_without_db(cfg, shutdown.clone()).expect("runtime");
    let (_addr, server_handle) = spawn_test_server(Arc::clone(&runtime)).await;

    let _stuck = runtime
        .spawn_tracked_task(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
        })
        .expect("spawn stuck task");

    let start = Instant::now();
    runtime.begin_shutdown();
    let report = server_handle
        .await
        .expect("join server")
        .expect("shutdown report");
    let elapsed = start.elapsed();

    assert!(!report.drained_cleanly);
    assert_eq!(report.remaining_tasks, 1);
    assert!(
        elapsed < Duration::from_millis(350),
        "shutdown exceeded bounded grace window: {elapsed:?}"
    );
}

#[test]
fn runtime_config_supports_compose_env_aliases() {
    let static_dir = tempfile::tempdir().expect("tempdir");
    let sec_dir = tempfile::tempdir().expect("tempdir");
    let pw_file = sec_dir.path().join("db_password");
    std::fs::write(&pw_file, "p@ss:word/1\n").expect("write pw file");

    let mut env = BTreeMap::new();
    env.insert(
        "CP_STATIC_DIR".into(),
        static_dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "CP_PUBLIC_ORIGIN".into(),
        "https://panel.example.org".into(),
    );
    env.insert("CP_DB_HOST".into(), "postgres".into());
    env.insert("CP_DB_PORT".into(), "5433".into());
    env.insert("CP_DB_NAME".into(), "cp_prod".into());
    env.insert("CP_DB_USER".into(), "cp_app".into());
    env.insert(
        "CP_DB_PASSWORD_FILE".into(),
        pw_file.to_string_lossy().to_string(),
    );

    let cfg = RuntimeConfig::from_env_map(&env).expect("valid alias config");
    assert_eq!(cfg.static_web_dir, Some(static_dir.path().to_path_buf()));
    assert_eq!(
        cfg.public_base_url.as_deref(),
        Some("https://panel.example.org")
    );
    assert!(cfg.require_db_for_readiness);
    let url = cfg.database_url.as_deref().expect("assembled db url");
    assert!(url.starts_with("postgres://cp_app:"));
    assert!(url.ends_with("@postgres:5433/cp_prod"));
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("p%40ss"));
    assert!(!dbg.contains("word"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_tracker_wait_until_zero_has_no_lost_wakeup_race() {
    let tracker = Arc::new(InFlightTracker::default());
    for _ in 0..500 {
        let g1 = tracker.enter();
        let g2 = tracker.enter();
        let h1 = tokio::spawn(async move {
            tokio::task::yield_now().await;
            drop(g1);
        });
        let h2 = tokio::spawn(async move {
            drop(g2);
        });
        tokio::time::timeout(Duration::from_millis(500), tracker.wait_until_zero())
            .await
            .expect("wait_until_zero must never miss wakeup");
        h1.await.expect("h1 join");
        h2.await.expect("h2 join");
        assert_eq!(tracker.count(), 0);
    }
}

#[tokio::test]
async fn http_in_flight_gauge_recovers_when_request_future_is_cancelled() {
    let cfg = RuntimeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        bootstrapped: true,
        request_timeout: Duration::from_secs(30),
        ..RuntimeConfig::default()
    };
    let shutdown = CancellationToken::new();
    let runtime = AppRuntime::new_without_db(cfg, shutdown).expect("runtime");

    let entered = Arc::new(tokio::sync::Notify::new());
    let entered_handler = Arc::clone(&entered);

    let extra = Router::new().route(
        "/test/hang",
        axum_get(move || {
            let notify = Arc::clone(&entered_handler);
            async move {
                notify.notify_one();
                std::future::pending::<StatusCode>().await
            }
        }),
    );

    let app = build_runtime_router_with(Arc::clone(&runtime), extra);
    let req_task = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/test/hang")
            .body(Body::empty())
            .expect("build request");
        let _ = app.oneshot(req).await;
    });

    entered.notified().await;
    assert_eq!(runtime.metrics.http_in_flight(), 1);
    assert_eq!(runtime.in_flight_task_count(), 1);

    // Cancel the in-flight request future mid-flight
    req_task.abort();
    let _ = req_task.await;

    assert_eq!(
        runtime.metrics.http_in_flight(),
        0,
        "http_in_flight leaked after request future cancellation"
    );
    assert_eq!(
        runtime.in_flight_task_count(),
        0,
        "in_flight_tasks leaked after request future cancellation"
    );
}

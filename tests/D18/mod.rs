//! Stage D task D18 integration test suite (`MSG-01`: Bark push notification adapter).

use chrono::Utc;
use cp_core::{
    CoreError, CoreResult, ErrorCode, NotificationChannel, NotificationChannelKind,
    NotificationMessage, NotificationSeverity, UserId,
};
use cp_http::common::axum::{
    extract::State,
    http::{header::LOCATION, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use cp_http::common::{serve_listener, AppState};
use cp_http::routes::d18::{
    build_bark_channel, extract_bark_secret_payload, mask_bark_channel_target,
    parse_bark_channel_config, public_bark_config_json, reconstruct_bark_channel_config, router,
    test_bark_channel_delivery, validate_bark_channel_egress,
};
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::{
    DnsResolver, EgressAllowlistEntry, EgressAllowlistPurpose, PolicyEgressValidator,
};
use cp_providers::messaging::bark::{
    build_bark_push_payload, decrypt_bark_payload, BarkChannel, BarkChannelConfig,
    BarkEncryptedInnerPayload, BarkEncryptedPushRequest, BarkEncryptionConfig, BarkPushPayload,
};
use cp_sim::http_mock::HttpFault;
use cp_sim::messaging_mocks::MockBarkServer;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;

fn test_loopback_validator() -> Arc<PolicyEgressValidator> {
    Arc::new(
        PolicyEgressValidator::default()
            .with_test_loopback_allowed(true)
            .with_test_http_allowed(true),
    )
}

fn sample_message(severity: NotificationSeverity) -> NotificationMessage {
    NotificationMessage {
        event_id: "evt_d18_001".to_string(),
        delivery_id: "del_d18_001".to_string(),
        dedup_key: "evt_d18_001:bark".to_string(),
        timestamp: Utc::now(),
        category: "traffic".to_string(),
        severity,
        title: "CloudPilot Traffic Alert".to_string(),
        summary: "Instance web-prod-01 exceeded 90% monthly transfer.".to_string(),
        beneficiary_user_id: Some(UserId::new_v4()),
        resource: Some(json!({"instance_id": "inst_01", "name": "web-prod-01"})),
        details: json!({"used_percent": 92}),
        action_url: Some("https://panel.example.com/instances/inst_01".to_string()),
    }
}

#[derive(Clone, Debug)]
struct FixedDnsResolver {
    addrs: Vec<SocketAddr>,
}

#[cp_http::common::async_trait]
impl DnsResolver for FixedDnsResolver {
    async fn resolve(&self, _host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
        Ok(self
            .addrs
            .iter()
            .map(|a| SocketAddr::new(a.ip(), port))
            .collect())
    }
}

#[tokio::test]
async fn bark_post_json_payload_and_url_hygiene() {
    let server = MockBarkServer::start().await;
    let secret_key = "bark_dk_secret_alpha_9911";

    let mut cfg = BarkChannelConfig::with_server_url(server.base_url(), secret_key);
    cfg.group = Some("ProdOps".to_string());
    cfg.sound = Some("alarm".to_string());

    let channel = BarkChannel::new(cfg, test_loopback_validator()).expect("build BarkChannel");
    assert_eq!(channel.kind(), NotificationChannelKind::Bark);

    let ping_receipt = channel.test_connection().await.expect("ping succeeds");
    assert!(ping_receipt.accepted);
    assert_eq!(ping_receipt.message.as_deref(), Some("pong"));

    let msg = sample_message(NotificationSeverity::High);
    let receipt = channel.send(&msg).await.expect("push succeeds");
    assert!(receipt.accepted);
    assert_eq!(receipt.receipt_id, "bark:del_d18_001");

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 2);

    // Ping request: GET /ping with zero device_key in URL or query
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].path, "/ping");
    assert!(reqs[0].query.is_none());
    assert!(!reqs[0].path.contains(secret_key));

    // Push request: POST /push with JSON body {device_key, title, body, group, level, sound, url}
    let push_req = &reqs[1];
    assert_eq!(push_req.method, "POST");
    assert_eq!(push_req.path, "/push");
    assert!(push_req.query.is_none());
    assert!(!push_req.path.contains(secret_key));
    assert_eq!(
        push_req.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );

    let body_json = push_req
        .body_json
        .as_ref()
        .expect("JSON push body must be recorded");
    assert_eq!(body_json["device_key"], secret_key);
    assert_eq!(body_json["title"], "CloudPilot Traffic Alert");
    assert_eq!(
        body_json["body"],
        "Instance web-prod-01 exceeded 90% monthly transfer."
    );
    assert_eq!(body_json["group"], "ProdOps");
    assert_eq!(body_json["level"], "timeSensitive");
    assert_eq!(body_json["sound"], "alarm");
    assert_eq!(
        body_json["url"],
        "https://panel.example.com/instances/inst_01"
    );

    let typed_payload: BarkPushPayload =
        serde_json::from_slice(&push_req.body_bytes).expect("deserialize BarkPushPayload");
    assert_eq!(typed_payload.device_key, secret_key);
    assert_eq!(typed_payload.level, "timeSensitive");
}

#[tokio::test]
async fn bark_severity_to_level_mapping() {
    let server = MockBarkServer::start().await;
    let cfg = BarkChannelConfig::with_server_url(server.base_url(), "dk_severity_test_01");
    let channel = BarkChannel::new(cfg, test_loopback_validator()).expect("build BarkChannel");

    let cases = [
        (NotificationSeverity::Critical, "critical"),
        (NotificationSeverity::High, "timeSensitive"),
        (NotificationSeverity::Warning, "active"),
        (NotificationSeverity::Info, "active"),
    ];

    for (severity, expected_level) in cases {
        let msg = sample_message(severity);
        channel.send(&msg).await.expect("send succeeds");
        let reqs = server.recorded_requests();
        let last = reqs.last().expect("recorded request");
        let json = last.body_json.as_ref().expect("json body");
        assert_eq!(
            json["level"], expected_level,
            "severity {severity:?} must map to Bark level {expected_level}"
        );
    }
}

#[tokio::test]
async fn bark_optional_aes_cbc_and_gcm_encryption() {
    let server = MockBarkServer::start().await;
    let secret_key = "dk_encrypted_secret_777";

    for (alg_name, enc_key, static_iv) in [
        ("aes-128-cbc", "1234567890abcdef", Some("abcdef1234567890")),
        ("aes-256-cbc", "1234567890abcdef1234567890abcdef", None),
        ("aes-128-gcm", "1234567890abcdef", Some("nonce1234567")),
        ("aes-256-gcm", "1234567890abcdef1234567890abcdef", None),
    ] {
        server.inject_fault(HttpFault::DelayMs { delay_ms: 1 });
        let raw_cfg = json!({
            "server_url": server.base_url(),
            "device_key": secret_key,
            "group": "SecOps",
            "sound": "minuet",
            "encryption": {
                "algorithm": alg_name,
                "key": enc_key,
                "iv": static_iv,
            }
        });
        let cfg = parse_bark_channel_config(&raw_cfg).expect("parse encrypted Bark config");
        let enc_cfg: BarkEncryptionConfig = cfg.encryption.clone().expect("encryption present");

        let channel = BarkChannel::new(cfg, test_loopback_validator()).expect("build BarkChannel");
        let msg = sample_message(NotificationSeverity::Critical);
        channel.send(&msg).await.expect("encrypted push succeeds");

        let reqs = server.recorded_requests();
        let last = reqs.last().expect("recorded request");
        let body_str = String::from_utf8_lossy(&last.body_bytes);
        assert!(
            !body_str.contains("CloudPilot Traffic Alert"),
            "plaintext title must not appear in encrypted Bark POST"
        );
        assert!(
            !body_str.contains("web-prod-01"),
            "plaintext body must not appear in encrypted Bark POST"
        );

        let outer: BarkEncryptedPushRequest =
            serde_json::from_slice(&last.body_bytes).expect("outer encrypted JSON");
        assert_eq!(outer.device_key, secret_key);

        let decrypted =
            decrypt_bark_payload(&enc_cfg, &outer.ciphertext, &outer.iv).expect("decrypt Bark");
        let inner: BarkEncryptedInnerPayload =
            serde_json::from_slice(&decrypted).expect("inner JSON");
        assert_eq!(inner.title, "CloudPilot Traffic Alert");
        assert_eq!(
            inner.body,
            "Instance web-prod-01 exceeded 90% monthly transfer."
        );
        assert_eq!(inner.group.as_deref(), Some("SecOps"));
        assert_eq!(inner.level, "critical");
        assert_eq!(inner.sound.as_deref(), Some("minuet"));
        assert_eq!(
            inner.url.as_deref(),
            Some("https://panel.example.com/instances/inst_01")
        );
    }
}

#[tokio::test]
async fn bark_ssrf_rejects_private_loopback_metadata_and_unallowlisted_http() {
    let prod_validator = Arc::new(PolicyEgressValidator::default());

    let blocked_urls = [
        "https://127.0.0.1/push",
        "https://localhost/push",
        "https://[::1]/push",
        "https://169.254.169.254/latest/meta-data",
        "https://169.254.170.2/v2/credentials",
        "https://100.100.100.200/latest/meta-data",
        "https://10.0.0.5:8080/push",
        "https://172.16.4.10/push",
        "https://192.168.1.50/push",
        "http://93.184.216.34/push",
    ];

    for bad_url in blocked_urls {
        let cfg = BarkChannelConfig::with_server_url(bad_url, "dk_ssrf_check_001");
        let channel =
            BarkChannel::new(cfg, Arc::clone(&prod_validator)).expect("config syntactically valid");

        let err = channel
            .send(&sample_message(NotificationSeverity::Info))
            .await
            .expect_err("SSRF target must be rejected");
        assert_eq!(
            err.code,
            ErrorCode::EgressBlocked,
            "URL {bad_url} must fail with EgressBlocked, got {err:?}"
        );
        assert!(!err.retryable);
        assert!(!format!("{err:?}").contains("dk_ssrf_check_001"));

        let ping_err = channel
            .test_connection()
            .await
            .expect_err("SSRF ping target must be rejected");
        assert_eq!(ping_err.code, ErrorCode::EgressBlocked);
    }

    // DNS rebinding / malicious DNS resolution pointing to cloud metadata or RFC1918
    let rebind_resolver = Arc::new(FixedDnsResolver {
        addrs: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            443,
        )],
    });
    let rebind_validator = Arc::new(PolicyEgressValidator::new().with_resolver(rebind_resolver));
    let rebind_channel = BarkChannel::new(
        BarkChannelConfig::with_server_url("https://bark.evil-rebind.example", "dk_rebind_1"),
        rebind_validator,
    )
    .expect("build channel");
    let rebind_err = rebind_channel
        .send(&sample_message(NotificationSeverity::Critical))
        .await
        .expect_err("DNS resolving to metadata IP must be blocked");
    assert_eq!(rebind_err.code, ErrorCode::EgressBlocked);

    // Admin allowlist for NotificationBark permits self-hosted internal HTTP Bark,
    // while still unconditionally blocking cloud metadata and wrong-purpose CIDRs.
    let allowlist = vec![EgressAllowlistEntry {
        cidr: "10.20.0.0/16".parse::<IpNet>().expect("valid cidr"),
        purpose: EgressAllowlistPurpose::NotificationBark,
        description: "Self-hosted internal Bark LAN".to_string(),
    }];
    let lan_resolver = Arc::new(FixedDnsResolver {
        addrs: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 20, 1, 15)),
            8080,
        )],
    });
    let allow_validator = PolicyEgressValidator::new()
        .with_allowlist(allowlist)
        .with_resolver(lan_resolver.clone());

    let self_hosted_cfg =
        BarkChannelConfig::with_server_url("http://bark-internal.lan:8080", "dk_lan_01");
    let target = validate_bark_channel_egress(&self_hosted_cfg, &allow_validator)
        .await
        .expect("allowlisted internal Bark must be permitted");
    assert!(target.allowlist_matched.is_some());

    // Metadata remains blocked even with an allowlist
    let metadata_cfg = BarkChannelConfig::with_server_url("https://169.254.169.254", "dk_meta_01");
    let meta_err = validate_bark_channel_egress(&metadata_cfg, &allow_validator)
        .await
        .expect_err("metadata must remain blocked");
    assert_eq!(meta_err.code, ErrorCode::EgressBlocked);

    // Wrong purpose allowlist (NotificationSmtp) must NOT permit NotificationBark
    let smtp_only = PolicyEgressValidator::new()
        .with_allowlist(vec![EgressAllowlistEntry {
            cidr: "10.20.0.0/16".parse::<IpNet>().expect("valid cidr"),
            purpose: EgressAllowlistPurpose::NotificationSmtp,
            description: "SMTP only".to_string(),
        }])
        .with_resolver(lan_resolver);
    let wrong_purpose_err = validate_bark_channel_egress(&self_hosted_cfg, &smtp_only)
        .await
        .expect_err("SMTP allowlist must not apply to Bark");
    assert_eq!(wrong_purpose_err.code, ErrorCode::EgressBlocked);
}

#[tokio::test]
async fn bark_blocks_http_redirects_on_send_and_ping() {
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_clone = Arc::clone(&trap_hits);
    let trap_router = Router::new()
        .route(
            "/push",
            post(move |State(hits): State<Arc<AtomicUsize>>| async move {
                hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }),
        )
        .route(
            "/ping",
            get(move |State(hits): State<Arc<AtomicUsize>>| async move {
                hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }),
        )
        .with_state(trap_hits_clone);

    let trap_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind trap listener");
    let trap_addr = trap_listener.local_addr().expect("trap addr");
    let trap_task = tokio::spawn(async move {
        let _ = serve_listener(trap_listener, trap_router).await;
    });

    let trap_base = format!("http://{trap_addr}");
    let trap_push = format!("{trap_base}/push");
    let trap_ping = format!("{trap_base}/ping");

    let redirect_router = Router::new()
        .route(
            "/push",
            post({
                let loc = trap_push.clone();
                move || {
                    let loc = loc.clone();
                    async move { (StatusCode::FOUND, [(LOCATION, loc)]).into_response() }
                }
            }),
        )
        .route(
            "/ping",
            get({
                let loc = trap_ping.clone();
                move || {
                    let loc = loc.clone();
                    async move { (StatusCode::MOVED_PERMANENTLY, [(LOCATION, loc)]).into_response() }
                }
            }),
        );

    let redir_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect listener");
    let redir_addr = redir_listener.local_addr().expect("redir addr");
    let redir_task = tokio::spawn(async move {
        let _ = serve_listener(redir_listener, redirect_router).await;
    });

    let cfg =
        BarkChannelConfig::with_server_url(format!("http://{redir_addr}"), "dk_redirect_guard_01");
    let channel = BarkChannel::new(cfg, test_loopback_validator()).expect("build BarkChannel");

    let send_err = channel
        .send(&sample_message(NotificationSeverity::High))
        .await
        .expect_err("302 redirect on /push must be blocked");
    assert_eq!(send_err.code, ErrorCode::EgressBlocked);
    assert!(!send_err.retryable);

    let ping_err = channel
        .test_connection()
        .await
        .expect_err("301 redirect on /ping must be blocked");
    assert_eq!(ping_err.code, ErrorCode::EgressBlocked);
    assert!(!ping_err.retryable);

    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be contacted"
    );

    trap_task.abort();
    redir_task.abort();
}

#[tokio::test]
async fn bark_retry_classification_and_zero_device_key_leakage() {
    let server = MockBarkServer::start().await;
    let secret_key = "dk_super_secret_do_not_leak_9988";
    let enc_key = "enc_secret_key_32_bytes_01234567";

    let raw_cfg = json!({
        "server_url": server.base_url(),
        "device_key": secret_key,
        "encryption": {
            "algorithm": "aes-256-gcm",
            "key": enc_key
        }
    });
    let cfg = parse_bark_channel_config(&raw_cfg).expect("parse config");
    let channel = BarkChannel::new(cfg.clone(), test_loopback_validator()).expect("build channel");
    let msg = sample_message(NotificationSeverity::Critical);

    // Verify Debug output of config, channel, and payload never exposes device_key or enc_key
    let cfg_dbg = format!("{cfg:?}");
    let ch_dbg = format!("{channel:?}");
    let payload = build_bark_push_payload(&cfg, &msg);
    let payload_dbg = format!("{payload:?}");
    for dbg in [&cfg_dbg, &ch_dbg, &payload_dbg] {
        assert!(!dbg.contains(secret_key), "Debug leaked device_key: {dbg}");
        assert!(!dbg.contains(enc_key), "Debug leaked encryption key: {dbg}");
    }

    // 1. 429 Too Many Requests -> ProviderThrottled, retryable = true
    server.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(30),
        body: Some(json!({"code": 429, "message": format!("rate limited for {secret_key}")})),
    });
    let err_429 = channel.send(&msg).await.expect_err("429 must error");
    assert_eq!(err_429.code, ErrorCode::ProviderThrottled);
    assert!(err_429.retryable);
    assert_no_secret_leak(&err_429, secret_key, enc_key);

    // 2. 503 Service Unavailable -> ProviderTimeout, retryable = true
    server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: Some(json!({"code": 503, "message": format!("upstream failed for {secret_key}")})),
    });
    let err_503 = channel.send(&msg).await.expect_err("503 must error");
    assert_eq!(err_503.code, ErrorCode::ProviderTimeout);
    assert!(err_503.retryable);
    assert_no_secret_leak(&err_503, secret_key, enc_key);

    // 3. 401 Unauthorized -> ProviderAccessDenied, retryable = false
    server.inject_fault(HttpFault::CustomResponse {
        status: 401,
        body: format!("unauthorized device {secret_key} with key {enc_key}"),
    });
    let err_401 = channel.send(&msg).await.expect_err("401 must error");
    assert_eq!(err_401.code, ErrorCode::ProviderAccessDenied);
    assert!(!err_401.retryable);
    assert_no_secret_leak(&err_401, secret_key, enc_key);

    // 4. 400 Bad Request echoing secret -> ValidationError, retryable = false, scrubbed
    server.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: format!(r#"{{"code":400,"message":"bad device_key {secret_key}"}}"#),
    });
    let err_400 = channel.send(&msg).await.expect_err("400 must error");
    assert_eq!(err_400.code, ErrorCode::ValidationError);
    assert!(!err_400.retryable);
    assert_no_secret_leak(&err_400, secret_key, enc_key);

    // 5. HTTP 200 with Bark API code != 200 -> ValidationError, retryable = false, scrubbed
    server.inject_fault(HttpFault::CustomResponse {
        status: 200,
        body: format!(r#"{{"code":400,"message":"device {secret_key} not found"}}"#),
    });
    let err_api = channel
        .send(&msg)
        .await
        .expect_err("Bark JSON code != 200 must error");
    assert_eq!(err_api.code, ErrorCode::ValidationError);
    assert!(!err_api.retryable);
    assert_no_secret_leak(&err_api, secret_key, enc_key);

    // 6. Reject embedding device_key in server_url
    let bad_url_cfg =
        BarkChannelConfig::with_server_url(format!("https://api.day.app/{secret_key}"), secret_key);
    let url_err = bad_url_cfg
        .validate()
        .expect_err("device_key embedded in server_url must fail");
    assert_eq!(url_err.code, ErrorCode::ValidationError);
    assert!(!url_err.retryable);
    assert_no_secret_leak(&url_err, secret_key, enc_key);
}

fn assert_no_secret_leak(err: &CoreError, device_key: &str, enc_key: &str) {
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(
        !display.contains(device_key),
        "CoreError Display leaked device_key: {display}"
    );
    assert!(
        !debug.contains(device_key),
        "CoreError Debug leaked device_key: {debug}"
    );
    assert!(
        !display.contains(enc_key),
        "CoreError Display leaked enc_key: {display}"
    );
    assert!(
        !debug.contains(enc_key),
        "CoreError Debug leaked enc_key: {debug}"
    );
}

#[tokio::test]
async fn d18_http_adapter_helpers_and_router_work_end_to_end() {
    let _r: Router<()> = router().with_state(AppState::default());

    let server = MockBarkServer::start().await;
    let secret_key = "dk_http_helper_secret_4321";
    let raw_req_config = json!({
        "server_url": server.base_url(),
        "device_key": secret_key,
        "group": "Billing",
        "sound": "birdsong"
    });

    let cfg = parse_bark_channel_config(&raw_req_config).expect("parse OpenAPI config");
    let public_json = public_bark_config_json(&cfg);
    assert!(!public_json.to_string().contains(secret_key));
    assert_eq!(public_json["group"], "Billing");

    let secret_bytes = extract_bark_secret_payload(&cfg).expect("extract secrets");
    let rebuilt =
        reconstruct_bark_channel_config(&public_json, &secret_bytes).expect("reconstruct config");
    assert!(mask_bark_channel_target(&rebuilt).contains("****4321"));
    assert!(!mask_bark_channel_target(&rebuilt).contains(secret_key));

    let channel = build_bark_channel(rebuilt, test_loopback_validator()).expect("build channel");

    let ping_receipt = test_bark_channel_delivery(&channel, false)
        .await
        .expect("ping delivery test");
    assert!(ping_receipt.accepted);

    let push_receipt = test_bark_channel_delivery(&channel, true)
        .await
        .expect("push delivery test");
    assert!(push_receipt.accepted);

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].path, "/ping");
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].path, "/push");
    assert_eq!(
        reqs[1].body_json.as_ref().unwrap()["device_key"],
        secret_key
    );
    assert_eq!(reqs[1].body_json.as_ref().unwrap()["level"], "active");
}

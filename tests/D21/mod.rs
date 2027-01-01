//! Stage D task D21 integration test suite (`MSG-01`: Generic Webhook notification adapter).

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    Clock, CoreError, CoreResult, ErrorCode, NotificationChannel, NotificationChannelKind,
    NotificationDeliveryStatus, NotificationMessage, NotificationSeverity, RequestId, UserId,
};
use cp_http::common::axum::{
    http::{header::LOCATION, StatusCode},
    response::IntoResponse,
    routing::post,
    Router,
};
use cp_http::common::{async_trait, serve_listener, AppState};
use cp_http::routes::build_router;
use cp_http::routes::d21::{
    build_webhook_channel, map_webhook_core_error, mask_webhook_target, receipt_to_test_delivery,
    redact_webhook_config_for_audit, validate_custom_webhook_config, CustomWebhookConfigInput,
};
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::{
    verify_webhook_signature, DnsResolver, EgressAllowlistEntry, EgressAllowlistPurpose,
    PolicyEgressValidator, WebhookDeliveryConfig, DEFAULT_REPLAY_WINDOW_SECS,
    HEADER_CLOUDPILOT_EVENT_ID, HEADER_CLOUDPILOT_SCHEMA_VERSION, HEADER_CLOUDPILOT_SIGNATURE,
    HEADER_CLOUDPILOT_TIMESTAMP, HEADER_IDEMPOTENCY_KEY, WEBHOOK_SCHEMA_VERSION,
};
use cp_providers::messaging::webhook::{
    GenericWebhookChannel, GenericWebhookConfig, HEADER_CLOUDPILOT_DELIVERY_ID,
};
use cp_sim::http_mock::HttpFault;
use cp_sim::messaging_mocks::{MockNotificationWebhookServer, NotificationWebhookPayload};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Debug)]
struct FixedClock {
    now: Mutex<DateTime<Utc>>,
}

impl FixedClock {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            now: Mutex::new(now),
        }
    }

    fn set(&self, now: DateTime<Utc>) {
        *self.now.lock().expect("clock lock") = now;
    }
}

impl Clock for FixedClock {
    fn now_utc(&self) -> DateTime<Utc> {
        *self.now.lock().expect("clock lock")
    }
}

#[derive(Debug)]
struct ScriptedDnsResolver {
    calls: AtomicUsize,
    script: Mutex<Vec<Vec<SocketAddr>>>,
    fallback: Vec<SocketAddr>,
}

impl ScriptedDnsResolver {
    fn new(steps: Vec<Vec<SocketAddr>>) -> Self {
        let fallback = steps.last().cloned().unwrap_or_default();
        Self {
            calls: AtomicUsize::new(0),
            script: Mutex::new(steps),
            fallback,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl DnsResolver for ScriptedDnsResolver {
    async fn resolve(&self, _host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.script.lock().expect("scripted dns lock");
        let addrs = guard.get(idx).unwrap_or(&self.fallback);
        Ok(addrs
            .iter()
            .map(|a| SocketAddr::new(a.ip(), if a.port() == 0 { port } else { a.port() }))
            .collect())
    }
}

fn test_validator() -> Arc<PolicyEgressValidator> {
    Arc::new(
        PolicyEgressValidator::new()
            .with_test_loopback_allowed(true)
            .with_test_http_allowed(true),
    )
}

fn sample_message(secret_to_embed: Option<&str>) -> NotificationMessage {
    let embedded = secret_to_embed.unwrap_or("none");
    NotificationMessage {
        event_id: format!("evt_{}", Uuid::new_v4()),
        delivery_id: format!("dlv_{}", Uuid::new_v4()),
        dedup_key: format!("dedup_{}", Uuid::new_v4()),
        timestamp: Utc::now(),
        category: "traffic.threshold".to_string(),
        severity: NotificationSeverity::High,
        title: format!("Traffic 90% threshold reached ({embedded})"),
        summary: "Instance web-01 exceeded 90% monthly transfer".to_string(),
        beneficiary_user_id: Some(UserId::new_v4()),
        resource: Some(json!({
            "instance_id": "inst_123",
            "api_key": "leaked_api_key_value",
            "region": "us-east-1"
        })),
        details: json!({
            "used_bytes": 900_000_000_000_u64,
            "signing_secret": embedded,
            "nested": {
                "password": "db_password_123",
                "bot_token": "tg_token_abc",
                "threshold_pct": 90
            }
        }),
        action_url: Some(
            "https://admin:topsecret@panel.example.com/instances/inst_123".to_string(),
        ),
    }
}

// ============================================================================
// 1. Signed Delivery, Headers, Replay Window & Redacted JSON Envelope
// ============================================================================

#[tokio::test]
async fn d21_signed_webhook_delivery_headers_replay_and_redaction() -> anyhow::Result<()> {
    let secret = "whsec_d21_signing_secret_alpha";
    let mock = MockNotificationWebhookServer::start(Some(secret.to_string())).await;
    let url = format!("{}/webhook", mock.base_url());

    let fixed_now = Utc::now();
    let clock = Arc::new(FixedClock::new(fixed_now));
    let channel = GenericWebhookChannel::with_clock(
        GenericWebhookConfig::new(url).with_signing_secret(secret),
        test_validator(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )?;

    assert_eq!(channel.kind(), NotificationChannelKind::CustomWebhook);

    let msg = sample_message(Some(secret));
    let receipt = channel.send(&msg).await?;
    assert!(receipt.accepted);
    assert_eq!(receipt.receipt_id, format!("rcpt-{}", msg.delivery_id));

    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 1);
    let req = &recorded[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.hmac_verified, Some(true));

    // Verify required CloudPilot signature, timestamp, delivery-id, event-id, idempotency, schema headers
    let ts_hdr = req
        .headers
        .get(HEADER_CLOUDPILOT_TIMESTAMP)
        .expect("X-CloudPilot-Timestamp present");
    assert_eq!(ts_hdr, &fixed_now.timestamp().to_string());

    let sig_hdr = req
        .headers
        .get(HEADER_CLOUDPILOT_SIGNATURE)
        .expect("X-CloudPilot-Signature present");
    assert!(sig_hdr.starts_with("sha256="));

    let dlv_hdr = req
        .headers
        .get(HEADER_CLOUDPILOT_DELIVERY_ID)
        .expect("X-CloudPilot-Delivery-Id present");
    assert_eq!(dlv_hdr, &msg.delivery_id);

    assert_eq!(
        req.headers
            .get(HEADER_CLOUDPILOT_EVENT_ID)
            .map(String::as_str),
        Some(msg.event_id.as_str())
    );
    assert_eq!(
        req.headers.get(HEADER_IDEMPOTENCY_KEY).map(String::as_str),
        Some(msg.dedup_key.as_str())
    );
    assert_eq!(
        req.headers
            .get(HEADER_CLOUDPILOT_SCHEMA_VERSION)
            .map(String::as_str),
        Some(WEBHOOK_SCHEMA_VERSION)
    );

    // Verify HMAC signature against body within replay window and reject stale replay
    verify_webhook_signature(
        secret,
        ts_hdr,
        sig_hdr,
        &req.body_bytes,
        fixed_now + ChronoDuration::seconds(30),
        DEFAULT_REPLAY_WINDOW_SECS,
    )?;

    let stale_err = verify_webhook_signature(
        secret,
        ts_hdr,
        sig_hdr,
        &req.body_bytes,
        fixed_now + ChronoDuration::seconds(DEFAULT_REPLAY_WINDOW_SECS + 15),
        DEFAULT_REPLAY_WINDOW_SECS,
    )
    .expect_err("stale timestamp outside replay window must be rejected");
    assert_eq!(stale_err.code, ErrorCode::Unauthorized);

    let wrong_secret_err = verify_webhook_signature(
        "wrong_secret",
        ts_hdr,
        sig_hdr,
        &req.body_bytes,
        fixed_now,
        DEFAULT_REPLAY_WINDOW_SECS,
    )
    .expect_err("wrong secret must fail HMAC verification");
    assert_eq!(wrong_secret_err.code, ErrorCode::Unauthorized);

    // Verify outbound JSON envelope schema and full secret/credential redaction
    let payload: NotificationWebhookPayload = serde_json::from_slice(&req.body_bytes)?;
    assert_eq!(payload.schema_version, "1.0");
    assert_eq!(payload.event_id, msg.event_id);
    assert_eq!(payload.delivery_id, msg.delivery_id);
    assert_eq!(payload.dedup_key, msg.dedup_key);
    assert_eq!(payload.category, "traffic.threshold");
    assert_eq!(payload.severity, "high");

    let raw_body_str = std::str::from_utf8(&req.body_bytes)?;
    assert!(!raw_body_str.contains(secret));
    assert!(!raw_body_str.contains("leaked_api_key_value"));
    assert!(!raw_body_str.contains("db_password_123"));
    assert!(!raw_body_str.contains("tg_token_abc"));
    assert!(!raw_body_str.contains("topsecret"));
    assert!(raw_body_str.contains("[REDACTED]"));
    assert!(raw_body_str.contains("900000000000"));

    // Verify test_connection() sends a valid signed test event
    clock.set(fixed_now + ChronoDuration::seconds(5));
    let test_receipt = channel.test_connection().await?;
    assert!(test_receipt.accepted);
    let recorded_after = mock.recorded_requests();
    assert_eq!(recorded_after.len(), 2);
    assert_eq!(recorded_after[1].hmac_verified, Some(true));
    let test_payload: NotificationWebhookPayload =
        serde_json::from_slice(&recorded_after[1].body_bytes)?;
    assert_eq!(test_payload.category, "system.channel_test");

    Ok(())
}

// ============================================================================
// 2. SSRF Protection, DNS Rebinding Pinning, and Redirect Blocking
// ============================================================================

#[tokio::test]
async fn d21_ssrf_private_metadata_dns_rebinding_and_redirect_rejection() -> anyhow::Result<()> {
    let prod_validator = Arc::new(PolicyEgressValidator::new());
    let msg = sample_message(None);

    // Block loopback, private, link-local, metadata, and plaintext http:// under standard policy
    for blocked_url in [
        "https://127.0.0.1/hook",
        "https://[::1]/hook",
        "https://localhost/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://10.0.0.15/internal",
        "https://172.16.10.5/internal",
        "https://192.168.1.50/internal",
        "http://hooks.example.com/plain-http",
    ] {
        let ch = GenericWebhookChannel::new(
            GenericWebhookConfig::new(blocked_url),
            Arc::clone(&prod_validator),
        )?;
        let err = ch
            .send(&msg)
            .await
            .expect_err(&format!("SSRF target {blocked_url} must be blocked"));
        assert_eq!(err.code, ErrorCode::EgressBlocked);
        assert!(!err.retryable);
    }

    // Embedded credentials in URL rejected at construction
    let cred_err = GenericWebhookChannel::new(
        GenericWebhookConfig::new("https://user:pass@hooks.example.com/hook"),
        Arc::clone(&prod_validator),
    )
    .expect_err("URL with embedded credentials must be rejected");
    assert_eq!(cred_err.code, ErrorCode::EgressBlocked);

    // Admin allowlist permits explicitly allowlisted private CIDR while still blocking metadata/loopback
    let allowlist_validator =
        Arc::new(
            PolicyEgressValidator::new().with_allowlist(vec![EgressAllowlistEntry {
                cidr: "10.20.0.0/16".parse::<IpNet>()?,
                purpose: EgressAllowlistPurpose::NotificationWebhook,
                description: "corp webhook subnet".to_string(),
            }]),
        );
    let allowed_target = GenericWebhookChannel::new(
        GenericWebhookConfig::new("https://10.20.1.5/hook"),
        Arc::clone(&allowlist_validator),
    )?
    .validate_target()
    .await?;
    assert_eq!(
        allowed_target.resolved_ips,
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))]
    );
    let metadata_still_blocked = GenericWebhookChannel::new(
        GenericWebhookConfig::new("https://169.254.169.254/latest/meta-data"),
        allowlist_validator,
    )?
    .validate_target()
    .await
    .expect_err("cloud metadata must remain unconditionally blocked");
    assert_eq!(metadata_still_blocked.code, ErrorCode::EgressBlocked);

    // DNS rebinding defense: ScriptedDnsResolver resolves safe loopback first, metadata second;
    // PolicyEgressValidator pins first resolution and executes HTTP request once without re-resolving.
    let mock = MockNotificationWebhookServer::start(Some("whsec_rebind".to_string())).await;
    let mock_port = mock
        .base_url()
        .rsplit(':')
        .next()
        .expect("port")
        .parse::<u16>()?;
    let rebind_resolver = Arc::new(ScriptedDnsResolver::new(vec![
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_port)],
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            mock_port,
        )],
    ]));
    let pinned_validator = Arc::new(
        PolicyEgressValidator::new()
            .with_resolver(Arc::clone(&rebind_resolver) as Arc<dyn DnsResolver>)
            .with_test_loopback_allowed(true)
            .with_test_http_allowed(true),
    );
    let pinned_ch = GenericWebhookChannel::new(
        GenericWebhookConfig::new(format!("http://rebind-check.internal:{mock_port}/notify"))
            .with_signing_secret("whsec_rebind"),
        pinned_validator,
    )?;
    let pinned_receipt = pinned_ch.send(&sample_message(None)).await?;
    assert!(pinned_receipt.accepted);
    assert_eq!(rebind_resolver.call_count(), 1);

    // Redirect rejection: both 302 to metadata and 307 to safe endpoint must be rejected
    let safe_hits = Arc::new(AtomicUsize::new(0));
    let safe_hits_clone = Arc::clone(&safe_hits);
    let redirect_router = Router::new()
        .route(
            "/redirect-meta",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(LOCATION, "http://169.254.169.254/latest/meta-data")],
                    "",
                )
                    .into_response()
            }),
        )
        .route(
            "/redirect-safe",
            post(|| async {
                (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, "/final")], "").into_response()
            }),
        )
        .route(
            "/final",
            post(move || {
                let hits = Arc::clone(&safe_hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "ok").into_response()
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let redir_addr = listener.local_addr()?;
    let redir_task = tokio::spawn(async move {
        let _ = serve_listener(listener, redirect_router).await;
    });

    for path in ["/redirect-meta", "/redirect-safe"] {
        let ch = GenericWebhookChannel::new(
            GenericWebhookConfig::new(format!("http://{redir_addr}{path}")),
            test_validator(),
        )?;
        let err = ch
            .send(&sample_message(None))
            .await
            .expect_err("HTTP redirects must be blocked for webhook delivery");
        assert_eq!(err.code, ErrorCode::EgressBlocked);
        assert!(!err.retryable);
    }
    assert_eq!(safe_hits.load(Ordering::SeqCst), 0);
    redir_task.abort();

    Ok(())
}

// ============================================================================
// 3. HTTP Status Classification (2xx vs 429/5xx/timeout vs other 4xx)
// ============================================================================

#[tokio::test]
async fn d21_http_status_and_timeout_classification() -> anyhow::Result<()> {
    let secret = "whsec_status_classification_secret";
    let mock = MockNotificationWebhookServer::start(Some(secret.to_string())).await;
    let url = format!("{}/webhook", mock.base_url());

    let delivery_cfg = WebhookDeliveryConfig {
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_millis(180),
        ..WebhookDeliveryConfig::default()
    };
    let ch = GenericWebhookChannel::new(
        GenericWebhookConfig::new(url)
            .with_signing_secret(secret)
            .with_delivery_config(delivery_cfg),
        test_validator(),
    )?;

    // 429 Too Many Requests -> retryable ProviderThrottled
    mock.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(12),
        body: None,
    });
    let err_429 = ch
        .send(&sample_message(None))
        .await
        .expect_err("429 must fail as retryable");
    assert_eq!(err_429.code, ErrorCode::ProviderThrottled);
    assert!(err_429.retryable);
    assert!(err_429
        .details
        .iter()
        .any(|d| d.field == "retry_after" && d.reason == "12"));

    // 500, 502, 503 -> retryable
    for status in [500_u16, 502, 503] {
        mock.inject_fault(HttpFault::ServerError5xx { status, body: None });
        let err_5xx = ch
            .send(&sample_message(None))
            .await
            .expect_err("5xx must fail as retryable");
        assert_eq!(err_5xx.code, ErrorCode::ProviderTimeout);
        assert!(err_5xx.retryable);
    }

    // Timeout -> retryable ProviderTimeout
    mock.inject_fault(HttpFault::DelayMs { delay_ms: 450 });
    let err_timeout = ch
        .send(&sample_message(None))
        .await
        .expect_err("timeout must fail as retryable");
    assert_eq!(err_timeout.code, ErrorCode::ProviderTimeout);
    assert!(err_timeout.retryable);

    // Other 4xx (400, 401, 403, 404, 422) -> non-retryable ValidationError
    for status in [400_u16, 401, 403, 404, 422] {
        mock.inject_fault(HttpFault::CustomResponse {
            status,
            body: format!("client error {status} echoing {secret}"),
        });
        let err_4xx = ch
            .send(&sample_message(None))
            .await
            .expect_err("non-429 4xx must fail as non-retryable");
        assert_eq!(err_4xx.code, ErrorCode::ValidationError);
        assert!(!err_4xx.retryable);
        assert!(!err_4xx.message.contains(secret));
    }

    // 204 No Content -> accepted receipt
    mock.inject_fault(HttpFault::CustomResponse {
        status: 204,
        body: String::new(),
    });
    let msg_204 = sample_message(None);
    let receipt_204 = ch.send(&msg_204).await?;
    assert!(receipt_204.accepted);
    assert_eq!(
        receipt_204.receipt_id,
        format!("wh-{}", msg_204.delivery_id)
    );

    // 200 with accepted=false -> non-retryable ValidationError (secret scrubbed)
    mock.inject_fault(HttpFault::CustomResponse {
        status: 200,
        body: serde_json::to_string(&json!({
            "accepted": false,
            "receipt_id": "rej-1",
            "message": format!("rejected payload containing {secret}")
        }))?,
    });
    let err_rejected = ch
        .send(&sample_message(None))
        .await
        .expect_err("accepted=false must return error");
    assert_eq!(err_rejected.code, ErrorCode::ValidationError);
    assert!(!err_rejected.retryable);
    assert!(!err_rejected.message.contains(secret));

    Ok(())
}

// ============================================================================
// 4. Zero Signing-Secret Leakage & D21 OpenAPI HTTP Helpers
// ============================================================================

#[tokio::test]
async fn d21_zero_secret_leakage_and_http_openapi_helpers() -> anyhow::Result<()> {
    // Ensure pre-mounted build_router() assembles cleanly with D21 router
    let _app = build_router(AppState::default());

    let secret = "whsec_ultra_sensitive_999111";
    let raw_cfg = json!({
        "url": "https://user:urlpass@hooks.example.com/services/T123/B456/secretpath?token=qtok",
        "signing_secret": secret,
        "connect_timeout_secs": 4,
        "request_timeout_secs": 8
    });

    // CustomWebhookConfigInput Debug must not leak secret or query/userinfo
    let input_dto: CustomWebhookConfigInput = serde_json::from_value(raw_cfg.clone())?;
    let input_dbg = format!("{input_dto:?}");
    assert!(!input_dbg.contains(secret));
    assert!(!input_dbg.contains("urlpass"));
    assert!(!input_dbg.contains("qtok"));

    // Masking and audit redaction
    assert_eq!(
        mask_webhook_target(&input_dto.url),
        "https://hooks.example.com/services/***"
    );
    let audit_redacted = redact_webhook_config_for_audit(&raw_cfg);
    let audit_str = serde_json::to_string(&audit_redacted)?;
    assert!(!audit_str.contains(secret));
    assert!(!audit_str.contains("secretpath"));
    assert!(!audit_str.contains("qtok"));

    // Validate live config against mock server, build channel, and execute test_connection
    let mock = MockNotificationWebhookServer::start(Some(secret.to_string())).await;
    let live_cfg = json!({
        "url": format!("{}/notify?key=abc", mock.base_url()),
        "signing_secret": secret,
        "connect_timeout_secs": 3,
        "request_timeout_secs": 5
    });
    let validator = test_validator();
    let validated = validate_custom_webhook_config(&live_cfg, &validator).await?;
    let validated_dbg = format!("{validated:?}");
    assert!(!validated_dbg.contains(secret));
    assert!(!validated_dbg.contains("key=abc"));
    assert!(validated.has_signing_secret());
    assert!(validated.masked_target.ends_with("/***"));

    let channel = build_webhook_channel(&validated, validator)?;
    let channel_dbg = format!("{channel:?}");
    assert!(!channel_dbg.contains(secret));
    assert!(!channel_dbg.contains("key=abc"));

    let now = Utc::now();
    let test_res = channel.test_connection().await;
    let delivery_dto = receipt_to_test_delivery(
        "dlv_http_1",
        "evt_http_1",
        "ch_http_1",
        &test_res,
        now,
        Some(secret),
    );
    assert_eq!(delivery_dto.status, NotificationDeliveryStatus::Accepted);
    assert!(delivery_dto.receipt_id.is_some());
    assert_eq!(delivery_dto.last_error, None);

    // Error mapping sanitizes secrets even if CoreError message contained one
    let leaky_err = CoreError::new(
        ErrorCode::EgressBlocked,
        format!("blocked target with secret {secret}"),
    )
    .with_detail("url", format!("https://x:{secret}@169.254.169.254/"));
    let api_err = map_webhook_core_error(leaky_err, RequestId("req_d21_test".into()), Some(secret));
    let err_resp = api_err.to_error_response();
    assert_eq!(err_resp.code, "EGRESS_TARGET_BLOCKED");
    assert!(!err_resp.retryable);
    let err_json = serde_json::to_string(&err_resp)?;
    assert!(!err_json.contains(secret));

    Ok(())
}

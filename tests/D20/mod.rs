//! Stage D task D20 integration test suite (`MSG-01`: Discord Webhook Notification Adapter).
//!
//! Verifies:
//! 1. Severity-colored embed formatting & Unicode-safe length bounds (`content <= 2000`, `description <= 4096`)
//! 2. Unintended `@everyone` / `@here` / user / role mention suppression (`allowed_mentions: { parse: [] }`)
//! 3. Discord `429` (`retry_after` & `X-RateLimit-Reset-After`) retryable classification & HTTP `Retry-After`
//! 4. `C08` SSRF pinned-IP validation, DNS-rebinding rejection, and HTTP 3xx redirect blocking
//! 5. Zero webhook URL token leakage across `Debug`, masked targets, `CoreError`, and HTTP `ApiError`

use chrono::Utc;
use cp_core::{
    AuthIdentityType, AuthPrincipal, ErrorCode, NotificationChannel, NotificationChannelId,
    NotificationChannelKind, NotificationMessage, NotificationOutboxStatus, NotificationSeverity,
    RequestId, Role, SessionId, UserId, UserStatus,
};
use cp_http::common::axum::{
    self,
    http::{header::LOCATION, header::RETRY_AFTER, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use cp_http::common::{async_trait, serve_listener, with_request_id_layer, AppState};
use cp_http::routes::build_router;
use cp_http::routes::d20::{
    build_discord_test_message, discord_error_to_api_error, mask_discord_channel_target,
    parse_discord_channel_config, receipt_to_delivery_dto, validate_and_mask_discord_config,
};
use cp_providers::egress::{DnsResolver, PolicyEgressValidator};
use cp_providers::messaging::discord::{
    severity_embed_color, DiscordChannelConfig, DiscordWebhookChannel, DISCORD_COLOR_CRITICAL,
    DISCORD_COLOR_HIGH, DISCORD_COLOR_INFO, DISCORD_COLOR_WARNING, DISCORD_MAX_CONTENT_CHARS,
    DISCORD_MAX_EMBED_DESCRIPTION_CHARS, DISCORD_MAX_EMBED_TITLE_CHARS,
};
use cp_sim::http_mock::HttpFault;
use cp_sim::messaging_mocks::MockDiscordServer;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;

const SECRET_TOKEN: &str = "discord_super_secret_token_D20_xyz789";

fn test_validator_for_mock() -> Arc<PolicyEgressValidator> {
    Arc::new(
        PolicyEgressValidator::new()
            .with_test_loopback_allowed(true)
            .with_test_http_allowed(true),
    )
}

fn sample_message(
    severity: NotificationSeverity,
    title: &str,
    summary: &str,
) -> NotificationMessage {
    NotificationMessage {
        event_id: "evt-d20-1".to_string(),
        delivery_id: "del-d20-1".to_string(),
        dedup_key: "evt:d20:ch:1".to_string(),
        timestamp: Utc::now(),
        category: "traffic.breaker".to_string(),
        severity,
        title: title.to_string(),
        summary: summary.to_string(),
        beneficiary_user_id: Some(UserId::new_v4()),
        resource: Some(json!({"instance_id": "i-123", "region": "ap-northeast-1"})),
        details: json!({"percent": 97, "action": "stopped"}),
        action_url: Some("https://panel.example.com/instances/i-123".to_string()),
    }
}

#[derive(Debug)]
struct StaticDnsResolver(Vec<SocketAddr>);

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> cp_core::CoreResult<Vec<SocketAddr>> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn d20_discord_sends_severity_embeds_within_limits_and_blocks_pings() {
    let server = MockDiscordServer::start().await;
    let webhook_url = format!("{}/api/webhooks/999001/{SECRET_TOKEN}", server.base_url());

    let cfg = DiscordChannelConfig::new(&webhook_url)
        .with_username("CloudPilot Alerts")
        .with_thread_id("555666777");
    let channel = DiscordWebhookChannel::with_validator(cfg, test_validator_for_mock())
        .expect("construct channel");
    assert_eq!(channel.kind(), NotificationChannelKind::Discord);

    // Send oversized title & summary with @everyone/@here/role/user pings across all severities.
    let long_title = format!("@everyone @here <@12345> <@&98765> {}", "警".repeat(2500));
    let long_summary = format!("@everyone 详情: {}", "流".repeat(5000));

    let severities = [
        (NotificationSeverity::Info, DISCORD_COLOR_INFO),
        (NotificationSeverity::Warning, DISCORD_COLOR_WARNING),
        (NotificationSeverity::High, DISCORD_COLOR_HIGH),
        (NotificationSeverity::Critical, DISCORD_COLOR_CRITICAL),
    ];

    let mut seen_colors = HashSet::new();
    for (sev, expected_color) in severities {
        seen_colors.insert(severity_embed_color(sev));
        let msg = sample_message(sev, &long_title, &long_summary);
        let receipt = channel.send(&msg).await.expect("discord send succeeds");
        assert!(receipt.accepted);
        assert_eq!(receipt.receipt_id, "discord-msg-1");

        let reqs = server.recorded_requests();
        let last = reqs.last().expect("recorded request");
        assert_eq!(last.method, "POST");
        assert!(last.query.as_deref().unwrap_or("").contains("wait=true"));
        assert!(last
            .query
            .as_deref()
            .unwrap_or("")
            .contains("thread_id=555666777"));

        let body = last.body_json.as_ref().expect("json payload");
        let content = body["content"].as_str().expect("content string");
        assert!(content.chars().count() <= DISCORD_MAX_CONTENT_CHARS);

        // Anti-ping safety: allowed_mentions must strictly be { "parse": [] }.
        assert_eq!(body["allowed_mentions"], json!({"parse": []}));

        let embeds = body["embeds"].as_array().expect("embeds array");
        assert_eq!(embeds.len(), 1);
        let embed = &embeds[0];
        assert_eq!(embed["color"].as_u64(), Some(u64::from(expected_color)));
        assert!(embed["title"].as_str().unwrap().chars().count() <= DISCORD_MAX_EMBED_TITLE_CHARS);
        assert!(
            embed["description"].as_str().unwrap().chars().count()
                <= DISCORD_MAX_EMBED_DESCRIPTION_CHARS
        );
    }
    assert_eq!(seen_colors.len(), 4);

    // Verify test_connection() and wait=false (204 No Content) path.
    let test_receipt = channel.test_connection().await.expect("test_connection");
    assert!(test_receipt.accepted);

    let cfg_no_wait = DiscordChannelConfig::new(&webhook_url).with_wait(false);
    let ch_no_wait = DiscordWebhookChannel::with_validator(cfg_no_wait, test_validator_for_mock())
        .expect("construct channel");
    let no_wait_receipt = ch_no_wait
        .send(&sample_message(
            NotificationSeverity::Info,
            "Stopped",
            "Instance stopped cleanly",
        ))
        .await
        .expect("204 accepted");
    assert!(no_wait_receipt.accepted);
    assert_eq!(no_wait_receipt.receipt_id, "discord-accepted-del-d20-1");
}

#[tokio::test]
async fn d20_discord_classifies_429_rate_limits_and_non_retryable_errors() {
    let server = MockDiscordServer::start().await;
    let webhook_url = format!("{}/api/webhooks/888/{SECRET_TOKEN}", server.base_url());
    let channel = DiscordWebhookChannel::with_validator(
        DiscordChannelConfig::new(&webhook_url),
        test_validator_for_mock(),
    )
    .expect("construct channel");

    // 1. MockDiscordServer 429 with JSON retry_after float + Retry-After header.
    server.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(3),
        body: Some(json!({
            "message": "You are being rate limited.",
            "retry_after": 2.4,
            "global": false
        })),
    });

    let err_429 = channel
        .send(&sample_message(
            NotificationSeverity::High,
            "Rate limit test",
            "Testing 429",
        ))
        .await
        .expect_err("429 should fail with ProviderThrottled");
    assert_eq!(err_429.code, ErrorCode::ProviderThrottled);
    assert!(err_429.retryable);
    assert_eq!(err_429.http_status(), 429);
    let retry_detail = err_429
        .details
        .iter()
        .find(|d| d.field == "retry_after_secs")
        .expect("retry_after_secs detail");
    assert_eq!(retry_detail.reason, "3");
    assert!(!err_429.message.contains(SECRET_TOKEN));

    // Verify D20 HTTP helper propagates Retry-After header on 429.
    let api_err = discord_error_to_api_error(err_429, RequestId::new());
    let http_resp = axum::response::IntoResponse::into_response(api_err);
    assert_eq!(http_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        http_resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );

    // 2. Custom mock returning 429 with ONLY X-RateLimit-Reset-After header.
    let reset_app = Router::new().route(
        "/api/webhooks/{id}/{token}",
        post(|| async {
            (
                StatusCode::TOO_MANY_REQUESTS,
                [("x-ratelimit-reset-after", "4.2")],
                "{}",
            )
                .into_response()
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, reset_app).await;
    });

    let reset_url = format!("http://{addr}/api/webhooks/777/{SECRET_TOKEN}");
    let reset_channel = DiscordWebhookChannel::with_validator(
        DiscordChannelConfig::new(&reset_url),
        test_validator_for_mock(),
    )
    .expect("construct channel");
    let err_reset = reset_channel
        .send(&sample_message(
            NotificationSeverity::Warning,
            "Reset header",
            "Testing X-RateLimit-Reset-After",
        ))
        .await
        .expect_err("429 should fail");
    handle.abort();

    assert_eq!(err_reset.code, ErrorCode::ProviderThrottled);
    assert!(err_reset.retryable);
    assert_eq!(
        err_reset
            .details
            .iter()
            .find(|d| d.field == "retry_after_secs")
            .map(|d| d.reason.as_str()),
        Some("5")
    );

    // 3. 5xx is retryable; 401/404/400 are non-retryable and never leak secret token.
    server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let err_503 = channel
        .send(&sample_message(NotificationSeverity::Info, "503", "Body"))
        .await
        .expect_err("503");
    assert_eq!(err_503.code, ErrorCode::ProviderTimeout);
    assert!(err_503.retryable);

    server.inject_fault(HttpFault::CustomResponse {
        status: 401,
        body: format!(r#"{{"message":"Unauthorized webhook {SECRET_TOKEN}","code":50027}}"#),
    });
    let err_401 = channel
        .send(&sample_message(NotificationSeverity::Info, "401", "Body"))
        .await
        .expect_err("401");
    assert_eq!(err_401.code, ErrorCode::ProviderAccessDenied);
    assert!(!err_401.retryable);
    assert!(!format!("{err_401:?}").contains(SECRET_TOKEN));

    server.inject_fault(HttpFault::CustomResponse {
        status: 404,
        body: r#"{"message":"Unknown Webhook","code":10015}"#.to_string(),
    });
    let err_404 = channel
        .send(&sample_message(NotificationSeverity::Info, "404", "Body"))
        .await
        .expect_err("404");
    assert_eq!(err_404.code, ErrorCode::NotFound);
    assert!(!err_404.retryable);
}

#[tokio::test]
async fn d20_discord_enforces_ssrf_blocking_redirect_blocking_and_zero_token_leakage() {
    // 1. Default strict validator blocks loopback, metadata, private IP, plain HTTP, embedded creds.
    let blocked_urls = [
        format!("https://127.0.0.1/api/webhooks/1/{SECRET_TOKEN}"),
        format!("https://localhost/api/webhooks/1/{SECRET_TOKEN}"),
        format!("https://169.254.169.254/api/webhooks/1/{SECRET_TOKEN}"),
        format!("https://10.0.0.5/api/webhooks/1/{SECRET_TOKEN}"),
        format!("https://[::1]/api/webhooks/1/{SECRET_TOKEN}"),
        format!("http://discord.com/api/webhooks/1/{SECRET_TOKEN}"),
        format!("https://user:pass@discord.com/api/webhooks/1/{SECRET_TOKEN}"),
    ];

    for bad_url in blocked_urls {
        let err = match DiscordWebhookChannel::new(DiscordChannelConfig::new(&bad_url)) {
            Ok(ch) => {
                let dbg = format!("{ch:?}");
                assert!(
                    !dbg.contains(SECRET_TOKEN),
                    "Debug leaked token for {bad_url}"
                );
                ch.send(&sample_message(
                    NotificationSeverity::Info,
                    "SSRF",
                    "Blocked",
                ))
                .await
                .expect_err("SSRF target must be blocked")
            }
            Err(e) => e,
        };
        assert_eq!(err.code, ErrorCode::EgressBlocked, "bad_url={bad_url}");
        assert!(!err.retryable);
        assert!(
            !err.message.contains(SECRET_TOKEN),
            "Error message leaked token: {}",
            err.message
        );
        assert!(!format!("{err:?}").contains(SECRET_TOKEN));
    }

    // 2. DNS resolving to private IP (rebinding/internal) must be blocked by C08 pinned validator.
    let private_dns = Arc::new(StaticDnsResolver(vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        443,
    )]));
    let dns_validator = Arc::new(PolicyEgressValidator::new().with_resolver(private_dns));
    let rebind_ch = DiscordWebhookChannel::with_validator(
        DiscordChannelConfig::new(format!(
            "https://discord.com/api/webhooks/123/{SECRET_TOKEN}"
        )),
        dns_validator,
    )
    .expect("construct");
    let rebind_err = rebind_ch
        .validate_egress()
        .await
        .expect_err("private resolved IP must be blocked");
    assert_eq!(rebind_err.code, ErrorCode::EgressBlocked);
    assert!(!format!("{rebind_err:?}").contains(SECRET_TOKEN));

    // 3. HTTP 302 Redirect must be blocked and redirect target never hit.
    let target_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&target_hits);
    let redirect_app = Router::new()
        .route(
            "/api/webhooks/{id}/{token}",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(LOCATION, "http://169.254.169.254/latest/meta-data/")],
                    "",
                )
                    .into_response()
            }),
        )
        .route(
            "/redirect-target",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, redirect_app).await;
    });

    let redirect_url = format!("http://{addr}/api/webhooks/555/{SECRET_TOKEN}");
    let redirect_ch = DiscordWebhookChannel::with_validator(
        DiscordChannelConfig::new(&redirect_url),
        test_validator_for_mock(),
    )
    .expect("construct");
    let redirect_err = redirect_ch
        .send(&sample_message(
            NotificationSeverity::Critical,
            "Redirect",
            "Should block 302",
        ))
        .await
        .expect_err("302 redirect must be blocked");
    handle.abort();

    assert_eq!(redirect_err.code, ErrorCode::EgressBlocked);
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    assert!(!format!("{redirect_err:?}").contains(SECRET_TOKEN));
}

#[tokio::test]
async fn d20_http_helpers_and_router_follow_openapi_contract() {
    // 1. Pre-mounted router builds cleanly alongside all Stage C/D routes.
    let _app = with_request_id_layer(build_router(AppState::default()));

    // 2. Config parsing & OpenAPI masking never expose token.
    let server = MockDiscordServer::start().await;
    let valid_cfg_json = json!({
        "webhook_url": format!("{}/api/webhooks/321/{SECRET_TOKEN}", server.base_url()),
        "username": "CloudPilot",
        "thread_id": "444555",
        "wait": true,
        "channel_label": "#ops-alerts"
    });
    let parsed_cfg = parse_discord_channel_config(&valid_cfg_json).expect("valid config");
    assert!(!format!("{parsed_cfg:?}").contains(SECRET_TOKEN));

    let validator = test_validator_for_mock();
    let (_validated_cfg, masked) =
        validate_and_mask_discord_config(&valid_cfg_json, validator.as_ref())
            .await
            .expect("validate_and_mask");
    assert!(!masked.contains(SECRET_TOKEN));
    assert!(masked.contains("#ops-alerts"));
    assert!(masked.contains("/api/webhooks/321/***"));

    let masked_only = mask_discord_channel_target(
        &format!("https://discord.com/api/webhooks/321/{SECRET_TOKEN}"),
        None,
    );
    assert_eq!(masked_only, "https://discord.com/api/webhooks/321/***");

    // Reject non-Discord path shape in config validation.
    let invalid_shape = json!({"webhook_url": "https://discord.com/not-a-webhook"});
    let shape_err = parse_discord_channel_config(&invalid_shape).expect_err("invalid shape");
    assert_eq!(shape_err.code, ErrorCode::ValidationError);

    // 3. Test message + delivery DTO mapping.
    let principal = AuthPrincipal {
        user_id: UserId::new_v4(),
        external_id: uuid::Uuid::new_v4(),
        username: "d20_tester".to_string(),
        role: Role::Member,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: Some(SessionId::new_v4()),
        api_token_id: None,
        scopes: Vec::new(),
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(Utc::now()),
    };
    let channel_id = NotificationChannelId::new_v4();
    let test_msg = build_discord_test_message(channel_id, &principal);

    let channel = DiscordWebhookChannel::with_validator(parsed_cfg, validator).expect("channel");
    let receipt = channel.send(&test_msg).await.expect("send test message");
    let delivery_dto =
        receipt_to_delivery_dto("del_test_1", &test_msg, channel_id, &receipt, 1, Utc::now());
    assert_eq!(delivery_dto.status, NotificationOutboxStatus::Accepted);
    assert_eq!(delivery_dto.receipt_id.as_deref(), Some("discord-msg-1"));
    assert_eq!(delivery_dto.channel_id, channel_id.0.to_string());
    assert!(delivery_dto.delivered_at.is_some());

    let dto_json: Value = serde_json::to_value(&delivery_dto).expect("serialize dto");
    assert!(dto_json.get("id").is_some());
    assert!(dto_json.get("event_id").is_some());
    assert!(dto_json.get("attempt_count").is_some());
}

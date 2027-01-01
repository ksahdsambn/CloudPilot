//! Stage D task D15 integration test suite (`DNS-01`: Custom DNS Webhook adapter).

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    Clock, CoreResult, DnsProvider, DnsProviderKind, DnsRecordType, DnsSyncState, DnsUpsertRequest,
    DnsWithdrawRequest, DnsZoneInfo, ErrorCode,
};
use cp_http::common::axum::{
    body::Bytes,
    extract::State,
    http::{header::LOCATION, HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use cp_http::common::{async_trait, AppState};
use cp_http::routes::d15::{
    build_custom_webhook_provider, mask_custom_webhook_provider_config,
    parse_dns_webhook_mutate_request, parse_dns_webhook_query_request, router as d15_router,
    test_custom_webhook_provider, validate_custom_webhook_provider_config,
    validate_custom_webhook_provider_with_egress, verify_dns_webhook_inbound_headers,
};
use cp_providers::dns::webhook::{
    DnsWebhookMutateRequest, DnsWebhookQueryRequest, WebhookDnsConfig, WebhookDnsProvider,
    DNS_WEBHOOK_SCHEMA_VERSION, HEADER_CLOUDPILOT_NONCE, HEADER_REQUEST_ID,
};
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::{
    compute_hmac_sha256_signature, verify_webhook_signature, DnsResolver, EgressAllowlistEntry,
    EgressAllowlistPurpose, PolicyEgressValidator, StandardEgressValidator,
    DEFAULT_REPLAY_WINDOW_SECS, HEADER_CLOUDPILOT_SCHEMA_VERSION, HEADER_CLOUDPILOT_SIGNATURE,
    HEADER_CLOUDPILOT_TIMESTAMP, HEADER_IDEMPOTENCY_KEY,
};
use cp_sim::dns_mocks::{DnsWebhookRecord as SimDnsWebhookRecord, MockDnsWebhookServer};
use cp_sim::http_mock::{HttpFault, MockHttpRecorder, RunningHttpMock};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug)]
struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now_utc(&self) -> DateTime<Utc> {
        self.0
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

fn local_test_validator() -> PolicyEgressValidator {
    PolicyEgressValidator::new()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true)
}

#[tokio::test]
async fn d15_hmac_signing_anti_replay_headers_and_crud_lifecycle() -> anyhow::Result<()> {
    let secret = "super-secret-dns-webhook-hmac-key-2026";
    let server = MockDnsWebhookServer::start(Some(secret.to_string())).await;
    let fixed_now = DateTime::parse_from_rfc3339("2026-06-15T12:30:00Z")?.with_timezone(&Utc);

    let config = WebhookDnsConfig::new(server.base_url(), secret)?.with_zones(vec![DnsZoneInfo {
        zone_id: "zone-example".to_string(),
        zone_name: "example.test".to_string(),
    }]);
    let provider = WebhookDnsProvider::new(config, local_test_validator())?
        .with_clock(Arc::new(FixedClock(fixed_now)));

    assert_eq!(provider.kind(), DnsProviderKind::CustomWebhook);

    // 1. Health check (signed GET /health)
    provider.health_check().await?;

    // 2. List zones (falls back cleanly to static configured zones on 404 /zones)
    let zones = provider.list_zones().await?;
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].zone_name, "example.test");

    // 3. Upsert A record (create v1)
    let upsert_a = DnsUpsertRequest {
        zone: "example.test".to_string(),
        fqdn: "node1.example.test".to_string(),
        record_type: DnsRecordType::A,
        desired_values: vec!["203.0.113.10".to_string()],
        ttl: 60,
        proxied: false,
        expected_version: None,
    };
    let res_a = provider.upsert_record_members(&upsert_a).await?;
    assert_eq!(res_a.record_type, DnsRecordType::A);
    assert_eq!(res_a.status, DnsSyncState::Synced);
    assert_eq!(res_a.new_version.as_deref(), Some("v1"));
    assert!(res_a.provider_record_id.is_some());

    // 4. Upsert AAAA record (dual-stack companion)
    let upsert_aaaa = DnsUpsertRequest {
        zone: "example.test".to_string(),
        fqdn: "node1.example.test".to_string(),
        record_type: DnsRecordType::AAAA,
        desired_values: vec!["2001:db8::10".to_string()],
        ttl: 120,
        proxied: false,
        expected_version: None,
    };
    let res_aaaa = provider.upsert_record_members(&upsert_aaaa).await?;
    assert_eq!(res_aaaa.record_type, DnsRecordType::AAAA);
    assert_eq!(res_aaaa.status, DnsSyncState::Synced);
    assert_eq!(res_aaaa.new_version.as_deref(), Some("v1"));

    // 5. Query / list records for A & AAAA
    let queried = provider
        .list_records(
            "example.test",
            "node1.example.test",
            &[DnsRecordType::A, DnsRecordType::AAAA],
        )
        .await?;
    assert_eq!(queried.len(), 2);
    assert!(queried
        .iter()
        .any(|r| r.record_type == DnsRecordType::A && r.value == "203.0.113.10" && r.ttl == 60));
    assert!(queried.iter().any(|r| r.record_type == DnsRecordType::AAAA
        && r.value == "2001:db8::10"
        && r.ttl == 120));

    // 6. Update A record with expected_version = v1 -> v2, using explicit idempotency key
    let upsert_a_v2 = DnsUpsertRequest {
        zone: "example.test".to_string(),
        fqdn: "node1.example.test".to_string(),
        record_type: DnsRecordType::A,
        desired_values: vec!["203.0.113.20".to_string(), "203.0.113.21".to_string()],
        ttl: 90,
        proxied: false,
        expected_version: Some("v1".to_string()),
    };
    let res_v2 = provider
        .upsert_record(&upsert_a_v2, Some("idem-update-v2"), None)
        .await?;
    assert_eq!(res_v2.status, DnsSyncState::Synced);
    assert_eq!(res_v2.new_version.as_deref(), Some("v2"));

    // 7. Replay with the same idempotency key -> server returns noop, mapped to Synced
    let replay_res = provider
        .upsert_record(&upsert_a_v2, Some("idem-update-v2"), None)
        .await?;
    assert_eq!(replay_res.status, DnsSyncState::Synced);
    assert_eq!(replay_res.message.as_deref(), Some("idempotent_noop"));

    // 8. Reuse the same idempotency key with DIFFERENT parameters -> IdempotencyKeyConflict
    let conflicting_idem_req = DnsUpsertRequest {
        desired_values: vec!["203.0.113.99".to_string()],
        ..upsert_a_v2.clone()
    };
    let idem_conflict = provider
        .upsert_record(&conflicting_idem_req, Some("idem-update-v2"), None)
        .await
        .expect_err("reusing idempotency key with different parameters must conflict");
    assert_eq!(idem_conflict.code, ErrorCode::IdempotencyKeyConflict);

    // 9. Version mismatch -> ConflictExternal
    let stale_ver_req = DnsUpsertRequest {
        desired_values: vec!["203.0.113.30".to_string()],
        expected_version: Some("v1".to_string()),
        ..upsert_a_v2.clone()
    };
    let conflict_res = provider.upsert_record_members(&stale_ver_req).await?;
    assert_eq!(conflict_res.status, DnsSyncState::ConflictExternal);
    assert_eq!(conflict_res.new_version.as_deref(), Some("v2"));
    assert_eq!(
        conflict_res.message.as_deref(),
        Some("expected_version_mismatch")
    );

    // 10. Withdraw / delete A record with matching expected_version = v2
    let withdraw_a = DnsWithdrawRequest {
        zone: "example.test".to_string(),
        fqdn: "node1.example.test".to_string(),
        record_type: DnsRecordType::A,
        remove_values: vec!["203.0.113.20".to_string(), "203.0.113.21".to_string()],
        expected_version: Some("v2".to_string()),
    };
    let withdrawn = provider.withdraw_record_members(&withdraw_a).await?;
    assert_eq!(withdrawn.record_type, DnsRecordType::A);
    assert_eq!(withdrawn.status, DnsSyncState::Withdrawn);

    let remaining = provider
        .query_records(
            "example.test",
            "node1.example.test",
            &[DnsRecordType::A, DnsRecordType::AAAA],
        )
        .await?;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].record_type, DnsRecordType::AAAA);

    // 11. Verify every recorded request had HMAC verified, valid timestamp, unique nonce, request-id
    let recorded = server.recorded_requests();
    assert!(!recorded.is_empty());
    let mut nonces = HashSet::new();
    let expected_ts = fixed_now.timestamp().to_string();
    for cap in &recorded {
        assert_eq!(
            cap.headers
                .get(HEADER_CLOUDPILOT_TIMESTAMP)
                .map(String::as_str),
            Some(expected_ts.as_str())
        );
        assert_eq!(
            cap.headers
                .get(HEADER_CLOUDPILOT_SCHEMA_VERSION)
                .map(String::as_str),
            Some(DNS_WEBHOOK_SCHEMA_VERSION)
        );
        let nonce = cap
            .headers
            .get(HEADER_CLOUDPILOT_NONCE)
            .expect("x-cloudpilot-nonce header");
        assert!(
            nonces.insert(nonce.clone()),
            "nonce must be unique per request"
        );
        let req_id = cap
            .headers
            .get(HEADER_REQUEST_ID)
            .expect("x-request-id header");
        assert!(req_id.starts_with("req_"));
        assert!(cap.headers.contains_key(HEADER_CLOUDPILOT_SIGNATURE));
        assert_eq!(cap.hmac_verified, Some(true));

        if cap.path == "/mutate" {
            assert!(cap.headers.contains_key(HEADER_IDEMPOTENCY_KEY));
            let parsed_body: DnsWebhookMutateRequest = serde_json::from_slice(&cap.body_bytes)?;
            assert_eq!(parsed_body.schema_version, DNS_WEBHOOK_SCHEMA_VERSION);
        }
        if cap.path == "/query" {
            let parsed_body: DnsWebhookQueryRequest = serde_json::from_slice(&cap.body_bytes)?;
            assert_eq!(parsed_body.schema_version, DNS_WEBHOOK_SCHEMA_VERSION);
        }
    }

    Ok(())
}

#[tokio::test]
async fn d15_hmac_wrong_secret_and_anti_replay_window() -> anyhow::Result<()> {
    let server = MockDnsWebhookServer::start(Some("server-secret".to_string())).await;
    let cfg = WebhookDnsConfig::new(server.base_url(), "wrong-client-secret")?;
    let provider = WebhookDnsProvider::new(cfg, local_test_validator())?;

    // Server rejects invalid HMAC on /query and /mutate with 401 -> ProviderAccessDenied
    let err_q = provider
        .query_records("example.test", "a.example.test", &[DnsRecordType::A])
        .await
        .expect_err("wrong HMAC secret must fail");
    assert_eq!(err_q.code, ErrorCode::ProviderAccessDenied);

    let err_m = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "a.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["203.0.113.5".to_string()],
            ttl: 60,
            proxied: false,
            expected_version: None,
        })
        .await
        .expect_err("wrong HMAC secret on mutate must fail");
    assert_eq!(err_m.code, ErrorCode::ProviderAccessDenied);

    // Direct anti-replay timestamp & signature verification tests
    let now = Utc::now();
    let body = br#"{"schema_version":"1.0","request_id":"req_1"}"#;
    let fresh_ts = now.timestamp().to_string();
    let fresh_sig = compute_hmac_sha256_signature("server-secret", &fresh_ts, body);

    verify_webhook_signature(
        "server-secret",
        &fresh_ts,
        &fresh_sig,
        body,
        now,
        DEFAULT_REPLAY_WINDOW_SECS,
    )?;

    // Stale timestamp (older than 300s replay window) must fail
    let stale_ts = (now - ChronoDuration::seconds(DEFAULT_REPLAY_WINDOW_SECS + 5))
        .timestamp()
        .to_string();
    let stale_sig = compute_hmac_sha256_signature("server-secret", &stale_ts, body);
    let replay_err = verify_webhook_signature(
        "server-secret",
        &stale_ts,
        &stale_sig,
        body,
        now,
        DEFAULT_REPLAY_WINDOW_SECS,
    )
    .expect_err("expired timestamp must be rejected");
    assert_eq!(replay_err.code, ErrorCode::Unauthorized);

    // Future timestamp beyond replay window must also fail
    let future_ts = (now + ChronoDuration::seconds(DEFAULT_REPLAY_WINDOW_SECS + 5))
        .timestamp()
        .to_string();
    let future_sig = compute_hmac_sha256_signature("server-secret", &future_ts, body);
    let future_err = verify_webhook_signature(
        "server-secret",
        &future_ts,
        &future_sig,
        body,
        now,
        DEFAULT_REPLAY_WINDOW_SECS,
    )
    .expect_err("far-future timestamp must be rejected");
    assert_eq!(future_err.code, ErrorCode::Unauthorized);

    // Tampered body fails verification
    let tamper_err = verify_webhook_signature(
        "server-secret",
        &fresh_ts,
        &fresh_sig,
        br#"{"schema_version":"1.0","request_id":"req_tampered"}"#,
        now,
        DEFAULT_REPLAY_WINDOW_SECS,
    )
    .expect_err("tampered payload must fail HMAC check");
    assert_eq!(tamper_err.code, ErrorCode::Unauthorized);

    // D15 route helper header verification (requires nonce + timestamp + signature)
    let mut headers = HeaderMap::new();
    headers.insert(HEADER_CLOUDPILOT_TIMESTAMP, fresh_ts.parse()?);
    headers.insert(HEADER_CLOUDPILOT_SIGNATURE, fresh_sig.parse()?);
    assert_eq!(
        verify_dns_webhook_inbound_headers(
            "server-secret",
            &headers,
            body,
            now,
            DEFAULT_REPLAY_WINDOW_SECS
        )
        .expect_err("missing nonce must fail")
        .code,
        ErrorCode::Unauthorized
    );

    headers.insert(HEADER_CLOUDPILOT_NONCE, "nonce_abc123".parse()?);
    verify_dns_webhook_inbound_headers(
        "server-secret",
        &headers,
        body,
        now,
        DEFAULT_REPLAY_WINDOW_SECS,
    )?;

    Ok(())
}

#[tokio::test]
async fn d15_ssrf_blocks_private_metadata_loopback_schemes_dns_rebinding_and_redirects(
) -> anyhow::Result<()> {
    let blocked_urls = [
        "https://169.254.169.254/dns",
        "https://169.254.170.2/dns",
        "https://100.100.100.200/dns",
        "https://[fd00:ec2::254]/dns",
        "https://127.0.0.1/dns",
        "https://localhost/dns",
        "https://[::1]/dns",
        "https://10.0.0.5/dns",
        "https://172.16.10.2/dns",
        "https://192.168.1.50/dns",
        "https://100.64.0.10/dns",
        "https://[fc00::1]/dns",
        "https://[::ffff:169.254.169.254]/dns",
        "http://93.184.216.34/dns",
        "https://user:pass@93.184.216.34/dns",
    ];

    for url in blocked_urls {
        let cfg = WebhookDnsConfig::new(url, "test-secret")?;
        let provider = WebhookDnsProvider::with_standard_egress(cfg)?;
        let err_health = provider
            .health_check()
            .await
            .expect_err(&format!("health_check must block SSRF URL: {url}"));
        assert_eq!(
            err_health.code,
            ErrorCode::EgressBlocked,
            "expected EgressBlocked for {url}, got {err_health:?}"
        );

        let err_query = provider
            .query_records("example.test", "app.example.test", &[DnsRecordType::A])
            .await
            .expect_err(&format!("query_records must block SSRF URL: {url}"));
        assert_eq!(err_query.code, ErrorCode::EgressBlocked);
    }

    // StandardEgressValidator also blocks loopback directly
    let std_val: &dyn cp_core::EgressValidator = &StandardEgressValidator;
    assert_eq!(
        std_val
            .validate_url(
                "https://127.0.0.1/health",
                cp_core::EgressPurpose::DnsWebhook
            )
            .await
            .expect_err("StandardEgressValidator must block loopback")
            .code,
        ErrorCode::EgressBlocked
    );

    // Purpose isolation: NotificationWebhook allowlist must NOT permit DnsWebhook
    let notif_only_validator =
        PolicyEgressValidator::new().with_allowlist(vec![EgressAllowlistEntry {
            cidr: "10.20.0.0/16".parse::<IpNet>()?,
            purpose: EgressAllowlistPurpose::NotificationWebhook,
            description: "notification only".to_string(),
        }]);
    let cfg_private = WebhookDnsConfig::new("https://10.20.1.5/dns", "test-secret")?;
    let p_notif_only = WebhookDnsProvider::new(cfg_private.clone(), notif_only_validator)?;
    assert_eq!(
        p_notif_only
            .validate_endpoint()
            .await
            .expect_err("NotificationWebhook allowlist must not unlock DnsWebhook")
            .code,
        ErrorCode::EgressBlocked
    );

    // Explicit DnsWebhook allowlist allows 10.20.1.5, yet STILL unconditionally blocks metadata/loopback
    let dns_allow_validator =
        PolicyEgressValidator::new().with_allowlist(vec![EgressAllowlistEntry {
            cidr: "10.20.0.0/16".parse::<IpNet>()?,
            purpose: EgressAllowlistPurpose::DnsWebhook,
            description: "self-hosted internal DNS webhook".to_string(),
        }]);
    let p_allowed = WebhookDnsProvider::new(cfg_private, dns_allow_validator.clone())?;
    let validated = p_allowed.validate_endpoint().await?;
    assert_eq!(
        validated.resolved_ips,
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))]
    );

    let p_metadata_even_with_allowlist = WebhookDnsProvider::new(
        WebhookDnsConfig::new("https://169.254.169.254/dns", "test-secret")?,
        dns_allow_validator,
    )?;
    assert_eq!(
        p_metadata_even_with_allowlist
            .validate_endpoint()
            .await
            .expect_err("metadata IP must remain unconditionally blocked")
            .code,
        ErrorCode::EgressBlocked
    );

    // DNS rebinding / mixed-IP defense
    let rebinding_resolver = Arc::new(ScriptedDnsResolver::new(vec![vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 443),
    ]]));
    let rebind_validator = PolicyEgressValidator::new().with_resolver(rebinding_resolver);
    let p_rebind = WebhookDnsProvider::new(
        WebhookDnsConfig::new("https://rebind.example.test/dns", "test-secret")?,
        rebind_validator,
    )?;
    assert_eq!(
        p_rebind
            .health_check()
            .await
            .expect_err("DNS response containing private IP must be blocked")
            .code,
        ErrorCode::EgressBlocked
    );

    // HTTP redirect blocking (302 -> metadata IP must be blocked, and target never fetched)
    let recorder = MockHttpRecorder::new();
    let redirect_app = Router::new()
        .route(
            "/health",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(LOCATION, "https://169.254.169.254/latest/meta-data/")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/query",
            post(|| async {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(LOCATION, "http://127.0.0.1:9999/steal")],
                    "redirecting",
                )
            }),
        );
    let redirect_mock = RunningHttpMock::spawn(redirect_app, recorder).await;
    let p_redirect = WebhookDnsProvider::new(
        WebhookDnsConfig::new(&redirect_mock.base_url, "test-secret")?,
        local_test_validator(),
    )?;
    let err_redir_health = p_redirect
        .health_check()
        .await
        .expect_err("302 redirect must be blocked");
    assert_eq!(err_redir_health.code, ErrorCode::EgressBlocked);

    let err_redir_query = p_redirect
        .query_records("example.test", "app.example.test", &[DnsRecordType::A])
        .await
        .expect_err("307 redirect on POST /query must be blocked");
    assert_eq!(err_redir_query.code, ErrorCode::EgressBlocked);

    Ok(())
}

#[tokio::test]
async fn d15_custom_zones_endpoint_and_error_classification_and_zero_secret_leakage(
) -> anyhow::Result<()> {
    let secret = "ultra-sensitive-hmac-secret-XYZ-987654";

    // Custom mock server supporting /zones, oversized response, mismatched request_id, and faults
    let recorder = MockHttpRecorder::with_hmac_secret(secret);

    #[derive(Clone)]
    struct CustomCtx {
        recorder: MockHttpRecorder,
    }

    async fn handle_zones(
        State(ctx): State<CustomCtx>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        if !ctx.recorder.verify_hmac(&headers, &body) {
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::UNAUTHORIZED);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad_sig"}))).into_response();
        }
        ctx.recorder
            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
        (
            StatusCode::OK,
            Json(json!({
                "schema_version": "1.0",
                "zones": [
                    {"zone_id": "z-1", "zone_name": "alpha.example"},
                    {"zone_id": "z-2", "zone_name": "beta.example"}
                ]
            })),
        )
            .into_response()
    }

    async fn handle_health_bad(
        State(ctx): State<CustomCtx>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        ctx.recorder
            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
        (
            StatusCode::OK,
            Json(json!({"ok": false, "schema_version": "1.0", "message": "backend down"})),
        )
    }

    async fn handle_query_mismatch(
        State(ctx): State<CustomCtx>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        ctx.recorder
            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
        (
            StatusCode::OK,
            Json(json!({
                "schema_version": "1.0",
                "request_id": "req_wrong_id",
                "records": []
            })),
        )
    }

    async fn handle_query_oversized(
        State(ctx): State<CustomCtx>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        ctx.recorder
            .record_request(&method, &uri, &headers, &body, StatusCode::OK);
        let big = "x".repeat(4096);
        (StatusCode::OK, big)
    }

    let ctx = CustomCtx {
        recorder: recorder.clone(),
    };
    let app = Router::new()
        .route("/zones", get(handle_zones))
        .route("/health", get(handle_health_bad))
        .route("/query", post(handle_query_mismatch))
        .route("/query-big", post(handle_query_oversized))
        .with_state(ctx);
    let custom_mock = RunningHttpMock::spawn(app, recorder).await;

    let cfg = WebhookDnsConfig::new(&custom_mock.base_url, secret)?.with_max_response_bytes(512);
    let provider = WebhookDnsProvider::new(cfg.clone(), local_test_validator())?;

    // Verify Debug and masked_config NEVER leak secret
    let dbg_cfg = format!("{cfg:?}");
    let dbg_prov = format!("{provider:?}");
    assert!(!dbg_cfg.contains(secret));
    assert!(!dbg_prov.contains(secret));
    assert!(dbg_cfg.contains("[REDACTED]"));
    let masked = cfg.masked_config();
    assert_eq!(
        masked.get("hmac_secret").map(String::as_str),
        Some("********")
    );
    assert!(!masked.values().any(|v| v.contains(secret)));

    // /zones parsed properly
    let zones = provider.list_zones().await?;
    assert_eq!(zones.len(), 2);
    assert_eq!(zones[0].zone_name, "alpha.example");
    assert_eq!(zones[1].zone_id, "z-2");

    // /health with ok: false -> ValidationError
    let err_health = provider
        .health_check()
        .await
        .expect_err("ok=false must fail");
    assert_eq!(err_health.code, ErrorCode::ValidationError);
    assert!(!err_health.message.contains(secret));

    // /query with mismatched request_id -> ValidationError
    let err_mismatch = provider
        .query_records("alpha.example", "web.alpha.example", &[DnsRecordType::A])
        .await
        .expect_err("mismatched request_id must fail");
    assert_eq!(err_mismatch.code, ErrorCode::ValidationError);
    assert!(!err_mismatch.message.contains(secret));

    // Oversized response -> ValidationError
    let big_cfg = WebhookDnsConfig::new(&custom_mock.base_url, secret)?
        .with_max_response_bytes(256)
        .with_paths("/health", "/zones", "/query-big", "/mutate");
    let big_provider = WebhookDnsProvider::new(big_cfg, local_test_validator())?;
    let err_big = big_provider
        .query_records("alpha.example", "web.alpha.example", &[DnsRecordType::A])
        .await
        .expect_err("oversized body must be rejected");
    assert_eq!(err_big.code, ErrorCode::ValidationError);

    // Fault injection on MockDnsWebhookServer: 429, 503, 422
    let fault_server = MockDnsWebhookServer::start(Some(secret.to_string())).await;
    fault_server.seed_record(SimDnsWebhookRecord {
        record_id: "seed-1".to_string(),
        fqdn: "seed.example.test".to_string(),
        record_type: "A".to_string(),
        value: "198.51.100.1".to_string(),
        ttl: 60,
        version: "v1".to_string(),
        managed_tag: Some("cloudpilot".to_string()),
    });
    let fault_provider = WebhookDnsProvider::new(
        WebhookDnsConfig::new(fault_server.base_url(), secret)?,
        local_test_validator(),
    )?;

    fault_server.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(3),
        body: None,
    });
    let err_429 = fault_provider
        .query_records("example.test", "seed.example.test", &[DnsRecordType::A])
        .await
        .expect_err("429 must map to ProviderThrottled");
    assert_eq!(err_429.code, ErrorCode::ProviderThrottled);
    assert!(err_429.retryable);
    assert!(!err_429.message.contains(secret));

    fault_server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let err_503 = fault_provider
        .health_check()
        .await
        .expect_err("503 must map to retryable ProviderTimeout");
    assert_eq!(err_503.code, ErrorCode::ProviderTimeout);
    assert!(err_503.retryable);

    fault_server.inject_fault(HttpFault::CustomResponse {
        status: 200,
        body: "not-valid-json".to_string(),
    });
    let err_json = fault_provider
        .query_records("example.test", "seed.example.test", &[DnsRecordType::A])
        .await
        .expect_err("invalid JSON must map to ValidationError");
    assert_eq!(err_json.code, ErrorCode::ValidationError);

    // Seeded record still intact and readable
    let seeded = fault_provider
        .query_records("example.test", "seed.example.test", &[DnsRecordType::A])
        .await?;
    assert_eq!(seeded.len(), 1);
    assert_eq!(seeded[0].value, "198.51.100.1");

    Ok(())
}

#[tokio::test]
async fn d15_route_module_and_openapi_helpers() -> anyhow::Result<()> {
    // Router compiles and mounts cleanly into Axum AppState
    let _router: Router = d15_router().with_state(AppState::default());

    let secret = "route-helper-secret-key";
    let server = MockDnsWebhookServer::start(Some(secret.to_string())).await;

    let mut creds = BTreeMap::new();
    creds.insert("hmac_secret".to_string(), secret.to_string());

    let cfg = validate_custom_webhook_provider_config(Some(server.base_url()), &creds)?;
    assert_eq!(cfg.endpoint_url, server.base_url());

    // Masking never leaks secret
    let masked = mask_custom_webhook_provider_config(Some(server.base_url()), &creds);
    assert_eq!(
        masked.get("hmac_secret").map(String::as_str),
        Some("********")
    );
    assert!(!masked.values().any(|v| v.contains(secret)));

    // Missing secret or endpoint fails closed
    assert_eq!(
        validate_custom_webhook_provider_config(None, &creds)
            .expect_err("missing endpoint_url must fail")
            .code,
        ErrorCode::ValidationError
    );
    assert_eq!(
        validate_custom_webhook_provider_config(Some(server.base_url()), &BTreeMap::new())
            .expect_err("missing hmac_secret must fail")
            .code,
        ErrorCode::ValidationError
    );

    // Egress validation helper blocks private/metadata URLs under production validator
    let prod_validator = PolicyEgressValidator::default();
    assert_eq!(
        validate_custom_webhook_provider_with_egress(
            Some("https://169.254.169.254/dns"),
            &creds,
            &prod_validator,
        )
        .await
        .expect_err("metadata URL must be blocked")
        .code,
        ErrorCode::EgressBlocked
    );

    // Provider builder & connection test helper against MockDnsWebhookServer
    let built =
        build_custom_webhook_provider(Some(server.base_url()), &creds, local_test_validator())?;
    assert_eq!(built.kind(), DnsProviderKind::CustomWebhook);

    let test_ok =
        test_custom_webhook_provider(Some(server.base_url()), &creds, local_test_validator()).await;
    assert!(test_ok.ok);
    assert!(test_ok.error.is_none());

    server.inject_fault(HttpFault::ServerError5xx {
        status: 500,
        body: None,
    });
    let test_fail =
        test_custom_webhook_provider(Some(server.base_url()), &creds, local_test_validator()).await;
    assert!(!test_fail.ok);
    assert!(test_fail.error.is_some());
    assert!(!test_fail.error.unwrap_or_default().contains(secret));

    // OpenAPI Query & Mutate request parser validation
    let valid_query = serde_json::to_vec(&json!({
        "schema_version": "1.0",
        "request_id": "req_123",
        "timestamp": "2026-06-15T12:00:00Z",
        "zone": "example.test",
        "fqdn": "app.example.test",
        "record_types": ["A", "AAAA"]
    }))?;
    let parsed_q = parse_dns_webhook_query_request(&valid_query)?;
    assert_eq!(parsed_q.record_types.len(), 2);

    let invalid_query = serde_json::to_vec(&json!({
        "schema_version": "2.0",
        "request_id": "req_123",
        "timestamp": "2026-06-15T12:00:00Z",
        "zone": "example.test",
        "fqdn": "app.example.test",
        "record_types": ["CNAME"]
    }))?;
    assert_eq!(
        parse_dns_webhook_query_request(&invalid_query)
            .expect_err("invalid schema_version/record_type must fail")
            .code,
        ErrorCode::ValidationError
    );

    let valid_mutate = serde_json::to_vec(&json!({
        "schema_version": "1.0",
        "request_id": "req_456",
        "idempotency_key": "idem_456",
        "timestamp": "2026-06-15T12:00:00Z",
        "action": "upsert",
        "zone": "example.test",
        "fqdn": "app.example.test",
        "record_type": "A",
        "ttl": 60,
        "desired_values": ["203.0.113.1"]
    }))?;
    let parsed_m = parse_dns_webhook_mutate_request(&valid_mutate)?;
    assert_eq!(parsed_m.action, "upsert");

    let invalid_mutate = serde_json::to_vec(&json!({
        "schema_version": "1.0",
        "request_id": "req_456",
        "idempotency_key": "idem_456",
        "timestamp": "2026-06-15T12:00:00Z",
        "action": "replace_all",
        "zone": "example.test",
        "fqdn": "app.example.test",
        "record_type": "A",
        "ttl": 0,
        "desired_values": []
    }))?;
    assert_eq!(
        parse_dns_webhook_mutate_request(&invalid_mutate)
            .expect_err("invalid action/ttl must fail")
            .code,
        ErrorCode::ValidationError
    );

    // Ensure Duration import is exercised for timeout config
    let _timeout_cfg = WebhookDnsConfig::new(server.base_url(), secret)?
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(5));

    Ok(())
}

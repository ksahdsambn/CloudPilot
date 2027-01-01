//! Stage C task C08 integration test suite (`MSG-01`, `DNS-01` Egress SSRF Guard,
//! Webhook Signing & Transactional Notification Outbox).

mod harness;

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    AuthPrincipal, CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode,
    NotificationOutboxStatus, NotificationSeverity, Role,
};
use cp_db::db::{begin_rls_tx, DbPools};
use cp_db::repos::c08::{canonical_event_channel_dedupe_key, C08Repo, EnqueueOutboxInput};
use cp_http::common::axum::{
    extract::State,
    http::{header::LOCATION, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Extension, Router,
};
use cp_http::common::{
    async_trait, serve_listener, with_request_id_layer, AppState, AuthAuthenticator,
    AuthRequestMetadata, AuthenticatedSession, PresentedCredential, IDEMPOTENCY_KEY_HEADER,
    X_IDEMPOTENCY_REPLAYED_HEADER, X_REQUEST_ID_HEADER,
};
use cp_http::routes::build_router;
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::reqwest::{self, Method};
use cp_providers::egress::{
    deliver_signed_webhook, sign_webhook_payload, validate_allowlist_cidr, validate_socket_target,
    validate_socket_target_with, verify_webhook_signature, DnsResolver, EgressAllowlistEntry,
    EgressAllowlistPurpose, NotificationWebhookPayload, PinnedClientConfig, PolicyEgressValidator,
    RedirectPolicy, StandardEgressValidator, ValidatedRequestOptions, WebhookDeliveryConfig,
    WebhookDeliveryRequest, DEFAULT_REPLAY_WINDOW_SECS, HEADER_CLOUDPILOT_EVENT_ID,
    HEADER_CLOUDPILOT_SCHEMA_VERSION, HEADER_CLOUDPILOT_SIGNATURE, HEADER_CLOUDPILOT_TIMESTAMP,
    HEADER_IDEMPOTENCY_KEY, WEBHOOK_SCHEMA_VERSION,
};
use cp_sim::http_mock::HttpFault;
use cp_sim::messaging_mocks::MockNotificationWebhookServer;
use harness::{make_principal, seed_c08_fixture, EphemeralPg};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use uuid::Uuid;

// ============================================================================
// Mock DNS Resolver (deterministic multi-record & DNS-rebinding simulator)
// ============================================================================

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

// ============================================================================
// Mock Authenticator for /api/v1/system/egress-allowlist HTTP route tests
// ============================================================================

#[derive(Clone)]
struct TokenMapAuthenticator {
    tokens: HashMap<String, AuthPrincipal>,
}

#[async_trait]
impl AuthAuthenticator for TokenMapAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession> {
        let token = match credential {
            PresentedCredential::BearerToken(t) => t,
            PresentedCredential::SessionCookie { .. } => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "test authenticator expects Bearer token",
                ));
            }
        };
        let principal = self
            .tokens
            .get(token)
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "unknown bearer token"))?;
        Ok(AuthenticatedSession {
            principal,
            csrf_token: None,
        })
    }
}

async fn spawn_api_server(
    tokens: HashMap<String, AuthPrincipal>,
    repo: Arc<C08Repo>,
) -> anyhow::Result<(String, tokio::task::JoinHandle<()>)> {
    let auth = Arc::new(TokenMapAuthenticator { tokens });
    let state = AppState::default().with_authenticator(auth);
    let app = with_request_id_layer(build_router(state).layer(Extension(repo)));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, app).await;
    });
    Ok((format!("http://{addr}"), handle))
}

// ============================================================================
// 1. IPv4 / IPv6 / IPv4-mapped SSRF Blocking & Shared Socket Helper Tests
// ============================================================================

#[tokio::test]
async fn c08_ssrf_blocks_ipv4_ipv6_mapped_metadata_and_bad_schemes() -> anyhow::Result<()> {
    let validator = StandardEgressValidator;

    let blocked_urls = [
        // Loopback (IPv4, IPv6, hostname, octal/decimal)
        "https://127.0.0.1/hook",
        "https://127.255.255.254:8443/hook",
        "https://[::1]/hook",
        "https://localhost/hook",
        "https://evil.localhost/hook",
        "https://0177.0.0.1/hook",
        "https://2130706433/hook",
        // RFC1918 private
        "https://10.0.0.1/hook",
        "https://10.255.255.254/hook",
        "https://172.16.0.1/hook",
        "https://172.31.255.254/hook",
        "https://192.168.1.1/hook",
        // CGNAT
        "https://100.64.0.1/hook",
        "https://100.127.255.254/hook",
        // Link-local & cloud metadata (AWS IMDSv1/v2, ECS, IPv6 IMDSv2)
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/latest/meta-data",
        "https://169.254.170.2/v2/credentials",
        "https://169.254.10.20/hook",
        "https://[fe80::1]/hook",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://2852039166/latest/meta-data",
        "https://0xa9fea9fe/latest/meta-data",
        // IPv6 ULA
        "https://[fc00::1]/hook",
        "https://[fd12:3456:789a::1]/hook",
        // Unspecified & multicast & broadcast
        "https://0.0.0.0/hook",
        "https://0.10.0.1/hook",
        "https://[::]/hook",
        "https://224.0.0.1/hook",
        "https://[ff02::1]/hook",
        "https://255.255.255.255/hook",
        // IPv4-mapped IPv6 & tunneled IPv4
        "https://[::ffff:127.0.0.1]/hook",
        "https://[::ffff:7f00:1]/hook",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://[::ffff:10.0.0.1]/hook",
        "https://[::ffff:192.168.1.10]/hook",
        "https://[::ffff:100.64.0.1]/hook",
        "https://[::ffff:0.0.0.0]/hook",
        "https://[64:ff9b::169.254.169.254]/latest/meta-data",
        "https://[2002:a9fe:a9fe::1]/latest/meta-data",
        // Disallowed schemes & embedded credentials
        "http://93.184.216.34/hook",
        "ftp://93.184.216.34/file",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "https://user:secret@93.184.216.34/hook",
    ];

    for url in blocked_urls {
        let err = validator
            .validate_url(url, EgressPurpose::NotificationWebhook)
            .await
            .expect_err(&format!("expected SSRF block for {url}"));
        assert_eq!(
            err.code,
            ErrorCode::EgressBlocked,
            "unexpected error code for {url}: {err:?}"
        );
    }

    // Plain http:// Bark without allowlist is blocked; public https:// passes.
    let bark_http_err = validator
        .validate_url("http://93.184.216.34/push", EgressPurpose::NotificationBark)
        .await
        .expect_err("unallowlisted http Bark must be blocked");
    assert_eq!(bark_http_err.code, ErrorCode::EgressBlocked);

    let ok_https = validator
        .validate_url(
            "https://93.184.216.34/hook",
            EgressPurpose::NotificationWebhook,
        )
        .await?;
    assert_eq!(ok_https.port, 443);
    assert_eq!(
        ok_https.resolved_ips,
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    );

    // Public IPv6 literal must pass.
    let ok_v6 = validator
        .validate_url(
            "https://[2606:2800:220:1:248:1893:25c8:1946]/hook",
            EgressPurpose::DnsWebhook,
        )
        .await?;
    assert_eq!(ok_v6.port, 443);

    // Mixed DNS resolution ([public, loopback] or [public, metadata]) must reject entire host.
    let mixed_resolver = Arc::new(ScriptedDnsResolver::new(vec![vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
    ]]));
    let mixed_validator = PolicyEgressValidator::new().with_resolver(mixed_resolver);
    let err = mixed_validator
        .validate_url(
            "https://dual.example.test/hook",
            EgressPurpose::NotificationWebhook,
        )
        .await
        .expect_err("mixed public+loopback DNS response must fail");
    assert_eq!(err.code, ErrorCode::EgressBlocked);

    // Shared validate_socket_target(host, port) helper for SMTP & webhooks.
    for (host, port) in [
        ("127.0.0.1", 587),
        ("::1", 587),
        ("169.254.169.254", 587),
        ("fd00:ec2::254", 587),
        ("10.20.0.5", 587),
        ("192.168.1.50", 465),
        ("::ffff:127.0.0.1", 587),
        ("::ffff:169.254.169.254", 25),
        ("93.184.216.34", 0),
    ] {
        let res = validate_socket_target(host, port).await;
        assert!(res.is_err(), "expected socket block for {host}:{port}");
    }
    let smtp_ok = validate_socket_target("93.184.216.34", 587).await?;
    assert_eq!(smtp_ok.len(), 1);
    assert_eq!(smtp_ok[0].port(), 587);

    Ok(())
}

// ============================================================================
// 2. DNS-Rebinding Pinned-IP Defense & Redirect Blocking Tests
// ============================================================================

#[tokio::test]
async fn c08_dns_rebinding_pinned_ip_and_redirect_blocking() -> anyhow::Result<()> {
    // 1. Start MockNotificationWebhookServer on 127.0.0.1:<port>
    let secret = "whsec_c08_rebinding_test_secret";
    let mock_server = MockNotificationWebhookServer::start(Some(secret.to_string())).await;
    let parsed = cp_providers::egress::reqwest::Url::parse(mock_server.base_url())?;
    let mock_port = parsed.port().expect("mock port");

    // Configure ScriptedDnsResolver:
    // Lookup #1 -> 127.0.0.1:<mock_port> (valid under test-loopback mode)
    // Lookup #2 -> 169.254.169.254:80 (attacker DNS rebind attempt!)
    let resolver = Arc::new(ScriptedDnsResolver::new(vec![
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_port)],
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            mock_port,
        )],
    ]));

    let validator = PolicyEgressValidator::new()
        .with_resolver(Arc::clone(&resolver) as Arc<dyn DnsResolver>)
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true);

    let payload = NotificationWebhookPayload {
        schema_version: WEBHOOK_SCHEMA_VERSION.to_string(),
        event_id: Uuid::new_v4().to_string(),
        delivery_id: Uuid::new_v4().to_string(),
        dedup_key: "evt:test:ch:1".to_string(),
        timestamp: Utc::now(),
        category: "traffic".to_string(),
        severity: NotificationSeverity::High,
        title: "Traffic threshold reached".to_string(),
        summary: "Instance test-1 reached 90%".to_string(),
        beneficiary_user_id: None,
        resource: None,
        details: Some(json!({"percent": 90})),
        action_url: None,
    };
    let body = serde_json::to_vec(&payload)?;
    let url = format!("http://rebind.example.test:{mock_port}/webhook");

    // Delivery pins Lookup #1's IP inside reqwest; DNS is called ONCE and never hits 169.254.169.254.
    let outcome = deliver_signed_webhook(
        &validator,
        &WebhookDeliveryRequest {
            url: &url,
            purpose: EgressPurpose::NotificationWebhook,
            secret: Some(secret),
            event_id: &payload.event_id,
            idempotency_key: "idem-c08-rebind-0001",
            body: &body,
            now: Utc::now(),
        },
        &WebhookDeliveryConfig::default(),
    )
    .await?;

    assert_eq!(outcome.status_code, 200);
    assert!(outcome.receipt_id.is_some());
    assert_eq!(
        resolver.call_count(),
        1,
        "DNS must be resolved exactly once and pinned to SocketAddr"
    );

    // Subsequent validation call hits Lookup #2 (169.254.169.254) and MUST be blocked immediately.
    let rebind_err = validator
        .validate_url(&url, EgressPurpose::NotificationWebhook)
        .await
        .expect_err("rebound metadata IP must be blocked");
    assert_eq!(rebind_err.code, ErrorCode::EgressBlocked);

    // 2. HTTP Redirect blocking test (302 -> http://169.254.169.254/latest/meta-data)
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&redirect_hits);
    let redir_router = Router::new().route(
        "/start",
        post(move |State(hits): State<Arc<AtomicUsize>>| async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::FOUND,
                [(LOCATION, "http://169.254.169.254/latest/meta-data")],
                "",
            )
                .into_response()
        })
        .get(move |State(hits): State<Arc<AtomicUsize>>| async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::FOUND,
                [(LOCATION, "http://169.254.169.254/latest/meta-data")],
                "",
            )
                .into_response()
        })
        .with_state(hits_clone),
    );
    let redir_listener = TcpListener::bind("127.0.0.1:0").await?;
    let redir_addr = redir_listener.local_addr()?;
    let redir_task = tokio::spawn(async move {
        let _ = serve_listener(redir_listener, redir_router).await;
    });

    let redir_url = format!("http://{redir_addr}/start");
    let redir_validator = PolicyEgressValidator::new()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true);

    let err_block_all = redir_validator
        .send_validated_request(
            Method::POST,
            &redir_url,
            EgressPurpose::NotificationWebhook,
            reqwest::header::HeaderMap::new(),
            Some(b"{}".to_vec()),
            &ValidatedRequestOptions {
                client: PinnedClientConfig::default(),
                redirect_policy: RedirectPolicy::BlockAll,
            },
        )
        .await
        .expect_err("302 redirect must be blocked under BlockAll");
    assert_eq!(err_block_all.code, ErrorCode::EgressBlocked);

    let err_validated_hops = redir_validator
        .send_validated_request(
            Method::POST,
            &redir_url,
            EgressPurpose::NotificationWebhook,
            reqwest::header::HeaderMap::new(),
            Some(b"{}".to_vec()),
            &ValidatedRequestOptions {
                client: PinnedClientConfig::default(),
                redirect_policy: RedirectPolicy::ValidatedHops(3),
            },
        )
        .await
        .expect_err("302 redirect to 169.254.169.254 must be blocked under ValidatedHops");
    assert_eq!(err_validated_hops.code, ErrorCode::EgressBlocked);

    // Also test a valid 307 redirect to a safe target under ValidatedHops(2)
    let safe_router = Router::new()
        .route(
            "/hop1",
            get(|| async {
                (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, "/hop2")], "").into_response()
            }),
        )
        .route(
            "/hop2",
            get(|| async { (StatusCode::OK, "ok").into_response() }),
        );
    let safe_listener = TcpListener::bind("127.0.0.1:0").await?;
    let safe_addr = safe_listener.local_addr()?;
    let safe_task = tokio::spawn(async move {
        let _ = serve_listener(safe_listener, safe_router).await;
    });
    let safe_resp = redir_validator
        .send_validated_request(
            Method::GET,
            &format!("http://{safe_addr}/hop1"),
            EgressPurpose::NotificationWebhook,
            reqwest::header::HeaderMap::new(),
            None,
            &ValidatedRequestOptions {
                client: PinnedClientConfig::default(),
                redirect_policy: RedirectPolicy::ValidatedHops(2),
            },
        )
        .await?;
    assert_eq!(safe_resp.status(), StatusCode::OK);
    assert_eq!(safe_resp.text().await?, "ok");

    redir_task.abort();
    safe_task.abort();

    // 3. connect_validated_tcp pinned-IP SMTP/socket defense
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_port = tcp_listener.local_addr()?.port();
    let tcp_accept = tokio::spawn(async move {
        let _ = tcp_listener.accept().await;
    });
    let tcp_resolver = Arc::new(ScriptedDnsResolver::new(vec![
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port)],
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            tcp_port,
        )],
    ]));
    let tcp_validator = PolicyEgressValidator::new()
        .with_resolver(Arc::clone(&tcp_resolver) as Arc<dyn DnsResolver>)
        .with_test_loopback_allowed(true);
    let (_stream, peer) = tcp_validator
        .connect_validated_tcp(
            "smtp.rebind.test",
            tcp_port,
            EgressPurpose::NotificationSmtp,
            Duration::from_secs(3),
        )
        .await?;
    assert_eq!(peer.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(tcp_resolver.call_count(), 1);
    tcp_accept.abort();

    Ok(())
}

// ============================================================================
// 3. Webhook Signing, Replay-Window Verification & Mock Delivery Classification
// ============================================================================

#[tokio::test]
async fn c08_webhook_hmac_signing_replay_and_delivery_classification() -> anyhow::Result<()> {
    let secret = "whsec_super_secret_key_c08";
    let now = Utc::now();
    let event_id = Uuid::new_v4().to_string();
    let idem_key = "idem-c08-msg-0001";
    let body = br#"{"schema_version":"1.0","title":"Test"}"#;

    let headers = sign_webhook_payload(Some(secret), now, &event_id, idem_key, body);
    let sig = headers.signature.as_deref().expect("signature present");
    assert!(sig.starts_with("sha256="));
    assert_eq!(headers.event_id, event_id);
    assert_eq!(headers.idempotency_key, idem_key);
    assert_eq!(headers.schema_version, WEBHOOK_SCHEMA_VERSION);

    let header_map = headers.to_header_map()?;
    assert!(header_map.contains_key(HEADER_CLOUDPILOT_SIGNATURE));
    assert!(header_map.contains_key(HEADER_CLOUDPILOT_TIMESTAMP));
    assert!(header_map.contains_key(HEADER_CLOUDPILOT_EVENT_ID));
    assert!(header_map.contains_key(HEADER_IDEMPOTENCY_KEY));
    assert!(header_map.contains_key(HEADER_CLOUDPILOT_SCHEMA_VERSION));

    // Valid verification within replay window
    verify_webhook_signature(
        secret,
        &headers.timestamp,
        sig,
        body,
        now + ChronoDuration::seconds(60),
        DEFAULT_REPLAY_WINDOW_SECS,
    )?;

    // Expired timestamp (>300s) rejected
    let expired = verify_webhook_signature(
        secret,
        &headers.timestamp,
        sig,
        body,
        now + ChronoDuration::seconds(DEFAULT_REPLAY_WINDOW_SECS + 5),
        DEFAULT_REPLAY_WINDOW_SECS,
    );
    assert!(expired.is_err());

    // Tampered body or timestamp rejected
    assert!(verify_webhook_signature(
        secret,
        &headers.timestamp,
        sig,
        br#"{"schema_version":"1.0","title":"Tampered"}"#,
        now,
        DEFAULT_REPLAY_WINDOW_SECS,
    )
    .is_err());
    let alt_ts = (now.timestamp() + 1).to_string();
    assert!(
        verify_webhook_signature(secret, &alt_ts, sig, body, now, DEFAULT_REPLAY_WINDOW_SECS,)
            .is_err()
    );
    assert!(verify_webhook_signature(
        "wrong_secret",
        &headers.timestamp,
        sig,
        body,
        now,
        DEFAULT_REPLAY_WINDOW_SECS,
    )
    .is_err());

    // Mock server delivery + fault classification (429/5xx retryable vs 400 non-retryable)
    let mock_server = MockNotificationWebhookServer::start(Some(secret.to_string())).await;
    let validator = PolicyEgressValidator::new()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true);

    let payload = NotificationWebhookPayload {
        schema_version: WEBHOOK_SCHEMA_VERSION.to_string(),
        event_id: event_id.clone(),
        delivery_id: Uuid::new_v4().to_string(),
        dedup_key: format!("evt:{event_id}:ch:1"),
        timestamp: now,
        category: "cost".to_string(),
        severity: NotificationSeverity::Warning,
        title: "Budget alert".to_string(),
        summary: "80% monthly budget consumed".to_string(),
        beneficiary_user_id: None,
        resource: None,
        details: None,
        action_url: None,
    };
    let payload_bytes = serde_json::to_vec(&payload)?;
    let webhook_url = format!("{}/webhook", mock_server.base_url());

    let delivery_req = WebhookDeliveryRequest {
        url: &webhook_url,
        purpose: EgressPurpose::NotificationWebhook,
        secret: Some(secret),
        event_id: &event_id,
        idempotency_key: idem_key,
        body: &payload_bytes,
        now,
    };

    // 429 is retryable
    mock_server.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(2),
        body: None,
    });
    let err_429 =
        deliver_signed_webhook(&validator, &delivery_req, &WebhookDeliveryConfig::default())
            .await
            .expect_err("429 should return error");
    assert_eq!(err_429.code, ErrorCode::ProviderThrottled);
    assert!(err_429.retryable);

    // 503 is retryable
    mock_server.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let err_503 =
        deliver_signed_webhook(&validator, &delivery_req, &WebhookDeliveryConfig::default())
            .await
            .expect_err("503 should return error");
    assert!(err_503.retryable);

    // 400 is non-retryable
    mock_server.inject_fault(HttpFault::CustomResponse {
        status: 400,
        body: "bad request".to_string(),
    });
    let err_400 =
        deliver_signed_webhook(&validator, &delivery_req, &WebhookDeliveryConfig::default())
            .await
            .expect_err("400 should return non-retryable error");
    assert!(!err_400.retryable);

    // Clean delivery succeeds and mock verifies HMAC signature
    let ack = deliver_signed_webhook(&validator, &delivery_req, &WebhookDeliveryConfig::default())
        .await?;
    assert_eq!(ack.status_code, 200);
    assert_eq!(
        ack.receipt_id.as_deref(),
        Some(format!("rcpt-{}", payload.delivery_id).as_str())
    );
    let recorded = mock_server.recorded_requests();
    let last = recorded.last().expect("recorded request");
    assert_eq!(last.hmac_verified, Some(true));
    assert_eq!(last.idempotency_key.as_deref(), Some(idem_key));

    Ok(())
}

// ============================================================================
// 4. Admin Allowlist Bypass, Unconditional Metadata Block & HTTP CRUD (PG17)
// ============================================================================

#[tokio::test]
async fn c08_admin_allowlist_http_rbac_and_bypass_pg17() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c08_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let repo = Arc::new(C08Repo::new(pools.app.clone()));

    let mut admin_recent = make_principal(seed.admin_id, "admin_c08", Role::SuperAdmin, true);
    admin_recent.last_reauth_at = Some(Utc::now());
    let admin_stale = make_principal(seed.admin_id, "admin_c08_stale", Role::SuperAdmin, false);
    let member_p = make_principal(seed.user_a_id, "member_c08", Role::Member, true);
    let readonly_p = make_principal(seed.readonly_id, "ro_c08", Role::Readonly, true);

    let mut tokens = HashMap::new();
    tokens.insert("tok_admin".to_string(), admin_recent.clone());
    tokens.insert("tok_admin_stale".to_string(), admin_stale);
    tokens.insert("tok_member".to_string(), member_p);
    tokens.insert("tok_ro".to_string(), readonly_p);

    let (base_url, srv_handle) = spawn_api_server(tokens, Arc::clone(&repo)).await?;
    let http = reqwest::Client::new();

    // 1. Member and Readonly are forbidden (403)
    for tok in ["tok_member", "tok_ro"] {
        let get_resp = http
            .get(format!("{base_url}/api/v1/system/egress-allowlist"))
            .bearer_auth(tok)
            .send()
            .await?;
        assert_eq!(get_resp.status(), reqwest::StatusCode::FORBIDDEN);

        let put_resp = http
            .put(format!("{base_url}/api/v1/system/egress-allowlist"))
            .bearer_auth(tok)
            .json(&json!({"allowed_cidrs": ["10.20.0.0/16"], "block_cloud_metadata": true}))
            .send()
            .await?;
        assert_eq!(put_resp.status(), reqwest::StatusCode::FORBIDDEN);
    }

    // 2. SuperAdmin without recent re-auth gets 403 REAUTH_REQUIRED on PUT
    let stale_resp = http
        .put(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin_stale")
        .json(&json!({"allowed_cidrs": ["10.20.0.0/16"], "block_cloud_metadata": true}))
        .send()
        .await?;
    assert_eq!(stale_resp.status(), reqwest::StatusCode::FORBIDDEN);
    let stale_json: Value = stale_resp.json().await?;
    assert_eq!(stale_json["code"], "REAUTH_REQUIRED");

    // 3. SuperAdmin cannot allowlist metadata, link-local, loopback, /0, host-bit CIDRs, or disable block_cloud_metadata
    let bad_payloads = [
        json!({"allowed_cidrs": ["10.20.0.0/16"], "block_cloud_metadata": false}),
        json!({"allowed_cidrs": ["169.254.169.254/32"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["169.254.0.0/16"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["fd00:ec2::254/128"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["fc00::/7"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["fe80::/10"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["127.0.0.0/8"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["::1/128"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["0.0.0.0/0"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["10.20.0.5/24"], "block_cloud_metadata": true}),
        json!({"allowed_cidrs": ["not-a-cidr"], "block_cloud_metadata": true}),
    ];
    for body in bad_payloads {
        let resp = http
            .put(format!("{base_url}/api/v1/system/egress-allowlist"))
            .bearer_auth("tok_admin")
            .json(&body)
            .send()
            .await?;
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            "expected 422 for payload {body}"
        );
    }

    // Also test direct helper validation
    assert!(validate_allowlist_cidr("169.254.169.254/32".parse::<IpNet>()?).is_err());
    assert!(validate_allowlist_cidr("fd00:ec2::254/128".parse::<IpNet>()?).is_err());
    assert!(validate_allowlist_cidr("10.20.0.0/16".parse::<IpNet>()?).is_ok());

    // 4. Valid PUT with reversed input order & Idempotency-Key -> deterministic cidr ASC output, replay, and conflict
    let idem_key = "idem-allowlist-update-001";
    let valid_body = json!({
        "allowed_cidrs": ["fd12:3456::/32", "10.20.0.0/16"],
        "block_cloud_metadata": true,
        "purpose": "all",
        "description": "Self-hosted internal Bark and SMTP relay"
    });
    let put_ok = http
        .put(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)
        .json(&valid_body)
        .send()
        .await?;
    assert_eq!(put_ok.status(), reqwest::StatusCode::OK);
    assert!(put_ok.headers().contains_key(X_REQUEST_ID_HEADER.as_str()));
    let put_json: Value = put_ok.json().await?;
    assert_eq!(put_json["block_cloud_metadata"], true);
    assert_eq!(
        put_json["allowed_cidrs"],
        json!(["10.20.0.0/16", "fd12:3456::/32"])
    );

    // Replay with identical body & Idempotency-Key
    let replay_ok = http
        .put(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)
        .json(&valid_body)
        .send()
        .await?;
    assert_eq!(replay_ok.status(), reqwest::StatusCode::OK);
    assert_eq!(
        replay_ok
            .headers()
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // Same Idempotency-Key with different body -> 409 IDEMPOTENCY_KEY_CONFLICT
    let conflict_resp = http
        .put(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)
        .json(&json!({"allowed_cidrs": ["192.168.50.0/24"], "block_cloud_metadata": true}))
        .send()
        .await?;
    assert_eq!(conflict_resp.status(), reqwest::StatusCode::CONFLICT);
    let conflict_json: Value = conflict_resp.json().await?;
    assert_eq!(conflict_json["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 5. GET returns persisted allowlist in deterministic order; POST & DELETE entry CRUD + Idempotency-Key
    let get_ok = http
        .get(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin")
        .send()
        .await?;
    assert_eq!(get_ok.status(), reqwest::StatusCode::OK);
    let get_json: Value = get_ok.json().await?;
    assert_eq!(
        get_json["allowed_cidrs"],
        json!(["10.20.0.0/16", "fd12:3456::/32"])
    );

    let post_idem_key = "idem-allowlist-post-001";
    let post_body = json!({
        "cidr": "192.168.100.0/24",
        "purpose": "notification_smtp",
        "description": "LAN SMTP"
    });
    let post_entry = http
        .post(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), post_idem_key)
        .json(&post_body)
        .send()
        .await?;
    assert_eq!(post_entry.status(), reqwest::StatusCode::CREATED);
    let created_dto: Value = post_entry.json().await?;
    let created_id = created_dto["id"].as_str().expect("entry id").to_string();

    // POST replay with identical Idempotency-Key + body -> 201 Created + X-Idempotency-Replayed: true
    let post_replay = http
        .post(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), post_idem_key)
        .json(&post_body)
        .send()
        .await?;
    assert_eq!(post_replay.status(), reqwest::StatusCode::CREATED);
    assert_eq!(
        post_replay
            .headers()
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let post_replay_dto: Value = post_replay.json().await?;
    assert_eq!(post_replay_dto["id"].as_str(), Some(created_id.as_str()));

    // POST with same Idempotency-Key but different payload -> 409 IDEMPOTENCY_KEY_CONFLICT
    let post_conflict = http
        .post(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), post_idem_key)
        .json(&json!({
            "cidr": "192.168.101.0/24",
            "purpose": "notification_smtp",
            "description": "Different LAN SMTP"
        }))
        .send()
        .await?;
    assert_eq!(post_conflict.status(), reqwest::StatusCode::CONFLICT);
    let post_conflict_json: Value = post_conflict.json().await?;
    assert_eq!(post_conflict_json["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // Duplicate POST without Idempotency-Key -> 409 ResourceConflict
    let dup_entry = http
        .post(format!("{base_url}/api/v1/system/egress-allowlist"))
        .bearer_auth("tok_admin")
        .json(&json!({
            "cidr": "192.168.100.0/24",
            "purpose": "notification_smtp",
            "description": "dup"
        }))
        .send()
        .await?;
    assert_eq!(dup_entry.status(), reqwest::StatusCode::CONFLICT);

    // 6. Load allowlist via cp_system worker pool and verify PolicyEgressValidator behavior
    let sys_repo = C08Repo::new(pools.system.clone());
    let worker_rows = sys_repo.list_allowlist_for_worker().await?;
    let allowlist_entries: Vec<EgressAllowlistEntry> = worker_rows
        .iter()
        .map(|r| EgressAllowlistEntry {
            cidr: r.cidr,
            purpose: EgressAllowlistPurpose::from_db_str(&r.purpose).expect("valid purpose"),
            description: r.description.clone(),
        })
        .collect();

    let validator = PolicyEgressValidator::new().with_allowlist(allowlist_entries);

    // 10.20.0.5 is now allowed for Bark (http) and SMTP (socket) and Webhook (https)
    let bark_ok = validator
        .validate_url(
            "http://10.20.0.5:8080/push",
            EgressPurpose::NotificationBark,
        )
        .await?;
    assert!(bark_ok.allowlist_matched.is_some());

    let smtp_ok = validate_socket_target_with(
        &validator,
        "192.168.100.10",
        587,
        EgressPurpose::NotificationSmtp,
    )
    .await?;
    assert_eq!(smtp_ok.len(), 1);

    // Purpose isolation: 192.168.100.10 was allowlisted for NotificationSmtp ONLY -> blocked for Bark & DnsWebhook!
    let mismatch_err = validator
        .validate_url(
            "http://192.168.100.10:8080/push",
            EgressPurpose::NotificationBark,
        )
        .await
        .expect_err("purpose mismatch must be blocked");
    assert_eq!(mismatch_err.code, ErrorCode::EgressBlocked);

    // Non-allowlisted private IP & metadata remain blocked!
    assert!(validator
        .validate_url(
            "https://172.16.0.5/hook",
            EgressPurpose::NotificationWebhook
        )
        .await
        .is_err());
    assert!(validator
        .validate_url(
            "http://169.254.169.254/latest/meta-data",
            EgressPurpose::NotificationBark
        )
        .await
        .is_err());

    // Even if someone passes metadata CIDRs directly to PolicyEgressValidator, metadata is STILL unconditionally blocked!
    let poisoned_validator = PolicyEgressValidator::new().with_allowlist(vec![
        EgressAllowlistEntry {
            cidr: "169.254.169.254/32".parse()?,
            purpose: EgressAllowlistPurpose::All,
            description: "poisoned".to_string(),
        },
        EgressAllowlistEntry {
            cidr: "fd00:ec2::254/128".parse()?,
            purpose: EgressAllowlistPurpose::All,
            description: "poisoned v6".to_string(),
        },
    ]);
    assert_eq!(
        poisoned_validator
            .validate_url(
                "http://169.254.169.254/latest/meta-data",
                EgressPurpose::NotificationBark
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::EgressBlocked
    );
    assert_eq!(
        poisoned_validator
            .validate_url(
                "https://[fd00:ec2::254]/latest/meta-data",
                EgressPurpose::NotificationWebhook
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::EgressBlocked
    );

    // Delete entry via DELETE /api/v1/system/egress-allowlist/{id} with Idempotency-Key replay & conflict
    let del_idem_key = "idem-allowlist-del-001";
    let del_resp = http
        .delete(format!(
            "{base_url}/api/v1/system/egress-allowlist/{created_id}"
        ))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), del_idem_key)
        .send()
        .await?;
    assert_eq!(del_resp.status(), reqwest::StatusCode::NO_CONTENT);

    let del_replay = http
        .delete(format!(
            "{base_url}/api/v1/system/egress-allowlist/{created_id}"
        ))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), del_idem_key)
        .send()
        .await?;
    assert_eq!(del_replay.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(
        del_replay
            .headers()
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    let other_id = Uuid::new_v4();
    let del_conflict = http
        .delete(format!(
            "{base_url}/api/v1/system/egress-allowlist/{other_id}"
        ))
        .bearer_auth("tok_admin")
        .header(IDEMPOTENCY_KEY_HEADER.as_str(), del_idem_key)
        .send()
        .await?;
    assert_eq!(del_conflict.status(), reqwest::StatusCode::CONFLICT);
    let del_conflict_json: Value = del_conflict.json().await?;
    assert_eq!(del_conflict_json["code"], "IDEMPOTENCY_KEY_CONFLICT");

    let del_missing = http
        .delete(format!(
            "{base_url}/api/v1/system/egress-allowlist/{created_id}"
        ))
        .bearer_auth("tok_admin")
        .send()
        .await?;
    assert_eq!(del_missing.status(), reqwest::StatusCode::NOT_FOUND);

    // Verify audit logs recorded the allowlist mutations
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action LIKE 'egress_allowlist.%'",
    )
    .fetch_one(&admin_pool)
    .await?;
    assert!(audit_count >= 3);

    srv_handle.abort();
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

// ============================================================================
// 5. Real PG17 Transactional Outbox Dedupe, SKIP LOCKED & Delivery Lifecycle
// ============================================================================

#[tokio::test]
async fn c08_notification_outbox_tx_dedupe_skip_locked_and_receipts_pg17() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let seed = seed_c08_fixture(&admin_pool).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;

    let app_repo = C08Repo::new(pools.app.clone());
    let sys_repo = Arc::new(C08Repo::new(pools.system.clone()));

    let principal_a = make_principal(seed.user_a_id, "user_a_c08", Role::Member, false);
    let principal_b = make_principal(seed.user_b_id, "user_b_c08", Role::Member, false);

    // 1. Atomic enqueue inside business TX: rollback leaves 0 rows; commit persists atomically.
    let rollback_event = Uuid::new_v4();
    {
        let mut tx = begin_rls_tx(&pools.app, &principal_a).await?;
        let out = C08Repo::enqueue_outbox_in_tx(
            &mut tx,
            &EnqueueOutboxInput {
                tenant_user_id: Some(seed.user_a_id),
                channel_id: seed.channel_a1_id,
                event_id: rollback_event,
                event_type: "instance.stopped".to_string(),
                severity: NotificationSeverity::Info,
                dedupe_key: None,
                payload_redacted: json!({"title": "Stopped", "secret": "[REDACTED]"}),
                max_attempts: 3,
                next_attempt_at: None,
            },
        )
        .await?;
        assert!(!out.deduplicated);
        tx.rollback().await?;
    }
    assert!(app_repo
        .list_outbox_for_principal(&principal_a, 50)
        .await?
        .is_empty());

    // 2. Commit + (event_id, channel_id) dedupe (same event+channel deduplicates; different channel creates new row)
    let event_1 = Uuid::new_v4();
    let mut tx = begin_rls_tx(&pools.app, &principal_a).await?;
    let first = C08Repo::enqueue_outbox_in_tx(
        &mut tx,
        &EnqueueOutboxInput {
            tenant_user_id: Some(seed.user_a_id),
            channel_id: seed.channel_a1_id,
            event_id: event_1,
            event_type: "traffic.threshold".to_string(),
            severity: NotificationSeverity::High,
            dedupe_key: None,
            payload_redacted: json!({"title": "90% traffic"}),
            max_attempts: 3,
            next_attempt_at: None,
        },
    )
    .await?;
    assert!(!first.deduplicated);
    assert_eq!(
        first.row.dedupe_key,
        canonical_event_channel_dedupe_key(event_1, seed.channel_a1_id)
    );

    // Duplicate enqueue for same (event_id, channel_id), even with alternate dedupe_key, must deduplicate!
    let dup = C08Repo::enqueue_outbox_in_tx(
        &mut tx,
        &EnqueueOutboxInput {
            tenant_user_id: Some(seed.user_a_id),
            channel_id: seed.channel_a1_id,
            event_id: event_1,
            event_type: "traffic.threshold".to_string(),
            severity: NotificationSeverity::High,
            dedupe_key: Some("alternate-key-attempt".to_string()),
            payload_redacted: json!({"title": "90% traffic"}),
            max_attempts: 3,
            next_attempt_at: None,
        },
    )
    .await?;
    assert!(dup.deduplicated);
    assert_eq!(dup.row.id, first.row.id);

    // Different channel for same event_id produces distinct outbox row
    let second_channel = C08Repo::enqueue_outbox_in_tx(
        &mut tx,
        &EnqueueOutboxInput {
            tenant_user_id: Some(seed.user_a_id),
            channel_id: seed.channel_a2_id,
            event_id: event_1,
            event_type: "traffic.threshold".to_string(),
            severity: NotificationSeverity::High,
            dedupe_key: None,
            payload_redacted: json!({"title": "90% traffic"}),
            max_attempts: 3,
            next_attempt_at: None,
        },
    )
    .await?;
    assert!(!second_channel.deduplicated);
    assert_ne!(second_channel.row.id, first.row.id);
    tx.commit().await?;

    // RLS isolation: Tenant B cannot see Tenant A's outbox rows
    assert!(app_repo
        .list_outbox_for_principal(&principal_b, 50)
        .await?
        .is_empty());
    assert!(app_repo
        .get_outbox_by_id(&principal_b, first.row.id)
        .await?
        .is_none());

    // Enqueue 2 more rows so we have 4 total pending rows to test concurrent SKIP LOCKED
    let event_2 = Uuid::new_v4();
    let event_3 = Uuid::new_v4();
    app_repo
        .enqueue_outbox(
            &principal_a,
            &EnqueueOutboxInput {
                tenant_user_id: Some(seed.user_a_id),
                channel_id: seed.channel_a1_id,
                event_id: event_2,
                event_type: "backup.failed".to_string(),
                severity: NotificationSeverity::Critical,
                dedupe_key: None,
                payload_redacted: json!({"title": "Backup failed"}),
                max_attempts: 2,
                next_attempt_at: None,
            },
        )
        .await?;
    app_repo
        .enqueue_outbox(
            &principal_b,
            &EnqueueOutboxInput {
                tenant_user_id: Some(seed.user_b_id),
                channel_id: seed.channel_b1_id,
                event_id: event_3,
                event_type: "ip.rotated".to_string(),
                severity: NotificationSeverity::Info,
                dedupe_key: None,
                payload_redacted: json!({"title": "IP rotated"}),
                max_attempts: 3,
                next_attempt_at: None,
            },
        )
        .await?;

    // 3. Concurrent worker polling with SKIP LOCKED claims disjoint batches
    let claim_now = Utc::now() + ChronoDuration::seconds(1);
    let mut join_set = JoinSet::new();
    for _ in 0..2 {
        let r = Arc::clone(&sys_repo);
        join_set.spawn(async move { r.claim_pending_outbox_batch(2, claim_now, 60).await });
    }
    let batch1 = join_set.join_next().await.expect("join1")??;
    let batch2 = join_set.join_next().await.expect("join2")??;
    assert_eq!(batch1.len(), 2);
    assert_eq!(batch2.len(), 2);
    let mut claimed_ids: Vec<Uuid> = batch1
        .iter()
        .chain(batch2.iter())
        .map(|row| {
            assert_eq!(row.status, NotificationOutboxStatus::Sending);
            assert_eq!(row.attempt_count, 1);
            row.id.0
        })
        .collect();
    claimed_ids.sort();
    claimed_ids.dedup();
    assert_eq!(
        claimed_ids.len(),
        4,
        "SKIP LOCKED must claim 4 distinct rows"
    );

    // 4. Receipt & retry backoff lifecycle transitions:
    // Row A: retryable failure -> pending with backoff -> reclaim -> accepted -> delivered
    let row_a = first.row.id;
    let retry_t = Utc::now();
    let retried = sys_repo
        .mark_outbox_retry_or_failed(row_a, "HTTP 503 upstream", true, retry_t, 10)
        .await?;
    assert_eq!(retried.status, NotificationOutboxStatus::Pending);
    assert_eq!(retried.attempt_count, 1);
    assert!(
        retried.next_attempt_at
            >= retry_t + ChronoDuration::seconds(10) - ChronoDuration::milliseconds(1),
        "expected >=10s backoff (accounting for PG microsecond truncation), got {:?}",
        retried.next_attempt_at - retry_t
    );
    assert_eq!(retried.last_error.as_deref(), Some("HTTP 503 upstream"));

    // Not due yet before backoff expires
    let too_early = sys_repo
        .claim_pending_outbox_batch(10, retry_t + ChronoDuration::seconds(2), 60)
        .await?;
    assert!(too_early.iter().all(|r| r.id != row_a));

    // Claimed once backoff expires
    let due_again = sys_repo
        .claim_pending_outbox_batch(10, retry_t + ChronoDuration::seconds(15), 60)
        .await?;
    assert!(due_again
        .iter()
        .any(|r| r.id == row_a && r.attempt_count == 2));

    let accepted_at = Utc::now();
    let accepted = sys_repo
        .mark_outbox_accepted(row_a, Some("rcpt-webhook-123"), accepted_at)
        .await?;
    assert_eq!(accepted.status, NotificationOutboxStatus::Accepted);
    assert_eq!(
        accepted.provider_receipt_id.as_deref(),
        Some("rcpt-webhook-123")
    );
    assert!(accepted.accepted_at().is_some());

    let delivered = sys_repo
        .mark_outbox_delivered(row_a, None, Utc::now())
        .await?;
    assert_eq!(delivered.status, NotificationOutboxStatus::Delivered);
    assert_eq!(
        delivered.provider_receipt_id.as_deref(),
        Some("rcpt-webhook-123")
    );

    // Row B (second_channel): non-retryable 400 -> immediately failed
    let failed = sys_repo
        .mark_outbox_retry_or_failed(
            second_channel.row.id,
            "HTTP 400 bad payload",
            false,
            Utc::now(),
            10,
        )
        .await?;
    assert_eq!(failed.status, NotificationOutboxStatus::Failed);

    // Row C (event_2, max_attempts=2): retryable attempt 1 -> pending; attempt 2 -> failed (max_attempts reached)
    let row_c = batch1
        .iter()
        .chain(batch2.iter())
        .find(|r| r.event_id == event_2)
        .expect("event_2 claimed")
        .id;
    let c_retry = sys_repo
        .mark_outbox_retry_or_failed(row_c, "timeout 1", true, retry_t, 5)
        .await?;
    assert_eq!(c_retry.status, NotificationOutboxStatus::Pending);
    let _c_reclaimed = sys_repo
        .claim_pending_outbox_batch(10, retry_t + ChronoDuration::seconds(10), 60)
        .await?;
    let c_failed = sys_repo
        .mark_outbox_retry_or_failed(
            row_c,
            "timeout 2",
            true,
            retry_t + ChronoDuration::seconds(11),
            5,
        )
        .await?;
    assert_eq!(c_failed.status, NotificationOutboxStatus::Failed);
    assert_eq!(c_failed.attempt_count, 2);

    // Row D (event_3): suppressed during quiet hours
    let row_d = batch1
        .iter()
        .chain(batch2.iter())
        .find(|r| r.event_id == event_3)
        .expect("event_3 claimed")
        .id;
    let suppressed = sys_repo
        .mark_outbox_suppressed(row_d, "suppressed by quiet hours")
        .await?;
    assert_eq!(suppressed.status, NotificationOutboxStatus::Suppressed);

    // System fault channel enqueue (tenant_user_id = NULL) under worker scope
    let mut sys_tx = cp_db::db::begin_worker_tx(&pools.system).await?;
    let sys_out = C08Repo::enqueue_outbox_in_tx(
        &mut sys_tx,
        &EnqueueOutboxInput {
            tenant_user_id: None,
            channel_id: seed.channel_sys_id,
            event_id: Uuid::new_v4(),
            event_type: "system.backup_failed".to_string(),
            severity: NotificationSeverity::Critical,
            dedupe_key: None,
            payload_redacted: json!({"title": "Backup fault"}),
            max_attempts: 1,
            next_attempt_at: None,
        },
    )
    .await?;
    sys_tx.commit().await?;

    // Claim & let lease expire at attempt_count == max_attempts -> reap_exhausted_sending_leases marks failed
    let sys_claimed = sys_repo
        .claim_pending_outbox_batch(5, Utc::now() + ChronoDuration::seconds(1), 5)
        .await?;
    assert_eq!(sys_claimed.len(), 1);
    assert_eq!(sys_claimed[0].id, sys_out.row.id);
    let reaped = sys_repo
        .reap_exhausted_sending_leases(Utc::now() + ChronoDuration::seconds(30))
        .await?;
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].id, sys_out.row.id);
    assert_eq!(reaped[0].status, NotificationOutboxStatus::Failed);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

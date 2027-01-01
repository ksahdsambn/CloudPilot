//! Stage B task B06 integration test suite (`API-01`, `LOG-01`).
//!
//! Verifies HTTP common protocol: `X-Request-Id` middleware & propagation, unified `ApiError`
//! status codes & message sanitization & `429 Retry-After`, `PaginationParams` & `PaginatedResponse<T>`,
//! `AuthContext` + CSRF/Origin + 5-min re-auth + `X-Confirmation-Token`, `Idempotency-Key` +
//! canonical request digest (`sha256:...`) + 409 conflict/replay, SSE framing/reconnect/heartbeat/revocation,
//! and HTTP header/audit summary redaction.

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    vectors::canonical_params_digest, ApiTokenId, AuthIdentityType, AuthPrincipal, CoreError,
    ErrorCode, ErrorDetail, ErrorResponse, EventId, IdempotencyKey, JobId, RequestId,
    ResourceGenerationRef, ResourceKind, Role, SessionId, SortDir, SseEventEnvelope, SseEventType,
    UserId, UserStatus,
};
use cp_http::common::async_trait;
use cp_http::common::axum::{
    extract::State,
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, REFERER, RETRY_AFTER},
        HeaderMap, HeaderValue, Method, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use cp_http::common::{
    bytes_to_digest_str, canonical_request_digest, compute_target_scope_digest,
    default_idempotency_expiry, digest_str_to_bytes, evaluate_resume_gap, format_sse_frame,
    parse_last_event_id, ping_envelope, redact_headers, require_recent_reauth,
    resync_required_envelope, sanitize_audit_summary, sanitize_audit_summary_str, serve_listener,
    session_revoked_envelope, sse_response, verify_csrf_and_origin, with_request_id_layer,
    ApiError, AppState, AuthAuthenticator, AuthContext, AuthRequestMetadata, AuthenticatedSession,
    ConfirmationToken, ExtractedIdempotencyKey, ExtractedRequestId, IdempotencyCompletion,
    IdempotencyRecordStatus, IdempotencyResolution, IdempotencyStore, InMemoryIdempotencyStore,
    KeysetCursor, OptionalConfirmationToken, PaginatedResponse, PaginationParams,
    PresentedCredential, SseProtocolStream, SseResumeParams, DEFAULT_PAGE_LIMIT,
    DEFAULT_RESYNC_ENDPOINTS, IDEMPOTENCY_KEY_HEADER, MAX_PAGE_LIMIT, REAUTH_MAX_AGE_SECS,
    REDACTED_VALUE, SSE_HEARTBEAT_INTERVAL, X_CONFIRMATION_TOKEN_HEADER, X_CSRF_TOKEN_HEADER,
    X_IDEMPOTENCY_REPLAYED_HEADER, X_REQUEST_ID_HEADER,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

#[derive(Clone)]
struct MockAuthenticator {
    session_principal: AuthPrincipal,
    token_principal: AuthPrincipal,
    disabled_principal: AuthPrincipal,
    expected_csrf: String,
}

impl Default for MockAuthenticator {
    fn default() -> Self {
        let uid = UserId::from(Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888));
        Self {
            session_principal: AuthPrincipal {
                user_id: uid,
                external_id: Uuid::from_u128(1),
                username: "alice_admin".to_string(),
                role: Role::SuperAdmin,
                status: UserStatus::Active,
                token_version: 1,
                identity_type: AuthIdentityType::Session,
                session_id: Some(SessionId::from(Uuid::from_u128(10))),
                api_token_id: None,
                scopes: vec![],
                iana_timezone: "UTC".to_string(),
                mfa_verified: true,
                last_reauth_at: Some(Utc::now()),
            },
            token_principal: AuthPrincipal {
                user_id: uid,
                external_id: Uuid::from_u128(2),
                username: "ci_bot".to_string(),
                role: Role::Member,
                status: UserStatus::Active,
                token_version: 1,
                identity_type: AuthIdentityType::ApiToken,
                session_id: None,
                api_token_id: Some(ApiTokenId::from(Uuid::from_u128(20))),
                scopes: vec!["instances:read".to_string(), "instances:write".to_string()],
                iana_timezone: "Asia/Shanghai".to_string(),
                mfa_verified: false,
                last_reauth_at: None,
            },
            disabled_principal: AuthPrincipal {
                user_id: uid,
                external_id: Uuid::from_u128(3),
                username: "locked_user".to_string(),
                role: Role::Readonly,
                status: UserStatus::Disabled,
                token_version: 2,
                identity_type: AuthIdentityType::ApiToken,
                session_id: None,
                api_token_id: Some(ApiTokenId::from(Uuid::from_u128(30))),
                scopes: vec!["*".to_string()],
                iana_timezone: "UTC".to_string(),
                mfa_verified: false,
                last_reauth_at: None,
            },
            expected_csrf: "csrf_secret_token_abc123".to_string(),
        }
    }
}

#[async_trait]
impl AuthAuthenticator for MockAuthenticator {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        _meta: &AuthRequestMetadata,
    ) -> cp_core::CoreResult<AuthenticatedSession> {
        match credential {
            PresentedCredential::BearerToken(tok) if tok == "cp_tok_valid_member" => {
                Ok(AuthenticatedSession {
                    principal: self.token_principal.clone(),
                    csrf_token: None,
                })
            }
            PresentedCredential::BearerToken(tok) if tok == "cp_tok_disabled" => {
                Ok(AuthenticatedSession {
                    principal: self.disabled_principal.clone(),
                    csrf_token: None,
                })
            }
            PresentedCredential::SessionCookie { session_token, .. }
                if session_token == "sess_valid_admin" =>
            {
                Ok(AuthenticatedSession {
                    principal: self.session_principal.clone(),
                    csrf_token: Some(self.expected_csrf.clone()),
                })
            }
            _ => Err(CoreError::new(
                ErrorCode::Unauthorized,
                "invalid session or bearer token",
            )),
        }
    }
}

struct RawHttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

async fn spawn_router(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_listener(listener, router).await;
    });
    addr
}

async fn send_raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut resp_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    RawHttpResponse {
        status,
        headers: resp_headers,
        body: resp_body.to_string(),
    }
}

#[tokio::test]
async fn request_id_middleware_propagates_and_sanitizes_over_http() {
    let app = with_request_id_layer(cp_http::routes::build_router(AppState::default()));
    let addr = spawn_router(app).await;

    // 1. Missing X-Request-Id -> generated req_<ULID>
    let res1 = send_raw_http(addr, "GET", "/api/v1/system/health/live", &[], "").await;
    assert_eq!(res1.status, 200);
    let gen_id = res1
        .headers
        .get("x-request-id")
        .expect("missing X-Request-Id");
    assert!(
        gen_id.starts_with("req_"),
        "unexpected generated id: {gen_id}"
    );

    // 2. Valid client X-Request-Id -> preserved
    let res2 = send_raw_http(
        addr,
        "GET",
        "/api/v1/system/health/ready",
        &[("X-Request-Id", "req_client-trace:42.abc")],
        "",
    )
    .await;
    assert_eq!(res2.status, 200);
    assert_eq!(
        res2.headers.get("x-request-id").map(String::as_str),
        Some("req_client-trace:42.abc")
    );

    // 3. Invalid client X-Request-Id (spaces/oversized) -> replaced with fresh req_
    let long_bad = "x".repeat(200);
    let res3 = send_raw_http(
        addr,
        "GET",
        "/api/v1/system/health/live",
        &[("X-Request-Id", &long_bad)],
        "",
    )
    .await;
    assert_eq!(res3.status, 200);
    let replaced = res3.headers.get("x-request-id").unwrap();
    assert!(replaced.starts_with("req_"));
    assert_ne!(replaced, &long_bad);
}

#[tokio::test]
async fn api_error_status_codes_retry_after_and_sanitization() {
    async fn err_handler(
        ExtractedRequestId(req_id): ExtractedRequestId,
        cp_http::common::axum::extract::Path(kind): cp_http::common::axum::extract::Path<String>,
    ) -> Response {
        match kind.as_str() {
            "401" => ApiError::unauthorized(req_id, "UNAUTHENTICATED", "missing credentials").into_response(),
            "403" => ApiError::forbidden(req_id, "FORBIDDEN", "role denied").into_response(),
            "404" => ApiError::not_found(req_id, "instance inst_9 not found").into_response(),
            "409" => ApiError::new(
                CoreError::new(ErrorCode::IdempotencyKeyConflict, "params digest mismatch"),
                req_id,
            )
            .into_response(),
            "422" => ApiError::validation(
                req_id,
                "invalid parameters",
                vec![ErrorDetail {
                    field: "limit".to_string(),
                    reason: "SELECT * FROM pg_shadow failed".to_string(),
                    code: Some("OUT_OF_RANGE".to_string()),
                }],
            )
            .into_response(),
            "429" => ApiError::rate_limited(req_id, 42, "slow down").into_response(),
            "429_default" => ApiError::new(
                CoreError::new(ErrorCode::ProviderThrottled, "AWS RateExceeded"),
                req_id,
            )
            .into_response(),
            "500_sql" => ApiError::new(
                CoreError::new(
                    ErrorCode::DatabaseError,
                    "sqlx error: SELECT password_hash FROM users WHERE id = 1 postgres://cp:secret@10.0.0.2/cp",
                ),
                req_id,
            )
            .into_response(),
            "500_panic" => ApiError::new(
                CoreError::new(
                    ErrorCode::InternalError,
                    "panicked at crates/cp-providers/src/secrets.rs:88: key=/run/secrets/master.key",
                ),
                req_id,
            )
            .into_response(),
            "502" => ApiError::bad_gateway(req_id, "upstream gateway failed").into_response(),
            "503" => ApiError::service_unavailable(req_id, "maintenance active").into_response(),
            _ => ApiError::internal(req_id).into_response(),
        }
    }

    let router = with_request_id_layer(
        Router::new()
            .route("/err/{kind}", get(err_handler))
            .with_state(AppState::default()),
    );
    let addr = spawn_router(router).await;

    let cases: &[(&str, u16, &str, bool)] = &[
        ("401", 401, "UNAUTHENTICATED", false),
        ("403", 403, "FORBIDDEN", false),
        ("404", 404, "NOT_FOUND", false),
        ("409", 409, "IDEMPOTENCY_KEY_CONFLICT", false),
        ("422", 422, "VALIDATION_ERROR", false),
        ("429", 429, "RATE_LIMITED", true),
        ("429_default", 429, "PROVIDER_THROTTLED", true),
        ("500_sql", 500, "DATABASE_ERROR", false),
        ("500_panic", 500, "INTERNAL_ERROR", false),
        ("502", 502, "UPSTREAM_BAD_GATEWAY", true),
        ("503", 503, "SERVICE_UNAVAILABLE", true),
    ];

    for (kind, expected_status, expected_code, expected_retryable) in cases {
        let res = send_raw_http(
            addr,
            "GET",
            &format!("/err/{kind}"),
            &[("X-Request-Id", "req_err_case_01")],
            "",
        )
        .await;
        assert_eq!(res.status, *expected_status, "failed for kind={kind}");
        assert_eq!(
            res.headers.get("x-request-id").map(String::as_str),
            Some("req_err_case_01")
        );

        let err_json: ErrorResponse = serde_json::from_str(&res.body).unwrap();
        assert_eq!(err_json.code, *expected_code);
        assert_eq!(err_json.request_id, "req_err_case_01");
        assert_eq!(err_json.retryable, *expected_retryable);
        assert!(!err_json.message.contains("SELECT"));
        assert!(!err_json.message.contains("postgres://"));
        assert!(!err_json.message.contains("panicked at"));
        assert!(!err_json.message.contains("/run/secrets"));
        assert!(!err_json.message.contains(".rs:"));

        if *expected_status == 429 {
            let ra = res
                .headers
                .get(RETRY_AFTER.as_str())
                .expect("429 MUST include Retry-After");
            let secs: u64 = ra.parse().unwrap();
            assert!(secs >= 1);
            if *kind == "429" {
                assert_eq!(secs, 42);
            }
        }

        if *kind == "422" {
            let details = err_json.details.expect("422 details expected");
            assert!(!details[0].reason.contains("SELECT"));
            assert!(!details[0].reason.contains("pg_shadow"));
        }
    }
}

#[tokio::test]
async fn pagination_bounds_tie_breaker_and_cursors() {
    async fn list_handler(
        params: PaginationParams,
    ) -> Result<Json<PaginatedResponse<Value>>, ApiError> {
        let sort = params
            .resolve_sort(&["created_at", "name", "id"], "created_at", "id")
            .map_err(|e| ApiError::new(e, RequestId::new()))?;
        let items = vec![
            json!({"id": "1", "name": "alpha"}),
            json!({"id": "2", "name": "beta"}),
        ];
        let paged = PaginatedResponse::paginate_slice(&items, &params, &sort)
            .map_err(|e| ApiError::new(e, RequestId::new()))?;
        Ok(Json(paged))
    }

    let router = with_request_id_layer(
        Router::new()
            .route("/items", get(list_handler))
            .with_state(AppState::default()),
    );
    let addr = spawn_router(router).await;

    // Default limit = 50
    let res_default = send_raw_http(addr, "GET", "/items", &[], "").await;
    assert_eq!(res_default.status, 200);
    let body_default: PaginatedResponse<Value> = serde_json::from_str(&res_default.body).unwrap();
    assert_eq!(body_default.pagination.limit, DEFAULT_PAGE_LIMIT);
    assert_eq!(body_default.pagination.sort_by, "created_at");
    assert_eq!(body_default.pagination.sort_dir, SortDir::Desc);
    assert_eq!(body_default.items.len(), 2);

    // limit = 200 (allowed max)
    let res_200 = send_raw_http(addr, "GET", "/items?limit=200&sort_dir=asc", &[], "").await;
    assert_eq!(res_200.status, 200);
    let body_200: PaginatedResponse<Value> = serde_json::from_str(&res_200.body).unwrap();
    assert_eq!(body_200.pagination.limit, MAX_PAGE_LIMIT);
    assert_eq!(body_200.pagination.sort_dir, SortDir::Asc);

    // limit = 0 -> 422
    let res_0 = send_raw_http(addr, "GET", "/items?limit=0", &[], "").await;
    assert_eq!(res_0.status, 422);
    let err_0: ErrorResponse = serde_json::from_str(&res_0.body).unwrap();
    assert_eq!(err_0.code, "VALIDATION_ERROR");

    // limit = 201 -> 422
    let res_201 = send_raw_http(addr, "GET", "/items?limit=201", &[], "").await;
    assert_eq!(res_201.status, 422);
    let err_201: ErrorResponse = serde_json::from_str(&res_201.body).unwrap();
    assert_eq!(err_201.code, "VALIDATION_ERROR");

    // limit = -1 / non-numeric -> 422
    let res_neg = send_raw_http(addr, "GET", "/items?limit=-1", &[], "").await;
    assert_eq!(res_neg.status, 422);
    let res_alpha = send_raw_http(addr, "GET", "/items?limit=abc", &[], "").await;
    assert_eq!(res_alpha.status, 422);

    // invalid sort_by -> 422
    let res_bad_sort = send_raw_http(addr, "GET", "/items?sort_by=drop_table", &[], "").await;
    assert_eq!(res_bad_sort.status, 422);

    // Stable tie-breaker verification
    let p = PaginationParams::new(
        Some(1),
        None,
        None,
        Some("created_at".into()),
        Some(SortDir::Desc),
    )
    .unwrap();
    let resolved = p
        .resolve_sort(&["created_at", "id"], "created_at", "id")
        .unwrap();
    assert_eq!(resolved.to_sql_order_by(), "created_at DESC, id DESC");

    // Keyset cursor roundtrip & pagination slicing
    let all = vec!["a", "b", "c"];
    let page1 = PaginatedResponse::paginate_slice(&all, &p, &resolved).unwrap();
    assert_eq!(page1.items, vec!["a"]);
    assert!(page1.pagination.has_more);
    assert_eq!(page1.pagination.total_count, Some(3));
    let next_cursor = page1.pagination.next_cursor.clone().unwrap();

    let p2 = PaginationParams::new(Some(2), Some(next_cursor), None, None, None).unwrap();
    let page2 = PaginatedResponse::paginate_slice(&all, &p2, &resolved).unwrap();
    assert_eq!(page2.items, vec!["b", "c"]);
    assert!(!page2.pagination.has_more);
    assert_eq!(page2.pagination.next_cursor, None);

    let keyset = KeysetCursor::new(json!("2026-12-31T00:00:00Z"), "row_99");
    let encoded = keyset.encode().unwrap();
    assert_eq!(KeysetCursor::decode(&encoded).unwrap(), keyset);
    assert!(KeysetCursor::decode("not_valid_base64!!!").is_err());
}

#[tokio::test]
async fn auth_context_csrf_origin_reauth_and_confirmation_token() {
    async fn read_me(auth: AuthContext) -> Json<Value> {
        Json(json!({
            "username": auth.principal.username,
            "role": auth.principal.role,
            "request_id": auth.request_id.0,
        }))
    }

    async fn high_risk_action(
        auth: AuthContext,
        ConfirmationToken(conf): ConfirmationToken,
        OptionalConfirmationToken(opt): OptionalConfirmationToken,
    ) -> Result<Json<Value>, ApiError> {
        auth.require_super_admin()
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        auth.require_recent_reauth(Utc::now())
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        Ok(Json(json!({
            "confirmed": conf,
            "opt": opt,
            "actor": auth.principal.username,
        })))
    }

    let mock_auth = Arc::new(MockAuthenticator::default());
    let state = AppState::default()
        .with_authenticator(mock_auth.clone())
        .with_allowed_origins(vec!["https://cp.example.com".to_string()]);
    let router = with_request_id_layer(
        Router::new()
            .route("/me", get(read_me))
            .route("/danger", post(high_risk_action))
            .with_state(state),
    );
    let addr = spawn_router(router).await;

    // 1. Missing creds -> 401
    let r_unauth = send_raw_http(addr, "GET", "/me", &[], "").await;
    assert_eq!(r_unauth.status, 401);

    // 2. Disabled user Bearer token -> 401
    let r_disabled = send_raw_http(
        addr,
        "GET",
        "/me",
        &[("Authorization", "Bearer cp_tok_disabled")],
        "",
    )
    .await;
    assert_eq!(r_disabled.status, 401);

    // 3. Valid Bearer token on GET -> 200
    let r_bearer = send_raw_http(
        addr,
        "GET",
        "/me",
        &[("Authorization", "Bearer cp_tok_valid_member")],
        "",
    )
    .await;
    assert_eq!(r_bearer.status, 200);

    // 4. Session cookie on GET without X-CSRF-Token -> 200
    let r_sess_get = send_raw_http(
        addr,
        "GET",
        "/me",
        &[("Cookie", "cp_session=sess_valid_admin")],
        "",
    )
    .await;
    assert_eq!(r_sess_get.status, 200);

    // 5. Session cookie on POST without X-CSRF-Token -> 403 CSRF_INVALID
    let r_no_csrf = send_raw_http(
        addr,
        "POST",
        "/danger",
        &[
            ("Cookie", "cp_session=sess_valid_admin"),
            ("Origin", "https://cp.example.com"),
            ("X-Confirmation-Token", "conf_tok_0123456789abcdef"),
        ],
        "{}",
    )
    .await;
    assert_eq!(r_no_csrf.status, 403);
    let e_csrf: ErrorResponse = serde_json::from_str(&r_no_csrf.body).unwrap();
    assert_eq!(e_csrf.code, "CSRF_INVALID");

    // 6. Session cookie on POST with wrong Origin -> 403 CSRF_INVALID
    let r_bad_origin = send_raw_http(
        addr,
        "POST",
        "/danger",
        &[
            ("Cookie", "cp_session=sess_valid_admin"),
            ("X-CSRF-Token", "csrf_secret_token_abc123"),
            ("Origin", "https://evil.attacker.example"),
            ("X-Confirmation-Token", "conf_tok_0123456789abcdef"),
        ],
        "{}",
    )
    .await;
    assert_eq!(r_bad_origin.status, 403);
    let e_orig: ErrorResponse = serde_json::from_str(&r_bad_origin.body).unwrap();
    assert_eq!(e_orig.code, "CSRF_INVALID");

    // 7. Missing X-Confirmation-Token -> 403 CONFIRMATION_REQUIRED
    let r_no_conf = send_raw_http(
        addr,
        "POST",
        "/danger",
        &[
            ("Cookie", "cp_session=sess_valid_admin"),
            ("X-CSRF-Token", "csrf_secret_token_abc123"),
            ("Origin", "https://cp.example.com"),
        ],
        "{}",
    )
    .await;
    assert_eq!(r_no_conf.status, 403);
    let e_conf: ErrorResponse = serde_json::from_str(&r_no_conf.body).unwrap();
    assert_eq!(e_conf.code, "CONFIRMATION_REQUIRED");

    // 8. Short/invalid X-Confirmation-Token -> 403 CONFIRMATION_MISMATCH
    let r_short_conf = send_raw_http(
        addr,
        "POST",
        "/danger",
        &[
            ("Cookie", "cp_session=sess_valid_admin"),
            ("X-CSRF-Token", "csrf_secret_token_abc123"),
            ("Origin", "https://cp.example.com"),
            ("X-Confirmation-Token", "too_short"),
        ],
        "{}",
    )
    .await;
    assert_eq!(r_short_conf.status, 403);
    let e_short: ErrorResponse = serde_json::from_str(&r_short_conf.body).unwrap();
    assert_eq!(e_short.code, "CONFIRMATION_MISMATCH");

    // 9. Valid session + CSRF + Origin + ConfirmationToken + recent reauth -> 200
    let r_ok = send_raw_http(
        addr,
        "POST",
        "/danger",
        &[
            ("Cookie", "cp_session=sess_valid_admin"),
            ("X-CSRF-Token", "csrf_secret_token_abc123"),
            ("Origin", "https://cp.example.com"),
            ("X-Confirmation-Token", "conf_tok_0123456789abcdef"),
        ],
        "{}",
    )
    .await;
    assert_eq!(r_ok.status, 200);

    // 10. Direct 5-min reauth helper & target scope digest tests
    let now = Utc::now();
    let mut principal = mock_auth.session_principal.clone();
    principal.last_reauth_at = Some(now - ChronoDuration::seconds(REAUTH_MAX_AGE_SECS));
    assert!(require_recent_reauth(&principal, now).is_ok());
    principal.last_reauth_at = Some(now - ChronoDuration::seconds(REAUTH_MAX_AGE_SECS + 1));
    assert_eq!(
        require_recent_reauth(&principal, now).unwrap_err().code,
        ErrorCode::ReauthRequired
    );
    principal.last_reauth_at = None;
    assert_eq!(
        require_recent_reauth(&principal, now).unwrap_err().code,
        ErrorCode::ReauthRequired
    );

    // CSRF/Origin unit checks including Host fallback & null origin rejection
    let mut hdrs = HeaderMap::new();
    hdrs.insert(HOST, HeaderValue::from_static("panel.internal:8080"));
    hdrs.insert(ORIGIN, HeaderValue::from_static("null"));
    hdrs.insert(X_CSRF_TOKEN_HEADER, HeaderValue::from_static("csrf_tok"));
    assert!(verify_csrf_and_origin(&Method::POST, &hdrs, Some("csrf_tok"), &[]).is_err());

    hdrs.remove(ORIGIN);
    hdrs.insert(
        REFERER,
        HeaderValue::from_static("https://panel.internal:8080/instances"),
    );
    assert!(verify_csrf_and_origin(&Method::POST, &hdrs, Some("csrf_tok"), &[]).is_ok());

    // Scope digest order-independence
    let r1 = ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: "inst_1".to_string(),
        generation: 3,
    };
    let r2 = ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: "inst_2".to_string(),
        generation: 7,
    };
    assert_eq!(
        compute_target_scope_digest(&[r1.clone(), r2.clone()]).unwrap(),
        compute_target_scope_digest(&[r2, r1]).unwrap()
    );
    assert_eq!(AUTHORIZATION.as_str(), "authorization");
    assert_eq!(COOKIE.as_str(), "cookie");
    assert_eq!(X_CONFIRMATION_TOKEN_HEADER.as_str(), "x-confirmation-token");
}

#[tokio::test]
async fn idempotency_digest_replay_and_409_conflict() {
    #[derive(Clone)]
    struct IdemState {
        store: Arc<InMemoryIdempotencyStore>,
        actor: UserId,
    }

    async fn mutate_handler(
        State(st): State<IdemState>,
        ExtractedRequestId(req_id): ExtractedRequestId,
        ExtractedIdempotencyKey(idem_key): ExtractedIdempotencyKey,
        Json(body): Json<Value>,
    ) -> Result<Response, ApiError> {
        let now = Utc::now();
        let digest = canonical_request_digest("instance.start", Some("inst_1"), &body)
            .map_err(|e| ApiError::new(e, req_id.clone()))?;
        match st
            .store
            .check_or_acquire(
                st.actor,
                "instance.start",
                &idem_key,
                &digest,
                req_id.clone(),
                now,
            )
            .await?
        {
            IdempotencyResolution::Replay(env) => Ok(env.into_response()),
            IdempotencyResolution::Proceed => {
                let job_id = JobId::from(Uuid::from_u128(0xABCD));
                let payload = json!({ "job_id": job_id.to_string(), "status": "queued" });
                st.store
                    .record_response(
                        st.actor,
                        "instance.start",
                        &idem_key,
                        IdempotencyCompletion {
                            http_status: StatusCode::ACCEPTED,
                            response_body: payload.clone(),
                            status: IdempotencyRecordStatus::Terminal,
                            job_id: Some(job_id),
                            batch_id: None,
                            now,
                        },
                    )
                    .await
                    .map_err(|e| ApiError::new(e, req_id))?;
                Ok((StatusCode::ACCEPTED, Json(payload)).into_response())
            }
        }
    }

    // Verify canonical digest matches cp_core::vectors::canonical_params_digest
    let v1 = json!({"b": 2, "a": 1, "nested": {"y": true, "x": "ok"}});
    let v2 = json!({"nested": {"x": "ok", "y": true}, "a": 1, "b": 2});
    assert_eq!(
        canonical_params_digest(&v1).unwrap(),
        canonical_params_digest(&v2).unwrap()
    );
    let req_digest = canonical_request_digest("instance.start", Some("inst_1"), &v1).unwrap();
    assert!(req_digest.starts_with("sha256:"));
    let raw_bytes = digest_str_to_bytes(&req_digest).unwrap();
    assert_eq!(raw_bytes.len(), 32);
    assert_eq!(bytes_to_digest_str(&raw_bytes).unwrap(), req_digest);

    let store = Arc::new(InMemoryIdempotencyStore::new());
    let actor = UserId::from(Uuid::from_u128(99));
    let router = with_request_id_layer(
        Router::new()
            .route("/mutate", post(mutate_handler))
            .with_state(IdemState {
                store: store.clone(),
                actor,
            }),
    );
    let addr = spawn_router(router).await;

    // Missing Idempotency-Key -> 422
    let r_missing = send_raw_http(
        addr,
        "POST",
        "/mutate",
        &[("Content-Type", "application/json")],
        r#"{"a":1,"b":2}"#,
    )
    .await;
    assert_eq!(r_missing.status, 422);

    // Too short Idempotency-Key -> 422
    let r_short = send_raw_http(
        addr,
        "POST",
        "/mutate",
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "short"),
        ],
        r#"{"a":1,"b":2}"#,
    )
    .await;
    assert_eq!(r_short.status, 422);

    // First valid call -> 202 Accepted
    let r_first = send_raw_http(
        addr,
        "POST",
        "/mutate",
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "idem-key-12345678"),
        ],
        r#"{"b":2,"a":1}"#,
    )
    .await;
    assert_eq!(r_first.status, 202);
    assert!(!r_first
        .headers
        .contains_key(X_IDEMPOTENCY_REPLAYED_HEADER.as_str()));

    // Replay with reordered JSON keys (identical canonical digest) -> 202 replayed
    let r_replay = send_raw_http(
        addr,
        "POST",
        "/mutate",
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "idem-key-12345678"),
        ],
        r#"{"a":1,"b":2}"#,
    )
    .await;
    assert_eq!(r_replay.status, 202);
    assert_eq!(
        r_replay
            .headers
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        r_replay
            .headers
            .get(IDEMPOTENCY_KEY_HEADER.as_str())
            .map(String::as_str),
        Some("idem-key-12345678")
    );
    assert_eq!(r_replay.body, r_first.body);

    // Same Idempotency-Key with different parameters -> 409 IDEMPOTENCY_KEY_CONFLICT
    let r_conflict = send_raw_http(
        addr,
        "POST",
        "/mutate",
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "idem-key-12345678"),
            ("X-Request-Id", "req_conflict_01"),
        ],
        r#"{"a":1,"b":999}"#,
    )
    .await;
    assert_eq!(r_conflict.status, 409);
    let err_conflict: ErrorResponse = serde_json::from_str(&r_conflict.body).unwrap();
    assert_eq!(err_conflict.code, "IDEMPOTENCY_KEY_CONFLICT");
    assert_eq!(err_conflict.request_id, "req_conflict_01");
    assert!(!err_conflict.retryable);

    // In-flight duplicate conflict -> 409 RESOURCE_CONFLICT, and expiry > 24h -> Proceed
    let inflight_key = IdempotencyKey("idem-inflight-001".to_string());
    let t0 = Utc::now();
    assert!(matches!(
        store
            .check_or_acquire(
                actor,
                "stop",
                &inflight_key,
                "sha256:abc",
                RequestId::new(),
                t0
            )
            .await
            .unwrap(),
        IdempotencyResolution::Proceed
    ));
    let inflight_err = store
        .check_or_acquire(
            actor,
            "stop",
            &inflight_key,
            "sha256:abc",
            RequestId::new(),
            t0,
        )
        .await
        .unwrap_err();
    assert_eq!(inflight_err.status_code(), StatusCode::CONFLICT);
    assert!(matches!(
        store
            .check_or_acquire(
                actor,
                "stop",
                &inflight_key,
                "sha256:abc",
                RequestId::new(),
                default_idempotency_expiry(t0) + ChronoDuration::seconds(1),
            )
            .await
            .unwrap(),
        IdempotencyResolution::Proceed
    ));
}

#[tokio::test]
async fn sse_framing_resume_heartbeat_resync_and_revocation() {
    assert_eq!(SSE_HEARTBEAT_INTERVAL, Duration::from_secs(15));

    // 1. Wire frame format verification
    let eid = EventId::new();
    let env = SseEventEnvelope {
        event_id: eid.to_string(),
        event_type: SseEventType::JobUpdated,
        occurred_at: Utc::now(),
        payload: json!({"job_id": "job_1", "status": "succeeded"}),
    };
    let frame = format_sse_frame(&env).unwrap();
    assert!(frame.starts_with(&format!("id: {eid}\nevent: job.updated\ndata: ")));
    assert!(frame.ends_with("\n\n"));

    // 2. Last-Event-ID header & after_event_id fallback
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        "Last-Event-ID",
        HeaderValue::from_str(&eid.to_string()).unwrap(),
    );
    assert_eq!(parse_last_event_id(&hdrs, None).unwrap(), Some(eid));
    let empty_hdrs = HeaderMap::new();
    assert_eq!(
        parse_last_event_id(&empty_hdrs, Some(&eid.to_string())).unwrap(),
        Some(eid)
    );
    assert!(parse_last_event_id(&empty_hdrs, Some("not-a-ulid")).is_err());

    // 3. Gap detection -> resync_required
    let older = EventId::new();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let newer = EventId::new();
    assert_eq!(
        evaluate_resume_gap(Some(older), Some(newer), false),
        Some("cursor_outside_replay_window")
    );
    assert_eq!(
        evaluate_resume_gap(None, None, true),
        Some("invalid_last_event_id")
    );
    assert_eq!(evaluate_resume_gap(Some(newer), Some(older), false), None);

    let resync = resync_required_envelope("cursor_outside_replay_window", &[], Utc::now());
    assert_eq!(resync.event_type, SseEventType::ResyncRequired);
    assert_eq!(
        resync.payload["suggested_endpoints"],
        json!(DEFAULT_RESYNC_ENDPOINTS)
    );

    let ping = ping_envelope(Utc::now());
    assert_eq!(ping.event_type, SseEventType::Ping);
    assert_eq!(ping.payload, json!({}));

    let revoked = session_revoked_envelope("admin_revoked", Utc::now());
    assert_eq!(revoked.event_type, SseEventType::SessionRevoked);

    // 4. SseProtocolStream unit lifecycle: resync -> live -> heartbeat ping -> session.revoked -> closed
    let (tx, rx) = mpsc::channel(8);
    let (rev_tx, rev_rx) = oneshot::channel();
    let mut stream =
        SseProtocolStream::from_mpsc(vec![resync], rx, Some(rev_rx), Duration::from_millis(40));

    let first = stream.next_event().await.unwrap();
    assert_eq!(first.event_type, SseEventType::ResyncRequired);

    tx.send(env.clone()).await.unwrap();
    let second = stream.next_event().await.unwrap();
    assert_eq!(second.event_type, SseEventType::JobUpdated);

    // Wait for heartbeat ping
    let third = stream.next_event().await.unwrap();
    assert_eq!(third.event_type, SseEventType::Ping);

    // Trigger immediate session revocation & verify stream terminates cleanly after session.revoked
    rev_tx.send("session_expired".to_string()).unwrap();
    let fourth = stream.next_event().await.unwrap();
    assert_eq!(fourth.event_type, SseEventType::SessionRevoked);
    assert_eq!(fourth.payload["reason"], "session_expired");
    assert!(stream.next_event().await.is_none());

    // 5. Real HTTP SSE endpoint test using SseResumeParams + sse_response
    async fn sse_handler(
        ExtractedRequestId(req_id): ExtractedRequestId,
        resume: SseResumeParams,
    ) -> Response {
        let mut initial = Vec::new();
        if resume.invalid_cursor {
            initial.push(resync_required_envelope(
                "invalid_last_event_id",
                &[],
                Utc::now(),
            ));
        } else if let Some(id) = resume.last_event_id {
            initial.push(SseEventEnvelope {
                event_id: id.to_string(),
                event_type: SseEventType::InstanceUpdated,
                occurred_at: Utc::now(),
                payload: json!({"topics": resume.topics}),
            });
        }
        let (tx, rx) = mpsc::channel(4);
        let (rev_tx, rev_rx) = oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = rev_tx.send("logout".to_string());
            drop(tx);
        });
        let stream =
            SseProtocolStream::from_mpsc(initial, rx, Some(rev_rx), Duration::from_secs(15));
        sse_response(stream, &req_id)
    }

    let router = with_request_id_layer(
        Router::new()
            .route("/events/stream", get(sse_handler))
            .with_state(AppState::default()),
    );
    let addr = spawn_router(router).await;

    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /events/stream?topics=jobs,instances HTTP/1.1\r\nHost: {addr}\r\nLast-Event-ID: {eid}\r\nConnection: close\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(tcp);
    let mut header_buf = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap();
        if n == 0 || line == "\r\n" {
            break;
        }
        header_buf.push_str(&line);
    }
    let header_lower = header_buf.to_ascii_lowercase();
    assert!(header_lower.contains("200 ok"));
    assert!(header_lower.contains("content-type: text/event-stream; charset=utf-8"));
    assert!(header_lower.contains("cache-control: no-cache, no-transform"));
    assert!(header_lower.contains("x-request-id: req_"));

    let mut body_rest = String::new();
    reader.read_to_string(&mut body_rest).await.unwrap();
    assert!(body_rest.contains("event: instance.updated"));
    assert!(body_rest.contains("event: session.revoked"));
    assert!(body_rest.contains("\"reason\":\"logout\""));
}

#[test]
fn http_log_and_audit_redaction_strips_all_secrets_and_scripts() {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer cp_tok_secret999"),
    );
    headers.insert(
        COOKIE,
        HeaderValue::from_static("cp_session=sess_xyz; theme=dark"),
    );
    headers.insert(
        "X-API-Key",
        HeaderValue::from_static("secret_api_key_value"),
    );
    headers.insert(
        X_CONFIRMATION_TOKEN_HEADER,
        HeaderValue::from_static("conf_super_secret_token"),
    );
    headers.insert(
        X_CSRF_TOKEN_HEADER,
        HeaderValue::from_static("csrf_val_123"),
    );
    headers.insert(
        "X-Amz-Security-Token",
        HeaderValue::from_static("IQoJb3JpZ2lu"),
    );
    headers.insert(X_REQUEST_ID_HEADER, HeaderValue::from_static("req_01TEST"));
    headers.insert(
        IDEMPOTENCY_KEY_HEADER,
        HeaderValue::from_static("idem_01TEST"),
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    let redacted = redact_headers(&headers);
    assert_eq!(redacted.get("authorization").unwrap(), REDACTED_VALUE);
    assert_eq!(redacted.get("cookie").unwrap(), REDACTED_VALUE);
    assert_eq!(redacted.get("x-api-key").unwrap(), REDACTED_VALUE);
    assert_eq!(
        redacted.get("x-confirmation-token").unwrap(),
        REDACTED_VALUE
    );
    assert_eq!(redacted.get("x-csrf-token").unwrap(), REDACTED_VALUE);
    assert_eq!(
        redacted.get("x-amz-security-token").unwrap(),
        REDACTED_VALUE
    );
    assert_eq!(redacted.get("x-request-id").unwrap(), "req_01TEST");
    assert_eq!(redacted.get("idempotency-key").unwrap(), "idem_01TEST");
    assert_eq!(redacted.get("content-type").unwrap(), "application/json");

    let audit_input = json!({
        "action": "instance.create",
        "request_id": "req_01TEST",
        "password": "MySecretPassword123!",
        "rdp_password": "RdpSecret!",
        "api_token": "cp_tok_abc123",
        "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef\n-----END OPENSSH PRIVATE KEY-----",
        "user_data": "#!/bin/bash\necho hello\ncurl https://secret.example",
        "nested": {
            "X-API-Key": "key_nested",
            "X-Confirmation-Token": "conf_nested",
            "aws_access": "AKIAIOSFODNN7EXAMPLE",
            "dsn": "postgres://admin:supersecret@db.internal:5432/cloudpilot",
            "safe_note": "created in us-east-1 with Authorization: Bearer topsecret123"
        }
    });

    let sanitized = sanitize_audit_summary(&audit_input);
    let dumped = serde_json::to_string(&sanitized).unwrap();
    assert!(!dumped.contains("MySecretPassword123!"));
    assert!(!dumped.contains("RdpSecret!"));
    assert!(!dumped.contains("cp_tok_abc123"));
    assert!(!dumped.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(!dumped.contains("#!/bin/bash"));
    assert!(!dumped.contains("key_nested"));
    assert!(!dumped.contains("conf_nested"));
    assert!(!dumped.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!dumped.contains("supersecret"));
    assert!(!dumped.contains("topsecret123"));
    assert_eq!(sanitized["request_id"], "req_01TEST");
    assert_eq!(sanitized["action"], "instance.create");
    assert_eq!(sanitized["password"], REDACTED_VALUE);
    assert_eq!(sanitized["user_data"], REDACTED_VALUE);
    assert_eq!(sanitized["private_key"], REDACTED_VALUE);

    let script_text = "#!/bin/bash\nexport AWS_SECRET_ACCESS_KEY=xyz\n";
    assert_eq!(sanitize_audit_summary_str(script_text), REDACTED_VALUE);

    let pem_text =
        "key=-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY----- ok";
    let clean_pem = sanitize_audit_summary_str(pem_text);
    assert!(!clean_pem.contains("MIIEowIBAAK"));
    assert!(clean_pem.contains(REDACTED_VALUE));
}

#[test]
fn b06_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

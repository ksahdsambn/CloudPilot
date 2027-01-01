//! Task B06: Auth principal extractor, unified `ErrorResponse`, `X-Request-Id`, pagination,
//! request digest, idempotency, SSE envelope protocol, and HTTP log redaction helpers.

pub mod auth;
pub mod error;
pub mod idempotency;
pub mod pagination;
pub mod redaction;
pub mod request_id;
pub mod sse;

pub use async_trait::async_trait;
pub use axum;
pub use http;

pub use auth::{
    compute_target_scope_digest, constant_time_eq, extract_cookie_value,
    extract_presented_credential, is_safe_http_method, parse_bearer_token, require_recent_reauth,
    require_recent_reauth_within, validate_confirmation_token_str, verify_csrf_and_origin,
    verify_csrf_token, verify_origin, AuthAuthenticator, AuthContext, AuthRequestMetadata,
    AuthenticatedSession, ConfirmationToken, OptionalConfirmationToken, PresentedCredential,
    MAX_CONFIRMATION_TOKEN_LEN, MIN_CONFIRMATION_TOKEN_LEN, REAUTH_MAX_AGE_SECS,
    SESSION_COOKIE_NAME, X_CONFIRMATION_TOKEN_HEADER, X_CSRF_TOKEN_HEADER,
};
pub use error::{sanitize_error_message, ApiError, DEFAULT_RETRY_AFTER_SECS};
pub use idempotency::{
    bytes_to_digest_str, canonical_params_digest_str, canonical_request_digest,
    default_idempotency_expiry, digest_str_to_bytes, extract_optional_idempotency_key,
    resolve_idempotency_record, validate_idempotency_key_str, ExtractedIdempotencyKey,
    IdempotencyCompletion, IdempotencyRecord, IdempotencyRecordStatus, IdempotencyReplayEnvelope,
    IdempotencyResolution, IdempotencyStore, InMemoryIdempotencyStore, OptionalIdempotencyKey,
    IDEMPOTENCY_KEY_HEADER, IDEMPOTENCY_RETENTION_HOURS, MAX_IDEMPOTENCY_KEY_LEN,
    MIN_IDEMPOTENCY_KEY_LEN, X_IDEMPOTENCY_REPLAYED_HEADER,
};
pub use pagination::{
    KeysetCursor, PaginatedResponse, PaginationParams, RawPaginationQuery, ResolvedSort,
    DEFAULT_PAGE_LIMIT, MAX_CURSOR_LEN, MAX_PAGE_LIMIT,
};
pub use redaction::{
    redact_headers, sanitize_audit_summary, sanitize_audit_summary_str, REDACTED_VALUE,
};
pub use request_id::{
    extract_or_generate_request_id, is_valid_request_id, request_id_middleware,
    set_request_id_header, with_request_id_layer, ExtractedRequestId, MAX_REQUEST_ID_LEN,
    X_REQUEST_ID_HEADER,
};
pub use sse::{
    evaluate_resume_gap, extract_raw_last_event_id, format_sse_frame, parse_event_id,
    parse_last_event_id, ping_envelope, resync_required_envelope, session_revoked_envelope,
    sse_event_type_str, sse_response, to_axum_sse_event, SseProtocolStream, SseResumeParams,
    DEFAULT_RESYNC_ENDPOINTS, LAST_EVENT_ID_HEADER, SSE_HEARTBEAT_INTERVAL,
};

use std::sync::Arc;

/// Shared HTTP router application state.
#[derive(Clone)]
pub struct AppState {
    pub version: &'static str,
    pub authenticator: Option<Arc<dyn AuthAuthenticator>>,
    pub allowed_origins: Vec<String>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("version", &self.version)
            .field("has_authenticator", &self.authenticator.is_some())
            .field("allowed_origins", &self.allowed_origins)
            .finish()
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            authenticator: None,
            allowed_origins: Vec::new(),
        }
    }
}

impl AppState {
    /// Attach an [`AuthAuthenticator`] implementation to [`AppState`].
    #[must_use]
    pub fn with_authenticator(mut self, authenticator: Arc<dyn AuthAuthenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Configure explicit CSRF `Origin` allowlist for cookie-authenticated sessions.
    #[must_use]
    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins;
        self
    }
}

/// Serve an Axum router on a bound TCP listener (helper for runtime and integration tests).
pub async fn serve_listener(
    listener: tokio::net::TcpListener,
    router: axum::Router,
) -> std::io::Result<()> {
    axum::serve(listener, router).await
}

pub fn _http_deps_marker(
    _bus: &cp_jobs::commands::UnifiedCommandBus,
    _stream: Option<&dyn futures::Stream<Item = cp_core::SseEventEnvelope>>,
) {
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use chrono::Utc;
    use cp_core::{CoreError, ErrorCode, ErrorResponse, RequestId, SseEventType};
    use tower::ServiceExt;

    #[tokio::test]
    async fn middleware_sets_and_preserves_request_id() {
        let app = with_request_id_layer(Router::new().route(
            "/ping",
            get(|ExtractedRequestId(rid): ExtractedRequestId| async move { rid.0 }),
        ));

        let res1 = app
            .clone()
            .oneshot(
                http::Request::builder()
                    .uri("/ping")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res1.status(), StatusCode::OK);
        let hdr_id = res1
            .headers()
            .get(&X_REQUEST_ID_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(hdr_id.starts_with("req_"));
        let body_bytes = to_bytes(res1.into_body(), 1024).await.unwrap();
        assert_eq!(std::str::from_utf8(&body_bytes).unwrap(), hdr_id);

        let res2 = app
            .oneshot(
                http::Request::builder()
                    .uri("/ping")
                    .header("X-Request-Id", "req_custom_99")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res2.headers().get(&X_REQUEST_ID_HEADER).unwrap(),
            "req_custom_99"
        );
    }

    #[tokio::test]
    async fn api_error_maps_429_and_sanitizes_500() {
        let resp =
            ApiError::rate_limited(RequestId("req_rl".into()), 12, "throttled").into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers().get("retry-after").unwrap(), "12");
        assert_eq!(resp.headers().get(&X_REQUEST_ID_HEADER).unwrap(), "req_rl");

        let db_err = ApiError::new(
            CoreError::new(ErrorCode::DatabaseError, "SELECT * FROM secrets"),
            RequestId("req_db".into()),
        )
        .into_response();
        assert_eq!(db_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            db_err.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = to_bytes(db_err.into_body(), 4096).await.unwrap();
        let parsed: ErrorResponse = serde_json::from_slice(&body).unwrap();
        assert!(!parsed.message.contains("SELECT"));
        assert!(!parsed.message.contains("secrets"));
        assert_eq!(parsed.code, "DATABASE_ERROR");
    }

    #[test]
    fn redaction_and_sse_smoke() {
        let mut h = HeaderMap::new();
        h.insert("Authorization", HeaderValue::from_static("Bearer abc"));
        h.insert("X-Request-Id", HeaderValue::from_static("req_1"));
        let red = redact_headers(&h);
        assert_eq!(red["authorization"], REDACTED_VALUE);
        assert_eq!(red["x-request-id"], "req_1");

        let ping = ping_envelope(Utc::now());
        assert_eq!(ping.event_type, SseEventType::Ping);
        let frame = format_sse_frame(&ping).unwrap();
        assert!(frame.contains("event: ping\n"));
    }
}

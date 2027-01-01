//! Unified HTTP `ApiError` -> Axum `IntoResponse` mapping to OpenAPI `ErrorResponse`
//! with strict sanitization and `Retry-After` / `X-Request-Id` header propagation.

use crate::common::redaction::sanitize_audit_summary_str;
use crate::common::request_id::set_request_id_header;
use axum::{
    extract::rejection::{JsonRejection, PathRejection, QueryRejection},
    http::{header::RETRY_AFTER, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use cp_core::{CoreError, ErrorCode, ErrorDetail, ErrorResponse, RequestId};

/// Default `Retry-After` duration in seconds when a `429 Too Many Requests` error
/// does not specify an explicit backoff window.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 60;

#[derive(Clone, Debug, Default)]
struct ApiErrorOverrides {
    status: Option<StatusCode>,
    code: Option<String>,
    retry_after_secs: Option<u64>,
    retryable: Option<bool>,
}

/// Unified HTTP API error wrapping `CoreError` and request correlation metadata.
#[derive(Clone, Debug)]
pub struct ApiError {
    pub inner: CoreError,
    pub request_id: RequestId,
    overrides: Option<Box<ApiErrorOverrides>>,
}

impl ApiError {
    /// Create an `ApiError` from a `CoreError` and `RequestId`.
    #[must_use]
    pub fn new(inner: CoreError, request_id: RequestId) -> Self {
        let overrides = if matches!(
            inner.code,
            ErrorCode::RateLimited | ErrorCode::ProviderThrottled
        ) {
            Some(Box::new(ApiErrorOverrides {
                retry_after_secs: Some(DEFAULT_RETRY_AFTER_SECS),
                ..ApiErrorOverrides::default()
            }))
        } else {
            None
        };
        Self {
            inner,
            request_id,
            overrides,
        }
    }

    /// Alias for [`ApiError::new`].
    #[must_use]
    pub fn from_core(inner: CoreError, request_id: RequestId) -> Self {
        Self::new(inner, request_id)
    }

    fn overrides_mut(&mut self) -> &mut ApiErrorOverrides {
        self.overrides
            .get_or_insert_with(|| Box::new(ApiErrorOverrides::default()))
    }

    /// Override the HTTP status code (e.g. `502 Bad Gateway` or `409 Conflict`).
    #[must_use]
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.overrides_mut().status = Some(status);
        self
    }

    /// Override the OpenAPI string error `code` while retaining `CoreError` provenance.
    #[must_use]
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.overrides_mut().code = Some(code.into());
        self
    }

    /// Override the `retryable` flag in the serialized `ErrorResponse`.
    #[must_use]
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.overrides_mut().retryable = Some(retryable);
        self
    }

    /// Set the `Retry-After` header in seconds (clamped to a minimum of 1 second per OpenAPI).
    #[must_use]
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.overrides_mut().retry_after_secs = Some(seconds.max(1));
        self
    }

    #[must_use]
    pub fn unauthorized(
        request_id: RequestId,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::new(CoreError::new(ErrorCode::Unauthorized, message), request_id)
            .with_status(StatusCode::UNAUTHORIZED)
            .with_code(code)
    }

    #[must_use]
    pub fn forbidden(
        request_id: RequestId,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::new(CoreError::new(ErrorCode::Forbidden, message), request_id)
            .with_status(StatusCode::FORBIDDEN)
            .with_code(code)
    }

    #[must_use]
    pub fn not_found(request_id: RequestId, message: impl Into<String>) -> Self {
        Self::new(CoreError::new(ErrorCode::NotFound, message), request_id)
    }

    #[must_use]
    pub fn conflict(
        request_id: RequestId,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::new(
            CoreError::new(ErrorCode::ResourceConflict, message),
            request_id,
        )
        .with_status(StatusCode::CONFLICT)
        .with_code(code)
    }

    #[must_use]
    pub fn validation(
        request_id: RequestId,
        message: impl Into<String>,
        details: Vec<ErrorDetail>,
    ) -> Self {
        let mut core = CoreError::new(ErrorCode::ValidationError, message);
        core.details = details;
        Self::new(core, request_id)
    }

    #[must_use]
    pub fn rate_limited(
        request_id: RequestId,
        retry_after_secs: u64,
        message: impl Into<String>,
    ) -> Self {
        Self::new(CoreError::new(ErrorCode::RateLimited, message), request_id)
            .with_retry_after(retry_after_secs)
    }

    #[must_use]
    pub fn bad_gateway(request_id: RequestId, message: impl Into<String>) -> Self {
        Self::new(
            CoreError::new(ErrorCode::InternalError, message),
            request_id,
        )
        .with_status(StatusCode::BAD_GATEWAY)
        .with_code("UPSTREAM_BAD_GATEWAY")
        .with_retryable(true)
    }

    #[must_use]
    pub fn service_unavailable(request_id: RequestId, message: impl Into<String>) -> Self {
        Self::new(
            CoreError::new(ErrorCode::MaintenanceMode, message),
            request_id,
        )
        .with_status(StatusCode::SERVICE_UNAVAILABLE)
        .with_code("SERVICE_UNAVAILABLE")
        .with_retryable(true)
    }

    #[must_use]
    pub fn internal(request_id: RequestId) -> Self {
        Self::new(
            CoreError::new(
                ErrorCode::InternalError,
                "An internal error occurred; please reference request_id when contacting support.",
            ),
            request_id,
        )
    }

    #[must_use]
    pub fn from_json_rejection(rejection: JsonRejection, request_id: RequestId) -> Self {
        Self::validation(
            request_id,
            "Invalid JSON request payload",
            vec![ErrorDetail {
                field: "body".to_string(),
                reason: sanitize_error_message(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::ValidationError,
                    &rejection.body_text(),
                ),
                code: Some("INVALID_JSON".to_string()),
            }],
        )
    }

    #[must_use]
    pub fn from_query_rejection(rejection: QueryRejection, request_id: RequestId) -> Self {
        Self::validation(
            request_id,
            "Invalid query parameters",
            vec![ErrorDetail {
                field: "query".to_string(),
                reason: sanitize_error_message(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::ValidationError,
                    &rejection.body_text(),
                ),
                code: Some("INVALID_QUERY".to_string()),
            }],
        )
    }

    #[must_use]
    pub fn from_path_rejection(rejection: PathRejection, request_id: RequestId) -> Self {
        Self::validation(
            request_id,
            "Invalid path parameter",
            vec![ErrorDetail {
                field: "path".to_string(),
                reason: sanitize_error_message(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::ValidationError,
                    &rejection.body_text(),
                ),
                code: Some("INVALID_PATH".to_string()),
            }],
        )
    }

    /// Resolve effective HTTP status code.
    #[must_use]
    pub fn status_code(&self) -> StatusCode {
        self.overrides
            .as_ref()
            .and_then(|o| o.status)
            .unwrap_or_else(|| {
                StatusCode::from_u16(self.inner.http_status())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            })
    }

    /// Build the sanitized `ErrorResponse` body without emitting an Axum `Response`.
    #[must_use]
    pub fn to_error_response(&self) -> ErrorResponse {
        let status = self.status_code();
        let code = self
            .overrides
            .as_ref()
            .and_then(|o| o.code.clone())
            .unwrap_or_else(|| self.inner.code.as_str().to_string());
        let retryable = self
            .overrides
            .as_ref()
            .and_then(|o| o.retryable)
            .unwrap_or(self.inner.retryable);
        let message = sanitize_error_message(status, self.inner.code, &self.inner.message);
        let details = if self.inner.details.is_empty() {
            None
        } else {
            Some(
                self.inner
                    .details
                    .iter()
                    .map(|d| ErrorDetail {
                        field: d.field.clone(),
                        reason: sanitize_error_message(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            ErrorCode::ValidationError,
                            &d.reason,
                        ),
                        code: d.code.clone(),
                    })
                    .collect(),
            )
        };

        ErrorResponse {
            code,
            message,
            request_id: self.request_id.to_string(),
            retryable,
            details,
        }
    }
}

impl From<(CoreError, RequestId)> for ApiError {
    fn from((err, request_id): (CoreError, RequestId)) -> Self {
        Self::new(err, request_id)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let retry_after_secs = self.overrides.as_ref().and_then(|o| o.retry_after_secs);
        let body = self.to_error_response();

        let mut response = (status, Json(body)).into_response();
        set_request_id_header(response.headers_mut(), &self.request_id);

        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after = retry_after_secs.unwrap_or(DEFAULT_RETRY_AFTER_SECS).max(1);
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                response.headers_mut().insert(RETRY_AFTER, val);
            }
        } else if let Some(retry_after) = retry_after_secs {
            if let Ok(val) = HeaderValue::from_str(&retry_after.max(1).to_string()) {
                response.headers_mut().insert(RETRY_AFTER, val);
            }
        }

        response
    }
}

/// Detect internal SQL errors, stack traces, connection strings, or filesystem paths
/// that must never be surfaced to API consumers.
#[must_use]
fn contains_internal_leak(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    const INTERNAL_PATTERNS: &[&str] = &[
        "select ",
        "insert into",
        "update ",
        "delete from",
        "sqlx",
        "pg_",
        "postgres://",
        "postgresql://",
        "relation \"",
        "column \"",
        "constraint \"",
        "syntax error at or near",
        "detail:",
        "hint:",
        "panicked at",
        "stack backtrace:",
        "thread '",
        ".rs:",
        "at 0x",
        "/run/secrets",
        "/home/",
        "/var/lib/",
        "c:\\",
        "aws_secret_access_key",
    ];
    INTERNAL_PATTERNS.iter().any(|p| lower.contains(p))
}

/// Produce a strictly sanitized, user-safe error message.
///
/// Internal 500-class errors (`DatabaseError`, `EncryptionError`, `InternalError`) and any
/// message containing SQL/stack-trace/path details are replaced with a safe generic message;
/// other messages have secrets, tokens, private keys, and URL credentials scrubbed.
#[must_use]
pub fn sanitize_error_message(status: StatusCode, code: ErrorCode, raw_message: &str) -> String {
    if status == StatusCode::INTERNAL_SERVER_ERROR
        || matches!(
            code,
            ErrorCode::DatabaseError | ErrorCode::EncryptionError | ErrorCode::InternalError
        )
    {
        return match code {
            ErrorCode::DatabaseError => {
                "A database error occurred; please retry or reference request_id.".to_string()
            }
            ErrorCode::EncryptionError => {
                "A cryptographic operation failed; please reference request_id.".to_string()
            }
            _ if status == StatusCode::BAD_GATEWAY => {
                "An upstream provider returned an invalid response; please retry later.".to_string()
            }
            _ => "An internal error occurred; please reference request_id when contacting support."
                .to_string(),
        };
    }

    if contains_internal_leak(raw_message) {
        return generic_safe_message(status, code);
    }

    let scrubbed = sanitize_audit_summary_str(raw_message);
    if scrubbed.trim().is_empty() {
        generic_safe_message(status, code)
    } else {
        scrubbed
    }
}

#[must_use]
fn generic_safe_message(status: StatusCode, code: ErrorCode) -> String {
    match status {
        StatusCode::UNAUTHORIZED => "Authentication is required or credentials are invalid.",
        StatusCode::FORBIDDEN => "You do not have permission to perform this action.",
        StatusCode::NOT_FOUND => "The requested resource was not found.",
        StatusCode::CONFLICT => "The request conflicts with the current resource state.",
        StatusCode::UNPROCESSABLE_ENTITY => "One or more request parameters are invalid.",
        StatusCode::TOO_MANY_REQUESTS => {
            "Rate limit exceeded; please retry after the indicated delay."
        }
        StatusCode::BAD_GATEWAY => "An upstream provider returned an invalid response.",
        StatusCode::SERVICE_UNAVAILABLE => "The service is temporarily unavailable.",
        StatusCode::GATEWAY_TIMEOUT => "An upstream provider request timed out.",
        _ => match code {
            ErrorCode::NotFound => "The requested resource was not found.",
            _ => "The request could not be completed.",
        },
    }
    .to_string()
}

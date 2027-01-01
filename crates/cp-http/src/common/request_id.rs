//! Request correlation (`X-Request-Id`) extraction, generation, and response propagation middleware.

use axum::{
    extract::{FromRequestParts, Request},
    http::{header::HeaderName, request::Parts, HeaderMap, HeaderValue},
    middleware::Next,
    response::Response,
};
use cp_core::RequestId;
use std::convert::Infallible;

/// Canonical HTTP header name for request correlation (`X-Request-Id`).
pub const X_REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Maximum accepted length for a client-supplied `X-Request-Id` header.
pub const MAX_REQUEST_ID_LEN: usize = 128;

/// Validate whether a raw `X-Request-Id` header value is safe to echo and log.
///
/// Accepts 1..=128 ASCII characters from `[A-Za-z0-9_.\-:]` to prevent CRLF header
/// injection and log forging.
#[must_use]
pub fn is_valid_request_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_REQUEST_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}

/// Extract a validated `RequestId` from `headers`, or generate a fresh `req_<ULID>` ID.
#[must_use]
pub fn extract_or_generate_request_id(headers: &HeaderMap) -> RequestId {
    if let Some(raw) = headers
        .get(&X_REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = raw.trim();
        if is_valid_request_id(trimmed) {
            return RequestId(trimmed.to_string());
        }
    }
    RequestId::new()
}

/// Set the `X-Request-Id` header on a header map.
pub fn set_request_id_header(headers: &mut HeaderMap, request_id: &RequestId) {
    if let Ok(value) = HeaderValue::from_str(&request_id.0) {
        headers.insert(X_REQUEST_ID_HEADER, value);
    }
}

/// Axum middleware that extracts or generates a `RequestId`, stores it in request extensions,
/// and propagates `X-Request-Id` on every response (including errors).
pub async fn request_id_middleware(mut request: Request, next: Next) -> Response {
    let request_id = request
        .extensions()
        .get::<RequestId>()
        .cloned()
        .unwrap_or_else(|| extract_or_generate_request_id(request.headers()));

    request.extensions_mut().insert(request_id.clone());

    let mut response = next.run(request).await;
    set_request_id_header(response.headers_mut(), &request_id);
    response
}

/// Convenience helper to wrap an Axum `Router` with the `request_id_middleware` layer.
pub fn with_request_id_layer(router: axum::Router) -> axum::Router {
    router.layer(axum::middleware::from_fn(request_id_middleware))
}

/// Axum extractor that retrieves the request's `RequestId` from extensions (if middleware ran)
/// or falls back to extracting/generating from request headers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExtractedRequestId(pub RequestId);

impl<S> FromRequestParts<S> for ExtractedRequestId
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(existing) = parts.extensions.get::<RequestId>() {
            return Ok(Self(existing.clone()));
        }
        let generated = extract_or_generate_request_id(&parts.headers);
        parts.extensions.insert(generated.clone());
        Ok(Self(generated))
    }
}

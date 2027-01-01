//! `AuthContext` extractor interface, CSRF & Origin verification, 5-minute re-auth check,
//! and `X-Confirmation-Token` header extraction (`API-01`, `ID-01`).

use crate::common::error::ApiError;
use crate::common::request_id::extract_or_generate_request_id;
use crate::common::AppState;
use async_trait::async_trait;
use axum::{
    extract::{FromRef, FromRequestParts},
    http::{
        header::{AUTHORIZATION, COOKIE, HOST, ORIGIN, REFERER, USER_AGENT},
        request::Parts,
        HeaderMap, HeaderName, Method, StatusCode,
    },
};
use chrono::{DateTime, Utc};
use cp_core::{
    vectors::canonical_params_digest, AuthIdentityType, AuthPrincipal, CoreError, CoreResult,
    ErrorCode, RequestId, ResourceGenerationRef, Role, UserStatus,
};
use serde_json::json;
use std::net::IpAddr;

/// Session cookie name (`openapi.yaml` `SessionCookie`).
pub const SESSION_COOKIE_NAME: &str = "cp_session";
/// CSRF header name (`openapi.yaml` `CsrfHeader`).
pub const X_CSRF_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-csrf-token");
/// High-risk single-use confirmation token header (`openapi.yaml` `ConfirmationTokenRequired`).
pub const X_CONFIRMATION_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-confirmation-token");

/// Maximum age in seconds for high-risk re-authentication (`5 minutes`).
pub const REAUTH_MAX_AGE_SECS: i64 = 300;
/// Minimum length for `X-Confirmation-Token` (`openapi.yaml`).
pub const MIN_CONFIRMATION_TOKEN_LEN: usize = 16;
/// Maximum length for `X-Confirmation-Token` (`openapi.yaml`).
pub const MAX_CONFIRMATION_TOKEN_LEN: usize = 256;

/// Credential extracted from incoming HTTP request headers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PresentedCredential {
    BearerToken(String),
    SessionCookie {
        session_token: String,
        csrf_token: Option<String>,
    },
}

/// Request metadata passed to [`AuthAuthenticator::authenticate`].
#[derive(Clone, Debug, Default)]
pub struct AuthRequestMetadata {
    pub request_id: RequestId,
    pub source_ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

/// Result returned by [`AuthAuthenticator::authenticate`].
#[derive(Clone, Debug)]
pub struct AuthenticatedSession {
    pub principal: AuthPrincipal,
    /// Expected CSRF token bound to the cookie session (required when `identity_type == Session`).
    pub csrf_token: Option<String>,
}

/// Pluggable authentication backend interface implemented by Stage C01 identity services
/// and test doubles in Stage B06.
#[async_trait]
pub trait AuthAuthenticator: Send + Sync {
    async fn authenticate(
        &self,
        credential: &PresentedCredential,
        meta: &AuthRequestMetadata,
    ) -> CoreResult<AuthenticatedSession>;
}

/// Authenticated HTTP request context extracted by handlers.
#[derive(Clone, Debug)]
pub struct AuthContext {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub source_ip: Option<IpAddr>,
    pub user_agent: Option<String>,
    pub authenticated_at: DateTime<Utc>,
}

impl AuthContext {
    /// Ensure the authenticated principal holds one of `allowed_roles`.
    pub fn require_role(&self, allowed_roles: &[Role]) -> CoreResult<()> {
        if allowed_roles.contains(&self.principal.role) {
            Ok(())
        } else {
            Err(CoreError::new(
                ErrorCode::Forbidden,
                "Insufficient role permissions for this operation",
            ))
        }
    }

    /// Ensure the authenticated principal is `super_admin`.
    pub fn require_super_admin(&self) -> CoreResult<()> {
        if self.principal.role.is_super_admin() {
            Ok(())
        } else {
            Err(CoreError::new(
                ErrorCode::Forbidden,
                "Super administrator role is required",
            ))
        }
    }

    /// Ensure the authenticated principal is allowed to perform mutations (non-readonly).
    pub fn require_can_mutate(&self) -> CoreResult<()> {
        if self.principal.role.can_mutate() {
            Ok(())
        } else {
            Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot perform mutating operations",
            ))
        }
    }

    /// Ensure an API token principal holds the required scope (sessions bypass scope checks).
    pub fn require_scope(&self, required_scope: &str) -> CoreResult<()> {
        if self.principal.has_scope(required_scope) {
            Ok(())
        } else {
            Err(CoreError::new(
                ErrorCode::Forbidden,
                format!("Missing required API token scope: {required_scope}"),
            ))
        }
    }

    /// Enforce the 5-minute recent re-authentication window (`REAUTH_REQUIRED`).
    pub fn require_recent_reauth(&self, now: DateTime<Utc>) -> CoreResult<()> {
        require_recent_reauth(&self.principal, now)
    }
}

impl<S> FromRequestParts<S> for AuthContext
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        if let Some(existing) = parts.extensions.get::<AuthContext>() {
            return Ok(existing.clone());
        }

        let app_state = AppState::from_ref(state);
        let authenticator = app_state.authenticator.as_ref().ok_or_else(|| {
            ApiError::unauthorized(
                request_id.clone(),
                "UNAUTHENTICATED",
                "Authentication service is not configured",
            )
        })?;

        let credential = extract_presented_credential(&parts.headers).ok_or_else(|| {
            ApiError::unauthorized(
                request_id.clone(),
                "UNAUTHENTICATED",
                "Missing authentication credentials",
            )
        })?;

        let source_ip = extract_source_ip(&parts.headers);
        let user_agent = parts
            .headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let meta = AuthRequestMetadata {
            request_id: request_id.clone(),
            source_ip,
            user_agent: user_agent.clone(),
        };

        let session = authenticator
            .authenticate(&credential, &meta)
            .await
            .map_err(|err| ApiError::new(err, request_id.clone()))?;

        if session.principal.status != UserStatus::Active {
            return Err(ApiError::unauthorized(
                request_id,
                "UNAUTHENTICATED",
                "User account is disabled or expired",
            ));
        }

        if session.principal.identity_type == AuthIdentityType::Session {
            verify_csrf_and_origin(
                &parts.method,
                &parts.headers,
                session.csrf_token.as_deref(),
                &app_state.allowed_origins,
            )
            .map_err(|err| {
                ApiError::new(err, request_id.clone())
                    .with_status(StatusCode::FORBIDDEN)
                    .with_code("CSRF_INVALID")
            })?;
        }

        Ok(Self {
            principal: session.principal,
            request_id,
            source_ip,
            user_agent,
            authenticated_at: Utc::now(),
        })
    }
}

/// Extract `Authorization: Bearer <token>` or `cp_session` cookie + `X-CSRF-Token`.
#[must_use]
pub fn extract_presented_credential(headers: &HeaderMap) -> Option<PresentedCredential> {
    if let Some(token) = parse_bearer_token(headers) {
        return Some(PresentedCredential::BearerToken(token.to_string()));
    }
    if let Some(session_token) = extract_cookie_value(headers, SESSION_COOKIE_NAME) {
        let csrf_token = headers
            .get(&X_CSRF_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        return Some(PresentedCredential::SessionCookie {
            session_token,
            csrf_token,
        });
    }
    None
}

/// Parse a `Bearer <token>` header value (case-insensitive `Bearer` scheme).
#[must_use]
pub fn parse_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// Extract a named cookie value across one or more `Cookie` headers.
#[must_use]
pub fn extract_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    for header_val in headers.get_all(COOKIE) {
        let Ok(raw) = header_val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((name, val)) = trimmed.split_once('=') {
                if name.trim() == cookie_name {
                    let unquoted = val.trim().trim_matches('"');
                    if !unquoted.is_empty() {
                        return Some(unquoted.to_string());
                    }
                }
            }
        }
    }
    None
}

#[must_use]
fn extract_source_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim) {
            if let Ok(ip) = first.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
}

/// Returns `true` for RFC 9110 safe HTTP methods that do not mutate state.
#[must_use]
pub fn is_safe_http_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Constant-time byte-slice comparison to avoid timing side channels on CSRF/token verification.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Verify that `X-CSRF-Token` matches the session-bound CSRF token.
pub fn verify_csrf_token(expected: &str, presented: Option<&str>) -> CoreResult<()> {
    if expected.is_empty() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Session CSRF token is missing",
        ));
    }
    let Some(token) = presented.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Missing X-CSRF-Token header",
        ));
    };
    if !constant_time_eq(expected.as_bytes(), token.as_bytes()) {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Invalid X-CSRF-Token header",
        ));
    }
    Ok(())
}

/// Extract normalized `(scheme, host_and_port)` from an `Origin` or `Referer` URL string.
#[must_use]
fn parse_origin_authority(raw_url: &str) -> Option<(String, String)> {
    let trimmed = raw_url.trim();
    if trimmed.eq_ignore_ascii_case("null") || trimmed.is_empty() {
        return None;
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return None;
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('@'))?;
    Some((scheme_lower, authority.to_ascii_lowercase()))
}

#[must_use]
fn normalized_origin_string(raw: &str) -> Option<String> {
    let (scheme, authority) = parse_origin_authority(raw)?;
    Some(format!("{scheme}://{authority}"))
}

/// Verify `Origin` (and `Referer` fallback on unsafe methods) against `allowed_origins`
/// or the request's `Host` header.
pub fn verify_origin(headers: &HeaderMap, allowed_origins: &[String]) -> CoreResult<()> {
    let origin_header = headers.get(ORIGIN).and_then(|v| v.to_str().ok());
    let referer_header = headers.get(REFERER).and_then(|v| v.to_str().ok());

    let candidate_raw = match (origin_header, referer_header) {
        (Some(origin), _) => origin,
        (None, Some(referer)) => referer,
        (None, None) => return Ok(()),
    };

    let Some((scheme, authority)) = parse_origin_authority(candidate_raw) else {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Invalid or null Origin/Referer header",
        ));
    };
    let candidate_origin = format!("{scheme}://{authority}");

    if !allowed_origins.is_empty() {
        let matched = allowed_origins
            .iter()
            .filter_map(|o| normalized_origin_string(o))
            .any(|allowed| allowed == candidate_origin);
        if matched {
            return Ok(());
        }
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Request Origin is not in allowed origins",
        ));
    }

    if let Some(host) = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if authority == host.to_ascii_lowercase() {
            return Ok(());
        }
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Request Origin does not match Host header",
        ));
    }

    Err(CoreError::new(
        ErrorCode::Forbidden,
        "Unable to verify cross-origin request without Host or allowed origins",
    ))
}

/// Verify both CSRF token and Origin/Referer for cookie-authenticated requests.
pub fn verify_csrf_and_origin(
    method: &Method,
    headers: &HeaderMap,
    expected_csrf: Option<&str>,
    allowed_origins: &[String],
) -> CoreResult<()> {
    if is_safe_http_method(method) {
        if headers.contains_key(ORIGIN) {
            verify_origin(headers, allowed_origins)?;
        }
        return Ok(());
    }

    let expected = expected_csrf.ok_or_else(|| {
        CoreError::new(ErrorCode::Forbidden, "Session CSRF secret is not available")
    })?;
    let presented = headers
        .get(&X_CSRF_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok());
    verify_csrf_token(expected, presented)?;
    verify_origin(headers, allowed_origins)?;
    Ok(())
}

/// Enforce the default 5-minute (`300s`) re-authentication freshness requirement.
pub fn require_recent_reauth(principal: &AuthPrincipal, now: DateTime<Utc>) -> CoreResult<()> {
    require_recent_reauth_within(principal, now, REAUTH_MAX_AGE_SECS)
}

/// Enforce a custom re-authentication freshness window in seconds.
pub fn require_recent_reauth_within(
    principal: &AuthPrincipal,
    now: DateTime<Utc>,
    max_age_secs: i64,
) -> CoreResult<()> {
    let Some(last_reauth_at) = principal.last_reauth_at else {
        return Err(CoreError::new(
            ErrorCode::ReauthRequired,
            "Recent re-authentication within 5 minutes is required",
        ));
    };

    let age_secs = (now - last_reauth_at).num_seconds();
    if age_secs < -5 || !principal.has_recent_reauth(now, max_age_secs) {
        return Err(CoreError::new(
            ErrorCode::ReauthRequired,
            "Re-authentication expired; please re-authenticate and retry",
        ));
    }

    Ok(())
}

/// Validate a raw `X-Confirmation-Token` header value against OpenAPI format constraints.
pub fn validate_confirmation_token_str(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.len() < MIN_CONFIRMATION_TOKEN_LEN
        || trimmed.len() > MAX_CONFIRMATION_TOKEN_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "Invalid X-Confirmation-Token header format",
        ));
    }
    Ok(trimmed.to_string())
}

/// Compute a deterministic SHA-256 scope digest over sorted `(resource_type, resource_id, generation)`
/// references for high-risk confirmation token binding (`API-01`).
pub fn compute_target_scope_digest(resources: &[ResourceGenerationRef]) -> CoreResult<String> {
    let mut sorted = resources.to_vec();
    sorted.sort_by(|a, b| {
        let ka = serde_json::to_string(&a.resource_type).unwrap_or_default();
        let kb = serde_json::to_string(&b.resource_type).unwrap_or_default();
        ka.cmp(&kb)
            .then_with(|| a.resource_id.cmp(&b.resource_id))
            .then_with(|| a.generation.cmp(&b.generation))
    });
    canonical_params_digest(&json!({ "resources": sorted }))
}

/// Required `X-Confirmation-Token` Axum extractor.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfirmationToken(pub String);

impl<S> FromRequestParts<S> for ConfirmationToken
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        let Some(header_val) = parts.headers.get(&X_CONFIRMATION_TOKEN_HEADER) else {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token header is required for this high-risk action",
                ),
                request_id,
            ));
        };

        let Ok(raw_str) = header_val.to_str() else {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationMismatch,
                    "X-Confirmation-Token header must be valid ASCII",
                ),
                request_id,
            ));
        };

        let token = validate_confirmation_token_str(raw_str)
            .map_err(|err| ApiError::new(err, request_id))?;
        Ok(Self(token))
    }
}

/// Optional `X-Confirmation-Token` Axum extractor for endpoints where confirmation
/// is required conditionally based on action risk.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OptionalConfirmationToken(pub Option<String>);

impl<S> FromRequestParts<S> for OptionalConfirmationToken
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        let Some(header_val) = parts.headers.get(&X_CONFIRMATION_TOKEN_HEADER) else {
            return Ok(Self(None));
        };

        let Ok(raw_str) = header_val.to_str() else {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationMismatch,
                    "X-Confirmation-Token header must be valid ASCII",
                ),
                request_id,
            ));
        };

        let token = validate_confirmation_token_str(raw_str)
            .map_err(|err| ApiError::new(err, request_id))?;
        Ok(Self(Some(token)))
    }
}
